//! 发起端的双向探测与网关取样状态，见协议 §17.2.9「封装与探测」「网关取样（N=G）」
//! 与 §17.2.6。
//!
//! 双向与单向各自保存探测状态：序列以（实际目的节点 B，有效途经点序列）为键，只有两者
//! 都相同的路径共用结果。逐段判定（预热、缺失、回切）沿用 [`ProbeState`]，
//! 本模块只管调度：每个序列预热时每秒一个 Probe，之后每 T 秒一个并按序列错开相位。
//! 发送额度由调用方通过 `take` 回调与单向探测共用。
//!
//! 本模块不接触网络；[`crate::node`] 负责发送种类 6 与取样、接收 Echo 与种类 7。

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::bidir_wire::EchoRequest;
use crate::paths::{PROBE_WAIT, USED_WINDOW, WARMUP_INTERVAL};
use crate::waypoint::{self, Echo, EchoStatus, ProbeState, Verdict};

/// 序列键：（实际目的节点 B，有效途经点序列）。
pub type Key = (u32, Vec<u32>);

struct Sequence {
    probe: ProbeState,
    /// 开始预热时各途经点是否已确认支持双向；变化时重新预热。
    confirmed: Vec<bool>,
    /// 未结束轮次的 token 与关闭时刻，最旧的在前。
    open: Vec<(u64, Instant)>,
    next_at: Option<Instant>,
    /// 最近一次有路径使用该序列。
    used: Instant,
    /// 该序列被路径引用的最近时刻；超过 [`USED_WINDOW`] 未引用即丢弃。
    referenced: Instant,
}

/// 要发出的一个种类 6。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sent {
    pub destination: u32,
    pub waypoints: Vec<u32>,
    pub token: u64,
}

/// [`BidirProbes::echo`] 的结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EchoOutcome {
    /// 不属于任何序列、来源不符或状态不合规，丢弃并计数。
    Refused,
    /// 已记入轮次，尚未收齐。
    Taken,
    /// 这一轮已收齐，序列的判定可能变化。
    Closed,
}

/// 双向路径的逐序列探测状态。
#[derive(Default)]
pub struct BidirProbes {
    sequences: BTreeMap<Key, Sequence>,
    layout: Vec<Key>,
}

impl BidirProbes {
    /// 声明有路径需要这个序列：不存在则开始预热；已存在则刷新使用时间，
    /// 途经点的双向能力确认情况变化时重新预热（§17.2.6 第 7 条）。
    pub fn want(
        &mut self,
        destination: u32,
        waypoints: &[u32],
        confirmed: Vec<bool>,
        now: Instant,
    ) {
        debug_assert_eq!(waypoints.len(), confirmed.len());
        let key = (destination, waypoints.to_vec());
        match self.sequences.get_mut(&key) {
            Some(sequence) => {
                sequence.used = now;
                sequence.referenced = now;
                if sequence.confirmed != confirmed {
                    sequence.confirmed = confirmed;
                    sequence.probe.rewarm();
                    sequence.open.clear();
                    sequence.next_at = Some(now);
                }
            }
            None => {
                self.sequences.insert(
                    key,
                    Sequence {
                        probe: ProbeState::new(waypoints.to_vec()),
                        confirmed,
                        open: Vec::new(),
                        next_at: None,
                        used: now,
                        referenced: now,
                    },
                );
            }
        }
    }

    /// 序列当前的判定；没有这个序列时为 `None`。
    pub fn verdict(&self, destination: u32, waypoints: &[u32]) -> Option<Verdict> {
        self.sequences
            .get(&(destination, waypoints.to_vec()))
            .map(|sequence| sequence.probe.verdict())
    }

    pub fn len(&self) -> usize {
        self.sequences.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sequences.is_empty()
    }

    /// 关闭已满 3 秒的轮次，并丢弃长时间无人引用的序列。
    pub fn close_rounds(&mut self, now: Instant) {
        for sequence in self.sequences.values_mut() {
            while let Some(&(token, deadline)) = sequence.open.first() {
                if deadline > now {
                    break;
                }
                sequence.open.remove(0);
                sequence.probe.finish(token);
            }
        }
        self.sequences
            .retain(|_, sequence| now.saturating_duration_since(sequence.referenced) < USED_WINDOW);
    }

    /// 清空全部序列（路径配置整体替换）。
    pub fn clear(&mut self) {
        self.sequences.clear();
        self.layout.clear();
    }

    fn needed(sequence: &Sequence, now: Instant) -> bool {
        now.saturating_duration_since(sequence.used) < USED_WINDOW
            || matches!(sequence.probe.verdict(), Verdict::Held { .. })
    }

    /// 现在要发的 Probe：预热每秒一个，周期探测每 T 秒一个，各序列的相位在 T 内错开
    /// （第 i 个取 i × T / m 再加不超过 T / (2m) 的抖动）。`take` 以途经点序列申请发送额度，
    /// 与单向探测共用每途经点每秒 16 个的预算；申请失败的 Probe 顺延一秒。
    pub fn probes(
        &mut self,
        random: &mut dyn FnMut() -> u64,
        take: &mut dyn FnMut(&[u32]) -> bool,
        now: Instant,
    ) -> Vec<Sent> {
        let periodic: Vec<Key> = self
            .sequences
            .iter()
            .filter(|(_, sequence)| !sequence.probe.warming() && Self::needed(sequence, now))
            .map(|(key, _)| key.clone())
            .collect();
        let mut per_waypoint: BTreeMap<u32, u32> = BTreeMap::new();
        for (key, sequence) in &self.sequences {
            if sequence.probe.warming() || Self::needed(sequence, now) {
                for id in &key.1 {
                    *per_waypoint.entry(*id).or_default() += 1;
                }
            }
        }
        let busiest = per_waypoint.values().copied().max().unwrap_or(0);
        let interval = Duration::from_secs(u64::from(waypoint::probe_interval(busiest)));
        if periodic != self.layout {
            let m = periodic.len().max(1) as u32;
            let slot = interval / m;
            for (index, key) in periodic.iter().enumerate() {
                if let Some(sequence) = self.sequences.get_mut(key) {
                    let jitter_ms = (slot / 2).as_millis().max(1) as u64;
                    let jitter = Duration::from_millis(random() % jitter_ms);
                    sequence.next_at = Some(now + slot * index as u32 + jitter);
                }
            }
            self.layout = periodic;
        }
        let mut out = Vec::new();
        for (key, sequence) in &mut self.sequences {
            let warming = sequence.probe.warming();
            if !warming && !Self::needed(sequence, now) {
                continue;
            }
            if sequence.next_at.is_some_and(|at| at > now) {
                continue;
            }
            if !take(&key.1) {
                sequence.next_at = Some(now + WARMUP_INTERVAL);
                continue;
            }
            let token = random();
            let _ = sequence.probe.start(token);
            let probe = &sequence.probe;
            sequence.open.retain(|(open, _)| probe.is_open(*open));
            sequence.open.push((token, now + PROBE_WAIT));
            let step = if warming { WARMUP_INTERVAL } else { interval };
            sequence.next_at = Some(match sequence.next_at {
                Some(at) if at + step > now => at + step,
                _ => now + step,
            });
            out.push(Sent {
                destination: key.0,
                waypoints: key.1.clone(),
                token,
            });
        }
        out
    }

    /// 带双向标志的 Echo，外层来源为 `from`。最后一个途经点只会回显状态 0，
    /// 其他状态按不合规丢弃；收齐一轮的全部回显时立即关闭该轮。
    pub fn echo(&mut self, echo: &Echo, from: u32, local: u32) -> EchoOutcome {
        if echo.origin != local {
            return EchoOutcome::Refused;
        }
        for (key, sequence) in &mut self.sequences {
            if key.0 != echo.destination || !key.1.contains(&from) {
                continue;
            }
            if key.1.last() == Some(&from) && echo.status != EchoStatus::Forwarded {
                return EchoOutcome::Refused;
            }
            if !sequence.probe.echo(echo, from) {
                continue;
            }
            if sequence.probe.answered_all(echo.token) {
                sequence.open.retain(|(token, _)| *token != echo.token);
                sequence.probe.finish(echo.token);
                return EchoOutcome::Closed;
            }
            return EchoOutcome::Taken;
        }
        EchoOutcome::Refused
    }
}

/// 一个等待回复的网关取样。
struct Sample {
    waypoint: u32,
    destination: u32,
    registration: u64,
    gateway: IpAddr,
    request: EchoRequest,
    deadline: Instant,
    matched: bool,
}

/// 取样的状态。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SampleState {
    Waiting,
    /// 收到与本次取样完全匹配的回复。
    Matched,
    /// 超时、被取消或不存在：该跳缺测。
    Missed,
}

/// 同时等待的取样上限（一个来源的 96 次突发再加三秒补充）。
const MAX_SAMPLES: usize = 384;

/// 发起端的网关取样表：W、登记、B 的同族地址、标识、序号和随机载荷都须匹配。
#[derive(Default)]
pub struct BidirSamples {
    pending: BTreeMap<u64, Sample>,
    next: u64,
}

impl BidirSamples {
    /// 登记一个已发出的取样，返回取样编号；表满时返回 `None`。
    pub fn start(
        &mut self,
        waypoint: u32,
        destination: u32,
        registration: u64,
        request: EchoRequest,
        now: Instant,
    ) -> Option<u64> {
        self.reap(now);
        if self.pending.len() >= MAX_SAMPLES {
            return None;
        }
        self.next += 1;
        self.pending.insert(
            self.next,
            Sample {
                waypoint,
                destination,
                registration,
                gateway: request.destination,
                request,
                deadline: now + PROBE_WAIT,
                matched: false,
            },
        );
        Some(self.next)
    }

    /// 取样编号当前的状态。
    pub fn state(&self, id: u64, now: Instant) -> SampleState {
        match self.pending.get(&id) {
            Some(sample) if sample.matched => SampleState::Matched,
            Some(sample) if now < sample.deadline => SampleState::Waiting,
            _ => SampleState::Missed,
        }
    }

    /// 放弃取样（路径变化或调用方不再等待）。
    pub fn cancel(&mut self, id: u64) {
        self.pending.remove(&id);
    }

    pub fn clear(&mut self) {
        self.pending.clear();
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// 回收超时的取样；已匹配的保留到被读取前的 3 秒窗口结束。
    pub fn reap(&mut self, now: Instant) {
        self.pending
            .retain(|_, sample| now < sample.deadline + PROBE_WAIT);
    }

    /// 一份种类 7 带回的 IP 包是否是某个取样的有效回复。首次有效回复后消费，
    /// 迟到、重复或任何字段不符的包返回 `false`（调用方按普通回程处理）。
    pub fn reply(
        &mut self,
        waypoint: u32,
        destination: u32,
        registration: u64,
        ip: &[u8],
        now: Instant,
    ) -> bool {
        let Some(reply) = parse_reply(ip) else {
            return false;
        };
        let found = self.pending.values_mut().find(|sample| {
            !sample.matched
                && now < sample.deadline
                && sample.waypoint == waypoint
                && sample.destination == destination
                && sample.registration == registration
                && sample.gateway == reply.source
                && sample.request.source == reply.destination
                && sample.request.ident == reply.ident
                && sample.request.seq == reply.seq
                && sample.request.payload == reply.payload
        });
        match found {
            Some(sample) => {
                sample.matched = true;
                true
            }
            None => false,
        }
    }
}

struct Reply {
    source: IpAddr,
    destination: IpAddr,
    ident: u16,
    seq: u16,
    payload: [u8; 8],
}

/// 解析 Echo Reply：IPv4 类型 0、IPv6 类型 129，载荷恰为 8 字节。
fn parse_reply(ip: &[u8]) -> Option<Reply> {
    use crate::waypoint::nat::packet::{self, Proto};
    let parsed = packet::parse(ip).ok()?;
    if parsed.flow.proto != Proto::Echo || !parsed.echo_reply {
        return None;
    }
    let (seq, payload) = packet::echo_fields(ip, &parsed)?;
    Some(Reply {
        source: parsed.flow.src,
        destination: parsed.flow.dst,
        ident: parsed.flow.src_port,
        seq,
        payload: payload.try_into().ok()?,
    })
}

/// 一个网络实例的发起端诊断状态。
#[derive(Default)]
pub struct Diagnostics {
    pub probes: BidirProbes,
    pub samples: BidirSamples,
}

#[cfg(test)]
mod tests;
