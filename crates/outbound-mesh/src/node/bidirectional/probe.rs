//! 双向路径的种类 6 Probe 与带双向标志的 Echo，见协议 §17.2.9「封装与探测」与 §17.2.6。
//!
//! 途经点：核对与种类 5 相同的条件后向 A 回一个 Echo，再把 Probe 转给下一个已确认
//! 支持双向的途经点。发起端：按序列调度预热与周期 Probe（[`crate::bidir_probe`]），
//! 只接受匹配的、带双向标志的 Echo。种类 6 不分配映射，也不能证明 B 之后的主机可达。

use ring::rand::SecureRandom;

use super::*;
use crate::bidir_probe::EchoOutcome;
use crate::paths::Facts;
use crate::waypoint::{Echo, EchoStatus, Verdict};

impl Node {
    /// 把双向路径的（B，有效途经点序列）登记为需要探测：新序列开始预热，已有序列刷新
    /// 使用时间，途经点的双向能力确认情况变化时重新预热。由选路在判定路径时调用。
    pub fn want_bidirectional_probe(&mut self, destination: u32, waypoints: &[u32], now: Instant) {
        let facts = facts!(self);
        for id in waypoints {
            self.paths.want_capability(*id, *id, &facts);
        }
        let confirmed = waypoints
            .iter()
            .map(|id| self.confirmed_bidirectional(*id))
            .collect();
        self.bidir_diag
            .probes
            .want(destination, waypoints, confirmed, now);
    }

    /// 序列的探测判定；没有被 [`Node::want_bidirectional_probe`] 登记过时为 `None`。
    pub fn bidirectional_verdict(&self, destination: u32, waypoints: &[u32]) -> Option<Verdict> {
        self.bidir_diag.probes.verdict(destination, waypoints)
    }

    /// 类型 40 种类 6，外层已解密、`header.to` 是本节点。
    pub(in crate::node) fn bidirectional_probe(
        &mut self,
        header: &NodeHeader,
        payload: &[u8],
        now: Instant,
    ) {
        let Some(probe) = bidir_wire::decode_probe(payload) else {
            return self.bidirectional_drop(Reason::Malformed);
        };
        let local = self.local.id;
        if !self.bidirectional_serving() {
            return self.bidirectional_drop(Reason::Disabled);
        }
        if probe.origin == local || probe.destination == local || probe.remaining.contains(&local)
        {
            return self.bidirectional_drop(Reason::Malformed);
        }
        let from = header.from;
        // 首段来自 A，其后各段来自已确认支持双向的途经点。
        if from != probe.origin && !self.confirmed_bidirectional(from) {
            let facts = facts!(self);
            self.paths.want_capability(from, from, &facts);
            return self.bidirectional_drop(Reason::Origin);
        }
        if header.forward_counter > MAX_FORWARD_COUNTER {
            return self.bidirectional_drop(Reason::Route);
        }
        let next = probe.remaining.first().copied();
        let status = match next {
            None => EchoStatus::Forwarded,
            Some(next) => {
                let reachable = facts!(self).reachable(next);
                if !reachable || self.next_hop_conn(next, false).is_none() {
                    EchoStatus::Unreachable
                } else if self.confirmed_bidirectional(next) {
                    EchoStatus::Forwarded
                } else if self.paths.capability(next) == Capability::Pending {
                    let facts = facts!(self);
                    self.paths.want_capability(next, from, &facts);
                    EchoStatus::Pending
                } else {
                    EchoStatus::NotEncapsulable
                }
            }
        };
        // 回显只发给能收类型 40 的 A，其余先发起查询；超限时该 Probe 也不再转发。
        let mut forward = status == EchoStatus::Forwarded;
        if self.paths.capability(probe.origin).understands_type_40() {
            if self.paths.allow_echo(probe.origin, from, now) {
                let echo = Echo {
                    origin: probe.origin,
                    destination: probe.destination,
                    waypoint: local,
                    token: probe.token,
                    status,
                };
                let payload = bidir_wire::encode_echo(&echo);
                self.originate(probe.origin, packet_type::WAYPOINT, &payload, now);
            } else {
                forward = false;
            }
        } else {
            let facts = facts!(self);
            self.paths.want_capability(probe.origin, from, &facts);
        }
        let (Some(next), true) = (next, forward) else {
            return;
        };
        self.paths
            .note_forwarded(&[probe.origin, from, next], now);
        let (_, rest) = probe.remaining.split_first().expect("next 非空");
        let counter = header.forward_counter + 1;
        self.send_waypoint(
            waypoint::Next {
                to: next,
                forward_counter: counter,
                latency_first: header.has(flags::LATENCY_FIRST)
                    && counter <= LATENCY_FIRST_MAX_COUNTER,
                payload: bidir_wire::encode_probe(
                    probe.origin,
                    probe.destination,
                    rest,
                    probe.token,
                ),
            },
            now,
        );
    }

    /// 发起端：带双向标志的 Echo，`from` 是外层来源。不匹配当前双向探测的一律丢弃并计数。
    pub(in crate::node) fn bidirectional_echo(&mut self, from: u32, payload: &[u8], _now: Instant) {
        let accepted = bidir_wire::decode_echo(payload).is_some_and(|echo| {
            self.bidir_diag.probes.echo(&echo, from, self.local.id) != EchoOutcome::Refused
        });
        if !accepted {
            self.paths.count_dropped();
        }
    }

    /// 每秒一次：关闭到期的轮次，按预热与周期发出种类 6。
    pub(in crate::node) fn bidirectional_round(&mut self, rng: &dyn SecureRandom, now: Instant) {
        self.bidir_diag.probes.close_rounds(now);
        self.bidir_diag.samples.reap(now);
        if self.bidir_diag.probes.is_empty() {
            return;
        }
        let mut random = || {
            let mut bytes = [0u8; 8];
            // 抽取失败只会让 token 变弱为零，回显仍须来自该序列的途经点。
            let _ = rng.fill(&mut bytes);
            u64::from_le_bytes(bytes)
        };
        let paths = &mut self.paths;
        let sent = self.bidir_diag.probes.probes(
            &mut random,
            &mut |waypoints| paths.take_probe_budget(waypoints, now),
            now,
        );
        let local = self.local.id;
        for probe in sent {
            let payload = bidir_wire::encode_probe(
                local,
                probe.destination,
                &probe.waypoints[1..],
                probe.token,
            );
            self.originate(probe.waypoints[0], packet_type::WAYPOINT, &payload, now);
        }
    }
}
