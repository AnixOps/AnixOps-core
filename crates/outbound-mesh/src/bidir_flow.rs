//! 发起端的双向流表与回程引用解析，见协议 §17.2.9「连接表与超时」「地址转换与回程」。
//!
//! 只做有界状态与校验，不持有会话、登记或收发：每条流按正向五元组记录所属途经点、
//! 登记范围和 TCP / UDP / ICMP Echo 的超时。全进程 4096 项、同一途经点 256 项；表满
//! 时拒绝新流，已有项不驱逐。

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use crate::waypoint::nat::packet::{Flow, Parsed, Proto, TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN};

/// 全进程的流表项上限。
pub const MAX_FLOWS: usize = 4096;
/// 同一途经点的流表项上限。
pub const MAX_PER_WAYPOINT: usize = 256;

/// TCP 建连：最后一个有效握手包后 60 秒。
pub const TCP_SETUP: Duration = Duration::from_secs(60);
/// TCP 已建立：空闲 2 小时。
pub const TCP_ESTABLISHED: Duration = Duration::from_secs(2 * 60 * 60);
/// TCP 关闭：任一方向有效 FIN 或 RST 后最多保留 120 秒。
pub const TCP_CLOSING: Duration = Duration::from_secs(120);
/// UDP：空闲 60 秒。
pub const UDP_IDLE: Duration = Duration::from_secs(60);
/// ICMP Echo：空闲 30 秒。
pub const ECHO_IDLE: Duration = Duration::from_secs(30);

#[cfg_attr(test, allow(dead_code))]
static PROCESS_FLOWS: LazyLock<Arc<AtomicUsize>> = LazyLock::new(Arc::default);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// 已见正向 SYN；`synack` 表示已见 B 的 SYN-ACK。
    Setup {
        synack: bool,
    },
    Established,
    Closing,
}

struct Entry {
    waypoint: u32,
    scope: u64,
    registration: u64,
    remaining: usize,
    phase: Phase,
    deadline: Instant,
    /// 已收到至少一个有效回包，即转换已被确认。
    confirmed: bool,
    /// 末端以容量错误拒绝了这条尚未确认的流。
    refused: bool,
    /// 目的暂不可用而冻结：包与回包一律丢弃，计时照常走，映射按原定超时回收。
    frozen: bool,
}

/// 一条流所属的途经点与登记范围。`remaining` 是第一段剩余途经点数。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub waypoint: u32,
    pub scope: u64,
    pub registration: u64,
    pub remaining: usize,
}

/// 正向包的受理结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forward {
    Allowed,
    /// 新流因本地额度、途经点额度或容量保持被拒绝，不得改走默认路径。
    Capacity,
    /// 不是新建流的首包，也没有已有关联：W 同样不会为它建立映射。
    Unknown,
    /// 这条流已被末端以容量错误拒绝。
    Refused,
    /// 这条流因目的暂不可用而冻结：丢弃，不改走默认路径（§17.2.9 回落段）。
    Frozen,
}

fn lifetime(proto: Proto) -> Duration {
    match proto {
        Proto::Tcp => TCP_SETUP,
        Proto::Udp => UDP_IDLE,
        Proto::Echo => ECHO_IDLE,
    }
}

/// 回包的流标识对应的正向流。Echo 的标识符保持在源端口，目的端口恒为 0。
pub fn reverse(flow: &Flow) -> Flow {
    match flow.proto {
        Proto::Echo => Flow {
            src: flow.dst,
            dst: flow.src,
            ..*flow
        },
        _ => Flow {
            src: flow.dst,
            dst: flow.src,
            proto: flow.proto,
            src_port: flow.dst_port,
            dst_port: flow.src_port,
        },
    }
}

/// 只有 TCP SYN（无 ACK、FIN、RST）、UDP 数据报和 ICMP Echo Request 可以新建流。
fn starts_flow(parsed: &Parsed) -> bool {
    match parsed.flow.proto {
        Proto::Tcp => parsed.tcp_flags & (TCP_SYN | TCP_ACK | TCP_FIN | TCP_RST) == TCP_SYN,
        Proto::Udp => true,
        Proto::Echo => !parsed.echo_reply,
    }
}

impl Entry {
    fn close(&mut self, now: Instant) {
        self.phase = Phase::Closing;
        self.deadline = self.deadline.min(now + TCP_CLOSING);
    }

    fn forward(&mut self, parsed: &Parsed, now: Instant) {
        match parsed.flow.proto {
            Proto::Udp => self.deadline = now + UDP_IDLE,
            Proto::Echo => self.deadline = now + ECHO_IDLE,
            Proto::Tcp => {
                let flags = parsed.tcp_flags;
                match self.phase {
                    Phase::Closing => {}
                    _ if flags & (TCP_FIN | TCP_RST) != 0 => self.close(now),
                    Phase::Setup { synack: false } if flags & (TCP_SYN | TCP_ACK) == TCP_SYN => {
                        self.deadline = now + TCP_SETUP;
                    }
                    Phase::Setup { synack: true } if flags & (TCP_SYN | TCP_ACK) == TCP_ACK => {
                        self.phase = Phase::Established;
                        self.deadline = now + TCP_ESTABLISHED;
                    }
                    Phase::Setup { .. } => {}
                    Phase::Established => self.deadline = now + TCP_ESTABLISHED,
                }
            }
        }
    }

    /// 回包是否与当前阶段相容；相容时推进状态并刷新计时。
    fn returned(&mut self, parsed: &Parsed, now: Instant) -> bool {
        match parsed.flow.proto {
            Proto::Udp => self.deadline = now + UDP_IDLE,
            Proto::Echo => self.deadline = now + ECHO_IDLE,
            Proto::Tcp => {
                let flags = parsed.tcp_flags;
                let closing = flags & (TCP_FIN | TCP_RST) != 0;
                match self.phase {
                    Phase::Closing => {}
                    _ if closing => self.close(now),
                    Phase::Setup { .. } if flags & (TCP_SYN | TCP_ACK) == TCP_SYN | TCP_ACK => {
                        self.phase = Phase::Setup { synack: true };
                        self.deadline = now + TCP_SETUP;
                    }
                    // 握手完成前，B 只会发 SYN-ACK 或 RST。
                    Phase::Setup { synack: false } => return false,
                    Phase::Setup { synack: true } => {}
                    Phase::Established => self.deadline = now + TCP_ESTABLISHED,
                }
            }
        }
        true
    }

    fn matches(&self, binding: &Binding, now: Instant) -> bool {
        now < self.deadline
            && self.waypoint == binding.waypoint
            && self.scope == binding.scope
            && self.registration == binding.registration
    }
}

/// 一个网络实例的发起端流表。
pub struct FlowTable {
    pool: Arc<AtomicUsize>,
    flows: HashMap<Flow, Entry>,
    per_waypoint: BTreeMap<u32, usize>,
}

impl Default for FlowTable {
    /// 生产构建共享全进程份额；测试构建每个表独立，避免并行测试互相占满份额。
    fn default() -> Self {
        if cfg!(test) {
            Self::with_pool(Arc::default())
        } else {
            Self::with_pool(Arc::clone(&PROCESS_FLOWS))
        }
    }
}

impl FlowTable {
    /// 与同进程的其他流表共享全进程份额。
    pub fn new() -> Self {
        Self::default()
    }

    fn with_pool(pool: Arc<AtomicUsize>) -> Self {
        Self {
            pool,
            flows: HashMap::new(),
            per_waypoint: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    /// 某个途经点当前占用的项数。
    pub fn count(&self, waypoint: u32) -> usize {
        self.per_waypoint.get(&waypoint).copied().unwrap_or(0)
    }

    fn at_limit(&self, waypoint: u32) -> bool {
        self.count(waypoint) >= MAX_PER_WAYPOINT || self.pool.load(Ordering::Relaxed) >= MAX_FLOWS
    }

    /// 为新流占位：先回收超时项，两级额度任一已满即失败。
    fn reserve(&mut self, waypoint: u32, now: Instant) -> bool {
        if self.at_limit(waypoint) {
            self.expire(now);
        }
        if self.count(waypoint) >= MAX_PER_WAYPOINT {
            return false;
        }
        let taken = self
            .pool
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                (used < MAX_FLOWS).then_some(used + 1)
            })
            .is_ok();
        if taken {
            *self.per_waypoint.entry(waypoint).or_default() += 1;
        }
        taken
    }

    fn remove(&mut self, flow: &Flow) {
        let Some(entry) = self.flows.remove(flow) else {
            return;
        };
        self.pool.fetch_sub(1, Ordering::Relaxed);
        if let Some(count) = self.per_waypoint.get_mut(&entry.waypoint) {
            *count -= 1;
            if *count == 0 {
                self.per_waypoint.remove(&entry.waypoint);
            }
        }
    }

    fn remove_where(&mut self, remove: impl Fn(&Entry) -> bool) {
        let keys: Vec<Flow> = self
            .flows
            .iter()
            .filter(|(_, entry)| remove(entry))
            .map(|(flow, _)| *flow)
            .collect();
        for flow in keys {
            self.remove(&flow);
        }
    }

    /// 受理一个正向包（A 发往 B）。`allow_new` 为假时（例如末端报告容量不足后的保持
    /// 期）只放行已有流。
    pub fn forward(
        &mut self,
        parsed: &Parsed,
        binding: Binding,
        allow_new: bool,
        now: Instant,
    ) -> Forward {
        let flow = parsed.flow;
        let stale = self
            .flows
            .get(&flow)
            .is_some_and(|entry| !entry.matches(&binding, now));
        if stale {
            self.remove(&flow);
        }
        if let Some(entry) = self.flows.get_mut(&flow) {
            if entry.refused {
                return Forward::Refused;
            }
            if entry.frozen {
                return Forward::Frozen;
            }
            entry.forward(parsed, now);
            return Forward::Allowed;
        }
        if !starts_flow(parsed) {
            return Forward::Unknown;
        }
        if !allow_new || !self.reserve(binding.waypoint, now) {
            return Forward::Capacity;
        }
        let phase = Phase::Setup { synack: false };
        self.flows.insert(
            flow,
            Entry {
                waypoint: binding.waypoint,
                scope: binding.scope,
                registration: binding.registration,
                remaining: binding.remaining,
                phase,
                deadline: now + lifetime(flow.proto),
                confirmed: false,
                refused: false,
                frozen: false,
            },
        );
        Forward::Allowed
    }

    /// 受理一个已还原的回包（W 发给 A，种类 7）。返回该流第一段的剩余途经点数。
    /// 回包须匹配本地发出的正向流、同一途经点、登记和登记范围，Echo 须是 Reply，
    /// TCP 须与握手阶段相容。通过后该流视为已确认并刷新空闲计时。
    pub fn returned(&mut self, parsed: &Parsed, binding: &Binding, now: Instant) -> Option<usize> {
        if parsed.flow.proto == Proto::Echo && !parsed.echo_reply {
            return None;
        }
        let entry = self.flows.get_mut(&reverse(&parsed.flow))?;
        if entry.refused
            || entry.frozen
            || !entry.matches(binding, now)
            || !entry.returned(parsed, now)
        {
            return None;
        }
        entry.confirmed = true;
        Some(entry.remaining)
    }

    /// 回程 ICMP 错误引用的原始流是否有关联。不改变状态、不刷新计时，也不创建流。
    pub fn quoted(&self, flow: &Flow, binding: &Binding, now: Instant) -> Option<usize> {
        let entry = self.flows.get(flow)?;
        (!entry.refused && !entry.frozen && entry.matches(binding, now)).then_some(entry.remaining)
    }

    /// 末端以容量错误拒绝一条流：只标记尚未确认的流，已确认的流不受影响。
    pub fn refuse(&mut self, flow: &Flow, binding: &Binding, now: Instant) -> bool {
        match self.flows.get_mut(flow) {
            Some(entry) if !entry.confirmed && entry.matches(binding, now) => {
                entry.refused = true;
                true
            }
            _ => false,
        }
    }

    /// 这条正向流是否仍有未超时的流表项；已超时但尚未回收的项不算。
    pub fn has(&self, flow: &Flow, now: Instant) -> bool {
        self.flows
            .get(flow)
            .is_some_and(|entry| now < entry.deadline)
    }

    /// 回收超时项。
    pub fn expire(&mut self, now: Instant) {
        self.remove_where(|entry| now >= entry.deadline);
    }

    /// 登记范围被撤销、过期或目的变化：旧流随之失效，不移交新登记。
    pub fn retire_scope(&mut self, scope: u64) {
        self.remove_where(|entry| entry.scope == scope);
    }

    /// 目的暂不可用：冻结这一登记范围的全部流。冻结流不再转发也不接收回包，计时
    /// 不刷新，映射按原定超时回收；登记与流表项保留。
    pub fn freeze_scope(&mut self, scope: u64) {
        for entry in self.flows.values_mut().filter(|entry| entry.scope == scope) {
            entry.frozen = true;
        }
    }

    /// 回切后恢复冻结的流：先回收超时项，其余恢复；登记已变化的项早在
    /// [`Self::retire_scope`] 中清除，不会被恢复。
    pub fn thaw_scope(&mut self, scope: u64, now: Instant) {
        self.expire(now);
        for entry in self.flows.values_mut().filter(|entry| entry.scope == scope) {
            entry.frozen = false;
        }
    }

    /// 仍有未超时流的登记范围。
    pub fn live_scopes(&self, now: Instant) -> BTreeSet<u64> {
        self.flows
            .values()
            .filter(|entry| now < entry.deadline)
            .map(|entry| entry.scope)
            .collect()
    }

    pub fn clear(&mut self) {
        self.remove_where(|_| true);
    }
}

/// 以默认选路发出首包的流：同一条流后续的包不因登记完成而改用转换（§17.2.9
/// 回落段「A 对每个流固定首包选定的模式」）。
///
/// 键为正向五元组，计时与 [`FlowTable`] 同类：UDP 空闲 60 秒、Echo 30 秒、TCP 建连
/// 60 秒、已建立 2 小时、关闭 120 秒；表满（[`MAX_PINNED`]）时不再固定新流，已有项
/// 不驱逐。
#[derive(Default)]
pub struct DefaultPins {
    flows: HashMap<Flow, Pin>,
}

#[derive(Clone, Copy)]
struct Pin {
    deadline: Instant,
    closing: bool,
}

/// 固定为默认选路的流数上限。
pub const MAX_PINNED: usize = MAX_FLOWS;

impl DefaultPins {
    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    fn lifetime(parsed: &Parsed) -> (Duration, bool) {
        match parsed.flow.proto {
            Proto::Udp => (UDP_IDLE, false),
            Proto::Echo => (ECHO_IDLE, false),
            Proto::Tcp => {
                let flags = parsed.tcp_flags;
                if flags & (TCP_FIN | TCP_RST) != 0 {
                    (TCP_CLOSING, true)
                } else if flags & (TCP_SYN | TCP_ACK) == TCP_SYN {
                    (TCP_SETUP, false)
                } else {
                    (TCP_ESTABLISHED, false)
                }
            }
        }
    }

    /// 这条流是否已固定为默认选路；是则刷新计时。
    pub fn touch(&mut self, parsed: &Parsed, now: Instant) -> bool {
        let Some(pin) = self.flows.get_mut(&parsed.flow) else {
            return false;
        };
        if now >= pin.deadline {
            self.flows.remove(&parsed.flow);
            return false;
        }
        let (lifetime, closing) = Self::lifetime(parsed);
        if closing && !pin.closing {
            pin.closing = true;
            pin.deadline = pin.deadline.min(now + lifetime);
        } else if !pin.closing {
            pin.deadline = now + lifetime;
        }
        true
    }

    /// 固定这条流；表满时返回假，流不被固定。
    pub fn pin(&mut self, parsed: &Parsed, now: Instant) -> bool {
        if self.flows.len() >= MAX_PINNED && !self.flows.contains_key(&parsed.flow) {
            return false;
        }
        let (lifetime, closing) = Self::lifetime(parsed);
        self.flows.insert(
            parsed.flow,
            Pin {
                deadline: now + lifetime,
                closing,
            },
        );
        true
    }

    pub fn expire(&mut self, now: Instant) {
        self.flows.retain(|_, pin| now < pin.deadline);
    }

    pub fn clear(&mut self) {
        self.flows.clear();
    }
}

impl Drop for FlowTable {
    fn drop(&mut self) {
        self.pool.fetch_sub(self.flows.len(), Ordering::Relaxed);
    }
}

fn be16(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}

/// 引用的原包头：IPv4 首部加至少 8 字节传输头，或 IPv6 固定首部加 8 字节。
/// 只认 TCP、UDP 与 Echo Request；其余、分片与扩展首部均不关联。
fn quoted_inner(inner: &[u8]) -> Option<Flow> {
    let (src, dst, protocol, l4): (IpAddr, IpAddr, u8, usize) = match inner.first()? >> 4 {
        4 => {
            let header = usize::from(inner[0] & 15) * 4;
            if header < 20 || inner.len() < header + 8 || be16(inner, 6) & 0x3fff != 0 {
                return None;
            }
            let src = Ipv4Addr::new(inner[12], inner[13], inner[14], inner[15]);
            let dst = Ipv4Addr::new(inner[16], inner[17], inner[18], inner[19]);
            (src.into(), dst.into(), inner[9], header)
        }
        6 => {
            if inner.len() < 48 {
                return None;
            }
            let address = |at: usize| {
                let mut octets = [0; 16];
                octets.copy_from_slice(&inner[at..at + 16]);
                IpAddr::from(Ipv6Addr::from(octets))
            };
            (address(8), address(24), inner[6], 40)
        }
        _ => return None,
    };
    let v6 = src.is_ipv6();
    let body = &inner[l4..];
    let (proto, src_port, dst_port) = match protocol {
        6 => (Proto::Tcp, be16(body, 0), be16(body, 2)),
        17 => (Proto::Udp, be16(body, 0), be16(body, 2)),
        1 if !v6 && body[0] == 8 => (Proto::Echo, be16(body, 4), 0),
        58 if v6 && body[0] == 128 => (Proto::Echo, be16(body, 4), 0),
        _ => return None,
    };
    Some(Flow {
        src,
        dst,
        proto,
        src_port,
        dst_port,
    })
}

/// 回程 ICMP 错误（目的不可达、超时、参数错误；IPv6 另含 Packet Too Big）引用的原始
/// 流，以及错误本身的目的地址。不是这类错误、分片或引用不足时返回 `None`。校验和
/// 由生成错误的末端保证，这里只做结构检查。
pub fn quoted_flow(packet: &[u8]) -> Option<(IpAddr, Flow)> {
    match packet.first()? >> 4 {
        4 => {
            let header = usize::from(packet[0] & 15) * 4;
            if header < 20
                || packet.len() < header + 8 + 20
                || usize::from(be16(packet, 2)) != packet.len()
                || be16(packet, 6) & 0x3fff != 0
                || packet[9] != 1
                || !matches!(packet[header], 3 | 11 | 12)
            {
                return None;
            }
            let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            Some((dst.into(), quoted_inner(&packet[header + 8..])?))
        }
        6 => {
            if packet.len() < 40 + 8 + 40 + 8
                || 40 + usize::from(be16(packet, 4)) != packet.len()
                || packet[6] != 58
                || !matches!(packet[40], 1..=4)
            {
                return None;
            }
            let mut octets = [0; 16];
            octets.copy_from_slice(&packet[24..40]);
            let dst = IpAddr::from(Ipv6Addr::from(octets));
            Some((dst, quoted_inner(&packet[48..])?))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests;
