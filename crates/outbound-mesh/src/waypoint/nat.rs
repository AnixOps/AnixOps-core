//! 末端途经点的源地址转换与连接表，见协议 §17.2.9「地址转换与回程」「连接表与超时」。
//!
//! 表只在内存中，与租约放在同一把锁内：[`translate_forward`] 与 [`translate_return`]
//! 在每次转换前复核登记，登记撤销、过期或失去授权时（见 `WaypointAuthority::sync_nat`）
//! 同步清除其映射并留下只丢包的退役记录。
//! 去程与回程由 `node::bidirectional` 调用（种类 5、7、8 的线格式见 `bidir_wire`）。
//! 能力位 4 由 `Node::capabilities` 按配置声明；对端缺少该位时双向路径显示
//! `fallback`（`bidirectional_unsupported`），不会静默按单向生效。

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use super::leases::Leases;
use super::registration::Target;

pub mod icmp;
pub mod packet;

#[cfg(test)]
pub(crate) mod testkit;

use crate::bidir_wire::EchoRequest;
use packet::{Flow, Parsed, Proto, Unsupported, TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN};

/// 全进程映射与退役记录合计上限。
pub const MAX_ENTRIES: usize = 4096;
/// 每个（网络，认证成员）的活动映射上限。
pub const MAX_PER_MEMBER: usize = 256;
const TCP_SETUP: Duration = Duration::from_secs(60);
const TCP_ESTABLISHED: Duration = Duration::from_secs(2 * 60 * 60);
const TCP_CLOSING: Duration = Duration::from_secs(120);
const UDP_IDLE: Duration = Duration::from_secs(60);
const ECHO_IDLE: Duration = Duration::from_secs(30);
/// 网关取样的诊断映射的等待期（协议 §17.2.9「网关取样」）。
const SAMPLE_WAIT: Duration = Duration::from_secs(3);
/// 退役记录的最短保护时间。
const RETIRE_PROTECTION: Duration = Duration::from_secs(120);
const PORT_MIN: u16 = 49152;
/// 新连接分配每秒 16 次，突发 32 次。
const NEW_FLOW_INTERVAL: Duration = Duration::from_micros(62_500);
const NEW_FLOW_BURST: u32 = 32;

/// 报文被丢弃的原因。`Capacity` 与 `RateLimited` 都按 `bidirectional_capacity` 报告。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reject {
    Unsupported(Unsupported),
    /// 登记不存在、已过期、不属于该成员或目的不符。
    NotAuthorized,
    /// 源地址不属于发起成员，或目的不在登记的目标内。
    OutOfScope,
    /// 地址族与转换地址不一致。
    Family,
    /// 非新流首包且没有映射。
    NoMapping,
    /// 命中退役记录，旧应答按原样丢弃。
    Retired,
    /// 回包的组网发送方不是登记的目的节点。
    WrongSender,
    /// 表、单成员份额或端口空间耗尽。
    Capacity,
    RateLimited,
    /// 网关取样的诊断映射：重复的去程，或回显的序号、载荷不符、是 ICMP 错误。
    /// 只计数，不报告，也不交给本机。
    Sample,
    /// 回包超过种类 7 的长度上限；携带发起节点，供限速与超限反馈使用。
    TooBig(u32),
}

/// 进程内共享的表项计数，使多个网络合计受 [`MAX_ENTRIES`] 约束。
#[derive(Clone, Default)]
pub struct Budget(Arc<AtomicUsize>);

static PROCESS_BUDGET: LazyLock<Budget> = LazyLock::new(Budget::default);

impl Budget {
    fn reserve(&self) -> bool {
        self.0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                (used < MAX_ENTRIES).then_some(used + 1)
            })
            .is_ok()
    }

    fn release(&self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// 一条映射所属的登记，由已核实的租约给出。
#[derive(Clone, Copy, Debug)]
pub(crate) struct Origin {
    /// 发起方的节点编号，回程种类 7 发往它。
    pub initiator: u32,
    pub registration: u64,
    pub member: [u8; 32],
    pub peer: [u8; 32],
}

/// 回包还原后交给发起方的关联。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Returned {
    pub initiator: u32,
    pub registration: u64,
    pub member: [u8; 32],
}

// 协议、转换地址、转换端口或标识符、远端地址、远端端口（Echo 为 0）。
type ReverseKey = (Proto, IpAddr, u16, IpAddr, u16);

#[derive(Clone, Copy, Eq, PartialEq)]
enum State {
    Setup { synack: bool },
    Established,
    Closing,
    Datagram,
}

struct Mapping {
    origin: Origin,
    flow: Flow,
    port: u16,
    reverse: ReverseKey,
    state: State,
    expires_at: Instant,
    /// 网关取样的诊断映射：只接受序号与随机载荷都匹配的首个 Echo Reply，随后消费。
    sample: Option<(u16, [u8; 8])>,
}

/// 转换表。表项只增减于本结构，`Drop` 时归还全部份额。
pub struct NatTable {
    budget: Budget,
    mappings: BTreeMap<u64, Mapping>,
    forward: BTreeMap<(u64, Flow), u64>,
    reverse: BTreeMap<ReverseKey, u64>,
    deadlines: BTreeSet<(Instant, u64)>,
    used_ports: BTreeSet<(bool, Proto, u16)>,
    per_member: BTreeMap<[u8; 32], usize>,
    retired: BTreeMap<ReverseKey, Instant>,
    retired_deadlines: BTreeSet<(Instant, ReverseKey)>,
    buckets: BTreeMap<[u8; 32], Instant>,
    reserved: BTreeSet<(Proto, u16)>,
    next_id: u64,
    cursor: [u16; 6],
}

impl Default for NatTable {
    fn default() -> Self {
        Self::with_budget(PROCESS_BUDGET.clone())
    }
}

impl Drop for NatTable {
    fn drop(&mut self) {
        for _ in 0..self.mappings.len() + self.retired.len() {
            self.budget.release();
        }
    }
}

fn idle(proto: Proto) -> Duration {
    match proto {
        Proto::Tcp => TCP_SETUP,
        Proto::Udp => UDP_IDLE,
        Proto::Echo => ECHO_IDLE,
    }
}

fn slot(v6: bool, proto: Proto) -> usize {
    usize::from(v6) * 3
        + match proto {
            Proto::Tcp => 0,
            Proto::Udp => 1,
            Proto::Echo => 2,
        }
}

impl NatTable {
    pub fn with_budget(budget: Budget) -> Self {
        Self {
            budget,
            mappings: BTreeMap::new(),
            forward: BTreeMap::new(),
            reverse: BTreeMap::new(),
            deadlines: BTreeSet::new(),
            used_ports: BTreeSet::new(),
            per_member: BTreeMap::new(),
            retired: BTreeMap::new(),
            retired_deadlines: BTreeSet::new(),
            buckets: BTreeMap::new(),
            reserved: BTreeSet::new(),
            next_id: 0,
            cursor: [PORT_MIN; 6],
        }
    }

    /// 本机已占用的端口或标识符，转换时一律排除。
    pub fn set_reserved(&mut self, ports: BTreeSet<(Proto, u16)>) {
        self.reserved = ports;
    }

    /// 活动映射数。
    pub fn len(&self) -> usize {
        self.mappings.len()
    }

    pub fn is_empty(&self) -> bool {
        self.mappings.is_empty()
    }

    /// 只丢包的退役记录数。
    pub fn retired_len(&self) -> usize {
        self.retired.len()
    }

    /// 回收超时映射和已过保护期的退役记录。
    pub fn expire(&mut self, now: Instant) {
        while let Some(&(at, id)) = self.deadlines.first() {
            if now < at {
                break;
            }
            self.retire(id, now);
        }
        while let Some(&(until, key)) = self.retired_deadlines.first() {
            if now < until {
                break;
            }
            self.retired_deadlines.remove(&(until, key));
            self.retired.remove(&key);
            self.budget.release();
        }
    }

    /// 撤销一个登记的全部映射。
    pub fn remove_registration(&mut self, registration: u64, now: Instant) {
        self.retain_registrations(|id| id != registration, now);
    }

    /// 清除登记已不存在的映射，在租约变化的同一把锁内调用。
    pub fn retain_registrations(&mut self, live: impl Fn(u64) -> bool, now: Instant) {
        self.expire(now);
        let gone: Vec<u64> = self
            .mappings
            .iter()
            .filter(|(_, mapping)| !live(mapping.origin.registration))
            .map(|(&id, _)| id)
            .collect();
        for id in gone {
            self.retire(id, now);
        }
    }

    /// 映射退役：反向元组转为只丢包的记录，并移除发起方、登记及原始源信息。
    /// 记录沿用该映射占用的总额度。
    fn retire(&mut self, id: u64, now: Instant) {
        let Some(mapping) = self.mappings.remove(&id) else {
            return;
        };
        self.deadlines.remove(&(mapping.expires_at, id));
        self.forward
            .remove(&(mapping.origin.registration, mapping.flow));
        self.reverse.remove(&mapping.reverse);
        let v6 = mapping.flow.src.is_ipv6();
        self.used_ports
            .remove(&(v6, mapping.flow.proto, mapping.port));
        if let Some(count) = self.per_member.get_mut(&mapping.origin.member) {
            *count -= 1;
            if *count == 0 {
                self.per_member.remove(&mapping.origin.member);
            }
        }
        // 最后一次发包不晚于现在，保护从现在起算。
        let until = now + RETIRE_PROTECTION;
        if let Some(previous) = self.retired.insert(mapping.reverse, until) {
            self.retired_deadlines.remove(&(previous, mapping.reverse));
            self.budget.release();
        }
        self.retired_deadlines.insert((until, mapping.reverse));
    }

    fn set_deadline(&mut self, id: u64, expires_at: Instant) {
        if let Some(mapping) = self.mappings.get_mut(&id) {
            let previous = std::mem::replace(&mut mapping.expires_at, expires_at);
            self.deadlines.remove(&(previous, id));
            self.deadlines.insert((expires_at, id));
        }
    }

    fn take_token(&mut self, member: [u8; 32], now: Instant) -> bool {
        if !self.buckets.contains_key(&member) && self.buckets.len() >= MAX_ENTRIES {
            self.buckets.retain(|_, full_at| *full_at > now);
            if self.buckets.len() >= MAX_ENTRIES {
                return false;
            }
        }
        let previous = self.buckets.get(&member).copied().unwrap_or(now);
        let full_at = previous.max(now) + NEW_FLOW_INTERVAL;
        if full_at - now > NEW_FLOW_INTERVAL * NEW_FLOW_BURST {
            return false;
        }
        self.buckets.insert(member, full_at);
        true
    }

    /// 选取转换端口：能保留则保留，否则在 49152–65535 轮转。
    /// 已被活动映射占用的端口一律排除；仅在完整反向键命中退役记录时排除退役端口。
    fn allocate(&mut self, flow: &Flow, local: IpAddr) -> Option<u16> {
        let v6 = local.is_ipv6();
        let free = |table: &Self, port: u16| {
            let key = (flow.proto, local, port, flow.dst, remote_port(flow));
            !table.reserved.contains(&(flow.proto, port))
                && !table.used_ports.contains(&(v6, flow.proto, port))
                && !table.retired.contains_key(&key)
        };
        if flow.src_port != 0 && free(self, flow.src_port) {
            return Some(flow.src_port);
        }
        let cursor = slot(v6, flow.proto);
        let span = u32::from(u16::MAX - PORT_MIN) + 1;
        for _ in 0..span {
            let port = self.cursor[cursor];
            self.cursor[cursor] = if port == u16::MAX { PORT_MIN } else { port + 1 };
            if free(self, port) {
                return Some(port);
            }
        }
        None
    }

    /// 去程：把发起方的包源地址改为 `local`。调用方须已核实登记、成员、
    /// 目标范围与源地址归属，本函数只维护映射。
    pub(crate) fn forward(
        &mut self,
        packet: &mut [u8],
        origin: Origin,
        local: IpAddr,
        now: Instant,
    ) -> Result<(), Reject> {
        self.expire(now);
        let parsed = packet::parse(packet).map_err(Reject::Unsupported)?;
        if parsed.flow.src.is_ipv6() != local.is_ipv6() {
            return Err(Reject::Family);
        }
        let id = match self.forward.get(&(origin.registration, parsed.flow)) {
            Some(&id) => {
                let mapping = &self.mappings[&id];
                if mapping.origin.member != origin.member
                    || mapping.origin.peer != origin.peer
                    || mapping.origin.initiator != origin.initiator
                {
                    return Err(Reject::NotAuthorized);
                }
                self.touch_forward(id, &parsed, now);
                id
            }
            None => self.create(&parsed, origin, local, now)?,
        };
        let port = self.mappings[&id].port;
        let rewritten = packet::rewrite(packet, &parsed, Some((local, port)), None);
        debug_assert!(rewritten);
        Ok(())
    }

    /// 网关取样的去程：与业务映射共用配额与建流限速，另记序号与载荷，3 秒后到期。
    /// 同一流已有映射时拒绝，不刷新既有映射。
    pub(crate) fn forward_sample(
        &mut self,
        packet: &mut [u8],
        request: &EchoRequest,
        origin: Origin,
        local: IpAddr,
        now: Instant,
    ) -> Result<(), Reject> {
        self.expire(now);
        let parsed = packet::parse(packet).map_err(Reject::Unsupported)?;
        if self
            .forward
            .contains_key(&(origin.registration, parsed.flow))
        {
            return Err(Reject::Sample);
        }
        self.forward(packet, origin, local, now)?;
        if let Some(&id) = self.forward.get(&(origin.registration, parsed.flow)) {
            if let Some(mapping) = self.mappings.get_mut(&id) {
                mapping.sample = Some((request.seq, request.payload));
            }
            self.set_deadline(id, now + SAMPLE_WAIT);
        }
        Ok(())
    }

    fn create(
        &mut self,
        parsed: &Parsed,
        origin: Origin,
        local: IpAddr,
        now: Instant,
    ) -> Result<u64, Reject> {
        let flow = parsed.flow;
        let starts = match flow.proto {
            Proto::Tcp => parsed.tcp_flags & (TCP_SYN | TCP_ACK | TCP_FIN | TCP_RST) == TCP_SYN,
            Proto::Udp => true,
            Proto::Echo => !parsed.echo_reply,
        };
        if !starts {
            return Err(Reject::NoMapping);
        }
        if self.per_member.get(&origin.member).copied().unwrap_or(0) >= MAX_PER_MEMBER {
            return Err(Reject::Capacity);
        }
        if !self.take_token(origin.member, now) {
            return Err(Reject::RateLimited);
        }
        if !self.budget.reserve() {
            return Err(Reject::Capacity);
        }
        let Some(port) = self.allocate(&flow, local) else {
            self.budget.release();
            return Err(Reject::Capacity);
        };
        self.next_id += 1;
        let id = self.next_id;
        let reverse = (flow.proto, local, port, flow.dst, remote_port(&flow));
        let (state, expires_at) = match flow.proto {
            Proto::Tcp => (State::Setup { synack: false }, now + TCP_SETUP),
            proto => (State::Datagram, now + idle(proto)),
        };
        self.mappings.insert(
            id,
            Mapping {
                origin,
                flow,
                port,
                reverse,
                state,
                expires_at,
                sample: None,
            },
        );
        self.forward.insert((origin.registration, flow), id);
        self.reverse.insert(reverse, id);
        self.deadlines.insert((expires_at, id));
        self.used_ports.insert((local.is_ipv6(), flow.proto, port));
        *self.per_member.entry(origin.member).or_default() += 1;
        Ok(id)
    }

    /// 去程包推进状态并按需刷新计时。
    fn touch_forward(&mut self, id: u64, parsed: &Parsed, now: Instant) {
        let flags = parsed.tcp_flags;
        let mapping = &self.mappings[&id];
        let next = match (mapping.flow.proto, mapping.state) {
            (_, State::Closing) => None,
            (Proto::Tcp, _) if flags & (TCP_FIN | TCP_RST) != 0 => Some(State::Closing),
            (Proto::Tcp, State::Setup { synack: true })
                if flags & (TCP_SYN | TCP_ACK) == TCP_ACK =>
            {
                Some(State::Established)
            }
            (Proto::Tcp, State::Setup { .. }) if flags & (TCP_SYN | TCP_ACK) == TCP_SYN => {
                Some(mapping.state)
            }
            (Proto::Tcp, State::Setup { .. }) => None,
            _ => Some(mapping.state),
        };
        self.apply(id, next, now);
    }

    fn apply(&mut self, id: u64, next: Option<State>, now: Instant) {
        let Some(state) = next else {
            return;
        };
        let Some(mapping) = self.mappings.get_mut(&id) else {
            return;
        };
        let current = mapping.expires_at;
        mapping.state = state;
        let proto = mapping.flow.proto;
        let expires_at = match state {
            State::Closing => current.min(now + TCP_CLOSING),
            State::Established => now + TCP_ESTABLISHED,
            State::Setup { .. } => now + TCP_SETUP,
            State::Datagram => now + idle(proto),
        };
        self.set_deadline(id, expires_at);
    }

    /// 回程：按反向键查表，要求组网发送方为登记的目的节点，还原目的地址与端口。
    /// `live` 复核登记仍有效，失效时清除其映射并拒绝。命中映射而整包超过
    /// `max_len` 时返回 [`Reject::TooBig`]，不改写包，也不刷新映射。
    /// ICMP 错误按其引用的元组关联，不新建映射，也不刷新计时。
    pub(crate) fn reverse(
        &mut self,
        packet: &mut [u8],
        local: IpAddr,
        sender: [u8; 32],
        live: impl Fn(u64, [u8; 32], [u8; 32]) -> bool,
        max_len: usize,
        now: Instant,
    ) -> Result<Returned, Reject> {
        self.expire(now);
        let parsed = match packet::parse(packet) {
            Err(Unsupported::Protocol) => {
                return self.reverse_error(packet, local, sender, live, max_len, now);
            }
            parsed => parsed.map_err(Reject::Unsupported)?,
        };
        let flow = parsed.flow;
        if flow.dst != local {
            return Err(Reject::NoMapping);
        }
        let (port, remote) = match flow.proto {
            Proto::Echo if !parsed.echo_reply => return Err(Reject::NoMapping),
            Proto::Echo => (flow.src_port, 0),
            _ => (flow.dst_port, flow.src_port),
        };
        let key = (flow.proto, local, port, flow.src, remote);
        let Some(&id) = self.reverse.get(&key) else {
            return Err(if self.retired.contains_key(&key) {
                Reject::Retired
            } else {
                Reject::NoMapping
            });
        };
        let mapping = &self.mappings[&id];
        if mapping.origin.peer != sender {
            return Err(Reject::WrongSender);
        }
        let origin = mapping.origin;
        let original = (mapping.flow.src, mapping.flow.src_port);
        let sample = mapping.sample;
        if let Some((seq, payload)) = sample {
            match packet::echo_fields(packet, &parsed) {
                Some((got, body)) if got == seq && body == payload => {}
                _ => return Err(Reject::Sample),
            }
        }
        if !live(origin.registration, origin.member, origin.peer) {
            self.remove_registration(origin.registration, now);
            return Err(Reject::NotAuthorized);
        }
        if packet.len() > max_len {
            return Err(Reject::TooBig(origin.initiator));
        }
        let flags = parsed.tcp_flags;
        let next = match (flow.proto, self.mappings[&id].state) {
            (_, State::Closing) => None,
            (Proto::Tcp, _) if flags & (TCP_FIN | TCP_RST) != 0 => Some(State::Closing),
            (Proto::Tcp, State::Setup { .. })
                if flags & (TCP_SYN | TCP_ACK) == TCP_SYN | TCP_ACK =>
            {
                Some(State::Setup { synack: true })
            }
            (Proto::Tcp, State::Setup { .. }) => None,
            (_, state) => Some(state),
        };
        self.apply(id, next, now);
        let rewritten = packet::rewrite(packet, &parsed, None, Some(original));
        debug_assert!(rewritten);
        if sample.is_some() {
            // 首次有效回复后消费诊断映射。
            self.retire(id, now);
        }
        Ok(Returned {
            initiator: origin.initiator,
            registration: origin.registration,
            member: origin.member,
        })
    }

    /// 回程的 ICMP 错误：引用须是 W 发往远端的原方向包，按引用元组查表，
    /// 还原外层目的与引用的源，保留报错路由器的地址及通告的 MTU。
    fn reverse_error(
        &mut self,
        packet: &mut [u8],
        local: IpAddr,
        sender: [u8; 32],
        live: impl Fn(u64, [u8; 32], [u8; 32]) -> bool,
        max_len: usize,
        now: Instant,
    ) -> Result<Returned, Reject> {
        let quoted = icmp::parse(packet).ok_or(Reject::Unsupported(Unsupported::Protocol))?;
        if quoted.local != local {
            return Err(Reject::NoMapping);
        }
        let key = (
            quoted.proto,
            local,
            quoted.port,
            quoted.remote,
            quoted.remote_port,
        );
        let Some(&id) = self.reverse.get(&key) else {
            // 已回收的映射：转换流的错误，丢弃并计数。引用的源端口落在转换端口范围
            // 内且远端与该发送方某个现存映射的远端相同时，同样视为转换流的错误；
            // 远端不同的是 W 自己的连接（其临时端口可与转换端口范围重叠），交给本机
            // 协议栈，否则会丢掉它的 PTB、端口不可达等错误。
            let same_remote = |reverse: &ReverseKey| {
                reverse.0 == quoted.proto
                    && reverse.3 == quoted.remote
                    && reverse.4 == quoted.remote_port
            };
            let translated = quoted.port >= PORT_MIN
                && self
                    .mappings
                    .values()
                    .any(|m| m.origin.peer == sender && same_remote(&m.reverse));
            return Err(if self.retired.contains_key(&key) || translated {
                Reject::Retired
            } else {
                Reject::NoMapping
            });
        };
        let mapping = &self.mappings[&id];
        if mapping.origin.peer != sender {
            return Err(Reject::WrongSender);
        }
        if mapping.sample.is_some() {
            return Err(Reject::Sample);
        }
        let (origin, original) = (mapping.origin, (mapping.flow.src, mapping.flow.src_port));
        if !live(origin.registration, origin.member, origin.peer) {
            self.remove_registration(origin.registration, now);
            return Err(Reject::NotAuthorized);
        }
        if packet.len() > max_len {
            return Err(Reject::TooBig(origin.initiator));
        }
        if !icmp::restore(packet, &quoted, original) {
            return Err(Reject::Family);
        }
        Ok(Returned {
            initiator: origin.initiator,
            registration: origin.registration,
            member: origin.member,
        })
    }
}

fn remote_port(flow: &Flow) -> u16 {
    match flow.proto {
        Proto::Echo => 0,
        _ => flow.dst_port,
    }
}

/// 一份去程包的已认证入口：握手验证的发起成员身份、包携带的登记编号，
/// 以及 W 在本网络的同族虚拟地址。
#[derive(Clone, Copy)]
pub struct Ingress {
    pub sender: [u8; 32],
    /// 发起方的节点编号（外层已认证的来源）。
    pub initiator: u32,
    pub registration: u64,
    pub local: IpAddr,
}

/// 去程入口：仅转换持有有效双向登记的成员发往其登记目标的包。
///
/// - `ingress.sender` 须为登记所有者，登记须未过期且已绑定目的身份；
/// - 包的目的地址须恰是登记的主机目标；
/// - `owns_source` 核实源地址属于该成员的虚拟地址或其获准通告的网段。
///
/// 任何一项不满足都不产生映射，也不改写包，包不会改走其他路径。
pub fn translate_forward(
    nat: &mut NatTable,
    leases: &Leases,
    ingress: Ingress,
    owns_source: impl Fn(IpAddr) -> bool,
    packet: &mut [u8],
    now: Instant,
) -> Result<(), Reject> {
    let Ingress {
        sender,
        initiator,
        registration,
        local,
    } = ingress;
    let lease = leases
        .lookup(registration, now)
        .filter(|lease| lease.owner == sender)
        .ok_or(Reject::NotAuthorized)?;
    let peer = lease.destination.ok_or(Reject::NotAuthorized)?;
    let (Target::Peer(target) | Target::Subnet(target)) = lease.request.target;
    let parsed = packet::parse(packet).map_err(Reject::Unsupported)?;
    if parsed.flow.dst != target || !owns_source(parsed.flow.src) {
        return Err(Reject::OutOfScope);
    }
    let origin = Origin {
        initiator,
        registration,
        member: sender,
        peer,
    };
    nat.forward(packet, origin, local, now)
}

/// 回程入口：`sender` 为本次组网发包方（须为登记的目的节点）。
/// 命中映射后再次核对登记仍有效，失效时清除映射并拒绝。
pub fn translate_return(
    nat: &mut NatTable,
    leases: &Leases,
    sender: [u8; 32],
    local: IpAddr,
    packet: &mut [u8],
    now: Instant,
) -> Result<Returned, Reject> {
    translate_return_within(nat, leases, sender, local, packet, usize::MAX, now)
}

/// [`translate_return`]，命中映射的整包超过 `max_len` 时返回 [`Reject::TooBig`]。
pub fn translate_return_within(
    nat: &mut NatTable,
    leases: &Leases,
    sender: [u8; 32],
    local: IpAddr,
    packet: &mut [u8],
    max_len: usize,
    now: Instant,
) -> Result<Returned, Reject> {
    let live = |registration, member, peer| {
        leases
            .lookup(registration, now)
            .is_some_and(|lease| lease.owner == member && lease.destination == Some(peer))
    };
    nat.reverse(packet, local, sender, live, max_len, now)
}

#[cfg(test)]
mod tests;
