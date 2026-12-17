//! 双向路径的发起端：登记客户端、流表、去程（种类 5）发送、回程（种类 7）与路径
//! 错误（种类 8）的接收，见协议 §17.2.9。
//!
//! 路径引擎把双向路径判为生效时，选路结果为 `Route::Bidirectional`，由
//! [`Node::send_data`] 交给 [`Node::route_bidirectional`]：登记生效时经
//! [`Node::send_bidirectional`] 转换发送；登记未完成、被拒绝或不可用（非容量回落）时
//! 新流按默认选路并固定该模式，只有容量回落拒绝新流（§17.2.9 回落段）。能力位 4
//! 由本机在安全模式、两个中转开关与双向途经点开关都开启时声明（`Node::capabilities`）。

use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::bidir_flow::{self, Binding, DefaultPins, FlowTable, Forward};
use crate::bidir_wire::{self, ErrorCode, Plain, PLAIN_DATA, PLAIN_PURPOSE};
use crate::paths::{ErrorBudget, Registration};
use crate::rpc::packet::RpcResponse;
use crate::rpc::reassembly::Call;
use crate::secure::aad;
use crate::waypoint::leases::initiator::{
    Destinations, Request, Retired, Route as LeaseRoute, State, Update,
};
use crate::waypoint::leases::RequestSession;
use crate::waypoint::nat::packet::{self, Proto};
use crate::waypoint::registration::{Reply, Target};
use crate::waypoint::Reason;

/// 失败登记的重试间隔，也是末端授权或可用性错误、容量错误后的保持时间：回落至少
/// 30 秒后才允许重新登记或分配新流（§17.2.9 回落段）。
const RETRY: Duration = Duration::from_secs(30);

/// 一个双向目的当前生效的路径：有效途经点序列（最后一个是执行转换的 W）、实际
/// 目的节点与所选配置的版本，由路径引擎给出。
pub use crate::paths::BidirectionalRoute as BidirRoute;

/// [`Node::send_bidirectional`] 的结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BidirSend {
    /// 已作为种类 5 发出。
    Sent,
    /// 登记尚未生效，包被丢弃；[`Node::route_bidirectional`] 改为默认选路。
    Waiting,
    /// 新流被拒绝或登记失败：包被丢弃。原因为 `BidirectionalCapacity` 时调用方不得改走
    /// 默认选路；其余原因（拒绝、不可用）由 [`Node::route_bidirectional`] 按默认选路发送。
    Refused(Reason),
    /// 无法封装、超限（已按规则反馈）、未知流或无会话：丢弃并计数。
    Dropped,
}

/// 发起端的计数。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BidirCounters {
    pub sent: u64,
    /// 因非容量回落或固定为默认选路而按默认选路发出的包。
    pub default_route: u64,
    /// 无法安全解析、分片或其他协议，以及不满足发送前提的包。
    pub unsupported: u64,
    /// 超出 `bidirectional_mtu` 的包。
    pub mtu: u64,
    /// 因本地额度、末端容量错误或保持期拒绝的新流。
    pub capacity: u64,
    /// 目的暂不可用或路径回落期间，已转换的流被冻结而丢弃的包。
    pub frozen: u64,
    /// 没有关联、已被拒绝的流的包。
    pub unknown_flow: u64,
    pub no_session: u64,
    /// 已交付的回程包。
    pub returned: u64,
    /// 校验失败的种类 7、8。
    pub rejected: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// 目的状态不存在。
    Gone,
    Waiting,
    Registered {
        id: u64,
        scope: u64,
    },
    Failed(Reason),
}

fn phase(state: &State) -> Phase {
    match state {
        State::Untracked => Phase::Gone,
        State::Pending => Phase::Waiting,
        State::Registered { id, scope } => Phase::Registered {
            id: *id,
            scope: *scope,
        },
        State::Fallback(reason) => Phase::Failed(*reason),
    }
}

/// 末端报告目的暂不可用后冻结的登记范围：登记与映射保留，新流被拒绝，冻结流的包
/// 一律丢弃；`until` 之后且登记与范围仍有效时恢复（§17.2.9 回落段）。
#[derive(Clone, Copy)]
pub(super) struct Freeze {
    scope: u64,
    until: Instant,
}

pub(super) struct Tracked {
    waypoint: u32,
    destination: u32,
    revision: u64,
    registered: Option<(u64, u64)>,
    retry_at: Option<Instant>,
}

/// 同一（发起方，`bidirectional_mtu`，W）每秒最多一个 ICMP 反馈；全进程每秒
/// 最多 64 个，与路径错误共用同一个预算（§17.2.5 第 6 条、§17.2.9）。
#[derive(Default)]
struct MtuLimiter {
    last: BTreeMap<u32, Instant>,
}

impl MtuLimiter {
    fn allow(&mut self, waypoint: u32, budget: &ErrorBudget, now: Instant) -> bool {
        let recent = |at: &Instant| now.saturating_duration_since(*at) < Duration::from_secs(1);
        if self.last.get(&waypoint).is_some_and(recent) || !budget.take(now) {
            return false;
        }
        self.last.insert(waypoint, now);
        true
    }

    fn prune(&mut self, now: Instant) {
        self.last
            .retain(|_, at| now.saturating_duration_since(*at) < Duration::from_secs(1));
    }
}

/// 一个网络实例的发起端状态。
#[derive(Default)]
pub(super) struct Bidir {
    destinations: Destinations,
    pub(super) flows: FlowTable,
    /// 以默认选路发出首包的流，登记完成后仍保持默认选路。
    pub(super) pins: DefaultPins,
    pub(super) tracked: BTreeMap<Target, Tracked>,
    /// 当前登记（末端 W，登记编号）到目标的索引，随 `tracked` 的登记同步维护。
    pub(super) by_registration: BTreeMap<(u32, u64), Target>,
    /// 未完成的登记请求：令牌到目标。
    pub(super) inflight: BTreeMap<u64, Target>,
    /// 末端授权或可用性错误后暂不重新登记的目标。
    holds: BTreeMap<Target, (Reason, Instant)>,
    /// 容量错误后只拒绝新流的目标。
    capacity_holds: BTreeMap<Target, Instant>,
    /// 末端报告不可用而冻结流的目标。
    pub(super) frozen: BTreeMap<Target, Freeze>,
    /// 路径层面回落（非明确缺少能力）而冻结流的目标及登记范围：去程丢弃、回包
    /// 不交付，路径恢复生效后解冻（§17.2.9 回落段）。
    path_frozen: BTreeMap<Target, u64>,
    mtu: MtuLimiter,
    counters: BidirCounters,
}

impl Bidir {
    /// 目标 `target` 的登记结果，供路径状态汇总。末端授权或可用性错误的保持期、
    /// 容量保持期先于登记状态检查：被种类 8 拒绝而撤销了登记的目的、容量受限的目的
    /// 都不得显示为已登记；末端报告不可用而冻结的目的同样按不可用拒绝。
    pub(super) fn registration(&self, target: Target, now: Instant) -> Registration {
        if let Some(freeze) = self.frozen.get(&target) {
            if now < freeze.until {
                return Registration::Refused(Reason::BidirectionalUnavailable);
            }
        }
        if let Some(&(reason, until)) = self.holds.get(&target) {
            if now < until {
                return Registration::Refused(reason);
            }
        }
        if let Some(&until) = self.capacity_holds.get(&target) {
            if now < until {
                return Registration::Refused(Reason::BidirectionalCapacity);
            }
        }
        match self.destinations.peek(target) {
            Some(State::Registered { .. }) => Registration::Registered,
            Some(State::Fallback(reason)) => Registration::Refused(reason),
            Some(State::Pending) => Registration::Waiting,
            Some(State::Untracked) | None => Registration::Unknown,
        }
    }

    /// 记录目标当前生效的登记，同时维护登记索引。
    fn set_registered(&mut self, target: Target, registered: Option<(u64, u64)>) {
        let Some(tracked) = self.tracked.get_mut(&target) else {
            return;
        };
        let waypoint = tracked.waypoint;
        if let Some((id, _)) = tracked.registered.take() {
            // 仅当索引项指向本目标时才删除，避免误删他人的登记。
            if self.by_registration.get(&(waypoint, id)) == Some(&target) {
                self.by_registration.remove(&(waypoint, id));
            }
        }
        if let Some((id, _)) = registered {
            tracked.registered = registered;
            self.by_registration.insert((waypoint, id), target);
        }
    }

    /// 停止跟踪目标，连同登记索引与冻结状态。
    fn untrack(&mut self, target: Target) {
        self.set_registered(target, None);
        self.tracked.remove(&target);
        self.frozen.remove(&target);
        self.path_frozen.remove(&target);
    }
}

impl Node {
    pub fn bidirectional_counters(&self) -> BidirCounters {
        self.bidir.counters
    }

    /// 当前跟踪的双向流数。
    pub fn bidirectional_flows(&self) -> usize {
        self.bidir.flows.len()
    }

    /// 与 `waypoint` 的已认证会话：直连会话须有连接，否则用中继会话。
    pub(super) fn bidir_session(&self, waypoint: u32) -> Option<(SessionKey, RequestSession)> {
        [Namespace::Direct, Namespace::Relay]
            .into_iter()
            .find_map(|namespace| {
                let key = SessionKey {
                    namespace,
                    network: self.settings.network_name.clone(),
                    peer_id: waypoint,
                };
                let session = self.sessions.get(&key)?;
                if namespace == Namespace::Direct && session.connections() == 0 {
                    return None;
                }
                let request = RequestSession {
                    peer: waypoint,
                    namespace,
                    generation: session.generation(),
                    identity: session.peer_static(),
                };
                Some((key, request))
            })
    }

    /// 没有已认证会话时按「无已认证会话」处理（`bidirectional_unavailable`）。
    fn bidir_route(&self, waypoint: u32, destination: u32, revision: u64) -> LeaseRoute {
        match self.bidir_session(waypoint) {
            Some((_, session)) if self.settings.security == SecurityMode::ForwardSecrecy => {
                LeaseRoute::Verified {
                    gateway: destination,
                    path_revision: revision,
                    session,
                }
            }
            _ => LeaseRoute::Fallback {
                waypoint: None,
                reason: Reason::BidirectionalUnavailable,
            },
        }
    }

    fn bidir_retire(&mut self, retired: Retired, now: Instant) {
        self.bidir.flows.retire_scope(retired.scope);
        if let Some((session, revoke)) = retired.revoke {
            self.call(session.peer, CallKind::BidirRevoke, revoke.encode(), now);
        }
    }

    fn bidir_issue(&mut self, request: Request, now: Instant) {
        if !self.bidir.destinations.dispatch(&request, now) {
            return;
        }
        let body = request.registration.encode();
        let transaction = self.call(request.session.peer, CallKind::BidirRegister, body, now);
        if let Some(call) = self.calls.get_mut(&transaction) {
            call.batch = request.token;
        }
        self.bidir
            .inflight
            .insert(request.token, request.registration.target);
    }

    fn bidir_apply(&mut self, target: Target, update: Update, now: Instant) -> Phase {
        let Update {
            state,
            retired,
            request,
        } = update;
        if let Some(retired) = retired {
            self.bidir_retire(retired, now);
        }
        if let Some(request) = request {
            self.bidir_issue(request, now);
        }
        let current = phase(&state);
        self.bidir.set_registered(
            target,
            match current {
                Phase::Registered { id, scope } => Some((id, scope)),
                _ => None,
            },
        );
        if let Some(tracked) = self.bidir.tracked.get_mut(&target) {
            tracked.retry_at = match current {
                Phase::Failed(_) => tracked.retry_at.or(Some(now + RETRY)),
                _ => None,
            };
        }
        current
    }

    /// 复查目的当前的登记；仍有效时返回登记编号与范围。
    fn bidir_active(&mut self, target: Target, now: Instant) -> Option<(u64, u64)> {
        let tracked = self.bidir.tracked.get(&target)?;
        let route = self.bidir_route(tracked.waypoint, tracked.destination, tracked.revision);
        let update = self.bidir.destinations.refresh(target, route, now);
        match self.bidir_apply(target, update, now) {
            Phase::Registered { id, scope } => Some((id, scope)),
            _ => None,
        }
    }

    /// 收到登记响应或超时（`session` 与 `reply` 皆空）。
    pub(super) fn bidir_finish(
        &mut self,
        token: u64,
        session: Option<RequestSession>,
        reply: Option<Reply>,
        now: Instant,
    ) {
        let Some(target) = self.bidir.inflight.remove(&token) else {
            return;
        };
        let route = match self.bidir.tracked.get(&target) {
            Some(tracked) => {
                self.bidir_route(tracked.waypoint, tracked.destination, tracked.revision)
            }
            None => LeaseRoute::Fallback {
                waypoint: None,
                reason: Reason::BidirectionalUnavailable,
            },
        };
        let update = self
            .bidir
            .destinations
            .finish(target, route, token, session, reply, now);
        self.bidir_apply(target, update, now);
    }

    /// 方法 2、3 的 RPC 响应。只接受发出对应请求的会话上的响应。
    pub(super) fn bidir_answered(
        &mut self,
        call: &Call,
        session: Option<RequestSession>,
        now: Instant,
    ) {
        let Some(outgoing) = self.calls.get(&call.transaction_id) else {
            return;
        };
        let expected = match outgoing.kind {
            CallKind::BidirRegister => crate::waypoint::registration::RPC_REGISTER,
            CallKind::BidirRevoke => crate::waypoint::registration::RPC_REVOKE,
            _ => return,
        };
        let (kind, token) = (outgoing.kind, outgoing.batch);
        if outgoing.peer != call.from_peer
            || call.descriptor.service != waypoint::RPC_SERVICE
            || call.descriptor.method_index != expected
        {
            self.counters.dropped += 1;
            return;
        }
        let Some(session) = session else {
            self.counters.dropped += 1;
            return;
        };
        self.calls.remove(&call.transaction_id);
        if kind == CallKind::BidirRevoke {
            return;
        }
        let reply = RpcResponse::decode(&call.body)
            .ok()
            .and_then(|response| response.result.ok())
            .and_then(|bytes| Reply::decode(&bytes));
        self.bidir_finish(token, Some(session), reply, now);
    }

    /// 每秒一次：回收超时流，续期与重试登记，清理无流的子网目的。
    pub(super) fn bidir_round(&mut self, now: Instant) {
        self.bidir.pins.expire(now);
        if self.bidir.tracked.is_empty() && self.bidir.flows.is_empty() {
            return;
        }
        self.bidir.flows.expire(now);
        self.bidir.holds.retain(|_, (_, until)| now < *until);
        self.bidir.capacity_holds.retain(|_, until| now < *until);
        self.bidir.mtu.prune(now);
        let live = self.bidir.flows.live_scopes(now);
        let targets: Vec<Target> = self.bidir.tracked.keys().copied().collect();
        for target in targets {
            let Some(tracked) = self.bidir.tracked.get_mut(&target) else {
                continue;
            };
            let retry = tracked.retry_at.is_some_and(|at| now >= at);
            if retry {
                tracked.retry_at = None;
            }
            let (waypoint, destination, revision) =
                (tracked.waypoint, tracked.destination, tracked.revision);
            if let Some((_, scope)) = tracked.registered {
                let flows = live.contains(&scope);
                self.bidir.destinations.set_has_flows(target, scope, flows);
            }
            let route = self.bidir_route(waypoint, destination, revision);
            let update = if retry {
                self.bidir.destinations.retry(target, route, now)
            } else {
                self.bidir.destinations.refresh(target, route, now)
            };
            if self.bidir_apply(target, update, now) == Phase::Gone {
                self.bidir.untrack(target);
            }
        }
        for retired in self.bidir.destinations.prune_idle(now) {
            self.bidir.untrack(retired.target);
            self.bidir_retire(retired, now);
        }
        self.bidir_thaw(&live, now);
    }

    /// 路径配置整体替换：撤销全部登记并清空流，之后按新路径重新登记。
    pub(super) fn bidir_clear(&mut self, now: Instant) {
        let targets: Vec<Target> = self.bidir.tracked.keys().copied().collect();
        for target in targets {
            if let Some(retired) = self.bidir.destinations.remove(target) {
                self.bidir_retire(retired, now);
            }
        }
        self.bidir.tracked.clear();
        self.bidir.by_registration.clear();
        self.bidir.frozen.clear();
        self.bidir.path_frozen.clear();
        self.bidir.holds.clear();
        self.bidir.capacity_holds.clear();
        self.bidir.flows.clear();
        self.bidir.pins.clear();
    }

    /// 双向路径的选路结果：返回包是否已发出或交给默认选路。
    ///
    /// 登记生效时转换发送。登记未完成、被拒绝或不可用等非容量回落，新流按默认选路并
    /// 使用正常源地址，且这条流固定为默认选路，登记完成后也不改用转换；只有容量回落
    /// （`BidirectionalCapacity`）拒绝新流而不改走默认选路，已无关联的包、超限和无会话
    /// 同样丢弃（§17.2.9 回落段）。固定表有界，与流表同样的空闲计时。
    pub(super) fn route_bidirectional(
        &mut self,
        to: u32,
        route: &BidirRoute,
        packet: &[u8],
        now: Instant,
    ) -> bool {
        let parsed = packet::parse(packet).ok();
        if let Some(parsed) = &parsed {
            if self.bidir.pins.touch(parsed, now) {
                return self.bidir_default(to, packet, now);
            }
        }
        match self.send_bidirectional(route, packet, now) {
            BidirSend::Sent => return true,
            BidirSend::Dropped | BidirSend::Refused(Reason::BidirectionalCapacity) => return false,
            BidirSend::Waiting | BidirSend::Refused(_) => {}
        }
        match &parsed {
            Some(parsed) => self.bidir_fallback_flow(to, parsed, packet, now),
            None => self.bidir_default(to, packet, now),
        }
    }

    /// 路径层面未生效（等待、回落）时的选路（§17.2.9 回落）：已固定的流按默认选路；
    /// 已转换的流冻结，丢弃而不改为普通 Data；其余新流固定并按默认选路，回切后也
    /// 不改用转换。`clear` 为真（授权撤销、缺少能力）时先清除该目的的登记与流。
    pub(super) fn route_bidirectional_fallback(
        &mut self,
        to: u32,
        clear: bool,
        packet: &[u8],
        now: Instant,
    ) -> bool {
        let Ok(parsed) = packet::parse(packet) else {
            return self.bidir_default(to, packet, now);
        };
        if self.bidir.pins.touch(&parsed, now) {
            return self.bidir_default(to, packet, now);
        }
        let target = self.bidir_target(parsed.flow.dst);
        if !clear {
            self.bidir_freeze_path(target);
        }
        if clear {
            if let Some(retired) = self.bidir.destinations.remove(target) {
                self.bidir_retire(retired, now);
            }
            self.bidir.untrack(target);
        }
        self.bidir_fallback_flow(to, &parsed, packet, now)
    }

    /// 实际目的地址对应的登记目标。
    fn bidir_target(&self, destination: IpAddr) -> Target {
        if self.is_member_address(destination) {
            Target::Peer(destination)
        } else {
            Target::Subnet(destination)
        }
    }

    /// 路径层面回落（`clear` 为假）：冻结该目的当前登记范围的全部流，使回包也不再
    /// 交付、计时不刷新，映射按原定超时回收（§17.2.9 回落段）。路径恢复生效、
    /// `send_bidirectional` 再次取得同一登记范围时解冻。
    fn bidir_freeze_path(&mut self, target: Target) {
        let scope = self
            .bidir
            .tracked
            .get(&target)
            .and_then(|tracked| tracked.registered)
            .map(|(_, scope)| scope);
        if let Some(scope) = scope {
            self.bidir.flows.freeze_scope(scope);
            self.bidir.path_frozen.insert(target, scope);
        }
    }

    /// 冻结已转换的流，其余新流固定并按默认选路。
    fn bidir_fallback_flow(
        &mut self,
        to: u32,
        parsed: &packet::Parsed,
        packet: &[u8],
        now: Instant,
    ) -> bool {
        if self.bidir.flows.has(&parsed.flow, now) {
            self.bidir.counters.frozen += 1;
            return false;
        }
        // 固定表满时这条流不被固定：回切后其非首包在本地没有流表项，会被丢弃，
        // 不会到达末端。
        self.bidir.pins.pin(parsed, now);
        self.bidir_default(to, packet, now)
    }

    fn bidir_default(&mut self, to: u32, packet: &[u8], now: Instant) -> bool {
        self.bidir.counters.default_route += 1;
        self.originate(to, packet_type::DATA, packet, now)
    }

    /// 经双向路径发送一个原包：种类 5，内层按 `mesh-bidir-v1` 加密给末端 W。
    ///
    /// 超限包按 §17.2.9 丢弃并反馈 ICMP，不改走默认路径；新流在本地额度、末端容量
    /// 错误或保持期内同样被拒绝而不回落。登记未生效或被拒绝时丢弃并返回
    /// [`BidirSend::Waiting`] 或 [`BidirSend::Refused`]，由 [`Node::route_bidirectional`]
    /// 决定是否改走默认选路。
    ///
    /// 目的暂不可用（种类 8 代码 2）期间，已建立的流冻结：包被丢弃（`Dropped`）而
    /// 不转发，新流返回 `Refused(BidirectionalUnavailable)`，由调用方按默认选路处理。
    ///
    /// 调用方必须先核实 `packet` 的来源（本机接口、子网主机或本节点成员地址）：超限
    /// 时本函数会把 ICMP 错误本地交付给包的源地址，不再另行核实来源。
    pub fn send_bidirectional(
        &mut self,
        route: &BidirRoute,
        packet: &[u8],
        now: Instant,
    ) -> BidirSend {
        let (Some(&first), Some(&waypoint)) = (route.waypoints.first(), route.waypoints.last())
        else {
            return self.bidir_unsupported();
        };
        let remaining = route.waypoints.len() - 1;
        let local = self.local.id;
        if self.settings.security != SecurityMode::ForwardSecrecy
            || remaining > waypoint::MAX_REMAINING
            || route.waypoints.iter().enumerate().any(|(at, id)| {
                *id == local || *id == route.destination || route.waypoints[..at].contains(id)
            })
        {
            return self.bidir_unsupported();
        }
        let Ok(parsed) = packet::parse(packet) else {
            return self.bidir_unsupported();
        };
        let destination = parsed.flow.dst;
        let mut ip = packet.to_vec();
        if parsed.flow.proto == Proto::Tcp {
            let Some(mss) = bidir_wire::max_mss(remaining, destination.is_ipv6()) else {
                return self.bidir_unsupported();
            };
            waypoint::clamp_mss(&mut ip, mss);
        }
        if !bidir_wire::forward_fits(ip.len(), remaining) {
            return self.bidir_too_big(packet, waypoint, remaining, now);
        }
        let target = if self.is_member_address(destination) {
            Target::Peer(destination)
        } else {
            Target::Subnet(destination)
        };
        if let Some(&(reason, until)) = self.bidir.holds.get(&target) {
            if now < until {
                return BidirSend::Refused(reason);
            }
        }
        let lease = self.bidir_route(waypoint, route.destination, route.revision);
        let update = self.bidir.destinations.observe(target, lease, now);
        let retry_at = self
            .bidir
            .tracked
            .get(&target)
            .and_then(|tracked| tracked.retry_at);
        self.bidir.set_registered(target, None);
        self.bidir.tracked.insert(
            target,
            Tracked {
                waypoint,
                destination: route.destination,
                revision: route.revision,
                registered: None,
                retry_at,
            },
        );
        let (id, scope) = match self.bidir_apply(target, update, now) {
            Phase::Registered { id, scope } => (id, scope),
            Phase::Failed(reason) => return BidirSend::Refused(reason),
            Phase::Waiting | Phase::Gone => return BidirSend::Waiting,
        };
        let binding = Binding {
            waypoint,
            scope,
            registration: id,
            remaining,
        };
        self.bidir_unfreeze_path(target, scope, now);
        let frozen = self.bidir_frozen(target, scope, now);
        let allow_new = !frozen
            && !self
                .bidir
                .capacity_holds
                .get(&target)
                .is_some_and(|until| now < *until);
        match self.bidir.flows.forward(&parsed, binding, allow_new, now) {
            Forward::Allowed => {}
            // 冻结期间的新流按默认选路由调用方处理，不占用容量计数。
            Forward::Capacity if frozen => {
                return BidirSend::Refused(Reason::BidirectionalUnavailable);
            }
            Forward::Frozen => {
                self.bidir.counters.frozen += 1;
                return BidirSend::Dropped;
            }
            Forward::Capacity => {
                self.bidir.counters.capacity += 1;
                // 本地额度耗尽与末端容量错误同样报告容量回落并保持 RETRY（§17.2.9）；
                // 保持期内被拒的新流不延长保持。
                if allow_new {
                    self.bidir.capacity_holds.insert(target, now + RETRY);
                }
                return BidirSend::Refused(Reason::BidirectionalCapacity);
            }
            Forward::Unknown | Forward::Refused => {
                self.bidir.counters.unknown_flow += 1;
                return BidirSend::Dropped;
            }
        }
        let Some((key, _)) = self.bidir_session(waypoint) else {
            self.bidir.counters.no_session += 1;
            return BidirSend::Dropped;
        };
        let plain = Plain {
            kind: PLAIN_DATA,
            origin: local,
            waypoint,
            destination: route.destination,
            registration: id,
        };
        let mut sealed = plain.encode(&ip);
        if aad::seal(&mut self.sessions, &key, &mut sealed, PLAIN_PURPOSE, now).is_err() {
            self.bidir.counters.no_session += 1;
            return BidirSend::Dropped;
        }
        let payload =
            bidir_wire::encode_forward(local, route.destination, &route.waypoints[1..], &sealed);
        if self.originate(first, packet_type::WAYPOINT, &payload, now) {
            self.bidir.counters.sent += 1;
            BidirSend::Sent
        } else {
            BidirSend::Dropped
        }
    }

    fn bidir_unsupported(&mut self) -> BidirSend {
        self.bidir.counters.unsupported += 1;
        BidirSend::Dropped
    }

    /// 超限：丢弃原包，不向 W 发送；对合格来源在限额内本地交付 ICMP 错误。
    fn bidir_too_big(
        &mut self,
        original: &[u8],
        waypoint: u32,
        remaining: usize,
        now: Instant,
    ) -> BidirSend {
        self.bidir.counters.mtu += 1;
        let budget = self.paths.error_budget();
        if self.bidir.mtu.allow(waypoint, &budget, now) {
            let v4 = original[0] >> 4 == 4;
            let source = self
                .settings
                .local_addresses()
                .into_iter()
                .find(|address| address.is_ipv4() == v4);
            let mtu = bidir_wire::forward_mtu(remaining);
            if let Some(error) = source
                .zip(mtu)
                .and_then(|(source, mtu)| bidir_wire::too_big(original, source, mtu))
            {
                self.actions.push_back(Action::Deliver(error));
            }
        }
        BidirSend::Dropped
    }

    /// 类型 40 种类 7、8（已解密）。只接受来自活动登记的 W。
    ///
    /// `encrypted`: the packet arrived sealed. Opening clears the header's
    /// own flag, so the caller passes what the link layer recorded.
    pub(super) fn bidir_incoming(
        &mut self,
        header: &NodeHeader,
        encrypted: bool,
        payload: &[u8],
        now: Instant,
    ) {
        let accepted = self.settings.security == SecurityMode::ForwardSecrecy && encrypted;
        match payload.get(1).copied() {
            Some(bidir_wire::KIND_RETURN) if accepted => {
                self.bidir_return(header.from, payload, now)
            }
            Some(bidir_wire::KIND_ERROR) if accepted => self.bidir_error(header.from, payload, now),
            _ => self.bidir.counters.rejected += 1,
        }
    }

    /// 登记编号、末端 W 与目的节点 B 都一致的活动目标。
    fn bidir_find(
        &mut self,
        from: u32,
        destination: u32,
        registration: u64,
        now: Instant,
    ) -> Option<(Target, u64)> {
        let target = *self.bidir.by_registration.get(&(from, registration))?;
        let tracked = self.bidir.tracked.get(&target)?;
        if tracked.destination != destination {
            return None;
        }
        let (id, scope) = self.bidir_active(target, now)?;
        (id == registration).then_some((target, scope))
    }

    /// 目标当前生效的登记编号，且其末端 W 与目的节点 B 与给定的一致。
    pub(super) fn bidir_registration(
        &mut self,
        target: Target,
        waypoint: u32,
        destination: u32,
        now: Instant,
    ) -> Option<u64> {
        let tracked = self.bidir.tracked.get(&target)?;
        if (tracked.waypoint, tracked.destination) != (waypoint, destination) {
            return None;
        }
        self.bidir_active(target, now).map(|(id, _)| id)
    }

    fn bidir_return(&mut self, from: u32, payload: &[u8], now: Instant) {
        let Some(returned) = bidir_wire::decode_return(payload) else {
            self.bidir.counters.rejected += 1;
            return;
        };
        let found = (returned.origin == self.local.id
            && bidir_wire::return_fits(returned.ip.len()))
        .then(|| self.bidir_find(from, returned.destination, returned.registration, now))
        .flatten();
        let Some((_, scope)) = found else {
            self.bidir.counters.rejected += 1;
            return;
        };
        // 网关取样的回显只交给取样表，不进入业务流表。
        let (destination, registration) = (returned.destination, returned.registration);
        if self
            .bidir_diag
            .samples
            .reply(from, destination, registration, returned.ip, now)
        {
            return;
        }
        let binding = Binding {
            waypoint: from,
            scope,
            registration: returned.registration,
            remaining: 0,
        };
        let mut ip = returned.ip.to_vec();
        let matched = match packet::parse(&ip) {
            Ok(parsed) => self
                .bidir
                .flows
                .returned(&parsed, &binding, now)
                .inspect(|remaining| {
                    if parsed.flow.proto == Proto::Tcp {
                        if let Some(max) =
                            bidir_wire::max_mss(*remaining, parsed.flow.src.is_ipv6())
                        {
                            waypoint::clamp_mss(&mut ip, max);
                        }
                    }
                }),
            Err(_) => bidir_flow::quoted_flow(&ip).and_then(|(to, flow)| {
                let related = self.bidir.flows.quoted(&flow, &binding, now);
                related.filter(|_| to == flow.src)
            }),
        };
        if matched.is_none() {
            self.bidir.counters.rejected += 1;
            return;
        }
        self.bidir.counters.returned += 1;
        self.actions.push_back(Action::Deliver(ip));
    }

    fn bidir_error(&mut self, from: u32, payload: &[u8], now: Instant) {
        let Some(error) = bidir_wire::decode_error(payload) else {
            self.bidir.counters.rejected += 1;
            return;
        };
        let found = (error.origin == self.local.id)
            .then(|| self.bidir_find(from, error.destination, error.registration, now))
            .flatten();
        let Some((target, scope)) = found else {
            self.bidir.counters.rejected += 1;
            return;
        };
        match (error.code, error.flow) {
            (ErrorCode::Capacity, Some(flow)) => {
                let binding = Binding {
                    waypoint: from,
                    scope,
                    registration: error.registration,
                    remaining: 0,
                };
                if self.bidir.flows.refuse(&flow, &binding, now) {
                    self.bidir.capacity_holds.insert(target, now + RETRY);
                } else {
                    self.bidir.counters.rejected += 1;
                }
            }
            (ErrorCode::Denied, _) => self.bidir_withdraw(target, Reason::BidirectionalDenied, now),
            (ErrorCode::Unavailable, _) => self.bidir_freeze(target, scope, now),
            (ErrorCode::Capacity, None) => self.bidir.counters.rejected += 1,
        }
    }

    /// 末端授权被撤销或拒绝：立即废止这一目的的登记与流，保持一段时间后再登记。
    /// 末端已自行清除登记，不再发撤销请求，免占登记限速。
    fn bidir_withdraw(&mut self, target: Target, reason: Reason, now: Instant) {
        if let Some(mut retired) = self.bidir.destinations.remove(target) {
            retired.revoke = None;
            self.bidir_retire(retired, now);
        }
        self.bidir.untrack(target);
        self.bidir.holds.insert(target, (reason, now + RETRY));
    }

    /// 末端报告目的暂不可用：保留登记与流表项，冻结这些流并在至少 30 秒内拒绝新流。
    /// 映射按原定超时回收；重复报告顺延保持期。
    fn bidir_freeze(&mut self, target: Target, scope: u64, now: Instant) {
        self.bidir.flows.freeze_scope(scope);
        self.bidir.frozen.insert(
            target,
            Freeze {
                scope,
                until: now + RETRY,
            },
        );
    }

    /// 路径重新生效且登记范围未变：解除路径层面的冻结。末端不可用的冻结仍在期内时
    /// 保持冻结，由其保持期结束时恢复；范围已变的流早已随 `retire_scope` 清除。
    fn bidir_unfreeze_path(&mut self, target: Target, scope: u64, now: Instant) {
        let Some(frozen_scope) = self.bidir.path_frozen.remove(&target) else {
            return;
        };
        if frozen_scope == scope && !self.bidir.frozen.contains_key(&target) {
            self.bidir.flows.thaw_scope(scope, now);
        }
    }

    /// 目标在登记范围 `scope` 上是否处于冻结期。保持期已过时在此恢复冻结流：调用方
    /// 已确认登记仍然有效且范围未变（两端原登记与映射均有效才恢复）。
    fn bidir_frozen(&mut self, target: Target, scope: u64, now: Instant) -> bool {
        let Some(freeze) = self.bidir.frozen.get(&target).copied() else {
            return false;
        };
        if freeze.scope != scope {
            self.bidir.frozen.remove(&target);
            return false;
        }
        if now < freeze.until {
            return true;
        }
        self.bidir.frozen.remove(&target);
        if !self.bidir.path_frozen.contains_key(&target) {
            self.bidir.flows.thaw_scope(scope, now);
        }
        false
    }

    /// 每秒一次：保持期已过的冻结，登记仍有效且范围未变则恢复；登记暂未生效则继续
    /// 冻结；目标消失、范围已变或已无存活的流则丢弃冻结记录。
    fn bidir_thaw(&mut self, live: &BTreeSet<u64>, now: Instant) {
        let due: Vec<(Target, Freeze)> = self
            .bidir
            .frozen
            .iter()
            .filter(|(_, freeze)| now >= freeze.until)
            .map(|(target, freeze)| (*target, *freeze))
            .collect();
        for (target, freeze) in due {
            let current = self
                .bidir
                .tracked
                .get(&target)
                .map(|tracked| tracked.registered);
            match current {
                Some(Some((_, scope))) if scope == freeze.scope => {
                    self.bidir.frozen.remove(&target);
                    if !self.bidir.path_frozen.contains_key(&target) {
                        self.bidir.flows.thaw_scope(scope, now);
                    }
                }
                Some(None) if live.contains(&freeze.scope) => {}
                _ => {
                    self.bidir.frozen.remove(&target);
                }
            }
        }
    }
}
