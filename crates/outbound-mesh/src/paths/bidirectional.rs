//! 双向路径的判定、按实际目的选路与状态汇总（协议 §17.2.9）。
//!
//! 单向路径按配置整体判定一次；双向路径的有效途经点序列在目的 B 处截短，所以
//! `to_peer` 按成员判定，`to_subnet` 按实际通告网关各判定一次，状态互不影响。
//! 判定为 `Plan::Strict` 时，选路结果是 [`Route::Bidirectional`]，由节点交给
//! `Node::send_bidirectional`，不改走默认路径；其余状态按默认路径发送。
//!
//! 种类 6 探测与预热不在本模块：目前确认全部途经点的能力即视为可用；能力位 4 由
//! 途经点在安全模式、`node.relay`、`node.waypoint_relay` 与 `node.bidirectional_waypoint`
//! 都开启时声明（§17.2.4）。

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use super::*;
use crate::waypoint::WaypointView;

/// 一条路径最多跟踪的实际目的数，与发起端登记表的进程上限一致。
const MAX_TRACKED: usize = 4096;

/// 跟踪记录在最后一次有流量后保留的最长时间，覆盖 TCP 已建立连接的空闲期。
const TRACK_LIMIT: Duration = Duration::from_secs(3 * 3600);

/// 一个已跟踪的实际目的：其网关与最近一次发送时间。
#[derive(Clone, Debug)]
pub(super) struct Tracked {
    gateway: u32,
    last: Instant,
}

impl Entry {
    fn track(&mut self, destination: IpAddr, gateway: u32, now: Instant) {
        if let Some(tracked) = self.tracked.get_mut(&destination) {
            *tracked = Tracked { gateway, last: now };
        } else if self.tracked.len() < MAX_TRACKED {
            self.tracked
                .insert(destination, Tracked { gateway, last: now });
        }
    }
}

/// 目的 B 之前的途经点（§17.2.2 第 7 条）在本机看来的样子。`bidirectional` 为
/// `true` 时，未声明支持双向的节点按不支持处理。
pub(super) fn views(
    entry: &Entry,
    caps: &CapCache,
    encrypted: bool,
    facts: &dyn Facts,
    b: u32,
    bidirectional: bool,
) -> Vec<WaypointView> {
    let cut = entry
        .ids
        .iter()
        .position(|id| *id == Some(b))
        .unwrap_or(entry.ids.len());
    let mut views = Vec::with_capacity(cut);
    let mut previous = facts.self_id();
    for id in &entry.ids[..cut] {
        let id = *id;
        // Hop counts only estimate; one the topology cannot tell
        // counts as 0 and path errors cover the rest.
        let hops = |from: u32, to: u32| facts.hops(from, to).unwrap_or(0);
        let declares = |id: u32| {
            caps.entries
                .get(&id)
                .is_some_and(|entry| entry.bidirectional)
        };
        views.push(WaypointView {
            id,
            reachable: id.is_some_and(|id| facts.reachable(id)),
            direct: id.is_some_and(|id| facts.direct(id)),
            relays: id.is_some_and(|id| facts.relays(id)),
            capability: match id.map(|id| (id, caps.capability(id))) {
                // A network without encryption never encapsulates;
                // the answer still tells who relays (spec §17.2.1
                // rule 6).
                Some((_, Capability::Supported)) if !encrypted => Capability::Unsupported,
                Some((id, Capability::Supported)) if bidirectional && !declares(id) => {
                    Capability::Unsupported
                }
                Some((_, capability)) => capability,
                None => Capability::Pending,
            },
            // A managed network admits native members only (spec
            // §8.3.1): the handshake refuses a static key outside
            // the list (`secure::handshake::admit`, fed by
            // `node::admitted_keys`), so every peer here is native.
            // A network without native_keys sets no such
            // requirement (spec §17.2.5; review of #376, I7).
            native: true,
            hops_in: id.map_or(0, |id| hops(previous, id)),
            hops_to_destination: id.map_or(0, |id| hops(id, b)),
        });
        if let Some(id) = id {
            previous = id;
        }
    }
    views
}

/// 双向路径的状态：目的 B 之前的有效途经点须全部可达，并已确认可封装且声明支持
/// 双向（§17.2.9）；其余按 §17.2.7 回落。
fn plan(entry: &Entry, caps: &CapCache, encrypted: bool, facts: &dyn Facts) -> Plan {
    if !encrypted || !facts.secure_mode() {
        return Plan::Fallback {
            reason: Reason::BidirectionalUnsupported,
            culprit: Culprit::Waypoint(0),
        };
    }
    let Some(b) = entry.destination else {
        return Plan::Fallback {
            reason: Reason::Unreachable,
            culprit: Culprit::Destination,
        };
    };
    let views = views(entry, caps, encrypted, facts, b, true);
    if views.is_empty() {
        return Plan::Fallback {
            reason: Reason::BidirectionalUnavailable,
            culprit: Culprit::Destination,
        };
    }
    // §17.2.5 针对 A–B 直连会话的限制不用于双向。
    let destination = DestinationView {
        direct_unverified: false,
    };
    match waypoint::plan(&views, destination, None) {
        Plan::Strict(waypoints) => Plan::Strict(waypoints),
        fallback @ Plan::Fallback {
            reason: Reason::Unreachable | Reason::HopLimit,
            ..
        } => fallback,
        // 能力缺失、查询未完成、失败或未知服务：第一个不满足条件的途经点。
        _ => Plan::Fallback {
            reason: Reason::BidirectionalUnsupported,
            culprit: Culprit::Waypoint(
                views
                    .iter()
                    .position(|view| view.capability != Capability::Supported)
                    .unwrap_or(0),
            ),
        },
    }
}

/// 判定一个已确定目的的双向路径，按 §17.2.3 的迟滞提交。
fn judge(entry: &mut Entry, caps: &CapCache, encrypted: bool, facts: &dyn Facts, now: Instant) {
    let candidate = plan(entry, caps, encrypted, facts);
    commit(entry, candidate, false, now);
}

/// 重新判定一条双向路径：`to_peer` 判定一次，`to_subnet` 对每个已出现过的网关
/// 各判定一次，久未使用的网关状态丢弃。
pub(super) fn evaluate(
    entry: &mut Entry,
    caps: &CapCache,
    encrypted: bool,
    facts: &dyn Facts,
    now: Instant,
) {
    entry
        .tracked
        .retain(|_, tracked| now.saturating_duration_since(tracked.last) < TRACK_LIMIT);
    match entry.path.target {
        PathTarget::Peer(address) => {
            entry.destination = single(facts.owners(address));
            judge(entry, caps, encrypted, facts, now);
        }
        PathTarget::Subnet(_) => {
            let ids = entry.ids.clone();
            entry.gateways.retain(|_, gateway| {
                gateway
                    .used
                    .is_some_and(|used| now.saturating_duration_since(used) < USED_WINDOW)
            });
            for gateway in entry.gateways.values_mut() {
                gateway.ids.clone_from(&ids);
                judge(gateway, caps, encrypted, facts, now);
            }
        }
    }
}

/// 所选配置、途经点顺序和目的节点的版本，变化时旧登记被撤销。
///
/// `DefaultHasher` 的算法不保证跨 Rust 版本稳定，所以这个值只在本进程内比较，
/// 不得持久化、写入日志或发送到线上。
fn revision(path: &CustomPath, waypoints: &[u32], destination: u32) -> u64 {
    let mut hasher = DefaultHasher::new();
    waypoint::status_id(&path.target).hash(&mut hasher);
    path.via.hash(&mut hasher);
    waypoints.hash(&mut hasher);
    destination.hash(&mut hasher);
    hasher.finish()
}

impl PathRuntime {
    /// 双向路径对发往节点 `b` 的 `destination` 的选路：该网关（`to_peer` 为
    /// 成员本身）的状态为 `active` 时走双向，否则走默认路径。
    pub(super) fn bidirectional_outbound(
        &mut self,
        index: usize,
        destination: IpAddr,
        member: bool,
        b: u32,
        facts: &dyn Facts,
        now: Instant,
    ) -> Outbound {
        let Self {
            entries,
            caps,
            encrypted,
            ..
        } = self;
        let entry = &mut entries[index];
        entry.used = Some(now);
        if !member {
            entry.track(destination, b, now);
        }
        if matches!(entry.path.target, PathTarget::Subnet(_)) {
            if !entry.gateways.contains_key(&b) {
                let mut gateway = Entry::new(entry.path.clone(), now);
                gateway.destination = Some(b);
                gateway.ids.clone_from(&entry.ids);
                judge(&mut gateway, caps, *encrypted, facts, now);
                entry.gateways.insert(b, gateway);
            }
            if let Some(gateway) = entry.gateways.get_mut(&b) {
                gateway.used = Some(now);
            }
        }
        let entry: &Entry = entry;
        let holder = match entry.path.target {
            PathTarget::Peer(_) if entry.destination == Some(b) => entry,
            // 成员的所有者尚未判定或不可达：路径未生效，按流固定默认选路。
            PathTarget::Peer(_) if entry.destination.is_none() => {
                return Outbound::bidirectional_fallback(false);
            }
            // 成员的所有者与本包的 B 不一致（两次判定之间的窗口）：旧登记与流作废，
            // 仍交给节点按流固定模式，不裸走默认选路而绕过固定表与冻结（§17.2.9）。
            PathTarget::Peer(_) => return Outbound::bidirectional_fallback(true),
            PathTarget::Subnet(_) => match entry.gateways.get(&b) {
                Some(gateway) => gateway,
                None => return Outbound::DEFAULT,
            },
        };
        match &holder.plan {
            Plan::Strict(waypoints) => Outbound {
                route: Route::Bidirectional(BidirectionalRoute {
                    revision: revision(&holder.path, waypoints, b),
                    waypoints: waypoints.clone(),
                    destination: b,
                }),
                mss: None,
            },
            // 不是 `Strict`：交给节点按流固定模式，不裸走默认选路（§17.2.9 回落）。
            // 只有明确的原因才清除已转换的流；能力查询未完成、失败或超时（`Pending`、
            // `Unknown`）只冻结，查询恢复后流继续（§17.2.9 回落）。
            Plan::Fallback {
                reason: Reason::BidirectionalUnsupported,
                culprit,
            } => {
                let explicit = !*encrypted
                    || !facts.secure_mode()
                    || match culprit {
                        Culprit::Waypoint(position) => {
                            let views = views(holder, caps, *encrypted, facts, b, true);
                            views.get(*position).is_some_and(|view| {
                                matches!(
                                    view.capability,
                                    Capability::Unsupported | Capability::NotRelay
                                )
                            })
                        }
                        Culprit::Destination => false,
                    };
                Outbound::bidirectional_fallback(explicit)
            }
            _ => Outbound::bidirectional_fallback(false),
        }
    }
}

/// 填入双向路径的 `destinationStates`。
///
/// - `to_subnet`：已跟踪的实际目的按网关汇总，顶层状态改为 `scoped` 或 `mixed`，
///   不带原因；等待登记的目的暂不列出。
/// - `to_peer`：只列经该成员转发的子网目的（没有则为空数组）；顶层状态取该成员本身
///   的登记结果：已登记保持 `active`，被拒绝、不可用或容量不足为 `fallback` 并带原因，
///   登记未完成为 `fallback`（`bidirectional_unavailable`），尚未尝试登记时保持
///   路径判定。
pub(super) fn describe(
    entry: &Entry,
    status: &mut PathStatus,
    facts: &dyn Facts,
    registration: &dyn Fn(Target) -> Registration,
    now: Instant,
) {
    let mut states: Vec<DestinationState> = Vec::new();
    for (&destination, tracked) in &entry.tracked {
        let result = registration(Target::Subnet(destination));
        let idle = now.saturating_duration_since(tracked.last) >= USED_WINDOW;
        if idle && result != Registration::Registered {
            continue;
        }
        let holder = match entry.path.target {
            PathTarget::Peer(_) => Some(entry),
            PathTarget::Subnet(_) => entry.gateways.get(&tracked.gateway),
        };
        let Some(holder) = holder else {
            continue;
        };
        let outcome = match &holder.plan {
            Plan::Strict(waypoints) => match result {
                Registration::Registered => Some(("active", None, None)),
                Registration::Refused(reason) => Some((
                    "fallback",
                    Some(reason),
                    waypoints.last().and_then(|id| facts.address(*id)),
                )),
                Registration::Waiting | Registration::Unknown => None,
            },
            Plan::Fallback { reason, culprit } => {
                let named = match culprit {
                    Culprit::Waypoint(at) => entry.path.via.get(*at).copied(),
                    Culprit::Destination => facts.address(tracked.gateway),
                };
                Some(("fallback", Some(*reason), named))
            }
            _ => None,
        };
        let Some((state, reason, unreachable)) = outcome else {
            continue;
        };
        let gateway = facts.address(tracked.gateway);
        match states.iter_mut().find(|item| {
            (item.gateway, item.state, item.reason, item.unreachable)
                == (gateway, state, reason, unreachable)
        }) {
            Some(item) => item.count += 1,
            None => states.push(DestinationState {
                gateway,
                state,
                reason,
                unreachable,
                count: 1,
            }),
        }
    }
    if let (PathTarget::Peer(address), Plan::Strict(waypoints)) = (entry.path.target, &entry.plan) {
        let refused = match registration(Target::Peer(address)) {
            Registration::Registered | Registration::Unknown => None,
            Registration::Waiting => Some((Reason::BidirectionalUnavailable, None)),
            Registration::Refused(reason) => {
                Some((reason, waypoints.last().and_then(|id| facts.address(*id))))
            }
        };
        if let Some((reason, unreachable)) = refused {
            status.state = "fallback";
            status.reason = Some(reason);
            status.unreachable = unreachable;
        }
    }
    if matches!(entry.path.target, PathTarget::Subnet(_)) {
        let mixed = states
            .windows(2)
            .any(|pair| (pair[0].state, pair[0].reason) != (pair[1].state, pair[1].reason));
        status.state = if mixed { "mixed" } else { "scoped" };
        status.reason = None;
        status.unreachable = None;
    }
    status.destinations = Some(states);
}
