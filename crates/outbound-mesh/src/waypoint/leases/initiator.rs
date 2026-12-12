//! 发起端按实际目的维护双向登记。调用方负责验证选路和执行返回的操作。

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Instant;

use super::super::registration::{Registration, Reply, Revoke, Target};
use super::super::Reason;
use super::{ClientLease, Pending, PendingOutcome, RequestSession, LIFETIME};

const MAX_PER_WAYPOINT: usize = 64;
static PROCESS_DESTINATIONS: LazyLock<Arc<AtomicUsize>> = LazyLock::new(Arc::default);
type Waypoint = Option<[u8; 32]>;

/// 调用方为当前实际目的核实的网关、所用路径及认证会话。
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// 仅在确认末端及路径能力、实际地址归属和发起成员授权后传入。
    /// 路径标识须反映所选配置及实际途经点顺序。普通子网通告不足以证明授权。
    Verified {
        gateway: u32,
        path_revision: u64,
        session: RequestSession,
    },
    /// 无法核实授权时使用拒绝原因。无有效途经点时使用空份额。
    Fallback { waypoint: Waypoint, reason: Reason },
}

impl Route {
    fn waypoint(self) -> Waypoint {
        match self {
            Self::Verified { session, .. } => Some(session.identity),
            Self::Fallback { waypoint, .. } => waypoint,
        }
    }
}

/// 登记阶段的状态。已登记的目的还须通过探测和转发检查。
#[derive(Default)]
pub enum State {
    #[default]
    Untracked,
    Pending,
    Registered { id: u64, scope: u64 },
    Fallback(Reason),
}

/// 令牌仅用于本表内 RPC 关联。发送及接收须绑定指定会话。
pub struct Request {
    pub token: u64,
    pub session: RequestSession,
    pub registration: Registration,
}

/// 立即废止此目的的旧流关联，并按仍可用的旧会话尽力撤销登记。
pub struct Retired {
    pub target: Target,
    pub scope: u64,
    pub revoke: Option<(RequestSession, Revoke)>,
}

/// 若同一途经点需要撤销及重新登记，须先确认旧登记已撤销或已失效。
#[derive(Default)]
#[must_use]
pub struct Update {
    pub state: State,
    pub retired: Option<Retired>,
    pub request: Option<Request>,
}

enum Grant {
    Duplicate { id: u64, expires_at: Instant },
    Active(ClientLease),
    Expired(u64),
}

impl Grant {
    fn id(&self) -> u64 {
        match self {
            Self::Duplicate { id, .. } | Self::Expired(id) => *id,
            Self::Active(lease) => lease.id,
        }
    }

    fn needs_retirement(&self, now: Instant) -> bool {
        match self {
            Self::Duplicate { expires_at, .. } => now >= *expires_at,
            Self::Active(lease) => lease.registration_id(now).is_none(),
            Self::Expired(_) => false,
        }
    }
}

struct Destination {
    route: Route,
    scope: u64,
    last_used: Instant,
    has_flows: bool,
    grant: Option<Grant>,
    pending: Option<(u64, Pending)>,
    failure: Option<Reason>,
}

impl Destination {
    fn idle(&self, target: Target, now: Instant) -> bool {
        let active = match &self.grant {
            Some(Grant::Active(lease)) => lease.registration_id(now).is_some(),
            _ => false,
        };
        let live_flows = self.has_flows && active;
        matches!(target, Target::Subnet(_)) && !live_flows && now >= self.last_used + LIFETIME
    }

    fn take_grant(&mut self, target: Target) -> Retired {
        self.has_flows = false;
        let revoke = match (self.route, self.grant.take()) {
            (Route::Verified { session, .. }, Some(grant)) => Some((session, Revoke(grant.id()))),
            _ => None,
        };
        Retired {
            target,
            scope: self.scope,
            revoke,
        }
    }

    fn expire(&mut self, target: Target, now: Instant, sequence: &mut u64) -> Option<Retired> {
        let grant = self.grant.as_ref().filter(|grant| grant.needs_retirement(now))?;
        self.grant = Some(Grant::Expired(grant.id()));
        self.has_flows = false;
        // 本地保守截止时刻可能早于远端。撤销会使在途续期失效。
        Some(Retired {
            target,
            scope: std::mem::replace(&mut self.scope, next(sequence)),
            revoke: None,
        })
    }

    fn issue(
        &mut self,
        target: Target,
        now: Instant,
        retry: bool,
        sequence: &mut u64,
    ) -> Option<Request> {
        let Route::Verified {
            gateway, session, ..
        } = self.route
        else {
            return None;
        };
        if self.pending.is_some() || (self.failure.is_some() && !retry) {
            return None;
        }
        let id = match &self.grant {
            Some(Grant::Active(lease)) if !lease.renewal_due(now) && self.failure.is_none() => {
                return None;
            }
            Some(Grant::Expired(_)) | None => 0,
            Some(grant) => grant.id(),
        };
        let token = next(sequence);
        self.pending = Some((
            token,
            Pending {
                session,
                registration_id: id,
                sent_at: now,
            },
        ));
        Some(Request {
            token,
            session,
            registration: Registration {
                final_peer_id: gateway,
                target,
                registration_id: id,
            },
        })
    }

    fn state(&self) -> State {
        if let Route::Fallback { reason, .. } = self.route {
            return State::Fallback(reason);
        }
        match (&self.grant, self.failure) {
            (_, Some(reason)) => State::Fallback(reason),
            (Some(Grant::Active(lease)), None) => State::Registered {
                id: lease.id,
                scope: self.scope,
            },
            _ => State::Pending,
        }
    }
}

fn next(sequence: &mut u64) -> u64 {
    let id = *sequence;
    *sequence = id.checked_add(1).expect("目的状态编号耗尽");
    id
}

/// 一个网络实例的发起端登记表。子网目的份额包含等待登记及回落的项。
pub struct Destinations {
    pool: Arc<AtomicUsize>,
    slots: HashMap<Target, Destination>,
    counts: HashMap<Waypoint, usize>,
    sequence: u64,
}

impl Default for Destinations {
    fn default() -> Self {
        Self::with_pool(Arc::clone(&PROCESS_DESTINATIONS))
    }
}

impl Destinations {
    fn with_pool(pool: Arc<AtomicUsize>) -> Self {
        Self {
            pool,
            slots: HashMap::new(),
            counts: HashMap::new(),
            sequence: 0,
        }
    }

    fn insert(
        &mut self,
        target: Target,
        route: Route,
        last_used: Instant,
    ) -> Result<Option<Retired>, ()> {
        if matches!(target, Target::Subnet(_)) {
            let waypoint = route.waypoint();
            let previous = self.slots.get(&target).map(|slot| slot.route.waypoint());
            if previous != Some(waypoint) {
                let count = self.counts.get(&waypoint).copied().unwrap_or(0);
                if count >= MAX_PER_WAYPOINT {
                    return Err(());
                }
                if let Some(previous) = previous {
                    self.release_waypoint(previous);
                } else {
                    self.pool
                        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                            (used < super::MAX_PER_PROCESS).then_some(used + 1)
                        })
                        .map_err(|_| ())?;
                }
                self.counts.insert(waypoint, count + 1);
            }
        }
        let slot = Destination {
            route,
            scope: next(&mut self.sequence),
            last_used,
            has_flows: false,
            grant: None,
            pending: None,
            failure: None,
        };
        let previous = self.slots.insert(target, slot);
        Ok(previous.map(|mut old| old.take_grant(target)))
    }

    /// 首次子网流量或成员能力确认时创建目的，并记录实际活动。
    /// 使用与当前选路一致的规范化原始目的作为键。
    pub fn observe(&mut self, target: Target, route: Route, now: Instant) -> Update {
        self.advance(target, route, now, true, false)
    }

    /// 发送、交付回包及定期续期前复核现有目的，不创建从未有流量的目的。
    pub fn refresh(&mut self, target: Target, route: Route, now: Instant) -> Update {
        self.advance(target, route, now, false, false)
    }

    /// 调度器按回落原因等待后重试；同一目的最多一个待响应请求。
    pub fn retry(&mut self, target: Target, route: Route, now: Instant) -> Update {
        self.advance(target, route, now, false, true)
    }

    fn advance(
        &mut self,
        target: Target,
        route: Route,
        now: Instant,
        used: bool,
        retry: bool,
    ) -> Update {
        let last_used = match self.slots.get(&target) {
            Some(slot) if slot.idle(target, now) => {
                if !used {
                    return self.clear(target, State::Untracked);
                }
                Some(now)
            }
            Some(slot) if slot.route != route => {
                if !used
                    && matches!(target, Target::Subnet(_))
                    && now >= slot.last_used + LIFETIME
                {
                    return self.clear(target, State::Untracked);
                }
                Some(if used { now } else { slot.last_used })
            }
            None => used.then_some(now),
            Some(_) => None,
        };
        let retired = match last_used.map(|last_used| self.insert(target, route, last_used)) {
            Some(Ok(retired)) => retired,
            Some(Err(())) => {
                return self.clear(target, State::Fallback(Reason::BidirectionalCapacity));
            }
            None => None,
        };
        let Some(slot) = self.slots.get_mut(&target) else {
            return Update::default();
        };
        if used {
            slot.last_used = now;
        }
        let retired = retired.or_else(|| slot.expire(target, now, &mut self.sequence));
        if slot
            .pending
            .as_ref()
            .is_some_and(|(_, pending)| now >= pending.sent_at + LIFETIME)
        {
            slot.pending = None;
            slot.failure = Some(Reason::BidirectionalUnavailable);
        }
        let request = slot.issue(target, now, retry, &mut self.sequence);
        Update {
            state: slot.state(),
            retired,
            request,
        }
    }

    /// 仅处理当前目的、请求和会话的响应。超时传入空会话及空响应。
    /// 不匹配的响应返回空更新，保留当前状态。
    pub fn finish(
        &mut self,
        target: Target,
        route: Route,
        token: u64,
        session: Option<RequestSession>,
        reply: Option<Reply>,
        now: Instant,
    ) -> Update {
        let Some(slot) = self.slots.get_mut(&target) else {
            return Update::default();
        };
        let matches = slot.pending.as_ref().is_some_and(|(expected, pending)| {
            *expected == token
                && (session == Some(pending.session) || (session.is_none() && reply.is_none()))
        });
        if !matches {
            return Update::default();
        }
        let (_, pending) = slot.pending.take().expect("已匹配待处理请求");
        let origin = pending.session;
        let outcome = pending.finish(session, reply, now);
        if slot.route != route || slot.idle(target, now) {
            let mut update = self.refresh(target, route, now);
            let id = match outcome {
                Ok(PendingOutcome::Active(lease)) => Some(lease.id),
                Ok(PendingOutcome::Renew { id, .. }) => Some(id),
                Err(_) => None,
            };
            if let (Some(retired), Some(id)) = (&mut update.retired, id) {
                retired.revoke = Some((origin, Revoke(id)));
            }
            return update;
        }
        let mut retired = slot.expire(target, now, &mut self.sequence);
        match outcome {
            Ok(PendingOutcome::Active(lease)) => {
                slot.grant = Some(Grant::Active(lease));
                slot.failure = None;
            }
            Ok(PendingOutcome::Renew { id, expires_at, .. }) => {
                slot.grant = Some(Grant::Duplicate { id, expires_at });
                slot.failure = None;
            }
            Err(reason) => {
                if reason == Reason::BidirectionalDenied
                    && matches!(slot.grant, Some(Grant::Active(_) | Grant::Duplicate { .. }))
                {
                    retired = Some(slot.take_grant(target));
                    slot.scope = next(&mut self.sequence);
                }
                slot.failure = Some(reason);
            }
        }
        let request = slot.issue(target, now, false, &mut self.sequence);
        Update {
            state: slot.state(),
            retired,
            request,
        }
    }

    /// 调用方仅为仍关联到同一登记范围的流更新存活标记。
    pub fn set_has_flows(&mut self, target: Target, scope: u64, has_flows: bool) -> bool {
        let Some(slot) = self.slots.get_mut(&target) else {
            return false;
        };
        if slot.scope != scope || !matches!(slot.grant, Some(Grant::Active(_))) {
            return false;
        }
        slot.has_flows = has_flows;
        true
    }

    /// 移除路径、撤回授权或关闭双向时，立即清理指定目的。
    pub fn remove(&mut self, target: Target) -> Option<Retired> {
        let mut slot = self.slots.remove(&target)?;
        if matches!(target, Target::Subnet(_)) {
            self.release_waypoint(slot.route.waypoint());
            self.pool.fetch_sub(1, Ordering::Relaxed);
        }
        Some(slot.take_grant(target))
    }

    fn release_waypoint(&mut self, waypoint: Waypoint) {
        let count = self.counts.get_mut(&waypoint).expect("子网目的须持有份额");
        *count -= 1;
        if *count == 0 {
            self.counts.remove(&waypoint);
        }
    }

    fn clear(&mut self, target: Target, state: State) -> Update {
        Update {
            state,
            retired: self.remove(target),
            request: None,
        }
    }

    /// 定期清理无流且 60 秒未使用的子网目的，释放登记和份额。
    pub fn prune_idle(&mut self, now: Instant) -> Vec<Retired> {
        let idle: Vec<_> = self
            .slots
            .iter()
            .filter_map(|(&target, slot)| slot.idle(target, now).then_some(target))
            .collect();
        idle.into_iter()
            .filter_map(|target| self.remove(target))
            .collect()
    }
}

impl Drop for Destinations {
    fn drop(&mut self) {
        self.pool
            .fetch_sub(self.counts.values().sum(), Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests;
