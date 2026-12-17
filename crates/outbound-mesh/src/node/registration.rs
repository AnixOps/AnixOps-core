//! 处理已绑定到安全会话的双向途经点登记请求。

use super::*;
use crate::config::{PathTarget, WaypointGrant};
use crate::rpc::packet::RpcError;
use crate::waypoint::leases::RequestSession;
use crate::waypoint::registration::{
    Registration, Reply, Revoke, Target, RPC_REGISTER, RPC_REVOKE,
};

mod authority;
mod route;

pub(crate) use authority::WaypointAuthority;
#[cfg(all(test, feature = "runtime"))]
pub(crate) use authority::MAX_LOST;
pub(in crate::node) use route::RegistrationRouteError;

const MEMBER_BUCKETS: usize = crate::secure::session::MAX_SESSIONS;
const TOKEN_INTERVAL: Duration = Duration::from_millis(250);
const BURST: u32 = 8;

/// 每个网络实例独立保存已认证成员的登记操作额度。
#[derive(Default)]
pub(super) struct RegistrationLimiter {
    members: BTreeMap<[u8; LEN], Instant>,
    full_at: BTreeSet<(Instant, [u8; LEN])>,
}

impl RegistrationLimiter {
    pub(super) fn expire(&mut self, now: Instant) {
        while let Some((at, member)) = self.full_at.first().copied().filter(|(at, _)| *at <= now) {
            self.full_at.remove(&(at, member));
            self.members.remove(&member);
        }
    }

    fn take(&mut self, member: [u8; LEN], now: Instant) -> bool {
        let previous = self.members.get(&member).copied();
        if previous.is_none() && self.members.len() >= MEMBER_BUCKETS {
            self.expire(now);
            if self.members.len() >= MEMBER_BUCKETS {
                return false;
            }
        }
        // 每次受理把回满时刻推迟一个令牌间隔，保留不足一个令牌的时间。
        let full_at = previous.unwrap_or(now).max(now) + TOKEN_INTERVAL;
        if full_at.saturating_duration_since(now) > TOKEN_INTERVAL * BURST {
            return false;
        }
        if let Some(previous) = self.members.insert(member, full_at) {
            self.full_at.remove(&(previous, member));
        }
        self.full_at.insert((full_at, member));
        true
    }
}

fn grant_allows(grant: &WaypointGrant, identity: [u8; 32], target: Target) -> bool {
    grant.member_key == identity
        && match (grant.target, target) {
            (PathTarget::Peer(peer), Target::Peer(address)) => peer == address,
            (PathTarget::Subnet(subnet), Target::Subnet(address)) => subnet.contains(address),
            _ => false,
        }
}

impl Node {
    /// 登记开关已开且成员持有覆盖该目标的授权；只有这样的请求才触发能力查询。
    fn registration_granted(&self, identity: [u8; 32], request: Registration) -> bool {
        let authority = self.waypoint_authority();
        authority.config.enabled
            && authority
                .config
                .grants()
                .iter()
                .any(|grant| grant_allows(grant, identity, request.target))
    }

    pub(super) fn serve_registration(
        &mut self,
        session: RequestSession,
        method: u32,
        body: &[u8],
        rng: &dyn SecureRandom,
        now: Instant,
    ) -> Result<Vec<u8>, RpcError> {
        if !self.registration_limit.take(session.identity, now) {
            return Err(RpcError::Other("登记请求过于频繁".into()));
        }
        match method {
            RPC_REVOKE => {
                let Revoke(id) = Revoke::decode(body).ok_or(RpcError::Decode)?;
                // 清除前尽力通知 A（协议 §17.2.9）；失败只计数，租约照常结束。
                let held = self.waypoint_authority().leases.lookup(id, now);
                if let Some(held) = held.filter(|held| held.owner == session.identity) {
                    let destination = held.request.final_peer_id;
                    self.notify_registration_lost(session.peer, destination, id, now);
                }
                let mut authority = self.waypoint_authority();
                authority.leases.revoke(session.identity, id);
                authority.sync_nat(now);
                Ok(Vec::new())
            }
            RPC_REGISTER => {
                let Some(request) = Registration::decode(body).map_err(|_| RpcError::Decode)?
                else {
                    return Ok(Reply::Denied.encode());
                };
                if self.registration_granted(session.identity, request) {
                    self.want_bridge_capability(session.peer, request);
                }
                let mut authority = self.waypoint_authority();
                let config = &authority.config;
                if !config.enabled {
                    return Ok(Reply::Unavailable.encode());
                }
                let grants_target = |grant| grant_allows(grant, session.identity, request.target);
                if !config.grants().iter().any(grants_target) {
                    return Ok(Reply::Denied.encode());
                }
                if !self.capabilities().bidirectional {
                    return Ok(Reply::Unavailable.encode());
                }
                if request.registration_id != 0
                    && !authority
                        .leases
                        .has_registration(session.identity, request, now)
                {
                    // 登记不存在。其他身份或目标的登记也只返回此结果。
                    return Ok(Reply::Denied.encode());
                }
                let destination = match self.registration_route(session.peer, request) {
                    Ok(key) => key,
                    Err(RegistrationRouteError::Denied) => return Ok(Reply::Denied.encode()),
                    Err(RegistrationRouteError::Unavailable) => {
                        return Err(RpcError::Other("登记路由不可用".into()));
                    }
                };
                let reply = authority
                    .leases
                    .register_bound(session.identity, destination, request, now, rng)
                    .ok_or_else(|| RpcError::Other("登记失败".into()))?;
                Ok(reply.encode())
            }
            _ => Err(RpcError::InvalidMethod),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_is_limited_to_the_authenticated_identity_and_target_kind() {
        let grant = WaypointGrant {
            member_key: [1; 32],
            target: PathTarget::Subnet(IpNet::parse("198.51.100.0/25").unwrap()),
        };
        let host = "198.51.100.8".parse().unwrap();
        let allows = |member, target| grant_allows(&grant, [member; 32], target);
        assert!(allows(1, Target::Subnet(host)));
        assert!(!allows(2, Target::Subnet(host)));
        assert!(!allows(1, Target::Peer(host)));
        assert!(!allows(
            1,
            Target::Subnet("198.51.100.130".parse().unwrap())
        ));
    }

    #[test]
    fn rejected_requests_preserve_fractional_refill_credit() {
        let now = Instant::now();
        let mut limiter = RegistrationLimiter::default();
        let member = [1; LEN];
        for _ in 0..8 {
            assert!(limiter.take(member, now));
        }
        for millis in [250, 500, 750, 1000] {
            let ready = now + Duration::from_millis(millis);
            assert!(!limiter.take(member, ready - Duration::from_nanos(1)));
            assert!(limiter.take(member, ready));
            assert!(!limiter.take(member, ready));
        }
    }

    #[test]
    fn a_full_limiter_reclaims_only_buckets_that_have_refilled() {
        let now = Instant::now();
        let mut limiter = RegistrationLimiter::default();
        for index in 1..=MEMBER_BUCKETS {
            let mut member = [0; LEN];
            member[..8].copy_from_slice(&(index as u64).to_le_bytes());
            assert!(limiter.take(member, now));
        }
        let new_member = [0; LEN];
        let ready = now + TOKEN_INTERVAL;
        assert!(!limiter.take(new_member, ready - Duration::from_nanos(1)));
        assert_eq!(limiter.members.len(), MEMBER_BUCKETS);
        assert_eq!(limiter.full_at.len(), MEMBER_BUCKETS);
        assert!(limiter.take(new_member, ready));
        assert_eq!(limiter.members.len(), 1);
        limiter.expire(ready + TOKEN_INTERVAL);
        assert!(limiter.members.is_empty() && limiter.full_at.is_empty());
    }
}
