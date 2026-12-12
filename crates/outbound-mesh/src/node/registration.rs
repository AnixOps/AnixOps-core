//! 处理已绑定到安全会话的双向途经点登记请求。

use super::*;
use crate::config::{PathTarget, WaypointGrant};
use crate::rpc::packet::RpcError;
use crate::waypoint::leases::RequestSession;
use crate::waypoint::registration::{Registration, Reply, Revoke, Target, RPC_REGISTER, RPC_REVOKE};

mod route;

use route::RegistrationRouteError;

pub(super) fn grant_allows(grant: &WaypointGrant, identity: [u8; 32], target: Target) -> bool {
    grant.member_key == identity
        && match (grant.target, target) {
            (PathTarget::Peer(peer), Target::Peer(address)) => peer == address,
            (PathTarget::Subnet(subnet), Target::Subnet(address)) => subnet.contains(address),
            _ => false,
        }
}

impl Node {
    pub(super) fn serve_registration(
        &mut self,
        session: RequestSession,
        method: u32,
        body: &[u8],
        rng: &dyn SecureRandom,
        now: Instant,
    ) -> Result<Vec<u8>, RpcError> {
        match method {
            RPC_REVOKE => {
                let Revoke(id) = Revoke::decode(body).ok_or(RpcError::Decode)?;
                self.leases.revoke(session.identity, id);
                Ok(Vec::new())
            }
            RPC_REGISTER => {
                let Some(request) = Registration::decode(body).map_err(|_| RpcError::Decode)? else {
                    return Ok(Reply::Denied.encode());
                };
                let config = &self.settings.bidirectional_waypoint;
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
                    && !self.leases.has_registration(session.identity, request, now)
                {
                    // 登记不存在。其他身份或目标的登记也只返回此结果。
                    return Ok(Reply::Denied.encode());
                }
                match self.registration_route(session.peer, request) {
                    Ok(()) => {}
                    Err(RegistrationRouteError::Denied) => return Ok(Reply::Denied.encode()),
                    Err(RegistrationRouteError::Unavailable) => {
                        return Err(RpcError::Other("登记路由不可用".into()));
                    }
                }
                let reply = self
                    .leases
                    .register(session.identity, request, now, rng)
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
        assert!(!allows(1, Target::Subnet("198.51.100.130".parse().unwrap())));
    }
}
