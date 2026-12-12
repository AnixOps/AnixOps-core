//! 处理已绑定到安全会话的双向途经点登记请求。

use super::*;
use crate::config::{PathTarget, WaypointGrant};
use crate::rpc::packet::RpcError;
use crate::waypoint::leases::RequestSession;
use crate::waypoint::registration::{
    Registration, Reply, Revoke, Target, RPC_REGISTER, RPC_REVOKE,
};

fn grant_allows(grant: &WaypointGrant, identity: [u8; 32], target: Target) -> bool {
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
                let Some(request) = Registration::decode(body) else {
                    return Ok(Reply::Denied.encode());
                };
                let config = &self.settings.bidirectional_waypoint;
                let grants_target = |grant| grant_allows(grant, session.identity, request.target);
                if !config.enabled || !config.grants().iter().any(grants_target) {
                    return Ok(Reply::Denied.encode());
                }
                if !self.capabilities().bidirectional
                    || !self.registration_route(session.peer, request)
                {
                    return Ok(Reply::Unavailable.encode());
                }
                let reply = self
                    .leases
                    .register(session.identity, request, now, rng)
                    .ok_or_else(|| RpcError::Other("登记不可用".into()))?;
                Ok(reply.encode())
            }
            _ => Err(RpcError::InvalidMethod),
        }
    }

    fn registration_route(&self, source: u32, request: Registration) -> bool {
        let final_peer = request.final_peer_id;
        let address = match request.target {
            Target::Peer(address) | Target::Subnet(address) => address,
        };
        let latency = self.settings.route_policy == RoutePolicy::Latency;
        let reachable = |peer| self.next_hop_conn(peer, latency).is_some();
        let same_family = address.is_ipv4() || self.settings.address_v6.is_some();
        if self.withdrawn || !same_family || self.routes.is_flood(address) {
            return false;
        }
        if !reachable(source) || !reachable(final_peer) {
            return false;
        }
        if matches!(request.target, Target::Peer(_)) && facts!(self).owners(address) != [final_peer]
        {
            return false;
        }
        // 同一最长前缀有多个可用通告者时，接受发起端选择的通告者。
        let distance = |peer: PeerId| reachable(peer.0).then_some(u32::from(peer.0 != final_peer));
        self.routes.lookup_by(address, distance) == Ok(PeerId(final_peer))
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
}
