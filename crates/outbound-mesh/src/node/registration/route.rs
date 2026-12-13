use super::*;
use crate::packet;

pub(super) enum RegistrationRouteError {
    Denied,
    Unavailable,
}

impl Node {
    pub(super) fn registration_route(
        &self,
        source: u32,
        request: Registration,
    ) -> Result<[u8; LEN], RegistrationRouteError> {
        use RegistrationRouteError::{Denied as Refused, Unavailable};

        if self.routes.is_flood(target_address(request.target)) {
            return Err(Refused);
        }
        if self.waits_for_native_keys() || !self.registration_reachable(source) {
            return Err(Unavailable);
        }
        self.registration_target(request)
    }

    fn registration_reachable(&self, peer: u32) -> bool {
        let latency = self.settings.route_policy == RoutePolicy::Latency;
        self.next_hop_conn(peer, latency).is_some()
    }

    fn registration_target(
        &self,
        request: Registration,
    ) -> Result<[u8; LEN], RegistrationRouteError> {
        use RegistrationRouteError::{Denied as Refused, Unavailable};

        let final_peer = PeerId(request.final_peer_id);
        let address = target_address(request.target);
        if self.withdrawn
            || (!address.is_ipv4() && self.settings.address_v6.is_none())
            || !self.registration_reachable(final_peer.0)
        {
            return Err(Unavailable);
        }
        // 同一最长前缀有多个可用通告者时，接受发起端选择的通告者。
        let distance = |peer: PeerId| {
            self.registration_reachable(peer.0)
                .then_some(u32::from(peer != final_peer))
        };
        let (advertiser, prefix) =
            self.routes
                .lookup_route_by(address, distance)
                .map_err(|reason| match reason {
                    Denied::NoRoute => Unavailable,
                    _ => Refused,
                })?;
        if advertiser != final_peer {
            return Err(Refused);
        }
        match (request.target, prefix) {
            (Target::Peer(_), None) => {
                // 路由表可能只保留一个地址拥有者，原通告仍须核对有无冲突。
                let metric = self.policy_metric();
                let mut owners = self
                    .sync
                    .infos()
                    .filter(|info| info.peer_id != self.local.id)
                    .filter(|info| info_addresses(info).any(|own| own == address))
                    .map(|info| PeerId(info.peer_id))
                    .filter(|peer| {
                        self.conns.values().any(|conn| conn.peer == Some(peer.0))
                            || self.cached_next_hop(metric, peer.0).is_some()
                    });
                if owners.next() == Some(final_peer) && owners.next().is_none() {
                    Ok(())
                } else {
                    Err(Refused)
                }
            }
            (Target::Subnet(_), Some(prefix)) => {
                RouteTable::check_advertised_subnet(&prefix, address).map_err(|_| Refused)
            }
            _ => Err(Refused),
        }?;
        // 地址和节点编号可被另一身份接用，登记只对当前目的公钥有效。
        let key = self.peer_static(final_peer.0).ok_or(Refused)?;
        let bound = self.bound_key(final_peer.0);
        if self.settings.admits(&key) && bound.is_none_or(|bound| bound == key) {
            Ok(key)
        } else {
            Err(Refused)
        }
    }

    pub(in crate::node) fn revalidate_registrations(&self, now: Instant) {
        let serving = !self.withdrawn && !self.waits_for_native_keys();
        let mut authority = self.waypoint_authority();
        authority
            .leases
            .retain_registrations(now, |owner, request, destination| {
                serving
                    && self.settings.admits(&owner)
                    && destination.is_some()
                    && self.registration_target(request).ok() == destination
            });
        authority.sync_nat(now);
    }

    pub(in crate::node) fn check_mesh_delivery(
        &self,
        peer: PeerId,
        payload: &[u8],
    ) -> Result<(), Denied> {
        self.routes.check_incoming(peer, payload)?;
        if !self.routes.carries_subnets() {
            return Ok(());
        }
        let destination = packet::addresses(payload)
            .map_err(Denied::Malformed)?
            .destination;
        self.routes.check_lan_delivery(
            destination,
            self.local_networks_read
                .then_some(self.local_networks.as_slice()),
        )
    }
}

fn target_address(target: Target) -> IpAddr {
    match target {
        Target::Peer(address) | Target::Subnet(address) => address,
    }
}
