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
    ) -> Result<(), RegistrationRouteError> {
        use RegistrationRouteError::{Denied as Refused, Unavailable};

        let final_peer = request.final_peer_id;
        let address = match request.target {
            Target::Peer(address) | Target::Subnet(address) => address,
        };
        if self.routes.is_flood(address) {
            return Err(Refused);
        }
        if self.withdrawn || (!address.is_ipv4() && self.settings.address_v6.is_none()) {
            return Err(Unavailable);
        }
        let latency = self.settings.route_policy == RoutePolicy::Latency;
        let reachable = |peer| self.next_hop_conn(peer, latency).is_some();
        if !reachable(source) || !reachable(final_peer) {
            return Err(Unavailable);
        }
        // 同一最长前缀有多个可用通告者时，接受发起端选择的通告者。
        let distance = |peer: PeerId| reachable(peer.0).then_some(u32::from(peer.0 != final_peer));
        let (advertiser, prefix) = self
            .routes
            .lookup_route_by(address, distance)
            .map_err(|reason| match reason {
                Denied::NoRoute => Unavailable,
                _ => Refused,
            })?;
        if advertiser != PeerId(final_peer) {
            return Err(Refused);
        }
        match (request.target, prefix) {
            (Target::Peer(_), None) if facts!(self).owners(address) == [final_peer] => Ok(()),
            (Target::Subnet(_), Some(prefix)) => {
                RouteTable::check_advertised_subnet(&prefix, address).map_err(|_| Refused)
            }
            _ => Err(Refused),
        }
    }

    pub(in crate::node) fn check_mesh_delivery(
        &self,
        peer: PeerId,
        payload: &[u8],
    ) -> Result<(), Denied> {
        self.routes.check_incoming(peer, payload)?;
        if self.local_networks.is_empty() || !self.routes.carries_subnets() {
            return Ok(());
        }
        let destination = packet::addresses(payload)
            .map_err(Denied::Malformed)?
            .destination;
        if self
            .routes
            .lan_directed_broadcast(destination, &self.local_networks)
        {
            return Err(Denied::NotForUs);
        }
        Ok(())
    }
}
