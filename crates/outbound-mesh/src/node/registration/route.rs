use super::*;
use crate::packet;
use crate::routes::SubnetRefusal;

#[derive(Debug, PartialEq, Eq)]
pub(in crate::node) enum RegistrationRouteError {
    Denied,
    Unavailable,
}

impl Node {
    pub(in crate::node) fn registration_route(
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
                // 桥接节点按成员名单做访问控制：W 凭 B 的能力应答（字段 5）判定（§17.2.9）。
                let bridge = self.peer_external_bridge(final_peer.0);
                RouteTable::check_advertised_subnet(&prefix, address, bridge).map_err(|refusal| {
                    match refusal {
                        SubnetRefusal::Denied => Refused,
                        SubnetRefusal::Unavailable => Unavailable,
                    }
                })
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

    /// 节点 `peer` 是否声明装有外部桥接（§17.2.4 字段 5）：本节点按自身配置，
    /// 其他节点按能力缓存；`None` 为尚无可用应答。
    fn peer_external_bridge(&self, peer: u32) -> Option<bool> {
        if peer == self.local.id {
            return Some(self.capabilities().external_bridge);
        }
        self.paths.external_bridge(peer)
    }

    /// 子网登记缺少最终节点的能力应答时，按 §17.2.4 向它发起能力查询；应答前
    /// 登记答「不可用」，发起端重试。查询由路径轮询发出并受既有限速约束。
    pub(super) fn want_bridge_capability(&mut self, from: u32, request: Registration) {
        if matches!(request.target, Target::Subnet(_)) {
            let facts = facts!(self);
            self.paths
                .want_capability(request.final_peer_id, from, &facts);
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
