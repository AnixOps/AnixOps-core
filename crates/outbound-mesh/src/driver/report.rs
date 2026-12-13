//! Status and warning text derived from the node state.

use super::NatStatus;
use crate::net::IpNet;
use crate::node::{Node, RefusalInfo};
use crate::stun::NatClass;

/// The warning line for a refusal; never carries the network secret.
pub(super) fn refusal_warning(network: &str, info: &RefusalInfo) -> String {
    let remote = info.remote.map_or_else(
        || "an unknown address".to_owned(),
        |address| address.to_string(),
    );
    format!(
        "mesh: warning: network {network}: refused {remote}: {}: {}",
        info.kind.code(),
        info.kind.explain()
    )
}

/// The NAT of `node` for the status.
pub(super) fn nat_status(node: &Node) -> NatStatus {
    let info = node.nat_info();
    NatStatus {
        class: NatClass::from_wire(info.nat_type).as_str(),
        code: info.nat_type,
        mapped_v4: info.mapped_v4,
        mapped_v6: info.mapped_v6,
        checked_at: info.checked_at.map(|(seconds, _)| seconds),
    }
}

/// Accepted subnets overlapping this node's networks. The range of a host
/// group this node is a gateway of is not one: the other gateway
/// advertising it is expected (spec §15.7 rule 5).
pub(super) fn overlaps(node: &Node) -> Vec<IpNet> {
    let groups: Vec<IpNet> = node
        .settings()
        .gateway_groups()
        .into_iter()
        .map(|(group, _)| group.cidr)
        .collect();
    let mut nets: Vec<IpNet> = node
        .route_table()
        .local_conflicts()
        .into_iter()
        .map(|(_, net)| net)
        .filter(|net| !groups.contains(net))
        .collect();
    nets.sort_by_key(ToString::to_string);
    nets.dedup();
    nets
}
