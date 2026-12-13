//! Status and warning text derived from the node state.

use super::NatStatus;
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
