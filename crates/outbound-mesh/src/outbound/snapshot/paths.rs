//! The `paths[]` part of the status snapshot.

use serde_json::{json, Value};

use crate::driver::Snapshot;

use super::address_id;

/// `paths[]`: the custom paths in configuration order, members named by
/// their `id` (`mesh-status.md`, `paths[]`).
pub(super) fn paths(current: &Snapshot) -> Vec<Value> {
    current
        .paths
        .iter()
        .map(|path| {
            let target = match &path.target {
                crate::config::PathTarget::Peer(address) => {
                    json!({ "peer": address_id(current, *address) })
                }
                crate::config::PathTarget::Subnet(subnet) => {
                    json!({ "subnet": subnet.to_string() })
                }
            };
            let mut value = json!({
                "id": path.id,
                "target": target,
                "bidirectional": path.bidirectional,
                "via": path.via.iter().map(|&ip| address_id(current, ip)).collect::<Vec<_>>(),
                "state": path.state,
                "unreachable": path.unreachable.map(|address| address_id(current, address)),
                "reason": path.reason.map(crate::waypoint::Reason::as_str),
            });
            if let Some(destinations) = &path.destinations {
                value["destinationStates"] = destinations
                    .iter()
                    .map(|item| {
                        json!({
                            "gateway": item.gateway.map(|address| address_id(current, address)),
                            "state": item.state,
                            "reason": item.reason.map(crate::waypoint::Reason::as_str),
                            "unreachable": item.unreachable.map(|address| address_id(current, address)),
                            "count": item.count,
                        })
                    })
                    .collect();
            }
            value
        })
        .collect()
}
