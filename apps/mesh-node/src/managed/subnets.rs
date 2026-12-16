//! The virtual subnets the managed networks of this process occupy: no two
//! networks share one (spec §15.4), or packets for one would go into the
//! other. A network whose address the node chooses (spec §15.10.3) occupies
//! the range it installed, not the placeholder its settings carry.

use outbound_mesh::status::FailureCode;
use outbound_mesh::{IpNet, MeshSettings};

use super::{Instance, State};

/// The addresses, with prefixes, that `settings` carries: a family whose
/// address is still to be chosen has none (its placeholder is not one).
fn fixed(settings: &MeshSettings) -> Vec<IpNet> {
    let mut nets = Vec::new();
    if !settings.auto_pending(true) {
        nets.push(settings.address);
    }
    nets.extend(settings.address_v6);
    nets
}

/// What `instance` occupies now, as addresses with prefixes: its settings'
/// fixed ones, and for a running network the ones its node installed (the
/// latest snapshot), which an automatic network picked itself.
pub(super) fn in_use(instance: &Instance) -> Vec<IpNet> {
    let mut nets = fixed(&instance.settings);
    if let State::Running(running) = &instance.state {
        for net in &running.snapshot.borrow().own_networks {
            if !nets.contains(net) {
                nets.push(*net);
            }
        }
    }
    nets
}

/// Why a network cannot start next to the running ones whose virtual
/// subnets are `occupied`: the same virtual address (`address_in_use`), or
/// overlapping subnets (`route_overlap`, the subnet as detail). A family
/// whose address is still to be chosen has no subnet to clash yet.
pub(super) fn clash(
    settings: &MeshSettings,
    occupied: &[IpNet],
) -> Option<(FailureCode, String)> {
    for own in fixed(settings) {
        for other in occupied {
            if other.address() == own.address() {
                return Some((FailureCode::AddressInUse, own.address().to_string()));
            }
            if other.trunc().overlaps(&own.trunc()) {
                return Some((FailureCode::RouteOverlap, own.trunc().to_string()));
            }
        }
    }
    None
}
