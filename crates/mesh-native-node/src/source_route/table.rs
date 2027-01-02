//! The routes the manager applies to the inner packets it originates (§6.1).

use std::collections::BTreeMap;
use std::net::IpAddr;

use super::PathTarget;

/// How the packets of one path travel.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SourceRoute {
    /// By default routing: pending or fallen back.
    Usual,
    /// Through these waypoints, in order, up to the packet's destination. A
    /// strict path drops the packet if the first link is down.
    Via { waypoints: Vec<u32>, strict: bool },
    /// Not at all: a strict path that is not active.
    Blocked,
}

#[derive(Default)]
pub(crate) struct SourceTable {
    paths: BTreeMap<u32, (PathTarget, SourceRoute)>,
}

impl SourceTable {
    pub fn set(&mut self, route_id: u32, entry: Option<(PathTarget, SourceRoute)>) {
        match entry {
            Some(entry) => self.paths.insert(route_id, entry),
            None => self.paths.remove(&route_id),
        };
    }

    /// The route of one packet for `node`: the longest subnet path covering its
    /// destination, else the path to the node (`intranet-mesh.md` §17.2.2).
    pub fn select(&self, node: u32, packet: &[u8]) -> Option<&SourceRoute> {
        let address = destination(packet);
        let subnet = self
            .paths
            .values()
            .filter_map(|(target, route)| match target {
                PathTarget::Subnet(prefix) if address.is_some_and(|a| prefix.covers(a)) => {
                    Some((prefix.prefix_len(), route))
                }
                _ => None,
            })
            .max_by_key(|&(len, _)| len)
            .map(|(_, route)| route);
        subnet.or_else(|| {
            self.paths
                .values()
                .find(|(target, _)| *target == PathTarget::Node(node))
                .map(|(_, route)| route)
        })
    }
}

/// The destination address of an inner packet, unchecked.
fn destination(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 => <[u8; 4]>::try_from(packet.get(16..20)?)
            .ok()
            .map(IpAddr::from),
        6 => <[u8; 16]>::try_from(packet.get(24..40)?)
            .ok()
            .map(IpAddr::from),
        _ => None,
    }
}
