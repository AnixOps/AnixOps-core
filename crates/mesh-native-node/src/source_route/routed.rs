//! [`PathTopology`] from the route table of §10.

use std::net::IpAddr;

use super::{PathTarget, PathTopology};
use crate::routing::{RouteEnv, RouteSigner, Router};

/// The router and what it needs to answer address lookups.
pub struct RouterTopology<'a, S> {
    pub router: &'a Router<S>,
    pub env: RouteEnv<'a>,
}

impl<S: RouteSigner> PathTopology for RouterTopology<'_, S> {
    fn destination(&self, target: &PathTarget) -> Option<u32> {
        let prefix = match target {
            PathTarget::Node(node) => return Some(*node),
            PathTarget::Subnet(prefix) => prefix,
        };
        // The advertiser of the prefix's first address (§10.7 point 2).
        let encoded = prefix.encode();
        let address = match encoded[0] {
            4 => IpAddr::from(<[u8; 4]>::try_from(&encoded[2..6]).ok()?),
            _ => IpAddr::from(<[u8; 16]>::try_from(&encoded[2..18]).ok()?),
        };
        self.router.lookup_address(&self.env, address)
    }

    fn hops(&self, node: u32) -> Option<u8> {
        let routed = self.router.route(node).map(|route| route.hops.max(1));
        // A neighbor is one hop away, also before it announced itself.
        routed.or_else(|| self.router.next_hop(node).map(|_| 1))
    }

    fn next_hop(&self, node: u32) -> Option<u32> {
        self.router.next_hop(node)
    }
}
