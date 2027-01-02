//! Which node an inner address belongs to (§10.7 point 2). The mapping comes
//! from the graph; routing only says whether and how far a node is.

use std::cmp::Reverse;
use std::net::IpAddr;

use super::announce::{advertise_digest, Subject};
use super::table::Dest;
use super::{RouteEnv, RouteSigner, Router};

impl<S: RouteSigner> Router<S> {
    /// The node packets for `address` belong to: the longest match, and among
    /// several advertisers the nearest.
    pub fn lookup_address(&self, env: &RouteEnv<'_>, address: IpAddr) -> Option<u32> {
        let host = if address.is_ipv4() { 32 } else { 128 };
        let members = env
            .directory
            .owners(address)
            .into_iter()
            .filter(|&(node, len)| len == host || self.advertisement_agrees(env, node))
            .map(|(node, len)| {
                let metric = self.route(node).map_or(u16::MAX, |route| route.metric);
                let metric = if node == self.node_id { 0 } else { metric };
                (len, Reverse(metric), Reverse(node))
            });
        let summaries = self.routes.iter().filter_map(|(dest, entry)| {
            let Dest::Summary(origin, prefix) = *dest else {
                return None;
            };
            let route = entry.route().filter(|_| prefix.covers(address))?;
            Some((prefix.prefix_len(), Reverse(route.metric), Reverse(origin)))
        });
        members
            .chain(summaries)
            .max()
            .map(|(_, _, Reverse(node))| node)
    }

    /// False once the node announced other prefixes than the record's.
    fn advertisement_agrees(&self, env: &RouteEnv<'_>, node: u32) -> bool {
        let announced = self
            .routes
            .get(&Dest::Node(node))
            .and_then(|entry| entry.announced.front())
            .map(|held| held.announcement.subject);
        let Some(Subject::Node { adv_digest }) = announced else {
            return true;
        };
        env.directory
            .member(node)
            .is_some_and(|member| advertise_digest(&member.advertise) == adv_digest)
    }
}
