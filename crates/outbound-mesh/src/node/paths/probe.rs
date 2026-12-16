//! The visible path of a single destination lookup (spec §14.1).

#[cfg(feature = "runtime")]
use ring::rand::SystemRandom;

use super::*;
#[cfg(feature = "runtime")]
use crate::driver::PathQuery;
use crate::legacy::cipher::TAIL_LEN;
#[cfg(feature = "runtime")]
use crate::paths::Probe;
use crate::{ProbeDestination, ProbeHop, ProbeHopKind, ProbePath, ResolvedProbe};

impl Node {
    /// Resolves the path for a packet of `packet_len` bytes, including its IP
    /// header. Call for each request. The result can change with the route
    /// table, connections or the effective path, and authorizes no traffic.
    pub fn probe_path(
        &self,
        destination: IpAddr,
        packet_len: usize,
        now: Instant,
    ) -> Option<ProbePath> {
        self.resolved_probe_path(destination, packet_len, now)
            .map(|resolved| resolved.path)
    }

    pub(crate) fn resolved_probe_path(
        &self,
        destination: IpAddr,
        packet_len: usize,
        now: Instant,
    ) -> Option<ResolvedProbe> {
        self.resolve_probe_route(destination, packet_len, now)
            .map(|(resolved, _)| resolved)
    }

    fn resolve_probe_route(
        &self,
        destination: IpAddr,
        packet_len: usize,
        now: Instant,
    ) -> Option<(ResolvedProbe, PathRoute)> {
        let destination = destination.to_canonical();
        if self.routes.is_flood(destination) {
            return None;
        }
        let distances = std::cell::OnceCell::new();
        let peer = self
            .routes
            .lookup_by(destination, |peer| {
                distances
                    .get_or_init(|| self.sync.topology().hop_counts(self.local.id))
                    .get(&peer.0)
                    .copied()
            })
            .ok()?;
        let owner = self.routes.peer(peer)?;
        let member = self.is_member_address(destination);
        let kind = if member {
            ProbeDestination::Member
        } else {
            ProbeDestination::Advertised
        };
        let outbound = if self.paths.paths().is_empty() {
            PathRoute::Default
        } else {
            self.paths.probe_route(
                destination,
                member,
                peer.0,
                owner.addresses,
                &facts!(self),
                now,
            )
        };
        let outbound = self.probe_outbound_route(peer.0, outbound, packet_len, now);
        let same_family = |address: &IpAddr| address.is_ipv6() == destination.is_ipv6();
        let resolved = self.probe_route(peer.0, kind, &outbound, |hop| {
            if member && hop == peer.0 {
                return Some(destination);
            }
            if hop == self.local.id {
                let local = self.settings.local_addresses();
                return local.into_iter().find(same_family);
            }
            self.routes
                .peer(PeerId(hop))?
                .addresses
                .iter()
                .copied()
                .find(same_family)
        })?;
        Some((resolved, outbound))
    }

    /// Measures a hop using a new one-way type-40 Probe on the effective route.
    #[cfg(feature = "runtime")]
    pub(crate) fn sample_waypoint(&mut self, query: PathQuery, now: Instant) {
        let Some((expected, hop, deadline)) = query.sample else {
            return;
        };
        if deadline <= now || query.reply.is_closed() {
            return;
        }
        let Some((current, PathRoute::Encapsulate(waypoints))) =
            self.resolve_probe_route(query.destination, query.packet_len, now)
        else {
            return;
        };
        let Some(target) = sample_target(&current, hop) else {
            return;
        };
        let Some((&first, remaining)) = waypoints.split_first() else {
            return;
        };
        // A diagnostic packet must leave now, without joining relay handshake retries.
        if !expected.same_route(&current) || !self.probe_can_seal(first, now) {
            return;
        }
        let mut random = [0; 8];
        if SystemRandom::new().fill(&mut random).is_err() {
            return;
        }
        let token = u64::from_le_bytes(random);
        let origin = self.local.id;
        let body = waypoint::Body::Probe(token);
        let payload = waypoint::encode_transit(origin, current.peer, remaining, body);
        let probe = Probe {
            waypoints,
            destination: current.peer,
            token,
        };
        let started = self.paths.start_sample(
            &probe,
            (origin, target),
            deadline,
            current,
            query.reply,
            now,
        );
        if started && !self.originate(first, packet_type::WAYPOINT, &payload, now) {
            self.paths.cancel_sample(token);
        }
    }

    /// Sends a gateway Echo on the route selected for the original
    /// destination, so a custom path's waypoints are kept (spec §14.1).
    /// The packet is dropped when the route no longer matches the
    /// measured one.
    #[cfg(feature = "runtime")]
    pub(crate) fn send_route_echo(&mut self, query: PathQuery, now: Instant) {
        let Some((packet, expected)) = query.echo else {
            return;
        };
        if query.reply.is_closed() {
            return;
        }
        let Some((current, route)) =
            self.resolve_probe_route(query.destination, query.packet_len, now)
        else {
            return;
        };
        if !expected.same_route(&current) {
            return;
        }
        let peer = current.peer;
        match route {
            PathRoute::Default => self.originate(peer, packet_type::DATA, &packet, now),
            PathRoute::Encapsulate(waypoints) => self.encapsulate(peer, &waypoints, &packet, now),
            PathRoute::FirstHop(neighbour) => self.first_hop(peer, neighbour, &packet, now),
            // 探测路径解析不产生双向路径。
            PathRoute::Bidirectional(_) | PathRoute::BidirectionalFallback { .. } => false,
        };
    }

    fn probe_outbound_route(
        &self,
        peer: u32,
        route: PathRoute,
        packet_len: usize,
        now: Instant,
    ) -> PathRoute {
        let usable = match &route {
            PathRoute::Encapsulate(waypoints) => {
                self.encrypted()
                    && self.probe_can_seal(peer, now)
                    && packet_len
                        .checked_add(HEADER_LEN + TAIL_LEN)
                        .is_some_and(|inner| {
                            inner <= waypoint::MAX_OUTER
                                && waypoint::fits(inner, waypoints.len().saturating_sub(1))
                        })
            }
            PathRoute::FirstHop(neighbour) => {
                self.is_neighbour(*neighbour) && self.probe_can_seal(peer, now)
            }
            PathRoute::Default => true,
            // 双向路径的跳序诊断另行实现，目前按默认路径探测。
            PathRoute::Bidirectional(_) | PathRoute::BidirectionalFallback { .. } => false,
        };
        if usable {
            route
        } else {
            PathRoute::Default
        }
    }

    fn probe_can_seal(&self, peer: u32, now: Instant) -> bool {
        if self.settings.security != SecurityMode::ForwardSecrecy {
            return true;
        }
        let key = SessionKey {
            namespace: if self.is_neighbour(peer) {
                Namespace::Direct
            } else {
                Namespace::Relay
            },
            network: self.settings.network_name.clone(),
            peer_id: peer,
        };
        self.sessions
            .get(&key)
            .is_some_and(|session| session.sender.can_seal(now))
    }

    fn probe_route(
        &self,
        peer: u32,
        destination_kind: ProbeDestination,
        outbound: &PathRoute,
        address_of: impl Fn(u32) -> Option<IpAddr>,
    ) -> Option<ResolvedProbe> {
        let mut graph = ProbeGraph {
            node: self,
            next_hops: BTreeMap::new(),
        };
        let mut first_header = NodeHeader::new(self.local.id, peer, packet_type::DATA, 0);
        if self.settings.route_policy == RoutePolicy::Latency {
            first_header.flags |= flags::LATENCY_FIRST;
        }
        let mut header = first_header;
        let mut from = self.local.id;
        let mut ids = Vec::new();
        let mut waypoints = Vec::new();
        match outbound {
            PathRoute::Default => {}
            PathRoute::Bidirectional(_) | PathRoute::BidirectionalFallback { .. } => return None,
            PathRoute::FirstHop(neighbour) => {
                ids.push(*neighbour);
                from = *neighbour;
                if from != peer && !header.relay() {
                    return None;
                }
            }
            PathRoute::Encapsulate(sequence) => {
                for &waypoint in sequence {
                    if from == waypoint {
                        return None;
                    }
                    graph.walk(from, waypoint, &mut header, &mut ids)?;
                    waypoints.push(ids.len() - 1);
                    if !header.relay() {
                        return None;
                    }
                    from = waypoint;
                }
            }
        }
        graph.walk(from, peer, &mut header, &mut ids)?;
        let last = ids.len().checked_sub(1)?;
        let hops = ids
            .iter()
            .enumerate()
            .map(|(index, &id)| {
                let kind = if index == last {
                    match destination_kind {
                        ProbeDestination::Member => ProbeHopKind::Destination,
                        ProbeDestination::Advertised => ProbeHopKind::Gateway,
                    }
                } else if waypoints.contains(&index) {
                    ProbeHopKind::Waypoint
                } else {
                    let mut echo = Vec::new();
                    let mut echo_header = first_header;
                    let prefix_matches = graph
                        .walk(self.local.id, id, &mut echo_header, &mut echo)
                        .is_some()
                        && echo == ids[..=index];
                    ProbeHopKind::Relay { prefix_matches }
                };
                ProbeHop {
                    address: address_of(id),
                    measured_rtt: self.probe_link_rtt(&ids, index),
                    kind,
                }
            })
            .collect();
        Some(ResolvedProbe {
            path: ProbePath {
                hops,
                destination_hop: ids.len()
                    + usize::from(destination_kind == ProbeDestination::Advertised),
                destination_kind,
            },
            #[cfg(feature = "runtime")]
            peer,
            #[cfg(feature = "runtime")]
            forwarding: ids,
        })
    }

    fn probe_link_rtt(&self, ids: &[u32], index: usize) -> Option<Duration> {
        let to = ids[index];
        if index == 0 {
            return self.latency(to);
        }
        let from = ids[index - 1];
        let edge = |a, b| {
            let ms = *self.peer_map.map.get(&a)?.get(&b)?;
            u64::try_from(ms).ok().map(Duration::from_millis)
        };
        edge(from, to).or_else(|| edge(to, from))
    }
}

#[cfg(feature = "runtime")]
fn sample_target(resolved: &ResolvedProbe, hop: usize) -> Option<u32> {
    let index = hop.checked_sub(1)?;
    let target = resolved.path.hops.get(index)?;
    if target.kind != ProbeHopKind::Waypoint || target.address.is_none() {
        return None;
    }
    resolved.forwarding.get(index).copied()
}

struct ProbeGraph<'a> {
    node: &'a Node,
    next_hops: BTreeMap<(u32, u32, bool), Option<u32>>,
}

impl ProbeGraph<'_> {
    fn walk(
        &mut self,
        mut from: u32,
        to: u32,
        header: &mut NodeHeader,
        out: &mut Vec<u32>,
    ) -> Option<()> {
        while from != to {
            from = self.next(from, to, header.has(flags::LATENCY_FIRST))?;
            out.push(from);
            if from != to && !header.relay() {
                return None;
            }
        }
        Some(())
    }

    fn next(&mut self, from: u32, to: u32, latency: bool) -> Option<u32> {
        if from == self.node.local.id {
            let conn = self.node.next_hop_conn(to, latency)?;
            return self.node.conns.get(&conn)?.peer;
        }
        let topology = self.node.sync.topology();
        if topology.linked(from, to) {
            return Some(to);
        }
        let metric = if latency {
            Metric::Latency
        } else {
            Metric::Hops
        };
        let map = &self.node.peer_map.map;
        let key = (from, to, latency);
        *self.next_hops.entry(key).or_insert_with(|| {
            topology.next_hop(from, to, metric, |a, b| {
                let ms = *map.get(&a)?.get(&b)?;
                u64::try_from(ms).ok()
            })
        })
    }
}

#[cfg(test)]
mod tests;
