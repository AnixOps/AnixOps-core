//! Sending traffic: data packets, waypoint packets, custom paths and the route policy.

use super::*;
use crate::config::CustomPath;
use crate::paths::Outer;
use crate::paths::PathCounters;
use crate::paths::PathStatus;
use crate::paths::Route as PathRoute;
use crate::waypoint::Payload;
use crate::wire::header::LATENCY_FIRST_MAX_COUNTER;

mod probe;

const BIDIRECTIONAL_ECHO: u8 = 0x80;

impl Node {
    /// 返回已建立的直连或中继安全会话所验证的对端静态公钥。
    pub(crate) fn authenticated_static_key(&self, peer: u32) -> Option<[u8; LEN]> {
        // 握手校验准入，set_native_keys 同步撤销失去准入资格的会话。
        // 即使名单含 4096 项，每名成员也最多查询两次会话表。
        [Namespace::Direct, Namespace::Relay]
            .into_iter()
            .find_map(|namespace| {
                let session = self.sessions.get(&SessionKey {
                    namespace,
                    network: self.local.network_name.clone(),
                    peer_id: peer,
                })?;
                (namespace != Namespace::Direct || session.connections() > 0)
                    .then_some(session.peer_static())
            })
    }

    /// An IP packet for node `to`, on the custom path it matches if any
    /// (spec §17.2.2, §17.2.5).
    pub(super) fn send_data(&mut self, to: u32, packet: &[u8], now: Instant) -> bool {
        self.direct.note_traffic(to, now);
        if self.paths.paths().is_empty() {
            return self.originate(to, packet_type::DATA, packet, now);
        }
        let Ok(addresses) = crate::packet::addresses(packet) else {
            return self.originate(to, packet_type::DATA, packet, now);
        };
        let member = self.is_member_address(addresses.destination);
        let owner = self.peer_addresses(to);
        let outbound = {
            let facts = facts!(self);
            self.paths
                .outbound(addresses.destination, member, to, &owner, &facts, now)
        };
        let Some(outbound) = outbound else {
            return self.originate(to, packet_type::DATA, packet, now);
        };
        let clamped;
        let packet = match outbound.mss {
            Some(max) => {
                let mut ip = packet.to_vec();
                waypoint::clamp_mss(&mut ip, max);
                clamped = ip;
                &clamped[..]
            }
            None => packet,
        };
        match outbound.route {
            PathRoute::Default => self.originate(to, packet_type::DATA, packet, now),
            PathRoute::Encapsulate(waypoints) => self.encapsulate(to, &waypoints, packet, now),
            PathRoute::FirstHop(neighbour) => self.first_hop(to, neighbour, packet, now),
            // 非容量回落与等待登记按默认选路并固定该流的模式，容量回落才拒绝新流
            // （§17.2.9）。
            PathRoute::Bidirectional(route) => self.route_bidirectional(to, &route, packet, now),
            // 路径层面未生效：同样按流固定，已转换的流冻结。
            PathRoute::BidirectionalFallback { clear } => {
                self.route_bidirectional_fallback(to, clear, packet, now)
            }
        }
    }

    /// Seals `packet` for `to` the way this node would send it directly
    /// (spec §17.2.5, inner packet): with `to`'s direct session when it is
    /// a neighbour, else with the relay session. `via` is the neighbour or
    /// waypoint it leaves through, never `to` itself.
    fn seal_for(&mut self, to: u32, via: u32, packet: &[u8], now: Instant) -> Option<Vec<u8>> {
        let next_hop = if self.is_neighbour(to) { to } else { via };
        let from = self.local.id;
        let latency_first = self.settings.route_policy == RoutePolicy::Latency;
        let mut crypto = self.crypto();
        let mut sealed = link::seal(
            &mut crypto,
            from,
            to,
            next_hop,
            packet_type::DATA,
            packet,
            now,
        )
        .ok()?;
        if latency_first {
            sealed[9] |= flags::LATENCY_FIRST;
        }
        Some(sealed)
    }

    /// Sends `packet` for `to` through `waypoints` (spec §17.2.5, source
    /// rules 1–3). Without a session with `to` yet, or past the size
    /// limit, it takes the default route, which sets the session up.
    fn encapsulate(&mut self, to: u32, waypoints: &[u32], packet: &[u8], now: Instant) -> bool {
        let Some(inner) = self.seal_for(to, waypoints[0], packet, now) else {
            return self.originate(to, packet_type::DATA, packet, now);
        };
        if !waypoint::fits(inner.len(), waypoints.len() - 1) {
            self.paths.count_oversize();
            return self.originate(to, packet_type::DATA, packet, now);
        }
        let payload = waypoint::encode_transit(
            self.local.id,
            to,
            &waypoints[1..],
            waypoint::Body::Data(&inner),
        );
        self.originate(waypoints[0], packet_type::WAYPOINT, &payload, now)
    }

    /// Sends a plain packet for `to` over the connection to `neighbour`
    /// (spec §17.2.3, `first_hop_only` (b)).
    fn first_hop(&mut self, to: u32, neighbour: u32, packet: &[u8], now: Instant) -> bool {
        let conn = self
            .conns
            .iter()
            .filter(|(_, conn)| conn.peer == Some(neighbour))
            .min_by_key(|(_, conn)| conn.rtt.unwrap_or(Duration::MAX))
            .map(|(&id, _)| id);
        let Some(conn) = conn else {
            return self.originate(to, packet_type::DATA, packet, now);
        };
        let Some(sealed) = self.seal_for(to, neighbour, packet, now) else {
            return self.originate(to, packet_type::DATA, packet, now);
        };
        self.actions.push_back(Action::Send {
            conn,
            packet: sealed,
        });
        true
    }

    /// A type-40 packet for this node (spec §17.2.5, §17.2.6), arrived on
    /// `conn` from `neighbour`.
    pub(super) fn waypoint_packet(
        &mut self,
        conn: ConnId,
        neighbour: u32,
        inbound: &link::Inbound,
        rng: &dyn SecureRandom,
        now: Instant,
    ) {
        let (header, payload) = (&inbound.header, &inbound.payload[..]);
        if !self.paths_on() {
            self.paths.count_dropped();
            return;
        }
        if payload.get(1) == Some(&crate::bidir_wire::KIND_DATA) {
            self.bidirectional_forward(header, payload, now);
            return;
        }
        if payload.get(1) == Some(&crate::bidir_wire::KIND_PROBE) {
            self.bidirectional_probe(header, payload, now);
            return;
        }
        if matches!(
            payload.get(1),
            Some(&(crate::bidir_wire::KIND_RETURN | crate::bidir_wire::KIND_ERROR))
        ) {
            self.bidir_incoming(header, inbound.was_encrypted, payload, now);
            return;
        }
        let Some(decoded) = waypoint::decode(payload) else {
            self.paths.count_dropped();
            return;
        };
        let from = header.from;
        match decoded {
            Payload::Transit(transit) => {
                let relays = self.relays_waypoints();
                let outer = Outer {
                    from,
                    forward_counter: header.forward_counter,
                    latency_first: header.has(flags::LATENCY_FIRST),
                };
                let out = {
                    let facts = facts!(self);
                    self.paths.relay(&transit, outer, relays, &facts, now)
                };
                // Errors and echoes start with counter 1 on the default
                // route (spec §17.2.5 rule 6, §17.2.6 rule 2).
                if let Some(echo) = out.echo {
                    let echo_payload = waypoint::encode_echo(&echo);
                    self.originate(echo.origin, packet_type::WAYPOINT, &echo_payload, now);
                }
                if let Some(error) = out.error {
                    let error_payload = waypoint::encode_error(&error);
                    self.originate(error.origin, packet_type::WAYPOINT, &error_payload, now);
                }
                if let Some(next) = out.next {
                    self.send_waypoint(next, now);
                }
                if let Some(inner) = out.release {
                    self.release(conn, neighbour, inner, rng, now);
                }
            }
            Payload::Error(error) => {
                let facts = facts!(self);
                if self.paths.on_error(&error, from, &facts, now) {
                    self.paths.evaluate(&facts, now);
                }
            }
            Payload::Echo(echo) => {
                if payload[3] & BIDIRECTIONAL_ECHO != 0 {
                    self.bidirectional_echo(from, payload, now);
                    return;
                }
                #[cfg(feature = "runtime")]
                if self.paths.sample_echo(&echo, from, self.local.id, now) {
                    return;
                }
                if self.paths.on_echo(&echo, from, self.local.id) {
                    let facts = facts!(self);
                    self.paths.evaluate(&facts, now);
                }
            }
        }
    }

    /// Wraps a Forward or Probe again for the next waypoint with its own
    /// counter and LATENCY_FIRST (spec §17.2.5 rule 5). The waypoint was
    /// confirmed by a query, which set up the relay session too; without
    /// one the packet is dropped and counted.
    pub(super) fn send_waypoint(&mut self, next: waypoint::Next, now: Instant) {
        let Some(conn) = self.next_hop_conn(next.to, next.latency_first) else {
            self.counters.unroutable += 1;
            return;
        };
        let Some(next_hop) = self.conns.get(&conn).and_then(|c| c.peer) else {
            return;
        };
        let from = self.local.id;
        let mut crypto = self.crypto();
        let sealed = link::seal(
            &mut crypto,
            from,
            next.to,
            next_hop,
            packet_type::WAYPOINT,
            &next.payload,
            now,
        );
        match sealed {
            Ok(mut packet) => {
                packet[10] = next.forward_counter;
                if next.latency_first {
                    packet[9] |= flags::LATENCY_FIRST;
                }
                self.actions.push_back(Action::Send { conn, packet });
            }
            Err(_) => self.paths.count_dropped(),
        }
    }

    /// The last waypoint's inner packet (counter already raised): relayed
    /// to its destination as in spec §14, or handled here when this node is
    /// the destination (spec §17.2.5 rule 5).
    pub(super) fn release(
        &mut self,
        conn: ConnId,
        neighbour: u32,
        mut packet: Vec<u8>,
        rng: &dyn SecureRandom,
        now: Instant,
    ) {
        let Some(header) = NodeHeader::decode(&packet) else {
            return;
        };
        if header.to == self.local.id {
            self.receive_up(conn, neighbour, &packet, rng, now);
            return;
        }
        if header.forward_counter > LATENCY_FIRST_MAX_COUNTER {
            packet[9] &= !flags::LATENCY_FIRST;
        }
        let latency_first = packet[9] & flags::LATENCY_FIRST != 0;
        match self.next_hop_conn(header.to, latency_first) {
            Some(conn) => {
                self.counters.relayed += 1;
                self.actions.push_back(Action::Send { conn, packet });
            }
            None => self.counters.unroutable += 1,
        }
    }

    /// Path upkeep once a second: rounds whose wait is over, states,
    /// capability queries and probes (spec §17.2.3, §17.2.4, §17.2.6).
    pub(super) fn path_round(&mut self, rng: &dyn SecureRandom, now: Instant) {
        let (queries, probes) = {
            let facts = facts!(self);
            self.paths.close_rounds(now);
            self.paths.evaluate(&facts, now);
            let queries = self.paths.take_queries(&facts, now);
            let mut random = || {
                let mut bytes = [0u8; 8];
                // A failed draw leaves a zero token, which only weakens
                // matching echoes to their probe.
                let _ = rng.fill(&mut bytes);
                u64::from_le_bytes(bytes)
            };
            let probes = self.paths.probes(&mut random, now);
            // A probe that closed the oldest open round counts at once.
            self.paths.evaluate(&facts, now);
            (queries, probes)
        };
        for id in queries {
            self.call(id, CallKind::PathCaps, Vec::new(), now);
        }
        let from = self.local.id;
        for probe in probes {
            let payload = waypoint::encode_transit(
                from,
                probe.destination,
                &probe.waypoints[1..],
                waypoint::Body::Probe(probe.token),
            );
            self.originate(probe.waypoints[0], packet_type::WAYPOINT, &payload, now);
        }
        self.bidirectional_round(rng, now);
    }

    /// Replaces the custom paths of this network (spec §17.2.8; already
    /// validated as in [`crate::config`]). They take effect at once and
    /// their waypoints are asked right away.
    pub fn set_paths(&mut self, paths: Vec<CustomPath>, rng: &dyn SecureRandom, now: Instant) {
        self.settings.paths = paths.clone();
        self.paths.set_paths(paths, now);
        self.bidir_clear(now);
        self.bidir_diag.samples.clear();
        self.path_round(rng, now);
    }

    #[cfg(feature = "runtime")]
    pub(crate) fn set_bidirectional_waypoint(
        &mut self,
        value: crate::config::BidirectionalWaypoint,
        enabled_changed: bool,
        now: Instant,
    ) {
        // 这里只更新节点投影。控制入口已同步应用授权并撤销相应登记。
        self.settings.bidirectional_waypoint = value;
        if enabled_changed {
            self.sync.refresh_own_version(now);
        }
    }

    /// Replaces the route policy (`mesh_set_policy`) without a restart:
    /// the cached routes of both metrics are dropped, so that the next
    /// lookup works them out again, and the custom paths are evaluated
    /// against the routes the new policy gives.
    pub fn set_route_policy(&mut self, policy: RoutePolicy, now: Instant) {
        if self.settings.route_policy == policy {
            return;
        }
        self.settings.route_policy = policy;
        self.invalidate_routes();
        let facts = facts!(self);
        self.paths.evaluate(&facts, now);
    }

    /// The expected route to member `peer` while its `to_peer` path is
    /// `active` or `first_hop_only`, first hop first and `peer` last
    /// (`mesh-status.md`, `members[].path` and `hops`): through each
    /// waypoint it is sure to cross, with the default route of this node's
    /// topology between them and from the last one on. `None` without such
    /// a path, or when a segment has no route in the topology.
    pub fn custom_route(&self, peer: u32) -> Option<Vec<u32>> {
        let waypoints = self.paths.kept_waypoints(peer)?;
        self.expand_custom_route(peer, &waypoints, &mut BTreeMap::new())
    }

    /// [`Node::custom_route`] for every member with such a path at once,
    /// computing the routes from each source node only once.
    pub fn custom_routes(&self) -> BTreeMap<u32, Vec<u32>> {
        let mut cache = BTreeMap::new();
        self.paths
            .kept_routes()
            .into_iter()
            .filter_map(|(peer, waypoints)| {
                let route = self.expand_custom_route(peer, &waypoints, &mut cache)?;
                Some((peer, route))
            })
            .collect()
    }

    /// The route through `waypoints` to `peer`; `cache` holds the routes
    /// computed so far, by source node.
    fn expand_custom_route(
        &self,
        peer: u32,
        waypoints: &[u32],
        cache: &mut BTreeMap<u32, BTreeMap<u32, Route>>,
    ) -> Option<Vec<u32>> {
        let metric = self.policy_metric();
        let mut route = Vec::new();
        let mut from = self.local.id;
        for &next in waypoints.iter().chain(std::iter::once(&peer)) {
            if next == from {
                continue;
            }
            let routes = cache.entry(from).or_insert_with(|| {
                if from == self.local.id {
                    self.compute_routes(metric)
                } else {
                    routes_from(&self.sync, &self.peer_map, from, metric)
                }
            });
            route.extend_from_slice(&routes.get(&next)?.path);
            from = next;
        }
        Some(route)
    }

    /// The custom paths and their states (`mesh-status.md`, `paths[]`).
    pub fn path_status(&self, now: Instant) -> Vec<PathStatus> {
        let facts = facts!(self);
        self.paths
            .status_with(&facts, &|target| self.bidir.registration(target, now), now)
    }

    pub fn path_counters(&self) -> PathCounters {
        self.paths.counters()
    }
}
