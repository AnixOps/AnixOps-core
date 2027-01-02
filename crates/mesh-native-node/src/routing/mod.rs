//! Routing inside one region (§10): link metric measurement, signed route
//! announcements, distance vector route selection with the feasibility
//! condition, seqno requests, poisoning limits and path tracing.
//!
//! [`Router`] is a caller-driven state machine like [`crate::Manager`]. It
//! performs no I/O, reads no clock and holds no session: the host tells it which
//! link sessions exist, hands it the routing control messages they carried, and
//! sends what [`Router::poll_output`] returns. [`Router::on_event`] and
//! [`Router::pump`] do exactly that with a manager.

mod advertise;
mod announce;
mod directory;
mod drive;
mod ingest;
mod lookup;
mod metric;
mod neighbor;
mod request;
mod suspect;
mod table;
mod trace;
mod wire;

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use mesh_native_core::MonoMs;
use mesh_native_graph::{Prefix, Role};

pub use announce::{advertise_digest, Announcement, RouteSigner, Subject};
pub use directory::{RouteMember, RoutingDirectory};
pub use metric::{link_cost, LinkCarrier};
pub use table::{feasible, seqno_newer, Dest, MetricMode, Route};
pub use wire::{Item, Message, Trace, Update};

use advertise::Origination;
use neighbor::Neighbor;
use suspect::Suspicion;
use table::{Distance, Entry};
use trace::Traces;

/// The period of one originator seqno, `OA_PERIOD` (§10.3 point 7).
const OA_PERIOD_MS: u64 = 120_000;
/// An announcement and its compact items count this long after it first
/// arrived (§10.3 point 3).
const ANNOUNCEMENT_LIFE_MS: u64 = 300_000;
/// How often [`Router::tick`] has work.
const TICK_MS: u64 = 1_000;
/// Feasibility distances of evicted entries kept, per route the table holds.
const RETIRED_PER_ROUTE: usize = 4;

/// The sequence number a node starts with (§10.3 point 7).
pub fn startup_seqno(unix_secs: u64) -> u16 {
    ((unix_secs / (OA_PERIOD_MS / 1_000)) & 0xffff) as u16
}

/// Platform budgets of §14.1 and the local routing switches.
#[derive(Clone, Copy, Debug)]
pub struct RouterConfig {
    /// Neighbors that get routing updates unasked (§10.1 point 4).
    pub route_neighbors: usize,
    pub max_routes: usize,
    /// Announcement signatures verified per second (§10.3 point 8).
    pub verify_per_sec: usize,
    /// Seconds between link probes, in milliseconds: 4 s, or 15 s when saving
    /// power (§10.2).
    pub probe_interval_ms: u64,
    pub metric_mode: MetricMode,
    /// Whether this node lets others route through it (§10.2 `flags`).
    pub transit: bool,
}

impl RouterConfig {
    pub const DESKTOP: Self = Self::sized(16, 8_192, 256);
    pub const OPENWRT: Self = Self::sized(8, 1_024, 64);
    pub const ANDROID: Self = Self::sized(8, 1_024, 64);
    pub const IOS: Self = Self::sized(3, 512, 32);

    const fn sized(route_neighbors: usize, max_routes: usize, verify_per_sec: usize) -> Self {
        Self {
            route_neighbors,
            max_routes,
            verify_per_sec,
            probe_interval_ms: 4_000,
            metric_mode: MetricMode::Latency,
            transit: true,
        }
    }
}

/// The inputs of one call.
#[derive(Clone, Copy)]
pub struct RouteEnv<'a> {
    /// The monotonic clock the manager uses.
    pub now: MonoMs,
    /// The effective time of §2.5, in Unix seconds.
    pub unix: u64,
    pub directory: &'a dyn RoutingDirectory,
}

/// What the host must do after a call, in order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RouteOutput {
    /// A control message for the link session with `to`.
    Send { to: u32, body: Vec<u8> },
    /// Reach `node` through `hop` from now on, or directly again with `None`.
    NextHop { node: u32, hop: Option<u32> },
    /// The announcement of `node` disagrees with the graph record: its page is
    /// due for a refresh (§10.3 point 4).
    Refresh { node: u32 },
    /// The answer to [`Router::trace`]. For display only (§10.9 point 3).
    Trace {
        trace_id: u32,
        path: Vec<u32>,
        truncated: bool,
    },
}

/// Why something was not taken.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteDrop {
    Malformed,
    /// Not a member, not allowed to forward or to summarize.
    Unauthorized,
    BadSignature,
    /// Too old, or superseded by a newer announcement of the originator.
    Stale,
    /// Over the verification, request or trace budgets.
    RateLimited,
    /// A metric below three per hop (§10.3 point 10).
    Metric,
    /// From a session whose routing messages are paused (§10.3 point 8).
    Paused,
}

const ROUTE_DROPS: usize = 7;

/// What is known about the latest announcements of one originator.
#[derive(Clone, Copy)]
struct Freshness {
    ts: u32,
    seqno: u16,
    first_seen: MonoMs,
}

/// Charges one event to a sliding window if it holds fewer than `max`.
fn admit(window: &mut VecDeque<MonoMs>, now: MonoMs, span_ms: u64, max: usize) -> bool {
    while window
        .front()
        .is_some_and(|at| now.0.saturating_sub(at.0) >= span_ms)
    {
        window.pop_front();
    }
    if window.len() >= max {
        return false;
    }
    window.push_back(now);
    true
}

/// Whether `since` lies at least `span_ms` before `now`, or never happened.
fn elapsed(since: Option<MonoMs>, now: MonoMs, span_ms: u64) -> bool {
    since.is_none_or(|at| now.0.saturating_sub(at.0) >= span_ms)
}

/// The routing state of one node in one network.
pub struct Router<S> {
    node_id: u32,
    role: Role,
    config: RouterConfig,
    signer: S,
    load_penalty: u8,
    neighbors: BTreeMap<u32, Neighbor>,
    routes: BTreeMap<Dest, Entry>,
    /// The source table of evicted entries: forgetting it would allow a loop.
    retired: BTreeMap<Dest, Distance>,
    /// The next hop of some node may have changed.
    hops_changed: bool,
    own: Origination,
    /// Next hops the host has been told about.
    applied: BTreeMap<u32, u32>,
    freshness: BTreeMap<u32, Freshness>,
    verified: VecDeque<MonoMs>,
    subscriptions: Option<BTreeSet<u32>>,
    suspicion: Suspicion,
    traces: Traces,
    drops: [u64; ROUTE_DROPS],
    outputs: VecDeque<RouteOutput>,
    next_tick: MonoMs,
}

impl<S: RouteSigner> Router<S> {
    /// `signer` holds this node's signing key (§2.1).
    pub fn new(node_id: u32, role: Role, config: RouterConfig, signer: S) -> Self {
        Self {
            node_id,
            role,
            config,
            signer,
            load_penalty: 0,
            neighbors: BTreeMap::new(),
            routes: BTreeMap::new(),
            retired: BTreeMap::new(),
            hops_changed: false,
            own: Origination::default(),
            applied: BTreeMap::new(),
            freshness: BTreeMap::new(),
            verified: VecDeque::new(),
            subscriptions: None,
            suspicion: Suspicion::default(),
            traces: Traces::default(),
            drops: [0; ROUTE_DROPS],
            outputs: VecDeque::new(),
            next_tick: MonoMs::default(),
        }
    }

    pub fn poll_output(&mut self) -> Option<RouteOutput> {
        self.outputs.pop_front()
    }

    /// The earliest instant at which [`Self::tick`] has work.
    pub fn next_deadline(&self) -> MonoMs {
        self.next_tick
    }

    pub fn dropped(&self, reason: RouteDrop) -> u64 {
        self.drops[reason as usize]
    }

    /// The selected route to `node`.
    pub fn route(&self, node: u32) -> Option<Route> {
        self.selected(Dest::Node(node))
    }

    /// The selected route of a destination, node or summary.
    pub fn selected(&self, dest: Dest) -> Option<Route> {
        self.routes.get(&dest).and_then(Entry::route)
    }

    /// Where a frame for `target` goes: the next hop of the route table, or the
    /// neighbor itself.
    pub fn next_hop(&self, target: u32) -> Option<u32> {
        let routed = self.route(target).map(|route| route.next_hop);
        let neighbor = self.neighbors.contains_key(&target).then_some(target);
        routed.or(neighbor)
    }

    /// The own load penalty of §10.5, 0 to 100.
    pub fn set_load_penalty(&mut self, penalty: u8) {
        let penalty = penalty.min(100);
        if self.load_penalty.abs_diff(penalty) >= 8 {
            self.mark_dirty(Dest::Node(self.node_id));
        }
        self.load_penalty = penalty;
    }

    /// The summaries this node originates, with their backbone metric (§10.7
    /// point 3). One that is left out is withdrawn.
    pub fn set_summaries(&mut self, summaries: impl IntoIterator<Item = (Prefix, u16)>) {
        let summaries: BTreeMap<Prefix, u16> = summaries.into_iter().collect();
        let changed: Vec<Prefix> = self.own.replace_summaries(summaries);
        for prefix in changed {
            self.mark_dirty(Dest::Summary(self.node_id, prefix));
        }
    }

    /// An access node's own interest in nodes (§10.3 RouteRequest).
    pub fn subscribe(&mut self, nodes: impl IntoIterator<Item = u32>) {
        self.subscriptions = Some(nodes.into_iter().collect());
        for neighbor in self.neighbors.values_mut() {
            neighbor.asked = None;
        }
    }

    /// A link session with `node` exists. Repeating it is harmless.
    pub fn neighbor_up(&mut self, env: &RouteEnv<'_>, node: u32, carrier: LinkCarrier) {
        if node == self.node_id || env.directory.member(node).is_none() {
            return;
        }
        match self.neighbors.get_mut(&node) {
            Some(neighbor) => neighbor.carrier = carrier,
            None => {
                let neighbor = Neighbor::new(carrier, env.now);
                self.neighbors.insert(node, neighbor);
                self.entry(Dest::Node(node), env.now);
                self.next_tick = env.now;
            }
        }
    }

    /// The link session with `node` is gone.
    pub fn neighbor_down(&mut self, env: &RouteEnv<'_>, node: u32) {
        if self.neighbors.remove(&node).is_none() {
            return;
        }
        for entry in self.routes.values_mut() {
            entry.forget(node);
        }
        self.recompute_all(env);
        self.sync_next_hops();
    }

    /// One routing control message from the link session with `from`.
    pub fn handle_control(&mut self, env: &RouteEnv<'_>, from: u32, body: &[u8]) {
        if !self.neighbors.contains_key(&from) {
            return;
        }
        let Some(message) = Message::decode(body) else {
            return self.count(RouteDrop::Malformed);
        };
        let paused = self
            .neighbors
            .get(&from)
            .is_some_and(|neighbor| env.now < neighbor.paused_until);
        if paused && message.is_route_exchange() {
            return self.count(RouteDrop::Paused);
        }
        match message {
            Message::Probe { seq, tx_us } => self.on_probe(from, seq, tx_us),
            Message::ProbeAck {
                seq,
                tx_us,
                load,
                transit,
            } => self.on_probe_ack(env, from, (seq, tx_us), (load, transit)),
            Message::Update(update) => self.on_update(env, from, update),
            Message::Request {
                summaries: _,
                announcements,
                nodes,
            } => self.on_route_request(env, from, announcements, &nodes),
            Message::SeqnoRequest {
                node,
                seqno,
                hop_count,
            } => self.on_seqno_request(env, from, (node, seqno, hop_count)),
            Message::TraceReq(trace) => self.on_trace_request(env, from, trace),
            Message::TraceResp {
                trace_id,
                origin,
                nodes,
            } => self.on_trace_response(env, from, (trace_id, origin, nodes)),
        }
        // Not for every message: it walks the whole table.
        if self.hops_changed {
            self.sync_next_hops();
        }
    }

    /// Runs every timer that is due.
    pub fn tick(&mut self, env: &RouteEnv<'_>) {
        self.next_tick = MonoMs(env.now.0.saturating_add(TICK_MS));
        self.probe_neighbors(env.now);
        self.originate(env);
        self.designate(env);
        self.expire(env);
        self.recompute_all(env);
        self.request_missing(env.now);
        self.send_updates(env);
        self.sync_next_hops();
    }

    /// Rechecks everything against the directory's new content (§2.7).
    pub fn directory_changed(&mut self, env: &RouteEnv<'_>) {
        self.neighbors
            .retain(|&node, _| env.directory.member(node).is_some());
        let directory = env.directory;
        let neighbors = &self.neighbors;
        self.routes.retain(|dest, entry| {
            let Some(member) = directory.member(dest.origin()) else {
                return false;
            };
            entry.retain_members(|node| neighbors.contains_key(&node));
            entry.retain_keys(&member);
            match dest {
                Dest::Node(_) => true,
                Dest::Summary(_, prefix) => ingest::summary_allowed(directory, &member, prefix),
            }
        });
        self.recompute_all(env);
        self.sync_next_hops();
    }

    fn count(&mut self, reason: RouteDrop) {
        let counter = &mut self.drops[reason as usize];
        *counter = counter.saturating_add(1);
    }

    fn send(&mut self, to: u32, message: &Message) {
        let body = message.encode();
        self.outputs.push_back(RouteOutput::Send { to, body });
    }

    /// The entry of `dest`, making room for it if need be (§10.3 point 11):
    /// peers with a session stay, then border nodes and relays, then what
    /// traffic used last.
    fn entry(&mut self, dest: Dest, now: MonoMs) -> &mut Entry {
        if !self.routes.contains_key(&dest) && self.routes.len() >= self.config.max_routes {
            let neighbors = &self.neighbors;
            let oldest = self
                .routes
                .iter()
                .filter(|(held, _)| !neighbors.contains_key(&held.origin()))
                .min_by_key(|(_, entry)| (entry.preferred, entry.used, entry.touched))
                .map(|(&held, _)| held);
            if let Some(oldest) = oldest {
                self.evict(oldest);
            }
        }
        let retired = &mut self.retired;
        self.routes
            .entry(dest)
            .or_insert_with(|| Entry::new(now, retired.remove(&dest)))
    }

    fn evict(&mut self, dest: Dest) {
        let Some(entry) = self.routes.remove(&dest) else {
            return;
        };
        let room = self.config.max_routes.saturating_mul(RETIRED_PER_ROUTE);
        if let Some(distance) = entry.retire().filter(|_| self.retired.len() < room) {
            self.retired.insert(dest, distance);
        }
        self.hops_changed = true;
        // Neighbors that were told the route hear that it is gone.
        self.mark_dirty(dest);
    }

    fn expire(&mut self, env: &RouteEnv<'_>) {
        let now = env.now;
        let neighbors = &self.neighbors;
        let applied = &self.applied;
        self.routes.retain(|dest, entry| {
            entry.expire(now);
            let linked = matches!(dest, Dest::Node(node) if neighbors.contains_key(node));
            let routed = matches!(dest, Dest::Node(node) if applied.contains_key(node));
            linked || routed || !entry.spent(now)
        });
        self.retired.retain(|_, distance| !distance.expired(now));
        for neighbor in self.neighbors.values_mut() {
            neighbor.forget_demand(now);
        }
        // As long as an older announcement would still pass the time check,
        // also when the originator's clock runs ahead.
        self.freshness.retain(|_, seen| {
            now.0.saturating_sub(seen.first_seen.0) < 3_600_000
                || env.unix.saturating_sub(u64::from(seen.ts)) <= ingest::TS_WINDOW_SECS
        });
    }

    /// Tells the host which next hops changed. A live link is used directly
    /// unless a clearly better way exists, and a node that serves as a next hop
    /// is never itself routed.
    fn sync_next_hops(&mut self) {
        self.hops_changed = false;
        let mut wanted: BTreeMap<u32, u32> = self
            .routes
            .iter()
            .filter_map(|(dest, entry)| match (dest, entry.route()) {
                (&Dest::Node(node), Some(route)) if route.next_hop != node => {
                    Some((node, route.next_hop))
                }
                _ => None,
            })
            .collect();
        let hops: BTreeSet<u32> = wanted.values().copied().collect();
        wanted.retain(|node, _| !hops.contains(node));
        let gone: Vec<u32> = self
            .applied
            .keys()
            .filter(|&node| !wanted.contains_key(node))
            .copied()
            .collect();
        for node in gone {
            self.applied.remove(&node);
            let output = RouteOutput::NextHop { node, hop: None };
            self.outputs.push_back(output);
        }
        for (node, hop) in wanted {
            if self.applied.insert(node, hop) != Some(hop) {
                let output = RouteOutput::NextHop {
                    node,
                    hop: Some(hop),
                };
                self.outputs.push_back(output);
            }
        }
    }
}
