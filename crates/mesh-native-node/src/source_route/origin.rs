//! The originator's side of §6: the state of each configured path, its probes
//! and the PathError packets that reach it.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use mesh_native_core::MonoMs;

use super::compare::OneOffs;
use super::probe::{Due, Probes};
use super::wire::{probe, probe_ack};
use super::{
    ConfigError, ErrorReason, FallbackReason, PathConfig, PathDirectory, PathError, PathOutput,
    PathState, PathStatus, PathTarget, PathTopology, SourceRoute, Standing, MAX_WAYPOINTS,
};
use crate::frame::routed_ttl;

const PENDING_MS: u64 = 30_000;
/// A topology or probe cause has to stay away this long (§6.4 rule 2).
const CLEAR_MS: u64 = 10_000;
/// A fallback by PathError holds this long.
const HOLD_MS: u64 = 30_000;
const RECOVERY_PROBES: u8 = 3;
const TICK_MS: u64 = 1_000;
/// PathError signatures checked per second, node wide (§6.5 rule 1).
const VERIFY_PER_SEC: usize = 20;
const TS_WINDOW_SECS: u64 = 300;

/// The inputs of one call.
pub struct PathEnv<'a> {
    /// The monotonic clock the manager uses.
    pub now: MonoMs,
    /// The effective time of §2.5, in Unix seconds.
    pub unix: u64,
    pub directory: &'a dyn PathDirectory,
    pub topology: &'a dyn PathTopology,
    /// Fills the buffer with fresh bytes from a CSPRNG.
    pub entropy: &'a mut dyn FnMut(&mut [u8]),
}

impl PathEnv<'_> {
    fn nonce(&mut self) -> u64 {
        let mut bytes = [0; 8];
        (self.entropy)(&mut bytes);
        u64::from_le_bytes(bytes)
    }
}

type Cause = (FallbackReason, u32);

struct Path {
    config: PathConfig,
    /// Never [`PathState::Blocked`], which only a report shows.
    state: PathState,
    cause: Option<Cause>,
    since: MonoMs,
    /// Since when the cause of a fallback has stayed away.
    clear_since: Option<MonoMs>,
    held_until: MonoMs,
    /// The node the last PathError named, for a probe timeout.
    reported: Option<u32>,
    /// The destination and the waypoints before it, as last resolved.
    dst: Option<u32>,
    via: Vec<u32>,
    probes: Probes,
    installed: Option<SourceRoute>,
    shown: Option<PathStatus>,
}

impl Path {
    fn new(config: PathConfig, now: MonoMs) -> Self {
        Self {
            config,
            state: PathState::Pending,
            cause: None,
            since: now,
            clear_since: None,
            held_until: now,
            reported: None,
            dst: None,
            via: Vec::new(),
            probes: Probes::default(),
            installed: None,
            shown: None,
        }
    }

    fn enter(&mut self, now: MonoMs, state: PathState, cause: Option<Cause>) {
        if self.state != state {
            self.since = now;
        }
        self.state = state;
        self.cause = cause;
    }

    /// Falls back at once (§6.4 rule 1).
    fn fail(&mut self, now: MonoMs, cause: Cause) {
        self.enter(now, PathState::Fallback, Some(cause));
        self.clear_since = None;
        self.probes.successes = 0;
    }

    fn route(&self) -> SourceRoute {
        match self.state {
            // All waypoints: the manager ends the list at the node each packet
            // goes to, which can change before the next tick does. A strict
            // path must not skip one then.
            PathState::Active => SourceRoute::Via {
                waypoints: self.config.via.clone(),
                strict: self.config.strict,
            },
            // A strict path carries nothing it has not proven (§6.5 point 5).
            _ if self.config.strict => SourceRoute::Blocked,
            _ => SourceRoute::Usual,
        }
    }

    fn status(&self) -> PathStatus {
        let blocked = self.config.strict && self.state == PathState::Fallback;
        PathStatus {
            state: if blocked {
                PathState::Blocked
            } else {
                self.state
            },
            cause: self.cause,
        }
    }

    /// Queues what changed for the host.
    fn publish(&mut self, outputs: &mut VecDeque<PathOutput>) {
        let route_id = self.config.route_id;
        let route = self.route();
        if self.installed.as_ref() != Some(&route) {
            self.installed = Some(route.clone());
            let entry = Some((self.config.target, route));
            outputs.push_back(PathOutput::Install { route_id, entry });
        }
        let status = self.status();
        if self.shown != Some(status) {
            self.shown = Some(status);
            outputs.push_back(PathOutput::Status { route_id, status });
        }
    }

    /// Moves the state on what topology and directory say now.
    fn evaluate(&mut self, env: &PathEnv<'_>) {
        let now = env.now;
        let dst = env.topology.destination(&self.config.target);
        let via: Vec<u32> = self
            .config
            .via
            .iter()
            .copied()
            .take_while(|&node| Some(node) != dst)
            .collect();
        if dst != self.dst || via != self.via {
            self.probes.reset();
            // Another path has to prove itself, but not within 10 s of the last
            // change (§6.4 rule 3).
            if self.state == PathState::Active && now.0.saturating_sub(self.since.0) >= CLEAR_MS {
                self.enter(now, PathState::Pending, None);
            }
        }
        self.dst = dst;
        self.via = via;
        // No destination: its packets are dropped as without a path.
        let Some(dst) = dst else {
            return;
        };
        if self.via.is_empty() {
            return self.enter(now, PathState::Active, None);
        }
        if let Some(cause) = static_cause(env, &self.via, dst) {
            // Nothing is sent past a failed precheck (§6.3).
            self.probes.reset();
            return self.fail(now, cause);
        }
        match self.state {
            PathState::Pending if self.probes.successes > 0 => {
                self.enter(now, PathState::Active, None);
            }
            PathState::Pending if now.0.saturating_sub(self.since.0) >= PENDING_MS => {
                self.time_out(now);
            }
            PathState::Fallback => self.recover(now),
            _ => {}
        }
    }

    fn time_out(&mut self, now: MonoMs) {
        let node = self.reported.or_else(|| self.via.first().copied());
        if let Some(node) = node {
            self.fail(now, (FallbackReason::ProbeTimeout, node));
        }
    }

    fn recover(&mut self, now: MonoMs) {
        if self.probes.successes == 0 {
            self.clear_since = None;
            return;
        }
        let since = *self.clear_since.get_or_insert(now);
        if self.probes.successes >= RECOVERY_PROBES
            && now.0.saturating_sub(since.0) >= CLEAR_MS
            && now >= self.held_until
        {
            self.reported = None;
            self.enter(now, PathState::Active, None);
        }
    }

    fn probe(&mut self, env: &mut PathEnv<'_>, outputs: &mut VecDeque<PathOutput>) {
        let Some(dst) = self.dst.filter(|_| !self.via.is_empty()) else {
            return;
        };
        if static_cause(env, &self.via, dst).is_some() {
            return;
        }
        let route_id = self.config.route_id;
        match self.probes.poll(env.now, || env.nonce()) {
            Due::Nothing => {}
            Due::Failed => {
                if self.state == PathState::Fallback {
                    self.clear_since = None;
                } else {
                    self.time_out(env.now);
                }
            }
            Due::Send(nonce) => outputs.push_back(PathOutput::Probe {
                route_id,
                nonce,
                node: dst,
                first_hop: None,
                via: self.via.clone(),
                body: probe(route_id, nonce),
            }),
        }
    }

    /// Whether a report of `reporter` about `failed` speaks of this path.
    fn accepts(&self, env: &PathEnv<'_>, report: &PathError) -> bool {
        let Some(dst) = self.dst.filter(|&dst| dst == report.dst_node) else {
            return false;
        };
        let Some(&first) = self.via.first() else {
            return false;
        };
        let reporter = report.reporter;
        let direct = env.topology.next_hop(first).unwrap_or(first);
        let listed = self.via.contains(&reporter) || reporter == dst || reporter == direct;
        let failed = report.failed_node;
        listed && (self.via.contains(&failed) || failed == dst || failed == reporter)
    }
}

/// The first reason that holds before anything is sent: a waypoint the graph
/// refuses, one without a route, then too many hops.
fn static_cause(env: &PathEnv<'_>, via: &[u32], dst: u32) -> Option<Cause> {
    let refused = via
        .iter()
        .find_map(|&node| match env.directory.standing(node) {
            Standing::Allowed => None,
            Standing::NotAuthorized => Some((FallbackReason::NotAuthorized, node)),
            Standing::Revoked => Some((FallbackReason::Revoked, node)),
        });
    let lost = || {
        via.iter()
            .find(|&&node| env.topology.hops(node).is_none())
            .map(|&node| (FallbackReason::Unreachable, node))
    };
    refused
        .or_else(lost)
        .or_else(|| over_limit(env.topology, via, dst).map(|node| (FallbackReason::HopLimit, node)))
}

/// The end of the segment that takes the path past its `ttl` (§6.2 point 4).
/// The route table only counts hops from this node, so a segment between two
/// waypoints is taken to be at least the difference, and at least one: a lower
/// bound that refuses no path that would work.
fn over_limit(topology: &dyn PathTopology, via: &[u32], dst: u32) -> Option<u32> {
    let limit = u32::from(routed_ttl(via.len()));
    let mut total = 0_u32;
    let mut previous = 0_u32;
    for &node in via.iter().chain([&dst]) {
        let hops = topology
            .hops(node)
            .map_or(previous.saturating_add(1), u32::from);
        total += hops.abs_diff(previous).max(1);
        previous = hops;
        if total > limit {
            return Some(node);
        }
    }
    None
}

/// The paths of one node in one network.
pub struct SourceRouter {
    own: u32,
    paths: BTreeMap<u32, Path>,
    /// The highest `ts` accepted of each reporter.
    accepted: BTreeMap<u32, u32>,
    verified: VecDeque<MonoMs>,
    one_offs: OneOffs,
    outputs: VecDeque<PathOutput>,
    next_tick: MonoMs,
}

impl SourceRouter {
    pub fn new(own: u32) -> Self {
        Self {
            own,
            paths: BTreeMap::new(),
            accepted: BTreeMap::new(),
            verified: VecDeque::new(),
            one_offs: OneOffs::default(),
            outputs: VecDeque::new(),
            next_tick: MonoMs::default(),
        }
    }

    /// Replaces the configured paths. One that is unchanged keeps its state; a
    /// new or changed one starts pending. Nothing changes on an error.
    pub fn set_paths(&mut self, now: MonoMs, paths: Vec<PathConfig>) -> Result<(), ConfigError> {
        check(self.own, &paths)?;
        let kept: BTreeSet<u32> = paths.iter().map(|path| path.route_id).collect();
        let outputs = &mut self.outputs;
        self.paths.retain(|&route_id, _| {
            let keep = kept.contains(&route_id);
            if !keep {
                let entry = None;
                outputs.push_back(PathOutput::Install { route_id, entry });
            }
            keep
        });
        for config in paths {
            let route_id = config.route_id;
            if self
                .paths
                .get(&route_id)
                .is_some_and(|path| path.config == config)
            {
                continue;
            }
            let mut path = Path::new(config, now);
            // A strict path must not leak before its first tick.
            path.publish(&mut self.outputs);
            self.paths.insert(route_id, path);
        }
        self.next_tick = now;
        Ok(())
    }

    pub fn status(&self, route_id: u32) -> Option<PathStatus> {
        self.paths.get(&route_id).map(Path::status)
    }

    pub fn poll_output(&mut self) -> Option<PathOutput> {
        self.outputs.pop_front()
    }

    /// The earliest instant at which [`Self::tick`] has work.
    pub fn next_deadline(&self) -> Option<MonoMs> {
        let probes = self
            .paths
            .values()
            .map(|path| path.probes.next())
            .filter(|&at| at > MonoMs::default())
            .min();
        let tick = (!self.paths.is_empty()).then_some(self.next_tick);
        [tick, probes, self.one_offs.next_deadline()]
            .into_iter()
            .flatten()
            .min()
    }

    /// Runs every timer that is due. Also call it when the directory or the
    /// route table changed.
    pub fn tick(&mut self, env: &mut PathEnv<'_>) {
        self.next_tick = MonoMs(env.now.0.saturating_add(TICK_MS));
        for path in self.paths.values_mut() {
            path.evaluate(env);
            path.probe(env, &mut self.outputs);
            path.publish(&mut self.outputs);
        }
        for node in self.one_offs.expire(env.now) {
            self.outputs.push_back(PathOutput::Suspect { node });
        }
    }

    /// A PathProbeAck from the end of the session with `peer`.
    pub fn on_probe_ack(&mut self, env: &PathEnv<'_>, peer: u32, body: &[u8]) {
        let Some((route_id, nonce)) = probe_ack(body) else {
            return;
        };
        if route_id == 0 {
            return self.one_offs.answered(env.now, peer, nonce);
        }
        let Some(path) = self.paths.get_mut(&route_id) else {
            return;
        };
        if path.dst == Some(peer) && path.probes.answered(nonce) {
            path.evaluate(env);
            path.publish(&mut self.outputs);
        }
    }

    /// The probe `nonce` of a path could not be sent: before a path is up that
    /// is not held against it. A comparison (`route_id` 0) without both of its
    /// probes proves nothing and ends.
    pub fn probe_unsent(&mut self, now: MonoMs, route_id: u32, nonce: u64) {
        if route_id == 0 {
            return self.one_offs.unsent(nonce);
        }
        if let Some(path) = self.paths.get_mut(&route_id) {
            if path.state == PathState::Pending {
                path.probes.unsent(now, nonce);
            }
        }
    }

    /// One PathError packet addressed to this node (§6.5). True if it made a
    /// path fall back. A full quota passes, so such a report is only recorded:
    /// probes tell whether the path still works (§6.5 rule 2).
    pub fn on_path_error(&mut self, env: &PathEnv<'_>, packet: &[u8]) -> bool {
        let Some(report) = PathError::decode(packet) else {
            return false;
        };
        if report.target_node != self.own || !self.genuine(env, &report) {
            return false;
        }
        let now = env.now;
        let mut fell = false;
        for path in self.paths.values_mut() {
            if !path.accepts(env, &report) {
                continue;
            }
            path.reported = Some(report.failed_node);
            if report.reason == ErrorReason::Quota {
                continue;
            }
            path.held_until = MonoMs(now.0.saturating_add(HOLD_MS));
            path.fail(now, (FallbackReason::PathError, report.failed_node));
            path.publish(&mut self.outputs);
            fell = true;
        }
        fell
    }

    /// A report some path accepts, fresh, new and signed by its reporter. The
    /// cheap checks come first.
    fn genuine(&mut self, env: &PathEnv<'_>, report: &PathError) -> bool {
        let ts = u64::from(report.ts);
        let wanted = self.paths.values().any(|path| path.accepts(env, report));
        let seen = self.accepted.get(&report.reporter);
        if !wanted
            || ts.abs_diff(env.unix) > TS_WINDOW_SECS
            || seen.is_some_and(|&seen| report.ts <= seen)
        {
            return false;
        }
        let now = env.now;
        while self
            .verified
            .front()
            .is_some_and(|at| now.0.saturating_sub(at.0) >= 1_000)
        {
            self.verified.pop_front();
        }
        if self.verified.len() >= VERIFY_PER_SEC {
            return false;
        }
        self.verified.push_back(now);
        let network = env.directory.path_network();
        let signed = env
            .directory
            .report_keys(report.reporter)
            .iter()
            .any(|key| report.verify(&network, key));
        if signed {
            // Only members that paths name get here, so the map stays small.
            self.accepted.insert(report.reporter, report.ts);
        }
        signed
    }

    /// Probes `node` through the next hop in use and through `alternative`
    /// (§10.8 mitigation 3). The host calls it when traffic to `node` went
    /// unanswered past the keepalive timeout. [`PathOutput::Suspect`] follows
    /// after 3 s if only the alternative answered. False over the limits.
    pub fn compare(
        &mut self,
        env: &mut PathEnv<'_>,
        node: u32,
        current: u32,
        alternative: u32,
    ) -> bool {
        let nonces = [env.nonce(), env.nonce()];
        if current == alternative || !self.one_offs.compare(env.now, node, nonces) {
            return false;
        }
        for (first_hop, nonce) in [current, alternative].into_iter().zip(nonces) {
            self.one_off(node, first_hop, nonce);
        }
        true
    }

    /// Measures the round trip to `node` through the relay `hop`, for path
    /// switching (§8.7 point 1). Read it with [`Self::relay_cost_ms`].
    pub fn measure(&mut self, env: &mut PathEnv<'_>, node: u32, hop: u32) -> bool {
        let nonce = env.nonce();
        if !self.one_offs.measure(env.now, node, nonce) {
            return false;
        }
        self.one_off(node, hop, nonce);
        true
    }

    /// For `NatHost::relay_cost_ms`.
    pub fn relay_cost_ms(&self, now: MonoMs, node: u32) -> Option<u32> {
        self.one_offs.round_trip(now, node)
    }

    fn one_off(&mut self, node: u32, first_hop: u32, nonce: u64) {
        self.outputs.push_back(PathOutput::Probe {
            route_id: 0,
            nonce,
            node,
            first_hop: Some(first_hop),
            via: Vec::new(),
            body: probe(0, nonce),
        });
    }
}

fn check(own: u32, paths: &[PathConfig]) -> Result<(), ConfigError> {
    let mut ids = BTreeSet::new();
    for (at, path) in paths.iter().enumerate() {
        if path.route_id == 0 || !ids.insert(path.route_id) {
            return Err(ConfigError::RouteId);
        }
        let via = &path.via;
        let repeated = via
            .iter()
            .enumerate()
            .any(|(at, node)| via[..at].contains(node));
        let named = match path.target {
            PathTarget::Node(node) => via.contains(&node),
            PathTarget::Subnet(_) => false,
        };
        if via.is_empty() || via.len() > MAX_WAYPOINTS || repeated || named || via.contains(&own) {
            return Err(ConfigError::Via);
        }
        if path.target == PathTarget::Node(own)
            || paths[..at].iter().any(|other| other.target == path.target)
        {
            return Err(ConfigError::Target);
        }
    }
    Ok(())
}
