//! Link sessions as routing neighbors: probes, who gets updates (§10.1 point
//! 4), and pricing the ways to a destination with their links (§10.5).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use mesh_native_core::MonoMs;
use mesh_native_graph::Role;

use super::metric::{LinkCarrier, Probes, MAX_METRIC};
use super::table::{margin, Dest, Path};
use super::wire::{Message, MAX_REQUESTED};
use super::{elapsed, RouteEnv, RouteSigner, Router};

/// The cost a suspect neighbor carries for a minute (§10.8).
const PENALTY: u16 = 100;
/// The `border` and `relay` bits of a role (§2.3).
pub(super) const PREFERRED_ROLES: u8 = 0x0c;
/// How long a request for updates may go unanswered before it is repeated.
const ASK_AGAIN_MS: u64 = 10_000;
/// 3.5 of the longest update interval.
const DEMAND_MS: u64 = 420_000;

/// What was last sent to a neighbor about one destination.
#[derive(Clone, Copy)]
pub(super) struct Sent {
    /// The seqno of the route it holds from this node; `None` once withdrawn.
    pub seqno: Option<u16>,
    /// Whether it has the announcement of that seqno.
    pub announced: bool,
    pub at: MonoMs,
}

pub(super) struct Neighbor {
    pub carrier: LinkCarrier,
    pub probes: Probes,
    next_probe: MonoMs,
    /// A route neighbor of this node.
    pub designated: bool,
    /// It asked for updates.
    pub subscriber: bool,
    /// The nodes it asked for, if not all.
    pub wants: Option<BTreeSet<u32>>,
    pub out: BTreeMap<Dest, Sent>,
    pub dirty: BTreeSet<Dest>,
    pub next_full: MonoMs,
    /// The interval of the full updates to it.
    pub send_interval_s: u16,
    /// Triggered update messages of the last second.
    pub triggered: VecDeque<MonoMs>,
    /// When a route to an originator last went either way.
    pub demand: BTreeMap<u32, MonoMs>,
    /// The update interval it declared, clamped.
    pub interval_s: u16,
    /// The running and the last complete full update sequence.
    pub sequence: Option<MonoMs>,
    pub previous_sequence: Option<MonoMs>,
    /// When it was last asked for everything, and last sent part of it.
    pub asked: Option<MonoMs>,
    pub heard: Option<MonoMs>,
    pub invalid: VecDeque<MonoMs>,
    /// Announcements of it that went to signature verification.
    pub verified: VecDeque<MonoMs>,
    pub paused_until: MonoMs,
    /// Members whose announcements it referred to and this node lacks, and when
    /// some were last asked for.
    pub missing: BTreeSet<u32>,
    pub requested: Option<MonoMs>,
    /// When it last got everything again on request.
    pub resent: Option<MonoMs>,
    pub seqno_requests: VecDeque<MonoMs>,
    /// Seqno requests forwarded to it, per originator.
    pub forwarded: BTreeMap<u32, MonoMs>,
    /// Originators whose route through it was judged suspect.
    pub suspects: BTreeMap<u32, MonoMs>,
    pub escalated: Option<MonoMs>,
    pub penalty_until: MonoMs,
    pub traced: BTreeMap<u32, MonoMs>,
    pub traces: VecDeque<MonoMs>,
}

impl Neighbor {
    pub fn new(carrier: LinkCarrier, now: MonoMs) -> Self {
        Self {
            carrier,
            probes: Probes::default(),
            next_probe: now,
            designated: false,
            subscriber: false,
            wants: None,
            out: BTreeMap::new(),
            dirty: BTreeSet::new(),
            next_full: now,
            send_interval_s: 16,
            triggered: VecDeque::new(),
            demand: BTreeMap::new(),
            interval_s: 16,
            sequence: None,
            previous_sequence: None,
            asked: None,
            heard: None,
            invalid: VecDeque::new(),
            verified: VecDeque::new(),
            paused_until: MonoMs::default(),
            missing: BTreeSet::new(),
            requested: None,
            resent: None,
            seqno_requests: VecDeque::new(),
            forwarded: BTreeMap::new(),
            suspects: BTreeMap::new(),
            escalated: None,
            penalty_until: MonoMs::default(),
            traced: BTreeMap::new(),
            traces: VecDeque::new(),
        }
    }

    /// Whether updates go to it.
    pub fn listens(&self) -> bool {
        self.designated || self.subscriber
    }

    /// Whether to ask it for its routes: at first, when the request or its
    /// answer got lost, and when it restarted and forgot this node.
    fn unheard(&self, now: MonoMs) -> bool {
        let wait_ms = if self.heard >= self.asked {
            u64::from(self.interval_s) * 3_000
        } else {
            ASK_AGAIN_MS
        };
        self.asked.is_none() || elapsed(self.asked.max(self.heard), now, wait_ms)
    }

    pub fn forget_demand(&mut self, now: MonoMs) {
        self.demand
            .retain(|_, at| now.0.saturating_sub(at.0) <= DEMAND_MS);
    }

    /// The cost of the link, `None` while it is unusable.
    pub fn cost(&self, now: MonoMs) -> Option<u16> {
        let cost = self.probes.cost(self.carrier)?;
        let penalty = if now < self.penalty_until { PENALTY } else { 0 };
        Some(cost.saturating_add(penalty).min(MAX_METRIC))
    }
}

impl<S: RouteSigner> Router<S> {
    pub(super) fn probe_neighbors(&mut self, now: MonoMs) {
        let interval = self.config.probe_interval_ms;
        let due: Vec<u32> = self
            .neighbors
            .iter()
            .filter(|(_, neighbor)| now >= neighbor.next_probe)
            .map(|(&node, _)| node)
            .collect();
        for node in due {
            let Some(neighbor) = self.neighbors.get_mut(&node) else {
                continue;
            };
            neighbor.next_probe = MonoMs(now.0.saturating_add(interval));
            let (seq, tx_us) = neighbor.probes.probe(now);
            self.send(node, &Message::Probe { seq, tx_us });
        }
    }

    pub(super) fn on_probe(&mut self, from: u32, seq: u32, tx_us: u64) {
        let answer = Message::ProbeAck {
            seq,
            tx_us,
            load: self.load_penalty,
            transit: self.forwards(),
        };
        self.send(from, &answer);
    }

    pub(super) fn on_probe_ack(
        &mut self,
        env: &RouteEnv<'_>,
        from: u32,
        (seq, tx_us): (u32, u64),
        (load, transit): (u8, bool),
    ) {
        let Some(neighbor) = self.neighbors.get_mut(&from) else {
            return;
        };
        let unmeasured = neighbor.cost(env.now).is_none();
        if !neighbor.probes.answered(env.now, seq, tx_us) {
            return;
        }
        neighbor.probes.load = load;
        neighbor.probes.transit = Some(transit);
        // A link that came up is used at once, not at the next tick.
        if unmeasured && neighbor.cost(env.now).is_some() {
            self.recompute_all(env);
        }
    }

    /// Whether this node carries routes of others.
    pub(super) fn forwards(&self) -> bool {
        self.config.transit && self.role != Role::Access
    }

    /// Picks the route neighbors: border nodes and relays first, then the
    /// cheapest links, where one in use has to be clearly beaten. Each is asked
    /// for everything it has until it sends its routes.
    pub(super) fn designate(&mut self, env: &RouteEnv<'_>) {
        let mut ranked: Vec<(bool, u16, u32)> = self
            .neighbors
            .iter()
            .map(|(&node, neighbor)| {
                let preferred = env
                    .directory
                    .member(node)
                    .is_some_and(|member| member.role.bits() & PREFERRED_ROLES != 0);
                let cost = neighbor.cost(env.now).map_or(u16::MAX, |cost| {
                    let bonus = if neighbor.designated { margin(cost) } else { 0 };
                    cost.saturating_sub(bonus)
                });
                (!preferred, cost, node)
            })
            .collect();
        ranked.sort_unstable();
        for (rank, (_, _, node)) in ranked.into_iter().enumerate() {
            let chosen = rank < self.config.route_neighbors;
            let Some(neighbor) = self.neighbors.get_mut(&node) else {
                continue;
            };
            if chosen && !neighbor.designated {
                neighbor.next_full = env.now;
            }
            neighbor.designated = chosen;
            if !chosen || !neighbor.unheard(env.now) {
                continue;
            }
            neighbor.asked = Some(env.now);
            // More than one message can name: take everything, keep those.
            let nodes: Vec<u32> = match &self.subscriptions {
                Some(nodes) if nodes.len() <= MAX_REQUESTED => nodes.iter().copied().collect(),
                _ => Vec::new(),
            };
            let request = Message::Request {
                summaries: true,
                announcements: nodes.is_empty(),
                nodes,
            };
            self.send(node, &request);
        }
    }

    /// Every way to `dest` over a usable link that is not demoted for it.
    pub(super) fn paths(&self, now: MonoMs, dest: Dest) -> Vec<Path> {
        let Some(entry) = self.routes.get(&dest) else {
            return Vec::new();
        };
        let link = |via: u32| {
            let cost = self.neighbors.get(&via)?.cost(now)?;
            (!entry.demotes(now, via)).then_some(cost)
        };
        let mut paths: Vec<Path> = entry
            .candidates
            .iter()
            .filter_map(|(&via, held)| {
                let metric = held.metric.checked_add(link(via)?)?;
                (metric <= MAX_METRIC).then_some(Path {
                    via,
                    advertised: held.metric,
                    metric,
                    hops: held.hops.saturating_add(1),
                    seqno: held.seqno,
                    direct: dest == Dest::Node(via),
                })
            })
            .collect();
        // A link to the destination itself counts without any update from it.
        if let Dest::Node(node) = dest {
            if !entry.candidates.contains_key(&node) {
                if let Some(metric) = link(node) {
                    let seqno = entry
                        .latest_seqno()
                        .or(entry.distance().map(|(seqno, _)| seqno))
                        .unwrap_or_default();
                    paths.push(Path {
                        via: node,
                        advertised: 0,
                        metric,
                        hops: 1,
                        seqno,
                        direct: true,
                    });
                }
            }
        }
        paths
    }

    pub(super) fn recompute(&mut self, env: &RouteEnv<'_>, dest: Dest) {
        let paths = self.paths(env.now, dest);
        let mode = self.config.metric_mode;
        let Some(entry) = self.routes.get_mut(&dest) else {
            return;
        };
        let outcome = entry.select(env.now, &paths, mode);
        self.hops_changed |= entry.moved();
        if outcome.publish {
            self.mark_dirty(dest);
        }
        if let Some((via, seqno)) = outcome.starved {
            self.request_seqno(dest.origin(), via, seqno);
        }
    }

    pub(super) fn recompute_all(&mut self, env: &RouteEnv<'_>) {
        let dests: Vec<Dest> = self.routes.keys().copied().collect();
        for dest in dests {
            self.recompute(env, dest);
        }
    }

    pub(super) fn mark_dirty(&mut self, dest: Dest) {
        for neighbor in self.neighbors.values_mut() {
            if neighbor.listens() {
                neighbor.dirty.insert(dest);
            }
        }
    }
}
