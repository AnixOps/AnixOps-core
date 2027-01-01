//! Simultaneous probing and the two phases of one attempt (§§8.5 and 8.6).
//!
//! The same engine serves both transports: the caller sends each [`Send`] as an
//! AddrPing inside a session or as a sessionless Ping.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use mesh_native_core::MonoMs;

use super::budget::{ProbeProfile, TokenBucket};

/// Send instants of one candidate, relative to its start (§8.5 point 2).
const OFFSETS: [u64; 4] = [0, 500, 1_500, 3_500];
const PHASE_MS: u64 = 8_000;
/// Waits after a failed attempt; the last one repeats (§8.5 point 5).
const RETRY_MS: [u64; 4] = [30_000, 120_000, 600_000, 1_800_000];
/// Traffic this recent counts as wanting a path (§8.5 point 1).
pub(crate) const ACTIVE_MS: u64 = 60_000;
/// How long an unanswered probe and a ping heard from a peer are remembered.
const MEMORY_MS: u64 = 30_000;
const PREDICTION_GAP_MS: u64 = 600_000;
const PREDICTIONS_PER_HOUR: usize = 4;
const HOUR_MS: u64 = 3_600_000;
/// How often a peer's new candidate sets may start the schedule over in
/// [`RESET_WINDOW_MS`]. Without a limit a peer could keep this node probing
/// addresses of its choice (§8.8 rule 3).
const RESETS: usize = 6;
const RESET_WINDOW_MS: u64 = 600_000;
const MAX_MEMORY: usize = 512;
const MAX_DESTINATIONS: usize = 4096;

/// One probe the caller has to send now.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Send {
    pub node: u32,
    pub to: SocketAddr,
    pub tx_id: u64,
}

/// An address proven in both directions (§8.5 point 4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Verified {
    pub node: u32,
    pub address: SocketAddr,
    pub rtt_ms: u32,
}

struct Target {
    address: SocketAddr,
    tx_id: u64,
    start: MonoMs,
    next: usize,
}

impl Target {
    fn due(&self) -> Option<MonoMs> {
        let offset = OFFSETS.get(self.next)?;
        Some(MonoMs(self.start.0.saturating_add(*offset)))
    }
}

struct Attempt {
    started: MonoMs,
    predicting: bool,
    targets: Vec<Target>,
}

impl Attempt {
    fn ends(&self) -> MonoMs {
        MonoMs(self.started.0.saturating_add(PHASE_MS))
    }
}

struct PeerState {
    candidates: Vec<SocketAddr>,
    predicted: Vec<SocketAddr>,
    low_power: bool,
    /// The candidate set stops counting here (§8.4).
    expires: Option<MonoMs>,
    /// When new sets started the schedule over.
    resets: Vec<MonoMs>,
    /// This node's own set went to the peer.
    published: bool,
    traffic: Option<MonoMs>,
    attempt: Option<Attempt>,
    failures: usize,
    next_try: MonoMs,
    pace: TokenBucket,
    predictions: Vec<MonoMs>,
    /// `(tx_id, destination, sent)` of probes still unanswered.
    pending: Vec<(u64, SocketAddr, MonoMs)>,
    /// Addresses the peer's own pings came from.
    heard: Vec<(SocketAddr, MonoMs)>,
    /// Addresses that answered, with the round trip.
    answered: Vec<(SocketAddr, MonoMs, u32)>,
    verified: Option<SocketAddr>,
}

impl PeerState {
    fn new(profile: ProbeProfile) -> Self {
        Self {
            candidates: Vec::new(),
            predicted: Vec::new(),
            low_power: false,
            expires: None,
            resets: Vec::new(),
            published: false,
            traffic: None,
            attempt: None,
            failures: 0,
            next_try: MonoMs(0),
            pace: TokenBucket::new(profile.per_target_rate(), 1),
            predictions: Vec::new(),
            pending: Vec::new(),
            heard: Vec::new(),
            answered: Vec::new(),
            verified: None,
        }
    }

    fn active(&self, now: MonoMs) -> bool {
        self.traffic
            .is_some_and(|at| now.0.saturating_sub(at.0) < ACTIVE_MS)
    }

    fn wants(&self, now: MonoMs) -> bool {
        self.published
            && self.attempt.is_none()
            && self.verified.is_none()
            && !self.candidates.is_empty()
            && self.expires.is_none_or(|at| now < at)
            && self.active(now)
    }

    fn remember(&mut self, now: MonoMs, tx_id: u64, to: SocketAddr) {
        let fresh = |at: MonoMs| now.0.saturating_sub(at.0) < MEMORY_MS;
        self.pending.retain(|&(_, _, at)| fresh(at));
        self.heard.retain(|&(_, at)| fresh(at));
        self.answered.retain(|&(_, at, _)| fresh(at));
        if self.pending.len() < MAX_MEMORY
            && !self
                .pending
                .iter()
                .any(|&(id, at, _)| id == tx_id && at == to)
        {
            self.pending.push((tx_id, to, now));
        }
    }

    fn verify(&mut self, node: u32, from: SocketAddr) -> Option<Verified> {
        if self.verified == Some(from) || !self.heard.iter().any(|&(at, _)| at == from) {
            return None;
        }
        let rtt_ms = self.answered.iter().find(|&&(at, ..)| at == from)?.2;
        self.verified = Some(from);
        self.failures = 0;
        self.attempt = None;
        Some(Verified {
            node,
            address: from,
            rtt_ms,
        })
    }

    /// §8.6: one predicting phase per ten minutes and four per hour.
    fn may_predict(&mut self, now: MonoMs) -> bool {
        self.predictions
            .retain(|&at| now.0.saturating_sub(at.0) < HOUR_MS);
        let recent = self
            .predictions
            .last()
            .is_some_and(|&at| now.0.saturating_sub(at.0) < PREDICTION_GAP_MS);
        !self.predicted.is_empty() && !recent && self.predictions.len() < PREDICTIONS_PER_HOUR
    }

    fn fail(&mut self, now: MonoMs) {
        let wait = RETRY_MS[self.failures.min(RETRY_MS.len() - 1)];
        let factor = if self.low_power { 2 } else { 1 };
        self.failures = self.failures.saturating_add(1);
        self.attempt = None;
        self.next_try = MonoMs(now.0.saturating_add(wait * factor));
    }
}

/// The active probing of one node, within the budgets of §8.8.
pub struct Traversal {
    profile: ProbeProfile,
    peers: BTreeMap<u32, PeerState>,
    global: TokenBucket,
    predicted: TokenBucket,
    destinations: BTreeMap<IpAddr, TokenBucket>,
    /// No new attempt: no foreground traffic or low-power mode (§8.8).
    paused: bool,
}

fn draw(entropy: &mut dyn FnMut(&mut [u8])) -> u64 {
    let mut bytes = [0; 8];
    entropy(&mut bytes);
    u64::from_le_bytes(bytes)
}

fn targets(
    addresses: &[SocketAddr],
    now: MonoMs,
    spacing: u64,
    entropy: &mut dyn FnMut(&mut [u8]),
) -> Vec<Target> {
    addresses
        .iter()
        .enumerate()
        .map(|(at, &address)| Target {
            address,
            tx_id: draw(entropy),
            start: MonoMs(now.0.saturating_add(spacing * at as u64)),
            next: 0,
        })
        .collect()
}

impl Traversal {
    pub fn new(profile: ProbeProfile) -> Self {
        Self {
            profile,
            peers: BTreeMap::new(),
            global: TokenBucket::new(profile.active_rate(), 1),
            predicted: TokenBucket::new(profile.predicted_rate(), 1),
            destinations: BTreeMap::new(),
            paused: false,
        }
    }

    fn peer(&mut self, node: u32) -> &mut PeerState {
        let profile = self.profile;
        self.peers
            .entry(node)
            .or_insert_with(|| PeerState::new(profile))
    }

    /// The peer's accepted and filtered candidates, in its priority order, and
    /// the predicted ports. A new set restarts the schedule, a few times at most.
    pub fn set_candidates(
        &mut self,
        now: MonoMs,
        node: u32,
        candidates: Vec<SocketAddr>,
        mut predicted: Vec<SocketAddr>,
        low_power: bool,
    ) {
        predicted.truncate(self.profile.predicted_ports());
        let peer = self.peer(node);
        peer.low_power = low_power;
        if peer.candidates == candidates && peer.predicted == predicted {
            return;
        }
        peer.candidates = candidates;
        peer.predicted = predicted;
        // A running attempt probes the old list.
        let running = peer.attempt.take().is_some();
        peer.resets
            .retain(|&at| now.0.saturating_sub(at.0) < RESET_WINDOW_MS);
        if peer.resets.len() < RESETS {
            peer.resets.push(now);
            peer.failures = 0;
            peer.next_try = now;
        } else if running {
            peer.fail(now);
        }
    }

    /// No attempt starts from the candidates of `node` at `at` or later.
    pub fn expire_at(&mut self, node: u32, at: MonoMs) {
        self.peer(node).expires = Some(at);
    }

    /// The session with `node` is direct already: nothing to look for.
    pub fn rest(&mut self, node: u32) {
        if let Some(peer) = self.peers.get_mut(&node) {
            peer.traffic = None;
            peer.attempt = None;
            peer.verified = None;
        }
    }

    /// The verified address of `node` came to nothing. Probing goes on after
    /// the usual wait (§8.7 point 4).
    pub fn failed(&mut self, now: MonoMs, node: u32) {
        if let Some(peer) = self.peers.get_mut(&node) {
            if peer.verified.take().is_some() {
                peer.fail(now);
            }
        }
    }

    /// This node's own set went to `node`.
    pub fn published(&mut self, node: u32) {
        self.peer(node).published = true;
    }

    /// Traffic waits for `node` or flowed with it.
    pub fn traffic(&mut self, at: MonoMs, node: u32) {
        let peer = self.peer(node);
        peer.traffic = peer.traffic.max(Some(at));
    }

    pub fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
    }

    /// The last round trip of `from`, while it is remembered.
    pub fn round_trip(&self, node: u32, from: SocketAddr) -> Option<u32> {
        let peer = self.peers.get(&node)?;
        let held = peer.answered.iter().find(|&&(at, ..)| at == from)?;
        Some(held.2)
    }

    pub fn active(&self, now: MonoMs, node: u32) -> bool {
        self.peers.get(&node).is_some_and(|peer| peer.active(now))
    }

    /// A new interface address or mapping: the schedule starts over, for
    /// `node` only or for every active peer.
    pub fn restart(&mut self, now: MonoMs, node: Option<u32>) {
        for (&id, peer) in &mut self.peers {
            if node.is_none_or(|only| only == id) && (node.is_some() || peer.active(now)) {
                peer.failures = 0;
                peer.next_try = now;
                peer.verified = None;
            }
        }
    }

    pub fn forget(&mut self, node: u32) {
        self.peers.remove(&node);
    }

    /// An authenticated ping of `node` from `from`.
    pub fn on_ping(&mut self, now: MonoMs, node: u32, from: SocketAddr) -> Option<Verified> {
        let peer = self.peer(node);
        peer.heard.retain(|&(at, _)| at != from);
        if peer.heard.len() >= MAX_MEMORY {
            peer.heard.remove(0);
        }
        peer.heard.push((from, now));
        peer.verify(node, from)
    }

    /// A pong of `node`. It counts only from where the probe went.
    pub fn on_pong(
        &mut self,
        now: MonoMs,
        node: u32,
        from: SocketAddr,
        tx_id: u64,
    ) -> Option<Verified> {
        let peer = self.peers.get_mut(&node)?;
        let at = peer
            .pending
            .iter()
            .position(|&(id, to, _)| id == tx_id && to == from)?;
        let (_, _, sent) = peer.pending.remove(at);
        let rtt = u32::try_from(now.0.saturating_sub(sent.0)).unwrap_or(u32::MAX);
        peer.answered.retain(|&(held, ..)| held != from);
        peer.answered.push((from, now, rtt));
        peer.verify(node, from)
    }

    /// A probe outside an attempt, whose answer counts: the supplementary ping
    /// and the keepalive of a path. It returns the transaction ID.
    pub fn track(
        &mut self,
        now: MonoMs,
        node: u32,
        to: SocketAddr,
        entropy: &mut dyn FnMut(&mut [u8]),
    ) -> u64 {
        let tx_id = draw(entropy);
        self.peer(node).remember(now, tx_id, to);
        tx_id
    }

    /// Charges the active budgets for one probe of a path keepalive.
    pub fn admit_keepalive(&mut self, now: MonoMs, node: u32, to: SocketAddr) -> bool {
        self.admit(now, node, to.ip(), false)
    }

    fn admit(&mut self, now: MonoMs, node: u32, to: IpAddr, predicting: bool) -> bool {
        let rate = self.profile.per_target_rate();
        if self.destinations.len() >= MAX_DESTINATIONS && !self.destinations.contains_key(&to) {
            self.destinations.clear();
        }
        let destination = self
            .destinations
            .entry(to)
            .or_insert_with(|| TokenBucket::new(rate, 1));
        let Some(peer) = self.peers.get_mut(&node) else {
            return false;
        };
        if !self.global.ready(now)
            || !destination.ready(now)
            || !peer.pace.ready(now)
            || (predicting && !self.predicted.ready(now))
        {
            return false;
        }
        if predicting {
            self.predicted.take(now);
        }
        self.global.take(now) && destination.take(now) && peer.pace.take(now)
    }

    fn running(&self) -> usize {
        self.peers
            .values()
            .filter(|peer| peer.attempt.is_some())
            .count()
    }

    /// Starts due attempts, changes phases and returns the probes to send now.
    pub fn poll(&mut self, now: MonoMs, entropy: &mut dyn FnMut(&mut [u8])) -> Vec<Send> {
        self.advance(now, entropy);
        let mut due: Vec<(MonoMs, u32, usize)> = Vec::new();
        for (&node, peer) in &self.peers {
            let targets = peer.attempt.iter().flat_map(|a| a.targets.iter());
            for (at, target) in targets.enumerate() {
                if let Some(when) = target.due().filter(|&when| when <= now) {
                    due.push((when, node, at));
                }
            }
        }
        due.sort_unstable();
        due.into_iter()
            .filter_map(|(_, node, at)| self.fire(now, node, at))
            .collect()
    }

    fn fire(&mut self, now: MonoMs, node: u32, at: usize) -> Option<Send> {
        let attempt = self.peers.get(&node)?.attempt.as_ref()?;
        let (address, predicting) = (attempt.targets.get(at)?.address, attempt.predicting);
        if !self.admit(now, node, address.ip(), predicting) {
            return None;
        }
        let peer = self.peers.get_mut(&node)?;
        let target = peer.attempt.as_mut()?.targets.get_mut(at)?;
        target.next += 1;
        let tx_id = target.tx_id;
        peer.remember(now, tx_id, address);
        Some(Send {
            node,
            to: address,
            tx_id,
        })
    }

    fn advance(&mut self, now: MonoMs, entropy: &mut dyn FnMut(&mut [u8])) {
        let spacing = self.profile.candidate_spacing_ms();
        let mut running = self.running();
        let limit = self.profile.concurrent_attempts();
        let paused = self.paused;
        for peer in self.peers.values_mut() {
            let ended = peer.attempt.as_ref().filter(|a| now >= a.ends());
            if let Some(predicting) = ended.map(|a| a.predicting) {
                if !predicting && peer.may_predict(now) {
                    peer.predictions.push(now);
                    peer.attempt = Some(Attempt {
                        started: now,
                        predicting: true,
                        targets: targets(&peer.predicted, now, spacing, entropy),
                    });
                } else {
                    peer.fail(now);
                    running = running.saturating_sub(1);
                }
            }
            if !paused && running < limit && peer.wants(now) && now >= peer.next_try {
                running += 1;
                peer.attempt = Some(Attempt {
                    started: now,
                    predicting: false,
                    targets: targets(&peer.candidates, now, spacing, entropy),
                });
            }
        }
    }

    /// The earliest instant at which [`Self::poll`] has work.
    pub fn next_deadline(&self, now: MonoMs) -> Option<MonoMs> {
        let full = self.running() >= self.profile.concurrent_attempts();
        self.peers
            .values()
            .filter_map(|peer| match &peer.attempt {
                Some(attempt) => {
                    // An overdue probe waits for a token.
                    let mut wait = self.global.next_ready().max(peer.pace.next_ready());
                    if attempt.predicting {
                        wait = wait.max(self.predicted.next_ready());
                    }
                    let ready = |target: &Target| {
                        let bucket = self.destinations.get(&target.address.ip());
                        let free = bucket.map_or(MonoMs(0), TokenBucket::next_ready);
                        Some(target.due()?.max(free))
                    };
                    let probe = attempt
                        .targets
                        .iter()
                        .filter_map(ready)
                        .min()
                        .map(|due| due.max(wait).max(MonoMs(now.0.saturating_add(1))));
                    Some(probe.map_or(attempt.ends(), |at| at.min(attempt.ends())))
                }
                None => (!full && !self.paused && peer.wants(now)).then(|| peer.next_try.max(now)),
            })
            .min()
    }
}

#[cfg(test)]
#[path = "traversal_tests.rs"]
mod tests;
