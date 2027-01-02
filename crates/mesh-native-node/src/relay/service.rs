//! The relay's side of §9: who may be forwarded, how fast, and reservations.

use std::collections::BTreeMap;

use mesh_native_core::MonoMs;
use mesh_native_graph::Role;

use super::messages::{Ack, Reserve, ACCEPTED, NO_RESOURCES, REFUSED, RELAY_BUSY, RELAY_RESERVE};
use super::queue::{Queued, Queues};
use super::quota::{Bucket, Rate, RESERVED, UNRESERVED};
use super::source::SourceRouting;
use crate::link::DATA_OVERHEAD;
use crate::{Env, Event, Frame, Manager, PeerDirectory};

/// Granted when a request names no duration.
const DEFAULT_TTL_S: u32 = 600;
const MAX_TTL_S: u32 = 3_600;
/// Source state, beyond a reservation, is due to go this long after its last
/// frame.
const SOURCE_IDLE_MS: u64 = 110_000;
/// Together with the idle time, no more than the 120 seconds of §9.4.
const SWEEP_MS: u64 = 10_000;
/// The least time between sweeps while a full table turns newcomers away, so
/// that they cannot make the relay walk its tables for every frame.
const FULL_SWEEP_MS: u64 = 1_000;
const BUSY_INTERVAL_MS: u64 = 1_000;
/// The least burst of the node-wide bucket; otherwise a tenth of a second.
const TOTAL_MIN_BURST: u64 = 64 * 1024;
/// The `border` and `relay` bits of a role (§2.3).
const RELAYS_BY_DEFAULT: u8 = 0x04 | 0x08;

/// Platform budgets of §§9.2 and 9.3.
#[derive(Clone, Copy, Debug)]
pub struct RelayConfig {
    /// Local switch. `None` relays on border and relay roles only (§9.1). An
    /// access node never relays. The manager hands frames over only with
    /// [`NodeConfig::relay_handoff`](crate::NodeConfig::relay_handoff).
    pub enabled: Option<bool>,
    /// Reservations held at once.
    pub max_reservations: usize,
    /// Source link sessions forwarded at once.
    pub max_sources: usize,
    /// All relayed traffic of this node.
    pub total_bytes_per_sec: u64,
}

impl RelayConfig {
    /// Desktop and server.
    pub const DESKTOP: Self = Self::new(4_096);
    pub const OPENWRT: Self = Self::new(256);

    const fn new(sessions: usize) -> Self {
        Self {
            enabled: None,
            max_reservations: sessions,
            max_sources: sessions,
            // 200 Mbit/s.
            total_bytes_per_sec: 25_000_000,
        }
    }
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self::DESKTOP
    }
}

/// Why a frame was not forwarded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayDrop {
    /// This node does not relay.
    Disabled,
    /// Not a forwarding frame of §5.2.
    Malformed,
    /// The frame is for this node, which may not serve as its waypoint (§6.3).
    Waypoint,
    /// The link peer is not a member that may be forwarded.
    Ineligible,
    /// No next hop that may carry it.
    NoRoute,
    /// It would go back where it came from, or names this node as its source.
    Loop,
    /// No hops left.
    Ttl,
    /// Too many source sessions at once.
    SourcesFull,
    /// The source session is over its rate.
    SourceRate,
    /// The node is over its total rate.
    TotalRate,
    /// The egress queue is full.
    QueueFull,
    /// It waited too long in the queue.
    Stale,
    /// No link session with the next hop took it.
    Unreachable,
}

const DROPS: usize = 13;

struct Reservation {
    ends: MonoMs,
    bytes_per_sec: u64,
}

struct Source {
    bucket: Bucket,
    seen: MonoMs,
    busy: Option<MonoMs>,
}

/// A frame due to leave.
pub(super) struct Departure {
    pub from: u32,
    pub next_hop: u32,
    pub frame: Vec<u8>,
}

/// The relay of one node in one network.
pub struct RelayService {
    own: u32,
    enabled: bool,
    config: RelayConfig,
    /// Both by source link peer.
    reservations: BTreeMap<u32, Reservation>,
    sources: BTreeMap<u32, Source>,
    total: Bucket,
    /// All sources without a reservation together, on top of `total`.
    unreserved: Bucket,
    queues: Queues,
    swept: MonoMs,
    drops: [u64; DROPS],
    forwarded: (u64, u64),
    pub(super) source: SourceRouting,
}

impl RelayService {
    /// `role` is that of this node's own certificate.
    pub fn new(own: u32, role: Role, config: RelayConfig) -> Self {
        let by_role = role.bits() & RELAYS_BY_DEFAULT != 0;
        Self {
            own,
            enabled: role != Role::Access && config.enabled.unwrap_or(by_role),
            total: Bucket::full(total_rate(&config), MonoMs::default()),
            unreserved: Bucket::full(unreserved_total_rate(&config), MonoMs::default()),
            config,
            reservations: BTreeMap::new(),
            sources: BTreeMap::new(),
            queues: Queues::default(),
            swept: MonoMs::default(),
            drops: [0; DROPS],
            forwarded: (0, 0),
            source: SourceRouting::new(role),
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn dropped(&self, reason: RelayDrop) -> u64 {
        self.drops[reason as usize]
    }

    /// Packets and bytes handed to a link session.
    pub fn forwarded(&self) -> (u64, u64) {
        self.forwarded
    }

    /// Reservations held, counting ones that ran out since the last sweep.
    pub fn reservations(&self) -> usize {
        self.reservations.len()
    }

    /// When [`Self::tick`] next has work.
    pub fn next_deadline(&self) -> Option<MonoMs> {
        let idle = self.sources.is_empty() && self.reservations.is_empty();
        (!idle).then(|| MonoMs(self.swept.0.saturating_add(SWEEP_MS)))
    }

    /// Forgets idle sources and ended reservations. Without traffic nothing
    /// else does, and §9.4 limits how long they may stay.
    pub fn tick(&mut self, now: MonoMs) {
        self.sweep(now, false);
    }

    /// Takes the events that are the relay's and returns the others. `route`
    /// names the next hop for a frame's target; `Some` means direct links only.
    pub fn handle_event<D: PeerDirectory>(
        &mut self,
        manager: &mut Manager<'_, D>,
        env: &mut Env<'_>,
        event: Event,
        route: impl Fn(u32) -> Option<u32>,
    ) -> Option<Event> {
        match event {
            Event::Transit { from, frame } => {
                self.accept(manager, env, from, frame, route);
                self.pump(manager, env);
                None
            }
            Event::Control {
                peer,
                relayed: false,
                body,
            } if body.first() == Some(&RELAY_RESERVE) => {
                let answer = self.on_reserve(env.now, manager.directory(), peer, &body);
                if let Some(answer) = answer {
                    // A lost answer is asked for again.
                    let _ = manager.send_control(env, peer, &answer);
                }
                None
            }
            other => Some(other),
        }
    }

    fn accept<D: PeerDirectory>(
        &mut self,
        manager: &mut Manager<'_, D>,
        env: &mut Env<'_>,
        from: u32,
        frame: Vec<u8>,
        route: impl Fn(u32) -> Option<u32>,
    ) {
        let failure = SourceRouting::failure(self.own, &frame);
        let refused = self.offer(env.now, manager.directory(), from, frame, route);
        if matches!(refused, Err(RelayDrop::SourceRate | RelayDrop::TotalRate))
            && self.busy_due(env.now, from)
        {
            let _ = manager.send_control(env, from, &[RELAY_BUSY]);
        }
        if let Err(drop) = refused {
            self.source.report(manager, env, from, failure, drop);
        }
    }

    /// Queues one frame from the link peer `from`, or counts why not. Follow
    /// with [`Self::pump`], which [`Self::handle_event`] does by itself.
    pub fn offer<D: PeerDirectory>(
        &mut self,
        now: MonoMs,
        directory: &D,
        from: u32,
        frame: Vec<u8>,
        route: impl Fn(u32) -> Option<u32>,
    ) -> Result<(), RelayDrop> {
        let full = self.sources.len() >= self.config.max_sources;
        self.sweep(now, full && !self.sources.contains_key(&from));
        let result = self
            .eligible(directory, from, &frame, route)
            .and_then(|(hop, passed)| {
                self.charge(now, from, hop, frame.len())?;
                let mut frame = frame;
                // As a waypoint this node is done with the frame (§5.2).
                if let Some(route_pos) = frame.get_mut(3).filter(|_| passed) {
                    *route_pos += 1;
                }
                let queued = Queued {
                    from,
                    frame,
                    at: now,
                };
                self.queues.push(hop, queued);
                Ok(())
            });
        if let Err(reason) = result {
            self.count(reason);
        }
        result
    }

    /// The next hop of a frame that §§9.1, 5.2 and 6.3 let this node forward,
    /// and whether this node is the waypoint it passes.
    fn eligible<D: PeerDirectory>(
        &self,
        directory: &D,
        from: u32,
        frame: &[u8],
        route: impl Fn(u32) -> Option<u32>,
    ) -> Result<(u32, bool), RelayDrop> {
        let frame = Frame::parse(frame).ok_or(RelayDrop::Malformed)?;
        if directory.peer(from).is_none() {
            return Err(RelayDrop::Ineligible);
        }
        let mut target = frame.target();
        let passed = target == self.own;
        if passed {
            target = self.source.next_after(&frame).ok_or(RelayDrop::Waypoint)?;
        } else if !self.enabled && !self.source.waypoint() {
            return Err(RelayDrop::Disabled);
        }
        let hop = route(target).ok_or(RelayDrop::NoRoute)?;
        if frame.src_node == self.own || hop == from || hop == self.own {
            return Err(RelayDrop::Loop);
        }
        // An access node takes frames for itself only.
        if hop != target && !directory.may_relay(hop) {
            return Err(RelayDrop::NoRoute);
        }
        if frame.ttl <= 1 {
            return Err(RelayDrop::Ttl);
        }
        Ok((hop, passed))
    }

    /// Takes a frame of `len` bytes from the source's and the node's budget, or
    /// from none. Sources without a reservation also share half of the node's. The link session's own bytes count too: without them tiny
    /// frames would carry several times the rate. The frame's claimed
    /// `src_node` plays no part.
    fn charge(&mut self, now: MonoMs, from: u32, hop: u32, len: usize) -> Result<(), RelayDrop> {
        if !self.sources.contains_key(&from) && self.sources.len() >= self.config.max_sources {
            return Err(RelayDrop::SourcesFull);
        }
        let cost = len.saturating_add(DATA_OVERHEAD);
        let (rate, reserved) = self.rate(now, from);
        let total_rate = total_rate(&self.config);
        let shared_rate = unreserved_total_rate(&self.config);
        let source = self.sources.entry(from).or_insert_with(|| Source {
            bucket: Bucket::full(rate, now),
            seen: now,
            busy: None,
        });
        source.seen = now;
        source.bucket.refill(rate, now);
        self.total.refill(total_rate, now);
        self.unreserved.refill(shared_rate, now);
        if !source.bucket.covers(cost) {
            return Err(RelayDrop::SourceRate);
        }
        if !self.total.covers(cost) || (!reserved && !self.unreserved.covers(cost)) {
            return Err(RelayDrop::TotalRate);
        }
        if !self.queues.has_room(hop, len) {
            return Err(RelayDrop::QueueFull);
        }
        source.bucket.take(cost);
        self.total.take(cost);
        if !reserved {
            self.unreserved.take(cost);
        }
        Ok(())
    }

    /// The source's rate, and whether a reservation grants it.
    fn rate(&self, now: MonoMs, from: u32) -> (Rate, bool) {
        match self.reservations.get(&from) {
            Some(held) if now < held.ends => {
                let rate = Rate {
                    bytes_per_sec: held.bytes_per_sec,
                    burst: RESERVED.burst,
                };
                (rate, true)
            }
            _ => (UNRESERVED, false),
        }
    }

    /// Whether the source may be told now that it is over a rate.
    fn busy_due(&mut self, now: MonoMs, from: u32) -> bool {
        let Some(source) = self.sources.get_mut(&from) else {
            return false;
        };
        let due = source
            .busy
            .is_none_or(|last| now.0.saturating_sub(last.0) >= BUSY_INTERVAL_MS);
        if due {
            source.busy = Some(now);
        }
        due
    }

    /// Sends every queued frame that is still fresh.
    pub fn pump<D: PeerDirectory>(&mut self, manager: &mut Manager<'_, D>, env: &mut Env<'_>) {
        while let Some(departure) = self.next(env.now) {
            let Departure {
                from,
                next_hop,
                frame,
            } = departure;
            let failure = SourceRouting::failure(self.own, &frame);
            if manager.relay(env, from, next_hop, &frame) {
                let (packets, bytes) = &mut self.forwarded;
                *packets = packets.saturating_add(1);
                *bytes = bytes.saturating_add(u64::try_from(frame.len()).unwrap_or(0));
            } else {
                self.count(RelayDrop::Unreachable);
                let drop = RelayDrop::Unreachable;
                self.source.report(manager, env, from, failure, drop);
            }
        }
    }

    fn next(&mut self, now: MonoMs) -> Option<Departure> {
        let stale = &mut self.drops[RelayDrop::Stale as usize];
        let (next_hop, queued) = self.queues.pop(now, stale)?;
        Some(Departure {
            from: queued.from,
            next_hop,
            frame: queued.frame,
        })
    }

    /// Answers a RelayReserve from the link peer `from` (§9.2). `None` for a
    /// malformed request or a stranger, which get nothing.
    fn on_reserve<D: PeerDirectory>(
        &mut self,
        now: MonoMs,
        directory: &D,
        from: u32,
        body: &[u8],
    ) -> Option<[u8; 10]> {
        let request = Reserve::parse(body)?;
        directory.peer(from)?;
        let full = self.reservations.len() >= self.config.max_reservations;
        self.sweep(now, full && !self.reservations.contains_key(&from));
        Some(self.grant(now, from, request).encode())
    }

    fn grant(&mut self, now: MonoMs, from: u32, request: Reserve) -> Ack {
        if !self.enabled {
            return Ack::refusal(REFUSED);
        }
        // One per node: a renewal replaces its own and needs no room.
        let full = self.reservations.len() >= self.config.max_reservations;
        if full && !self.reservations.contains_key(&from) {
            return Ack::refusal(NO_RESOURCES);
        }
        let ttl_s = match request.ttl_s {
            0 => DEFAULT_TTL_S,
            asked => asked.min(MAX_TTL_S),
        };
        let default_kbps = u32::try_from(RESERVED.bytes_per_sec / 125).unwrap_or(u32::MAX);
        let rate_kbps = match request.max_rate_kbps {
            0 => default_kbps,
            asked => asked.min(default_kbps),
        };
        let reservation = Reservation {
            ends: MonoMs(now.0.saturating_add(u64::from(ttl_s) * 1_000)),
            bytes_per_sec: u64::from(rate_kbps) * 125,
        };
        self.reservations.insert(from, reservation);
        Ack {
            status: ACCEPTED,
            ttl_s,
            rate_kbps,
        }
    }

    /// Forgets idle sources and ended reservations now and then, sooner when a
    /// newcomer finds its table full.
    fn sweep(&mut self, now: MonoMs, full: bool) {
        let pause = if full { FULL_SWEEP_MS } else { SWEEP_MS };
        if now.0.saturating_sub(self.swept.0) < pause {
            return;
        }
        self.swept = now;
        self.sources
            .retain(|_, source| now.0.saturating_sub(source.seen.0) < SOURCE_IDLE_MS);
        self.reservations.retain(|_, held| now < held.ends);
    }

    /// Forgets members the directory no longer lists (§2.7).
    pub fn directory_changed<D: PeerDirectory>(&mut self, directory: &D) {
        self.sources
            .retain(|&node, _| directory.peer(node).is_some());
        self.reservations
            .retain(|&node, _| directory.peer(node).is_some());
    }

    fn count(&mut self, reason: RelayDrop) {
        let counter = &mut self.drops[reason as usize];
        *counter = counter.saturating_add(1);
    }
}

fn total_rate(config: &RelayConfig) -> Rate {
    Rate {
        bytes_per_sec: config.total_bytes_per_sec,
        burst: (config.total_bytes_per_sec / 10).max(TOTAL_MIN_BURST),
    }
}

/// Half of the node's rate and burst, so that reservations keep the rest.
fn unreserved_total_rate(config: &RelayConfig) -> Rate {
    let total = total_rate(config);
    Rate {
        bytes_per_sec: total.bytes_per_sec / 2,
        burst: (total.burst / 2).max(TOTAL_MIN_BURST),
    }
}
