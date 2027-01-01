//! Per-peer state of the session manager.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::num::NonZeroU32;

use mesh_native_core::admission::limits::InitiationPermit;
use mesh_native_core::admission::InitiatorCookie;
use mesh_native_core::data::EndpointTracker;
use mesh_native_core::handshake::Initiator;
use mesh_native_core::session::{IndexReservation, PeerSessions, Retry, RetryMessageId, Slot};
use mesh_native_core::MonoMs;
use mesh_native_driver::limits::PendingPackets;

use crate::control::Budget;
#[cfg(feature = "tcp")]
use crate::link::ConnectionId;
use crate::link::Path;
use crate::{NodeConfig, PeerGrant};

/// Sessions close this long after the certificate expires (§2.5).
const EXPIRY_GRACE_SECS: u64 = 300;
/// AddrPong budget of one session (§8.1A).
const PONG_WINDOW_MS: u64 = 10_000;
const PONGS_PER_WINDOW: usize = 32;
const PONGS_PER_ID: usize = 2;

/// How a session was set up, which is where it sends without a configured
/// next hop.
// One per session slot, a handful per peer: not worth boxing.
#[allow(clippy::large_enum_variant)]
pub(crate) enum SessionLink {
    /// On the datagram carrier, with the endpoint validation of §4.4.
    Direct(EndpointTracker<SocketAddr>),
    /// Through forwarding frames by way of this link peer, the one the peer was
    /// last heard through. There is no address.
    Relayed(u32),
    /// On this TCP connection; such a session only ever uses that one.
    #[cfg(feature = "tcp")]
    Stream(ConnectionId, SocketAddr),
}

impl SessionLink {
    /// For a session whose handshake went over `path`.
    pub fn new(path: Path) -> Self {
        match path {
            Path::Udp(at) => Self::Direct(EndpointTracker::new(at)),
            Path::Via(hop) => Self::Relayed(hop),
            #[cfg(feature = "tcp")]
            Path::Stream(connection, at) => Self::Stream(connection, at),
        }
    }

    pub fn path(&self) -> Path {
        match self {
            Self::Direct(tracker) => Path::Udp(tracker.current()),
            Self::Relayed(hop) => Path::Via(*hop),
            #[cfg(feature = "tcp")]
            Self::Stream(connection, at) => Path::Stream(*connection, *at),
        }
    }

    /// The endpoint the source index learns from the session. A TCP source port
    /// says nothing about any UDP port, so only the address is reported (§3.7).
    pub fn reported(&self) -> Option<SocketAddr> {
        match self {
            Self::Direct(tracker) => Some(tracker.current()),
            Self::Relayed(_) => None,
            #[cfg(feature = "tcp")]
            Self::Stream(_, at) => Some(SocketAddr::new(at.ip(), 0)),
        }
    }

    /// Whether it can carry forwarding frames: a link session never runs
    /// through another next hop.
    pub fn is_link(&self) -> bool {
        !matches!(self, Self::Relayed(_))
    }
}

/// The outstanding message 1.
pub(crate) struct Pending<'key> {
    pub initiator: Initiator<'key>,
    pub reservation: IndexReservation,
    pub peer_static: [u8; 32],
    pub mac1: [u8; 16],
    pub message_id: RetryMessageId,
    pub sent: MonoMs,
    pub path: Path,
    /// This message 1 was itself an immediate resend after a cookie reply.
    pub after_cookie: bool,
}

/// What the manager keeps beside a session slot.
pub(crate) struct SessionMeta {
    pub link: SessionLink,
    pub grant: PeerGrant,
    /// The session's endpoint may be reported to the source index.
    pub reportable: bool,
    /// The peer's certificate stops counting here (§2.5).
    pub ends: MonoMs,
    pongs: VecDeque<(MonoMs, u64)>,
}

impl SessionMeta {
    /// `now_secs` is the effective time the certificate was checked at.
    pub fn new(
        link: SessionLink,
        grant: PeerGrant,
        reportable: bool,
        now: MonoMs,
        now_secs: u64,
    ) -> Self {
        let left = grant
            .certificate_not_after
            .saturating_add(EXPIRY_GRACE_SECS)
            .saturating_sub(now_secs);
        Self {
            ends: MonoMs(now.0.saturating_add(left.saturating_mul(1000))),
            link,
            grant,
            reportable,
            pongs: VecDeque::new(),
        }
    }

    /// Charges one AddrPong for `tx_id` if the budget allows it.
    pub fn admit_pong(&mut self, now: MonoMs, tx_id: u64) -> bool {
        while self
            .pongs
            .front()
            .is_some_and(|(at, _)| now.0.saturating_sub(at.0) >= PONG_WINDOW_MS)
        {
            self.pongs.pop_front();
        }
        let same = self.pongs.iter().filter(|(_, id)| *id == tx_id).count();
        if self.pongs.len() >= PONGS_PER_WINDOW || same >= PONGS_PER_ID {
            return false;
        }
        self.pongs.push_back((now, tx_id));
        true
    }
}

pub(crate) struct Peer<'key> {
    pub sessions: PeerSessions,
    /// By local receiver index.
    pub meta: BTreeMap<NonZeroU32, SessionMeta>,
    pub pending: Option<Pending<'key>>,
    pub retry: Retry,
    /// Held for the whole attempt window (§3.7).
    pub permit: Option<InitiationPermit>,
    queue: PendingPackets<Vec<u8>>,
    queued: usize,
    /// The host asked for a session without sending a packet.
    pub connect: bool,
    /// The open attempt is for a link session and stays off every next hop.
    pub linking: bool,
    pub round: u64,
    pub sends: u32,
    pub cookie: Option<(Path, InitiatorCookie)>,
    /// Control messages this peer may still send (§5.4), over all its sessions.
    pub control: Budget,
    /// The endpoint of the latest current session.
    pub endpoint: Option<SocketAddr>,
    pub window_ends: MonoMs,
    /// No new attempt for traffic before this, after a failed window.
    pub quiet_until: MonoMs,
    /// No own attempt before this, after answering the peer's initiation.
    pub hold_until: MonoMs,
    /// The timer entry held for this peer, and whether it may be out of date.
    armed: Option<MonoMs>,
    touched: bool,
}

impl Peer<'_> {
    pub fn new(config: &NodeConfig) -> Option<Self> {
        Some(Self {
            sessions: PeerSessions::new(config.persistent_keepalive_secs)?,
            meta: BTreeMap::new(),
            pending: None,
            retry: Retry::default(),
            permit: None,
            queue: PendingPackets::new(config.admission),
            queued: 0,
            connect: false,
            linking: false,
            round: 0,
            sends: 0,
            cookie: None,
            control: Budget::default(),
            endpoint: None,
            window_ends: MonoMs::default(),
            quiet_until: MonoMs::default(),
            hold_until: MonoMs::default(),
            armed: None,
            touched: false,
        })
    }

    pub fn enqueue(&mut self, packet: Vec<u8>) {
        if self.queue.push(packet).is_none() {
            self.queued += 1;
        }
    }

    pub fn dequeue(&mut self) -> Option<Vec<u8>> {
        let packet = self.queue.pop()?;
        self.queued -= 1;
        Some(packet)
    }

    pub fn queued(&self) -> usize {
        self.queued
    }

    pub fn wanted(&self) -> bool {
        self.connect || self.queued > 0
    }

    pub fn has_current(&mut self, now: MonoMs) -> bool {
        let sessions = &mut self.sessions;
        self.meta
            .keys()
            .any(|&index| sessions.slot(now, index) == Some(Slot::Current))
    }

    /// Drops the outstanding attempt without a cooldown.
    pub fn cancel_attempt(&mut self) {
        self.retry.cancel();
        self.pending = None;
        drop(self.permit.take());
    }

    /// Wants a session but has no attempt window open.
    fn waiting(&self) -> bool {
        self.wanted() && self.retry.message_id().is_none()
    }

    /// Forgetting this peer would lose nothing.
    fn idle(&self, now: MonoMs) -> bool {
        self.meta.is_empty()
            && self.retry.message_id().is_none()
            && !self.wanted()
            && now >= self.quiet_until
    }

    /// The earliest instant at which the peer has timed work.
    fn deadline(&self, now: MonoMs) -> Option<MonoMs> {
        let start = self
            .waiting()
            .then(|| self.hold_until.max(self.quiet_until))
            .filter(|at| *at > now);
        let expiry = self.meta.values().map(|meta| meta.ends).min();
        [
            self.retry.deadline(),
            self.sessions.next_deadline(),
            start,
            expiry,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Alternates between the latest session's endpoint and the directory's,
    /// so that one stale address cannot absorb a whole window.
    pub fn pick_endpoint(&mut self, listed: Option<SocketAddr>) -> Option<SocketAddr> {
        let first_choice = self.sends & 1 == 0;
        self.sends = self.sends.wrapping_add(1);
        if first_choice {
            self.endpoint.or(listed)
        } else {
            listed.or(self.endpoint)
        }
    }
}

/// The peers that hold state, with at most one timer each. A datagram or a
/// timer then costs only the work of its own peer, however many are held.
#[derive(Default)]
pub(crate) struct Peers<'key> {
    held: BTreeMap<u32, Peer<'key>>,
    timers: BTreeSet<(MonoMs, u32)>,
    touched: Vec<u32>,
}

impl<'key> Peers<'key> {
    pub fn len(&self) -> usize {
        self.held.len()
    }

    pub fn contains(&self, node: u32) -> bool {
        self.held.contains_key(&node)
    }

    pub fn nodes(&self) -> Vec<u32> {
        self.held.keys().copied().collect()
    }

    pub fn get(&self, node: u32) -> Option<&Peer<'key>> {
        self.held.get(&node)
    }

    /// Lends the peer for changes. [`Self::rearm`] must follow before the
    /// manager returns to its caller.
    pub fn get_mut(&mut self, node: u32) -> Option<&mut Peer<'key>> {
        let peer = self.held.get_mut(&node)?;
        if !peer.touched {
            peer.touched = true;
            self.touched.push(node);
        }
        Some(peer)
    }

    pub fn insert(&mut self, node: u32, peer: Peer<'key>) {
        self.remove(node);
        self.held.insert(node, peer);
    }

    pub fn remove(&mut self, node: u32) {
        if let Some(at) = self.held.remove(&node).and_then(|peer| peer.armed) {
            self.timers.remove(&(at, node));
        }
    }

    /// A peer that can make room for another one.
    pub fn idle(&self, now: MonoMs) -> Option<u32> {
        self.held
            .iter()
            .find(|(_, peer)| peer.idle(now))
            .map(|(&node, _)| node)
    }

    /// Peers that want a session and have no attempt window open.
    pub fn waiting(&self) -> Vec<u32> {
        self.held
            .iter()
            .filter(|(_, peer)| peer.waiting())
            .map(|(&node, _)| node)
            .collect()
    }

    pub fn next_deadline(&self) -> Option<MonoMs> {
        self.timers.first().map(|&(at, _)| at)
    }

    pub fn due(&self, now: MonoMs) -> Vec<u32> {
        self.timers
            .range(..=(now, u32::MAX))
            .map(|&(_, node)| node)
            .collect()
    }

    /// Brings the timers of every lent peer up to date.
    pub fn rearm(&mut self, now: MonoMs) {
        for node in self.touched.drain(..) {
            let Some(peer) = self.held.get_mut(&node) else {
                continue;
            };
            peer.touched = false;
            let deadline = peer.deadline(now);
            if deadline == peer.armed {
                continue;
            }
            if let Some(at) = peer.armed {
                self.timers.remove(&(at, node));
            }
            if let Some(at) = deadline {
                self.timers.insert((at, node));
            }
            peer.armed = deadline;
        }
    }
}
