//! Per-peer state of the session manager.

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::num::NonZeroU32;

use mesh_native_core::admission::limits::InitiationPermit;
use mesh_native_core::admission::InitiatorCookie;
use mesh_native_core::data::EndpointTracker;
use mesh_native_core::handshake::Initiator;
use mesh_native_core::session::{IndexReservation, PeerSessions, Retry, RetryMessageId, Slot};
use mesh_native_core::MonoMs;
use mesh_native_driver::limits::PendingPackets;

use crate::{NodeConfig, PeerGrant};

/// Sessions close this long after the certificate expires (§2.5).
const EXPIRY_GRACE_SECS: u64 = 300;
/// AddrPong budget of one session (§8.1A).
const PONG_WINDOW_MS: u64 = 10_000;
const PONGS_PER_WINDOW: usize = 32;
const PONGS_PER_ID: usize = 2;

/// The outstanding message 1.
pub(crate) struct Pending<'key> {
    pub initiator: Initiator<'key>,
    pub reservation: IndexReservation,
    pub peer_static: [u8; 32],
    pub mac1: [u8; 16],
    pub message_id: RetryMessageId,
    pub endpoint: SocketAddr,
    /// This message 1 was itself an immediate resend after a cookie reply.
    pub after_cookie: bool,
}

/// What the manager keeps beside a session slot.
pub(crate) struct SessionMeta {
    pub tracker: EndpointTracker<SocketAddr>,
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
        endpoint: SocketAddr,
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
            tracker: EndpointTracker::new(endpoint),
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
    pub round: u64,
    pub sends: u32,
    pub cookie: Option<(SocketAddr, InitiatorCookie)>,
    /// The endpoint of the latest current session.
    pub endpoint: Option<SocketAddr>,
    pub window_ends: MonoMs,
    /// No new attempt for traffic before this, after a failed window.
    pub quiet_until: MonoMs,
    /// No own attempt before this, after answering the peer's initiation.
    pub hold_until: MonoMs,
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
            round: 0,
            sends: 0,
            cookie: None,
            endpoint: None,
            window_ends: MonoMs::default(),
            quiet_until: MonoMs::default(),
            hold_until: MonoMs::default(),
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
        self.permit = None;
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
