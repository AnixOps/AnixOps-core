//! Pending handshake and connection limits (§§3.7, 7.2, 7.3).

use super::resources::prefixes;
use super::{EndpointEvidence, Known, Platform, Source};
use core::num::NonZeroU32;
use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

type Slot<T> = Arc<Option<(T, Known)>>;

/// Dropping the last caller-held permit makes the preallocated slot available again.
#[must_use]
pub struct Permit<T>(Slot<T>);

impl<T> Permit<T> {
    pub fn is_reserved(&self) -> bool {
        self.0
            .as_ref()
            .as_ref()
            .is_some_and(|(_, k)| *k != Known::Unknown)
    }
}

pub(super) struct Slots<T>(Vec<Slot<T>>);

impl<T> Slots<T> {
    pub(super) fn new(capacity: usize) -> Self {
        Self((0..capacity).map(|_| Arc::new(None)).collect())
    }

    pub(super) fn capacity(&self) -> usize {
        self.0.len()
    }

    pub(super) fn active(&self) -> impl Iterator<Item = &(T, Known)> {
        self.0
            .iter()
            .filter(|s| Arc::strong_count(s) > 1)
            .filter_map(|s| s.as_ref().as_ref())
    }

    fn claim(&mut self, owner: T, reservation: Known) -> Option<Permit<T>> {
        let slot = self.0.iter_mut().find(|s| Arc::strong_count(s) == 1)?;
        *Arc::get_mut(slot)? = Some((owner, reservation));
        Some(Permit(Arc::clone(slot)))
    }

    /// Known owners use their reserved share first, then compete for ordinary slots.
    pub(super) fn reserve(
        &mut self,
        owner: T,
        known: Known,
        member_cap: usize,
    ) -> Option<Permit<T>> {
        let capacity = self.capacity();
        let reserved = capacity / 4;
        let (mut ordinary, mut in_use, mut same, mut shared) = (0, 0, 0, 0);
        for (_, k) in self.active() {
            ordinary += usize::from(*k == Known::Unknown);
            in_use += usize::from(*k != Known::Unknown);
            same += usize::from(*k == known);
            shared += usize::from(matches!(k, Known::Shared(_)));
        }
        let eligible = match known {
            Known::Unknown => false,
            Known::Member(_) => same < member_cap,
            Known::Shared(_) => same == 0 && shared < reserved.div_ceil(4),
        };
        if eligible && in_use < reserved {
            self.claim(owner, known)
        } else if ordinary < capacity - reserved {
            self.claim(owner, Known::Unknown)
        } else {
            None
        }
    }
}

/// Connection-oriented handshake carriers, with separate inbound quotas (§7).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ConnectedTransport {
    Tcp,
    Quic,
}

/// A carrier class for an initiator's concurrent attempts (§§3.7, 7.6).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum InitiatorTransport {
    Udp,
    Connected(ConnectedTransport),
    Relay,
}

/// A network's bounded pool of pending initiations across all destinations and carriers.
pub struct PendingInitiations(Slots<(NonZeroU32, InitiatorTransport)>);

impl PendingInitiations {
    pub fn new(platform: Platform) -> Self {
        Self(Slots::new(platform.value([8, 8, 4, 4]) as usize))
    }

    /// Acquire before starting Noise and keep the permit until completion or cancellation.
    pub fn try_start(
        &mut self,
        peer: NonZeroU32,
        transport: InitiatorTransport,
    ) -> Option<InitiationPermit> {
        let attempts = || self.0.active().map(|(attempt, _)| *attempt);
        if attempts().any(|a| a == (peer, transport))
            || attempts().filter(|(id, _)| *id == peer).count() >= 3
        {
            return None;
        }
        self.0.claim((peer, transport), Known::Unknown)
    }
}

pub type InitiationPermit = Permit<(NonZeroU32, InitiatorTransport)>;

/// A preallocated FIFO for one destination's packets while a handshake is pending.
pub struct PendingPackets<Packet> {
    queue: VecDeque<Packet>,
    limit: usize,
}

impl<Packet> PendingPackets<Packet> {
    pub fn new(platform: Platform) -> Self {
        let limit = platform.value([16, 16, 8, 4]) as usize;
        Self {
            queue: VecDeque::with_capacity(limit),
            limit,
        }
    }

    /// Append a packet, returning the oldest packet when the queue overflows.
    pub fn push(&mut self, packet: Packet) -> Option<Packet> {
        let discarded = if self.queue.len() == self.limit {
            self.queue.pop_front()
        } else {
            None
        };
        self.queue.push_back(packet);
        discarded
    }

    pub fn pop(&mut self) -> Option<Packet> {
        self.queue.pop_front()
    }
}

/// Inbound connection quota for one TCP or QUIC carrier instance.
/// Share the pool across that carrier's listeners.
pub struct InboundConnections {
    slots: Slots<IpAddr>,
    transport: ConnectedTransport,
}

impl InboundConnections {
    /// §7.2 defines inbound listener limits for full nodes and OpenWrt.
    pub fn new(platform: Platform, transport: ConnectedTransport) -> Option<Self> {
        let capacity = match platform {
            Platform::Desktop => 256,
            Platform::OpenWrt => 64,
            Platform::Android | Platform::Ios => return None,
        };
        Some(Self {
            slots: Slots::new(capacity),
            transport,
        })
    }

    /// Acquire from a verified source before allocating the unauthenticated receive
    /// buffer. The transport holds the permit while the connection is unauthenticated.
    /// Drop it after authentication or close, and reacquire on authentication expiry.
    /// Denial means the transport closes the connection.
    pub fn try_acquire(
        &mut self,
        address: SocketAddr,
        evidence: &EndpointEvidence<'_>,
    ) -> Option<ConnectionPermit> {
        let origin = prefixes(address.ip()).0;
        let from_origin = self.slots.active().filter(|(ip, _)| *ip == origin);
        if from_origin.count() >= 4 {
            return None;
        }
        let source = match self.transport {
            ConnectedTransport::Tcp => Source::Tcp(address),
            ConnectedTransport::Quic => Source::Quic(address),
        };
        self.slots.reserve(origin, evidence.classify(source), 2)
    }
}

/// Holds one inbound address quota until authentication or close.
pub type ConnectionPermit = Permit<IpAddr>;
