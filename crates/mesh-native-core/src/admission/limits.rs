//! Pending handshake and connection limits (§§3.7, 7.2, 7.3).

use super::resources::prefixes;
use super::{AdmissionConfig, Known, Source, SourceClassifier};
use core::num::NonZeroU32;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

type Slot<T> = Arc<Option<(T, Known)>>;

/// Dropping the last caller-held permit makes the preallocated slot available again.
#[must_use]
pub struct Permit<T>(Slot<T>);

impl<T> Permit<T> {
    pub fn is_reserved(&self) -> bool {
        matches!(self.0.as_ref(), Some((_, known)) if *known != Known::Unknown)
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
pub struct PendingInitiations(Slots<(NonZeroU32, InitiatorTransport, bool)>);

impl PendingInitiations {
    pub fn new(config: AdmissionConfig) -> Self {
        Self(Slots::new(config.pending_initiations))
    }

    /// Rekeys a usable session. Acquire before starting Noise and keep the permit
    /// until completion or cancellation.
    pub fn try_start(
        &mut self,
        peer: NonZeroU32,
        transport: InitiatorTransport,
    ) -> Option<InitiationPermit> {
        self.claim(peer, transport, false)
    }

    /// Like [`Self::try_start`] for a peer without a usable session. A quarter of
    /// the pool stays free for rekeys, so unreachable peers cannot block them.
    pub fn try_start_new(
        &mut self,
        peer: NonZeroU32,
        transport: InitiatorTransport,
    ) -> Option<InitiationPermit> {
        let capacity = self.0.capacity();
        let new = self.0.active().filter(|((_, _, new), _)| *new).count();
        if new >= capacity - capacity / 4 {
            return None;
        }
        self.claim(peer, transport, true)
    }

    fn claim(
        &mut self,
        peer: NonZeroU32,
        transport: InitiatorTransport,
        new: bool,
    ) -> Option<InitiationPermit> {
        let attempts = || self.0.active().map(|((id, t, _), _)| (*id, *t));
        if attempts().any(|a| a == (peer, transport))
            || attempts().filter(|(id, _)| *id == peer).count() >= 3
        {
            return None;
        }
        self.0.claim((peer, transport, new), Known::Unknown)
    }
}

pub type InitiationPermit = Permit<(NonZeroU32, InitiatorTransport, bool)>;

/// Inbound connection quota for one TCP or QUIC carrier instance.
/// Share the pool across that carrier's listeners.
pub struct InboundConnections {
    slots: Slots<IpAddr>,
    transport: ConnectedTransport,
}

impl InboundConnections {
    /// §7.2 defines inbound listener limits for full nodes and OpenWrt.
    pub fn new(config: AdmissionConfig, transport: ConnectedTransport) -> Option<Self> {
        let capacity = config.inbound_connection_slots?;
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
        classifier: &dyn SourceClassifier,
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
        self.slots.reserve(origin, classifier.classify(source), 2)
    }
}

/// Holds one inbound address quota until authentication or close.
pub type ConnectionPermit = Permit<IpAddr>;
