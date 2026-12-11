//! Pending handshake and connection limits (§§3.7, 7.2, 7.3).

use super::resources::prefixes;
use super::{EndpointEvidence, Known, Platform, Source};
use core::num::NonZeroU32;
use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

pub(super) struct Slots<Owner>(Vec<(Arc<()>, Option<Owner>)>);

impl<Owner> Slots<Owner> {
    pub(super) fn new(capacity: usize) -> Self {
        Self((0..capacity).map(|_| (Arc::new(()), None)).collect())
    }

    pub(super) fn capacity(&self) -> usize {
        self.0.len()
    }

    pub(super) fn active(&self) -> impl Iterator<Item = &Owner> {
        self.0
            .iter()
            .filter(|(token, _)| Arc::strong_count(token) > 1)
            .filter_map(|(_, owner)| owner.as_ref())
    }

    pub(super) fn claim(&mut self, owner: Owner) -> Option<Arc<()>> {
        let (token, slot) = self
            .0
            .iter_mut()
            .find(|(token, _)| Arc::strong_count(token) == 1)?;
        *slot = Some(owner);
        Some(Arc::clone(token))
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
        let capacity = match platform {
            Platform::Desktop | Platform::OpenWrt => 8,
            Platform::Android | Platform::Ios => 4,
        };
        Self(Slots::new(capacity))
    }

    /// Acquire before starting Noise and keep the permit until completion or cancellation.
    pub fn try_start(
        &mut self,
        peer: NonZeroU32,
        transport: InitiatorTransport,
    ) -> Option<InitiationPermit> {
        let mut pending = 0;
        for &(other_peer, other_transport) in self.0.active() {
            if peer == other_peer {
                if transport == other_transport {
                    return None;
                }
                pending += 1;
            }
        }
        if pending >= 3 {
            return None;
        }
        self.0
            .claim((peer, transport))
            .map(|token| InitiationPermit { _token: token })
    }
}

/// Holds an initiator quota slot until dropped.
#[must_use]
pub struct InitiationPermit {
    _token: Arc<()>,
}

/// A preallocated FIFO for one destination's packets while a handshake is pending.
pub struct PendingPackets<Packet> {
    queue: VecDeque<Packet>,
    limit: usize,
}

impl<Packet> PendingPackets<Packet> {
    pub fn new(platform: Platform) -> Self {
        let limit = match platform {
            Platform::Desktop | Platform::OpenWrt => 16,
            Platform::Android => 8,
            Platform::Ios => 4,
        };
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

struct ConnectionCharge {
    origin: IpAddr,
    reservation: Option<Known>,
}

/// Inbound connection quota for one TCP or QUIC carrier instance.
/// Share the pool across that carrier's listeners.
pub struct InboundConnections {
    slots: Slots<ConnectionCharge>,
    transport: ConnectedTransport,
    reserve: usize,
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
            reserve: capacity / 4,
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
        let from_origin = self.slots.active().filter(|slot| slot.origin == origin);
        if from_origin.count() >= 4 {
            return None;
        }
        let source = match self.transport {
            ConnectedTransport::Tcp => Source::Tcp(address),
            ConnectedTransport::Quic => Source::Quic(address),
        };
        let known = evidence.classify(source);
        let owners = self.slots.active().filter_map(|slot| slot.reservation);
        let reservation = if can_reserve(known, self.reserve, 2, owners) {
            Some(known)
        } else {
            let unreserved_capacity = self.slots.capacity() - self.reserve;
            let unreserved = self
                .slots
                .active()
                .filter(|slot| slot.reservation.is_none());
            if unreserved.count() >= unreserved_capacity {
                return None;
            }
            None
        };
        let token = self.slots.claim(ConnectionCharge {
            origin,
            reservation,
        })?;
        Some(ConnectionPermit {
            _token: token,
            reserved: reservation.is_some(),
        })
    }
}

pub(super) fn can_reserve(
    known: Known,
    capacity: usize,
    member_cap: usize,
    owners: impl Iterator<Item = Known>,
) -> bool {
    if known == Known::Unknown {
        return false;
    }
    let mut occupied = 0;
    let mut same_owner = 0;
    let mut shared = 0;
    for owner in owners {
        occupied += 1;
        same_owner += usize::from(owner == known);
        shared += usize::from(matches!(owner, Known::Shared(_)));
    }
    occupied < capacity
        && match known {
            Known::Unknown => false,
            Known::Member(_) => same_owner < member_cap,
            Known::Shared(_) => same_owner == 0 && shared < capacity.div_ceil(4),
        }
}

/// Holds an unauthenticated connection quota slot until dropped.
#[must_use]
pub struct ConnectionPermit {
    _token: Arc<()>,
    reserved: bool,
}

impl ConnectionPermit {
    pub fn is_reserved(&self) -> bool {
        self.reserved
    }
}
