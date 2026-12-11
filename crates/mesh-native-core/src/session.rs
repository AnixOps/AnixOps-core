//! Caller-driven session lifecycle (§3.10). Supply monotonic time and
//! process incoming packets before polling timers at the same instant.

use core::{num::NonZeroU32, time::Duration};
use std::collections::BTreeMap;
use std::sync::{Arc, Weak};
use zeroize::ZeroizeOnDrop;

pub use crate::session_retry::{
    CookieTimer, Retry, RetryAction, RetryMessageId, COOKIE_ROTATE, REKEY_ATTEMPT_TIME,
    REKEY_TIMEOUT, RETRY_COOLDOWN,
};

pub const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
pub const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
pub const RESPONDER_REKEY_TIME: Duration = Duration::from_secs(165);
pub const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);
pub const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_PERSISTENT_KEEPALIVE_SECS: u8 = 25;
pub const STANDBY_TIME: Duration = Duration::from_secs(60);
pub const CONFIRMATION_GRACE: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Initiator,
    Responder,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Carrier {
    Udp,
    Quic,
    Tcp,
    Relay,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Slot {
    Current,
    Previous,
    Next,
    Standby,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketKind {
    Keepalive,
    Data,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Traffic {
    pub index: NonZeroU32,
    pub rekey: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Timers {
    pub keepalive: bool,
}

/// A node-wide receiver-index table. Use the same instance for all peers.
#[derive(Default)]
pub struct IndexTable {
    entries: BTreeMap<NonZeroU32, Weak<u32>>,
    sweep_at: usize,
}

impl IndexTable {
    /// Reserve a caller-generated random candidate. Retry zero or collisions.
    pub fn reserve(&mut self, candidate: u32, peer: u32) -> Option<IndexReservation> {
        let index = NonZeroU32::new(candidate)?;
        if self.peer(index).is_some() {
            return None;
        }
        // Reclaim expired weak entries in batches as the table grows.
        if self.entries.len() >= self.sweep_at {
            self.entries.retain(|_, owner| owner.strong_count() != 0);
            self.sweep_at = self.entries.len().saturating_mul(2).max(8);
        }
        let owner = Arc::new(peer);
        self.entries.insert(index, Arc::downgrade(&owner));
        Some(IndexReservation {
            index,
            _owner: owner,
        })
    }

    pub fn peer(&self, index: NonZeroU32) -> Option<u32> {
        self.entries.get(&index)?.upgrade().map(|peer| *peer)
    }
}

/// The handshake and then the session own the only strong reference.
/// Dropping the reservation immediately permits the index to be reused.
pub struct IndexReservation {
    index: NonZeroU32,
    _owner: Arc<u32>,
}

impl IndexReservation {
    pub fn index(&self) -> NonZeroU32 {
        self.index
    }
}

/// Freshly split codec state. It must clear keys on drop and start its send
/// counter at zero. The claim is released after the owned codec drops.
pub struct Session<T: ZeroizeOnDrop> {
    role: Role,
    carrier: Carrier,
    born: Duration,
    expiry: Duration,
    send_counter: fn(&T) -> u64,
    last_sent: Duration,
    passive_since: Option<Duration>,
    graced: bool,
    state: T,
    reservation: IndexReservation,
}

impl<T: ZeroizeOnDrop> Session<T> {
    pub fn new(
        reservation: IndexReservation,
        role: Role,
        carrier: Carrier,
        now: Duration,
        state: T,
        send_counter: fn(&T) -> u64,
    ) -> Self {
        Self {
            role,
            carrier,
            born: now,
            expiry: now.saturating_add(REJECT_AFTER_TIME),
            send_counter,
            last_sent: now,
            passive_since: None,
            graced: false,
            state,
            reservation,
        }
    }

    fn index(&self) -> NonZeroU32 {
        self.reservation.index()
    }

    fn record_send(&mut self, now: Duration) {
        self.last_sent = now;
        self.passive_since = None;
    }

    fn rekey(&self, now: Duration, sending_data: bool) -> bool {
        let age = now.saturating_sub(self.born);
        match self.role {
            Role::Initiator => {
                age >= REKEY_AFTER_TIME || (self.send_counter)(&self.state) >= REKEY_AFTER_MESSAGES
            }
            Role::Responder => sending_data && age >= RESPONDER_REKEY_TIME,
        }
    }
}

pub struct PeerSessions<T: ZeroizeOnDrop> {
    current: Option<Session<T>>,
    previous: Option<Session<T>>,
    next: [Option<Session<T>>; 2],
    standby: [Option<Session<T>>; 4],
    initiator_round: Option<u64>,
    persistent: Option<Duration>,
}

impl<T: ZeroizeOnDrop> Default for PeerSessions<T> {
    fn default() -> Self {
        Self::new(DEFAULT_PERSISTENT_KEEPALIVE_SECS).expect("valid default keepalive")
    }
}

impl<T: ZeroizeOnDrop> PeerSessions<T> {
    /// Use 0 to disable persistent keepalive. The upper limit is 120 seconds.
    pub fn new(persistent_keepalive_secs: u8) -> Option<Self> {
        if persistent_keepalive_secs > 120 {
            return None;
        }
        Some(Self {
            current: None,
            previous: None,
            next: [None, None],
            standby: [None, None, None, None],
            initiator_round: None,
            persistent: (persistent_keepalive_secs != 0)
                .then(|| Duration::from_secs(u64::from(persistent_keepalive_secs))),
        })
    }

    fn slots(&mut self) -> impl Iterator<Item = &mut Option<Session<T>>> {
        [&mut self.current, &mut self.previous]
            .into_iter()
            .chain(&mut self.next)
            .chain(&mut self.standby)
    }

    fn expire(&mut self, now: Duration) {
        for slot in self.slots() {
            if slot.as_ref().is_some_and(|session| now >= session.expiry) {
                *slot = None;
            }
        }
    }

    pub fn slot(&mut self, now: Duration, index: NonZeroU32) -> Option<Slot> {
        self.expire(now);
        if self.current.as_ref().is_some_and(|s| s.index() == index) {
            Some(Slot::Current)
        } else if self.previous.as_ref().is_some_and(|s| s.index() == index) {
            Some(Slot::Previous)
        } else if position(&self.next, index).is_some() {
            Some(Slot::Next)
        } else {
            position(&self.standby, index).map(|_| Slot::Standby)
        }
    }

    /// Stage an unconfirmed responder session. Reuse the oldest entry if both are full.
    pub fn install_responder(&mut self, now: Duration, session: Session<T>) -> bool {
        if session.role != Role::Responder
            || (session.send_counter)(&session.state) != 0
            || now >= session.expiry
            || self.slot(now, session.index()).is_some()
        {
            return false;
        }
        if self.next[1].is_some() {
            self.next.rotate_left(1);
        }
        self.next[1] = Some(session);
        true
    }

    /// Use the same local round for parallel carriers and increasing rounds
    /// for new attempts or rekeys. The first accepted completion wins. Pass
    /// only a response authenticated for a live initiation: the caller uses
    /// Retry::complete for the winner and retains eligible race responses.
    /// In the closure seal a confirmation packet, then dispatch it immediately
    /// if this call succeeds. False from the closure drops the new session.
    pub fn install_initiator(
        &mut self,
        now: Duration,
        mut session: Session<T>,
        round: u64,
        confirm: impl FnOnce(&mut T) -> bool,
    ) -> bool {
        if session.role != Role::Initiator
            || now >= session.expiry
            || self.slot(now, session.index()).is_some()
            || (session.send_counter)(&session.state) != 0
            || self.initiator_round.is_some_and(|last| round < last)
        {
            return false;
        }
        let standby = self.initiator_round == Some(round);
        if (standby && self.standby[session.carrier as usize].is_some())
            || !confirm(&mut session.state)
        {
            return false;
        }
        session.record_send(now);
        if standby {
            return self.store_standby(now, session);
        }
        self.initiator_round = Some(round);
        self.set_current(session);
        true
    }

    fn set_current(&mut self, session: Session<T>) {
        if let Some(displaced) = self.current.replace(session) {
            self.previous = Some(displaced);
        }
    }

    fn store_standby(&mut self, now: Duration, mut session: Session<T>) -> bool {
        let slot = &mut self.standby[session.carrier as usize];
        if slot.is_some() {
            return false;
        }
        session.expiry = session
            .born
            .saturating_add(REJECT_AFTER_TIME)
            .min(now.saturating_add(STANDBY_TIME));
        *slot = Some(session);
        true
    }

    fn confirm_responder(&mut self, now: Duration, pending: usize) -> bool {
        let Some(session) = self.next[pending].take() else {
            return false;
        };
        if session.graced {
            return self.store_standby(now, session);
        }
        for other in self.next.iter_mut().flatten() {
            other.graced = true;
            other.expiry = other.expiry.min(now.saturating_add(CONFIRMATION_GRACE));
        }
        self.set_current(session);
        true
    }

    /// Select a confirmed standby after the caller's path policy decides.
    pub fn promote_standby(&mut self, now: Duration, carrier: Carrier) -> bool {
        self.expire(now);
        let Some(mut session) = self.standby[carrier as usize].take() else {
            return false;
        };
        session.expiry = session.born.saturating_add(REJECT_AFTER_TIME);
        self.set_current(session);
        true
    }

    /// Remove a session after an authenticated close or local invalidation.
    pub fn invalidate(&mut self, index: NonZeroU32) -> bool {
        for slot in self.slots() {
            if slot
                .as_ref()
                .is_some_and(|session| session.index() == index)
            {
                *slot = None;
                return true;
            }
        }
        false
    }

    /// The codec enforces AEAD and replay checks. Invoke the operation for
    /// exactly one packet whose parsed index and counter match the arguments.
    pub fn receive(
        &mut self,
        now: Duration,
        index: NonZeroU32,
        counter: u64,
        open: impl FnOnce(&mut T) -> Option<PacketKind>,
    ) -> Option<Traffic> {
        let slot = self.slot(now, index)?;
        if counter >= REJECT_AFTER_MESSAGES {
            return None;
        }
        let pending = position(&self.next, index);
        let session = self.slots().flatten().find(|s| s.index() == index)?;
        let kind = open(&mut session.state)?;
        let follow_peer =
            slot == Slot::Standby && session.role == Role::Initiator && kind == PacketKind::Data;
        if kind == PacketKind::Data && (matches!(slot, Slot::Current | Slot::Next) || follow_peer) {
            session.passive_since.get_or_insert(now);
        }
        let rekey = (slot == Slot::Current || follow_peer) && session.rekey(now, false);
        let carrier = session.carrier;
        if follow_peer && !self.promote_standby(now, carrier) {
            return None;
        }
        if pending.is_some_and(|pending| !self.confirm_responder(now, pending)) {
            return None;
        }
        Some(Traffic { index, rekey })
    }

    /// Seal exactly one packet. Return true iff the operation consumed the
    /// next send counter and dispatch the resulting packet on success.
    pub fn send(
        &mut self,
        now: Duration,
        kind: PacketKind,
        seal: impl FnOnce(&mut T) -> bool,
    ) -> Option<Traffic> {
        self.expire(now);
        let session = self.current.as_mut()?;
        if (session.send_counter)(&session.state) >= REJECT_AFTER_MESSAGES {
            return None;
        }
        let rekey = session.rekey(now, kind == PacketKind::Data);
        if !seal(&mut session.state) {
            return None;
        }
        session.record_send(now);
        Some(Traffic {
            index: session.index(),
            rekey,
        })
    }

    /// Either deadline requests one empty packet. Any successful send clears
    /// passive keepalive and resets the persistent interval.
    pub fn tick(&mut self, now: Duration) -> Timers {
        self.expire(now);
        let keepalive = self.current.as_ref().is_some_and(|session| {
            let passive = session
                .passive_since
                .is_some_and(|since| elapsed(now, since, KEEPALIVE_TIMEOUT));
            let persistent = self
                .persistent
                .is_some_and(|interval| elapsed(now, session.last_sent, interval));
            (session.send_counter)(&session.state) < REJECT_AFTER_MESSAGES
                && (passive || persistent)
        });
        Timers { keepalive }
    }
}

fn position<T: ZeroizeOnDrop>(slots: &[Option<Session<T>>], index: NonZeroU32) -> Option<usize> {
    slots
        .iter()
        .position(|slot| slot.as_ref().is_some_and(|s| s.index() == index))
}

pub(crate) fn elapsed(now: Duration, since: Duration, interval: Duration) -> bool {
    now.saturating_sub(since) >= interval
}

/// During glare, the smaller local node ID keeps its outstanding initiation.
pub fn yield_initiation(local_node_id: u32, remote_node_id: u32) -> bool {
    local_node_id > remote_node_id
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_table_reclaims_dead_entries_during_churn() {
        let mut table = IndexTable::default();
        let live = table.reserve(1, 10).unwrap();
        for candidate in 2..=1024 {
            let transient = table.reserve(candidate, 11).unwrap();
            let index = transient.index();
            drop(transient);
            assert_eq!(table.peer(index), None);
        }
        assert_eq!(table.peer(live.index()), Some(10));
        assert!(table.entries.len() <= 8);
    }
}
