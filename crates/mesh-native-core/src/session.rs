//! Caller-driven session lifecycle (§3.10). Supply monotonic time and
//! process incoming packets before polling timers at the same instant.

use core::{num::NonZeroU32, time::Duration};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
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
#[derive(Clone, Default)]
pub struct IndexTable(Arc<Mutex<BTreeMap<NonZeroU32, u32>>>);

impl IndexTable {
    fn entries(&self) -> MutexGuard<'_, BTreeMap<NonZeroU32, u32>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reserve a caller-generated random candidate. Retry zero or collisions.
    pub fn reserve(&self, candidate: u32, peer: u32) -> Option<IndexReservation> {
        let index = NonZeroU32::new(candidate)?;
        match self.entries().entry(index) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(peer);
                Some(IndexReservation {
                    index,
                    table: self.clone(),
                })
            }
            std::collections::btree_map::Entry::Occupied(_) => None,
        }
    }

    pub fn peer(&self, index: NonZeroU32) -> Option<u32> {
        self.entries().get(&index).copied()
    }
}

/// The unique claim moves from the handshake to its session and releases on drop.
pub struct IndexReservation {
    index: NonZeroU32,
    table: IndexTable,
}

impl IndexReservation {
    pub fn index(&self) -> NonZeroU32 {
        self.index
    }
}

impl Drop for IndexReservation {
    fn drop(&mut self) {
        let _ = self.table.entries().remove(&self.index);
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
    responder_round: u64,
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
            responder_round: 0,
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
    responder_winner: Option<(u64, Duration)>,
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
            responder_winner: None,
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

    /// Stage an authorized response under its caller-assigned local round.
    /// Message 1 has no round field. Reuse the oldest entry if both are full.
    pub fn install_responder(
        &mut self,
        now: Duration,
        mut session: Session<T>,
        round: u64,
    ) -> bool {
        if session.role != Role::Responder
            || (session.send_counter)(&session.state) != 0
            || now >= session.expiry
            || self.slot(now, session.index()).is_some()
        {
            return false;
        }
        if let Some((winner, confirmed)) = self.responder_winner {
            if round < winner {
                return false;
            }
            if round == winner {
                session.expiry = session
                    .expiry
                    .min(confirmed.saturating_add(CONFIRMATION_GRACE));
                if now >= session.expiry {
                    return false;
                }
            }
        }
        session.responder_round = round;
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
        let round = session.responder_round;
        if let Some((winner, _)) = self.responder_winner {
            if round < winner {
                return false;
            }
            if round == winner {
                return self.store_standby(now, session);
            }
        }
        self.responder_winner = Some((round, now));
        for other in self.next.iter_mut().flatten() {
            if other.responder_round <= round {
                other.expiry = other.expiry.min(now.saturating_add(CONFIRMATION_GRACE));
            }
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
        if kind == PacketKind::Data && matches!(slot, Slot::Current | Slot::Next) {
            session.passive_since.get_or_insert(now);
        }
        let rekey = slot == Slot::Current && session.rekey(now, false);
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
