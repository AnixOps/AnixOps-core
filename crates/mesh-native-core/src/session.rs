//! Caller-driven session lifecycle (§3.10). Supply monotonic time and
//! process incoming packets before polling timers at the same instant.

use crate::{
    admission::{ConnectionState, PendingConfirmation},
    data::{
        DataHeader, DataPath, DataPayload, DataRole, DataSession, IpFamily, IpSendError, Padding,
        Received,
    },
    MonoMs,
};
use core::{num::NonZeroU32, time::Duration};
use std::collections::BTreeMap;
use std::sync::{Arc, Weak};

pub use crate::data::REJECT_AFTER_MESSAGES;

pub use crate::session_retry::{
    CookieTimer, Retry, RetryAction, RetryMessageId, COOKIE_ROTATE, REKEY_ATTEMPT_TIME,
    REKEY_TIMEOUT, RETRY_COOLDOWN,
};

pub const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
pub const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
pub const RESPONDER_REKEY_TIME: Duration = Duration::from_secs(165);
pub const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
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

/// Receive failures carry no plaintext, including a valid packet whose
/// pending session could not be retained or bound to its connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiveDrop {
    Rejected,
    StandbyOccupied,
    ConfirmationRejected,
}

/// A node-wide receiver-index table. Use the same instance for all peers.
#[derive(Default)]
pub struct IndexTable {
    entries: BTreeMap<NonZeroU32, Weak<u32>>,
    sweep_at: usize,
}

impl IndexTable {
    /// Draw one index from the host CSPRNG. A zero or live collision requests a retry.
    pub fn reserve(
        &mut self,
        peer: u32,
        entropy: &mut dyn FnMut(&mut [u8]),
    ) -> Option<IndexReservation> {
        let mut bytes = [0; 4];
        entropy(&mut bytes);
        let index = NonZeroU32::new(u32::from_le_bytes(bytes))?;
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
        Some(IndexReservation { index, owner })
    }

    pub fn peer(&self, index: NonZeroU32) -> Option<u32> {
        self.entries.get(&index)?.upgrade().map(|peer| *peer)
    }
}

/// The reservation and its authenticated handshake or codec keep the mapping live.
/// The table can reuse the index after the last owner drops.
pub struct IndexReservation {
    index: NonZeroU32,
    owner: Arc<u32>,
}

impl IndexReservation {
    pub fn index(&self) -> NonZeroU32 {
        self.index
    }

    pub(crate) fn peer(&self) -> u32 {
        *self.owner
    }

    pub(crate) fn hold(&self) -> Arc<u32> {
        Arc::clone(&self.owner)
    }

    pub(crate) fn matches(&self, owner: &Arc<u32>) -> bool {
        Arc::ptr_eq(&self.owner, owner)
    }
}

/// Freshly split codec state. It must clear keys on drop and start its send
/// counter at zero. The claim is released after the owned codec drops.
pub struct Session {
    role: Role,
    carrier: Carrier,
    born: MonoMs,
    expiry: MonoMs,
    last_sent: MonoMs,
    passive_since: Option<MonoMs>,
    graced: bool,
    state: DataSession,
    confirmation: Option<PendingConfirmation>,
    reservation: IndexReservation,
}

impl Session {
    /// Bind freshly split codec state and its connection confirmation, if any,
    /// to the index reserved for the handshake.
    /// A connected responder session ages from reply release, even if the
    /// caller installs the session later.
    pub fn new(
        reservation: IndexReservation,
        carrier: Carrier,
        now: MonoMs,
        mut state: DataSession,
    ) -> Option<Self> {
        let confirmation = state.take_confirmation();
        let role = match state.role() {
            DataRole::Initiator if confirmation.is_none() => Role::Initiator,
            DataRole::Responder if !state.can_send() => Role::Responder,
            _ => return None,
        };
        if state.local_index() != reservation.index()
            || state.send_counter() != 0
            || state
                .owner()
                .is_some_and(|owner| !reservation.matches(owner))
        {
            return None;
        }
        let born = confirmation
            .as_ref()
            .map_or(now, PendingConfirmation::created_ms);
        Some(Self {
            role,
            carrier,
            born,
            expiry: after(born, REJECT_AFTER_TIME),
            last_sent: now,
            passive_since: None,
            graced: false,
            state,
            confirmation,
            reservation,
        })
    }

    fn index(&self) -> NonZeroU32 {
        self.reservation.index()
    }

    fn record_send(&mut self, now: MonoMs) {
        self.last_sent = now;
        self.passive_since = None;
    }

    fn rekey(&self, now: MonoMs, sending_data: bool) -> bool {
        let age = Duration::from_millis(now.0.saturating_sub(self.born.0));
        match self.role {
            Role::Initiator => {
                age >= REKEY_AFTER_TIME || self.state.send_counter() >= REKEY_AFTER_MESSAGES
            }
            Role::Responder => sending_data && age >= RESPONDER_REKEY_TIME,
        }
    }
}

pub struct PeerSessions {
    current: Option<Session>,
    previous: Option<Session>,
    next: [Option<Session>; 2],
    standby: [Option<Session>; 4],
    initiator_round: Option<u64>,
    persistent: Option<Duration>,
}

impl Default for PeerSessions {
    fn default() -> Self {
        Self::new(DEFAULT_PERSISTENT_KEEPALIVE_SECS).expect("valid default keepalive")
    }
}

impl PeerSessions {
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

    fn slots(&mut self) -> impl Iterator<Item = &mut Option<Session>> {
        [&mut self.current, &mut self.previous]
            .into_iter()
            .chain(&mut self.next)
            .chain(&mut self.standby)
    }

    fn expire(&mut self, now: MonoMs) {
        for slot in self.slots() {
            if slot.as_ref().is_some_and(|session| now >= session.expiry) {
                *slot = None;
            }
        }
    }

    pub fn slot(&mut self, now: MonoMs, index: NonZeroU32) -> Option<Slot> {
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
    pub fn install_responder(&mut self, now: MonoMs, session: Session) -> bool {
        if session.role != Role::Responder
            || session.state.send_counter() != 0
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
    /// Dispatch the returned empty confirmation packet immediately.
    pub fn install_initiator(
        &mut self,
        now: MonoMs,
        mut session: Session,
        round: u64,
        datagram_mtu: usize,
    ) -> Option<Vec<u8>> {
        if session.role != Role::Initiator
            || now >= session.expiry
            || self.slot(now, session.index()).is_some()
            || session.state.send_counter() != 0
            || self.initiator_round.is_some_and(|last| round < last)
        {
            return None;
        }
        let standby = self.initiator_round == Some(round);
        if standby && self.standby[session.carrier as usize].is_some() {
            return None;
        }
        let packet = session
            .state
            .send(DataPayload::Keepalive, Padding::None, datagram_mtu)?;
        session.record_send(now);
        if standby {
            self.store_standby(now, session);
        } else {
            self.initiator_round = Some(round);
            self.set_current(session);
        }
        Some(packet)
    }

    fn set_current(&mut self, session: Session) {
        if let Some(displaced) = self.current.replace(session) {
            self.previous = Some(displaced);
        }
    }

    fn store_standby(&mut self, now: MonoMs, mut session: Session) -> bool {
        let slot = &mut self.standby[session.carrier as usize];
        if slot.is_some() {
            return false;
        }
        session.expiry = after(session.born, REJECT_AFTER_TIME).min(after(now, STANDBY_TIME));
        *slot = Some(session);
        true
    }

    fn confirm_responder(
        &mut self,
        now: MonoMs,
        pending: usize,
        connection: Option<&mut ConnectionState>,
    ) -> Result<(), ReceiveDrop> {
        let mut session = self.next[pending].take().ok_or(ReceiveDrop::Rejected)?;
        if session.graced && self.standby[session.carrier as usize].is_some() {
            return Err(ReceiveDrop::StandbyOccupied);
        }
        if let Some(ticket) = session.confirmation.take() {
            if !connection.is_some_and(|connection| connection.confirm(&ticket, now)) {
                return Err(ReceiveDrop::ConfirmationRejected);
            }
        }
        if session.graced {
            self.store_standby(now, session);
            return Ok(());
        }
        for other in self.next.iter_mut().flatten() {
            other.graced = true;
            other.expiry = other.expiry.min(after(now, CONFIRMATION_GRACE));
        }
        self.set_current(session);
        Ok(())
    }

    /// Select a confirmed standby after the caller's path policy decides.
    pub fn promote_standby(&mut self, now: MonoMs, carrier: Carrier) -> bool {
        self.expire(now);
        let Some(mut session) = self.standby[carrier as usize].take() else {
            return false;
        };
        session.expiry = after(session.born, REJECT_AFTER_TIME);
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

    /// Open a datagram and apply its session transition before releasing plaintext.
    /// Supply the ingress connection for a responder awaiting connected
    /// confirmation. Errors always discard the opened packet.
    pub fn receive(
        &mut self,
        now: MonoMs,
        packet: &[u8],
        datagram_mtu: usize,
        connection: Option<&mut ConnectionState>,
    ) -> Result<(Traffic, Received), ReceiveDrop> {
        let index = DataHeader::parse(packet)
            .ok_or(ReceiveDrop::Rejected)?
            .receiver_index;
        let slot = self.slot(now, index).ok_or(ReceiveDrop::Rejected)?;
        let pending = position(&self.next, index);
        let session = self
            .slots()
            .flatten()
            .find(|s| s.index() == index)
            .ok_or(ReceiveDrop::Rejected)?;
        if let Some(ticket) = &session.confirmation {
            if !connection
                .as_deref()
                .is_some_and(|connection| connection.has_pending_confirmation(ticket))
            {
                return Err(ReceiveDrop::ConfirmationRejected);
            }
        }
        let received = session
            .state
            .receive(packet, datagram_mtu)
            .ok_or(ReceiveDrop::Rejected)?;
        let data = !matches!(received.payload(), DataPayload::Keepalive);
        let follow_peer = slot == Slot::Standby && session.role == Role::Initiator && data;
        if data && (matches!(slot, Slot::Current | Slot::Next) || follow_peer) {
            session.passive_since.get_or_insert(now);
        }
        let rekey = (slot == Slot::Current || follow_peer) && session.rekey(now, false);
        let carrier = session.carrier;
        if follow_peer {
            self.promote_standby(now, carrier);
        }
        if let Some(pending) = pending {
            self.confirm_responder(now, pending, connection)?;
        }
        Ok((Traffic { index, rekey }, received))
    }

    /// Seal a packet with the current session.
    pub fn send(
        &mut self,
        now: MonoMs,
        payload: DataPayload<'_>,
        padding: Padding,
        datagram_mtu: usize,
    ) -> Option<(Traffic, Vec<u8>)> {
        self.expire(now);
        let session = self.current.as_mut()?;
        let rekey = session.rekey(now, !matches!(payload, DataPayload::Keepalive));
        let packet = session.state.send(payload, padding, datagram_mtu)?;
        session.record_send(now);
        Some((
            Traffic {
                index: session.index(),
                rekey,
            },
            packet,
        ))
    }

    /// Seal an unpadded IP packet with the current session and report a
    /// path-specific inner MTU when the packet cannot fit.
    pub fn send_ip(
        &mut self,
        now: MonoMs,
        packet: &[u8],
        inner: IpFamily,
        path: DataPath,
        datagram_mtu: usize,
    ) -> Result<(Traffic, Vec<u8>), IpSendError> {
        self.expire(now);
        let session = self.current.as_mut().ok_or(IpSendError::DatagramRejected)?;
        let rekey = session.rekey(now, true);
        let wire = session.state.send_ip(packet, inner, path, datagram_mtu)?;
        session.record_send(now);
        Ok((
            Traffic {
                index: session.index(),
                rekey,
            },
            wire,
        ))
    }

    /// Earliest expiry or keepalive deadline across all slots. Arm a host timer
    /// for this instant and call [Self::tick] even if no packets arrive, so
    /// expired session keys and reservations are released on time.
    pub fn next_deadline(&self) -> Option<MonoMs> {
        [&self.current, &self.previous]
            .into_iter()
            .chain(&self.next)
            .chain(&self.standby)
            .flatten()
            .map(|session| session.expiry)
            .chain(self.keepalive_deadline())
            .min()
    }

    fn keepalive_deadline(&self) -> Option<MonoMs> {
        let session = self.current.as_ref()?;
        if session.state.send_counter() >= REJECT_AFTER_MESSAGES {
            return None;
        }
        session
            .passive_since
            .map(|since| after(since, KEEPALIVE_TIMEOUT))
            .into_iter()
            .chain(
                self.persistent
                    .map(|interval| after(session.last_sent, interval)),
            )
            .min()
    }

    /// Expire all due sessions and request an empty packet if keepalive is due.
    /// On a keepalive request, send the packet or arrange a retry before arming
    /// the timer again. A successful send advances the keepalive deadline.
    pub fn tick(&mut self, now: MonoMs) -> Timers {
        self.expire(now);
        Timers {
            keepalive: self.keepalive_deadline().is_some_and(|due| now >= due),
        }
    }
}

fn position(slots: &[Option<Session>], index: NonZeroU32) -> Option<usize> {
    slots
        .iter()
        .position(|slot| slot.as_ref().is_some_and(|s| s.index() == index))
}

pub(crate) fn elapsed(now: MonoMs, since: MonoMs, interval: Duration) -> bool {
    now.0
        .checked_sub(since.0)
        .is_some_and(|age| Duration::from_millis(age) >= interval)
}

pub(crate) fn after(now: MonoMs, interval: Duration) -> MonoMs {
    MonoMs(
        now.0
            .saturating_add(u64::try_from(interval.as_millis()).unwrap_or(u64::MAX)),
    )
}

/// During glare, the smaller local node ID keeps its outstanding initiation.
pub fn yield_initiation(local_node_id: u32, remote_node_id: u32) -> bool {
    local_node_id > remote_node_id
}

#[cfg(test)]
mod tests {
    use super::*;
    include!("../tests/support/index_entropy.rs");

    #[test]
    fn v15_send_count_uses_the_actual_codec_counter() {
        use crate::{handshake::SessionKeys, SecretBytes};

        let mut table = IndexTable::default();
        let reservation = table.reserve(2, &mut fixed_index(1)).unwrap();
        let state = DataSession::new(
            SessionKeys {
                initiator_to_responder: SecretBytes::from_ref(&[1; 32]),
                responder_to_initiator: SecretBytes::from_ref(&[2; 32]),
            },
            DataRole::Initiator,
            reservation.index(),
            NonZeroU32::MIN,
        );
        let now = MonoMs(0);
        let session = Session::new(reservation, Carrier::Udp, now, state).unwrap();
        let mut peer = PeerSessions::new(0).unwrap();
        assert!(peer.install_initiator(now, session, 1, 1200).is_some());
        for row in include_str!("../tests/vectors/v15-thresholds.txt")
            .lines()
            .filter(|row| !row.is_empty() && !row.starts_with('#'))
        {
            let [case, counter, expected]: [&str; 3] = row
                .split_whitespace()
                .collect::<Vec<_>>()
                .try_into()
                .expect("V15 threshold row has three fields");
            if case != "initiator-send-count" {
                continue;
            }
            let counter = counter.parse().unwrap();
            peer.current
                .as_mut()
                .unwrap()
                .state
                .set_send_counter(counter);
            let actual = peer.send(now, DataPayload::Forward(&[1]), Padding::None, 1200);
            let outcome = match actual {
                Some((traffic, _)) if traffic.rekey => "rekey",
                Some(_) => "live",
                None => "reject",
            };
            assert_eq!(outcome, expected, "{case} {counter}");
        }
    }

    #[test]
    fn handshake_codec_requires_its_original_index_reservation() {
        use crate::{handshake::SessionKeys, SecretBytes};

        let mut table = IndexTable::default();
        let original = table.reserve(2, &mut fixed_index(1)).unwrap();
        let mut other_table = IndexTable::default();
        let other = other_table.reserve(2, &mut fixed_index(1)).unwrap();
        let state = DataSession::from_handshake(
            1,
            3,
            Role::Responder,
            SessionKeys {
                initiator_to_responder: SecretBytes::from_ref(&[1; 32]),
                responder_to_initiator: SecretBytes::from_ref(&[2; 32]),
            },
            original.hold(),
        );
        let index = original.index();
        drop(original);
        assert_eq!(table.peer(index), Some(2));
        assert!(Session::new(other, Carrier::Udp, MonoMs(0), state).is_none());
        assert_eq!(table.peer(index), None);
    }

    #[test]
    fn index_table_reclaims_dead_entries_during_churn() {
        let mut table = IndexTable::default();
        let live = table.reserve(10, &mut fixed_index(1)).unwrap();
        for candidate in 2..=1024 {
            let transient = table.reserve(11, &mut fixed_index(candidate)).unwrap();
            let index = transient.index();
            drop(transient);
            assert_eq!(table.peer(index), None);
        }
        assert_eq!(table.peer(live.index()), Some(10));
        assert!(table.entries.len() <= 8);
    }
}
