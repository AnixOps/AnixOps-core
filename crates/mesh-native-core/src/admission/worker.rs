//! Responder admission decisions and connection confirmation (§§3.6, 3.7, 7.2).

use super::limits::ConnectionPermit;
use super::replay::{timestamp_from_parts, ReplayPeer, ResponderReplay};
use super::{Admission, HandshakeMac, StageB};
use crate::asymmetric::X25519Secret;
use crate::data::DataSession;
use crate::handshake::{CompletedResponder, Initiation, PendingAdmission, Responder, Response};
use crate::session::{after, IndexReservation, REJECT_AFTER_TIME};
use crate::{MonoMs, WallTime};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use ConnectionAction::Drop;

const REKEY_INTERVAL_MS: u128 = 10_000;

/// Caller-supplied monotonic rate-limit time and effective §2.5 wall time.
#[derive(Clone, Copy)]
pub struct AdmissionTime {
    pub monotonic_ms: MonoMs,
    pub wall: WallTime,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionAction {
    Allow,
    Drop,
    Close,
}

/// Identifies the pending session on its originating connection without retaining its keys.
#[must_use]
#[derive(Clone)]
pub(crate) struct PendingConfirmation(Arc<Binding>);

impl PendingConfirmation {
    pub(crate) fn created_ms(&self) -> MonoMs {
        self.0.created_ms
    }
}

#[derive(Clone, Copy)]
struct Binding {
    node: u32,
    created_ms: MonoMs,
}

impl Binding {
    fn expires_at(self) -> MonoMs {
        after(self.created_ms, REJECT_AFTER_TIME)
    }

    fn is_live(self, now_ms: MonoMs) -> bool {
        now_ms >= self.created_ms && now_ms < self.expires_at()
    }
}

/// A TCP or QUIC connection's handshake quotas and authenticated binding.
#[derive(Default)]
pub struct ConnectionState {
    pub(super) epoch: Arc<()>,
    binding: Option<Binding>,
    permit: Option<ConnectionPermit>,
    pending: [Option<PendingConfirmation>; 2],
    attempts: u8,
    mismatches: u8,
    rekey_full_at: u128,
}

impl ConnectionState {
    /// Create inbound connection state after the transport acquires its connection quota.
    pub fn open(permit: ConnectionPermit) -> Self {
        Self {
            permit: Some(permit),
            ..Self::default()
        }
    }

    /// Record a session established by an outbound handshake on this same connection.
    pub fn authenticated(peer: ReplayPeer, now_ms: MonoMs) -> Self {
        Self {
            binding: Some(Binding {
                node: peer.node_id.get(),
                created_ms: now_ms,
            }),
            ..Self::default()
        }
    }

    /// Reset on close or explicit teardown, invalidating all pending confirmations.
    pub fn expire(&mut self) {
        *self = Self::default();
    }

    pub fn is_authenticated(&self) -> bool {
        self.binding.is_some()
    }

    pub(crate) fn has_pending_confirmation(&self, ticket: &PendingConfirmation) -> bool {
        self.pending
            .iter()
            .flatten()
            .any(|p| Arc::ptr_eq(&p.0, &ticket.0))
    }

    /// Call only after authenticating the first transport packet with the keys
    /// of the session that owns this ticket. A successful call binds or rekeys
    /// the connection and invalidates both pending tickets. The session owner
    /// promotes that session and discards its other `next` session (§3.10).
    /// After the active session expires, use `refresh` to reacquire the permit
    /// before confirming a pending session on this connection.
    pub(crate) fn confirm(&mut self, ticket: &PendingConfirmation, now_ms: MonoMs) -> bool {
        self.expire_if_due(now_ms);
        if self.binding.is_none() && self.permit.is_none() {
            return false;
        }
        if !ticket.0.is_live(now_ms) || !self.has_pending_confirmation(ticket) {
            return false;
        }
        self.pending = Default::default();
        self.permit = None;
        self.binding = Some(*ticket.0);
        true
    }

    /// Call before admitting traffic and on timer ticks. On active session expiry,
    /// handshake attempts reset and the transport must reacquire its quota. Live
    /// pending tickets remain eligible when the connection receives a permit.
    pub fn refresh(
        &mut self,
        now_ms: MonoMs,
        acquire: impl FnOnce() -> Option<ConnectionPermit>,
    ) -> ConnectionAction {
        self.expire_if_due(now_ms);
        if self.binding.is_none() && self.permit.is_none() {
            self.permit = acquire();
            if self.permit.is_none() {
                self.expire();
                return ConnectionAction::Close;
            }
        }
        ConnectionAction::Allow
    }

    fn expire_if_due(&mut self, now_ms: MonoMs) {
        if self
            .binding
            .is_some_and(|binding| now_ms >= binding.expires_at())
        {
            let pending = core::mem::take(&mut self.pending);
            self.expire();
            self.pending = pending.map(|entry| entry.filter(|pending| pending.0.is_live(now_ms)));
        }
    }

    pub(super) fn ingress_epoch(&self, now_ms: MonoMs) -> Option<&Arc<()>> {
        let allowed = match self.binding {
            Some(binding) => now_ms < binding.expires_at(),
            None => self.permit.is_some(),
        };
        allowed.then_some(&self.epoch)
    }

    pub(super) fn matches_epoch(&mut self, now_ms: MonoMs, epoch: &Arc<()>) -> bool {
        self.expire_if_due(now_ms);
        Arc::ptr_eq(&self.epoch, epoch)
    }

    pub(super) fn admit(&mut self, now_ms: MonoMs) -> ConnectionAction {
        self.expire_if_due(now_ms);
        if self.binding.is_none() {
            if self.permit.is_none() || self.attempts == 3 {
                self.expire();
                return ConnectionAction::Close;
            }
            self.attempts += 1;
            return ConnectionAction::Allow;
        }
        let now = u128::from(now_ms.0);
        // Each accepted initiation advances the time when the bucket is full again.
        let full_at = self.rekey_full_at.max(now) + REKEY_INTERVAL_MS;
        if full_at > now + 3 * REKEY_INTERVAL_MS {
            return ConnectionAction::Drop;
        }
        self.rekey_full_at = full_at;
        ConnectionAction::Allow
    }

    fn check_peer(&mut self, peer: Option<ReplayPeer>) -> Result<(), ConnectionAction> {
        if self.matches_peer(peer) {
            self.mismatches = 0;
            return Ok(());
        }
        self.mismatches = self.mismatches.saturating_add(1);
        if self.mismatches >= 3 {
            self.expire();
            Err(ConnectionAction::Close)
        } else {
            Err(ConnectionAction::Drop)
        }
    }

    fn matches_peer(&self, peer: Option<ReplayPeer>) -> bool {
        let node = peer.map(|peer| peer.node_id.get());
        self.binding.is_none_or(|bound| node == Some(bound.node))
    }

    fn wait_for_confirmation(&mut self, peer: ReplayPeer, now_ms: MonoMs) -> PendingConfirmation {
        let ticket = PendingConfirmation(Arc::new(Binding {
            node: peer.node_id.get(),
            created_ms: now_ms,
        }));
        self.pending = [self.pending[1].take(), Some(ticket.clone())];
        ticket
    }
}

/// Stage B passed. The receiver key and sender index are bound to ingress.
pub struct OpenRequest {
    stage: StageB,
    key_binding: [u8; 16],
}

/// The claimed initiator static key is available for graph lookup.
pub struct OpenStatic<'key, 'message> {
    stage: StageB,
    pending: PendingAdmission<'key, 'message>,
}

/// Stage C passed. Authenticate the remaining Noise payload.
pub struct OpenPayload<'key, 'message> {
    open: OpenStatic<'key, 'message>,
    peer: ReplayPeer,
}

/// The peer proved possession of its static key.
pub struct AuthenticatedInitiation {
    stage: StageB,
    peer: ReplayPeer,
    responder: Responder,
}

/// Timestamp precheck passed. Verify the certificate and its authorization.
pub struct Authorize(AuthenticatedInitiation, WallTime);

/// Stage D passed and the timestamp was committed. Complete Noise message 2.
pub struct Finish(AuthenticatedInitiation);

/// A generated reply held until its connection binding is checked again.
pub struct CompletedAdmission {
    stage: StageB,
    peer: ReplayPeer,
    message: Vec<u8>,
    responder: CompletedResponder,
}

/// Lend one network's policy state for a single decision. Supply the same replay
/// history throughout that network epoch and refresh the times at each worker handoff.
pub struct StageState<'a> {
    pub at: AdmissionTime,
    pub admission: &'a mut Admission,
    pub replay: &'a mut ResponderReplay,
    pub connection: Option<&'a mut ConnectionState>,
}

impl StageState<'_> {
    fn connection_for(
        &mut self,
        stage: &StageB,
    ) -> Result<Option<&mut ConnectionState>, ConnectionAction> {
        if !self.admission.owns(stage) {
            return Err(Drop);
        }
        let Some(epoch) = &stage.key.epoch else {
            return Ok(None);
        };
        let state = self.connection.as_deref_mut().ok_or(Drop)?;
        state
            .matches_epoch(self.at.monotonic_ms, epoch)
            .then_some(Some(state))
            .ok_or(Drop)
    }

    fn bound_connection(
        &mut self,
        stage: &StageB,
        peer: ReplayPeer,
    ) -> Result<Option<&mut ConnectionState>, ConnectionAction> {
        match self.connection_for(stage)? {
            Some(state) if !state.matches_peer(Some(peer)) => Err(Drop),
            state => Ok(state),
        }
    }
}

const KEY_BINDING: &[u8] = b"mesh-native worker receiver";

impl StageB {
    /// Index into the local keys supplied to `Admission::new`.
    pub fn local_key(&self) -> usize {
        self.local_key
    }

    /// Check the queued connection and debit stage B before performing Noise work.
    pub fn start(self, state: &mut StageState<'_>) -> Result<OpenRequest, ConnectionAction> {
        let _ = state.connection_for(&self)?;
        if !state
            .admission
            .resources
            .stage_b(state.at.monotonic_ms, self.known)
        {
            return Err(Drop);
        }
        Ok(OpenRequest {
            key_binding: state.admission.keys[self.local_key].mac1(KEY_BINDING),
            stage: self,
        })
    }
}

impl OpenRequest {
    /// Perform `es`, validate the KEM key and decrypt the claimed static key.
    pub fn open<'key, 'message>(
        self,
        network_id: &[u8; 16],
        local_static: &'key X25519Secret,
        message: &'message [u8],
    ) -> Result<OpenStatic<'key, 'message>, ConnectionAction> {
        let key = HandshakeMac::new(network_id, &local_static.public_key());
        if !key.verifies_mac1(KEY_BINDING, &self.key_binding) {
            return Err(Drop);
        }
        let pending =
            Responder::receive(network_id, local_static, self.stage.sender_index, message)
                .map_err(|_| Drop)?;
        Ok(OpenStatic {
            stage: self.stage,
            pending,
        })
    }
}

impl<'key, 'message> OpenStatic<'key, 'message> {
    pub fn peer_static(&self) -> &[u8; 32] {
        self.pending.peer_static()
    }

    /// Bind the graph lookup to the decrypted Noise key and debit stage C.
    pub fn identify(
        self,
        state: &mut StageState<'_>,
        peer: Option<ReplayPeer>,
    ) -> Result<OpenPayload<'key, 'message>, ConnectionAction> {
        let peer = peer.filter(|peer| bool::from(peer.static_public.ct_eq(self.peer_static())));
        if let Some(state) = state.connection_for(&self.stage)? {
            state.check_peer(peer)?;
        }
        let peer = peer.ok_or(Drop)?;
        state
            .admission
            .resources
            .stage_c(state.at.monotonic_ms, peer.node_id.get(), self.stage.known)
            .then_some(OpenPayload { open: self, peer })
            .ok_or(Drop)
    }
}

impl OpenPayload<'_, '_> {
    /// Perform `ss` and check the payload using the authenticated sender index.
    pub fn open(self) -> Result<AuthenticatedInitiation, ConnectionAction> {
        let responder = self.open.pending.open_payload().map_err(|_| Drop)?;
        Ok(AuthenticatedInitiation {
            stage: self.open.stage,
            peer: self.peer,
            responder,
        })
    }
}

impl AuthenticatedInitiation {
    /// Check the authenticated timestamp before checking the certificate.
    pub fn precheck(self, state: &StageState<'_>) -> Option<Authorize> {
        let timestamp = self.responder.initiation().timestamp;
        let timestamp = timestamp_from_parts(timestamp.seconds, timestamp.nanoseconds)?;
        let valid = state.admission.owns(&self.stage)
            && state.replay.precheck(&self.peer, timestamp, state.at.wall);
        valid.then_some(Authorize(self, timestamp))
    }
}

impl Authorize {
    pub fn peer(&self) -> ReplayPeer {
        self.0.peer
    }

    pub fn initiation(&self) -> Initiation<'_> {
        self.0.responder.initiation()
    }

    /// Accept a successful certificate verdict, debit D, and atomically recheck and commit replay.
    pub fn admit<P>(
        self,
        state: &mut StageState<'_>,
        authorized: Option<P>,
    ) -> Result<(Finish, P), ConnectionAction> {
        let authorized = authorized.ok_or(Drop)?;
        let Self(open, timestamp) = self;
        let _ = state.bound_connection(&open.stage, open.peer)?;
        // A failed timestamp recheck leaves the stage D charge in place.
        let admitted = state
            .admission
            .resources
            .stage_d(state.at.monotonic_ms, open.stage.known);
        if !state
            .replay
            .commit_after_admission(open.peer, timestamp, state.at.wall, admitted)
        {
            return Err(Drop);
        }
        Ok((Finish(open), authorized))
    }
}

impl Finish {
    /// Produce a Noise reply only after authorization, stage D and the timestamp commit.
    pub fn complete(
        self,
        reservation: &IndexReservation,
        entropy: &mut dyn FnMut(&mut [u8]),
        payload: Response<'_>,
    ) -> Result<CompletedAdmission, ConnectionAction> {
        let Self(open) = self;
        if reservation.peer() != open.peer.node_id.get() {
            return Err(Drop);
        }
        let (message, responder) = open
            .responder
            .respond(reservation, entropy, payload)
            .map_err(|_| Drop)?;
        Ok(CompletedAdmission {
            stage: open.stage,
            peer: open.peer,
            message,
            responder,
        })
    }
}

impl CompletedAdmission {
    /// Return the reply and its pending confirmation on the original ingress.
    /// For connected replies, the confirmation carries the session's creation time.
    pub fn release(
        self,
        state: &mut StageState<'_>,
    ) -> Result<(Vec<u8>, DataSession), ConnectionAction> {
        let now_ms = state.at.monotonic_ms;
        let ticket = state
            .bound_connection(&self.stage, self.peer)?
            .map(|state| state.wait_for_confirmation(self.peer, now_ms));
        let mut session = self.responder.into_data_session();
        session.set_confirmation(ticket);
        Ok((self.message, session))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admission::limits::{ConnectedTransport, InboundConnections};
    use crate::admission::{AdmissionConfig, Known};
    use crate::admission::{CookieSecrets, IngressKey, Source};
    use crate::handshake::{Initiator, Timestamp};
    use crate::session::IndexTable;
    use std::{num::NonZeroU32, time::Duration};

    const SESSION_LIFETIME_MS: u64 = 180_000;

    fn peer(id: u32, key: u8) -> ReplayPeer {
        ReplayPeer {
            node_id: NonZeroU32::new(id).unwrap(),
            static_public: [key; 32],
        }
    }

    include!("../../tests/support/index_entropy.rs");

    const NETWORK: [u8; 16] = [21; 16];
    const WALL: WallTime = WallTime(Duration::from_secs(100));

    fn local_key() -> X25519Secret {
        X25519Secret::from_bytes(&crate::SecretBytes::from_ref(&[22; 32]))
    }

    fn initiator_key() -> X25519Secret {
        X25519Secret::from_bytes(&crate::SecretBytes::from_ref(&[23; 32]))
    }

    fn initiation(index: u32) -> Vec<u8> {
        let key = initiator_key();
        let mut indices = IndexTable::default();
        let reservation = indices.reserve(2, &mut fixed_index(index)).unwrap();
        let (message, _) = Initiator::start(
            &NETWORK,
            &key,
            &local_key().public_key(),
            &reservation,
            &mut |out| out.fill(24),
            Initiation {
                sender_index: index,
                timestamp: Timestamp {
                    seconds: 100,
                    nanoseconds: 0,
                },
                graph_version: 1,
                certificate: &[1; 746],
            },
        )
        .unwrap();
        message
    }

    fn initiator_peer() -> ReplayPeer {
        ReplayPeer {
            node_id: NonZeroU32::MIN,
            static_public: initiator_key().public_key(),
        }
    }

    fn admission() -> Admission {
        Admission::new(
            AdmissionConfig::DESKTOP,
            vec![HandshakeMac::new(&NETWORK, &local_key().public_key())],
            CookieSecrets::new(MonoMs(0), &mut |out| out.fill(1)),
        )
    }

    fn stage_b(admission: &Admission, connection: &ConnectionState) -> StageB {
        StageB {
            owner: Arc::clone(&admission.owner),
            key: IngressKey {
                source: Source::Tcp("192.0.2.9:443".parse().unwrap()),
                epoch: Some(Arc::clone(&connection.epoch)),
            },
            known: Known::Unknown,
            sender_index: 1,
            local_key: 0,
        }
    }

    #[test]
    fn expired_binding_cannot_mint_ingress_without_resetting_the_connection() {
        let connection = ConnectionState::authenticated(peer(1, 5), MonoMs(0));
        let source = Source::Quic("192.0.2.9:443".parse().unwrap());
        assert!(source
            .ingress_key(MonoMs(SESSION_LIFETIME_MS - 1), Some(&connection))
            .is_some());
        assert!(source
            .ingress_key(MonoMs(SESSION_LIFETIME_MS), Some(&connection))
            .is_none());
        assert!(connection.is_authenticated());
    }

    fn state<'a>(
        admission: &'a mut Admission,
        replay: &'a mut ResponderReplay,
        connection: &'a mut ConnectionState,
    ) -> StageState<'a> {
        StageState {
            at: AdmissionTime {
                monotonic_ms: MonoMs(0),
                wall: WALL,
            },
            admission,
            replay,
            connection: Some(connection),
        }
    }

    fn prechecked(stage: StageB, state: &mut StageState<'_>, peer: ReplayPeer) -> Authorize {
        let open = stage
            .start(state)
            .unwrap()
            .open(&NETWORK, &local_key(), &initiation(1))
            .unwrap()
            .identify(state, Some(peer))
            .unwrap()
            .open()
            .unwrap();
        open.precheck(state).unwrap()
    }

    #[test]
    fn open_static_cannot_spend_stage_c_on_a_different_admission() {
        let mut first = admission();
        let mut unrelated = admission();
        let peer = initiator_peer();
        let mut connection = ConnectionState::authenticated(peer, MonoMs(0));
        let mut replay = ResponderReplay::volatile(WallTime::default());
        let key = local_key();
        let message = initiation(1);
        let stage = stage_b(&first, &connection)
            .start(&mut state(&mut first, &mut replay, &mut connection))
            .unwrap()
            .open(&NETWORK, &key, &message)
            .unwrap();
        let mut wrong = state(&mut unrelated, &mut replay, &mut connection);
        assert!(matches!(
            stage.identify(&mut wrong, Some(peer)),
            Err(ConnectionAction::Drop)
        ));
    }

    #[test]
    fn finish_checks_the_reservations_peer_before_drawing_entropy() {
        let mut admission = admission();
        let peer = initiator_peer();
        let mut connection = ConnectionState::authenticated(peer, MonoMs(0));
        let mut replay = ResponderReplay::volatile(WALL);
        let stage = stage_b(&admission, &connection);
        let mut state = state(&mut admission, &mut replay, &mut connection);
        let (finish, ()) = prechecked(stage, &mut state, peer)
            .admit(&mut state, Some(()))
            .unwrap();
        let reservation = IndexTable::default()
            .reserve(2, &mut fixed_index(3))
            .unwrap();
        let response = Response {
            sender_index: 3,
            receiver_index: 1,
            graph_version: 1,
            certificate: &[2; 204],
        };
        assert!(matches!(
            finish.complete(
                &reservation,
                &mut |_| panic!("unexpected encapsulation"),
                response
            ),
            Err(ConnectionAction::Drop)
        ));
    }

    #[test]
    fn stage_d_rechecks_connection_binding_before_commit() {
        let mut admission = admission();
        let mut pool =
            InboundConnections::new(AdmissionConfig::DESKTOP, ConnectedTransport::Tcp).unwrap();
        let permit = pool
            .try_acquire("192.0.2.9:443".parse().unwrap(), &|_| Known::Unknown)
            .unwrap();
        let mut connection = ConnectionState::open(permit);
        let original = initiator_peer();
        let mut replay = ResponderReplay::volatile(WallTime::default());
        let stage = stage_b(&admission, &connection);
        let mut state = state(&mut admission, &mut replay, &mut connection);
        let authorize = prechecked(stage, &mut state, original);
        let connection = state.connection.as_deref_mut().unwrap();
        let ticket = connection.wait_for_confirmation(peer(2, 9), MonoMs(0));
        assert!(connection.confirm(&ticket, MonoMs(0)));
        assert!(matches!(
            authorize.admit(&mut state, Some(())),
            Err(ConnectionAction::Drop)
        ));
        assert!(state
            .replay
            .precheck(&original, state.at.wall, state.at.wall));
    }

    #[test]
    fn a_finished_noise_reply_cannot_attach_to_a_replacement_connection() {
        let mut admission = admission();
        let peer = initiator_peer();
        let mut connection = ConnectionState::authenticated(peer, MonoMs(0));
        let mut replacement = ConnectionState::authenticated(peer, MonoMs(0));
        let mut replay = ResponderReplay::volatile(WallTime::default());
        let stage = stage_b(&admission, &connection);
        let mut state = state(&mut admission, &mut replay, &mut connection);
        let (finish, ()) = prechecked(stage, &mut state, peer)
            .admit(&mut state, Some(()))
            .unwrap();
        let mut indices = IndexTable::default();
        let index = indices.reserve(1, &mut fixed_index(2)).unwrap();
        let reply = finish
            .complete(
                &index,
                &mut |out| out.fill(25),
                Response {
                    sender_index: 2,
                    receiver_index: 1,
                    graph_version: 1,
                    certificate: &[2; 746],
                },
            )
            .unwrap();
        state.connection = Some(&mut replacement);
        assert!(matches!(
            reply.release(&mut state),
            Err(ConnectionAction::Drop)
        ));
        assert!(!state.replay.precheck(&peer, state.at.wall, state.at.wall));
    }

    #[test]
    fn unauthenticated_quota_is_restored_after_session_expiry() {
        let mut pool =
            InboundConnections::new(AdmissionConfig::DESKTOP, ConnectedTransport::Tcp).unwrap();
        let address = "192.0.2.9:443".parse().unwrap();
        let mut acquire = || pool.try_acquire(address, &|_| Known::Unknown);
        let mut connection = ConnectionState::open(acquire().unwrap());
        for _ in 0..3 {
            assert_eq!(connection.admit(MonoMs(0)), ConnectionAction::Allow);
        }
        assert_eq!(connection.admit(MonoMs(0)), ConnectionAction::Close);

        let mut connection = ConnectionState::authenticated(peer(1, 5), MonoMs(0));
        assert_eq!(
            connection.refresh(MonoMs(179_999), || panic!("still bound")),
            ConnectionAction::Allow
        );
        assert!(connection.is_authenticated());
        assert_eq!(
            connection.refresh(MonoMs(180_000), || None),
            ConnectionAction::Close
        );
        assert_eq!(connection.admit(MonoMs(180_000)), ConnectionAction::Close);
        assert_eq!(
            connection.refresh(MonoMs(180_000), &mut acquire),
            ConnectionAction::Allow
        );
        assert!(!connection.is_authenticated());
        for _ in 0..3 {
            assert_eq!(connection.admit(MonoMs(180_000)), ConnectionAction::Allow);
        }
        assert_eq!(connection.admit(MonoMs(180_000)), ConnectionAction::Close);
    }

    #[test]
    fn authenticated_connection_rekeys_follow_rate_and_allow_rotated_key() {
        let current = peer(1, 5);
        let previous = peer(1, 9);
        let mut connection = ConnectionState::authenticated(current, MonoMs(0));
        for _ in 0..3 {
            assert_eq!(connection.admit(MonoMs(0)), ConnectionAction::Allow);
        }
        assert_eq!(connection.admit(MonoMs(9_999)), ConnectionAction::Drop);
        assert!(connection.is_authenticated());
        for now in [10_000, 20_000, 30_000, 40_000] {
            assert_eq!(connection.admit(MonoMs(now)), ConnectionAction::Allow);
            assert_eq!(connection.check_peer(Some(previous)), Ok(()));
            let ticket = connection.wait_for_confirmation(previous, MonoMs(now));
            assert!(connection.confirm(&ticket, MonoMs(now)));
        }
        assert_eq!(connection.admit(MonoMs(40_000)), ConnectionAction::Drop);
    }

    #[test]
    fn a_valid_bound_peer_breaks_the_static_mismatch_streak() {
        let bound = peer(1, 5);
        let unrelated = peer(2, 9);
        let mut connection = ConnectionState::authenticated(bound, MonoMs(0));
        assert_eq!(
            connection.check_peer(Some(unrelated)),
            Err(ConnectionAction::Drop)
        );
        assert_eq!(connection.check_peer(None), Err(ConnectionAction::Drop));
        assert_eq!(connection.check_peer(Some(bound)), Ok(()));
        assert_eq!(connection.check_peer(None), Err(ConnectionAction::Drop));
        assert_eq!(
            connection.check_peer(Some(unrelated)),
            Err(ConnectionAction::Drop)
        );
        assert_eq!(
            connection.check_peer(Some(unrelated)),
            Err(ConnectionAction::Close)
        );
    }

    #[test]
    fn pending_replies_hold_the_permit_and_only_matching_live_sessions_can_release_it() {
        let mut pool =
            InboundConnections::new(AdmissionConfig::DESKTOP, ConnectedTransport::Tcp).unwrap();
        let address = "192.0.2.9:443".parse().unwrap();
        let mut acquire = || pool.try_acquire(address, &|_| Known::Unknown);
        let mut connection = ConnectionState::open(acquire().unwrap());
        let _other_permits = [acquire().unwrap(), acquire().unwrap(), acquire().unwrap()];
        let expired = connection.wait_for_confirmation(peer(1, 5), MonoMs(0));
        assert!(!connection.confirm(&expired, MonoMs(SESSION_LIFETIME_MS)));

        let now = SESSION_LIFETIME_MS + 1;
        let old = connection.wait_for_confirmation(peer(1, 5), MonoMs(now));
        let next = connection.wait_for_confirmation(peer(1, 5), MonoMs(now));
        let other = connection.wait_for_confirmation(peer(1, 5), MonoMs(now));
        assert!(!connection.is_authenticated());
        assert!(acquire().is_none());
        assert!(!ConnectionState::default().confirm(&next, MonoMs(now)));
        assert!(!connection.confirm(&old, MonoMs(now)));
        assert!(connection.confirm(&next, MonoMs(now)));
        assert!(connection.is_authenticated());
        assert!(!connection.confirm(&next, MonoMs(now)));
        assert!(!connection.confirm(&other, MonoMs(now)));
        assert!(acquire().is_some());
    }

    #[test]
    fn only_confirmation_of_a_rekey_can_update_the_active_session_deadline() {
        let current = peer(1, 5);
        let mut connection = ConnectionState::authenticated(current, MonoMs(0));
        let rekey = connection.wait_for_confirmation(current, MonoMs(170_000));
        assert_eq!(
            connection.refresh(MonoMs(179_999), || None),
            ConnectionAction::Allow
        );
        assert_eq!(
            connection.refresh(MonoMs(180_000), || None),
            ConnectionAction::Close
        );
        assert!(!connection.confirm(&rekey, MonoMs(180_000)));
        assert!(!connection.is_authenticated());

        let mut connection = ConnectionState::authenticated(current, MonoMs(0));
        let rekey = connection.wait_for_confirmation(current, MonoMs(170_000));
        assert!(connection.confirm(&rekey, MonoMs(175_000)));
        assert_eq!(
            connection.refresh(MonoMs(349_999), || None),
            ConnectionAction::Allow
        );
        assert_eq!(
            connection.refresh(MonoMs(350_000), || None),
            ConnectionAction::Close
        );
    }

    #[test]
    fn active_expiry_preserves_a_live_rekey_only_through_quota_reacquisition() {
        let mut pool =
            InboundConnections::new(AdmissionConfig::DESKTOP, ConnectedTransport::Tcp).unwrap();
        let address = "192.0.2.9:443".parse().unwrap();
        let mut acquire = || pool.try_acquire(address, &|_| Known::Unknown);
        let current = peer(1, 5);
        let mut connection = ConnectionState::authenticated(current, MonoMs(0));
        let old_epoch = connection.epoch.clone();
        let expired = connection.wait_for_confirmation(current, MonoMs(0));
        let live = connection.wait_for_confirmation(current, MonoMs(170_000));

        assert!(!connection.confirm(&live, MonoMs(180_000)));
        assert!(!connection.is_authenticated());
        assert!(!Arc::ptr_eq(&old_epoch, &connection.epoch));
        assert_eq!(
            connection.refresh(MonoMs(180_000), &mut acquire),
            ConnectionAction::Allow
        );
        assert!(!connection.confirm(&expired, MonoMs(180_000)));
        assert!(connection.confirm(&live, MonoMs(180_000)));
        assert!(connection.is_authenticated());
        assert_eq!(
            connection.refresh(MonoMs(349_999), || None),
            ConnectionAction::Allow
        );
        assert_eq!(
            connection.refresh(MonoMs(350_000), || None),
            ConnectionAction::Close
        );
    }

    #[test]
    fn close_and_explicit_reset_invalidate_pending_tickets_even_after_a_new_permit() {
        let mut pool =
            InboundConnections::new(AdmissionConfig::DESKTOP, ConnectedTransport::Tcp).unwrap();
        let address = "192.0.2.9:443".parse().unwrap();
        let mut acquire = || pool.try_acquire(address, &|_| Known::Unknown);
        let current = peer(1, 5);
        let mut connection = ConnectionState::authenticated(current, MonoMs(0));
        let denied = connection.wait_for_confirmation(current, MonoMs(170_000));
        assert_eq!(
            connection.refresh(MonoMs(180_000), || None),
            ConnectionAction::Close
        );
        assert_eq!(
            connection.refresh(MonoMs(180_001), &mut acquire),
            ConnectionAction::Allow
        );
        assert!(!connection.confirm(&denied, MonoMs(180_001)));

        let reset = connection.wait_for_confirmation(current, MonoMs(180_001));
        connection.expire();
        assert_eq!(
            connection.refresh(MonoMs(180_002), &mut acquire),
            ConnectionAction::Allow
        );
        assert!(!connection.confirm(&reset, MonoMs(180_002)));
    }
}
