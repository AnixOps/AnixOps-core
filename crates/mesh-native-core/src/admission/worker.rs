//! Responder admission decisions and connection confirmation (§§3.6, 3.7, 7.2).

use super::limits::ConnectionPermit;
use super::replay::{ReplayPeer, ResponderReplay};
use super::{Admission, StageB};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use ConnectionAction::Drop;

const SESSION_LIFETIME_MS: u64 = 180_000;
const REKEY_INTERVAL_MS: u128 = 10_000;

/// Caller-supplied monotonic rate-limit time and effective §2.5 wall time.
#[derive(Clone, Copy)]
pub struct AdmissionTime {
    pub monotonic_ms: u64,
    pub wall: Duration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionAction {
    Allow,
    Drop,
    Close,
}

/// Keep this ticket with the pending session returned alongside message 2.
/// It identifies that session on this connection and carries no keys.
#[must_use]
#[derive(Clone)]
pub struct PendingConfirmation(Arc<Binding>);

#[derive(Clone, Copy)]
struct Binding {
    node: u32,
    created_ms: u64,
}

impl Binding {
    fn is_live(self, now_ms: u64) -> bool {
        now_ms
            .checked_sub(self.created_ms)
            .is_some_and(|age| age < SESSION_LIFETIME_MS)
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
    pub fn authenticated(peer: ReplayPeer, now_ms: u64) -> Self {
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

    /// Call only after authenticating the first transport packet with the keys
    /// of the session that owns this ticket. A successful call binds or rekeys
    /// the connection and invalidates both pending tickets. The session owner
    /// promotes that session and discards its other `next` session (§3.10).
    /// After the active session expires, use `refresh` to reacquire the permit
    /// before confirming a pending session on this connection.
    pub fn confirm(&mut self, ticket: &PendingConfirmation, now_ms: u64) -> bool {
        self.expire_if_due(now_ms);
        if self.binding.is_none() && self.permit.is_none() {
            return false;
        }
        if !ticket.0.is_live(now_ms)
            || !self
                .pending
                .iter()
                .flatten()
                .any(|p| Arc::ptr_eq(&p.0, &ticket.0))
        {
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
        now_ms: u64,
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

    fn expire_if_due(&mut self, now_ms: u64) {
        if self
            .binding
            .is_some_and(|binding| now_ms.saturating_sub(binding.created_ms) >= SESSION_LIFETIME_MS)
        {
            let pending = core::mem::take(&mut self.pending);
            self.expire();
            self.pending = pending.map(|entry| entry.filter(|pending| pending.0.is_live(now_ms)));
        }
    }

    pub(super) fn ingress_epoch(&self, now_ms: u64) -> Option<&Arc<()>> {
        let allowed = match self.binding {
            Some(binding) => now_ms.saturating_sub(binding.created_ms) < SESSION_LIFETIME_MS,
            None => self.permit.is_some(),
        };
        allowed.then_some(&self.epoch)
    }

    pub(super) fn matches_epoch(&mut self, now_ms: u64, epoch: &Arc<()>) -> bool {
        self.expire_if_due(now_ms);
        Arc::ptr_eq(&self.epoch, epoch)
    }

    pub(super) fn admit(&mut self, now_ms: u64) -> ConnectionAction {
        self.expire_if_due(now_ms);
        if self.binding.is_none() {
            if self.permit.is_none() || self.attempts == 3 {
                self.expire();
                return ConnectionAction::Close;
            }
            self.attempts += 1;
            return ConnectionAction::Allow;
        }
        let now = u128::from(now_ms);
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

    fn wait_for_confirmation(&mut self, peer: ReplayPeer, now_ms: u64) -> PendingConfirmation {
        let ticket = PendingConfirmation(Arc::new(Binding {
            node: peer.node_id.get(),
            created_ms: now_ms,
        }));
        self.pending = [self.pending[1].take(), Some(ticket.clone())];
        ticket
    }
}

/// Stage B passed. Perform `es`, check the KEM public-key encoding and decrypt `s`.
pub struct OpenStatic(StageB);

/// Stage C passed. Perform `ss` and authenticate and validate the payload.
pub struct OpenPayload {
    stage: StageB,
    peer: ReplayPeer,
}

/// Timestamp precheck passed. Verify the certificate and its authorization.
pub struct Authorize(OpenPayload, Duration);

/// Stage D passed and the timestamp was committed. Complete Noise message 2.
pub struct Finish(OpenPayload);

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
        open: &OpenPayload,
    ) -> Result<Option<&mut ConnectionState>, ConnectionAction> {
        match self.connection_for(&open.stage)? {
            Some(state) if !state.matches_peer(Some(open.peer)) => Err(Drop),
            state => Ok(state),
        }
    }
}

impl StageB {
    /// Check the queued connection and debit stage B before performing Noise work.
    pub fn start(self, state: &mut StageState<'_>) -> Result<OpenStatic, ConnectionAction> {
        let _ = state.connection_for(&self)?;
        let resources = &mut state.admission.resources;
        resources
            .stage_b(state.at.monotonic_ms, self.known)
            .then_some(OpenStatic(self))
            .ok_or(Drop)
    }
}

impl OpenStatic {
    /// Local key index and sender index authenticated by MAC1.
    pub fn indices(&self) -> (usize, u32) {
        (self.0.local_key, self.0.sender_index)
    }

    /// Bind the graph lookup to the decrypted Noise key and debit stage C.
    pub fn identify(
        self,
        state: &mut StageState<'_>,
        static_public: [u8; 32],
        peer: Option<ReplayPeer>,
    ) -> Result<OpenPayload, ConnectionAction> {
        let peer = peer.filter(|peer| bool::from(peer.static_public.ct_eq(&static_public)));
        if let Some(state) = state.connection_for(&self.0)? {
            state.check_peer(peer)?;
        }
        let peer = peer.ok_or(Drop)?;
        let resources = &mut state.admission.resources;
        resources
            .stage_c(state.at.monotonic_ms, peer.node_id.get())
            .then_some(OpenPayload {
                stage: self.0,
                peer,
            })
            .ok_or(Drop)
    }
}

impl OpenPayload {
    /// Check the authenticated timestamp before checking the certificate.
    pub fn precheck(self, state: &StageState<'_>, timestamp: Duration) -> Option<Authorize> {
        let valid = state.admission.owns(&self.stage)
            && state.replay.precheck(&self.peer, timestamp, state.at.wall);
        valid.then_some(Authorize(self, timestamp))
    }
}

impl Authorize {
    pub fn peer(&self) -> ReplayPeer {
        self.0.peer
    }

    /// Accept a successful certificate verdict, debit D, and atomically recheck and commit replay.
    pub fn admit<P>(
        self,
        state: &mut StageState<'_>,
        authorized: Option<P>,
    ) -> Result<(Finish, P), ConnectionAction> {
        let authorized = authorized.ok_or(Drop)?;
        let Self(open, timestamp) = self;
        let _ = state.bound_connection(&open)?;
        let resources = &mut state.admission.resources;
        let admitted = resources.stage_d(state.at.monotonic_ms, open.stage.known);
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
    /// Return the reply and its pending confirmation after Noise succeeds.
    pub fn complete<R>(
        self,
        state: &mut StageState<'_>,
        reply: Option<R>,
    ) -> Result<(R, Option<PendingConfirmation>), ConnectionAction> {
        let reply = reply.ok_or(Drop)?;
        let Self(open) = self;
        let now_ms = state.at.monotonic_ms;
        let ticket = state
            .bound_connection(&open)?
            .map(|state| state.wait_for_confirmation(open.peer, now_ms));
        Ok((reply, ticket))
    }
}

#[cfg(test)]
mod tests {
    use super::super::{CookieSecrets, IngressKey, Source};
    use super::*;
    use crate::admission::limits::{ConnectedTransport, InboundConnections};
    use crate::admission::{AdmissionConfig, Known};
    use std::num::NonZeroU32;

    fn peer(id: u32, key: u8) -> ReplayPeer {
        ReplayPeer {
            node_id: NonZeroU32::new(id).unwrap(),
            static_public: [key; 32],
        }
    }

    fn admission() -> Admission {
        Admission::new(
            AdmissionConfig::DESKTOP,
            Vec::new(),
            CookieSecrets::new(0, crate::SecretBytes::new([1; 32])),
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
        let connection = ConnectionState::authenticated(peer(1, 5), 0);
        let source = Source::Quic("192.0.2.9:443".parse().unwrap());
        assert!(source
            .ingress_key(SESSION_LIFETIME_MS - 1, Some(&connection))
            .is_some());
        assert!(source
            .ingress_key(SESSION_LIFETIME_MS, Some(&connection))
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
                monotonic_ms: 0,
                wall: Duration::from_secs(100),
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
            .identify(state, peer.static_public, Some(peer))
            .unwrap();
        open.precheck(state, state.at.wall).unwrap()
    }

    #[test]
    fn open_static_cannot_spend_stage_c_on_a_different_admission() {
        let mut first = admission();
        let mut unrelated = admission();
        let peer = peer(1, 5);
        let mut connection = ConnectionState::authenticated(peer, 0);
        let mut replay = ResponderReplay::volatile(Duration::ZERO);
        let stage = stage_b(&first, &connection)
            .start(&mut state(&mut first, &mut replay, &mut connection))
            .unwrap();
        let mut wrong = state(&mut unrelated, &mut replay, &mut connection);
        assert!(matches!(
            stage.identify(&mut wrong, peer.static_public, Some(peer)),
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
        let original = peer(1, 5);
        let mut replay = ResponderReplay::volatile(Duration::ZERO);
        let stage = stage_b(&admission, &connection);
        let mut state = state(&mut admission, &mut replay, &mut connection);
        let authorize = prechecked(stage, &mut state, original);
        let connection = state.connection.as_deref_mut().unwrap();
        let ticket = connection.wait_for_confirmation(peer(2, 9), 0);
        assert!(connection.confirm(&ticket, 0));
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
        let peer = peer(1, 5);
        let mut connection = ConnectionState::authenticated(peer, 0);
        let mut replacement = ConnectionState::authenticated(peer, 0);
        let mut replay = ResponderReplay::volatile(Duration::ZERO);
        let stage = stage_b(&admission, &connection);
        let mut state = state(&mut admission, &mut replay, &mut connection);
        let (finish, ()) = prechecked(stage, &mut state, peer)
            .admit(&mut state, Some(()))
            .unwrap();
        state.connection = Some(&mut replacement);
        assert!(matches!(
            finish.complete(&mut state, Some(())),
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
            assert_eq!(connection.admit(0), ConnectionAction::Allow);
        }
        assert_eq!(connection.admit(0), ConnectionAction::Close);

        let mut connection = ConnectionState::authenticated(peer(1, 5), 0);
        assert_eq!(
            connection.refresh(179_999, || panic!("still bound")),
            ConnectionAction::Allow
        );
        assert!(connection.is_authenticated());
        assert_eq!(
            connection.refresh(180_000, || None),
            ConnectionAction::Close
        );
        assert_eq!(connection.admit(180_000), ConnectionAction::Close);
        assert_eq!(
            connection.refresh(180_000, &mut acquire),
            ConnectionAction::Allow
        );
        assert!(!connection.is_authenticated());
        for _ in 0..3 {
            assert_eq!(connection.admit(180_000), ConnectionAction::Allow);
        }
        assert_eq!(connection.admit(180_000), ConnectionAction::Close);
    }

    #[test]
    fn authenticated_connection_rekeys_follow_rate_and_allow_rotated_key() {
        let current = peer(1, 5);
        let previous = peer(1, 9);
        let mut connection = ConnectionState::authenticated(current, 0);
        for _ in 0..3 {
            assert_eq!(connection.admit(0), ConnectionAction::Allow);
        }
        assert_eq!(connection.admit(9_999), ConnectionAction::Drop);
        assert!(connection.is_authenticated());
        for now in [10_000, 20_000, 30_000, 40_000] {
            assert_eq!(connection.admit(now), ConnectionAction::Allow);
            assert_eq!(connection.check_peer(Some(previous)), Ok(()));
            let ticket = connection.wait_for_confirmation(previous, now);
            assert!(connection.confirm(&ticket, now));
        }
        assert_eq!(connection.admit(40_000), ConnectionAction::Drop);
    }

    #[test]
    fn a_valid_bound_peer_breaks_the_static_mismatch_streak() {
        let bound = peer(1, 5);
        let unrelated = peer(2, 9);
        let mut connection = ConnectionState::authenticated(bound, 0);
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
        let expired = connection.wait_for_confirmation(peer(1, 5), 0);
        assert!(!connection.confirm(&expired, SESSION_LIFETIME_MS));

        let now = SESSION_LIFETIME_MS + 1;
        let old = connection.wait_for_confirmation(peer(1, 5), now);
        let next = connection.wait_for_confirmation(peer(1, 5), now);
        let other = connection.wait_for_confirmation(peer(1, 5), now);
        assert!(!connection.is_authenticated());
        assert!(acquire().is_none());
        assert!(!ConnectionState::default().confirm(&next, now));
        assert!(!connection.confirm(&old, now));
        assert!(connection.confirm(&next, now));
        assert!(connection.is_authenticated());
        assert!(!connection.confirm(&next, now));
        assert!(!connection.confirm(&other, now));
        assert!(acquire().is_some());
    }

    #[test]
    fn only_confirmation_of_a_rekey_can_update_the_active_session_deadline() {
        let current = peer(1, 5);
        let mut connection = ConnectionState::authenticated(current, 0);
        let rekey = connection.wait_for_confirmation(current, 170_000);
        assert_eq!(
            connection.refresh(179_999, || None),
            ConnectionAction::Allow
        );
        assert_eq!(
            connection.refresh(180_000, || None),
            ConnectionAction::Close
        );
        assert!(!connection.confirm(&rekey, 180_000));
        assert!(!connection.is_authenticated());

        let mut connection = ConnectionState::authenticated(current, 0);
        let rekey = connection.wait_for_confirmation(current, 170_000);
        assert!(connection.confirm(&rekey, 175_000));
        assert_eq!(
            connection.refresh(349_999, || None),
            ConnectionAction::Allow
        );
        assert_eq!(
            connection.refresh(350_000, || None),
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
        let mut connection = ConnectionState::authenticated(current, 0);
        let old_epoch = connection.epoch.clone();
        let expired = connection.wait_for_confirmation(current, 0);
        let live = connection.wait_for_confirmation(current, 170_000);

        assert!(!connection.confirm(&live, 180_000));
        assert!(!connection.is_authenticated());
        assert!(!Arc::ptr_eq(&old_epoch, &connection.epoch));
        assert_eq!(
            connection.refresh(180_000, &mut acquire),
            ConnectionAction::Allow
        );
        assert!(!connection.confirm(&expired, 180_000));
        assert!(connection.confirm(&live, 180_000));
        assert!(connection.is_authenticated());
        assert_eq!(
            connection.refresh(349_999, || None),
            ConnectionAction::Allow
        );
        assert_eq!(
            connection.refresh(350_000, || None),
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
        let mut connection = ConnectionState::authenticated(current, 0);
        let denied = connection.wait_for_confirmation(current, 170_000);
        assert_eq!(
            connection.refresh(180_000, || None),
            ConnectionAction::Close
        );
        assert_eq!(
            connection.refresh(180_001, &mut acquire),
            ConnectionAction::Allow
        );
        assert!(!connection.confirm(&denied, 180_001));

        let reset = connection.wait_for_confirmation(current, 180_001);
        connection.expire();
        assert_eq!(
            connection.refresh(180_002, &mut acquire),
            ConnectionAction::Allow
        );
        assert!(!connection.confirm(&reset, 180_002));
    }
}
