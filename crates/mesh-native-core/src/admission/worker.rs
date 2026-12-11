use super::limits::ConnectionPermit;
use super::replay::{ReplayPeer, ResponderReplay};
use super::{Admission, Known, Queued};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;

const SESSION_LIFETIME_MS: u64 = 180_000;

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
    credit_ms: u64,
    refill_ms: u64,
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
        let mut state = Self::default();
        state.bind(
            Binding {
                node: peer.node_id.get(),
                created_ms: now_ms,
            },
            now_ms,
        );
        state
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
        self.bind(*ticket.0, now_ms);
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
        let elapsed = now_ms.saturating_sub(self.refill_ms);
        self.refill_ms = now_ms;
        self.credit_ms = self.credit_ms.saturating_add(elapsed).min(30_000);
        if self.credit_ms < 10_000 {
            return ConnectionAction::Drop;
        }
        self.credit_ms -= 10_000;
        ConnectionAction::Allow
    }

    fn check_peer(&mut self, peer: Option<ReplayPeer>) -> ConnectionAction {
        if self
            .binding
            .is_none_or(|bound| peer.is_some_and(|peer| peer.node_id.get() == bound.node))
        {
            self.mismatches = 0;
            return ConnectionAction::Allow;
        }
        self.mismatches = self.mismatches.saturating_add(1);
        if self.mismatches >= 3 {
            self.expire();
            ConnectionAction::Close
        } else {
            ConnectionAction::Drop
        }
    }

    fn wait_for_confirmation(&mut self, peer: ReplayPeer, now_ms: u64) -> PendingConfirmation {
        let ticket = PendingConfirmation(Arc::new(Binding {
            node: peer.node_id.get(),
            created_ms: now_ms,
        }));
        self.pending = [self.pending[1].take(), Some(ticket.clone())];
        ticket
    }

    fn bind(&mut self, binding: Binding, now_ms: u64) {
        if self.binding.is_none() {
            self.credit_ms = 30_000;
            self.refill_ms = now_ms;
        }
        self.permit = None;
        self.binding = Some(binding);
    }
}

/// The Noise and authorization operations called by the admission worker in protocol order.
pub trait ResponderHandshake<Message> {
    type Partial;
    type Payload;
    type Authorized;
    type Reply;

    /// Perform `es`, check the KEM public-key encoding, and decrypt the initiator's static key.
    /// `local_key` indexes the still-accepted receiver keys supplied to `Admission::new`.
    fn open_static(
        &mut self,
        local_key: usize,
        sender_index: u32,
        message: Message,
    ) -> Option<([u8; 32], Self::Partial)>;

    /// Lookup only loaded, enabled, non-revoked members and accepted rotation keys.
    fn identify(&mut self, static_public: [u8; 32]) -> Option<ReplayPeer>;

    /// Perform `ss`, open the payload, and verify suite, index, certificate length, and flags.
    fn open_payload(&mut self, partial: Self::Partial) -> Option<(Duration, Self::Payload)>;

    /// Verify the certificate and all authorization checks under §3.8.
    fn authorize(&mut self, peer: ReplayPeer, payload: Self::Payload) -> Option<Self::Authorized>;

    /// Encapsulate and perform `ee`/`se`, then produce message 2 and its pending session.
    fn finish(&mut self, authorized: Self::Authorized) -> Option<Self::Reply>;
}

/// Failure is silent. Closing an abusive connection is a local transport action.
pub enum Response<Reply> {
    Drop,
    Close,
    Reply(Reply),
    /// Store the ticket with the corresponding pending session before sending
    /// message 2. The permit and active binding stay in place until confirmation.
    ConnectedReply {
        reply: Reply,
        confirmation: PendingConfirmation,
    },
}

impl<Message> Admission<Message> {
    pub fn respond<Handshake: ResponderHandshake<Message>>(
        &mut self,
        at: AdmissionTime,
        replay: &mut ResponderReplay,
        queued: Queued<Message>,
        connection: Option<&mut ConnectionState>,
        handshake: &mut Handshake,
    ) -> Response<Handshake::Reply> {
        let now = at.monotonic_ms;
        let first = queued.first;
        let mut connection = if let Some(epoch) = queued.connection_epoch {
            let Some(state) = connection else {
                return Response::Drop;
            };
            state.expire_if_due(now);
            if !Arc::ptr_eq(&state.epoch, &epoch) {
                return Response::Drop;
            }
            Some(state)
        } else {
            None
        };
        if !self.resources.stage_b(now, first.known) {
            return Response::Drop;
        }
        let Some((static_public, partial)) =
            handshake.open_static(first.local_key, first.sender_index, queued.message)
        else {
            return Response::Drop;
        };
        let peer = handshake
            .identify(static_public)
            .filter(|peer| bool::from(peer.static_public.ct_eq(&static_public)));
        if let Some(state) = connection.as_deref_mut() {
            match state.check_peer(peer) {
                ConnectionAction::Allow => {}
                ConnectionAction::Drop => return Response::Drop,
                ConnectionAction::Close => return Response::Close,
            }
        }
        let Some(peer) = peer else {
            return Response::Drop;
        };
        let Some(reply) =
            self.authorize_and_finish(at, replay, first.known, peer, partial, handshake)
        else {
            return Response::Drop;
        };
        match connection {
            Some(state) => Response::ConnectedReply {
                reply,
                confirmation: state.wait_for_confirmation(peer, now),
            },
            None => Response::Reply(reply),
        }
    }

    fn authorize_and_finish<Handshake: ResponderHandshake<Message>>(
        &mut self,
        at: AdmissionTime,
        replay: &mut ResponderReplay,
        known: Known,
        peer: ReplayPeer,
        partial: Handshake::Partial,
        handshake: &mut Handshake,
    ) -> Option<Handshake::Reply> {
        let now = at.monotonic_ms;
        if !self.resources.stage_c(now, peer.node_id.get()) {
            return None;
        }
        let (timestamp, payload) = handshake.open_payload(partial)?;
        if !replay.precheck(&peer, timestamp, at.wall) {
            return None;
        }
        let authorized = handshake.authorize(peer, payload)?;
        let admitted = self.resources.stage_d(now, known);
        if !replay.commit_after_admission(peer, timestamp, at.wall, admitted) {
            return None;
        }
        handshake.finish(authorized)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admission::limits::{ConnectedTransport, InboundConnections};
    use crate::admission::{EndpointEvidence, Platform};
    use std::num::NonZeroU32;

    fn peer(id: u32, key: u8) -> ReplayPeer {
        ReplayPeer {
            node_id: NonZeroU32::new(id).unwrap(),
            static_public: [key; 32],
        }
    }

    #[test]
    fn unauthenticated_quota_is_restored_after_session_expiry() {
        let mut pool = InboundConnections::new(Platform::Desktop, ConnectedTransport::Tcp).unwrap();
        let address = "192.0.2.9:443".parse().unwrap();
        let mut acquire = || pool.try_acquire(address, &EndpointEvidence::default());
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
            assert_eq!(
                connection.check_peer(Some(previous)),
                ConnectionAction::Allow
            );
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
            ConnectionAction::Drop
        );
        assert_eq!(connection.check_peer(None), ConnectionAction::Drop);
        assert_eq!(connection.check_peer(Some(bound)), ConnectionAction::Allow);
        assert_eq!(connection.check_peer(None), ConnectionAction::Drop);
        assert_eq!(
            connection.check_peer(Some(unrelated)),
            ConnectionAction::Drop
        );
        assert_eq!(
            connection.check_peer(Some(unrelated)),
            ConnectionAction::Close
        );
    }

    #[test]
    fn pending_replies_hold_the_permit_and_only_matching_live_sessions_can_release_it() {
        let mut pool = InboundConnections::new(Platform::Desktop, ConnectedTransport::Tcp).unwrap();
        let address = "192.0.2.9:443".parse().unwrap();
        let mut acquire = || pool.try_acquire(address, &EndpointEvidence::default());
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
        let mut pool = InboundConnections::new(Platform::Desktop, ConnectedTransport::Tcp).unwrap();
        let address = "192.0.2.9:443".parse().unwrap();
        let mut acquire = || pool.try_acquire(address, &EndpointEvidence::default());
        let current = peer(1, 5);
        let mut connection = ConnectionState::authenticated(current, 0);
        let old_epoch = Arc::clone(&connection.epoch);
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
        let mut pool = InboundConnections::new(Platform::Desktop, ConnectedTransport::Tcp).unwrap();
        let address = "192.0.2.9:443".parse().unwrap();
        let mut acquire = || pool.try_acquire(address, &EndpointEvidence::default());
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
