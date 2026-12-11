use super::limits::ConnectionPermit;
use super::replay::{ReplayPeer, ResponderReplay};
use super::{Admission, Queued};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;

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

/// A TCP or QUIC connection's handshake quotas and authenticated binding.
#[derive(Default)]
pub struct ConnectionState {
    pub(super) epoch: Arc<()>,
    binding: Option<(u32, u64)>,
    permit: Option<ConnectionPermit>,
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
        state.bind(peer, now_ms);
        state
    }

    /// Reset when the bound sessions expire. Reacquire a transport connection permit before reuse.
    pub fn expire(&mut self) {
        *self = Self::default();
    }

    pub fn is_authenticated(&self) -> bool {
        self.binding.is_some()
    }

    /// Call before admitting traffic and on timer ticks. On session expiry, all
    /// three handshake attempts reset and the transport must reacquire its quota.
    pub fn refresh(
        &mut self,
        now_ms: u64,
        acquire: impl FnOnce() -> Option<ConnectionPermit>,
    ) -> ConnectionAction {
        self.expire_if_due(now_ms);
        if self.binding.is_none() && self.permit.is_none() {
            self.permit = acquire();
            if self.permit.is_none() {
                return ConnectionAction::Close;
            }
        }
        ConnectionAction::Allow
    }

    fn expire_if_due(&mut self, now_ms: u64) {
        if self
            .binding
            .is_some_and(|(_, success)| now_ms.saturating_sub(success) >= 180_000)
        {
            self.expire();
        }
    }

    pub(super) fn admit(&mut self, now_ms: u64) -> ConnectionAction {
        self.expire_if_due(now_ms);
        if self.binding.is_none() {
            if self.permit.is_none() || self.attempts == 3 {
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
            .is_none_or(|(bound, _)| peer.is_some_and(|peer| peer.node_id.get() == bound))
        {
            self.mismatches = 0;
            return ConnectionAction::Allow;
        }
        self.mismatches = self.mismatches.saturating_add(1);
        if self.mismatches >= 3 {
            ConnectionAction::Close
        } else {
            ConnectionAction::Drop
        }
    }

    fn bind(&mut self, peer: ReplayPeer, now_ms: u64) {
        if self.binding.is_none() {
            self.credit_ms = 30_000;
            self.refill_ms = now_ms;
        }
        self.permit = None;
        self.binding = Some((peer.node_id.get(), now_ms));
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
}

impl<Message> Admission<Message> {
    pub fn respond<Handshake: ResponderHandshake<Message>>(
        &mut self,
        at: AdmissionTime,
        replay: &mut ResponderReplay,
        queued: Queued<Message>,
        mut connection: Option<&mut ConnectionState>,
        handshake: &mut Handshake,
    ) -> Response<Handshake::Reply> {
        let now = at.monotonic_ms;
        let first = queued.first;
        if let Some(epoch) = queued.connection_epoch {
            let Some(state) = connection.as_deref_mut() else {
                return Response::Drop;
            };
            state.expire_if_due(now);
            if !Arc::ptr_eq(&state.epoch, &epoch) {
                return Response::Drop;
            }
        }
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
        if first.source.connected() {
            let Some(state) = connection.as_deref_mut() else {
                return Response::Drop;
            };
            match state.check_peer(peer) {
                ConnectionAction::Allow => {}
                ConnectionAction::Drop => return Response::Drop,
                ConnectionAction::Close => return Response::Close,
            }
        }
        let Some(peer) = peer else {
            return Response::Drop;
        };
        if !self.resources.stage_c(now, peer.node_id.get()) {
            return Response::Drop;
        }
        let Some((timestamp, payload)) = handshake.open_payload(partial) else {
            return Response::Drop;
        };
        if !replay.precheck(&peer, timestamp, at.wall) {
            return Response::Drop;
        }
        let Some(authorized) = handshake.authorize(peer, payload) else {
            return Response::Drop;
        };
        let admitted = self.resources.stage_d(now, first.known);
        if !replay.commit_after_admission(peer, timestamp, at.wall, admitted) {
            return Response::Drop;
        }
        let Some(reply) = handshake.finish(authorized) else {
            return Response::Drop;
        };
        if first.source.connected() {
            if let Some(state) = connection {
                state.bind(peer, now);
            }
        }
        Response::Reply(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroU32;

    fn peer(id: u32, key: u8) -> ReplayPeer {
        ReplayPeer {
            node_id: NonZeroU32::new(id).unwrap(),
            static_public: [key; 32],
        }
    }

    #[test]
    fn unauthenticated_quota_is_restored_after_session_expiry() {
        use crate::admission::limits::{ConnectedTransport, InboundConnections};
        use crate::admission::{EndpointEvidence, Platform};
        let mut pool = InboundConnections::new(Platform::Desktop, ConnectedTransport::Tcp).unwrap();
        let address = "192.0.2.9:443".parse().unwrap();
        let mut acquire = || pool.try_acquire(address, &EndpointEvidence::default());
        let mut connection = ConnectionState::open(acquire().unwrap());
        for _ in 0..3 {
            assert_eq!(connection.admit(0), ConnectionAction::Allow);
        }
        assert_eq!(connection.admit(0), ConnectionAction::Close);

        let mut connection = ConnectionState::default();
        connection.bind(peer(1, 5), 0);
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
        let mut connection = ConnectionState::default();
        let current = peer(1, 5);
        let previous = peer(1, 9);
        connection.bind(current, 0);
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
            connection.bind(current, now);
        }
        assert_eq!(connection.admit(40_000), ConnectionAction::Drop);
    }

    #[test]
    fn a_valid_bound_peer_breaks_the_static_mismatch_streak() {
        let mut connection = ConnectionState::default();
        let bound = peer(1, 5);
        let unrelated = peer(2, 9);
        connection.bind(bound, 0);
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
}
