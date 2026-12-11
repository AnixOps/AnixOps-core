use super::Work;
use core::time::Duration;
use mesh_native_core::admission::replay::ReplayPeer;
use mesh_native_core::admission::{ConnectionAction, PendingConfirmation, Source, StageState};

/// The external Noise and graph actions used by the responder driver.
pub trait ResponderHandshake<Message> {
    type Partial;
    type Payload;
    type Authorized;
    type Reply;

    /// Perform `es`, check the KEM public-key encoding and decrypt `s`.
    /// `local_key` indexes the receiver keys supplied to `Admission::new`.
    fn open_static(
        &mut self,
        local_key: usize,
        sender_index: u32,
        message: Message,
    ) -> Option<([u8; 32], Self::Partial)>;

    /// Look up only loaded, enabled, non-revoked members and allowed rotation keys.
    fn identify(&mut self, static_public: [u8; 32]) -> Option<ReplayPeer>;

    /// Perform `ss`, authenticate the payload and check its suite, index, length and flags.
    fn open_payload(&mut self, partial: Self::Partial) -> Option<(Duration, Self::Payload)>;

    /// Verify the certificate and all authorization checks under §3.8.
    fn authorize(&mut self, peer: ReplayPeer, payload: Self::Payload) -> Option<Self::Authorized>;

    /// Encapsulate and perform `ee`/`se`, then produce message 2 and its pending session.
    fn finish(&mut self, authorized: Self::Authorized) -> Option<Self::Reply>;
}

/// Failures drop silently or request a local transport close.
pub enum Response<Reply> {
    Drop,
    Close,
    Reply(Reply),
    /// Store the ticket with its pending session before sending message 2.
    ConnectedReply {
        reply: Reply,
        confirmation: PendingConfirmation,
    },
}

/// Lend one short-lived core state view for a worker decision.
///
/// Supply the current injected time and the original connection for this work.
/// Return only after releasing any synchronization used to lend the view. Noise
/// and graph callbacks run between loans, outside that synchronization.
pub trait ResponderState {
    fn with_state<T>(
        &mut self,
        source: Source,
        decision: impl FnOnce(StageState<'_>) -> T,
    ) -> Option<T>;
}

impl ResponderState for StageState<'_> {
    fn with_state<T>(
        &mut self,
        _source: Source,
        decision: impl FnOnce(StageState<'_>) -> T,
    ) -> Option<T> {
        Some(decision(StageState {
            at: self.at,
            admission: &mut *self.admission,
            replay: &mut *self.replay,
            connection: self.connection.as_deref_mut(),
        }))
    }
}

/// Run scheduled work, borrowing core policy state only while making each decision.
pub fn respond_with<Message, Handshake: ResponderHandshake<Message>>(
    state: &mut impl ResponderState,
    work: Work<Message>,
    handshake: &mut Handshake,
) -> Response<Handshake::Reply> {
    match try_respond(state, work, handshake) {
        Ok((reply, None)) => Response::Reply(reply),
        Ok((reply, Some(confirmation))) => Response::ConnectedReply {
            reply,
            confirmation,
        },
        Err(ConnectionAction::Close) => Response::Close,
        Err(_) => Response::Drop,
    }
}

fn decide<T>(
    state: &mut impl ResponderState,
    source: Source,
    decision: impl FnOnce(StageState<'_>) -> Result<T, ConnectionAction>,
) -> Result<T, ConnectionAction> {
    state
        .with_state(source, decision)
        .ok_or(ConnectionAction::Drop)?
}

fn try_respond<Message, Handshake: ResponderHandshake<Message>>(
    state: &mut impl ResponderState,
    work: Work<Message>,
    handshake: &mut Handshake,
) -> Result<(Handshake::Reply, Option<PendingConfirmation>), ConnectionAction> {
    let source = work.source();
    let (stage_b, message) = work.into_parts();
    let open = decide(state, source, |mut state| stage_b.start(&mut state))?;
    let (local_key, sender_index) = open.indices();
    let (static_public, partial) = handshake
        .open_static(local_key, sender_index, message)
        .ok_or(ConnectionAction::Drop)?;
    let peer = handshake.identify(static_public);
    let open = decide(state, source, |mut state| {
        open.identify(&mut state, static_public, peer)
    })?;
    let (timestamp, payload) = handshake
        .open_payload(partial)
        .ok_or(ConnectionAction::Drop)?;
    let authorize = decide(state, source, |state| {
        open.precheck(&state, timestamp)
            .ok_or(ConnectionAction::Drop)
    })?;
    let verdict = handshake.authorize(authorize.peer(), payload);
    let (finish, authorized) = decide(state, source, |mut state| {
        authorize.admit(&mut state, verdict)
    })?;
    let reply = handshake.finish(authorized);
    decide(state, source, |mut state| {
        finish.complete(&mut state, reply)
    })
}
