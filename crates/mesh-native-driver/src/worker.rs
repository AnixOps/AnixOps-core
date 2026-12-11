use super::Work;
use mesh_native_core::admission::replay::ReplayPeer;
use mesh_native_core::admission::{ConnectionAction, Source, StageState};
use mesh_native_core::asymmetric::X25519Secret;
use mesh_native_core::data::DataSession;
use mesh_native_core::handshake::{self, Initiation};
use mesh_native_core::session::IndexReservation;

/// Host policy and response inputs for the core's typed Noise admission.
pub trait ResponderHandshake<Message> {
    type Authorized;

    /// Resolve the local key index supplied to `Admission::new`.
    fn local_key(&self, local_key: usize) -> Option<(&[u8; 16], &X25519Secret)>;

    /// Borrow the reassembled Noise bytes from the queued message.
    fn message<'a>(&self, message: &'a Message) -> &'a [u8];

    /// Look up only loaded, enabled, non-revoked members and allowed rotation keys.
    fn identify(&self, static_public: [u8; 32]) -> Option<ReplayPeer>;

    /// Verify the certificate and all authorization checks under §3.8.
    fn authorize(&mut self, peer: ReplayPeer, payload: Initiation<'_>) -> Option<Self::Authorized>;

    /// Provide the responder reservation and the certificate from the selected local key.
    fn response<'a>(
        &mut self,
        authorized: &'a Self::Authorized,
    ) -> Option<(&'a IndexReservation, handshake::Response<'a>)>;

    /// Fill the buffer with fresh bytes from the host CSPRNG.
    fn entropy(&mut self, output: &mut [u8]);
}

pub struct WorkerReply {
    pub message: Vec<u8>,
    pub session: DataSession,
}

/// Failures drop silently or request a local transport close.
pub enum Response<Authorized> {
    Drop,
    Close,
    Reply {
        reply: WorkerReply,
        authorized: Authorized,
    },
    /// Store the pending session on the original connection before sending message 2.
    ConnectedReply {
        reply: WorkerReply,
        authorized: Authorized,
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
) -> Response<Handshake::Authorized> {
    let connected = matches!(work.source(), Source::Tcp(_) | Source::Quic(_));
    match try_respond(state, work, handshake) {
        Ok((reply, authorized)) if connected => Response::ConnectedReply { reply, authorized },
        Ok((reply, authorized)) => Response::Reply { reply, authorized },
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
) -> Result<(WorkerReply, Handshake::Authorized), ConnectionAction> {
    let source = work.source();
    let (stage_b, message) = work.into_parts();
    let local_key = stage_b.local_key();
    let request = decide(state, source, |mut state| stage_b.start(&mut state))?;
    let (network, key) = handshake
        .local_key(local_key)
        .ok_or(ConnectionAction::Drop)?;
    let open = request.open(network, key, handshake.message(&message))?;
    let peer = handshake.identify(*open.peer_static());
    let open = decide(state, source, |mut state| open.identify(&mut state, peer))?;
    let payload = open.open()?;
    let authorize = decide(state, source, |state| {
        payload.precheck(&state).ok_or(ConnectionAction::Drop)
    })?;
    let verdict = handshake.authorize(authorize.peer(), authorize.initiation());
    let (finish, authorized) = decide(state, source, |mut state| {
        authorize.admit(&mut state, verdict)
    })?;
    let (reservation, response) = handshake
        .response(&authorized)
        .ok_or(ConnectionAction::Drop)?;
    let prepared = finish.complete(reservation, &mut |out| handshake.entropy(out), response)?;
    let (message, session) = decide(state, source, |mut state| prepared.release(&mut state))?;
    Ok((WorkerReply { message, session }, authorized))
}
