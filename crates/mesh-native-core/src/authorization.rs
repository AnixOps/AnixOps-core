//! Peer authorization at the boundary between the handshake and the networking layer
//! (specification §0.7 and §3.8).

use core::num::NonZeroU32;
use std::panic::{catch_unwind, AssertUnwindSafe, UnwindSafe};

/// The peer's handshake role and the identity already selected from the local graph.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerIdentity {
    /// The local responder identified this node by the decrypted `s` token (§3.6 step 7.2).
    Initiator { node_id: NonZeroU32 },
    /// The local initiator selected this node before sending message 1 (§3.8 step 7).
    Responder { node_id: NonZeroU32 },
}

/// Authenticated handshake inputs provided to the networking layer for verification.
pub struct PeerAuthorization<'a> {
    /// The network ID bound into the Noise prologue.
    pub network_id: &'a [u8; 16],
    /// The peer's static public key from Noise (`s` in message 1 or the selected `rs`).
    pub static_public: &'a [u8; 32],
    /// The peer role and the node ID from the local graph, for binding the certificate.
    pub identity: PeerIdentity,
    /// The exact certificate bytes from the authenticated payload after length checks.
    pub certificate: &'a [u8],
}

/// The networking layer's decision after verifying the certificate against the local graph.
pub enum AuthorizationDecision<P> {
    /// The verified peer's effective authorization parameters from the locally adopted graph.
    Accept(P),
    /// The certificate or its graph binding failed verification.
    Reject,
}

/// An opaque handshake failure that produces a silent drop on the wire (§3.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandshakeDrop;

/// Runs the next handshake step only after the networking layer authorizes the peer.
///
/// Call this on the responder after authenticating and checking message 1 and checking
/// its timestamp (§3.6 steps 7.4–7.6). `complete` continues the responder's handshake
/// according to §3.6, including the replay update in §3.7. The initiator calls this after
/// authenticating and checking message 2, before handing over the transport keys or creating a session.
/// Acceptance makes the effective authorization parameters available to `complete`
/// for the resulting session.
///
/// `authorize` implements §3.8, including certificate validation, constant-time static
/// key comparison, node ID binding, and checks against the adopted graph and pending
/// revocations and suspensions. It can record the reason locally.
/// Rejection, an explicit callback error and an unwinding callback panic all return
/// [`HandshakeDrop`] without running `complete`. The application panic hook still runs
/// before an unwind is caught. With `panic = "abort"`, a callback panic aborts the process,
/// so the callback should return an error for any operational failure.
pub fn authorize_peer<'a, P, E, S, A>(
    request: PeerAuthorization<'a>,
    authorize: A,
    complete: impl FnOnce(P) -> Result<S, HandshakeDrop>,
) -> Result<S, HandshakeDrop>
where
    A: FnOnce(PeerAuthorization<'a>) -> Result<AuthorizationDecision<P>, E> + UnwindSafe,
{
    match catch_unwind(move || authorize(request).ok()) {
        Ok(Some(AuthorizationDecision::Accept(parameters))) => complete(parameters),
        Ok(Some(AuthorizationDecision::Reject)) | Ok(None) => Err(HandshakeDrop),
        Err(payload) => {
            if let Err(payload) = catch_unwind(AssertUnwindSafe(|| drop(payload))) {
                // Keep a payload destructor's panic contained without dropping another payload.
                core::mem::forget(payload);
            }
            Err(HandshakeDrop)
        }
    }
}
