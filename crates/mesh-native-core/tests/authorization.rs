use core::num::NonZeroU32;
use mesh_native_core::authorization::{
    authorize_peer, AuthorizationDecision, HandshakeDrop, PeerAuthorization, PeerIdentity,
};

const NETWORK_ID: [u8; 16] = [0x11; 16];
const STATIC_PUBLIC: [u8; 32] = [0x22; 32];
const CERTIFICATE: [u8; 204] = [0x33; 204];

fn request(identity: PeerIdentity) -> PeerAuthorization<'static> {
    PeerAuthorization {
        network_id: &NETWORK_ID,
        static_public: &STATIC_PUBLIC,
        identity,
        certificate: &CERTIFICATE,
    }
}

fn identities() -> [PeerIdentity; 2] {
    [
        PeerIdentity::Initiator {
            node_id: NonZeroU32::new(2).unwrap(),
        },
        PeerIdentity::Responder {
            node_id: NonZeroU32::new(3).unwrap(),
        },
    ]
}

#[test]
fn both_roles_receive_noise_identity_and_pass_effective_parameters_to_completion() {
    for identity in identities() {
        let parameters = String::from("effective authorization");
        let mut completed = false;
        let result = authorize_peer(
            request(identity),
            |request| {
                assert_eq!(request.network_id, &NETWORK_ID);
                assert_eq!(request.static_public, &STATIC_PUBLIC);
                assert_eq!(request.identity, identity);
                assert_eq!(request.certificate, &CERTIFICATE);
                Ok::<_, ()>(AuthorizationDecision::Accept(parameters))
            },
            |parameters| {
                completed = true;
                Ok(parameters)
            },
        );
        assert!(completed);
        assert_eq!(result.as_deref(), Ok("effective authorization"));
    }
}

#[test]
fn rejection_and_callback_errors_cannot_complete_a_handshake() {
    for identity in identities() {
        for decision in [Ok(AuthorizationDecision::Reject), Err("private failure")] {
            let result = authorize_peer(request(identity), |_| decision, cannot_complete);
            assert_eq!(result, Err(HandshakeDrop));
        }
    }
}

fn cannot_complete(_: ()) -> Result<(), HandshakeDrop> {
    panic!("a rejected handshake reached completion");
}

#[cfg(panic = "unwind")]
#[test]
fn unwinding_callbacks_cannot_complete_a_handshake() {
    for identity in identities() {
        let result = authorize_peer(
            request(identity),
            |_| -> Result<AuthorizationDecision<()>, ()> { panic!("private panic message") },
            cannot_complete,
        );
        assert_eq!(result, Err(HandshakeDrop));
    }
}

#[cfg(panic = "unwind")]
#[test]
fn panic_payload_drop_cannot_unwind_the_handshake() {
    struct PanicOnDrop;

    impl Drop for PanicOnDrop {
        fn drop(&mut self) {
            panic!("private payload cleanup failure");
        }
    }

    let result = authorize_peer(
        request(identities()[0]),
        |_| -> Result<AuthorizationDecision<()>, ()> { std::panic::panic_any(PanicOnDrop) },
        cannot_complete,
    );
    assert_eq!(result, Err(HandshakeDrop));
}
