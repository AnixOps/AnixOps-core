#![no_main]

#[path = "../../tests/support/index_entropy.rs"]
mod index_entropy;
use index_entropy::fixed_index;

use libfuzzer_sys::fuzz_target;
use mesh_native_core::admission::replay::{ReplayPeer, ResponderReplay};
use mesh_native_core::admission::{
    Action, Admission, AdmissionConfig, AdmissionTime, Authorize, CookieSecrets, Disposition,
    HandshakeMac, Known, Source, StageState,
};
use mesh_native_core::asymmetric::X25519Secret;
use mesh_native_core::data::{DataPayload, DataSession, Padding};
use mesh_native_core::fragment::{Fragment, Fragments, MessageKind, ReassemblyPool, Receive};
use mesh_native_core::handshake::{Initiation, Initiator, Response, Timestamp};
use mesh_native_core::session::{IndexReservation, IndexTable};
use mesh_native_core::{MonoMs, SecretBytes, WallTime};
use std::{num::NonZeroU32, time::Duration};

const NETWORK: [u8; 16] = [10; 16];
const SENDER: u32 = 11;
const RECEIVER: u32 = 12;

// Fixed synthetic keys keep the same input reproducible.
fn private_key(value: u8) -> X25519Secret {
    X25519Secret::from_bytes(&SecretBytes::from_ref(&[value; 32]))
}

fn certificate(selector: u16, input: &[u8]) -> Vec<u8> {
    let mut cert = vec![0; 204 + usize::from(selector) % 543];
    let len = cert.len().min(input.len());
    cert[..len].copy_from_slice(&input[..len]);
    cert
}

fn flip(message: &mut [u8], selector: u16, mask: u8) {
    let index = usize::from(selector) % message.len();
    message[index] ^= mask.max(1);
}

// Raw branches use the independent V4 vector's context so corpus entries can authenticate.
const VECTOR_SENDER: u32 = 0x1122_3344;
const VECTOR_RECEIVER: u32 = 0x5566_7788;
const V4_INITIATION_SEED: &[u8] = include_bytes!("../corpus/handshake/v4-message1");
const V4_RESPONSE_SEED: &[u8] = include_bytes!("../corpus/handshake/v4-message2");
const V4_WRONG_SE_SEED: &[u8] = include_bytes!("../corpus/handshake/v4-message2-wrong-se");

fn vector_bytes<const N: usize>(start: u8) -> [u8; N] {
    std::array::from_fn(|index| start + index as u8)
}

fn vector_secret(hex: &str) -> [u8; 32] {
    let hex = hex.trim();
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

fn receive(
    state: &mut StageState<'_>,
    network: &[u8; 16],
    local: &X25519Secret,
    peer: Option<ReplayPeer>,
    index: u32,
    input: &[u8],
) -> Option<Authorize> {
    let source = Source::Udp("192.0.2.1:10000".parse().unwrap());
    let carrier = source.carrier(1200);
    let now = state.at.monotonic_ms;
    let ingress = source.ingress_key(now, None)?;
    let key = HandshakeMac::new(network, &local.public_key());
    let mut pool = ReassemblyPool::new(AdmissionConfig::DESKTOP);
    for part in Fragments::new(MessageKind::Init, index, 0, input, carrier)? {
        let mut buffer = [0; 1200];
        let wire = part.write(&mut buffer, |bytes| key.mac1(bytes), |_| [0; 16])?;
        let fragment = Fragment::parse(wire, carrier)?;
        let result = if fragment.frag_idx() == 0 {
            let authenticated =
                fragment.authenticate(|f| key.verifies_mac1(f.mac1_input(), f.mac1()))?;
            pool.receive(
                ingress.clone(),
                authenticated,
                now,
                |_, source, first| match state.admission.inspect_first(
                    now,
                    source,
                    &|_| Known::Unknown,
                    first,
                    &mut |out| out.fill(0),
                ) {
                    Disposition::Proceed(slot) => Some(slot),
                    Disposition::Drop | Disposition::Cookie(_) => None,
                },
                |_, _| false,
            )
        } else {
            state
                .admission
                .receive_tail(&mut pool, now, &ingress, fragment)
        };
        if let Receive::Complete(message) = result {
            let Action::StageB(stage) = state.admission.stage_a(now, message.context, None) else {
                return None;
            };
            return stage
                .start(state)
                .ok()?
                .open(network, local, message.data)
                .ok()?
                .identify(state, peer)
                .ok()?
                .open()
                .ok()?
                .precheck(state);
        }
    }
    None
}

fn gate(network: &[u8; 16], local: &X25519Secret) -> Admission {
    Admission::new(
        AdmissionConfig::DESKTOP,
        vec![HandshakeMac::new(network, &local.public_key())],
        CookieSecrets::new(MonoMs(0), &mut |out| out.fill(1)),
    )
}

fn member(key: &X25519Secret) -> ReplayPeer {
    ReplayPeer {
        node_id: NonZeroU32::new(1).unwrap(),
        static_public: key.public_key(),
    }
}

fn reserve(index: u32) -> IndexReservation {
    IndexTable::default()
        .reserve(1, &mut fixed_index(index))
        .unwrap()
}

fn receive_raw(input: &[u8]) {
    let network = vector_bytes(0);
    let responder_static = X25519Secret::from_bytes(&SecretBytes::from_ref(&vector_bytes(96)));
    let initiator_static = X25519Secret::from_bytes(&SecretBytes::from_ref(&vector_bytes(64)));
    let wall = WallTime(Duration::from_secs(1_700_000_000));
    let mut admission = gate(&network, &responder_static);
    let mut replay = ResponderReplay::volatile(wall);
    let mut state = StageState {
        at: AdmissionTime {
            monotonic_ms: MonoMs(0),
            wall,
        },
        admission: &mut admission,
        replay: &mut replay,
        connection: None,
    };
    let result = receive(
        &mut state,
        &network,
        &responder_static,
        Some(member(&initiator_static)),
        VECTOR_SENDER,
        input,
    );
    // The first four seed bytes select the fuzz behavior and are outside the transcript.
    if input == &V4_INITIATION_SEED[4..] {
        assert!(result.is_some(), "V4 initiation must authenticate");
    }
    if let Some(responder) = result {
        let received = responder.initiation();
        assert_eq!(received.sender_index, VECTOR_SENDER);
        assert!(received.timestamp.nanoseconds < 1_000_000_000);
        assert!(MessageKind::Init.matches_certificate_len(input.len(), received.certificate.len()));
    }
}

fn finish_raw(input: &[u8]) {
    let network = vector_bytes(0);
    let initiator_static = X25519Secret::from_bytes(&SecretBytes::from_ref(&vector_bytes(64)));
    let responder_static = X25519Secret::from_bytes(&SecretBytes::from_ref(&vector_bytes(96)));
    let reservation = reserve(VECTOR_SENDER);
    let mut entropy = [
        vector_bytes(0),
        vector_secret(include_str!("../../tests/vectors/ml_kem_keygen_d.hex")),
        vector_secret(include_str!("../../tests/vectors/ml_kem_keygen_z.hex")),
    ]
    .into_iter();
    let (_, mut initiator) = Initiator::start(
        &network,
        &initiator_static,
        &responder_static.public_key(),
        &reservation,
        &mut |out| out.copy_from_slice(&entropy.next().unwrap()),
        Initiation {
            sender_index: VECTOR_SENDER,
            timestamp: Timestamp {
                seconds: 1_700_000_000,
                nanoseconds: 123_456_789,
            },
            graph_version: 21,
            certificate: &vector_bytes::<204>(0),
        },
    )
    .unwrap();
    let result = initiator.finish(VECTOR_RECEIVER, VECTOR_SENDER, input);
    if input == &V4_RESPONSE_SEED[4..] {
        assert!(result.is_ok(), "V4 response must authenticate");
    }
    if input == &V4_WRONG_SE_SEED[4..] {
        assert!(result.is_err(), "V4 response with the wrong se must fail");
    }
    if let Ok(completed) = result {
        let received = completed.response();
        assert_eq!(received.sender_index, VECTOR_RECEIVER);
        assert_eq!(received.receiver_index, VECTOR_SENDER);
        assert!(
            MessageKind::Response.matches_certificate_len(input.len(), received.certificate.len())
        );
    }
}

fn exercise(mode: u8, selector: u16, mask: u8, input: &[u8]) {
    let initiator_static = private_key(1);
    let responder_static = private_key(2);

    let cert = certificate(selector, input);
    let timestamp = Timestamp {
        seconds: u64::from(selector),
        nanoseconds: u32::from(mask),
    };
    let graph_version = u64::from(selector);
    let reservation = reserve(SENDER);
    let mut entropy = (3..=5).into_iter();
    let (mut initiation, initiator) = Initiator::start(
        &NETWORK,
        &initiator_static,
        &responder_static.public_key(),
        &reservation,
        &mut |out| out.fill(entropy.next().unwrap()),
        Initiation {
            sender_index: SENDER,
            timestamp,
            graph_version,
            certificate: &cert,
        },
    )
    .unwrap();

    if mode == 1 {
        flip(&mut initiation, selector, mask);
    }
    let expected_sender = if mode == 3 { SENDER + 1 } else { SENDER };
    let wall = WallTime(Duration::new(timestamp.seconds, timestamp.nanoseconds));
    let mut admission = gate(&NETWORK, &responder_static);
    let mut replay = ResponderReplay::volatile(wall);
    let mut state = StageState {
        at: AdmissionTime {
            monotonic_ms: MonoMs(0),
            wall,
        },
        admission: &mut admission,
        replay: &mut replay,
        connection: None,
    };
    let peer = (mode != 4).then(|| member(&initiator_static));
    let responder = receive(
        &mut state,
        &NETWORK,
        &responder_static,
        peer,
        expected_sender,
        &initiation,
    );
    if matches!(mode, 1 | 3 | 4) {
        assert!(responder.is_none());
        return;
    }
    let responder = responder.unwrap();
    let received = responder.initiation();
    assert_eq!(received.sender_index, SENDER);
    assert_eq!(received.timestamp, timestamp);
    assert_eq!(received.graph_version, graph_version);
    assert!(received.certificate == cert.as_slice());
    let (finish, ()) = responder.admit(&mut state, Some(())).unwrap();
    let reservation = reserve(RECEIVER);
    let mut entropy = (6..=7).into_iter();
    let reply = finish
        .complete(
            &reservation,
            &mut |out| out.fill(entropy.next().unwrap()),
            Response {
                sender_index: RECEIVER,
                receiver_index: SENDER,
                graph_version,
                certificate: &cert,
            },
        )
        .unwrap();
    let (response, responder) = reply.release(&mut state).unwrap();
    exchange_response(
        mode,
        selector,
        mask,
        response,
        responder,
        initiator,
        &cert,
        &responder_static,
    );
}

fn exchange_response(
    mode: u8,
    selector: u16,
    mask: u8,
    response: Vec<u8>,
    mut responder: DataSession,
    mut initiator: Initiator<'_>,
    cert: &[u8],
    responder_static: &X25519Secret,
) {
    if mode == 2 {
        let mut corrupted = response.clone();
        flip(&mut corrupted, selector, mask);
        assert!(initiator.finish(RECEIVER, SENDER, &corrupted).is_err());
    }
    if mode == 5 {
        assert!(initiator.finish(RECEIVER + 1, SENDER, &response).is_err());
    }
    let completed = initiator.finish(RECEIVER, SENDER, &response).unwrap();
    assert_eq!(completed.peer_static(), &responder_static.public_key());
    let received = completed.response();
    assert_eq!(received.sender_index, RECEIVER);
    assert_eq!(received.receiver_index, SENDER);
    assert_eq!(received.graph_version, u64::from(selector));
    assert!(received.certificate == cert);

    let mut initiator = completed.into_data_session();
    assert!(responder
        .send(DataPayload::Keepalive, Padding::None, 1200)
        .is_none());
    let packet = initiator
        .send(DataPayload::Keepalive, Padding::None, 1200)
        .unwrap();
    assert!(responder.receive(&packet, 1200).is_some());
    let reply = responder
        .send(DataPayload::Keepalive, Padding::None, 1200)
        .unwrap();
    assert!(initiator.receive(&reply, 1200).is_some());
}

fuzz_target!(|input: &[u8]| {
    let Some((&[mode, lo, hi, mask], input)) = input.split_first_chunk::<4>() else {
        return;
    };
    match mode % 8 {
        6 => receive_raw(input),
        7 => finish_raw(input),
        mode => exercise(mode, u16::from_le_bytes([lo, hi]), mask, input),
    }
});
