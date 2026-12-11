#![no_main]

use libfuzzer_sys::fuzz_target;
use mesh_native_core::asymmetric::X25519Secret;
use mesh_native_core::fragment::MessageKind;
use mesh_native_core::handshake::{Initiation, Initiator, Responder, Response, Timestamp};
use mesh_native_core::SecretBytes;

const NETWORK: [u8; 16] = [10; 16];
const SENDER: u32 = 11;
const RECEIVER: u32 = 12;

// Fixed synthetic keys keep the same input reproducible.
fn private_key(value: u8) -> X25519Secret {
    X25519Secret::from_bytes(&SecretBytes::new([value; 32]))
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

fn vector_secret(hex: &str) -> SecretBytes {
    let hex = hex.trim();
    SecretBytes::new(std::array::from_fn(|i| {
        u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()
    }))
}

fn receive_raw(input: &[u8]) {
    let network = vector_bytes(0);
    let responder_static = X25519Secret::from_bytes(&SecretBytes::new(vector_bytes(96)));
    let result = Responder::receive(&network, &responder_static, VECTOR_SENDER, input)
        .and_then(|pending| pending.admit(|_| true));
    // The first four seed bytes select the fuzz behavior and are outside the transcript.
    if input == &V4_INITIATION_SEED[4..] {
        assert!(result.is_ok(), "V4 initiation must authenticate");
    }
    if let Ok(responder) = result {
        let received = responder.initiation();
        assert_eq!(received.sender_index, VECTOR_SENDER);
        assert!(received.timestamp.nanoseconds < 1_000_000_000);
        assert!(MessageKind::Init.matches_certificate_len(input.len(), received.certificate.len()));
    }
}

fn finish_raw(input: &[u8]) {
    let network = vector_bytes(0);
    let initiator_static = X25519Secret::from_bytes(&SecretBytes::new(vector_bytes(64)));
    let responder_static = X25519Secret::from_bytes(&SecretBytes::new(vector_bytes(96)));
    let (_, initiator) = Initiator::start(
        &network,
        &initiator_static,
        &responder_static.public_key(),
        X25519Secret::from_bytes(&SecretBytes::new(vector_bytes(0))),
        vector_secret(include_str!("../../tests/vectors/ml_kem_keygen_d.hex")),
        vector_secret(include_str!("../../tests/vectors/ml_kem_keygen_z.hex")),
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
    let (mut initiation, initiator) = Initiator::start(
        &NETWORK,
        &initiator_static,
        &responder_static.public_key(),
        private_key(3),
        SecretBytes::new([4; 32]),
        SecretBytes::new([5; 32]),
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
    let responder = Responder::receive(&NETWORK, &responder_static, expected_sender, &initiation)
        .and_then(|pending| {
            pending.admit(|static_key| mode != 4 && static_key == &initiator_static.public_key())
        });
    if matches!(mode, 1 | 3 | 4) {
        assert!(responder.is_err());
        return;
    }
    let responder = responder.unwrap();
    let received = responder.initiation();
    assert_eq!(received.sender_index, SENDER);
    assert_eq!(received.timestamp, timestamp);
    assert_eq!(received.graph_version, graph_version);
    assert!(received.certificate == cert.as_slice());
    exchange_response(
        mode,
        selector,
        mask,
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
    responder: Responder,
    initiator: Initiator<'_>,
    cert: &[u8],
    responder_static: &X25519Secret,
) {
    let graph_version = u64::from(selector);
    let (mut response, completed_responder) = responder
        .respond(
            private_key(6),
            SecretBytes::new([7; 32]),
            Response {
                sender_index: RECEIVER,
                receiver_index: SENDER,
                graph_version,
                certificate: cert,
            },
        )
        .unwrap();
    if mode == 2 {
        flip(&mut response, selector, mask);
    }
    let expected_sender = if mode == 5 { RECEIVER + 1 } else { RECEIVER };
    let completed = initiator.finish(expected_sender, SENDER, &response);
    if matches!(mode, 2 | 5) {
        assert!(completed.is_err());
        return;
    }
    let completed = completed.unwrap();
    assert_eq!(completed.peer_static(), &responder_static.public_key());
    let received = completed.response();
    assert_eq!(received.sender_index, RECEIVER);
    assert_eq!(received.receiver_index, SENDER);
    assert_eq!(received.graph_version, graph_version);
    assert!(received.certificate == cert);
    let left = completed.into_keys();
    let right = completed_responder.into_keys();
    assert!(left.initiator_to_responder.as_ref() == right.initiator_to_responder.as_ref());
    assert!(left.responder_to_initiator.as_ref() == right.responder_to_initiator.as_ref());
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
