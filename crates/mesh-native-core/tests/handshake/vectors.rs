#[path = "../support/index_entropy.rs"]
mod index_entropy;
use index_entropy::fixed_index;

use super::*;
use crate::session::IndexTable;

const V4: &str = include_str!("../vectors/v4_handshake.hex");

fn hex(input: &str) -> Vec<u8> {
    let (pairs, remainder) = input.trim().as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn field(name: &str) -> Vec<u8> {
    let value = V4
        .lines()
        .filter_map(|line| line.split_once('='))
        .find_map(|(key, value)| (key == name).then_some(value))
        .unwrap_or_else(|| panic!("missing V4 field {name}"));
    hex(value)
}

fn private_key(name: &str) -> X25519Secret {
    X25519Secret::from_bytes(&SecretBytes::from_ref(&field(name).try_into().unwrap()))
}

struct Vector {
    network_id: [u8; 16],
    initiator_static: X25519Secret,
    responder_static: X25519Secret,
    payload1: Vec<u8>,
    payload2: Vec<u8>,
    initiator_index: IndexReservation,
    responder_index: IndexReservation,
}

impl Vector {
    fn new() -> Self {
        let payload1 = field("payload1");
        let payload2 = field("payload2");
        let mut indices = IndexTable::default();
        let initiator_index = indices
            .reserve(
                1,
                &mut fixed_index(u32::from_le_bytes(payload1[2..6].try_into().unwrap())),
            )
            .unwrap();
        let responder_index = indices
            .reserve(
                2,
                &mut fixed_index(u32::from_le_bytes(payload2[2..6].try_into().unwrap())),
            )
            .unwrap();
        Self {
            network_id: field("network_id").try_into().unwrap(),
            initiator_static: private_key("si_private"),
            responder_static: private_key("sr_private"),
            payload1,
            payload2,
            initiator_index,
            responder_index,
        }
    }

    fn initiation(&self) -> Initiation<'_> {
        Initiation {
            sender_index: u32::from_le_bytes(self.payload1[2..6].try_into().unwrap()),
            timestamp: Timestamp {
                seconds: u64::from_be_bytes(self.payload1[6..14].try_into().unwrap()),
                nanoseconds: u32::from_be_bytes(self.payload1[14..18].try_into().unwrap()),
            },
            graph_version: u64::from_le_bytes(self.payload1[18..26].try_into().unwrap()),
            certificate: &self.payload1[30..],
        }
    }

    fn response(&self) -> Response<'_> {
        Response {
            sender_index: u32::from_le_bytes(self.payload2[2..6].try_into().unwrap()),
            receiver_index: u32::from_le_bytes(self.payload2[6..10].try_into().unwrap()),
            graph_version: u64::from_le_bytes(self.payload2[10..18].try_into().unwrap()),
            certificate: &self.payload2[22..],
        }
    }

    fn start(&self) -> (Vec<u8>, Initiator<'_>) {
        self.start_with(&self.initiator_index)
    }

    fn start_with(&self, reservation: &IndexReservation) -> (Vec<u8>, Initiator<'_>) {
        let mut inputs = [
            field("ei_private"),
            hex(include_str!("../vectors/ml_kem_keygen_d.hex")),
            hex(include_str!("../vectors/ml_kem_keygen_z.hex")),
        ]
        .into_iter();
        Initiator::start(
            &self.network_id,
            &self.initiator_static,
            &self.responder_static.public_key(),
            reservation,
            &mut |out| out.copy_from_slice(&inputs.next().unwrap()),
            self.initiation(),
        )
        .unwrap()
    }

    fn pending<'key, 'message>(
        &'key self,
        message: &'message [u8],
    ) -> Result<PendingAdmission<'key, 'message>, HandshakeError> {
        Responder::receive(
            &self.network_id,
            &self.responder_static,
            self.initiation().sender_index,
            message,
        )
    }

    fn receive(&self, message: &[u8]) -> Result<Responder, HandshakeError> {
        self.pending(message)?.open_payload()
    }

    fn reply(&self, responder: Responder) -> (Vec<u8>, CompletedResponder) {
        let mut inputs = [
            field("er_private"),
            hex(include_str!("../vectors/ml_kem_encap_m.hex")),
        ]
        .into_iter();
        responder
            .respond(
                &self.responder_index,
                &mut |out| out.copy_from_slice(&inputs.next().unwrap()),
                self.response(),
            )
            .unwrap()
    }

    fn finish(
        &self,
        initiator: &mut Initiator<'_>,
        message: &[u8],
    ) -> Result<CompletedInitiator, HandshakeError> {
        let response = self.response();
        initiator.finish(response.sender_index, response.receiver_index, message)
    }
}

fn check_trace(trace: &HandshakeTrace) {
    let ck_names = ["ck_initial", "ck_es", "ck_ss", "ck_ee", "ck_ekem1", "ck_se"];
    let dh_names = ["es", "ss", "ee", "se"];
    assert_eq!(trace.chaining_keys.len(), ck_names.len());
    assert_eq!(trace.dh_outputs.len(), dh_names.len());
    for (ck, name) in trace.chaining_keys.iter().zip(ck_names) {
        assert_eq!(ck.as_ref(), field(name), "{name}");
    }
    for (dh, name) in trace.dh_outputs.iter().zip(dh_names) {
        assert_eq!(dh.as_ref(), field(name), "{name}");
    }
    assert_eq!(trace.handshake_hash.as_ref(), field("handshake_hash"));
}

fn check_keys(keys: &SessionKeys) {
    assert_eq!(keys.initiator_to_responder.as_ref(), field("split_i_to_r"));
    assert_eq!(keys.responder_to_initiator.as_ref(), field("split_r_to_i"));
}

#[test]
fn v4_matches_full_handshake_in_both_roles() {
    let vector = Vector::new();
    assert_eq!(prologue(&vector.network_id).as_slice(), field("prologue"));
    let (message1, mut initiator) = vector.start();
    assert_eq!(message1, field("message1"));
    let responder = vector.receive(&message1).unwrap();
    assert_eq!(
        responder.peer_static(),
        &vector.initiator_static.public_key()
    );
    let expected_initiation = vector.initiation();
    let received_initiation = responder.initiation();
    assert_eq!(
        received_initiation.sender_index,
        expected_initiation.sender_index
    );
    assert_eq!(
        received_initiation.timestamp.seconds,
        expected_initiation.timestamp.seconds
    );
    assert_eq!(
        received_initiation.timestamp.nanoseconds,
        expected_initiation.timestamp.nanoseconds
    );
    assert_eq!(
        received_initiation.graph_version,
        expected_initiation.graph_version
    );
    assert_eq!(
        received_initiation.certificate,
        expected_initiation.certificate
    );

    let (message2, responder) = vector.reply(responder);
    assert_eq!(message2, field("message2"));
    let initiator = vector.finish(&mut initiator, &message2).unwrap();
    assert_eq!(
        initiator.peer_static(),
        &vector.responder_static.public_key()
    );
    let expected_response = vector.response();
    let received_response = initiator.response();
    assert_eq!(
        received_response.sender_index,
        expected_response.sender_index
    );
    assert_eq!(
        received_response.receiver_index,
        expected_response.receiver_index
    );
    assert_eq!(
        received_response.graph_version,
        expected_response.graph_version
    );
    assert_eq!(received_response.certificate, expected_response.certificate);

    check_trace(&initiator.split.trace);
    check_trace(&responder.split.trace);
    let initiator_keys = initiator.into_keys();
    let responder_keys = responder.into_keys();
    check_keys(&initiator_keys);
    check_keys(&responder_keys);
}

#[test]
fn maximum_size_exchange_preserves_both_certificates() {
    let mut vector = Vector::new();
    vector.payload1.resize(30 + 746, 0xa5);
    vector.payload2.resize(22 + 746, 0x5a);
    vector.network_id.reverse();
    let (request, mut initiator) = vector.start();
    assert_eq!(request.len(), 2072);
    let responder = vector.receive(&request).unwrap();
    assert_eq!(responder.initiation().certificate, &vector.payload1[30..]);
    let (reply, responder) = vector.reply(responder);
    assert_eq!(reply.len(), 1920);
    let initiator = vector.finish(&mut initiator, &reply).unwrap();
    assert_eq!(initiator.response().certificate, &vector.payload2[22..]);
    let left = initiator.into_keys();
    let right = responder.into_keys();
    assert_eq!(
        left.initiator_to_responder.as_ref(),
        right.initiator_to_responder.as_ref()
    );
    assert_eq!(
        left.responder_to_initiator.as_ref(),
        right.responder_to_initiator.as_ref()
    );
}

#[test]
fn v4_bad_response_does_not_consume_pending_attempt() {
    let vector = Vector::new();
    let (_, mut initiator) = vector.start();
    let wrong_se_message = field("message2_wrong_se");
    assert_eq!(wrong_se_message[..1136], field("message2")[..1136]);
    assert_eq!(
        vector
            .responder_static
            .diffie_hellman(&private_key("ei_private").public_key())
            .unwrap()
            .as_ref(),
        field("es")
    );
    assert_ne!(field("es"), field("se"));
    let rejection = vector.finish(&mut initiator, &wrong_se_message);
    let Err(rejection) = rejection else {
        panic!("response using es for se should fail authentication");
    };
    assert_eq!(rejection, HandshakeError(Reason::Authentication));
    assert_eq!(rejection.counter_label(), "authentication");
    assert_eq!(rejection.to_string(), "invalid Noise IKhfs handshake");

    let message2 = field("message2");
    let completed = vector.finish(&mut initiator, &message2).unwrap();
    check_keys(&completed.into_keys());
    assert!(matches!(
        vector.finish(&mut initiator, &message2),
        Err(HandshakeError(Reason::AlreadyCompleted))
    ));
}

#[test]
fn pending_then_completed_handshake_keeps_index_reserved() {
    let vector = Vector::new();
    let local_index = vector.initiation().sender_index;
    let mut indices = IndexTable::default();
    let reservation = indices.reserve(1, &mut fixed_index(local_index)).unwrap();
    let (_, mut initiator) = vector.start_with(&reservation);
    drop(reservation);
    assert!(indices.reserve(1, &mut fixed_index(local_index)).is_none());

    let completed = vector.finish(&mut initiator, &field("message2")).unwrap();
    drop(initiator);
    assert!(indices.reserve(1, &mut fixed_index(local_index)).is_none());

    let codec = completed.into_data_session();
    assert!(indices.reserve(1, &mut fixed_index(local_index)).is_none());
    drop(codec);
    assert!(indices.reserve(1, &mut fixed_index(local_index)).is_some());
}

#[test]
fn rejects_tampering_in_every_wire_region() {
    let vector = Vector::new();
    let message1 = field("message1");
    let payload1 = 1280;
    let offsets1 = [0, 31, 32, 1231, 1232, 1279, message1.len() - 1]
        .into_iter()
        .chain([0, 2, 6, 18, 26, 28, 30].map(|field| payload1 + field));
    for offset in offsets1 {
        let mut tampered = message1.clone();
        tampered[offset] ^= 1;
        let pending = vector.pending(&tampered);
        if offset < payload1 {
            assert!(pending.is_err(), "message 1 byte {offset}");
        } else {
            assert!(
                pending.unwrap().open_payload().is_err(),
                "message 1 byte {offset}"
            );
        }
    }

    let message2 = field("message2");
    let payload2 = 1136;
    let offsets2 = [0, 31, 32, 1135, message2.len() - 1]
        .into_iter()
        .chain([0, 2, 6, 10, 18, 20, 22].map(|field| payload2 + field));
    for offset in offsets2 {
        let (_, mut initiator) = vector.start();
        let mut tampered = message2.clone();
        tampered[offset] ^= 1;
        assert!(
            vector.finish(&mut initiator, &tampered).is_err(),
            "message 2 byte {offset}"
        );
    }
}

#[test]
fn rejects_wrong_responder_static_key_and_network() {
    let vector = Vector::new();
    let message1 = field("message1");
    assert!(Responder::receive(
        &vector.network_id,
        &vector.initiator_static,
        vector.initiation().sender_index,
        &message1,
    )
    .is_err());

    let mut wrong_network = vector.network_id;
    wrong_network[0] ^= 1;
    assert!(Responder::receive(
        &wrong_network,
        &vector.responder_static,
        vector.initiation().sender_index,
        &message1,
    )
    .is_err());
}

#[test]
fn rejects_mismatched_outer_indexes() {
    let vector = Vector::new();
    let message1 = field("message1");
    let pending = Responder::receive(
        &vector.network_id,
        &vector.responder_static,
        vector.initiation().sender_index ^ 1,
        &message1,
    )
    .unwrap();
    assert!(pending.open_payload().is_err());

    let message2 = field("message2");
    let response = vector.response();
    let (_, mut initiator) = vector.start();
    assert!(initiator
        .finish(
            response.sender_index ^ 1,
            response.receiver_index,
            &message2
        )
        .is_err());
    let (_, mut initiator) = vector.start();
    assert!(initiator
        .finish(
            response.sender_index,
            response.receiver_index ^ 1,
            &message2
        )
        .is_err());
}

#[test]
fn rejected_admission_computes_es_only() {
    let vector = Vector::new();
    let message1 = field("message1");
    let pending = vector.pending(&message1).unwrap();
    let expected_peer = vector.initiator_static.public_key();
    assert_eq!(pending.peer_static(), &expected_peer);
    assert_eq!(vector.responder_static.dh_calls(), 1);
    assert_eq!(pending.noise.dh_outputs[0].as_ref(), field("es"));

    drop(pending);
    assert_eq!(vector.responder_static.dh_calls(), 1);
}

#[test]
fn rejects_truncated_and_extended_wire_messages() {
    let vector = Vector::new();
    let mut message1 = field("message1");
    assert!(vector.receive(&message1[..message1.len() - 1]).is_err());
    message1.push(0);
    assert!(vector.receive(&message1).is_err());

    let mut message2 = field("message2");
    let (_, mut initiator) = vector.start();
    assert!(vector
        .finish(&mut initiator, &message2[..message2.len() - 1])
        .is_err());
    message2.push(0);
    let (_, mut initiator) = vector.start();
    assert!(vector.finish(&mut initiator, &message2).is_err());
}

fn reseal_payload(
    wire_prefix: &[u8],
    payload: &[u8],
    aad: &[u8; 32],
    pre_payload_ck: &str,
    final_dh: &str,
) -> Vec<u8> {
    use crate::symmetric::{chachapoly_seal, noise_hkdf, noise_nonce};

    let ck = SecretBytes::from_ref(&field(pre_payload_ck).try_into().unwrap());
    let (_, key) = noise_hkdf(ck.as_array(), &field(final_dh));
    let mut ciphertext = payload.to_vec();
    let tag = chachapoly_seal(key.as_array(), &noise_nonce(0), aad, &mut ciphertext).unwrap();
    [wire_prefix, &ciphertext, &tag].concat()
}

#[test]
fn rejects_authenticated_malformed_payloads() {
    use crate::symmetric::blake2s_hash;

    let vector = Vector::new();
    let message1 = field("message1");
    let message2 = field("message2");
    let mut hash = SecretBytes::from_ref(&field("ck_initial").try_into().unwrap());
    for segment in [
        field("prologue").as_slice(),
        vector.responder_static.public_key().as_slice(),
        &message1[..32],
        &message1[32..1232],
        &message1[1232..1280],
    ] {
        hash = blake2s_hash(&[hash.as_ref(), segment]);
    }

    // Reproducing the unmodified message verifies the key and AAD.
    assert_eq!(
        reseal_payload(
            &message1[..1280],
            &vector.payload1,
            hash.as_array(),
            "ck_es",
            "ss"
        ),
        message1
    );
    for (offset, mask, field_name) in [
        (1, 1, "suite"),
        (14, 0x80, "nanoseconds"),
        (27, 1, "flags"),
        (29, 1, "cert_len"),
    ] {
        let mut payload = vector.payload1.clone();
        payload[offset] ^= mask;
        let message = reseal_payload(&message1[..1280], &payload, hash.as_array(), "ck_es", "ss");
        let before = vector.responder_static.dh_calls();
        let pending = vector.pending(&message).unwrap();
        assert_eq!(vector.responder_static.dh_calls(), before + 1);
        assert!(pending.open_payload().is_err(), "message 1 {field_name}");
        assert_eq!(vector.responder_static.dh_calls(), before + 2);
    }

    for segment in [&message1[1280..], &message2[..32], &message2[32..1136]] {
        hash = blake2s_hash(&[hash.as_ref(), segment]);
    }
    assert_eq!(
        reseal_payload(
            &message2[..1136],
            &vector.payload2,
            hash.as_array(),
            "ck_ekem1",
            "se",
        ),
        message2
    );
    for (offset, field_name) in [
        (1, "suite"),
        (5, "sender"),
        (9, "receiver"),
        (19, "flags"),
        (21, "cert_len"),
    ] {
        let mut payload = vector.payload2.clone();
        payload[offset] ^= 1;
        let message = reseal_payload(
            &message2[..1136],
            &payload,
            hash.as_array(),
            "ck_ekem1",
            "se",
        );
        let (_, mut initiator) = vector.start();
        assert!(
            vector.finish(&mut initiator, &message).is_err(),
            "message 2 {field_name}"
        );
    }
}
