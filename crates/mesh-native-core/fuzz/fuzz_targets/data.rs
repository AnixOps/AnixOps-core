//! Exercise data ingress and compare replay decisions with a set of accepted counters.

#![no_main]

use std::{collections::BTreeSet, num::NonZeroU32};

use libfuzzer_sys::fuzz_target;
use mesh_native_core::{
    data::{DataHeader, DataPayload, DataRole, DataSession},
    handshake::SessionKeys,
    symmetric::chachapoly_seal,
    SecretBytes,
};

// Public V10 fixture values, used only for synthetic data and corpus replay.
const RECEIVER_INDEX: u32 = 0x11223344;
const FIRST_FORBIDDEN: u64 = u64::MAX - 8192;
const WINDOW: u64 = 4096;

#[derive(Default)]
struct ReplayModel {
    seen: BTreeSet<u64>,
}

impl ReplayModel {
    fn newest(&self) -> u64 {
        self.seen.last().copied().unwrap_or(0)
    }

    fn accept(&mut self, counter: u64) -> Option<bool> {
        let newest = self.seen.is_empty() || counter > self.newest();
        let oldest = self.newest().saturating_sub(WINDOW - 1);
        if counter >= FIRST_FORBIDDEN || counter < oldest || !self.seen.insert(counter) {
            return None;
        }
        let oldest = self.newest().saturating_sub(WINDOW - 1);
        self.seen = self.seen.split_off(&oldest);
        Some(newest)
    }
}

fn responder() -> DataSession {
    DataSession::new(
        SessionKeys {
            initiator_to_responder: fixture_key(),
            responder_to_initiator: SecretBytes::from_ref(&[0x43; 32]),
        },
        DataRole::Responder,
        NonZeroU32::new(RECEIVER_INDEX).unwrap(),
        NonZeroU32::MIN,
    )
}

fn fixture_key() -> SecretBytes {
    SecretBytes::from_ref(&std::array::from_fn(|index| 0x20 + index as u8))
}

fn seal(key: &SecretBytes, counter: u64, body: &[u8]) -> Vec<u8> {
    let mut aad = [0; 16];
    aad[0] = 4;
    aad[4..8].copy_from_slice(&RECEIVER_INDEX.to_le_bytes());
    aad[8..16].copy_from_slice(&counter.to_le_bytes());
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());

    let mut ciphertext = body.to_vec();
    let tag = chachapoly_seal(key.as_array(), &nonce, &aad, &mut ciphertext).unwrap();
    [aad.as_slice(), &ciphertext, &tag].concat()
}

fn choose_counter(mode: u8, value: u64, max: u64) -> u64 {
    match mode % 10 {
        0 => value,
        1 => max,
        2 => max.saturating_add(1 + value % 64),
        3 => max.saturating_sub(1 + value % 64),
        4 => max.saturating_add(4095 + value % 3),
        5 => max.saturating_sub(4095 + value % 3),
        6 => FIRST_FORBIDDEN - 1,
        7 => FIRST_FORBIDDEN,
        8 => u64::MAX,
        _ => value % 8192,
    }
}

fn check_datagrams(input: &[u8]) {
    let mut session = responder();
    let mut model = ReplayModel::default();
    let key = fixture_key();

    // Each operation selects an absolute or window-relative counter, plus two
    // payload bytes. The same synthetic session processes the whole sequence.
    for record in input.chunks_exact(12).take(256) {
        let value = u64::from_le_bytes(record[2..10].try_into().unwrap());
        let counter = choose_counter(record[1], value, model.newest());
        let body = &record[10..12];
        let plaintext = match record[0] % 5 {
            0 => Vec::new(),
            1 => vec![0, 2, 0, body[0], body[1], 0],
            2 => vec![1, 2, 0, body[0], body[1]],
            3 => vec![2, 3, 0, record[0], body[0], body[1]],
            _ => vec![0, 2, 0, body[0], body[1], 1],
        };
        let packet = seal(&key, counter, &plaintext);

        // A failed tag or carrier budget check may not change replay state.
        let mut invalid_tag = packet.clone();
        *invalid_tag.last_mut().unwrap() ^= 1;
        assert!(session.receive(&invalid_tag, packet.len()).is_none());
        assert!(session.receive(&packet, packet.len() - 1).is_none());

        // An authenticated packet consumes its counter before payload decoding
        // (§4.4). Nonzero padding then prevents delivery (§4.3).
        let newest = model.accept(counter);
        let received = session.receive(&packet, packet.len());
        assert_eq!(received.is_some(), newest.is_some() && record[0] % 5 != 4);
        if let Some(received) = received {
            assert_eq!(received.counter, counter);
            assert_eq!(Some(received.newest), newest);
            let expected = match record[0] % 5 {
                0 => DataPayload::Keepalive,
                1 => DataPayload::Ip(body),
                2 => DataPayload::Forward(body),
                _ => DataPayload::Control(&plaintext[3..]),
            };
            assert!(received.payload() == expected);
        }
    }
}

fuzz_target!(|input: &[u8]| {
    // Keep raw ingress separate so arbitrary packets cannot seed the reference model.
    let raw = input;
    let mut session = responder();
    let header = DataHeader::parse(raw);
    if let Some(received) = session.receive(raw, 4096) {
        let header = header.expect("accepted datagram must have a valid header");
        assert_eq!(header.receiver_index.get(), RECEIVER_INDEX);
        assert_eq!(header.counter, received.counter);
        assert!(received.counter < FIRST_FORBIDDEN);
        assert!(received.newest);
        assert!(session.receive(raw, 4096).is_none());
    }
    check_datagrams(input);
});
