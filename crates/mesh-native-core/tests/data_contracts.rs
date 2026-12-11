use std::num::NonZeroU32;

use mesh_native_core::{
    data::{
        inner_ip_mtu, udp_datagram_mtu, DataHeader, DataPath, DataPayload, DataRole, DataSession,
        EndpointTracker, IpFamily, IpSendError, PacketType, Padding, DEFAULT_VIRTUAL_MTU,
    },
    handshake::SessionKeys,
    MonoMs, SecretBytes,
};

const MTU: usize = 1452;

fn session(role: DataRole, key: [u8; 32]) -> DataSession {
    let keys = SessionKeys {
        initiator_to_responder: SecretBytes::from_ref(&key),
        responder_to_initiator: SecretBytes::from_ref(&[0x80; 32]),
    };
    let initiator_index = NonZeroU32::new(0x55667788).unwrap();
    let responder_index = NonZeroU32::new(0x11223344).unwrap();
    let (local, remote) = match role {
        DataRole::Initiator => (initiator_index, responder_index),
        DataRole::Responder => (responder_index, initiator_index),
    };
    DataSession::new(keys, role, local, remote)
}

fn unhex(value: &str) -> Vec<u8> {
    assert_eq!(value.len() % 2, 0);
    (0..value.len())
        .step_by(2)
        .map(|start| u8::from_str_radix(&value[start..start + 2], 16).unwrap())
        .collect()
}

fn v9(field: &str) -> Vec<u8> {
    let value = include_str!("vectors/v9_datagrams.hex")
        .lines()
        .filter_map(|line| line.split_once('='))
        .find_map(|(key, value)| (key == field).then_some(value))
        .unwrap();
    unhex(value)
}

#[test]
fn v9_data_datagrams_match_independent_ciphertexts() {
    let key = v9("key").try_into().unwrap();
    let mut tx = session(DataRole::Initiator, key);
    let mut rx = session(DataRole::Responder, key);

    assert_eq!(u16::from_le_bytes(v9("mtu").try_into().unwrap()), 1452);
    assert_eq!(u16::from_le_bytes(v9("path_mtu").try_into().unwrap()), 1500);
    assert_eq!(v9("ip_version"), [6]);

    let mut ip =
        unhex("6000000005613b40fd000000000000000000000000000001fd000000000000000000000000000002");
    ip.extend((0..1377).map(|offset| (offset % 256) as u8));
    let control = DataPayload::Control(&[0x70, 1]);
    for (counter, name, payload, padding) in [
        (0, "short", control, Padding::None),
        (1, "maximum", DataPayload::Ip(&ip), Padding::None),
        (2, "keepalive", DataPayload::Keepalive, Padding::None),
        (3, "padded", control, Padding::MultipleOf16),
    ] {
        let wire = v9(name);
        assert_eq!(tx.send(payload, padding, MTU).unwrap(), wire);
        let received = rx.receive(&wire, MTU).unwrap();
        assert_eq!(received.counter, counter);
        assert!(received.newest);
        assert!(received.payload() == payload);
    }

    assert_eq!(v9("maximum").len(), MTU);
    assert!(rx.receive(&v9("nonzero_padding"), MTU).is_none());
}

#[test]
fn v10_replay_window_matches_independent_counter_trace() {
    let key = std::array::from_fn(|index| 0x20 + index as u8);
    let mut rx = session(DataRole::Responder, key);
    for line in include_str!("vectors/v10_replay.tsv").lines() {
        let mut fields = line.split('\t');
        let expected_counter: u64 = fields.next().unwrap().parse().unwrap();
        let disposition = fields.next().unwrap();
        let wire = unhex(fields.next().unwrap());
        assert_eq!(DataHeader::parse(&wire).unwrap().counter, expected_counter);
        let result = rx.receive(&wire, 32);
        assert_eq!(result.is_some(), disposition == "accept", "{line}");
        if let Some(packet) = result {
            assert!(matches!(packet.payload(), DataPayload::Keepalive));
        }
    }
}

#[test]
fn data_header_and_mtu_reject_invalid_packets_before_delivery() {
    let key = v9("key").try_into().unwrap();
    let mut rx = session(DataRole::Responder, key);
    let good = v9("short");
    for (offset, value) in [(0, 0), (0, 9), (1, 1), (2, 1), (4, 1), (8, 1)] {
        let mut changed = good.clone();
        changed[offset] = value;
        assert!(rx.receive(&changed, MTU).is_none());
    }
    for len in [0, 15, 31, good.len() - 1] {
        assert!(rx.receive(&good[..len], MTU).is_none());
    }
    assert!(rx.receive(&good, good.len() - 1).is_none());
    assert!(rx.receive(&good, good.len()).is_some());
    for value in 1..=8 {
        assert_eq!(PacketType::from_byte(value).unwrap() as u8, value);
    }
    assert!(PacketType::from_byte(255).is_none());
}

#[test]
fn mtu_respects_carrier_budget_and_inner_ip_version() {
    assert_eq!(udp_datagram_mtu(1500, IpFamily::V4), Some(1472));
    assert_eq!(udp_datagram_mtu(1500, IpFamily::V6), Some(MTU));
    assert_eq!(
        inner_ip_mtu(MTU, DataPath::Direct, IpFamily::V6),
        Some(1417)
    );
    assert_eq!(
        inner_ip_mtu(MTU, DataPath::Relayed { waypoints: 0 }, IpFamily::V6),
        Some(1370)
    );
    assert_eq!(
        inner_ip_mtu(MTU, DataPath::Relayed { waypoints: 6 }, IpFamily::V6),
        Some(1346)
    );
    assert_eq!(
        inner_ip_mtu(1315, DataPath::Direct, IpFamily::V6),
        Some(1280)
    );
    assert_eq!(inner_ip_mtu(1314, DataPath::Direct, IpFamily::V6), None);
    assert_eq!(
        inner_ip_mtu(1314, DataPath::Direct, IpFamily::V4),
        Some(1279)
    );
    assert_eq!(inner_ip_mtu(34, DataPath::Direct, IpFamily::V4), None);
}

#[test]
fn ip_send_reports_usable_mtu_for_local_packet_handling() {
    let mut tx = session(DataRole::Initiator, [1; 32]);
    let ip = [0; DEFAULT_VIRTUAL_MTU];
    let relayed = DataPath::Relayed { waypoints: 6 };
    assert_eq!(
        tx.send_ip(&ip, IpFamily::V6, relayed, 1385),
        Err(IpSendError::Mtu { available: 1279 })
    );
    assert_eq!(
        tx.send_ip(&ip[..60], IpFamily::V6, DataPath::Direct, 1314),
        Err(IpSendError::Mtu { available: 1279 })
    );
    assert_eq!(
        tx.send_ip(&ip, IpFamily::V4, DataPath::Direct, 34),
        Err(IpSendError::Mtu { available: 0 })
    );
    assert_eq!(tx.send_counter(), 0);
    assert_eq!(
        tx.send_ip(&ip, IpFamily::V6, relayed, 1386).unwrap().len(),
        1315
    );
}

fn keepalive(tx: &mut DataSession) -> Vec<u8> {
    tx.send(DataPayload::Keepalive, Padding::None, MTU).unwrap()
}

fn challenge_entropy(id: u64) -> impl FnMut(&mut [u8]) {
    move |bytes| bytes.copy_from_slice(&id.to_le_bytes())
}

fn pong(tx: &mut DataSession, tx_id: u64) -> Vec<u8> {
    let mut body = [0; 28];
    body[0] = 0x28;
    body[1..9].copy_from_slice(&tx_id.to_le_bytes());
    body[9] = 6;
    tx.send(DataPayload::Control(&body), Padding::None, MTU)
        .unwrap()
}

#[test]
fn endpoint_changes_only_on_a_matching_authenticated_pong_from_candidate() {
    let mut tx = session(DataRole::Initiator, [3; 32]);
    let mut rx = session(DataRole::Responder, [3; 32]);
    let mut endpoints = EndpointTracker::new(1);
    let now = MonoMs(0);
    let first = keepalive(&mut tx);
    let newer = keepalive(&mut tx);
    let (_, challenge) = rx
        .receive_from(
            &newer,
            MTU,
            &mut endpoints,
            2,
            now,
            &mut challenge_entropy(7),
        )
        .unwrap();
    let challenge = challenge.unwrap();
    assert_eq!(challenge.destination, 2);
    assert_eq!(challenge.control_body(), [0x27, 7, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(endpoints.current(), 1);

    let (packet, challenge) = rx
        .receive_from(
            &first,
            MTU,
            &mut endpoints,
            3,
            now,
            &mut challenge_entropy(8),
        )
        .unwrap();
    assert!(!packet.newest);
    assert!(challenge.is_none());
    let wrong_source = pong(&mut tx, 7);
    rx.receive_from(
        &wrong_source,
        MTU,
        &mut endpoints,
        1,
        now,
        &mut challenge_entropy(8),
    )
    .unwrap();
    let wrong_id = pong(&mut tx, 8);
    rx.receive_from(
        &wrong_id,
        MTU,
        &mut endpoints,
        2,
        now,
        &mut challenge_entropy(9),
    )
    .unwrap();
    assert_eq!(endpoints.current(), 1);

    let valid = pong(&mut tx, 7);
    let mut forged = valid.clone();
    *forged.last_mut().unwrap() ^= 1;
    assert!(rx
        .receive_from(
            &forged,
            MTU,
            &mut endpoints,
            2,
            now,
            &mut challenge_entropy(9)
        )
        .is_none());
    assert_eq!(endpoints.current(), 1);
    rx.receive_from(
        &valid,
        MTU,
        &mut endpoints,
        2,
        now,
        &mut challenge_entropy(9),
    )
    .unwrap();
    assert_eq!(endpoints.current(), 2);
}

#[test]
fn reordered_pong_cannot_restore_a_stale_endpoint() {
    let mut tx = session(DataRole::Initiator, [5; 32]);
    let mut rx = session(DataRole::Responder, [5; 32]);
    let mut endpoints = EndpointTracker::new(1);
    let now = MonoMs(0);
    for (address, tx_id) in [(2, 11), (3, 12)] {
        let (_, challenge) = rx
            .receive_from(
                &keepalive(&mut tx),
                MTU,
                &mut endpoints,
                address,
                now,
                &mut challenge_entropy(tx_id),
            )
            .unwrap();
        assert_eq!(challenge.unwrap().destination, address);
    }
    let older = pong(&mut tx, 11);
    let newer = pong(&mut tx, 12);

    let (packet, challenge) = rx
        .receive_from(
            &newer,
            MTU,
            &mut endpoints,
            3,
            now,
            &mut challenge_entropy(13),
        )
        .unwrap();
    assert!(packet.newest);
    assert!(challenge.is_none());
    assert_eq!(endpoints.current(), 3);

    let (packet, challenge) = rx
        .receive_from(
            &older,
            MTU,
            &mut endpoints,
            2,
            now,
            &mut challenge_entropy(14),
        )
        .unwrap();
    assert!(!packet.newest);
    assert!(challenge.is_none());
    assert_eq!(endpoints.current(), 3);
    assert!(rx
        .receive_from(
            &older,
            MTU,
            &mut endpoints,
            2,
            now,
            &mut challenge_entropy(15)
        )
        .is_none());
}

#[test]
fn endpoint_validation_enforces_pending_expiry_and_sliding_rate_limit() {
    let mut tx = session(DataRole::Initiator, [4; 32]);
    let mut rx = session(DataRole::Responder, [4; 32]);
    let mut endpoints = EndpointTracker::new(1);
    let start = MonoMs(0);
    for (address, expected) in [(2, true), (3, true), (4, false)] {
        let (_, challenge) = rx
            .receive_from(
                &keepalive(&mut tx),
                MTU,
                &mut endpoints,
                address,
                start,
                &mut challenge_entropy(address),
            )
            .unwrap();
        assert_eq!(challenge.is_some(), expected);
    }
    let expiry = MonoMs(5000);
    rx.receive_from(
        &pong(&mut tx, 2),
        MTU,
        &mut endpoints,
        2,
        expiry,
        &mut challenge_entropy(6),
    )
    .unwrap();
    assert_eq!(endpoints.current(), 1);

    for (address, tx_id) in [(2, 6), (3, 7), (4, 8), (5, 9)] {
        if address != 2 {
            let (_, challenge) = rx
                .receive_from(
                    &keepalive(&mut tx),
                    MTU,
                    &mut endpoints,
                    address,
                    expiry,
                    &mut challenge_entropy(tx_id),
                )
                .unwrap();
            assert!(challenge.is_some());
        }
        rx.receive_from(
            &pong(&mut tx, tx_id),
            MTU,
            &mut endpoints,
            address,
            expiry,
            &mut challenge_entropy(10),
        )
        .unwrap();
        assert_eq!(endpoints.current(), address);
    }

    let since = MonoMs(expiry.0 + 999);
    let (_, challenge) = rx
        .receive_from(
            &keepalive(&mut tx),
            MTU,
            &mut endpoints,
            6,
            since,
            &mut challenge_entropy(11),
        )
        .unwrap();
    assert!(challenge.is_none());
    let since = MonoMs(expiry.0 + 1000);
    let (_, challenge) = rx
        .receive_from(
            &keepalive(&mut tx),
            MTU,
            &mut endpoints,
            6,
            since,
            &mut challenge_entropy(12),
        )
        .unwrap();
    assert!(challenge.is_some());
}

#[test]
fn responder_waits_until_the_first_well_formed_authenticated_packet() {
    use mesh_native_core::symmetric::{chachapoly_seal, noise_nonce};
    let key = [0x1b; 32];
    let mut rx = session(DataRole::Responder, key);
    let ip = [0u8; 20];
    assert!(rx
        .send(DataPayload::Keepalive, Padding::None, MTU)
        .is_none());
    assert_eq!(
        rx.send_ip(&ip, IpFamily::V4, DataPath::Direct, MTU),
        Err(IpSendError::DatagramRejected)
    );
    assert_eq!(rx.send_counter(), 0);

    let bad: &[&[u8]] = &[
        &[0],                // truncated length
        &[0, 5, 0, 1],       // body extends past the tag boundary
        &[3, 0, 0],          // reserved kind
        &[1, 0, 0, 0, 0xff], // nonzero trailing padding
    ];
    for (counter, plain) in bad.iter().enumerate() {
        let counter = counter as u64;
        let mut wire = vec![4, 0, 0, 0, 0x44, 0x33, 0x22, 0x11];
        wire.extend_from_slice(&counter.to_le_bytes());
        let mut cipher = plain.to_vec();
        let tag = chachapoly_seal(&key, &noise_nonce(counter), &wire, &mut cipher).unwrap();
        wire.extend_from_slice(&cipher);
        wire.extend_from_slice(&tag);
        assert!(rx.receive(&wire, MTU).is_none());
        assert!(rx
            .send(DataPayload::Keepalive, Padding::None, MTU)
            .is_none());
    }

    // Use the next unused nonce for a valid confirming keepalive.
    let mut wire = vec![4, 0, 0, 0, 0x44, 0x33, 0x22, 0x11];
    let counter = bad.len() as u64;
    wire.extend_from_slice(&counter.to_le_bytes());
    let tag = chachapoly_seal(&key, &noise_nonce(counter), &wire, &mut []).unwrap();
    wire.extend_from_slice(&tag);
    let mut forged = wire.clone();
    forged[31] ^= 1;
    assert!(rx.receive(&forged, MTU).is_none());
    assert_eq!(
        rx.send_ip(&ip, IpFamily::V4, DataPath::Direct, MTU),
        Err(IpSendError::DatagramRejected)
    );
    assert_eq!(rx.send_counter(), 0);

    assert!(matches!(
        rx.receive(&wire, MTU).unwrap().payload(),
        DataPayload::Keepalive
    ));
    let reply = rx
        .send_ip(&ip, IpFamily::V4, DataPath::Direct, MTU)
        .unwrap();
    assert_eq!(DataHeader::parse(&reply).unwrap().counter, 0);
    assert_eq!(rx.send_counter(), 1);
}

#[test]
fn directions_have_independent_keys_counters_and_replay_windows() {
    let mut alice = session(DataRole::Initiator, [0x27; 32]);
    let mut bob = session(DataRole::Responder, [0x27; 32]);
    let outbound = keepalive(&mut alice);
    assert_eq!(bob.receive(&outbound, MTU).unwrap().counter, 0);
    let inbound = keepalive(&mut bob);
    assert_ne!(&outbound[16..], &inbound[16..]);
    assert!(alice.receive(&outbound, MTU).is_none());
    assert!(bob.receive(&inbound, MTU).is_none());
    assert_eq!(alice.receive(&inbound, MTU).unwrap().counter, 0);
    assert!(alice.receive(&inbound, MTU).is_none());
    assert!(bob.receive(&outbound, MTU).is_none());
}

#[test]
fn opaque_controls_and_explicit_padding_obey_the_datagram_limit() {
    let mut alice = session(DataRole::Initiator, [0x2a; 32]);
    let mut bob = session(DataRole::Responder, [0x2a; 32]);
    let control = DataPayload::Control(&[0xff, 1]);
    assert!(alice.send(control, Padding::ToLength(4), 100).is_none());
    assert!(alice.send(control, Padding::ToLength(17), 48).is_none());
    let wire = alice.send(control, Padding::ToLength(17), 49).unwrap();
    assert_eq!(wire.len(), 49);
    assert_eq!(DataHeader::parse(&wire).unwrap().counter, 0);
    assert!(bob.receive(&wire, 49).unwrap().payload() == control);
    let empty = alice
        .send(DataPayload::Control(&[]), Padding::None, 35)
        .unwrap();
    assert!(bob.receive(&empty, 35).unwrap().payload() == DataPayload::Control(&[]));
    let ip = [0x60; 40];
    let wire = alice.send(DataPayload::Ip(&ip), Padding::None, 75).unwrap();
    assert!(bob.receive(&wire, 75).unwrap().payload() == DataPayload::Ip(&ip));
}
