//! The probing messages against an independent implementation (V12, V13, V21).

use std::collections::BTreeMap;
use std::net::SocketAddr;

use ed25519_dalek::{Signer, SigningKey};
use mesh_native_core::asymmetric::X25519Secret;
use mesh_native_core::{MonoMs, SecretBytes};
use mesh_native_node::nat::{
    Candidate, CandidateKind, CandidateSet, CandidateStore, Probe, ProbeKey, ProbeKind,
    ReflectClient, ReflectServer, RegionRequest, RegionResponder, SetRejection,
};

const IDA: u32 = 7;
const IDB: u32 = 9;
const TIME_MS: u64 = 1_700_000_123_456;
const TX_ID: u64 = 0x1122_3344_5566_7788;

fn network() -> [u8; 16] {
    std::array::from_fn(|at| at as u8)
}

fn nonce() -> [u8; 12] {
    std::array::from_fn(|at| 40 + at as u8)
}

fn vectors() -> BTreeMap<&'static str, Vec<u8>> {
    include_str!("vectors/nat.tsv")
        .lines()
        .map(|line| {
            let (name, hex) = line.split_once('\t').unwrap();
            let bytes = (0..hex.len() / 2)
                .map(|at| u8::from_str_radix(&hex[2 * at..2 * at + 2], 16).unwrap())
                .collect();
            (name, bytes)
        })
        .collect()
}

fn address(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

#[test]
fn probes_match_the_reference_and_only_open_one_way() {
    let vectors = vectors();
    let dh: [u8; 32] = vectors["dh"].as_slice().try_into().unwrap();
    let epoch = TIME_MS / 1000 / 3600;
    let forward = ProbeKey::derive(&dh, &network(), IDA, IDB, epoch);
    let back = ProbeKey::derive(&dh, &network(), IDB, IDA, epoch);
    let ping = Probe {
        kind: ProbeKind::Ping,
        tx_id: TX_ID,
        time_ms: TIME_MS,
        observed: None,
    };
    let pong = Probe {
        kind: ProbeKind::Pong,
        observed: Some(address("11.0.0.1:52000")),
        ..ping
    };
    let supplement = Probe {
        kind: ProbeKind::Supplement,
        ..ping
    };
    for (name, probe, sender, key, other) in [
        ("ping", ping, IDA, &forward, &back),
        ("pong", pong, IDB, &back, &forward),
        ("supplement", supplement, IDB, &back, &forward),
    ] {
        let packet = probe.encode(key, sender, nonce()).unwrap();
        assert_eq!(packet, vectors[name], "{name}");
        assert_eq!(Probe::header(&packet), Some((sender, nonce())));
        assert_eq!(Probe::decode(&packet, key), Some(probe));
        assert_eq!(Probe::decode(&packet, other), None);
        let mut forged = packet.clone();
        forged[4] ^= 1;
        assert_eq!(Probe::decode(&forged, key), None);
    }
    let later = ProbeKey::derive(&dh, &network(), IDA, IDB, epoch + 1);
    assert_eq!(Probe::decode(&vectors["ping"], &later), None);
}

#[test]
fn the_candidate_set_is_signed_and_cannot_return() {
    let vectors = vectors();
    let seed: [u8; 32] = vectors["sign_seed"].as_slice().try_into().unwrap();
    let public: [u8; 32] = vectors["sign_public"].as_slice().try_into().unwrap();
    let signer = SigningKey::from_bytes(&seed);
    let candidate = |kind, text: &str| Candidate {
        kind,
        address: address(text),
    };
    let set = CandidateSet {
        node_id: IDA,
        seq: TIME_MS,
        ttl_secs: 120,
        candidates: vec![
            candidate(CandidateKind::Ipv6, "[2a00::1]:41000"),
            candidate(CandidateKind::Lan, "192.168.1.10:41000"),
            candidate(CandidateKind::Reflexive, "11.0.0.1:52000"),
        ],
    };
    let bytes = set
        .encode(&network(), |message| signer.sign(message).to_bytes())
        .unwrap();
    assert_eq!(bytes, vectors["candidate_set"]);

    let mut store = CandidateStore::default();
    let mut accept = |now_ms, keys: &[[u8; 32]]| store.accept(&bytes, &network(), now_ms, keys);
    assert_eq!(accept(TIME_MS, &[]), Err(SetRejection::Publisher));
    assert_eq!(accept(TIME_MS, &[[1; 32]]), Err(SetRejection::Signature));
    assert_eq!(accept(TIME_MS - 61_000, &[public]), Err(SetRejection::Time));
    assert_eq!(
        accept(TIME_MS + 181_000, &[public]),
        Err(SetRejection::Time)
    );
    // A previous signing key counts during a rotation.
    assert_eq!(
        accept(TIME_MS + 180_000, &[[1; 32], public]),
        Ok(set.clone())
    );
    assert_eq!(accept(TIME_MS, &[public]), Err(SetRejection::Sequence));
}

/// Hands out `first`, then `second`.
fn draws(first: Vec<u8>, second: Vec<u8>) -> impl FnMut(&mut [u8]) {
    let mut queue = vec![second, first];
    move |out: &mut [u8]| out.copy_from_slice(&queue.pop().unwrap())
}

#[test]
fn region_probe_matches_the_reference() {
    let vectors = vectors();
    let seed: [u8; 32] = vectors["border_seed"].as_slice().try_into().unwrap();
    let secret = X25519Secret::from_bytes(&SecretBytes::from_ref(&seed));
    let border = secret.public_key();
    let mut entropy = draws(vec![8; 32], (0..8).collect());
    let request =
        RegionRequest::new(&network(), &border, MonoMs(100), TIME_MS, &mut entropy).unwrap();
    assert_eq!(request.datagram, vectors["region_request"]);

    let from = address("11.0.0.5:33000");
    let mut responder = RegionResponder::default();
    let mut answer = |at, now_ms, datagram: &[u8]| {
        let mut entropy = |out: &mut [u8]| out.copy_from_slice(&nonce());
        responder.answer(
            MonoMs(at),
            now_ms,
            from,
            datagram,
            &network(),
            &border,
            |e| secret.diffie_hellman(e).ok(),
            &mut entropy,
        )
    };
    let mut wrong_mac = request.datagram.clone();
    wrong_mac[40] ^= 1;
    assert_eq!(answer(0, TIME_MS, &wrong_mac), None);
    assert_eq!(answer(0, TIME_MS, &request.datagram[..99]), None);
    assert_eq!(answer(0, TIME_MS + 120_001, &request.datagram), None);
    let reply = answer(0, TIME_MS, &request.datagram).unwrap();
    assert_eq!(reply, vectors["region_reply"]);
    // Five per second and address, the bad time included.
    assert_eq!(
        (0..9)
            .filter_map(|_| answer(0, TIME_MS, &request.datagram))
            .count(),
        3
    );
    let opened = request.pending.open(MonoMs(130), &reply).unwrap();
    assert_eq!((opened.rtt_ms, opened.observed), (30, from));
    assert_eq!(request.pending.open(MonoMs(130), &reply[..71]), None);
}

#[test]
fn reflection_reports_the_source_once_a_second() {
    let vectors = vectors();
    let mut entropy = |out: &mut [u8]| {
        for (at, byte) in out.iter_mut().enumerate() {
            *byte = at as u8;
        }
    };
    let mut client = ReflectClient::default();
    let request = client.request(MonoMs(0), IDB, &mut entropy).unwrap();
    assert_eq!(request, vectors["reflect_request"]);
    assert_eq!(client.request(MonoMs(999), IDB, &mut entropy), None);
    let mut server = ReflectServer::default();
    let source = address("11.0.0.1:52000");
    let response = server.answer(MonoMs(0), IDA, &request, source).unwrap();
    assert_eq!(response, vectors["reflect_response"]);
    assert_eq!(server.answer(MonoMs(999), IDA, &request, source), None);
    assert!(!client.response(IDA, &response));
    assert!(client.response(IDB, &response));
    assert_eq!(client.addresses(), vec![source]);
    assert!(!client.hard_nat());
}
