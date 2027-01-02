use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use mesh_native_core::admission::replay::ResponderSnapshot;
use mesh_native_core::WallTime;
use mesh_native_graph::{Certificate, Enrollment, ItemKey, PendingSet, TrustState};
use mesh_native_host::{NativeState, Store};

use super::*;

const FIXTURES: &str =
    include_str!("../../../../crates/mesh-native-node/tests/vectors/session.tsv");

/// A state directory that goes with the test.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("mesh-native-state-{}-{next}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&path);
        Self(path)
    }

    fn open(&self) -> NetworkState {
        NetworkState::open(&self.0).unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The fixture's certificate of node A, for the keys of `state`.
fn certificate(state: &NetworkState, generation: u32) -> Certificate {
    let hex = FIXTURES
        .lines()
        .find_map(|line| line.strip_prefix("K\tcert_a\t"))
        .unwrap();
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let mut fields = Certificate::decode(&bytes).unwrap().fields().clone();
    fields.static_pub = state.static_public();
    fields.sign_pub = state.sign_public();
    fields.generation = generation;
    Certificate::from_fields(&fields, &[0; 64]).unwrap()
}

fn enrollment(certificate: &Certificate) -> Enrollment {
    Enrollment {
        network_id: certificate.fields().network_id,
        ca_key_hash: [7; 32],
        min_graph_version: 1,
        root: None,
        ref_time: 0,
    }
}

#[test]
fn keys_are_made_once_and_never_replaced() {
    let dir = Dir::new();
    let state = dir.open();
    let public = (state.static_public(), state.sign_public());
    let again = dir.open();
    assert_eq!((again.static_public(), again.sign_public()), public);
    std::fs::write(dir.0.join(KEYS), [1; 10]).unwrap();
    let damaged = NetworkState::open(&dir.0);
    assert!(matches!(damaged, Err(StateError::Damaged(KEYS))));
    // Removed although the network ran natively: not made anew.
    std::fs::remove_file(dir.0.join(KEYS)).unwrap();
    std::fs::write(dir.0.join(PLANE), PLANE_ACTIVE).unwrap();
    let removed = NetworkState::open(&dir.0);
    assert!(matches!(removed, Err(StateError::Damaged(KEYS))));
}

#[test]
fn the_ca_is_pinned_and_only_newer_certificates_are_taken() {
    let dir = Dir::new();
    let state = dir.open();
    let first = certificate(&state, 3);
    // Nothing pinned yet.
    assert!(state.set_certificate(&first.encode()).is_err());
    state.pin(&enrollment(&first)).unwrap();
    let mut other = enrollment(&first);
    other.ca_key_hash = [8; 32];
    assert!(matches!(state.pin(&other), Err(StateError::Pinned)));
    assert!(state.identity().unwrap().is_none());
    state.set_certificate(&first.encode()).unwrap();
    let older = certificate(&state, 2).encode();
    assert!(state.set_certificate(&older).is_err());
    let identity = dir.open().identity().unwrap().unwrap();
    assert_eq!(identity.current.certificate, first.encode());
    let parameters = EnrollParameters {
        network_id: first.fields().network_id,
        credential_id: [0; 16],
        panel_nonce: [1; 16],
    };
    let request = state.request(&parameters, "node-1", 100).unwrap();
    // Network, instance ID and both keys precede the generation.
    let at = 16 + 1 + "node-1".len() + 64;
    assert_eq!(request[at..at + 4], 4_u32.to_le_bytes());
}

#[test]
fn an_active_plane_outlives_the_process_and_damage_is_an_error() {
    let dir = Dir::new();
    let state = dir.open();
    let mut plane = state.plane().unwrap();
    assert!(!plane.is_active());
    plane.request(Some(NativeState::Active));
    state.save_plane(&plane).unwrap();
    assert!(dir.open().plane().unwrap().is_active());
    std::fs::write(dir.0.join(PLANE), b"act").unwrap();
    assert!(matches!(state.plane(), Err(StateError::Damaged(PLANE))));
}

#[test]
fn what_is_stored_is_loaded_and_a_lost_graph_keeps_the_trust_state() {
    let dir = Dir::new();
    let mut state = dir.open();
    let trust = TrustState {
        max_version: 4,
        manifest_hash: [9; 32],
        issued_at: 100,
        max_issued_at: 100,
        ca_keys: [([2; 32], 500)].into(),
        root: None,
    };
    let at = |seconds| WallTime(Duration::from_secs(seconds));
    state
        .save_graph(&trust, b"manifest", &[b"p1", b""])
        .unwrap();
    let pending = PendingSet::restore([(ItemKey::Suspension(6), 5)]).unwrap();
    state.save_pending(&pending).unwrap();
    let snapshot = ResponderSnapshot {
        high_water: at(20),
        now: at(30),
    };
    state.save_replay(snapshot).unwrap();
    state.save_initiators(&[(5, [1; 32], at(50))]).unwrap();
    state.save_initiators(&[(5, [1; 32], at(40))]).unwrap();
    let Loaded::Graph(stored) = dir.open().load().unwrap() else {
        panic!("no graph");
    };
    assert_eq!(stored.state, trust);
    assert_eq!(stored.manifest, b"manifest");
    assert_eq!(stored.pages, [b"p1".to_vec(), Vec::new()]);
    assert_eq!(stored.pending, pending);
    assert_eq!(stored.replay.responder, Some(snapshot));
    assert_eq!(stored.replay.initiators, [(5, [1; 32], at(50))]);
    for entry in std::fs::read_dir(&dir.0).unwrap().flatten() {
        if entry.file_name().to_string_lossy().starts_with("graph-") {
            std::fs::remove_file(entry.path()).unwrap();
        }
    }
    let Loaded::NoGraph(kept) = state.load().unwrap() else {
        panic!("a graph");
    };
    assert_eq!(kept.state, trust);
    std::fs::write(dir.0.join("trust.json"), b"{").unwrap();
    assert!(matches!(state.load(), Err(StateError::Damaged(_))));
}
