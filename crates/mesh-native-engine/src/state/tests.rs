use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use mesh_native_core::admission::replay::ResponderSnapshot;
use mesh_native_core::WallTime;
use mesh_native_graph::{Certificate, Enrollment, ItemKey, PendingSet, TrustState};
use mesh_native_host::{EnrollParameters, NativeState, PlaneSelection, Store};

use super::*;

const FIXTURES: &str = include_str!("../../../mesh-native-node/tests/vectors/session.tsv");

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
    assert!(!dir.0.join(KEYS).exists());
}

#[cfg(unix)]
#[test]
fn only_the_owner_can_read_the_keys() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Dir::new();
    let state = dir.open();
    state.pin(&enrollment(&certificate(&state, 1))).unwrap();
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir.0), 0o700);
    assert_eq!(mode(&dir.0.join(KEYS)), 0o600);
    assert_eq!(mode(&dir.0.join(PIN)), 0o600);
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
    // The same one again is fine, an older one is not.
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
    let reset = EnrollParameters {
        credential_id: [1; 16],
        ..parameters
    };
    let refused = state.request(&reset, "node-1", 100);
    assert!(matches!(refused, Err(StateError::IdentityReset)));
    let request = state.request(&parameters, "node-1", 100).unwrap();
    // Network, instance ID and both keys precede the generation.
    let at = 16 + 1 + "node-1".len() + 64;
    assert_eq!(request[at..at + 4], 4_u32.to_le_bytes());
}

#[test]
fn a_request_needs_the_pin_and_a_renewal_needs_a_certificate() {
    let dir = Dir::new();
    let state = dir.open();
    let enrollment = enrollment(&certificate(&state, 1));
    let first = EnrollParameters {
        network_id: enrollment.network_id,
        credential_id: [1; 16],
        panel_nonce: [1; 16],
    };
    let unpinned = state.request(&first, "node-1", 100);
    assert!(matches!(unpinned, Err(StateError::Pinned)));
    state.pin(&enrollment).unwrap();
    state.request(&first, "node-1", 100).unwrap();
    let renewal = EnrollParameters {
        credential_id: [0; 16],
        ..first
    };
    let lost = state.request(&renewal, "node-1", 100);
    assert!(matches!(lost, Err(StateError::IdentityLost)));
}

#[test]
fn a_lost_pin_is_an_error_and_a_ca_of_the_accepted_graph_is_taken() {
    let dir = Dir::new();
    let mut state = dir.open();
    let first = enrollment(&certificate(&state, 1));
    state.pin(&first).unwrap();
    let mut next = first;
    next.ca_key_hash = *blake2s_hash(&[&[2; 32]]).as_array();
    assert!(matches!(state.pin(&next), Err(StateError::Pinned)));
    state.save_graph(&trust_state(), b"manifest", &[]).unwrap();
    state.pin(&next).unwrap();
    // The pin itself stays.
    assert_eq!(
        state.pinned().unwrap(),
        Some((first.network_id, first.ca_key_hash))
    );
    std::fs::remove_file(dir.0.join(PIN)).unwrap();
    assert!(matches!(state.pin(&first), Err(StateError::Damaged(PIN))));
}

#[test]
fn a_renewed_certificate_waits_for_the_switch() {
    let dir = Dir::new();
    let state = dir.open();
    let [first, second, third] = [1, 2, 3].map(|generation| certificate(&state, generation));
    state.pin(&enrollment(&first)).unwrap();
    let used = || dir.open().identity().unwrap().unwrap().current.certificate;
    // Nothing is in use before the native plane runs.
    state.set_certificate(&first.encode()).unwrap();
    state.set_certificate(&second.encode()).unwrap();
    assert_eq!(used(), second.encode());
    assert!(state.renewed_identity().unwrap().is_none());
    let mut plane = state.plane().unwrap();
    plane.request(Some(NativeState::Active));
    state.save_plane(&plane).unwrap();
    state.set_certificate(&third.encode()).unwrap();
    assert_eq!(used(), second.encode());
    assert!(state.set_certificate(&second.encode()).is_err());
    let renewed = dir.open().renewed_identity().unwrap().unwrap();
    assert_eq!(renewed.current.certificate, third.encode());
    state.identity_switched(2).unwrap();
    assert_eq!(used(), second.encode());
    state.identity_switched(3).unwrap();
    assert_eq!(used(), third.encode());
    assert!(state.renewed_identity().unwrap().is_none());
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

fn trust_state() -> TrustState {
    TrustState {
        max_version: 4,
        manifest_hash: [9; 32],
        issued_at: 100,
        max_issued_at: 100,
        ca_keys: [([2; 32], 500)].into(),
        root: None,
    }
}

#[test]
fn what_is_stored_is_loaded_and_a_lost_graph_keeps_the_trust_state() {
    let dir = Dir::new();
    let mut state = dir.open();
    let trust = trust_state();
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
    // The clock had run ahead.
    state.save_initiators(&[(5, [1; 32], at(40))]).unwrap();
    let Loaded::Graph(stored) = dir.open().load().unwrap() else {
        panic!("no graph");
    };
    assert_eq!(stored.state, trust);
    assert_eq!(stored.manifest, b"manifest");
    assert_eq!(stored.pages, [b"p1".to_vec(), Vec::new()]);
    assert_eq!(stored.pending, pending);
    assert_eq!(stored.replay.responder, Some(snapshot));
    assert_eq!(stored.replay.initiators, [(5, [1; 32], at(40))]);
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
    // Gone although the network ran: neither an older graph nor the
    // compatibility plane gets in.
    std::fs::remove_file(dir.0.join("trust.json")).unwrap();
    assert!(matches!(state.load(), Err(StateError::Damaged(_))));
    assert!(matches!(state.plane(), Err(StateError::Damaged(PLANE))));
}

#[test]
fn supplied_keys_are_not_written_and_new_ones_drop_the_certificate() {
    let dir = Dir::new();
    supply_keys(&dir.0, &[1; 32], &[2; 32], None).unwrap();
    let state = dir.open();
    let held = certificate(&state, 1);
    state.pin(&enrollment(&held)).unwrap();
    state.set_certificate(&held.encode()).unwrap();
    assert!(!dir.0.join(KEYS).exists());
    supply_keys(&dir.0, &[1; 32], &[2; 32], None).unwrap();
    assert!(dir.open().identity().unwrap().is_some());
    supply_keys(&dir.0, &[3; 32], &[4; 32], None).unwrap();
    assert!(dir.open().identity().unwrap().is_none());
    // The pin stays: it is the network's, not the node's.
    assert!(dir.open().enrollment().unwrap().is_some());
}

#[test]
fn a_rotation_keeps_the_previous_key_until_the_host_leaves_it_out() {
    let dir = Dir::new();
    let old = (&[1; 32], &[2; 32]);
    let new = (&[3; 32], &[4; 32]);
    supply_keys(&dir.0, old.0, old.1, None).unwrap();
    let state = dir.open();
    let first = certificate(&state, 1);
    state.pin(&enrollment(&first)).unwrap();
    state.set_certificate(&first.encode()).unwrap();
    state.save_plane(&PlaneSelection::restore(true)).unwrap();
    let old_sign = state.sign_public();

    supply_keys(&dir.0, new.0, new.1, Some(old)).unwrap();
    let state = dir.open();
    // The held certificate stays in use, signed for by its own key.
    assert!(state.identity().unwrap().unwrap().previous.is_none());
    let by_old = state.sign_for(&old_sign, b"message");
    assert_ne!(by_old, state.sign(b"message"));
    // The renewal is signed by the new key and authorized by the old one.
    let parameters = EnrollParameters {
        network_id: first.fields().network_id,
        credential_id: [0; 16],
        panel_nonce: [1; 16],
    };
    let request = state.request(&parameters, "node", 1).unwrap();
    assert_eq!(
        request.len(),
        16 + 1 + 4 + 32 + 32 + 4 + 16 + 16 + 8 + 64 + 64
    );

    let second = certificate(&state, 2);
    state.set_certificate(&second.encode()).unwrap();
    let next = state.renewed_identity().unwrap().unwrap();
    assert_eq!(next.previous.unwrap().certificate, first.encode());
    state.identity_switched(2).unwrap();
    let switched = dir.open().identity().unwrap().unwrap();
    assert_eq!(switched.previous.unwrap().certificate, first.encode());

    // The graph dropped the transition while the host still holds the key.
    state.forget_previous().unwrap();
    assert!(dir.open().identity().unwrap().unwrap().previous.is_none());
    write(&dir.0, PREVIOUS, &first.encode()).unwrap();

    supply_keys(&dir.0, new.0, new.1, None).unwrap();
    let after = dir.open().identity().unwrap().unwrap();
    assert!(after.previous.is_none());
    assert!(!dir.0.join(PREVIOUS).exists());
}

#[test]
fn a_renewed_certificate_takes_over_when_the_previous_key_is_left_out_early() {
    let dir = Dir::new();
    let old = (&[1; 32], &[2; 32]);
    let new = (&[3; 32], &[4; 32]);
    supply_keys(&dir.0, old.0, old.1, None).unwrap();
    let state = dir.open();
    let first = certificate(&state, 1);
    state.pin(&enrollment(&first)).unwrap();
    state.set_certificate(&first.encode()).unwrap();
    state.save_plane(&PlaneSelection::restore(true)).unwrap();
    supply_keys(&dir.0, new.0, new.1, Some(old)).unwrap();
    let second = certificate(&dir.open(), 2);
    dir.open().set_certificate(&second.encode()).unwrap();
    supply_keys(&dir.0, new.0, new.1, None).unwrap();
    let held = dir.open().identity().unwrap().unwrap();
    assert_eq!(held.current.certificate, second.encode());
    assert!(!dir.0.join(RENEWED).exists());
}
