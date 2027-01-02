use std::sync::atomic::{AtomicU32, Ordering};

use outbound_mesh::native_control::NativeControl;
use outbound_mesh::status::MeshControl;

use super::super::{bridging::Bridging, ManagedMesh};
use super::*;

/// A state directory that goes with the test.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("mesh-native-planes-{}-{next}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&path);
        Self(path)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const NETWORK: NativeNetwork = NativeNetwork {
    network_id: [1; 16],
    ca_key_hash: [2; 32],
    listen_port: 0,
};

fn settings() -> MeshSettings {
    let config: outbound_mesh::MeshConfig = serde_json::from_value(serde_json::json!({
        "config_version": 1,
        "network": {"name": "cn", "secret": "0123456789abcdef", "kind": "managed"},
        "node": {"address": "10.150.0.7/16", "role": "full"},
        "peers": [{ "server": "peer.example", "port": 40000 }],
    }))
    .unwrap();
    config.validate().unwrap()
}

fn entry(dir: &Dir, section: Option<NativeSection>) -> Option<Entry> {
    Entry::new(dir.0.clone(), section, None, &settings())
}

#[test]
fn a_device_never_reports_the_native_protocol() {
    // It takes no certificate or graph, so it must be sent no `native`
    // section.
    let features = crate::device_run::device_features(true);
    assert!(!features.contains(&"mesh_native_protocol_v1"));
}

#[test]
fn native_planes_leave_active_only_on_off() {
    let dir = Dir::new();
    assert!(entry(&dir, None).is_none());
    assert!(entry(&dir, Some(NativeSection::Off)).is_none());
    assert!(!dir.0.exists());
    let active = entry(&dir, Some(NativeSection::Active(NETWORK))).unwrap();
    assert_eq!(active.wanted, NativeState::Active);
    // Nothing is stored before the compatibility network has stopped.
    assert!(!NetworkState::open(&dir.0)
        .unwrap()
        .plane()
        .unwrap()
        .is_active());
    move_plane(&dir.0, active.wanted, active.requested).unwrap();
    for section in [None, Some(NativeSection::Preparing(NETWORK))] {
        let held = entry(&dir, section).unwrap();
        assert_eq!(held.wanted, NativeState::Active);
        assert_eq!(held.network, NETWORK);
    }
    let off = entry(&dir, Some(NativeSection::Off)).unwrap();
    assert_eq!(off.wanted, NativeState::Off);
    move_plane(&dir.0, off.wanted, off.requested).unwrap();
    assert!(!NetworkState::open(&dir.0)
        .unwrap()
        .plane()
        .unwrap()
        .is_active());
}

#[test]
fn native_state_that_cannot_be_read_gives_way_only_to_off() {
    let dir = Dir::new();
    let active = entry(&dir, Some(NativeSection::Active(NETWORK))).unwrap();
    move_plane(&dir.0, active.wanted, active.requested).unwrap();
    std::fs::write(dir.0.join("plane"), b"?").unwrap();
    for section in [
        None,
        Some(NativeSection::Preparing(NETWORK)),
        Some(NativeSection::Active(NETWORK)),
    ] {
        assert!(entry(&dir, section).unwrap().blocked().is_some());
    }
    let off = entry(&dir, Some(NativeSection::Off)).unwrap();
    assert_eq!(off.wanted, NativeState::Off);
    assert!(off.blocked().is_none() && off.broken.is_some());
}

#[test]
fn native_sections_stay_with_their_configuration() {
    let dir = Dir::new();
    let mesh = ManagedMesh::open_with(&dir.0, |_| Bridging::off()).unwrap();
    // Not before two engines have passed traffic end to end.
    assert!(!mesh.features().contains(&"mesh_native_protocol_v1"));
    let sections = |section| Sections::from([("mesh-cn".to_owned(), section)]);
    mesh.set_sections(sections(NativeSection::Off));
    let first = take_sections(&mesh.inner);
    // The second request comes while the first still waits for its turn.
    mesh.set_sections(sections(NativeSection::Active(NETWORK)));
    use_sections(&mesh.inner, first);
    let applied = lock(&mesh.inner.native.sections).clone();
    assert_eq!(applied, sections(NativeSection::Off));
}
