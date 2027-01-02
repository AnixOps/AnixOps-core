use std::sync::atomic::{AtomicU32, Ordering};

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
        "peers": [],
    }))
    .unwrap();
    config.validate().unwrap()
}

fn entry(dir: &Dir, section: Option<NativeSection>) -> Option<Entry> {
    Entry::new(dir.0.clone(), section, None, &settings())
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
