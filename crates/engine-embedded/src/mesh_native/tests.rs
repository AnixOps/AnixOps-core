use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use serde_json::{json, Value};

use super::*;

const NETWORK: &str = "01010101010101010101010101010101";
const OTHER: &str = "02020202020202020202020202020202";

/// A state directory that goes with the test.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("mesh-native-embedded-{}-{next}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&path);
        Self(path)
    }

    fn network(&self) -> NativeMeshNetwork {
        NativeMeshNetwork::new(NativeMeshConfig {
            dir: self.0.clone(),
            network_id: [1; 16],
            instance_id: "test".to_owned(),
            clock_reliable: || true,
        })
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn settings() -> MeshSettings {
    let config: outbound_mesh::MeshConfig = serde_json::from_value(json!({
        "config_version": 1,
        "network": {"name": "cn", "secret": "0123456789abcdef", "kind": "managed"},
        "node": {"address": "10.150.0.7/16", "role": "access"},
        "peers": [{ "server": "peer.example", "port": 40000 }],
    }))
    .unwrap();
    config.validate().unwrap()
}

fn run<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(10), future)
                .await
                .unwrap()
        })
}

async fn ask(network: &mut NativeMeshNetwork, name: &str, request: Value) -> Value {
    let request = serde_json::to_vec(&request).unwrap();
    network.command(name, &request).await.unwrap()
}

#[test]
fn a_request_is_signed_without_an_engine_for_this_network_only() {
    let dir = Dir::new();
    let mut network = dir.network();
    let request = |id: &str| {
        json!({"cmd": "mesh_native_request", "network_id": id, "parameters": {
            "network_id": id,
            "ca_key_hash": "07".repeat(32),
            "min_graph_version": 1,
            "ref_time": 1_800_000_000_u64,
            "credential_id": "03".repeat(16),
            "panel_nonce": "04".repeat(16),
        }})
    };
    run(async {
        let refused = ask(&mut network, "mesh_native_request", request(OTHER)).await;
        assert_eq!(refused["error"]["code"], "not_found");
        let signed = ask(&mut network, "mesh_native_request", request(NETWORK)).await;
        assert_eq!(signed["ok"], true);
        assert!(!signed["request"].as_str().unwrap().is_empty());
        let wanted = json!({"cmd": "mesh_native_graph_wanted", "network_id": NETWORK});
        let graph = ask(&mut network, "mesh_native_graph_wanted", wanted).await;
        assert_eq!(graph["adopted"]["version"], 0);
        assert_eq!(graph["wanted"], json!([]));
        assert!(network.command("mesh_status", b"{}").await.is_none());
        let status = network.status().await;
        assert_eq!(status.state, NativeState::Preparing);
        assert_eq!(status.failure.unwrap().code, "certificate_pending");
    });
}

#[test]
fn an_engine_runs_over_the_packet_port_until_the_plane_is_given_up() {
    let dir = Dir::new();
    let mut network = dir.network();
    run(async {
        let port = network.start(&settings(), 0).await.unwrap();
        // Nothing is carried without a certificate, whatever is sent.
        port.to_mesh.send(vec![0x45; 40]).await.unwrap();
        let status = network.status().await;
        assert_eq!(status.failure.unwrap().code, "certificate_pending");
        assert!(network.routes().is_empty());
        network.network_changed(Some(Vec::new())).await;
        network.stop().await;
        assert_eq!(network.status().await.state, NativeState::Failed);
        network.deactivate().await.unwrap();
        assert_eq!(network.status().await.state, NativeState::Preparing);
    });
}

fn generation(rows: &[(&str, &str)]) -> Vec<u8> {
    let key = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
    let row = |(id, state): &(&str, &str)| {
        // `off` has no other field (agent contract §7).
        let native = if *state == "off" {
            json!({"state": state})
        } else {
            json!({
                "state": state,
                "network_id": NETWORK,
                "ca_key_hash": "07".repeat(32),
                "listen_port": 0,
                "static_private_key": key,
                "sign_private_key": key,
            })
        };
        json!({"id": id, "config": {
            "config_version": 1,
            "network": {"name": id, "secret": "0123456789abcdef", "kind": "managed"},
            "node": {"address": "10.150.0.7/16", "role": "access", "instance_id": "test"},
            "peers": [{ "server": "peer.example", "port": 40000 }],
            "native": native,
        }})
    };
    let rows: Vec<Value> = rows.iter().map(row).collect();
    let request = json!({
        "cmd": "mesh_apply_managed_generation",
        "epoch": "0".repeat(32),
        "expected_revision": 3,
        "networks": rows,
    });
    serde_json::to_vec(&request).unwrap()
}

/// The IDs of the rows in `request`, none of which has a section.
fn ids(request: &[u8]) -> Vec<String> {
    let request: Value = serde_json::from_slice(request).unwrap();
    let rows = request["networks"].as_array().unwrap().iter();
    rows.map(|row| {
        assert!(row["config"].get("native").is_none());
        row["id"].as_str().unwrap().to_owned()
    })
    .collect()
}

#[test]
fn the_sections_leave_the_generation_and_active_rows_with_them() {
    let dir = Dir::new();
    let request = generation(&[("eu", "active"), ("us", "preparing")]);
    let split = rows::split(&request, Some(&dir.0)).unwrap().unwrap();
    assert_eq!(split.wanted.len(), 2);
    assert_eq!(split.expected_revision, 3);
    assert_eq!(ids(&split.compat), ["us"]);
    assert_eq!(ids(&split.whole), ["eu", "us"]);
    assert!(rows::split(&request, None).is_err());
}

#[test]
fn only_off_gives_an_active_network_back_to_the_other_plane() {
    let dir = Dir::new();
    let mut network = dir.network();
    network.config.dir = dir.0.join("native").join("eu").join(NETWORK);
    network.activate().unwrap();
    let split = |state: &str| {
        let request = generation(&[("eu", state)]);
        rows::split(&request, Some(&dir.0)).unwrap().unwrap()
    };
    let late = split("preparing");
    assert!(ids(&late.compat).is_empty());
    assert!(matches!(
        late.wanted[0].section,
        outbound_mesh::native_control::NativeSection::Active(_)
    ));
    assert_eq!(ids(&split("off").compat), ["eu"]);
}

#[test]
fn no_route_is_installed_before_the_local_networks_are_known() {
    use mesh_native_engine::engine::Tunnel as _;
    let device = Device::default();
    let (_port, mut factory) = device.connect();
    let tunnel = factory().unwrap();
    assert!(!device.knows_local());
    assert!(tunnel.local_networks().is_err());
    device.set_local(Vec::new());
    assert!(tunnel.local_networks().unwrap().is_empty());
}

#[test]
fn the_previous_keys_of_a_rotation_are_taken_both_or_neither() {
    let dir = Dir::new();
    let key = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
    let with = |names: &[&str]| {
        let mut request: Value = serde_json::from_slice(&generation(&[("eu", "active")])).unwrap();
        for name in names {
            request["networks"][0]["config"]["native"][*name] = json!(key);
        }
        rows::split(&serde_json::to_vec(&request).unwrap(), Some(&dir.0))
    };
    let both = ["previous_static_private_key", "previous_sign_private_key"];
    let split = with(&both).unwrap().unwrap();
    assert!(split.wanted[0].keys.previous.is_some());
    assert_eq!(ids(&split.whole), ["eu"]);
    assert!(with(&[]).unwrap().unwrap().wanted[0]
        .keys
        .previous
        .is_none());
    assert!(with(&both[..1]).is_err());
    assert!(with(&both[1..]).is_err());
}
