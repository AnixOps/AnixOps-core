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
        network.network_changed(Vec::new()).await;
        network.stop().await;
        assert_eq!(network.status().await.state, NativeState::Failed);
        network.deactivate().await.unwrap();
        assert_eq!(network.status().await.state, NativeState::Preparing);
    });
}

#[test]
fn the_sections_leave_the_generation_and_active_rows_with_them() {
    let dir = Dir::new();
    let row = |id: &str, state: &str| {
        let key = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
        json!({"id": id, "config": {
            "config_version": 1,
            "network": {"name": id, "secret": "0123456789abcdef", "kind": "managed"},
            "node": {"address": "10.150.0.7/16", "role": "access", "instance_id": "test"},
            "peers": [{ "server": "peer.example", "port": 40000 }],
            "native": {
                "state": state,
                "network_id": NETWORK,
                "ca_key_hash": "07".repeat(32),
                "listen_port": 0,
                "static_private_key": key,
                "sign_private_key": key,
            },
        }})
    };
    let request = json!({
        "cmd": "mesh_apply_managed_generation",
        "epoch": "0".repeat(32),
        "expected_revision": 3,
        "networks": [row("eu", "active"), row("us", "preparing")],
    });
    let request = serde_json::to_vec(&request).unwrap();
    let generation = rows::split(&request, Some(&dir.0)).unwrap().unwrap();
    assert_eq!(generation.wanted.len(), 2);
    assert_eq!(generation.expected_revision, 3);
    let compat: Value = serde_json::from_slice(&generation.compat).unwrap();
    assert_eq!(compat["networks"].as_array().unwrap().len(), 1);
    assert_eq!(compat["networks"][0]["id"], "us");
    assert!(compat["networks"][0]["config"].get("native").is_none());
    assert!(rows::split(&request, None).is_err());
}
