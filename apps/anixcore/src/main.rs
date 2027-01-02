//! `anixcore`: the node kernel.
//!
//! ```text
//! anixcore run -c config.json     start the inbounds and the management API
//! anixcore run -c -               the same, reading the config from stdin
//! anixcore check -c config.json   parse the config and build every inbound
//! anixcore version
//! ```
//!
//! See `node_runtime::config` for the config format and `node_runtime::api`
//! for the management API.

use std::process::ExitCode;
use std::sync::Arc;

use node_runtime::{api, default_registry, Node, NodeConfig};

fn main() -> ExitCode {
    // Standard output carries the program's own lines, so warnings go to
    // standard error.
    transport_tls::print_warnings_to_stderr();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("version") | Some("--version") => {
            println!("anixcore {}", env!("CARGO_PKG_VERSION"));
            println!("inbounds: {}", default_registry().type_names().join(", "));
            if cfg!(target_os = "linux") {
                println!("features: config-stdin, mesh-legacy-forwarding-config");
            } else {
                println!("features: config-stdin");
            }
            Ok(())
        }
        Some(command @ ("run" | "check")) => match config_path(&args[1..]) {
            Some(path) => load(path).and_then(|config| start(config, command == "check")),
            None => Err("usage: anixcore run -c <config.json>".to_owned()),
        },
        _ => Err("usage: anixcore run|check -c <config.json> | anixcore version".to_owned()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("anixcore: {message}");
            ExitCode::FAILURE
        }
    }
}

fn config_path(args: &[String]) -> Option<&str> {
    match args {
        [flag, path] if flag == "-c" || flag == "--config" => Some(path.as_str()),
        _ => None,
    }
}

fn load(path: &str) -> Result<NodeConfig, String> {
    // "-" is stdin: the agent pipes the config so that no file holds it.
    let bytes = if path == "-" {
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut bytes)
            .map_err(|error| format!("cannot read the config from stdin: {error}"))?;
        bytes
    } else {
        std::fs::read(path).map_err(|error| format!("cannot read {path}: {error}"))?
    };
    // Only the position: serde messages can quote values such as passwords.
    serde_json::from_slice(&bytes).map_err(|error| {
        format!(
            "invalid config {path} at line {} column {} ({:?})",
            error.line(),
            error.column(),
            error.classify()
        )
    })
}

fn start(config: NodeConfig, check_only: bool) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("cannot start runtime: {error}"))?;
    // Before anything binds, and in `check` too: a management listen that
    // is not loopback is refused unless `insecure_public` accepts it.
    if let Some(management) = &config.management {
        management.check().map_err(|error| error.to_string())?;
    }
    runtime.block_on(async move {
        let node = Node::new(default_registry(), config.allow_private_targets);
        let node = if check_only {
            node
        } else {
            with_mesh(node, &config)
        };
        let node = Arc::new(node.with_default_outbound(config.default_outbound));
        if let Some(bundle) = &config.tls_fingerprints {
            let status = node_runtime::apply_tls_fingerprints(bundle)
                .map_err(|error| format!("tls_fingerprints: {error}"))?;
            println!(
                "tls fingerprints: revision {:?}, replaced {:?}",
                status.revision, status.replaced
            );
        }
        if let Some(network) = &config.network {
            let status = node
                .apply_network(network)
                .await
                .map_err(|error| format!("network: {error}"))?;
            println!(
                "network: generation {}, {} egresses, {} ingresses",
                status.generation,
                status.egresses.len(),
                status.ingresses.len()
            );
        }
        for inbound in config.inbounds {
            let tag = inbound.tag.clone();
            let listen = node
                .add_inbound(inbound)
                .await
                .map_err(|error| format!("inbound {tag}: {error}"))?;
            println!("inbound {tag} listening on {listen}");
        }
        if let Some(egress) = &config.egress {
            let status = node
                .apply_egress(egress)
                .await
                .map_err(|error| format!("egress: {error}"))?;
            println!(
                "egress: {} routes, {} relays",
                status.routes.len(),
                status.relays.len()
            );
        }
        if check_only {
            println!("config ok");
            return Ok(());
        }
        if let Some(management) = config.management {
            let listener = management.bind("anixcore").await?;
            println!("management api listening on {}", management.listen);
            let node = node.clone();
            tokio::spawn(async move {
                if let Err(error) = api::serve(listener, node, management.token).await {
                    eprintln!("anixcore: management api stopped: {error}");
                }
            });
        }
        shutdown_signal().await;
        println!("shutting down");
        // Mesh networks withdraw their advertisements and close a few
        // seconds later (spec §15.7 rule 6).
        node.stop_mesh().await;
        Ok(())
    })
}

/// Where the managed mesh keeps its state when the config names no place.
#[cfg(target_os = "linux")]
const MESH_STATE_DIR: &str = "/var/lib/anixcore/mesh";

/// Installs the managed mesh networks of `PUT /v1/mesh` (Linux). Without
/// its state directory the node runs without them: `GET /v1/status` does
/// not list `mesh` and `/v1/mesh` answers 404. Since kernel 0.4.0 the
/// inter-region backbone (`mesh_backbone`), custom paths (`mesh_paths`),
/// regions (`mesh_regions`), host groups (`mesh_host_groups`) and external
/// bridges (`mesh_external_bridge`) are on unless the config sets the switch
/// to false; none of them starts without the matching section in a
/// `PUT /v1/mesh` body. Old-network migration requires the separate opt-in
/// with a loopback management endpoint.
#[cfg(target_os = "linux")]
fn with_mesh(node: Node, config: &NodeConfig) -> Node {
    let dir = config
        .mesh_state_dir
        .as_deref()
        .unwrap_or(std::path::Path::new(MESH_STATE_DIR));
    let local_management = config
        .management
        .as_ref()
        .is_some_and(|api| api.listen.ip().is_loopback());
    match mesh_node::managed::ManagedMesh::open_with_options(dir, config.mesh_external_bridge) {
        Ok(mesh) => {
            let mesh = mesh
                .with_backbone(config.mesh_backbone)
                .with_paths(config.mesh_paths)
                .with_regions(config.mesh_regions)
                .with_host_groups(config.mesh_host_groups)
                .with_legacy_forwarding(config.mesh_legacy_forwarding && local_management);
            println!("mesh: instance {}", mesh.instance_id());
            node.with_mesh(Arc::new(mesh))
        }
        Err(error) => {
            eprintln!(
                "anixcore: mesh networks unavailable: {}: {error}",
                dir.display()
            );
            node
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn with_mesh(node: Node, _config: &NodeConfig) -> Node {
    node
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// The mesh features of a node whose five capability switches are off.
    const BASE_MESH_FEATURES: &[&str] = &[
        "mesh",
        "mesh_dns",
        "mesh_resolver_address",
        "mesh_native_keys",
        "mesh_address_allocations",
    ];

    /// What the default-on switches add, other than the external bridge, in
    /// the order the node lists them.
    const DEFAULT_ON_MESH_FEATURES: &[&str] = &[
        "mesh_backbone",
        "mesh_host_groups",
        "mesh_region_probe",
        "mesh_region_request_state",
        "mesh_paths",
        "mesh_path_bidirectional",
    ];

    /// Listed after the others, and only by a build with the
    /// `profile-auto-address` feature (off in release builds).
    #[cfg(feature = "profile-auto-address")]
    const AUTO_ADDRESS_MESH_FEATURES: &[&str] = &["mesh_auto_address"];
    #[cfg(not(feature = "profile-auto-address"))]
    const AUTO_ADDRESS_MESH_FEATURES: &[&str] = &[];

    /// Listed last, by a build with the `mesh-native` feature (the default).
    #[cfg(feature = "mesh-native")]
    const NATIVE_MESH_FEATURES: &[&str] = &["mesh_native_protocol_v1"];
    #[cfg(not(feature = "mesh-native"))]
    const NATIVE_MESH_FEATURES: &[&str] = &[];

    #[test]
    fn a_node_with_the_default_switches_lists_every_default_on_feature() {
        let mut config: NodeConfig = serde_json::from_value(serde_json::json!({})).unwrap();
        let dir = std::env::temp_dir().join(format!("anixcore-features-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        config.mesh_state_dir = Some(dir.clone());
        // `mesh_external_bridge` is on by default too, but it is listed only
        // when the nftables probe succeeds and the host directory is fit,
        // which a unit test must not depend on or create the host directory
        // for: it is switched off here. The default itself is asserted in
        // `node-runtime`'s config tests, the bridge's lock behaviour in
        // `mesh-node`'s managed tests, and the listing in the
        // managed_switches e2e check.
        assert!(config.mesh_external_bridge);
        config.mesh_external_bridge = false;
        let node = with_mesh(Node::new(default_registry(), false), &config);
        let mut expected = node_runtime::FEATURES.to_vec();
        expected.extend_from_slice(BASE_MESH_FEATURES);
        expected.extend_from_slice(DEFAULT_ON_MESH_FEATURES);
        expected.extend_from_slice(AUTO_ADDRESS_MESH_FEATURES);
        expected.extend_from_slice(NATIVE_MESH_FEATURES);
        assert_eq!(node.features(), expected);
        let status = node.mesh_state().unwrap();
        assert!(status.networks.is_empty());
        assert!(status.backbone.is_none());
        assert!(status.region_probe.is_none());
        drop(node);

        // The old behaviour stays reachable: every switch explicitly off.
        let mut config: NodeConfig = serde_json::from_value(serde_json::json!({
            "mesh_regions": false,
            "mesh_host_groups": false,
            "mesh_backbone": false,
            "mesh_external_bridge": false,
            "mesh_paths": false,
        }))
        .unwrap();
        config.mesh_state_dir = Some(dir.clone());
        let node = with_mesh(Node::new(default_registry(), false), &config);
        let mut expected = node_runtime::FEATURES.to_vec();
        expected.extend_from_slice(BASE_MESH_FEATURES);
        expected.extend_from_slice(AUTO_ADDRESS_MESH_FEATURES);
        expected.extend_from_slice(NATIVE_MESH_FEATURES);
        assert_eq!(node.features(), expected);
        drop(node);

        config.mesh_legacy_forwarding = true;
        for (listen, expected) in [("127.0.0.1:10085", true), ("0.0.0.0:10085", false)] {
            config.management = Some(
                serde_json::from_value(serde_json::json!({
                    "listen": listen,
                    "token": "test-management-token",
                    "insecure_public": !expected,
                }))
                .unwrap(),
            );
            let node = with_mesh(Node::new(default_registry(), false), &config);
            assert_eq!(
                node.features().contains(&"mesh_legacy_forwarding_v1"),
                expected
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
