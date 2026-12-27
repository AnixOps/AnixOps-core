//! `allow_mesh` (docs/architecture/mesh-status.md): off unless the config
//! turns it on; while off, a config with a mesh outbound anywhere is refused
//! with one fixed error, and the runtime answers no mesh command.

use engine_embedded::config::{RuntimeConfig, MESH_NOT_ALLOWED};
use engine_embedded::{EmbeddedRuntime, RuntimeError, RuntimeErrorCode};
use serde_json::{json, Value};

fn mesh() -> Value {
    json!({
        "type": "mesh",
        "config_version": 1,
        "network": {"name": "office", "secret": "mesh-fixture-only", "kind": "legacy"},
        "node": {"address": "192.0.2.3/24", "role": "access"},
        "peers": [{"server": "198.51.100.2", "port": 40000}],
    })
}

fn with_allow(mut config: Value, allow_mesh: Option<bool>) -> Vec<u8> {
    if let Some(allow) = allow_mesh {
        config["allow_mesh"] = json!(allow);
    }
    serde_json::to_vec(&config).unwrap()
}

fn single(outbound: Value, allow_mesh: Option<bool>) -> Vec<u8> {
    with_allow(
        json!({"schema_version": 1, "profile_id": "p", "outbound": outbound}),
        allow_mesh,
    )
}

fn routing(outbounds: Value, allow_mesh: Option<bool>) -> Vec<u8> {
    with_allow(
        json!({
            "schema_version": 1,
            "profile_id": "p",
            "routing": {"outbounds": outbounds, "rules": ["FINAL,a"]},
        }),
        allow_mesh,
    )
}

fn refusal(bytes: &[u8]) -> RuntimeError {
    match RuntimeConfig::from_json(bytes) {
        Ok(_) => panic!("the config should be refused"),
        Err(error) => error,
    }
}

fn assert_refused(bytes: &[u8]) {
    let error = refusal(bytes);
    assert_eq!(error.code, RuntimeErrorCode::ConfigRejected);
    assert_eq!(error.message, MESH_NOT_ALLOWED);
    match EmbeddedRuntime::from_json(bytes) {
        Ok(_) => panic!("the runtime should refuse it too"),
        Err(error) => assert_eq!(error.message, MESH_NOT_ALLOWED),
    }
}

#[test]
fn a_mesh_outbound_anywhere_refuses_the_config_unless_allowed() {
    // Left out and `false` alike: the gate is closed by default.
    for allow in [None, Some(false)] {
        // The top-level outbound, and an inline `via` of it.
        assert_refused(&single(mesh(), allow));
        assert_refused(&single(json!({"type": "direct", "via": mesh()}), allow));
        // A routing outbound, used by the rules or not.
        assert_refused(&routing(json!({"a": mesh()}), allow));
        assert_refused(&routing(
            json!({"a": {"type": "direct"}, "b": mesh()}),
            allow,
        ));
        // An inline `via`, however deep in the chain.
        assert_refused(&routing(
            json!({"a": {"type": "direct", "via": mesh()}}),
            allow,
        ));
        assert_refused(&routing(
            json!({"a": {"type": "direct", "via": {"type": "direct", "via": mesh()}}}),
            allow,
        ));
        // A mesh outbound with a `via` of its own.
        let mut chained = mesh();
        chained["via"] = json!({"type": "direct"});
        assert_refused(&routing(json!({"a": chained}), allow));
    }
    // Allowed, a mesh outbound is not refused for the field.
    for bytes in [
        single(mesh(), Some(true)),
        routing(json!({"a": mesh()}), Some(true)),
    ] {
        if let Err(error) = RuntimeConfig::from_json(&bytes) {
            assert_ne!(error.message, MESH_NOT_ALLOWED);
        }
    }
}

#[test]
fn configs_without_mesh_outbounds_are_unchanged() {
    for allow in [None, Some(false), Some(true)] {
        let bytes = routing(json!({"a": {"type": "direct"}}), allow);
        assert!(RuntimeConfig::from_json(&bytes).is_ok(), "{allow:?}");
    }
    // A node that is only named `mesh` is not a mesh outbound.
    let named = routing(
        json!({"a": {"type": "direct", "via": "mesh"}, "mesh": {"type": "direct"}}),
        None,
    );
    assert!(RuntimeConfig::from_json(&named).is_ok());
}

#[test]
fn only_a_json_true_allows_mesh_outbounds() {
    let envelope = |allow: &str| {
        format!(
            r#"{{"schema_version":1,"profile_id":"p","outbound":{},"allow_mesh":{allow}}}"#,
            mesh()
        )
    };
    for allow in [r#""true""#, "null", "1"] {
        let bytes = envelope(allow);
        let error = refusal(bytes.as_bytes());
        assert_eq!(error.code, RuntimeErrorCode::ConfigRejected, "{allow}");
        assert_eq!(candidate_refusal(bytes.as_bytes(), "office", &[]), error);
    }
    // A repeated key is refused, whichever comes last.
    for repeated in [r#"true,"allow_mesh":false"#, r#"false,"allow_mesh":true"#] {
        let bytes = envelope(repeated);
        let error = refusal(bytes.as_bytes());
        assert_eq!(error.code, RuntimeErrorCode::ConfigRejected, "{repeated}");
        assert_eq!(candidate_refusal(bytes.as_bytes(), "office", &[]), error);
    }
}

fn ask(runtime: &EmbeddedRuntime, request: Value) -> Value {
    let request = serde_json::to_vec(&request).unwrap();
    serde_json::from_slice(&runtime.control_json(&request).unwrap()).unwrap()
}

fn runtime(bytes: &[u8]) -> EmbeddedRuntime {
    match EmbeddedRuntime::from_json(bytes) {
        Ok(runtime) => runtime,
        Err(error) => panic!("{error}"),
    }
}

#[test]
fn a_runtime_without_mesh_answers_no_mesh_command() {
    for allow in [None, Some(false)] {
        let runtime = runtime(&routing(json!({"a": {"type": "direct"}}), allow));
        assert_eq!(
            ask(&runtime, json!({"cmd": "capabilities"})),
            json!({"capabilities": {"mesh": false, "mesh_features": [], "mesh_commands": []}})
        );
        let mut network = mesh();
        network.as_object_mut().unwrap().remove("type");
        for request in [
            json!({"cmd": "mesh_status"}),
            json!({"cmd": "mesh_save_network", "network": network}),
            json!({"cmd": "mesh_join", "network": "office"}),
            json!({"cmd": "mesh_engine_stop"}),
        ] {
            let answer = ask(&runtime, request.clone());
            assert_eq!(answer["ok"], false, "{request}");
            assert_eq!(answer["error"]["code"], "unsupported", "{request}");
        }
    }
}

#[test]
fn a_runtime_allowed_mesh_says_whether_it_runs_them() {
    let runtime = runtime(&routing(json!({"a": {"type": "direct"}}), Some(true)));
    let mut features = vec![];
    if cfg!(feature = "mesh") {
        features = vec![
            "mesh_region_info",
            "mesh_native_keys",
            "mesh_address_allocations",
            "mesh_path_bidirectional",
        ];
        // Listed only by a build that accepts an empty address.
        if cfg!(feature = "profile-auto-address") {
            features.push("mesh_auto_address");
        }
    }
    assert_eq!(
        ask(&runtime, json!({"cmd": "capabilities"})),
        json!({"capabilities": {"mesh": cfg!(feature = "mesh"), "mesh_features": features, "mesh_commands": if cfg!(feature = "mesh") { vec!["mesh_status", "mesh_join", "mesh_confirm", "mesh_abort", "mesh_leave", "mesh_remove_network", "mesh_save_network", "mesh_managed_generation", "mesh_apply_managed_generation", "mesh_set_subnet_route", "mesh_set_dns", "mesh_set_paths", "mesh_set_bidirectional_waypoint", "mesh_set_policy", "mesh_set_relay", "mesh_engine_stop"] } else { vec![] }}})
    );
}

#[test]
fn the_tunnel_keeps_its_capabilities_when_asked_for_the_adapter() {
    for allow_mesh in [None, Some(false), Some(true)] {
        let runtime = runtime(&routing(json!({"a": {"type": "direct"}}), allow_mesh));
        let plain = ask(&runtime, json!({"cmd": "capabilities"}));
        assert_eq!(
            ask(
                &runtime,
                json!({"cmd": "capabilities", "include_mesh_adapter": true}),
            ),
            plain
        );
    }
}

fn candidate_refusal(bytes: &[u8], network: &str, features: &[&str]) -> RuntimeError {
    let result = RuntimeConfig::validate_local_proxy_mesh_candidate(bytes, network, features);
    let error = result.unwrap_err();
    assert_eq!(error.code, RuntimeErrorCode::ConfigRejected);
    error
}

#[test]
fn local_proxy_preflight_requires_explicit_mesh_authorization() {
    for allow_mesh in [None, Some(false)] {
        for outbounds in [json!({"a": {"type": "direct"}}), json!({"a": mesh()})] {
            let bytes = routing(outbounds, allow_mesh);
            let error = candidate_refusal(&bytes, "office", &[]);
            assert_eq!(error.message, MESH_NOT_ALLOWED);
        }
    }
}

#[cfg(not(feature = "mesh"))]
#[test]
fn a_build_without_mesh_rejects_local_proxy_candidates() {
    let bytes = routing(json!({"a": mesh()}), Some(true));
    let error = candidate_refusal(&bytes, "office", &["mesh_region_info"]);
    let expected = "mesh candidates are not supported by this build";
    assert_eq!(error.message, expected);
}

#[cfg(feature = "mesh")]
#[test]
fn local_proxy_preflight_requires_a_unique_named_direct_outbound() {
    let missing = "mesh candidate outbound is missing";
    let bytes = routing(json!({"a": {"type": "direct"}}), Some(true));
    assert_eq!(candidate_refusal(&bytes, "office", &[]).message, missing);
    assert_eq!(
        candidate_refusal(&single(mesh(), Some(true)), "office", &[]).message,
        missing
    );

    let bytes = routing(json!({"a": mesh(), "b": mesh()}), Some(true));
    assert_eq!(
        candidate_refusal(&bytes, "office", &[]).message,
        "mesh candidate matches multiple outbounds"
    );

    let mut inline_via = mesh();
    inline_via["via"] = json!({"type": "direct"});
    let mut named_via = mesh();
    named_via["via"] = json!("b");
    for outbounds in [
        json!({"a": inline_via}),
        json!({"a": named_via, "b": {"type": "direct"}}),
        json!({"a": {"type": "direct", "via": mesh()}}),
        json!({"a": mesh(), "b": {"type": "direct", "via": mesh()}}),
    ] {
        let bytes = routing(outbounds, Some(true));
        assert_eq!(
            candidate_refusal(&bytes, "office", &[]).message,
            "mesh candidate cannot use a via chain"
        );
    }
}

#[cfg(feature = "mesh")]
#[test]
fn local_proxy_preflight_rejects_multiplexed_candidates() {
    let mut outbound = mesh();
    outbound["multiplex"] = json!({"enabled":true});
    let bytes = routing(json!({"a": outbound}), Some(true));
    let error = candidate_refusal(&bytes, "office", &[]);
    assert_eq!(error.message, "mesh candidate cannot use multiplex");
}

#[cfg(feature = "mesh")]
#[test]
fn local_proxy_preflight_passes_selected_settings_to_mesh_validation() {
    let bytes = routing(json!({"a": mesh()}), Some(true));
    let error = candidate_refusal(&bytes, "office", &[]);
    assert_eq!(
        error.message,
        "mesh node address is outside the intranet ranges"
    );
    assert_eq!(
        candidate_refusal(&bytes, "a", &[]).message,
        "mesh candidate outbound is missing"
    );
}

#[cfg(feature = "mesh")]
#[test]
fn local_proxy_preflight_checks_stageable_sections_and_redacts_parse_errors() {
    let unavailable = "mesh candidate includes an unavailable config section";
    let mut outbound = mesh();
    outbound["region_info"] = json!("fixture-value");
    let bytes = routing(json!({"a": outbound}), Some(true));
    let absent = candidate_refusal(&bytes, "office", &["unknown_feature"]);
    let malformed = candidate_refusal(&bytes, "office", &["mesh_region_info"]);
    assert_eq!(absent.message, unavailable);
    assert_eq!(malformed.message, "mesh settings are missing or invalid");

    for (field, capability) in [
        ("address_allocations", "mesh_address_allocations"),
        ("native_keys", "mesh_native_keys"),
    ] {
        let mut outbound = mesh();
        if field == "native_keys" {
            outbound["network"][field] = json!([]);
        } else {
            outbound[field] = json!({});
        }
        let bytes = routing(json!({"a": outbound}), Some(true));
        let error = candidate_refusal(&bytes, "office", &[capability]);
        assert_eq!(error.message, unavailable);
    }
}

#[cfg(feature = "mesh")]
fn mesh_with_virtual_address(name: &str, subnet: u8, instance_id: Option<&str>) -> Value {
    use outbound_mesh::{net::IpNet, scope::INTRANET_RANGES};
    use std::net::{IpAddr, Ipv4Addr};

    // Derive a virtual interface address solely for the validator.
    let range = IpNet::parse(INTRANET_RANGES[0]).unwrap();
    let IpAddr::V4(base) = range.network() else {
        panic!("the fixture requires an IPv4 intranet range");
    };
    let address = Ipv4Addr::from(u32::from(base) + (u32::from(subnet) << 8) + 2);
    let mut outbound = mesh();
    outbound["network"]["name"] = json!(name);
    outbound["node"]["address"] = json!(format!("{address}/24"));
    outbound["node"]["hostname"] = json!(name);
    if let Some(id) = instance_id {
        outbound["node"]["instance_id"] = json!(id);
    }
    outbound
}

#[cfg(feature = "mesh")]
#[test]
fn authorized_local_proxy_candidates_pass_real_mesh_validation() {
    let mut outbound = mesh_with_virtual_address("orchard", 1, None);
    let bytes = routing(json!({"a": outbound}), Some(true));
    RuntimeConfig::validate_local_proxy_mesh_candidate(&bytes, "orchard", &[]).unwrap();

    outbound["network"]["kind"] = json!("managed");
    outbound["region_info"] = json!({"code": "eu", "directory": [], "border_addresses": []});
    let features = ["mesh_region_info"];
    let bytes = routing(json!({"a": outbound}), Some(true));
    let missing_key = candidate_refusal(&bytes, "orchard", &features);
    assert_eq!(missing_key.message, "private_key_required");

    outbound["node"]["private_key"] = json!(outbound_mesh::config::encode_key(&[9; 32]));
    let bytes = routing(json!({"a": outbound}), Some(true));
    RuntimeConfig::validate_local_proxy_mesh_candidate(&bytes, "orchard", &features).unwrap();
    let error = candidate_refusal(&bytes, "orchard", &[]);
    let unavailable = "mesh candidate includes an unavailable config section";
    assert_eq!(error.message, unavailable);
}

#[cfg(feature = "mesh")]
#[test]
fn local_proxy_preflight_requires_consistent_instance_ids() {
    let first = Some("fixture-device-a");
    let second = Some("fixture-device-b");
    let conflict = "mesh node instance_id differs from that of another mesh network";
    for (target_id, other_id, matches) in [
        (first, first, true),
        (None, None, true),
        (first, second, false),
        (first, None, false),
        (None, first, false),
    ] {
        let target = mesh_with_virtual_address("orchard", 1, target_id);
        let other = mesh_with_virtual_address("garden", 2, other_id);
        let bytes = routing(json!({"a": target, "b": other}), Some(true));
        if matches {
            RuntimeConfig::validate_local_proxy_mesh_candidate(&bytes, "orchard", &[]).unwrap();
        } else {
            assert_eq!(candidate_refusal(&bytes, "orchard", &[]).message, conflict);
            assert_eq!(candidate_refusal(&bytes, "garden", &[]).message, conflict);
        }
    }

    let target = mesh_with_virtual_address("orchard", 1, first);
    let other = mesh_with_virtual_address("garden", 2, second);
    let bytes = routing(
        json!({"a": target, "b": {"type": "direct", "via": other}}),
        Some(true),
    );
    assert_eq!(candidate_refusal(&bytes, "orchard", &[]).message, conflict);

    let mut outbounds = json!({"a": target, "b": other});
    for tag in ["a", "b"] {
        let node = &mut outbounds[tag]["node"];
        let (addr, host, id) = (&node["address"], &node["hostname"], &node["instance_id"]);
        let array = json!([
            addr,
            null,
            "access",
            [],
            [],
            null,
            host,
            null,
            null,
            null,
            null,
            id
        ]);
        let parsed: outbound_mesh::config::NodeConfig =
            serde_json::from_value(array.clone()).unwrap();
        assert_eq!(parsed.instance_id.as_deref(), id.as_str());
        *node = array;
        let bytes = routing(outbounds.clone(), Some(true));
        for network in ["orchard", "garden"] {
            let error = candidate_refusal(&bytes, network, &[]);
            assert_eq!(error.message, "mesh settings are missing or invalid");
        }
    }
}

/// An empty virtual address asks the engine to choose it (spec §15.10.3): only
/// a build with `profile-auto-address` takes it, and that build says so in
/// `mesh_features`. A fixed address is taken either way.
#[cfg(feature = "mesh")]
#[test]
fn an_empty_mesh_address_is_accepted_only_with_the_feature() {
    let candidate = |address: &str| {
        let mut outbound = mesh();
        outbound["node"] = json!({"address": address, "role": "access", "instance_id": "device-1"});
        let bytes = routing(json!({"a": outbound}), Some(true));
        RuntimeConfig::validate_local_proxy_mesh_candidate(&bytes, "office", &[])
    };
    assert_eq!(
        candidate("").is_ok(),
        cfg!(feature = "profile-auto-address")
    );
    // A virtual network of the private ranges (an overlay, not a test range).
    assert!(candidate("10.144.0.5/24").is_ok());
}
