use serde_json::{json, Value};

use super::super::{
    config_file, kernel_body, kernel_config, native_report_body, parse_config, Config,
    NativeDeviceReport, Reply, ReplySections, Sections,
};
use super::*;

const NETWORK_ID: &str = "0b8335b0359dc29cc2842ac14cd4d418";

/// The shared samples of the agent contract.
fn samples() -> Value {
    serde_json::from_str(include_str!("../../../tests/fixtures/mesh-native.json")).unwrap()
}

fn answer(role: &str, native: &Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"data": {"networks": [{
        "id": "eu", "name": "mesh-eu", "kind": "managed", "role": role,
        "secret": "network-secret", "secure_mode": true,
        "address": "10.150.128.9/16", "native": native,
    }]}}))
    .unwrap()
}

fn parse(role: &str, native: &Value) -> Result<Config, Rejection> {
    let sections = ReplySections::from_features(&[NATIVE_PROTOCOL_FEATURE]);
    parse_config(&answer(role, native), sections)
}

#[test]
fn the_shared_sections_are_accepted_only_when_negotiated() {
    let samples = samples();
    for (name, role) in [
        ("preparing_node", "full"),
        ("preparing_device", "access"),
        ("active_node", "full"),
        ("active_device", "access"),
        ("off", "access"),
    ] {
        let native = &samples["config"][name];
        let config = parse(role, native).expect("sample section");
        let sections = ReplySections::from_features(&[NATIVE_PROTOCOL_FEATURE]);
        assert_eq!(
            parse_config(&config_file(&config), sections).unwrap(),
            config,
            "{name}"
        );
        let refused = parse_config(&answer(role, native), ReplySections::default()).unwrap_err();
        assert_eq!(refused.field, "data.networks[0].native");
    }
}

#[test]
fn unknown_and_invalid_section_fields_refuse_the_answer() {
    let active = samples()["config"]["active_device"].clone();
    for (key, value) in [
        ("static_private_key", json!("key")),
        ("sign_private_key", json!("key")),
        ("unreviewed", json!(true)),
        ("state", json!("left")),
        ("network_id", json!("0B8335B0359DC29CC2842AC14CD4D418")),
        ("ca_key_hash", json!("43")),
        ("listen_port", json!(11020)),
    ] {
        let mut section = active.clone();
        section[key] = value;
        assert!(parse("access", &section).is_err(), "{key}");
    }
    for section in [
        json!(null),
        json!({"state": "off", "network_id": NETWORK_ID}),
        json!({"state": "active"}),
    ] {
        assert!(parse("access", &section).is_err(), "{section}");
    }
    assert!(parse("full", &samples()["config"]["active_device"]).is_err());
}

#[test]
fn an_active_network_never_loses_its_section() {
    let samples = samples();
    let old = Sections::from_features(&["mesh_native_keys"]);
    let new = Sections::from_features(&["mesh_native_keys", NATIVE_PROTOCOL_FEATURE]);
    for name in ["preparing_device", "active_device", "off"] {
        let section = &samples["config"][name];
        let config = parse("access", section).unwrap();
        let network = &config.networks[0];
        assert_eq!(kernel_config(network, new).unwrap()["native"], *section);
        match name {
            "active_device" => assert!(kernel_config(network, old).is_err()),
            _ => assert!(!kernel_config(network, old).unwrap().contains_key("native")),
        }
        let body = kernel_body(&config.networks, old);
        assert_eq!(
            body["networks"][0].get("native").is_some(),
            name == "active_device"
        );
    }
}

#[test]
fn routes_take_exactly_their_parameters() {
    let hash = "59".repeat(32);
    let base = format!("/api/v5/mesh/device/native/{NETWORK_ID}");
    assert_eq!(
        endpoint_path(NATIVE_PAGE, Some(NETWORK_ID), Some(&hash)).unwrap(),
        format!("{base}/pages/{hash}")
    );
    assert_eq!(
        endpoint_path(NATIVE_HEAD, Some(NETWORK_ID), None).unwrap(),
        format!("{base}/head")
    );
    assert!(endpoint_path(NATIVE_HEAD, None, None).is_err());
    assert!(endpoint_path(NATIVE_HEAD, Some("../x"), None).is_err());
    assert!(endpoint_path(NATIVE_HEAD, Some(NETWORK_ID), Some(&hash)).is_err());
    assert!(endpoint_path(super::super::CONFIG, Some(NETWORK_ID), None).is_err());
    assert_eq!(NATIVE_CERTIFICATE.reply(204), Reply::Pending);
    assert_eq!(NATIVE_CERTIFICATE_REQUEST.reply(202), Reply::Success);
    assert_eq!(NATIVE_CERTIFICATE_REQUEST.reply(429), Reply::Unexpected);
    assert!(!NATIVE_PARAMETERS.sends_body());
    assert!(NATIVE_CERTIFICATE_REQUEST.sends_body());
}

#[test]
fn answers_become_the_kernel_command_inputs() {
    let samples = samples();
    let request = &samples["kernel"]["request"]["input"];
    let body = serde_json::to_vec(&json!({"data": request["parameters"]})).unwrap();
    assert_eq!(
        parse_native_parameters(NETWORK_ID, &body).unwrap(),
        *request
    );
    assert!(parse_native_parameters(&"0".repeat(32), &body).is_err());
    let mut extra = request["parameters"].clone();
    extra["unreviewed"] = json!(1);
    let extra = serde_json::to_vec(&json!({"data": extra})).unwrap();
    assert!(parse_native_parameters(NETWORK_ID, &extra).is_err());

    let hex = samples["graph"]["head_hex"].as_str().unwrap();
    let head: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    assert_eq!(
        parse_native_head(&head).unwrap(),
        json!({"version": 5, "manifest_hash": samples["graph"]["manifest_hash"]})
    );
    assert!(parse_native_head(&head[..39]).is_err());

    let expected = &samples["kernel"]["graph_manifest"]["input"];
    let manifest = STANDARD
        .decode(expected["manifest"].as_str().unwrap())
        .unwrap();
    assert_eq!(
        native_content(NETWORK_ID, NativeContent::Manifest, &manifest).unwrap(),
        *expected
    );
    assert!(native_content(NETWORK_ID, NativeContent::Page, b"").is_err());

    assert_eq!(
        parse_graph_notice(&format!("{NETWORK_ID}=5")).unwrap(),
        [(NETWORK_ID.to_owned(), 5)]
    );
    for value in ["", "x=5", &format!("{NETWORK_ID}=-1")] {
        assert!(parse_graph_notice(value).is_err(), "{value}");
    }
}

#[test]
fn the_shared_statuses_are_reported_unchanged() {
    for (name, status) in samples()["status"].as_object().unwrap() {
        let input = json!({
            "features": ["mesh", "mesh_native_protocol_v1"],
            "networks": [{"id": "eu", "running": true, "native": status}],
        });
        let report: NativeDeviceReport = serde_json::from_value(input.clone()).unwrap();
        assert_eq!(native_report_body(&report).unwrap(), input, "{name}");
        let mut unnegotiated = report;
        unnegotiated.features.pop();
        assert!(native_report_body(&unnegotiated).is_err(), "{name}");
    }
    let mut status = samples()["status"]["ready"].clone();
    status["private_key"] = json!("key");
    assert!(serde_json::from_value::<NativeStatus>(status).is_err());
}
