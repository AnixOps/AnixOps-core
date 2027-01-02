#![cfg(feature = "control-device-codec")]

use std::mem::MaybeUninit;
use std::ptr;

use node_import::ffi::*;
use serde_json::{json, Value};

const FEATURES: &[u8] =
    br#"{"reply_features":["mesh_native_keys"],"runtime_features":["mesh_native_keys"]}"#;
const NO_NATIVE_KEYS: &[u8] = br#"{"reply_features":[],"runtime_features":[]}"#;
const REGION_FEATURES: &[u8] = br#"{
    "reply_features":["mesh_native_keys","mesh_region_probe"],
    "runtime_features":["mesh_native_keys"]
}"#;

fn call(op: u32, args: &[u8], body: &[u8]) -> Result<Value, i32> {
    let mut out = MaybeUninit::uninit();
    let code = unsafe {
        networkcore_import_mesh_device_codec(
            op,
            args.as_ptr(),
            args.len(),
            body.as_ptr(),
            body.len(),
            out.as_mut_ptr(),
        )
    };
    let out = unsafe { out.assume_init() };
    let result = if code == NETWORKCORE_IMPORT_OK {
        let bytes = unsafe { std::slice::from_raw_parts(out.ptr, out.len) };
        Ok(serde_json::from_slice(bytes).unwrap())
    } else {
        assert_eq!(out.len, 0);
        assert_eq!(out.cap, 0);
        Err(code)
    };
    unsafe { networkcore_import_free_buffer(out) };
    result
}

#[test]
fn endpoint_metadata_and_enrollment_encoding_use_control_contract() {
    assert_eq!(networkcore_import_abi_version(), 1);
    assert_eq!(networkcore_import_mesh_device_codec_version(), 2);
    let endpoint = call(
        NETWORKCORE_MESH_DEVICE_ENDPOINT,
        br#"{"endpoint":"directory","status":409}"#,
        &[],
    )
    .unwrap();
    assert_eq!(
        endpoint,
        json!({
            "method": "GET", "path": "/api/v5/mesh/device/directory",
            "sends_body": false, "outcome": "credential_refused"
        })
    );
    let args = br#"{
        "token": " mse_fixture ",
        "device_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "latencies": {"eu": 14.5},
        "features": ["mesh_native_keys"]
    }"#;
    let request = call(NETWORKCORE_MESH_DEVICE_ENROLL_REQUEST, args, &[]).unwrap();
    assert_eq!(request["token"], "mse_fixture");
    assert_eq!(request["latencies"]["eu"], 14.5);
    assert!(request.get("static_key").is_none());
}

#[test]
fn report_request_encodes_applied_native_evidence_for_control() {
    let endpoint = call(
        NETWORKCORE_MESH_DEVICE_ENDPOINT,
        br#"{"endpoint":"report","status":204}"#,
        &[],
    )
    .unwrap();
    assert_eq!(
        endpoint,
        json!({
            "method": "POST", "path": "/api/v5/mesh/device/report",
            "sends_body": true, "outcome": "success"
        })
    );
    let key = "B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9/AsrhtHHw=";
    let body = serde_json::to_vec(&json!({
        "instance_id": "apple-1",
        "features": ["mesh", "mesh_native_keys", "mesh_region_info", "mesh_address_allocations"],
        "networks": [
            {"id": "eu", "running": false, "address": null, "static_key": key},
            {"id": "cn", "running": true, "address": "fd00::7/64"}
        ]
    }))
    .unwrap();
    assert_eq!(
        call(NETWORKCORE_MESH_DEVICE_REPORT_REQUEST, b"{}", &body).unwrap(),
        json!({
            "instance_id": "apple-1",
            "features": ["mesh", "mesh_native_keys", "mesh_region_info", "mesh_address_allocations"],
            "networks": [
                {"id": "eu", "running": false, "static_key": key},
                {"id": "cn", "running": true, "address": "fd00::7/64"}
            ]
        })
    );
    let empty = br#"{"instance_id":null,"networks":[],"features":[]}"#;
    assert_eq!(
        call(NETWORKCORE_MESH_DEVICE_REPORT_REQUEST, b"{}", empty).unwrap(),
        json!({"networks": [], "features": []})
    );
}

#[test]
fn report_request_rejects_invalid_and_unreviewed_evidence_with_empty_output() {
    let empty = br#"{"networks":[],"features":[]}"#;
    for args in [
        b"".as_slice(),
        b"[]",
        br#"{"device_token":"fixture-token"}"#,
    ] {
        assert_eq!(
            call(NETWORKCORE_MESH_DEVICE_REPORT_REQUEST, args, empty),
            Err(NETWORKCORE_IMPORT_ERR_INVALID_ARGUMENT)
        );
    }
    for body in [
        b"".as_slice(),
        br#"{"networks":[],"features":[],"device_token":"fixture-token"}"#,
        br#"{"networks":[],"features":["mesh","mesh"]}"#,
        br#"{"networks":[],"features":["unknown"]}"#,
        br#"{"networks":[{"id":"eu","running":true,"private_key":"fixture-private"}],"features":[]}"#,
        br#"{"networks":[{"id":"eu","running":true,"address":"10.30.0.5"}],"features":[]}"#,
        br#"{"networks":[{"id":"eu","running":true,"static_key":"fixture-key"}],"features":[]}"#,
    ] {
        assert_eq!(
            call(NETWORKCORE_MESH_DEVICE_REPORT_REQUEST, b"{}", body),
            Err(NETWORKCORE_IMPORT_ERR_INVALID_ARGUMENT)
        );
    }
}

#[test]
fn enrollment_and_refresh_project_the_same_validated_inventory() {
    let networks = json!([{
        "id":"eu", "name":"mesh-eu", "kind":"managed", "secure_mode":true,
        "secret":"mesh-fixture-secret", "address":"10.30.0.5/24", "role":"access", "native_keys":[]
    }]);
    let enroll = json!({
        "data":{"device_id":77,"device_token":"msd_fixture", "config":{"networks":networks}}
    });
    let enrolled = call(
        NETWORKCORE_MESH_DEVICE_ENROLLED,
        FEATURES,
        &serde_json::to_vec(&enroll).unwrap(),
    )
    .unwrap();
    let refresh = call(
        NETWORKCORE_MESH_DEVICE_CONFIG,
        FEATURES,
        &serde_json::to_vec(&json!({"data":{"networks":networks}})).unwrap(),
    )
    .unwrap();
    assert_eq!(enrolled["device_id"], 77);
    assert_eq!(enrolled["device_token"], "msd_fixture");
    assert_eq!(enrolled["config"], refresh);
    let network = &refresh["networks"][0];
    assert_eq!(network["id"], "eu");
    assert_eq!(network["config"]["network"]["native_keys"], json!([]));
    assert_eq!(network["config"]["node"]["address"], "10.30.0.5/24");
    assert!(network["config"]["node"].get("private_key").is_none());
}

#[test]
fn directory_and_empty_inventory_are_valid_but_unnegotiated_data_is_not() {
    let directory = br#"{"data":{"version":1,"preferred":null,"regions":[]}}"#;
    assert_eq!(
        call(NETWORKCORE_MESH_DEVICE_DIRECTORY, &[], directory).unwrap(),
        json!({"preferred":null,"regions":[],"rejected":0})
    );
    let empty = br#"{"data":{"networks":[]}}"#;
    assert_eq!(
        call(NETWORKCORE_MESH_DEVICE_CONFIG, FEATURES, empty).unwrap(),
        json!({"networks":[],"region":null})
    );
    assert_eq!(
        call(NETWORKCORE_MESH_DEVICE_CONFIG, NO_NATIVE_KEYS, empty),
        Err(NETWORKCORE_IMPORT_ERR_UNSUPPORTED)
    );
    assert_eq!(
        call(
            NETWORKCORE_MESH_DEVICE_CONFIG,
            FEATURES,
            br#"{"data":{"networks":[],"region":{}}}"#
        ),
        Err(NETWORKCORE_IMPORT_ERR_UNRECOGNIZED)
    );
    assert_eq!(
        call(
            NETWORKCORE_MESH_DEVICE_CONFIG,
            FEATURES,
            br#"{"data":{"networks":[],"do_not_expose":"msd_fixture"}}"#
        ),
        Err(NETWORKCORE_IMPORT_ERR_UNRECOGNIZED)
    );
    assert_eq!(
        call(
            NETWORKCORE_MESH_DEVICE_CONFIG,
            REGION_FEATURES,
            br#"{"data":{"networks":[],"region":{"current":"cn","basis":"admin"}}}"#
        ),
        Err(NETWORKCORE_IMPORT_ERR_UNRECOGNIZED)
    );
}

fn project_both(args: &[u8], config: &Value) -> [Result<Value, i32>; 2] {
    let enrolled = json!({
        "data": {"device_id": 77, "device_token": "msd_fixture", "config": config}
    });
    let refreshed = json!({"data": config});
    [
        call(
            NETWORKCORE_MESH_DEVICE_ENROLLED,
            args,
            &serde_json::to_vec(&enrolled).unwrap(),
        )
        .map(|result| result["config"].clone()),
        call(
            NETWORKCORE_MESH_DEVICE_CONFIG,
            args,
            &serde_json::to_vec(&refreshed).unwrap(),
        ),
    ]
}

#[test]
fn empty_inventories_require_native_keys_in_both_feature_lists() {
    let config = json!({"networks": []});
    for args in [
        NO_NATIVE_KEYS,
        &br#"{"reply_features":[],"runtime_features":["mesh_native_keys"]}"#[..],
        &br#"{"reply_features":["mesh_native_keys"],"runtime_features":[]}"#[..],
    ] {
        for result in project_both(args, &config) {
            assert_eq!(result, Err(NETWORKCORE_IMPORT_ERR_UNSUPPORTED));
        }
    }
}

#[test]
fn device_config_rejects_a_responder_for_enrollment_and_refresh() {
    let config = json!({
        "networks": [],
        "region": {"current": null, "basis": null, "responder": {"listen": ["0.0.0.0:11013"]}}
    });
    for result in project_both(REGION_FEATURES, &config) {
        assert_eq!(result, Err(NETWORKCORE_IMPORT_ERR_UNRECOGNIZED));
    }
}

#[test]
fn device_config_returns_only_checked_nested_directory_entries() {
    let key = "B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9/AsrhtHHw=";
    let config = |borders| {
        json!({
            "networks": [],
            "region": {
                "current": null, "basis": null, "responder": null,
                "directory": {
                    "version": 1, "preferred": "eu",
                    "regions": [{"code": "eu", "subnet": "10.130.0.0/16", "borders": borders}]
                }
            }
        })
    };
    let allowed = json!({"name": "fra", "probe": "[2001:0db8::7]:11013", "key": key});
    let duplicate = json!({"name": "fra", "probe": "198.51.100.7:11013", "key": key});
    let refused = json!({"name": "loopback", "probe": "127.0.0.1:11013", "key": key});
    for result in project_both(
        REGION_FEATURES,
        &config(vec![allowed, duplicate, refused.clone()]),
    ) {
        assert_eq!(
            result.unwrap()["region"],
            json!({
                "current": null, "basis": null,
                "directory": {
                    "version": 1, "preferred": "eu",
                    "regions": [{
                        "code": "eu", "subnet": "10.130.0.0/16",
                        "borders": [{"name": "fra", "probe": "[2001:db8::7]:11013", "key": key}]
                    }]
                }
            })
        );
    }
    for result in project_both(REGION_FEATURES, &config(vec![refused])) {
        assert_eq!(result, Err(NETWORKCORE_IMPORT_ERR_UNRECOGNIZED));
    }
}

#[test]
fn ffi_checks_bounds_before_reading_body_and_initializes_output_on_failure() {
    let mut out = MaybeUninit::uninit();
    let code = unsafe {
        networkcore_import_mesh_device_codec(
            NETWORKCORE_MESH_DEVICE_CONFIG,
            FEATURES.as_ptr(),
            FEATURES.len(),
            ptr::null(),
            (1 << 20) + 1,
            out.as_mut_ptr(),
        )
    };
    assert_eq!(code, NETWORKCORE_IMPORT_ERR_TOO_LARGE);
    let out = unsafe { out.assume_init() };
    assert_eq!(out.len, 0);
    assert_eq!(out.cap, 0);
    unsafe { networkcore_import_free_buffer(out) };
}

#[test]
fn native_operations_carry_routes_and_kernel_inputs() {
    let id = "0b8335b0359dc29cc2842ac14cd4d418";
    let args = json!({"endpoint": "native_certificate", "network_id": id, "status": 204});
    assert_eq!(
        call(
            NETWORKCORE_MESH_DEVICE_ENDPOINT,
            args.to_string().as_bytes(),
            &[]
        )
        .unwrap(),
        json!({
            "method": "GET", "path": format!("/api/v5/mesh/device/native/{id}/certificate"),
            "sends_body": false, "outcome": "pending"
        })
    );
    assert_eq!(
        call(
            NETWORKCORE_MESH_DEVICE_ENDPOINT,
            br#"{"endpoint":"native_head"}"#,
            &[]
        ),
        Err(NETWORKCORE_IMPORT_ERR_INVALID_ARGUMENT)
    );
    let args = json!({"network_id": id, "kind": "page"}).to_string();
    assert_eq!(
        call(
            NETWORKCORE_MESH_DEVICE_NATIVE_CONTENT,
            args.as_bytes(),
            &[1, 2, 3]
        )
        .unwrap(),
        json!({"network_id": id, "pages": ["AQID"]})
    );
    assert_eq!(
        call(
            NETWORKCORE_MESH_DEVICE_NATIVE_GRAPH_NOTICE,
            &[],
            format!("{id}=7").as_bytes()
        )
        .unwrap(),
        json!({"graphs": [{"network_id": id, "version": 7}]})
    );
    let header = include_str!("../include/networkcore_import.h");
    for define in [
        "#define NETWORKCORE_MESH_DEVICE_CODEC_VERSION 2u",
        "#define NETWORKCORE_MESH_DEVICE_NATIVE_PARAMETERS 7u",
        "#define NETWORKCORE_MESH_DEVICE_NATIVE_HEAD 8u",
        "#define NETWORKCORE_MESH_DEVICE_NATIVE_CONTENT 9u",
        "#define NETWORKCORE_MESH_DEVICE_NATIVE_GRAPH_NOTICE 10u",
    ] {
        assert!(header.lines().any(|line| line == define), "{define}");
    }
}
