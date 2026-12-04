#![cfg(feature = "control-device-codec")]

use std::mem::MaybeUninit;
use std::ptr;

use node_import::ffi::*;
use serde_json::{json, Value};

const FEATURES: &[u8] =
    br#"{"reply_features":["mesh_native_keys"],"runtime_features":["mesh_native_keys"]}"#;
const NO_NATIVE_KEYS: &[u8] = br#"{"reply_features":[],"runtime_features":[]}"#;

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
    assert_eq!(networkcore_import_mesh_device_codec_version(), 1);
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
            br#"{"reply_features":["mesh_region_probe"],"runtime_features":["mesh_native_keys"]}"#,
            br#"{"data":{"networks":[],"region":{"current":"cn","basis":"admin"}}}"#
        ),
        Err(NETWORKCORE_IMPORT_ERR_UNRECOGNIZED)
    );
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
