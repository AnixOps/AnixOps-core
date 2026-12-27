//! Staged mesh join through the runtime's control channel (`mesh-status.md`,
//! 暂存加入). One test: the mesh engine belongs to the process.

#![cfg(feature = "mesh")]

use engine_embedded::EmbeddedRuntime;
use serde_json::{json, Value};

fn ask(runtime: &EmbeddedRuntime, request: Value) -> Value {
    let request = serde_json::to_vec(&request).unwrap();
    serde_json::from_slice(&runtime.control_json(&request).unwrap()).unwrap()
}

#[test]
fn a_staged_join_is_confirmed_or_aborted_and_a_plain_join_is_unchanged() {
    let config = json!({
        "schema_version": 1,
        "profile_id": "p",
        "allow_mesh": true,
        "routing": {
            "outbounds": {
                "a": {"type": "direct"},
                "m": {
                    "type": "mesh",
                    "config_version": 1,
                    "network": {"name": "office", "secret": "mesh-fixture-only", "kind": "legacy"},
                    "node": {"address": "10.161.0.2/24", "role": "access"},
                    "peers": [{"server": "127.0.0.1", "port": 1}],
                },
            },
            "rules": ["FINAL,a"],
        },
    });
    let mut runtime = EmbeddedRuntime::from_json(&serde_json::to_vec(&config).unwrap()).unwrap();
    let join = json!({"cmd": "mesh_join", "network": "office", "staged": true});
    // No tunnel yet: nothing to stage into.
    assert_eq!(ask(&runtime, join.clone())["error"]["code"], "unsupported");
    runtime.start(|_: &[u8]| {}).unwrap();
    let status = || ask(&runtime, json!({"cmd": "mesh_status"}));
    let leave = json!({"cmd": "mesh_leave", "network": "office"});
    assert_eq!(ask(&runtime, leave.clone()), json!({"ok": true}));

    // Aborted: the network the join started is left again.
    let staged = ask(&runtime, join.clone());
    assert_eq!(staged["ok"], true, "{staged}");
    assert_eq!(staged["candidate"]["routes"], json!(["10.161.0.0/24"]));
    assert_eq!(status()["tunnel"]["routes"], json!([]));
    let generation = staged["candidate"]["generation"].clone();
    let abort = json!({"cmd": "mesh_abort", "generation": generation});
    assert_eq!(ask(&runtime, abort.clone()), json!({"ok": true}));
    assert_eq!(status()["network"]["state"], "not_joined");
    assert_eq!(status()["candidate"], Value::Null);
    assert_eq!(ask(&runtime, abort)["error"]["code"], "not_found");

    // Confirmed: published as the tunnel.
    let staged = ask(&runtime, join);
    let generation = staged["candidate"]["generation"].as_u64().unwrap();
    let confirm = |generation: u64| json!({"cmd": "mesh_confirm", "generation": generation});
    assert_eq!(
        ask(&runtime, confirm(generation + 1))["error"]["code"],
        "stale_candidate"
    );
    assert_eq!(ask(&runtime, confirm(generation)), json!({"ok": true}));
    assert_eq!(status()["tunnel"]["routes"], json!(["10.161.0.0/24"]));
    assert_eq!(status()["candidate"], Value::Null);

    // A new tunnel is out of staged mode: a plain join answers as before.
    runtime.stop();
    let mut runtime = EmbeddedRuntime::from_json(&serde_json::to_vec(&config).unwrap()).unwrap();
    runtime.start(|_: &[u8]| {}).unwrap();
    for plain in [
        json!({"cmd": "mesh_join", "network": "office"}),
        json!({"cmd": "mesh_join", "network": "office", "staged": false}),
    ] {
        assert_eq!(ask(&runtime, plain), json!({"ok": true}));
    }
    let status = ask(&runtime, json!({"cmd": "mesh_status"}));
    assert_eq!(status["tunnel"]["routes"], json!(["10.161.0.0/24"]));
    assert!(status.get("candidate").is_none());
    ask(&runtime, json!({"cmd": "mesh_engine_stop"}));
    runtime.stop();
}
