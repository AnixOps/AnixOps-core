//! C ABI contract tests, calling the exported symbols the way Swift does.

#[cfg(feature = "local-proxy")]
#[path = "../../engine-outbound/tests/support/free_port.rs"]
mod free_port;
#[cfg(feature = "local-proxy")]
use free_port::free_port;

use std::ffi::c_void;
use std::net::UdpSocket;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use engine_embedded::ffi::*;

const DIRECT_CONFIG: &str =
    r#"{"schema_version":1,"profile_id":"test-direct","outbound":{"type":"direct"}}"#;

fn init(config: &str) -> (i32, *mut NetworkCoreRuntime) {
    let mut handle = ptr::null_mut();
    let code = unsafe { networkcore_ios_runtime_init(config.as_ptr(), config.len(), &mut handle) };
    (code, handle)
}

fn status_json(handle: *mut NetworkCoreRuntime) -> serde_json::Value {
    let mut buffer = NetworkCoreBuffer {
        ptr: ptr::null_mut(),
        len: 0,
        cap: 0,
    };
    let code = unsafe { networkcore_ios_runtime_collect_status(handle, &mut buffer) };
    assert_eq!(code, NETWORKCORE_IOS_OK);
    let bytes = unsafe { std::slice::from_raw_parts(buffer.ptr, buffer.len) }.to_vec();
    unsafe { networkcore_ios_runtime_free_buffer(buffer) };
    serde_json::from_slice(&bytes).unwrap()
}

extern "C" fn count_packets(context: *mut c_void, _packet: *const u8, _len: usize) {
    let counter = unsafe { &*(context as *const AtomicUsize) };
    counter.fetch_add(1, Ordering::Relaxed);
}

#[test]
fn versions_match_the_swift_handshake() {
    assert_eq!(networkcore_ios_abi_version(), 1);
    assert_eq!(networkcore_ios_schema_version(), 1);
    assert_eq!(networkcore_ios_feature_set_version(), 11);
}

#[test]
fn init_rejects_bad_input_with_stable_codes() {
    let mut handle = ptr::null_mut();
    assert_eq!(
        unsafe { networkcore_ios_runtime_init(ptr::null(), 10, &mut handle) },
        NETWORKCORE_IOS_ERR_INVALID_ARGUMENT
    );
    assert!(handle.is_null());
    assert_eq!(
        unsafe {
            networkcore_ios_runtime_init(
                DIRECT_CONFIG.as_ptr(),
                DIRECT_CONFIG.len(),
                ptr::null_mut(),
            )
        },
        NETWORKCORE_IOS_ERR_INVALID_ARGUMENT
    );

    let (code, handle) = init("not json");
    assert_eq!(code, NETWORKCORE_IOS_ERR_CONFIG_REJECTED);
    assert!(handle.is_null());

    let (code, _) = init(r#"{"schema_version":2,"profile_id":"p","outbound":{"type":"direct"}}"#);
    assert_eq!(code, NETWORKCORE_IOS_ERR_SCHEMA_MISMATCH);

    let (code, _) =
        init(r#"{"schema_version":1,"profile_id":"p","outbound":{"type":"direct"},"extra":1}"#);
    assert_eq!(code, NETWORKCORE_IOS_ERR_CONFIG_REJECTED);

    let (code, _) =
        init(r#"{"schema_version":1,"profile_id":"bad id/../","outbound":{"type":"direct"}}"#);
    assert_eq!(code, NETWORKCORE_IOS_ERR_CONFIG_REJECTED);

    let (code, _) = init(
        r#"{"schema_version":1,"profile_id":"p","outbound":{"type":"shadowsocks","server":"example.com","port":8388,"method":"aes-256-cfb","password":"x"}}"#,
    );
    assert_eq!(code, NETWORKCORE_IOS_ERR_CONFIG_REJECTED);

    let (code, _) = init(
        r#"{"schema_version":1,"profile_id":"p","outbound":{"type":"shadowsocks","server":"example.com","port":8388,"method":"2022-blake3-aes-128-gcm","password":"c2hvcnQ="}}"#,
    );
    assert_eq!(code, NETWORKCORE_IOS_ERR_CONFIG_REJECTED);

    let (code, _) = init(r#"{"schema_version":1,"profile_id":"p","outbound":{"server":"x"}}"#);
    assert_eq!(code, NETWORKCORE_IOS_ERR_CONFIG_REJECTED);
}

#[test]
fn replacing_runtime_borrows_a_live_predecessor_and_creates_a_new_handle() {
    let replace = |previous, out| unsafe {
        networkcore_ios_runtime_init_replacing(
            DIRECT_CONFIG.as_ptr(),
            DIRECT_CONFIG.len(),
            previous,
            out,
        )
    };
    let mut next = ptr::null_mut();
    assert_eq!(
        replace(ptr::null_mut(), &mut next),
        NETWORKCORE_IOS_ERR_INVALID_ARGUMENT
    );
    assert!(next.is_null());

    let (code, previous) = init(DIRECT_CONFIG);
    assert_eq!(code, NETWORKCORE_IOS_OK);
    assert_eq!(replace(previous, &mut next), NETWORKCORE_IOS_OK);
    assert!(!next.is_null());
    assert_ne!(next, previous);
    unsafe { networkcore_ios_runtime_free_handle(previous) };
    assert!(status_json(next).is_object());
    unsafe { networkcore_ios_runtime_free_handle(next) };
}

#[cfg(feature = "mesh")]
#[test]
fn a_managed_only_tunnel_can_start_empty_enroll_and_withdraw() {
    use serde_json::json;

    struct LiveHandle(*mut NetworkCoreRuntime);
    impl Drop for LiveHandle {
        fn drop(&mut self) {
            unsafe { networkcore_ios_runtime_free_handle(self.0) };
        }
    }

    // Routing requires an outbound at construction, but the final rule
    // refuses ordinary traffic. No mesh networks come from the profile.
    let (code, handle) = init(
        r#"{"schema_version":1,"profile_id":"managed-only","allow_mesh":true,"routing":{"outbounds":{"bootstrap":{"type":"direct"}},"rules":["FINAL,REJECT"],"groups":[]}}"#,
    );
    assert_eq!(code, NETWORKCORE_IOS_OK);
    let received = AtomicUsize::new(0);
    let handle = LiveHandle(handle);
    let query = |request: &str| {
        let (code, answer) = control(handle.0, request);
        assert_eq!(code, NETWORKCORE_IOS_OK);
        answer.unwrap()
    };
    let generation = r#"{"cmd":"mesh_managed_generation"}"#;
    assert_eq!(query(generation)["error"]["code"], "unsupported");

    let context = (&received as *const AtomicUsize)
        .cast_mut()
        .cast::<c_void>();
    assert_eq!(
        unsafe { networkcore_ios_runtime_start_tunnel(handle.0, Some(count_packets), context) },
        NETWORKCORE_IOS_OK
    );
    let snapshot = || query(r#"{"cmd":"mesh_status"}"#);
    assert_eq!(snapshot()["tunnel"]["routes"], json!([]));
    let read = query(generation);
    let epoch = read["epoch"].as_str().unwrap();
    assert_eq!(read["revision"], 0);
    let apply = |revision, request, networks, retire| {
        let command = json!({
            "cmd": "mesh_apply_managed_generation",
            "epoch": epoch,
            "owner": "test-device-session",
            "expected_revision": revision,
            "request_id": request,
            "networks": networks,
            "retire": retire
        });
        query(&command.to_string())
    };
    let enrolled = json!([{
        "id": "region-1",
        "config": {
            "config_version": 1,
            "network": {"name": "office", "secret": "test-secret", "kind": "managed", "native_keys": []},
            "node": {
                "address": "10.88.0.2/24", "role": "access", "instance_id": "test-device",
                "private_key": outbound_mesh::config::encode_key(&[9; 32])
            },
            "peers": [{"server":"127.0.0.1", "port":1}]
        }
    }]);
    assert_eq!(
        apply(0, "enroll", enrolled, false),
        json!({"ok":true,"revision":1})
    );
    assert_eq!(snapshot()["tunnel"]["routes"], json!(["10.88.0.0/24"]));
    assert_eq!(
        apply(0, "stale", json!([]), true)["error"]["code"],
        "managed_revision_conflict"
    );
    assert_eq!(snapshot()["tunnel"]["routes"], json!(["10.88.0.0/24"]));
    assert_eq!(
        apply(1, "withdraw", json!([]), true),
        json!({"ok":true,"revision":2})
    );
    assert_eq!(snapshot()["tunnel"]["routes"], json!([]));
    assert_eq!(
        unsafe { networkcore_ios_runtime_stop_tunnel(handle.0) },
        NETWORKCORE_IOS_OK
    );
}

#[cfg(all(feature = "mesh", feature = "wireguard"))]
#[test]
fn a_packet_only_runtime_requires_a_fresh_native_tunnel() {
    let (code, previous) = init(DIRECT_CONFIG);
    assert_eq!(code, NETWORKCORE_IOS_OK);
    let key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    let config = format!(
        r#"{{"schema_version":1,"profile_id":"p","outbound":{{"type":"wireguard","private_key":"{key}","peer_public_key":"{key}","server":"192.0.2.1","port":51820}}}}"#
    );
    let mut next = ptr::null_mut();
    assert_eq!(
        unsafe {
            networkcore_ios_runtime_init_replacing(
                config.as_ptr(),
                config.len(),
                previous,
                &mut next,
            )
        },
        NETWORKCORE_IOS_ERR_INVALID_ARGUMENT
    );
    assert!(next.is_null());
    unsafe { networkcore_ios_runtime_free_handle(previous) };
}

#[test]
fn unknown_outbound_types_are_rejected_by_the_registry() {
    for kind in ["no-such-protocol", "Direct", ""] {
        let config = format!(
            r#"{{"schema_version":1,"profile_id":"p","outbound":{{"type":"{kind}","server":"192.0.2.1","port":1}}}}"#
        );
        let (code, handle) = init(&config);
        assert_eq!(code, NETWORKCORE_IOS_ERR_CONFIG_REJECTED, "{kind}");
        assert!(handle.is_null());
    }
}

#[test]
fn supported_types_follow_cargo_features() {
    let types = engine_embedded::protocols::supported_types();
    assert!(types.contains(&"direct"));
    assert_eq!(
        types.contains(&"shadowsocks"),
        cfg!(feature = "shadowsocks")
    );
    assert_eq!(types.contains(&"http"), cfg!(feature = "http"));
    assert_eq!(types.contains(&"hysteria2"), cfg!(feature = "hysteria2"));
    assert_eq!(types.contains(&"mieru"), cfg!(feature = "mieru"));
    assert_eq!(types.contains(&"snell"), cfg!(feature = "snell"));
    assert_eq!(types.contains(&"socks"), cfg!(feature = "socks"));
    assert_eq!(types.contains(&"trojan"), cfg!(feature = "trojan"));
    assert_eq!(types.contains(&"tuic"), cfg!(feature = "tuic"));
    assert_eq!(types.contains(&"vless"), cfg!(feature = "vless"));
    assert_eq!(types.contains(&"vmess"), cfg!(feature = "vmess"));
    assert_eq!(types.contains(&"wireguard"), cfg!(feature = "wireguard"));
}

#[cfg(feature = "wireguard")]
#[test]
fn wireguard_can_be_a_routed_node() {
    let key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    // A routed node needs its interface address.
    let config = |extra: &str| {
        format!(
            r#"{{"schema_version":1,"profile_id":"p","routing":{{"outbounds":{{"wg":{{"type":"wireguard","private_key":"{key}","peer_public_key":"{key}","server":"192.0.2.1","port":51820{extra}}}}},"rules":["IP-CIDR,10.0.0.0/8,wg","FINAL,DIRECT"]}}}}"#
        )
    };
    let (code, handle) = init(&config(""));
    assert_eq!(code, NETWORKCORE_IOS_ERR_CONFIG_REJECTED);
    assert!(handle.is_null());

    let (code, handle) = init(&config(
        r#","local_address":["10.7.0.2/32"],"allowed_ips":["10.0.0.0/8"]"#,
    ));
    assert_eq!(code, NETWORKCORE_IOS_OK);
    assert!(!handle.is_null());
    unsafe { networkcore_ios_runtime_free_handle(handle) };
}

/// A whole-device WireGuard tunnel answers the client's network change
/// requests with the fields it decodes, and refuses flow commands.
#[cfg(feature = "wireguard")]
#[test]
fn whole_device_wireguard_answers_network_changes() {
    let key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    let config = format!(
        r#"{{"schema_version":1,"profile_id":"p","outbound":{{"type":"wireguard","private_key":"{key}","peer_public_key":"{key}","server":"192.0.2.1","port":51820}}}}"#
    );
    let (code, handle) = init(&config);
    assert_eq!(code, NETWORKCORE_IOS_OK);

    // Before the tunnel starts there is no socket to move.
    let (code, answer) = control(handle, r#"{"cmd":"reset_network"}"#);
    assert_eq!(code, NETWORKCORE_IOS_OK);
    let answer = answer.unwrap();
    assert_eq!(answer["reset"], 0);
    assert_eq!(answer["closed"], 0);

    let (code, answer) = control(handle, r#"{"cmd":"set_network","type":"wifi"}"#);
    assert_eq!(code, NETWORKCORE_IOS_OK);
    assert_eq!(answer.unwrap()["changed"], false);
    let (code, _) = control(handle, r#"{"cmd":"set_network","type":"satellite"}"#);
    assert_eq!(code, NETWORKCORE_IOS_ERR_INVALID_ARGUMENT);

    let (code, answer) = control(handle, r#"{"cmd":"connections"}"#);
    assert_eq!(code, NETWORKCORE_IOS_ERR_INVALID_ARGUMENT);
    assert!(answer.is_none());
    unsafe { networkcore_ios_runtime_free_handle(handle) };
}

#[cfg(feature = "shadowsocks")]
#[test]
fn shadowsocks_config_is_accepted_and_status_hides_the_key() {
    let password = "AAECAwQFBgcICQoLDA0ODw==";
    let config = format!(
        r#"{{"schema_version":1,"profile_id":"node-1","outbound":{{"type":"shadowsocks","server":"192.0.2.10","port":8388,"method":"2022-blake3-aes-128-gcm","password":"{password}"}}}}"#
    );
    let (code, handle) = init(&config);
    assert_eq!(code, NETWORKCORE_IOS_OK);
    assert!(!handle.is_null());

    let status = status_json(handle);
    assert_eq!(status["profile_id"], "node-1");
    assert_eq!(status["outbound"], "shadowsocks-2022");
    assert_eq!(status["state"], "initialized");
    assert!(!status.to_string().contains(password));
    assert!(!status.to_string().contains("192.0.2.10"));

    unsafe { networkcore_ios_runtime_free_handle(handle) };
}

#[cfg(feature = "vless")]
const VLESS_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
#[cfg(feature = "vless")]
const REALITY_PUBLIC_KEY: &str = "Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw";

#[cfg(feature = "vless")]
fn vless_config(flow: &str, uuid: &str, public_key: &str, short_id: &str) -> String {
    format!(
        r#"{{"schema_version":1,"profile_id":"node-2","outbound":{{"type":"vless","server":"192.0.2.20","port":443,"uuid":"{uuid}","flow":"{flow}","reality":{{"server_name":"www.example.com","public_key":"{public_key}","short_id":"{short_id}"}}}}}}"#
    )
}

#[cfg(feature = "vless")]
#[test]
fn vless_reality_config_is_accepted_and_status_hides_credentials() {
    for flow in ["xtls-rprx-vision", ""] {
        let (code, handle) = init(&vless_config(
            flow,
            VLESS_UUID,
            REALITY_PUBLIC_KEY,
            "6ba85179e30d4fc2",
        ));
        assert_eq!(code, NETWORKCORE_IOS_OK, "flow {flow:?}");
        let status = status_json(handle).to_string();
        assert!(status.contains(r#""outbound":"vless""#));
        assert!(!status.contains(VLESS_UUID));
        assert!(!status.contains(REALITY_PUBLIC_KEY));
        assert!(!status.contains("6ba85179e30d4fc2"));
        assert!(!status.contains("192.0.2.20"));
        unsafe { networkcore_ios_runtime_free_handle(handle) };
    }
}

#[cfg(feature = "vless")]
#[test]
fn invalid_vless_reality_settings_are_rejected() {
    for config in [
        vless_config("xtls-rprx-vision", "not-a-uuid", REALITY_PUBLIC_KEY, ""),
        vless_config("xtls-rprx-direct", VLESS_UUID, REALITY_PUBLIC_KEY, ""),
        vless_config("", VLESS_UUID, "c2hvcnQ", ""),
        vless_config("", VLESS_UUID, REALITY_PUBLIC_KEY, "0011223344556677889"),
        vless_config("", VLESS_UUID, REALITY_PUBLIC_KEY, "zz"),
    ] {
        let (code, handle) = init(&config);
        assert_eq!(code, NETWORKCORE_IOS_ERR_CONFIG_REJECTED, "{config}");
        assert!(handle.is_null());
    }

    let (code, _) = init(
        r#"{"schema_version":1,"profile_id":"p","outbound":{"type":"vless","server":"192.0.2.20","port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","reality":{"server_name":"www.example.com","public_key":"Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw","spider_x":"/"}}}"#,
    );
    assert_eq!(code, NETWORKCORE_IOS_ERR_CONFIG_REJECTED);
}

extern "C" fn count_batches(context: *mut c_void, packets: *const NetworkCorePacket, count: usize) {
    assert!(!packets.is_null() && (1..=64).contains(&count));
    let counter = unsafe { &*(context as *const AtomicUsize) };
    counter.fetch_add(count, Ordering::Relaxed);
}

#[test]
fn batched_packet_io_reports_what_was_queued() {
    let (code, handle) = init(DIRECT_CONFIG);
    assert_eq!(code, NETWORKCORE_IOS_OK);
    let packets = Box::new(AtomicUsize::new(0));
    let context = &*packets as *const AtomicUsize as *mut c_void;

    assert_eq!(
        unsafe { networkcore_ios_runtime_start_tunnel_batched(handle, None, context) },
        NETWORKCORE_IOS_ERR_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe {
            networkcore_ios_runtime_start_tunnel_batched(handle, Some(count_batches), context)
        },
        NETWORKCORE_IOS_OK
    );
    assert_eq!(status_json(handle)["state"], "running");

    let junk = [0u8; 20];
    let batch = [
        NetworkCorePacket {
            ptr: junk.as_ptr(),
            len: junk.len(),
        },
        NetworkCorePacket {
            ptr: ptr::null(),
            len: 20,
        },
        NetworkCorePacket {
            ptr: junk.as_ptr(),
            len: junk.len(),
        },
    ];
    let mut accepted = 0usize;
    assert_eq!(
        unsafe {
            networkcore_ios_runtime_input_packets(
                handle,
                batch.as_ptr(),
                batch.len(),
                &mut accepted,
            )
        },
        NETWORKCORE_IOS_ERR_PACKET_DROPPED
    );
    assert_eq!(accepted, 2);
    assert_eq!(
        unsafe {
            networkcore_ios_runtime_input_packets(handle, batch.as_ptr(), 1, ptr::null_mut())
        },
        NETWORKCORE_IOS_OK
    );
    assert_eq!(
        unsafe { networkcore_ios_runtime_input_packets(handle, ptr::null(), 1, &mut accepted) },
        NETWORKCORE_IOS_ERR_INVALID_ARGUMENT
    );

    assert_eq!(
        unsafe { networkcore_ios_runtime_stop_tunnel(handle) },
        NETWORKCORE_IOS_OK
    );
    unsafe { networkcore_ios_runtime_free_handle(handle) };
}

#[test]
fn lifecycle_is_idempotent_and_null_safe() {
    let (code, handle) = init(DIRECT_CONFIG);
    assert_eq!(code, NETWORKCORE_IOS_OK);

    let packets = Box::new(AtomicUsize::new(0));
    let context = &*packets as *const AtomicUsize as *mut c_void;

    assert_eq!(
        unsafe { networkcore_ios_runtime_start_tunnel(handle, None, context) },
        NETWORKCORE_IOS_ERR_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe { networkcore_ios_runtime_start_tunnel(handle, Some(count_packets), context) },
        NETWORKCORE_IOS_OK
    );
    assert_eq!(
        unsafe { networkcore_ios_runtime_start_tunnel(handle, Some(count_packets), context) },
        NETWORKCORE_IOS_ERR_INVALID_ARGUMENT
    );
    assert_eq!(status_json(handle)["state"], "running");
    assert_eq!(status_json(handle)["last_error"], "invalid_argument");

    // Not an IP packet: accepted into the queue, then discarded by the stack.
    let junk = [0u8; 20];
    assert_eq!(
        unsafe { networkcore_ios_runtime_input_packet(handle, junk.as_ptr(), junk.len()) },
        NETWORKCORE_IOS_OK
    );
    assert_eq!(
        unsafe { networkcore_ios_runtime_input_packet(handle, ptr::null(), 20) },
        NETWORKCORE_IOS_ERR_INVALID_ARGUMENT
    );

    assert_eq!(
        unsafe { networkcore_ios_runtime_stop_tunnel(handle) },
        NETWORKCORE_IOS_OK
    );
    assert_eq!(
        unsafe { networkcore_ios_runtime_stop_tunnel(handle) },
        NETWORKCORE_IOS_OK
    );
    assert_eq!(status_json(handle)["state"], "stopped");
    assert_eq!(
        unsafe { networkcore_ios_runtime_input_packet(handle, junk.as_ptr(), junk.len()) },
        NETWORKCORE_IOS_ERR_PACKET_DROPPED
    );

    unsafe { networkcore_ios_runtime_free_handle(handle) };
    unsafe { networkcore_ios_runtime_free_handle(ptr::null_mut()) };
    assert_eq!(
        unsafe { networkcore_ios_runtime_stop_tunnel(ptr::null_mut()) },
        NETWORKCORE_IOS_ERR_INVALID_ARGUMENT
    );
    unsafe {
        networkcore_ios_runtime_free_buffer(NetworkCoreBuffer {
            ptr: ptr::null_mut(),
            len: 0,
            cap: 0,
        })
    };
    drop(packets);
}

fn control(handle: *mut NetworkCoreRuntime, request: &str) -> (i32, Option<serde_json::Value>) {
    let mut buffer = NetworkCoreBuffer {
        ptr: ptr::null_mut(),
        len: 0,
        cap: 0,
    };
    let code = unsafe {
        networkcore_ios_runtime_control(handle, request.as_ptr(), request.len(), &mut buffer)
    };
    let answer = (!buffer.ptr.is_null() && buffer.len > 0).then(|| {
        let bytes = unsafe { std::slice::from_raw_parts(buffer.ptr, buffer.len) };
        serde_json::from_slice(bytes).unwrap()
    });
    unsafe { networkcore_ios_runtime_free_buffer(buffer) };
    (code, answer)
}

#[test]
fn control_answers_json_and_rejects_bad_requests() {
    let (code, handle) = init(DIRECT_CONFIG);
    assert_eq!(code, NETWORKCORE_IOS_OK);

    let (code, traffic) = control(handle, r#"{"cmd":"traffic"}"#);
    assert_eq!(code, NETWORKCORE_IOS_OK);
    let traffic = traffic.unwrap();
    assert_eq!(traffic["upload_total"], 0);
    assert_eq!(traffic["active"], 0);

    let (code, list) = control(handle, r#"{"cmd":"connections"}"#);
    assert_eq!(code, NETWORKCORE_IOS_OK);
    let list = list.unwrap();
    assert!(list["active"].as_array().unwrap().is_empty());
    assert!(list["closed"].as_array().unwrap().is_empty());

    let (code, closed) = control(handle, r#"{"cmd":"close_connection","id":7}"#);
    assert_eq!(code, NETWORKCORE_IOS_OK);
    assert_eq!(closed.unwrap()["closed"], false);

    let (code, answer) = control(handle, r#"{"cmd":"unknown"}"#);
    assert_eq!(code, NETWORKCORE_IOS_ERR_INVALID_ARGUMENT);
    assert!(answer.is_none());
    let (code, _) = control(handle, "");
    assert_eq!(code, NETWORKCORE_IOS_ERR_INVALID_ARGUMENT);
    let (code, _) = control(ptr::null_mut(), r#"{"cmd":"traffic"}"#);
    assert_eq!(code, NETWORKCORE_IOS_ERR_INVALID_ARGUMENT);
    let request = r#"{"cmd":"traffic"}"#;
    let code = unsafe {
        networkcore_ios_runtime_control(handle, request.as_ptr(), request.len(), ptr::null_mut())
    };
    assert_eq!(code, NETWORKCORE_IOS_ERR_INVALID_ARGUMENT);

    unsafe { networkcore_ios_runtime_free_handle(handle) };
}

/// The handle as a `Send` value, as Swift passes it between threads.
#[derive(Clone, Copy)]
struct Shared(*mut NetworkCoreRuntime);
// SAFETY: every exported call takes the runtime's own lock.
unsafe impl Send for Shared {}

fn probe_latency(handle: Shared) -> (i32, Option<serde_json::Value>) {
    control(handle.0, r#"{"cmd":"path_latency","timeout_ms":3000}"#)
}

#[test]
fn path_latency_waits_for_the_network_without_blocking_the_runtime() {
    // A DNS server that answers only when the test lets it.
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let config = format!(
        r#"{{"schema_version":1,"profile_id":"latency","outbound":{{"type":"direct"}},"dns":{{"servers":[{{"name":"held","url":"udp://{}","via":"direct"}}]}}}}"#,
        server.local_addr().unwrap()
    );
    let (code, handle) = init(&config);
    assert_eq!(code, NETWORKCORE_IOS_OK);
    let packets = Box::new(AtomicUsize::new(0));
    let context = &*packets as *const AtomicUsize as *mut c_void;
    assert_eq!(
        unsafe { networkcore_ios_runtime_start_tunnel(handle, Some(count_packets), context) },
        NETWORKCORE_IOS_OK
    );

    let shared = Shared(handle);
    let probe = std::thread::spawn(move || probe_latency(shared));
    // The query arriving shows that the probe is waiting for the answer.
    let mut query = [0u8; 512];
    let (length, from) = server.recv_from(&mut query).unwrap();

    let junk = [0u8; 20];
    let packet = NetworkCorePacket {
        ptr: junk.as_ptr(),
        len: junk.len(),
    };
    let mut accepted = 0usize;
    assert_eq!(
        unsafe { networkcore_ios_runtime_input_packets(handle, &packet, 1, &mut accepted) },
        NETWORKCORE_IOS_OK
    );
    assert_eq!(accepted, 1);
    let (code, _) = control(handle, r#"{"cmd":"traffic"}"#);
    assert_eq!(code, NETWORKCORE_IOS_OK);
    assert_eq!(
        unsafe { networkcore_ios_runtime_stop_tunnel(handle) },
        NETWORKCORE_IOS_OK
    );
    assert!(!probe.is_finished());

    // Answered only now: had any call above waited for the probe, the row
    // would hold `timeout` instead of a time.
    query[2] |= 0x80;
    server.send_to(&query[..length], from).unwrap();
    let (code, answer) = probe.join().unwrap();
    assert_eq!(code, NETWORKCORE_IOS_OK);
    let answer = answer.unwrap();
    assert!(answer["gateway"].is_null());
    assert!(answer["dns"][0]["ms"].is_u64(), "{answer}");

    unsafe { networkcore_ios_runtime_free_handle(handle) };
}

fn viewer(request: &str) -> (i32, serde_json::Value) {
    let mut buffer = NetworkCoreBuffer {
        ptr: ptr::null_mut(),
        len: 0,
        cap: 0,
    };
    let code =
        unsafe { networkcore_ios_capture_viewer(request.as_ptr(), request.len(), &mut buffer) };
    let bytes = unsafe { std::slice::from_raw_parts(buffer.ptr, buffer.len) }.to_vec();
    unsafe { networkcore_ios_runtime_free_buffer(buffer) };
    (code, serde_json::from_slice(&bytes).unwrap())
}

#[test]
fn capture_viewer_needs_no_runtime_and_explains_refusals() {
    let (code, status) = viewer(r#"{"cmd":"capture"}"#);
    assert_eq!(code, NETWORKCORE_IOS_OK);
    assert_eq!(status["enabled"], false);
    let (code, listed) = viewer(r#"{"cmd":"connections"}"#);
    assert_eq!(code, NETWORKCORE_IOS_OK);
    assert!(listed["closed"].is_array());

    let (code, answer) = viewer(r#"{"cmd":"set_capture","enabled":true}"#);
    assert_eq!(code, NETWORKCORE_IOS_ERR_INVALID_ARGUMENT);
    assert_eq!(
        answer["error"],
        "the capture viewer only opens saved sessions"
    );
    let (code, answer) = viewer(r#"{"cmd":"capture_sessions"}"#);
    assert_eq!(code, NETWORKCORE_IOS_ERR_INVALID_ARGUMENT);
    assert_eq!(answer["error"], "capture storage is not set");
    let (code, _) = viewer(r#"{"cmd":"close_all"}"#);
    assert_eq!(code, NETWORKCORE_IOS_ERR_INVALID_ARGUMENT);

    let mut buffer = NetworkCoreBuffer {
        ptr: ptr::null_mut(),
        len: 0,
        cap: 0,
    };
    let code = unsafe { networkcore_ios_capture_viewer(ptr::null(), 0, &mut buffer) };
    assert_eq!(code, NETWORKCORE_IOS_ERR_INVALID_ARGUMENT);
    unsafe { networkcore_ios_runtime_free_buffer(buffer) };
    let code = unsafe { networkcore_ios_capture_viewer(b"{}".as_ptr(), 2, ptr::null_mut()) };
    assert_eq!(code, NETWORKCORE_IOS_ERR_INVALID_ARGUMENT);
}

#[test]
fn header_declares_every_exported_symbol() {
    let header = include_str!("../include/networkcore_ios_runtime.h");
    for symbol in [
        "networkcore_ios_abi_version",
        "networkcore_ios_schema_version",
        "networkcore_ios_feature_set_version",
        "networkcore_ios_runtime_init",
        "networkcore_ios_runtime_init_replacing",
        "networkcore_ios_runtime_start_tunnel",
        "networkcore_ios_runtime_input_packet",
        "networkcore_ios_runtime_start_tunnel_batched",
        "networkcore_ios_runtime_input_packets",
        "networkcore_ios_runtime_stop_tunnel",
        "networkcore_ios_runtime_collect_status",
        "networkcore_ios_runtime_control",
        "networkcore_ios_measure_delay",
        "networkcore_ios_checkup",
        "networkcore_ios_mitm_inspect_plugin",
        "networkcore_ios_decode_body",
        "networkcore_ios_capture_viewer",
        "networkcore_ios_set_bound_interface",
        "networkcore_ios_runtime_free_buffer",
        "networkcore_ios_runtime_free_handle",
    ] {
        assert!(
            header.contains(&format!("{symbol}(")),
            "header is missing {symbol}"
        );
    }
    for (name, value) in [
        ("NETWORKCORE_IOS_OK", NETWORKCORE_IOS_OK),
        (
            "NETWORKCORE_IOS_ERR_SCHEMA_MISMATCH",
            NETWORKCORE_IOS_ERR_SCHEMA_MISMATCH,
        ),
        (
            "NETWORKCORE_IOS_ERR_INVALID_ARGUMENT",
            NETWORKCORE_IOS_ERR_INVALID_ARGUMENT,
        ),
        (
            "NETWORKCORE_IOS_ERR_CONFIG_REJECTED",
            NETWORKCORE_IOS_ERR_CONFIG_REJECTED,
        ),
        (
            "NETWORKCORE_IOS_ERR_PANIC_CAUGHT",
            NETWORKCORE_IOS_ERR_PANIC_CAUGHT,
        ),
        (
            "NETWORKCORE_IOS_ERR_PACKET_DROPPED",
            NETWORKCORE_IOS_ERR_PACKET_DROPPED,
        ),
        (
            "NETWORKCORE_IOS_ERR_DELAY_TIMEOUT",
            NETWORKCORE_IOS_ERR_DELAY_TIMEOUT,
        ),
        (
            "NETWORKCORE_IOS_ERR_DELAY_FAILED",
            NETWORKCORE_IOS_ERR_DELAY_FAILED,
        ),
    ] {
        // Compare whole lines: Windows checkouts may use CRLF.
        let define = format!("#define {name} {value}");
        assert!(
            header.lines().any(|line| line.trim_end() == define),
            "header value for {name}"
        );
    }
}

#[cfg(feature = "shadowsocks")]
#[test]
fn routing_config_is_accepted_and_status_hides_rules_and_keys() {
    let password = "AAECAwQFBgcICQoLDA0ODw==";
    let config = format!(
        r#"{{"schema_version":1,"profile_id":"routed","routing":{{"outbounds":{{"hk-1":{{"type":"shadowsocks","server":"192.0.2.10","port":8388,"method":"2022-blake3-aes-128-gcm","password":"{password}"}}}},"rules":["IP-CIDR,10.0.0.0/8,DIRECT,no-resolve","DOMAIN-SUFFIX,secret-rule.example,Proxy","FINAL,Proxy"],"groups":[{{"id":"Proxy","type":"select","members":["hk-1","DIRECT"]}}]}}}}"#
    );
    let (code, handle) = init(&config);
    assert_eq!(code, NETWORKCORE_IOS_OK);

    let status = status_json(handle).to_string();
    assert!(status.contains(r#""outbound":"routed""#));
    assert!(!status.contains(password));
    assert!(!status.contains("192.0.2.10"));
    assert!(!status.contains("secret-rule"));

    unsafe { networkcore_ios_runtime_free_handle(handle) };
}

#[test]
fn routing_config_rejects_ambiguous_or_invalid_sections() {
    let routing = r#""routing":{"outbounds":{"direct-node":{"type":"direct"}},"rules":["FINAL,direct-node"]}"#;

    let (code, handle) = init(&format!(
        r#"{{"schema_version":1,"profile_id":"p",{routing}}}"#
    ));
    assert_eq!(code, NETWORKCORE_IOS_OK);
    unsafe { networkcore_ios_runtime_free_handle(handle) };

    let (code, _) = init(&format!(
        r#"{{"schema_version":1,"profile_id":"p","outbound":{{"type":"direct"}},{routing}}}"#
    ));
    assert_eq!(code, NETWORKCORE_IOS_ERR_CONFIG_REJECTED);

    let (code, _) = init(r#"{"schema_version":1,"profile_id":"p"}"#);
    assert_eq!(code, NETWORKCORE_IOS_ERR_CONFIG_REJECTED);

    let (code, _) = init(
        r#"{"schema_version":1,"profile_id":"p","routing":{"outbounds":{"hk-1":{"type":"direct"}},"rules":["DOMAIN,a.example,missing"]}}"#,
    );
    assert_eq!(code, NETWORKCORE_IOS_ERR_CONFIG_REJECTED);

    let (code, _) = init(
        r#"{"schema_version":1,"profile_id":"p","routing":{"outbounds":{"bad id":{"type":"direct"}},"rules":["FINAL,DIRECT"]}}"#,
    );
    assert_eq!(code, NETWORKCORE_IOS_ERR_CONFIG_REJECTED);
}

#[cfg(feature = "local-proxy")]
fn measure_delay(config: &str, url: &str, timeout_ms: u32) -> (i32, u32) {
    let mut millis = u32::MAX;
    let code = unsafe {
        networkcore_ios_measure_delay(
            config.as_ptr(),
            config.len(),
            url.as_ptr(),
            url.len(),
            timeout_ms,
            &mut millis,
        )
    };
    (code, millis)
}

/// Serves one fixed reply to every request on loopback.
#[cfg(feature = "local-proxy")]
fn http_server(reply: &'static [u8]) -> std::net::SocketAddr {
    use std::io::{Read, Write};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            std::thread::spawn(move || {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut byte).unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(byte[0]);
                }
                let _ = stream.write_all(reply);
                let _ = stream.read(&mut byte);
            });
        }
    });
    addr
}

#[cfg(feature = "local-proxy")]
#[test]
fn measure_delay_reports_milliseconds_through_the_outbound() {
    let server = http_server(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
    let (code, millis) = measure_delay(
        DIRECT_CONFIG,
        &format!("http://{server}/generate_204"),
        10_000,
    );
    assert_eq!(code, NETWORKCORE_IOS_OK);
    assert!((1..10_000).contains(&millis));
}

#[cfg(feature = "local-proxy")]
#[test]
fn measure_delay_maps_failures_to_stable_codes() {
    let not_http = http_server(b"SSH-2.0-OpenSSH_9.6\r\n");
    assert_eq!(
        measure_delay(DIRECT_CONFIG, &format!("http://{not_http}/"), 10_000),
        (NETWORKCORE_IOS_ERR_DELAY_FAILED, 0)
    );

    // Reserve the port without listening so another test cannot reuse it.
    let closed_socket = tokio::net::TcpSocket::new_v4().unwrap();
    let loopback = (std::net::Ipv4Addr::LOCALHOST, 0).into();
    closed_socket.bind(loopback).unwrap();
    let closed = closed_socket.local_addr().unwrap();
    assert_eq!(
        measure_delay(DIRECT_CONFIG, &format!("http://{closed}/"), 10_000),
        (NETWORKCORE_IOS_ERR_DELAY_FAILED, 0)
    );
    drop(closed_socket);

    // Accepts but never answers.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let silent_addr = silent.local_addr().unwrap();
    assert_eq!(
        measure_delay(DIRECT_CONFIG, &format!("http://{silent_addr}/"), 200),
        (NETWORKCORE_IOS_ERR_DELAY_TIMEOUT, 0)
    );
    drop(silent);

    assert_eq!(
        measure_delay(DIRECT_CONFIG, "ftp://example.com/", 1_000).0,
        NETWORKCORE_IOS_ERR_INVALID_ARGUMENT
    );
    assert_eq!(
        measure_delay(DIRECT_CONFIG, "http://example.com/", 0).0,
        NETWORKCORE_IOS_ERR_INVALID_ARGUMENT
    );
    assert_eq!(
        measure_delay("{}", "http://example.com/", 1_000).0,
        NETWORKCORE_IOS_ERR_CONFIG_REJECTED
    );
    assert_eq!(
        unsafe {
            networkcore_ios_measure_delay(
                DIRECT_CONFIG.as_ptr(),
                DIRECT_CONFIG.len(),
                "http://example.com/".as_ptr(),
                19,
                1_000,
                ptr::null_mut(),
            )
        },
        NETWORKCORE_IOS_ERR_INVALID_ARGUMENT
    );
}

#[cfg(feature = "local-proxy")]
fn checkup(config: &str, options: Option<&str>) -> (i32, Option<serde_json::Value>) {
    let mut buffer = NetworkCoreBuffer {
        ptr: ptr::null_mut(),
        len: 0,
        cap: 0,
    };
    let (options_ptr, options_len) = options.map_or((ptr::null(), 0), |o| (o.as_ptr(), o.len()));
    let code = unsafe {
        networkcore_ios_checkup(
            config.as_ptr(),
            config.len(),
            options_ptr,
            options_len,
            &mut buffer,
        )
    };
    let report = (buffer.len > 0).then(|| {
        let bytes = unsafe { std::slice::from_raw_parts(buffer.ptr, buffer.len) };
        serde_json::from_slice(bytes).unwrap()
    });
    unsafe { networkcore_ios_runtime_free_buffer(buffer) };
    (code, report)
}

#[cfg(feature = "local-proxy")]
#[test]
fn checkup_reports_latency_through_the_outbound() {
    let server = http_server(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
    let options = format!(
        r#"{{"samples":2,"timeout_ms":5000,"handshake_url":"http://{server}/","latency_url":"http://{server}/generate_204"}}"#
    );
    let (code, report) = checkup(DIRECT_CONFIG, Some(&options));
    assert_eq!(code, NETWORKCORE_IOS_OK);
    let latency = &report.expect("report")["latency"];
    assert_eq!(latency["samples"], 2);
    assert_eq!(latency["handshake_loss_pct"], 0.0);
    assert_eq!(latency["request_loss_pct"], 0.0);
    assert!(latency["request_ms"].is_number());
}

#[cfg(feature = "local-proxy")]
#[test]
fn checkup_reports_an_unreachable_node_as_loss() {
    // Nothing listens there, and no other test is handed the port.
    let closed = std::net::SocketAddr::from(([127, 0, 0, 1], free_port()));
    let options = format!(
        r#"{{"samples":1,"timeout_ms":2000,"handshake_url":"http://{closed}/","latency_url":"http://{closed}/"}}"#
    );
    let (code, report) = checkup(DIRECT_CONFIG, Some(&options));
    assert_eq!(code, NETWORKCORE_IOS_OK);
    let latency = &report.expect("report")["latency"];
    assert_eq!(latency["request_loss_pct"], 100.0);
    assert!(latency["request_ms"].is_null());
    assert!(latency["failure"].is_string());
}

#[cfg(feature = "local-proxy")]
#[test]
fn checkup_maps_bad_input_to_stable_codes() {
    for options in [
        r#"{"samples":0}"#,
        r#"{"unknown":1}"#,
        r#"{"latency_url":"ftp://example.com/"}"#,
        "not json",
    ] {
        assert_eq!(
            checkup(DIRECT_CONFIG, Some(options)),
            (NETWORKCORE_IOS_ERR_INVALID_ARGUMENT, None),
            "{options}"
        );
    }
    let long = format!(r#"{{"latency_url":"http://a.test/{}"}}"#, "a".repeat(4096));
    assert_eq!(
        checkup(DIRECT_CONFIG, Some(&long)).0,
        NETWORKCORE_IOS_ERR_INVALID_ARGUMENT
    );
    assert_eq!(
        checkup("{}", None),
        (NETWORKCORE_IOS_ERR_CONFIG_REJECTED, None)
    );
    let mut buffer = NetworkCoreBuffer {
        ptr: ptr::null_mut(),
        len: 0,
        cap: 0,
    };
    // A length without bytes.
    let code = unsafe {
        networkcore_ios_checkup(
            DIRECT_CONFIG.as_ptr(),
            DIRECT_CONFIG.len(),
            ptr::null(),
            4,
            &mut buffer,
        )
    };
    assert_eq!(code, NETWORKCORE_IOS_ERR_INVALID_ARGUMENT);
    unsafe { networkcore_ios_runtime_free_buffer(buffer) };
    let code = unsafe {
        networkcore_ios_checkup(
            DIRECT_CONFIG.as_ptr(),
            DIRECT_CONFIG.len(),
            ptr::null(),
            0,
            ptr::null_mut(),
        )
    };
    assert_eq!(code, NETWORKCORE_IOS_ERR_INVALID_ARGUMENT);
}

#[cfg(feature = "mitm")]
#[test]
fn mitm_inspect_plugin_describes_a_plugin_without_a_runtime() {
    let text = "#!name = FFI\n[Rewrite]\n^https?://a\\.test/ad reject\n[MITM]\nhostname = a.test\n";
    let mut buffer = NetworkCoreBuffer {
        ptr: ptr::null_mut(),
        len: 0,
        cap: 0,
    };
    let code =
        unsafe { networkcore_ios_mitm_inspect_plugin(text.as_ptr(), text.len(), &mut buffer) };
    assert_eq!(code, NETWORKCORE_IOS_OK);
    let json: serde_json::Value =
        serde_json::from_slice(unsafe { std::slice::from_raw_parts(buffer.ptr, buffer.len) })
            .unwrap();
    unsafe { networkcore_ios_runtime_free_buffer(buffer) };
    assert_eq!(json["name"], "FFI");
    assert_eq!(json["level"], "full");
    assert_eq!(json["hostnames"], serde_json::json!(["a.test"]));
    assert_eq!(json["resources"], serde_json::json!([]));

    let mut buffer = NetworkCoreBuffer {
        ptr: ptr::null_mut(),
        len: 0,
        cap: 0,
    };
    let empty = unsafe { networkcore_ios_mitm_inspect_plugin(text.as_ptr(), 0, &mut buffer) };
    assert_eq!(empty, NETWORKCORE_IOS_ERR_INVALID_ARGUMENT);
    assert_eq!(buffer.len, 0);
    unsafe { networkcore_ios_runtime_free_buffer(buffer) };
    let no_out =
        unsafe { networkcore_ios_mitm_inspect_plugin(text.as_ptr(), text.len(), ptr::null_mut()) };
    assert_eq!(no_out, NETWORKCORE_IOS_ERR_INVALID_ARGUMENT);
}

#[test]
fn decode_body_undoes_content_encoding_without_a_runtime() {
    use std::io::Write;

    let text = "hello inspector ".repeat(200);
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(text.as_bytes()).unwrap();
    let wire = gzip.finish().unwrap();
    let decode = |data: &[u8], coding: &str, complete: u8| {
        let mut buffer = NetworkCoreBuffer {
            ptr: ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let mut truncated = 9u8;
        let code = unsafe {
            networkcore_ios_decode_body(
                data.as_ptr(),
                data.len(),
                coding.as_ptr(),
                coding.len(),
                complete,
                &mut truncated,
                &mut buffer,
            )
        };
        let bytes = if buffer.len == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(buffer.ptr, buffer.len) }.to_vec()
        };
        unsafe { networkcore_ios_runtime_free_buffer(buffer) };
        (code, bytes, truncated)
    };

    let (code, bytes, truncated) = decode(&wire, "gzip", 1);
    assert_eq!(code, NETWORKCORE_IOS_OK);
    assert_eq!(bytes, text.as_bytes());
    assert_eq!(truncated, 0);

    let (code, bytes, truncated) = decode(&wire[..wire.len() / 2], "gzip", 0);
    assert_eq!(code, NETWORKCORE_IOS_OK);
    assert!(text.as_bytes().starts_with(&bytes));
    assert_eq!(truncated, 1);

    let (code, bytes, truncated) = decode(&wire, "compress", 1);
    assert_eq!(code, NETWORKCORE_IOS_ERR_INVALID_ARGUMENT);
    assert!(bytes.is_empty());
    assert_eq!(truncated, 0);
    assert_eq!(
        decode(b"not gzip", "gzip", 1).0,
        NETWORKCORE_IOS_ERR_INVALID_ARGUMENT
    );
    assert_eq!(decode(&wire, "", 1).0, NETWORKCORE_IOS_ERR_INVALID_ARGUMENT);

    let mut truncated = 0u8;
    let no_out = unsafe {
        networkcore_ios_decode_body(
            wire.as_ptr(),
            wire.len(),
            b"gzip".as_ptr(),
            4,
            1,
            &mut truncated,
            ptr::null_mut(),
        )
    };
    assert_eq!(no_out, NETWORKCORE_IOS_ERR_INVALID_ARGUMENT);
}

#[test]
fn bound_interface_clears_and_is_apple_only() {
    // Both zero removes the pin and never installs a protector.
    assert_eq!(
        networkcore_ios_set_bound_interface(0, 0),
        NETWORKCORE_IOS_OK
    );
    assert!(!engine_embedded::protect::socket_protector_installed());
    // IP_BOUND_IF exists only on Apple platforms; elsewhere a pin is refused
    // and nothing is installed (Apple CI builds cover the other branch).
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    {
        assert_eq!(
            networkcore_ios_set_bound_interface(1, 0),
            NETWORKCORE_IOS_ERR_INVALID_ARGUMENT
        );
        assert!(!engine_embedded::protect::socket_protector_installed());
    }
}
