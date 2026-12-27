//! Desktop local proxy mode: the config envelope served as a SOCKS5/HTTP
//! listener on loopback.

#![cfg(feature = "local-proxy")]

#[path = "../../engine-outbound/tests/support/free_port.rs"]
mod free_port;
use free_port::free_port;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use engine_embedded::delay::{measure_delay, DelayError};
use engine_embedded::local_proxy::LocalProxy;
use engine_embedded::{protocols, RuntimeErrorCode};
use engine_outbound::TcpDialer;
use inbound_mixed::MixedSettings;

const WAIT: Duration = Duration::from_secs(10);

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind(loopback()).unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            thread::spawn(move || {
                let mut reader = stream.try_clone().unwrap();
                let _ = std::io::copy(&mut reader, &mut stream);
            });
        }
    });
    addr
}

fn socks_connect(proxy: SocketAddr, target: SocketAddr) -> (TcpStream, u8) {
    let SocketAddr::V4(target) = target else {
        panic!("ipv4 target expected");
    };
    let mut stream = TcpStream::connect(proxy).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).unwrap();
    assert_eq!(method, [0x05, 0x00]);
    let mut request = vec![0x05, 0x01, 0x00, 0x01];
    request.extend_from_slice(&target.ip().octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).unwrap();
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).unwrap();
    (stream, reply[1])
}

#[test]
fn direct_config_relays_through_the_local_listener() {
    let echo = echo_server();
    let mut proxy = LocalProxy::start(
        br#"{"schema_version":1,"profile_id":"desktop","outbound":{"type":"direct"}}"#,
        loopback(),
        MixedSettings::default(),
    )
    .unwrap();
    assert!(proxy.is_running());
    assert_eq!(proxy.profile_id(), "desktop");
    assert_eq!(proxy.protocol(), "direct");

    let (mut stream, reply) = socks_connect(proxy.local_addr(), echo);
    assert_eq!(reply, 0x00);
    stream.write_all(b"hello").unwrap();
    let mut echoed = [0u8; 5];
    stream.read_exact(&mut echoed).unwrap();
    assert_eq!(&echoed, b"hello");

    proxy.stop();
    assert!(!proxy.is_running());
    assert!(TcpStream::connect(proxy.local_addr()).is_err());
    proxy.stop();
}

#[test]
fn routing_rules_apply_to_local_proxy_connections() {
    let echo = echo_server();
    let proxy = LocalProxy::start(
        br#"{"schema_version":1,"profile_id":"routed","routing":{"outbounds":{"node":{"type":"direct"}},"rules":["IP-CIDR,127.0.0.0/8,REJECT,no-resolve","FINAL,node"]}}"#,
        loopback(),
        MixedSettings::default(),
    )
    .unwrap();
    assert_eq!(proxy.protocol(), "routed");
    let (_stream, reply) = socks_connect(proxy.local_addr(), echo);
    assert_eq!(reply, 0x01, "rejected by rule");
}

#[test]
fn rule_sets_in_the_envelope_apply_to_local_proxy_connections() {
    let echo = echo_server();
    let proxy = LocalProxy::start(
        br#"{"schema_version":1,"profile_id":"routed","routing":{"outbounds":{"node":{"type":"direct"}},"rules":["RULE-SET,blocked,REJECT","FINAL,node"],"rule_sets":{"blocked":{"domain_suffix":["blocked.example"],"ip_cidr":["127.0.0.0/8"]}}}}"#,
        loopback(),
        MixedSettings::default(),
    )
    .unwrap();
    let (_stream, reply) = socks_connect(proxy.local_addr(), echo);
    assert_eq!(reply, 0x01, "rejected by the rule set");

    for bad in [
        // The rule names a set the envelope does not carry.
        br#"{"schema_version":1,"profile_id":"p","routing":{"outbounds":{"node":{"type":"direct"}},"rules":["RULE-SET,missing,REJECT","FINAL,node"]}}"#.as_slice(),
        br#"{"schema_version":1,"profile_id":"p","routing":{"outbounds":{"node":{"type":"direct"}},"rules":["FINAL,node"],"rule_sets":{"bad":{"ip_cidr":["10.0.0.0/40"]}}}}"#.as_slice(),
        br#"{"schema_version":1,"profile_id":"p","routing":{"outbounds":{"node":{"type":"direct"}},"rules":["FINAL,node"],"rule_sets":{"bad name":{}}}}"#.as_slice(),
    ] {
        let err = LocalProxy::start(bad, loopback(), MixedSettings::default())
            .err()
            .unwrap();
        assert_eq!(err.code, RuntimeErrorCode::ConfigRejected);
    }
}

#[test]
fn bad_configs_and_busy_ports_are_reported() {
    let err = LocalProxy::start(
        br#"{"schema_version":1,"profile_id":"p","outbound":{"type":"no-such-protocol"}}"#,
        loopback(),
        MixedSettings::default(),
    )
    .err()
    .unwrap();
    assert_eq!(err.code, RuntimeErrorCode::ConfigRejected);

    let taken = TcpListener::bind(loopback()).unwrap();
    let err = LocalProxy::start(
        br#"{"schema_version":1,"profile_id":"p","outbound":{"type":"direct"}}"#,
        taken.local_addr().unwrap(),
        MixedSettings::default(),
    )
    .err()
    .unwrap();
    assert_eq!(err.code, RuntimeErrorCode::ResourceExhausted);
}

const DIRECT: &[u8] =
    br#"{"schema_version":1,"profile_id":"desktop","outbound":{"type":"direct"}}"#;

/// Answers every connection with `reply` once it has read the request head.
fn http_server(reply: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind(loopback()).unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            thread::spawn(move || {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut byte).unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(byte[0]);
                }
                assert!(head.starts_with(b"GET /generate_204 HTTP/1.1\r\n"));
                let _ = stream.write_all(reply);
                // The client closes once it has the status line.
                let _ = stream.read(&mut byte);
            });
        }
    });
    addr
}

#[test]
fn delay_test_times_the_status_line_through_the_outbound() {
    let server = http_server(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
    let delay = measure_delay(DIRECT, &format!("http://{server}/generate_204"), WAIT).unwrap();
    assert!(delay < WAIT);
}

#[test]
fn delay_test_reports_non_http_unreachable_and_bad_input() {
    let server = http_server(b"SSH-2.0-OpenSSH_9.6\r\n");
    assert_eq!(
        measure_delay(DIRECT, &format!("http://{server}/generate_204"), WAIT),
        Err(DelayError::NotHttp)
    );

    // Reserve the port without listening so parallel tests cannot claim it.
    let reserved = tokio::net::TcpSocket::new_v4().unwrap();
    reserved.bind(loopback()).unwrap();
    let closed = reserved.local_addr().unwrap();
    let result = measure_delay(DIRECT, &format!("http://{closed}/generate_204"), WAIT);
    assert!(matches!(result, Err(DelayError::Failed(_))), "{result:?}");
    drop(reserved);

    // Accepts but never answers.
    let silent = TcpListener::bind(loopback()).unwrap();
    let silent_addr = silent.local_addr().unwrap();
    assert_eq!(
        measure_delay(
            DIRECT,
            &format!("http://{silent_addr}/generate_204"),
            Duration::from_millis(200)
        ),
        Err(DelayError::Timeout)
    );
    drop(silent);

    assert_eq!(
        measure_delay(DIRECT, "ftp://example.com/", WAIT),
        Err(DelayError::InvalidUrl)
    );
    assert!(matches!(
        measure_delay(b"{}", "http://example.com/", WAIT),
        Err(DelayError::Config(_))
    ));
}

fn own_process_name() -> String {
    std::env::current_exe()
        .unwrap()
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .to_string()
}

#[test]
fn process_lookup_names_the_process_that_owns_a_connection() {
    let listener = TcpListener::bind(loopback()).unwrap();
    let server = listener.local_addr().unwrap();
    let client = TcpStream::connect(server).unwrap();
    let (_accepted, peer) = listener.accept().unwrap();
    assert_eq!(peer, client.local_addr().unwrap());
    assert_eq!(
        engine_embedded::process::process_name(peer, server),
        Some(own_process_name())
    );
    // No connection runs from `peer` to another port.
    let elsewhere = SocketAddr::new(server.ip(), server.port().wrapping_add(1));
    assert_eq!(
        engine_embedded::process::process_name(peer, elsewhere),
        None
    );
}

#[test]
fn process_name_rules_apply_to_local_proxy_connections() {
    let echo = echo_server();
    let own = own_process_name().to_uppercase();
    let config = format!(
        r#"{{"schema_version":1,"profile_id":"routed","routing":{{"outbounds":{{"node":{{"type":"direct"}}}},"rules":["PROCESS-NAME,other-app,node","AND,((PROCESS-NAME,{own}),(DST-PORT,{port})),REJECT","FINAL,node"]}}}}"#,
        port = echo.port()
    );
    let proxy = LocalProxy::start(config.as_bytes(), loopback(), MixedSettings::default()).unwrap();
    let (_stream, reply) = socks_connect(proxy.local_addr(), echo);
    assert_eq!(reply, 0x01, "rejected by the PROCESS-NAME rule");
    let listed = proxy.control_json(br#"{"cmd":"connections"}"#).unwrap();
    let listed: serde_json::Value = serde_json::from_slice(&listed).unwrap();
    let closed = &listed["closed"][0];
    assert_eq!(closed["process"], own_process_name());
    assert_eq!(closed["error"], "rejected");

    // Another process name does not match.
    let config = config.replace(&own, "other-app");
    let proxy = LocalProxy::start(config.as_bytes(), loopback(), MixedSettings::default()).unwrap();
    let (_stream, reply) = socks_connect(proxy.local_addr(), echo);
    assert_eq!(reply, 0x00);
}

#[test]
fn the_process_switch_adds_the_process_without_a_process_rule() {
    let echo = echo_server();
    let config = r#"{"schema_version":1,"profile_id":"routed","routing":{"outbounds":{"node":{"type":"direct"}},"rules":["FINAL,node"]}}"#;
    let proxy = LocalProxy::start(config.as_bytes(), loopback(), MixedSettings::default()).unwrap();
    let control = |request: &[u8]| -> serde_json::Value {
        serde_json::from_slice(&proxy.control_json(request).unwrap()).unwrap()
    };
    let active = |destination: SocketAddr| -> serde_json::Value {
        let listed = control(br#"{"cmd":"connections"}"#);
        listed["active"]
            .as_array()
            .unwrap()
            .iter()
            .find(|connection| connection["destination"] == destination.to_string())
            .unwrap()
            .clone()
    };

    // Off by default and no PROCESS-NAME rule: nobody looks the process up.
    assert_eq!(
        control(br#"{"cmd":"connection_details"}"#),
        serde_json::json!({ "process": false, "route_trace": false })
    );
    let (_before, reply) = socks_connect(proxy.local_addr(), echo);
    assert_eq!(reply, 0x00);
    let entry = active(echo);
    for absent in ["process", "process_path", "pid"] {
        assert!(entry.get(absent).is_none(), "{absent}: {entry}");
    }
    assert_eq!(entry["source"], serde_json::json!({ "kind": "local" }));

    // On: the next connection has the name, the full path and the pid.
    control(br#"{"cmd":"set_connection_details","process":true}"#);
    let (_after, reply) = socks_connect(proxy.local_addr(), echo);
    assert_eq!(reply, 0x00);
    let listed = control(br#"{"cmd":"connections"}"#);
    let with_process: Vec<_> = listed["active"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|connection| connection.get("process").is_some())
        .collect();
    assert_eq!(with_process.len(), 1, "{listed}");
    let entry = with_process[0];
    assert_eq!(entry["process"], own_process_name());
    assert_eq!(entry["pid"], std::process::id());
    let path = std::path::Path::new(entry["process_path"].as_str().unwrap());
    assert_eq!(
        path.file_name().and_then(|name| name.to_str()),
        Some(own_process_name().as_str())
    );
}

#[test]
fn src_ip_and_in_port_rules_apply_to_local_proxy_connections() {
    let echo = echo_server();
    let start = |rules: &str, listen: SocketAddr| {
        let config = format!(
            r#"{{"schema_version":1,"profile_id":"routed","routing":{{"outbounds":{{"node":{{"type":"direct"}}}},"rules":[{rules},"FINAL,node"]}}}}"#
        );
        LocalProxy::start(config.as_bytes(), listen, MixedSettings::default()).unwrap()
    };
    let port = echo.port();

    // The client is on loopback.
    let proxy = start(
        &format!(r#""AND,((SRC-IP,127.0.0.1),(DST-PORT,{port})),REJECT""#),
        loopback(),
    );
    let (_stream, reply) = socks_connect(proxy.local_addr(), echo);
    assert_eq!(reply, 0x01, "rejected by the SRC-IP rule");
    let proxy = start(
        &format!(r#""AND,((SRC-IP,10.9.9.0/24),(DST-PORT,{port})),REJECT""#),
        loopback(),
    );
    let (_stream, reply) = socks_connect(proxy.local_addr(), echo);
    assert_eq!(reply, 0x00, "another source passes");

    // IN-PORT matches the port of the listener the client reached.
    let free = SocketAddr::from(([127, 0, 0, 1], free_port()));
    let proxy = start(
        &format!(
            r#""AND,((IN-PORT,{}),(DST-PORT,{port})),REJECT""#,
            free.port()
        ),
        free,
    );
    let (_stream, reply) = socks_connect(proxy.local_addr(), echo);
    assert_eq!(reply, 0x01, "rejected by the IN-PORT rule");
    let other = SocketAddr::from(([127, 0, 0, 1], free_port()));
    let proxy = start(
        &format!(
            r#""AND,((IN-PORT,{}),(DST-PORT,{port})),REJECT""#,
            free.port()
        ),
        other,
    );
    let (_stream, reply) = socks_connect(proxy.local_addr(), echo);
    assert_eq!(reply, 0x00, "another listener port passes");
}

#[test]
fn a_direct_outbound_bound_to_an_interface_uses_only_that_interface() {
    let echo = echo_server();
    let start = |interface: &str| {
        let config = format!(
            r#"{{"schema_version":1,"profile_id":"bound","routing":{{"outbounds":{{"corp":{{"type":"direct","interface":"{interface}"}}}},"rules":["FINAL,corp"]}}}}"#
        );
        LocalProxy::start(config.as_bytes(), loopback(), MixedSettings::default())
    };

    // An interface that does not exist: the flow fails instead of leaving
    // through the default route.
    let proxy = start("anixops-none0").unwrap();
    let (_stream, reply) = socks_connect(proxy.local_addr(), echo);
    assert_eq!(reply, 0x01);

    // A name that cannot be an interface is refused with the config.
    let error = start("bad\\nname").err().expect("config must be refused");
    assert_eq!(error.code, RuntimeErrorCode::ConfigRejected);

    // Loopback exists, so a flow to a loopback server goes through it.
    let loopback_interface = if cfg!(target_os = "linux") {
        Some("lo")
    } else if cfg!(target_os = "macos") {
        Some("lo0")
    } else {
        None
    };
    if let Some(name) = loopback_interface {
        let proxy = start(name).unwrap();
        let (mut stream, reply) = socks_connect(proxy.local_addr(), echo);
        assert_eq!(reply, 0x00);
        stream.write_all(b"bound").unwrap();
        let mut echoed = [0u8; 5];
        stream.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"bound");
    }
}

#[test]
fn script_rules_run_the_script_the_routing_section_names() {
    let echo = echo_server();
    let path = std::env::temp_dir().join(format!(
        "anixops-rule-script-{}-{}.js",
        std::process::id(),
        echo.port()
    ));
    std::fs::write(
        &path,
        "$done({matched: $request.destPort === Number($argument) \
         && $request.sourceIP === '127.0.0.1' && $request.inPort !== null})",
    )
    .unwrap();
    let start = |script_path: &str, rule: &str| {
        let config = format!(
            r#"{{"schema_version":1,"profile_id":"scripted","routing":{{"outbounds":{{"node":{{"type":"direct"}}}},"scripts":{{"block":{{"path":{script_path:?},"argument":"{port}","timeout_secs":2}}}},"rules":["{rule}","FINAL,DIRECT"]}}}}"#,
            port = echo.port(),
        );
        LocalProxy::start(config.as_bytes(), loopback(), MixedSettings::default())
    };
    let script_path = path.to_str().unwrap();

    // A missing file, or a rule naming an unknown script, refuses the config.
    for (script_path, rule) in [
        ("/nonexistent/anixops-rule.js", "SCRIPT,block,REJECT"),
        (script_path, "SCRIPT,other,REJECT"),
    ] {
        let error = start(script_path, rule)
            .err()
            .expect("config must be refused");
        assert_eq!(error.code, RuntimeErrorCode::ConfigRejected, "{rule}");
    }

    let proxy = start(script_path, "SCRIPT,block,REJECT");
    if cfg!(feature = "scripts") {
        // The script matches the echo server's port: the flow is rejected.
        let proxy = proxy.unwrap();
        let (_stream, reply) = socks_connect(proxy.local_addr(), echo);
        assert_eq!(reply, 0x01);
        // Another port does not match and goes DIRECT.
        let other = echo_server();
        let (mut stream, reply) = socks_connect(proxy.local_addr(), other);
        assert_eq!(reply, 0x00);
        stream.write_all(b"script").unwrap();
        let mut echoed = [0u8; 6];
        stream.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"script");
    } else {
        let error = proxy.err().expect("this build cannot run scripts");
        assert_eq!(error.code, RuntimeErrorCode::ConfigRejected);
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn the_local_proxy_says_it_runs_no_mesh_networks() {
    let config = br#"{"schema_version":1,"profile_id":"direct","routing":{"outbounds":{"node":{"type":"direct"}},"rules":["FINAL,node"]}}"#;
    let proxy = LocalProxy::start(config, loopback(), MixedSettings::default()).unwrap();
    let ask = |request: &str| -> serde_json::Value {
        serde_json::from_slice(&proxy.control_json(request.as_bytes()).unwrap()).unwrap()
    };
    assert_eq!(
        ask(r#"{"cmd":"capabilities"}"#),
        serde_json::json!({"capabilities": {"mesh": false, "mesh_features": [], "mesh_commands": []}})
    );
    let refused = ask(r#"{"cmd":"mesh_status"}"#);
    assert_eq!(refused["ok"], false);
    assert_eq!(refused["error"]["code"], "unsupported");
}

fn assert_proxy_without_host_staging(proxy: &LocalProxy, echo: SocketAddr) {
    let addr = proxy.local_addr();
    let (mut existing, reply) = socks_connect(addr, echo);
    assert_eq!(reply, 0x00);

    let ask = |request: &str| -> serde_json::Value {
        serde_json::from_slice(&proxy.control_json(request.as_bytes()).unwrap()).unwrap()
    };
    let expected = serde_json::json!({
        "capabilities": {"mesh": false, "mesh_features": [], "mesh_commands": []}
    });
    for request in [
        r#"{"cmd":"capabilities"}"#,
        r#"{"cmd":"capabilities","include_mesh_adapter":false}"#,
        r#"{"cmd":"capabilities","include_mesh_adapter":true}"#,
    ] {
        assert_eq!(ask(request), expected);
    }
    for request in [
        r#"{"cmd":"mesh_status"}"#,
        r#"{"cmd":"mesh_join","network":"orchard"}"#,
        r#"{"cmd":"mesh_leave","network":"orchard"}"#,
    ] {
        let refused = ask(request);
        assert_eq!(refused["ok"], false);
        assert_eq!(refused["error"]["code"], "unsupported");
    }

    assert!(proxy.is_running());
    assert_eq!(proxy.local_addr(), addr);
    existing.write_all(b"hello").unwrap();
    let mut echoed = [0u8; 5];
    existing.read_exact(&mut echoed).unwrap();
    assert_eq!(&echoed, b"hello");
    let (_new, reply) = socks_connect(addr, echo);
    assert_eq!(reply, 0x00);
}

#[test]
fn local_proxy_capabilities_require_host_staging_support() {
    let echo = echo_server();
    let registry = protocols::default_registry();
    for allow_mesh in [None, Some(false), Some(true)] {
        let mut envelope = serde_json::json!({
            "schema_version": 1,
            "profile_id": "desktop",
            "routing": {"outbounds": {"node": {"type": "direct"}}, "rules": ["FINAL,node"]},
        });
        if let Some(allow_mesh) = allow_mesh {
            envelope["allow_mesh"] = serde_json::json!(allow_mesh);
        }
        let config = serde_json::to_vec(&envelope).unwrap();
        // The temporary probe uses this same constructor with a free port and
        // can receive an authorized envelope without any mesh outbounds.
        let mut proxy = LocalProxy::start(&config, loopback(), MixedSettings::default()).unwrap();
        assert_proxy_without_host_staging(&proxy, echo);
        proxy.stop();

        let proxy = LocalProxy::start_with(
            &config,
            loopback(),
            MixedSettings::default(),
            &registry,
            Arc::new(TcpDialer),
        )
        .unwrap();
        assert_proxy_without_host_staging(&proxy, echo);
    }
}
