//! Three embedded engines on loopback, each a [`Registry`] driven through the
//! JSON control commands a client sends. One TCP stream from A to B runs
//! through A's user-space stack while `mesh_set_paths` routes B via C,
//! `mesh_set_policy` switches the policy and `mesh_set_paths` clears the
//! list again: the stream must keep working, and the instance must not be
//! restarted (a retired instance ends its connections).
//!
//! This is the embedded engine's half of the hot-apply gate (audit R-4): the
//! namespace scenario P13 drives a managed node, whose connections are
//! kernel TCP and survive a restart; here the connection lives in the
//! network instance itself, so a restart ends it.

#![cfg(feature = "outbound")]

use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use engine_outbound::{BoxStream, TargetAddr, TcpOutbound};
use outbound_mesh::outbound::control::{answer, parse};
use outbound_mesh::outbound::registry::Registry;
use outbound_mesh::outbound::{Instance, MeshOutbound};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{sleep, timeout, Instant};

const A: &str = "10.144.0.1";
const B: &str = "10.144.0.2";
const C: &str = "10.144.0.3";
const RECORD: usize = 64;
/// The longest a single record may take to go out and come back across the
/// whole test, path changes included.
const MAX_GAP: Duration = Duration::from_secs(2);

/// A port free on `127.0.0.1` for TCP: the mesh node listens with the `tcp`
/// transport on that address, and its peer dials it there.
///
/// The port is handed out before the code under test binds it, so nothing may
/// be able to take it in between. Asking the OS for port 0 and dropping the
/// socket does not give that: the OS hands out ports from its dynamic range,
/// and the other tests in this binary run concurrently and draw from the same
/// range with every outbound connection and `port: 0` bind, so one of them
/// can land on the port just released (Windows: `os error 10048`). So
/// candidates come from 20000..=32767, below every platform's default dynamic
/// range (Linux 32768-60999, Windows and macOS 49152-65535), where no
/// ephemeral bind or connect lands with default settings. On Linux the first
/// call reads `/proc/sys/net/ipv4/ip_local_port_range` and panics if a runner
/// has widened it to overlap that range (unreadable: no check; other OSes:
/// none). A process-wide counter walks that
/// range, so no two tests in this process get the same port, and its start is
/// offset by the process id so parallel CI jobs on one host mostly differ.
/// Each candidate must bind on TCP; one that fails (in use, or in a Windows
/// excluded range, 10013) just moves on to the next.
fn free_port() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    const FIRST: u16 = 20000;
    const LAST: u16 = 32767;
    const SPAN: u16 = LAST - FIRST + 1;
    // The scheme assumes 20000..=32767 is outside the OS dynamic range. On
    // Linux that range is a sysctl a runner may have widened: check it once
    // per process and fail loudly instead of colliding at random later.
    #[cfg(target_os = "linux")]
    {
        static CHECKED: std::sync::Once = std::sync::Once::new();
        CHECKED.call_once(|| {
            const FILE: &str = "/proc/sys/net/ipv4/ip_local_port_range";
            let Ok(text) = std::fs::read_to_string(FILE) else {
                return;
            };
            let mut numbers = text.split_whitespace().map(str::parse::<u32>);
            if let (Some(Ok(low)), Some(Ok(high))) = (numbers.next(), numbers.next()) {
                if low <= LAST as u32 && high >= FIRST as u32 {
                    panic!(
                        "{FILE} is {low} {high}, which overlaps the test port range \
                         {FIRST}..={LAST}: the test ports would collide with ephemeral \
                         ports. Fix the runner's sysctl (net.ipv4.ip_local_port_range) \
                         or move the test port range"
                    );
                }
            }
        });
    }
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let start = (std::process::id() % 6000) as u16 * 2;
    for _ in 0..SPAN {
        let step = NEXT.fetch_add(1, Ordering::Relaxed);
        let port = FIRST + ((start as u32 + step as u32) % SPAN as u32) as u16;
        if std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
            return port;
        }
    }
    panic!("no free port in {FIRST}..={LAST}");
}

/// A full node of network `hot-paths` that listens on `port` (when given)
/// and dials `peers`; every node is a waypoint.
fn config(address: &str, listen: Option<u16>, peers: &[u16]) -> Value {
    let listen: Vec<Value> = listen
        .map(|port| json!({"transport": "tcp", "port": port, "address": "127.0.0.1"}))
        .into_iter()
        .collect();
    let peers: Vec<Value> = peers
        .iter()
        .map(|port| json!({"server": "127.0.0.1", "port": port, "transport": "tcp"}))
        .collect();
    json!({
        "config_version": 1,
        "network": {"name": "hot-paths", "secret": "s3cr3t", "kind": "legacy"},
        "node": {
            "address": format!("{address}/24"),
            "role": "full",
            "relay": true,
            "waypoint_relay": true,
            "instance_id": format!("device-{}", address.replace('.', "-")),
            "listen": listen,
        },
        "peers": peers,
    })
}

/// A client's control command, through the parser and the answer the engine
/// gives.
fn control(registry: &Registry, request: Value) -> Value {
    answer(
        parse(request.to_string().as_bytes()).expect("a mesh command"),
        Some(registry),
    )
}

fn start(registry: &Registry, config: Value) -> Arc<Instance> {
    let saved = control(
        registry,
        json!({"cmd": "mesh_save_network", "config": config}),
    );
    assert_eq!(saved, json!({"ok": true}));
    instance(registry)
}

fn instance(registry: &Registry) -> Arc<Instance> {
    registry
        .networks()
        .into_iter()
        .find(|state| state.settings.network_name == "hot-paths")
        .and_then(|state| state.instance)
        .expect("the network runs")
}

fn status(registry: &Registry) -> Value {
    control(
        registry,
        json!({"cmd": "mesh_status", "network": "hot-paths"}),
    )
}

/// The status entry of the member with virtual address `address`.
fn member(status: &Value, address: &str) -> Option<Value> {
    status["members"]
        .as_array()?
        .iter()
        .find(|member| member["address"] == address)
        .cloned()
}

/// One numbered record out and its echo back; the longest it took is kept.
struct Probe {
    stream: BoxStream,
    sent: u64,
    longest: Duration,
}

impl Probe {
    async fn round(&mut self) {
        self.sent += 1;
        let mut record = [self.sent as u8; RECORD];
        record[..8].copy_from_slice(&self.sent.to_be_bytes());
        let began = Instant::now();
        timeout(MAX_GAP * 3, async {
            self.stream.write_all(&record).await?;
            self.stream.flush().await?;
            let mut echo = [0u8; RECORD];
            self.stream.read_exact(&mut echo).await?;
            assert_eq!(echo, record, "record {} came back changed", self.sent);
            Ok::<_, std::io::Error>(())
        })
        .await
        .unwrap_or_else(|_| panic!("record {} got no echo", self.sent))
        .unwrap_or_else(|error| panic!("the stream broke at record {}: {error}", self.sent));
        self.longest = self.longest.max(began.elapsed());
        sleep(Duration::from_millis(20)).await;
    }

    /// Rounds until `done` holds, or fails after `limit`.
    async fn until(&mut self, limit: Duration, what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + limit;
        while !done() {
            assert!(Instant::now() < deadline, "not in time: {what}");
            self.round().await;
        }
    }

    /// Rounds for `span`.
    async fn run_for(&mut self, span: Duration) {
        let end = Instant::now() + span;
        while Instant::now() < end {
            self.round().await;
        }
    }
}

#[tokio::test]
async fn a_stream_survives_set_paths_and_set_policy_on_a_running_engine() {
    let handle = tokio::runtime::Handle::current();
    let (registry_a, registry_b, registry_c) = (
        Registry::new(handle.clone()),
        Registry::new(handle.clone()),
        Registry::new(handle),
    );
    let (port_b, port_c) = (free_port(), free_port());
    // B and C listen; C dials B; A dials both, so A reaches B directly and
    // through C.
    let instance_b = start(&registry_b, config(B, Some(port_b), &[]));
    start(&registry_c, config(C, Some(port_c), &[port_b]));
    let instance_a = start(&registry_a, config(A, None, &[port_b, port_c]));

    // B echoes every record of the one connection.
    let server = MeshOutbound::from_instance(instance_b.clone());
    let echo = tokio::spawn(async move {
        let mut stream = server.accept_tcp(7000).await.unwrap();
        let mut buffer = [0u8; RECORD];
        while stream.read_exact(&mut buffer).await.is_ok() {
            if stream.write_all(&buffer).await.is_err() || stream.flush().await.is_err() {
                break;
            }
        }
    });

    let client = MeshOutbound::from_instance(instance_a.clone());
    let target = TargetAddr::Ip(SocketAddr::new(B.parse().unwrap(), 7000));
    let deadline = Instant::now() + Duration::from_secs(30);
    let stream = loop {
        match client.connect(&target).await {
            Ok(stream) => break stream,
            Err(error) if Instant::now() < deadline => {
                assert_ne!(error.kind(), ErrorKind::InvalidInput, "{error}");
                sleep(Duration::from_millis(200)).await;
            }
            Err(error) => panic!("no connection: {error}"),
        }
    };
    let mut probe = Probe {
        stream: Box::new(stream),
        sent: 0,
        longest: Duration::ZERO,
    };
    probe.round().await;

    // Before: B and C are members of A, and B has no custom path. The first
    // record is the baseline; the gap bound counts from here.
    probe
        .until(Duration::from_secs(30), "A sees B and C", || {
            let status = status(&registry_a);
            member(&status, B).is_some() && member(&status, C).is_some()
        })
        .await;
    let before = member(&status(&registry_a), B).unwrap();
    assert_ne!(before["pathState"], "custom", "{before}");
    assert_eq!(status(&registry_a)["paths"], json!([]));
    probe.longest = Duration::ZERO;

    // Hot: route B via C. Through the same JSON the client sends.
    let set = control(
        &registry_a,
        json!({"cmd": "mesh_set_paths", "network": "hot-paths", "paths": [
            {"to_peer": B, "via": [C]}
        ]}),
    );
    assert_eq!(set, json!({"ok": true}));
    probe
        .until(
            Duration::from_secs(30),
            "the path to B via C is active",
            || {
                let status = status(&registry_a);
                status["paths"][0]["state"] == "active"
                    && member(&status, B).is_some_and(|member| member["pathState"] == "custom")
            },
        )
        .await;
    let status_after = status(&registry_a);
    let routed = member(&status_after, B).unwrap();
    assert_eq!(routed["connection"], "relay", "{routed}");
    assert_eq!(routed["hops"], 1, "{routed}");
    assert_eq!(status_after["paths"][0]["id"], format!("peer:{B}"));
    probe.run_for(Duration::from_millis(500)).await;

    // Hot: the policy.
    let set = control(
        &registry_a,
        json!({"cmd": "mesh_set_policy", "network": "hot-paths", "policy": "latency"}),
    );
    assert_eq!(set, json!({"ok": true}));
    probe
        .until(Duration::from_secs(30), "the policy is reported", || {
            status(&registry_a)["network"]["routingPolicy"] == "latency"
        })
        .await;
    probe.run_for(Duration::from_millis(500)).await;
    // The explicit path is still in force under the new policy.
    let still = member(&status(&registry_a), B).unwrap();
    assert_eq!(still["pathState"], "custom", "{still}");

    // 切换方向后立即放弃单向路径。旧模式即使已预热也只能回落。
    assert_eq!(status_after["paths"][0]["bidirectional"], false);
    let replace = |flag: Value| {
        control(
            &registry_a,
            json!({"cmd": "mesh_set_paths", "network": "hot-paths", "paths": [
                {"to_peer": B, "via": [C], "bidirectional": flag}
            ]}),
        )
    };
    assert_eq!(replace(json!(true)), json!({"ok": true}));
    probe
        .until(Duration::from_secs(30), "双向路径回落", || {
            let current = status(&registry_a);
            let path = &current["paths"][0];
            path["bidirectional"] == true
                && path["state"] == "fallback"
                && path["reason"] == "bidirectional_unsupported"
                && path["unreachable"] == path["via"][0]
                && member(&current, B).is_some_and(|peer| peer["pathState"] == "fallback")
        })
        .await;
    let invalid = replace(json!("invalid-direction"));
    assert_eq!(invalid["error"]["code"], "invalid_argument");
    assert!(!invalid.to_string().contains("invalid-direction"));
    assert!(instance_a.paths()[0].bidirectional);

    // Hot: no custom path any more.
    let set = control(
        &registry_a,
        json!({"cmd": "mesh_set_paths", "network": "hot-paths", "paths": []}),
    );
    assert_eq!(set, json!({"ok": true}));
    probe
        .until(Duration::from_secs(30), "the path list is empty", || {
            let status = status(&registry_a);
            status["paths"] == json!([])
                && member(&status, B).is_some_and(|member| member["pathState"] != "custom")
        })
        .await;
    probe.run_for(Duration::from_millis(500)).await;

    // The same connection did all of it: records numbered without a gap,
    // each echoed unchanged, none later than the bound.
    assert!(probe.sent > 30, "only {} records", probe.sent);
    assert!(
        probe.longest < MAX_GAP,
        "a record took {:?} across the changes",
        probe.longest
    );
    // The network was not restarted: the registry still holds the very
    // instance the stream was opened on, running, not retired.
    let now = instance(&registry_a);
    assert!(Arc::ptr_eq(&now, &instance_a));
    assert!(!instance_a.is_retired());
    assert_eq!(instance_a.state(), (true, None));
    assert!(!echo.is_finished(), "the server side of the stream ended");
    echo.abort();
}

#[test]
fn waypoint_replacement_is_atomic_local_and_redacted() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let registry = Registry::new(runtime.handle().clone());
    let replace = |value: Value| {
        control(
            &registry,
            json!({
                "cmd": "mesh_set_bidirectional_waypoint", "network": "hot-paths",
                "bidirectional_waypoint": value
            }),
        )
    };
    let enabled = json!({"enabled": true});
    assert_eq!(replace(enabled.clone())["error"]["code"], "not_found");
    let mut network = config(A, None, &[1]);
    let profile = serde_json::from_value::<outbound_mesh::MeshConfig>(network.clone())
        .unwrap()
        .validate()
        .unwrap();
    registry.commit(vec![profile]).unwrap();
    assert_eq!(replace(enabled.clone())["error"]["code"], "not_allowed");
    start(&registry, network.clone());
    assert_eq!(
        replace(enabled.clone())["error"]["code"],
        "invalid_argument"
    );
    network["network"]["secure_mode"] = json!(true);
    let first = start(&registry, network.clone());
    let flag = || status(&registry)["network"]["bidirectionalWaypointEnabled"].clone();
    assert_eq!(flag(), false);
    let ok = json!({"ok": true});
    assert_eq!(replace(enabled), ok);
    assert_eq!(flag(), true);
    assert!(first.bidirectional_waypoint().grants().is_empty());

    let key = outbound_mesh::config::encode_key(&[2; 32]);
    let grant = |peer: &str| json!({"member_key": key, "to_peer": peer});
    let both = json!({"enabled": true, "grants": [grant(B), grant(C)]});
    assert_eq!(replace(both), ok);
    let before = first.bidirectional_waypoint();
    assert_eq!(before.grants().len(), 2);
    let snapshot = status(&registry).to_string();
    assert!(!snapshot.contains(&key));
    assert!(!snapshot.contains("grants"));
    let subnet = first.settings().address.trunc().to_string();
    let nested = format!("{B}/32");
    for invalid in [
        json!({"grants": [grant(B), grant(A)]}),
        json!({"grants": [grant(B), {"member_key": key, "to_subnet": subnet}]}),
        json!({"grants": [grant(B), {"member_key": key, "to_subnet": nested}]}),
        json!({"grants": [grant(B), grant("192.0.2.50")]}),
        json!({"grants": [grant(B), {"member_key": key, "to_peer": null}]}),
        json!([false, []]),
    ] {
        let answer = replace(invalid);
        assert_eq!(answer["error"]["code"], "invalid_argument");
        assert!(!answer.to_string().contains(&key));
        assert!(first.bidirectional_waypoint() == before);
        assert_eq!(flag(), true);
    }
    assert_eq!(replace(json!({"grants": [grant(C)]})), ok);
    assert_eq!(flag(), false);
    assert!(first.bidirectional_waypoint().grants() == &before.grants()[1..]);
    let mut updated = network.clone();
    updated["node"]["bidirectional_waypoint"] = json!({"enabled": true});
    assert!(Arc::ptr_eq(&first, &start(&registry, updated)));
    assert!(first.bidirectional_waypoint().enabled);
    assert!(first.bidirectional_waypoint().grants().is_empty());
    assert!(Arc::ptr_eq(&first, &start(&registry, network)));
    assert!(!first.bidirectional_waypoint().enabled);
}
