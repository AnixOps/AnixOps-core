//! Two nodes of one network in this process, each as an outbound with its
//! own private stack: a TCP connection and a UDP flow between their virtual
//! addresses, and nothing sent outside the network.

#![cfg(feature = "outbound")]

use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engine_outbound::registry::{OutboundFactory, Settings};
use engine_outbound::{TargetAddr, TcpDialer, TcpOutbound};
use outbound_mesh::outbound::engine::{EngineSlot, GRACE};
use outbound_mesh::outbound::{Failure, MeshFactory, MeshOutbound};
use outbound_mesh::{MeshConfig, MeshSettings};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{sleep, timeout, Instant};

fn settings(node: serde_json::Value, peers: serde_json::Value) -> MeshSettings {
    let config: MeshConfig = serde_json::from_value(json!({
        "config_version": 1,
        "network": {"name": "outbound-test", "secret": "s3cr3t", "kind": "legacy"},
        "node": node,
        "peers": peers,
    }))
    .unwrap();
    config.validate().unwrap()
}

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

fn target(text: &str) -> TargetAddr {
    TargetAddr::Ip(text.parse::<SocketAddr>().unwrap())
}

/// A full node listening on loopback, and a node that dials it.
fn two_nodes() -> (MeshOutbound, MeshOutbound) {
    let port = free_port();
    let server = settings(
        json!({
            "address": "10.144.0.1/24",
            "role": "full",
            "listen": [{"transport": "tcp", "port": port, "address": "127.0.0.1"}],
        }),
        json!([]),
    );
    let client = settings(
        json!({"address": "10.144.0.2/24", "role": "full"}),
        json!([{"server": "127.0.0.1", "port": port, "transport": "tcp"}]),
    );
    // One network twice in a process: neither may replace the other.
    (
        MeshOutbound::unshared(server).unwrap(),
        MeshOutbound::unshared(client).unwrap(),
    )
}

#[tokio::test]
async fn a_connection_and_a_flow_reach_the_other_node() {
    let (server, client) = two_nodes();
    server.instance().start();

    let accepting = {
        let server = server.clone();
        tokio::spawn(async move {
            let mut stream = server.accept_tcp(7000).await.unwrap();
            let mut buffer = [0u8; 5];
            stream.read_exact(&mut buffer).await.unwrap();
            stream.write_all(&buffer).await.unwrap();
            stream.flush().await.unwrap();
            // Keep the connection open while the client checks that
            // retiring its network ends it.
            let _ = timeout(Duration::from_secs(3), stream.read(&mut buffer)).await;
        })
    };

    // The link comes up in the background; retry until it carries the SYN.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut stream = loop {
        match client.connect(&target("10.144.0.1:7000")).await {
            Ok(stream) => break stream,
            Err(error) if Instant::now() < deadline => {
                assert_ne!(error.kind(), ErrorKind::InvalidInput, "{error}");
                sleep(Duration::from_millis(200)).await;
            }
            Err(error) => panic!("no connection: {error}"),
        }
    };
    stream.write_all(b"hello").await.unwrap();
    let mut echo = [0u8; 5];
    timeout(Duration::from_secs(10), stream.read_exact(&mut echo))
        .await
        .expect("echo in time")
        .unwrap();
    assert_eq!(&echo, b"hello");
    timeout(Duration::from_secs(10), accepting)
        .await
        .expect("server done")
        .unwrap();

    // UDP between the virtual addresses, on a fixed port on the far side.
    let mut answer = server
        .open_udp_on(5353, &target("10.144.0.2:5354"))
        .await
        .unwrap();
    let mut question = client
        .open_udp_on(5354, &target("10.144.0.1:5353"))
        .await
        .unwrap();
    question.send.send(b"ping").await.unwrap();
    let received = timeout(Duration::from_secs(10), answer.recv.recv())
        .await
        .expect("datagram in time")
        .unwrap();
    assert_eq!(received, b"ping");

    let health = client.health().unwrap();
    assert_eq!(health["running"], json!(true));
    assert_eq!(health["failure"], json!(null));

    // Retiring the network ends the connection it still carries, and no
    // new one opens on it.
    client.instance().retire();
    assert!(stream.write_all(b"more").await.is_err());
    let error = client
        .connect(&target("10.144.0.1:7000"))
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::ConnectionReset);
    assert_eq!(client.health().unwrap()["running"], json!(false));
}

#[tokio::test]
async fn an_echo_request_reaches_the_other_node_and_comes_back() {
    use std::net::IpAddr;

    let (server, client) = two_nodes();
    server.instance().start();
    let far: IpAddr = "10.144.0.1".parse().unwrap();

    // The link comes up in the background; requests sent before it carries
    // them just time out, like on a real network.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut seq = 0u16;
    let round_trip = loop {
        seq += 1;
        match client
            .ping(far, 0x4242, seq, b"payload", Duration::from_secs(1))
            .await
        {
            Ok(round_trip) => break round_trip,
            Err(error) if Instant::now() < deadline => {
                assert_eq!(error.kind(), ErrorKind::TimedOut, "{error}");
            }
            Err(error) => panic!("no echo reply: {error}"),
        }
    };
    assert!(round_trip < Duration::from_secs(1));

    // The node's own address answers at once, without a packet.
    let own: IpAddr = "10.144.0.2".parse().unwrap();
    let own_reply = client
        .ping(own, 1, 1, b"", Duration::from_millis(1))
        .await
        .unwrap();
    assert_eq!(own_reply, Duration::ZERO);

    // Outside the network nothing is sent; a payload past the MTU is refused.
    let outside: IpAddr = "192.0.2.1".parse().unwrap();
    let error = client
        .ping(outside, 1, 1, b"", Duration::from_millis(50))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    let error = client
        .ping(far, 1, 2, &[0u8; 4000], Duration::from_millis(50))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);

    // Retiring the network fails the requests it still waits for.
    client.instance().retire();
    assert!(client
        .ping(far, 1, 3, b"", Duration::from_millis(50))
        .await
        .is_err());
}

#[tokio::test]
async fn nothing_outside_the_network_is_dialed() {
    let (_, client) = two_nodes();
    for outside in ["192.0.2.1:80", "10.144.1.1:80", "[2001:db8::1]:443"] {
        let error = client.connect(&target(outside)).await.err().unwrap();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{outside}");
    }
    // Its own virtual address is not a destination either.
    let error = client
        .connect(&target("10.144.0.2:80"))
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    let error = client
        .connect(&TargetAddr::Domain("10.144.9.9".into(), 80))
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
}

#[tokio::test]
async fn a_managed_network_without_this_node_in_its_key_list_waits() {
    let config: MeshConfig = serde_json::from_value(json!({
        "config_version": 1,
        "network": {
            "name": "outbound-managed",
            "secret": "s3cr3t",
            "native_keys": ["AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="],
        },
        "node": {"address": "10.145.0.2/24", "role": "access"},
        "peers": [{"server": "127.0.0.1", "port": 1}],
    }))
    .unwrap();
    let outbound = MeshOutbound::unshared(config.validate().unwrap()).unwrap();
    let error = outbound
        .connect(&target("10.145.0.1:80"))
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::NotConnected);
    assert_eq!(
        outbound.instance().state(),
        (false, Some(Failure::NativeKeysPending))
    );
}

fn access_node(name: &str, address: &str) -> MeshSettings {
    let config: MeshConfig = serde_json::from_value(json!({
        "config_version": 1,
        "network": {"name": name, "secret": "s3cr3t", "kind": "legacy"},
        "node": {"address": address, "role": "access"},
        "peers": [{"server": "127.0.0.1", "port": 1}],
    }))
    .unwrap();
    config.validate().unwrap()
}

static SLOT: EngineSlot = EngineSlot::new(GRACE);

fn outbound_settings(name: &str, address: &str) -> Settings {
    let value = json!({
        "config_version": 1,
        "network": {"name": name, "secret": "s3cr3t", "kind": "legacy"},
        "node": {"address": address, "role": "access"},
        "peers": [{"server": "127.0.0.1", "port": 1}],
    });
    value.as_object().unwrap().clone()
}

#[tokio::test]
async fn building_an_outbound_starts_nothing_until_the_engine_commits() {
    let built = Arc::new(Mutex::new(Vec::new()));
    let factory = MeshFactory::bound(&SLOT, built.clone());
    let outbound = factory
        .build(
            &outbound_settings("outbound-commit", "10.146.0.2/24"),
            Arc::new(TcpDialer),
        )
        .unwrap();
    // Built, not adopted: no engine runs and nothing started.
    assert!(SLOT.current().is_none());
    let error = outbound
        .connect(&target("10.146.0.1:80"))
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::NotConnected);
    let hold = SLOT.acquire().unwrap();
    let engine = hold.engine().clone();
    engine
        .registry()
        .commit(std::mem::take(&mut *built.lock().unwrap()))
        .expect("adopt the built network");
    let networks = engine.registry().networks();
    assert_eq!(networks.len(), 1);
    let instance = networks[0].instance.clone().unwrap();
    // A draft profile with other settings builds without touching it.
    let draft = factory
        .build(
            &outbound_settings("outbound-commit", "10.146.0.9/24"),
            Arc::new(TcpDialer),
        )
        .unwrap();
    let error = draft.connect(&target("10.146.0.1:80")).await.err().unwrap();
    assert_eq!(error.kind(), ErrorKind::NotConnected);
    assert!(!instance.is_retired());
    hold.close();
    assert!(engine.is_stopped());
    assert!(instance.is_retired());
}

#[tokio::test]
async fn a_detached_outbound_is_unsupported() {
    let outbound = MeshFactory::detached()
        .build(
            &outbound_settings("outbound-detached", "10.148.0.2/24"),
            Arc::new(TcpDialer),
        )
        .unwrap();
    let error = outbound
        .connect(&target("10.148.0.1:80"))
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::Unsupported);
    let error = outbound
        .open_udp(&target("10.148.0.1:53"))
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::Unsupported);
}

#[test]
fn a_driver_whose_runtime_is_gone_counts_as_stopped() {
    let outbound =
        MeshOutbound::unshared(access_node("outbound-runtime", "10.149.0.2/24")).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    // Started on a runtime that is dropped before the driver task ever ran.
    runtime.block_on(async { outbound.instance().start() });
    assert_eq!(outbound.instance().state(), (true, None));
    drop(runtime);
    assert_eq!(outbound.instance().state(), (false, Some(Failure::Stopped)));
}

/// A node that leaves its address empty holds none until its initial sync is
/// done; then it holds one in the other node's network, its stack carries it,
/// and it reaches the other node with it (spec §15.10.3 item 5). The other
/// node keeps a fixed address and serves the snapshot, as a Profile member
/// does in a build with the feature.
#[cfg(feature = "profile-auto-address")]
#[tokio::test]
async fn a_node_with_an_automatic_address_reaches_the_other_node_once_it_holds_one() {
    use outbound_mesh::profile_address::{ensure_private, Status};

    let port = free_port();
    let server = settings(
        json!({
            "address": "10.144.0.1/24",
            "role": "full",
            "listen": [{"transport": "tcp", "port": port, "address": "127.0.0.1"}],
        }),
        json!([]),
    );
    let config: MeshConfig = serde_json::from_value(json!({
        "config_version": 1,
        "network": {"name": "outbound-test", "secret": "s3cr3t", "kind": "legacy"},
        "node": {"address": "", "role": "access", "instance_id": "device-auto"},
        "peers": [{"server": "127.0.0.1", "port": port, "transport": "tcp"}],
    }))
    .unwrap();
    let mut client = config.validate_profile_auto().unwrap();
    let state = std::env::temp_dir().join(format!("auto-outbound-{}", std::process::id()));
    ensure_private(&state).unwrap();
    client.auto_address.as_mut().unwrap().state_dir = Some(state.clone());
    let server = MeshOutbound::unshared(server).unwrap();
    let client = MeshOutbound::unshared(client).unwrap();
    server.instance().start();
    client.instance().start();
    assert!(!client.instance().reaches("10.144.0.1".parse().unwrap()));

    let deadline = Instant::now() + Duration::from_secs(60);
    let held = loop {
        let snapshot = client.instance().snapshot().borrow().clone();
        if let Some(held) = snapshot.own_networks.first() {
            assert_eq!(snapshot.address_acquisition, Some(Status::Ready));
            break *held;
        }
        assert!(
            Instant::now() < deadline,
            "no address: {:?}",
            snapshot.address_acquisition
        );
        sleep(Duration::from_millis(200)).await;
    };
    assert_eq!(held.trunc().to_string(), "10.144.0.0/24");
    assert_ne!(held.address().to_string(), "10.144.0.1");
    assert!(client.instance().reaches("10.144.0.1".parse().unwrap()));

    let accepting = {
        let server = server.clone();
        tokio::spawn(async move {
            let mut stream = server.accept_tcp(7000).await.unwrap();
            let mut buffer = [0u8; 5];
            stream.read_exact(&mut buffer).await.unwrap();
            stream.write_all(&buffer).await.unwrap();
            stream.flush().await.unwrap();
        })
    };
    let mut stream = loop {
        match client.connect(&target("10.144.0.1:7000")).await {
            Ok(stream) => break stream,
            Err(error) if Instant::now() < deadline => {
                assert_ne!(error.kind(), ErrorKind::InvalidInput, "{error}");
                sleep(Duration::from_millis(200)).await;
            }
            Err(error) => panic!("no connection: {error}"),
        }
    };
    stream.write_all(b"hello").await.unwrap();
    let mut echo = [0u8; 5];
    timeout(Duration::from_secs(10), stream.read_exact(&mut echo))
        .await
        .expect("echo in time")
        .unwrap();
    assert_eq!(&echo, b"hello");
    timeout(Duration::from_secs(10), accepting)
        .await
        .expect("server done")
        .unwrap();
    std::fs::remove_dir_all(&state).unwrap();
}
