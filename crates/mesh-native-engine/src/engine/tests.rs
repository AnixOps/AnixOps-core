use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use mesh_native_host::{NativeState, PlaneChange};
use mesh_native_node::routing::MetricMode;
use outbound_mesh::dns::DnsSettings;
use tokio::sync::{mpsc, oneshot, watch};

use super::*;

/// A state directory that goes with the test.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("mesh-native-engine-{}-{next}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&path);
        Self(path)
    }

    fn activate(&self) {
        let state = NetworkState::open(&self.0).unwrap();
        let mut gate = PlaneGate::open(&state).unwrap();
        let change = gate.request(Some(NativeState::Active)).unwrap();
        assert_eq!(change, PlaneChange::Activate);
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// An interface that never reads and records its routes.
#[derive(Default)]
struct Fake {
    routes: Mutex<BTreeSet<(IpAddr, u8)>>,
}

impl Tunnel for Fake {
    fn name(&self) -> &str {
        "anixmesh-test"
    }

    async fn recv(&self, _buffer: &mut [u8]) -> io::Result<usize> {
        std::future::pending().await
    }

    async fn send(&self, packet: &[u8]) -> io::Result<usize> {
        Ok(packet.len())
    }

    fn add_route(&self, network: IpAddr, prefix: u8) -> io::Result<()> {
        self.routes.lock().unwrap().insert((network, prefix));
        Ok(())
    }

    fn remove_route(&self, network: IpAddr, prefix: u8) -> io::Result<()> {
        self.routes.lock().unwrap().remove(&(network, prefix));
        Ok(())
    }

    fn local_networks(&self) -> io::Result<Vec<(IpAddr, u8)>> {
        Ok(Vec::new())
    }

    fn foreign_routes(&self) -> io::Result<Vec<IpNet>> {
        Ok(Vec::new())
    }
}

#[test]
fn the_plane_is_stored_before_native_and_given_up_after_it_stopped() {
    let dir = Dir::new();
    dir.activate();
    let state = NetworkState::open(&dir.0).unwrap();
    assert!(state.plane().unwrap().is_active());
    let mut gate = PlaneGate::open(&state).unwrap();
    assert!(!gate.compat_allowed().unwrap());
    let change = gate.request(Some(NativeState::Off)).unwrap();
    assert_eq!(change, PlaneChange::Deactivate);
    // Still stored as native until the engine ended.
    assert!(!gate.compat_allowed().unwrap());
    assert!(state.plane().unwrap().is_active());
    gate.stopped().unwrap();
    assert!(gate.compat_allowed().unwrap());
}

#[test]
fn routes_into_the_machines_own_networks_are_left_out() {
    let lan: IpAddr = "192.168.1.5".parse().unwrap();
    let own: IpAddr = "192.168.1.0".parse().unwrap();
    let other: IpAddr = "10.20.4.5".parse().unwrap();
    let routes = Routes::default();
    let tunnel = Fake::default();
    let behind: IpAddr = "10.20.8.0".parse().unwrap();
    let foreign = [IpNet::parse("10.20.0.0/16").unwrap()];
    let wanted = [(own, 24), (other, 32), (behind, 24)];
    routes.sync(&tunnel, &wanted, &[(lan, 24)], &foreign);
    let installed = tunnel.routes.lock().unwrap().clone();
    // A member's own address goes before another program's wider route.
    assert_eq!(installed, BTreeSet::from([(other, 32)]));
    assert!(routes.covers(other) && !routes.covers(behind));
    routes.clear(&tunnel);
    assert!(tunnel.routes.lock().unwrap().is_empty());
}

#[test]
fn accepted_subnets_and_system_routes_limit_what_is_routed() {
    let config: outbound_mesh::MeshConfig = serde_json::from_value(serde_json::json!({
        "config_version": 1,
        "network": {"name": "cn", "secret": "0123456789abcdef", "kind": "managed"},
        "node": {"address": "10.150.0.7/16", "role": "full"},
        "subnets": {"accept": ["10.20.0.0/16"]},
        "routing": {"policy": "latency", "system_routes": ["10.20.1.0/24"]},
        "peers": [{ "server": "peer.example", "port": 40000 }],
    }))
    .unwrap();
    let policy = Policy::of(&config.validate().unwrap());
    let route = |text: &str, prefix| (text.parse::<IpAddr>().unwrap(), prefix);
    let member = route("10.150.0.9", 32);
    let listed = route("10.20.1.0", 24);
    let wanted = vec![
        member,
        listed,
        route("10.20.2.0", 24),
        route("192.168.7.0", 24),
    ];
    assert_eq!(policy.system_routes(wanted.clone()), [member, listed]);
    assert_eq!(Policy::default().system_routes(wanted.clone()), wanted);
    // An IPv4 header with only the addresses filled in.
    let packet = |source: [u8; 4], destination: [u8; 4]| {
        let mut packet = [0; 20];
        packet[0] = 0x45;
        packet[3] = 20; // total length: the header alone
        packet[12..16].copy_from_slice(&source);
        packet[16..].copy_from_slice(&destination);
        packet
    };
    let (own, accepted, refused) = ([10, 150, 0, 7], [10, 20, 2, 1], [192, 168, 7, 1]);
    assert!(policy.accepts_to(&packet(own, accepted)));
    assert!(!policy.accepts_to(&packet(own, refused)));
    assert!(policy.accepts_from(&packet(accepted, own)));
    assert!(!policy.accepts_from(&packet(refused, own)));
    assert_eq!(policy.metric_mode(), MetricMode::Latency);
}

#[test]
fn an_undecodable_manifest_is_refused() {
    let refused = delivery::assemble(&BTreeMap::new(), &[1, 2, 3], &[]);
    assert!(matches!(refused, Err(EngineError::Graph(_))));
}

#[test]
fn identities_are_kept_once() {
    let identity = |certificate: u8| mesh_native_node::LocalIdentity {
        node_id: std::num::NonZeroU32::MIN,
        network_id: [0; 16],
        current: mesh_native_node::LocalKey {
            secret: mesh_native_core::asymmetric::X25519Secret::from_bytes(
                &mesh_native_core::SecretBytes::from_ref(&[1; 32]),
            ),
            certificate: vec![certificate],
        },
        previous: None,
    };
    let keyring = Keyring::default();
    let first = keyring.keep(identity(1));
    let second = keyring.keep(identity(2));
    assert!(std::ptr::eq(first, keyring.keep(identity(1))));
    assert!(std::ptr::eq(second, keyring.keep(identity(2))));
    // With a previous key it is another identity.
    let mut rotated = identity(1);
    rotated.previous = Some(identity(2).current);
    assert!(keyring.keep(rotated).previous.is_some());
    assert!(std::ptr::eq(first, keyring.keep(identity(1))));
}

fn settings(dir: &Dir) -> Settings<'_> {
    Settings {
        dir: &dir.0,
        listen_port: 0,
        clock_reliable: true,
        dns: DnsFeed {
            settings: watch::channel(DnsSettings::default()).1,
            virtual_subnets: Vec::new(),
            local_addresses: Vec::new(),
            published: PublishedNames::default(),
        },
        policy: Policy::default(),
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap()
}

#[test]
fn an_engine_starts_only_on_the_stored_native_plane() {
    let dir = Dir::new();
    let keyring = Keyring::default();
    runtime().block_on(async {
        let refused = Engine::start(settings(&dir), &keyring, Fake::default()).await;
        assert!(matches!(refused, Err(EngineError::NotActive)));
    });
}

#[test]
fn a_stopped_engine_has_released_its_port() {
    let dir = Dir::new();
    dir.activate();
    let keyring = Keyring::default();
    runtime().block_on(async {
        let free = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_port = free.local_addr().unwrap().port();
        drop(free);
        let fixed = Settings {
            listen_port,
            ..settings(&dir)
        };
        let engine = Engine::start(fixed, &keyring, Fake::default())
            .await
            .unwrap();
        let (commands, receiver) = mpsc::channel(1);
        let (notices, _notified) = mpsc::channel(1);
        commands.send(Command::Stop).await.unwrap();
        engine.run(receiver, notices).await.unwrap();
        std::net::TcpListener::bind(("0.0.0.0", listen_port)).unwrap();
        std::net::UdpSocket::bind(("0.0.0.0", listen_port)).unwrap();
    });
}

#[test]
fn without_a_certificate_the_network_stays_down_and_says_why() {
    let dir = Dir::new();
    dir.activate();
    let keyring = Keyring::default();
    runtime().block_on(async {
        let engine = Engine::start(settings(&dir), &keyring, Fake::default())
            .await
            .unwrap();
        let (commands, receiver) = mpsc::channel(4);
        let (notices, _notified) = mpsc::channel(4);
        let ask = async {
            let (reply, status) = oneshot::channel();
            commands.send(Command::Status(reply)).await.unwrap();
            let status = status.await.unwrap();
            assert_eq!(status.failure.unwrap().code, "certificate_pending");
            commands.send(Command::Stop).await.unwrap();
        };
        let both = async { tokio::join!(engine.run(receiver, notices), ask).0 };
        tokio::time::timeout(Duration::from_secs(10), both)
            .await
            .unwrap()
            .unwrap();
    });
}
