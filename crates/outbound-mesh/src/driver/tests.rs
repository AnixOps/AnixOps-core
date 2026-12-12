use super::dialing::{
    endpoint_dial, redial_wait, serve_udp, stun_probe, Cancel, DialDelay, UdpCmd,
};
use super::*;
use crate::config::{HostGroup, ListenConfig, MeshConfig, PeerEndpoint};
use crate::nat;
use crate::wire::udp::{self, Datagram};
use std::net::Ipv4Addr;
use tokio::time::timeout;

fn settings(address: &str, role: &str) -> MeshSettings {
    let config = serde_json::json!({
        "config_version": 1,
        "network": {"name": "office", "secret": "s3cr3t", "kind": "legacy"},
        "node": {"address": address, "role": role},
        "peers": [{"server": "peer.example", "port": 40000}],
    });
    let config: MeshConfig = serde_json::from_value(config).unwrap();
    config.validate().unwrap()
}

#[test]
fn a_member_takes_the_state_of_its_to_peer_path() {
    let ip = |text: &str| -> IpAddr { text.parse().unwrap() };
    let path = |target, state, unreachable| PathStatus {
        bidirectional: false,
        id: String::new(),
        target,
        via: vec![ip("10.144.0.3")],
        state,
        reason: None,
        unreachable,
    };
    let seven = PathTarget::Peer(ip("10.144.0.7"));
    let subnet = PathTarget::Subnet(IpNet::parse("192.168.10.0/24").unwrap());
    let of = |state, unreachable| {
        member_path_state(
            &[
                path(subnet, "fallback", None),
                path(seven, state, unreachable),
            ],
            &[ip("10.144.0.7")],
        )
    };
    assert_eq!(of("active", None), ("custom", None));
    assert_eq!(of("pending", None), ("auto", None));
    assert_eq!(
        of("first_hop_only", Some(ip("10.144.0.4"))).0,
        "first_hop_only"
    );
    assert_eq!(
        of("fallback", Some(ip("10.144.0.3"))),
        ("fallback", Some(ip("10.144.0.3")))
    );
    // Another member, a node only a subnet path covers, and no paths.
    let paths = [path(seven, "active", None), path(subnet, "active", None)];
    assert_eq!(
        member_path_state(&paths, &[ip("10.144.0.8")]),
        ("auto", None)
    );
    assert_eq!(member_path_state(&[], &[ip("10.144.0.7")]), ("auto", None));
}

struct Running {
    to_mesh: mpsc::Sender<Vec<u8>>,
    from_mesh: mpsc::Receiver<Vec<u8>>,
    snapshots: watch::Receiver<Snapshot>,
    local_networks: watch::Sender<Option<LocalNetworks>>,
    shutdown: watch::Sender<bool>,
    task: tokio::task::JoinHandle<io::Result<()>>,
}

async fn start(settings: MeshSettings, listeners: Listeners) -> Running {
    start_with(settings, listeners, Some(LocalNetworks::default())).await
}

async fn start_with(
    settings: MeshSettings,
    listeners: Listeners,
    local: Option<LocalNetworks>,
) -> Running {
    let (_, paths) = watch::channel(Vec::new());
    let (_, host_groups) = watch::channel(HostGroupUpdate::default());
    start_with_routing(settings, listeners, local, paths, host_groups).await
}

async fn start_with_routing(
    settings: MeshSettings,
    listeners: Listeners,
    local: Option<LocalNetworks>,
    paths: watch::Receiver<Vec<CustomPath>>,
    host_groups: watch::Receiver<HostGroupUpdate>,
) -> Running {
    start_driver(settings, listeners, local, paths, host_groups, None)
}

fn start_driver(
    settings: MeshSettings,
    listeners: Listeners,
    local: Option<LocalNetworks>,
    paths: watch::Receiver<Vec<CustomPath>>,
    host_groups: watch::Receiver<HostGroupUpdate>,
    migration: Option<mpsc::Receiver<MigrationRoutes>>,
) -> Running {
    start_driver_with_witness(
        settings,
        listeners,
        local,
        paths,
        host_groups,
        migration,
        None,
    )
}

fn start_driver_with_witness(
    settings: MeshSettings,
    listeners: Listeners,
    local: Option<LocalNetworks>,
    paths: watch::Receiver<Vec<CustomPath>>,
    host_groups: watch::Receiver<HostGroupUpdate>,
    migration: Option<mpsc::Receiver<MigrationRoutes>>,
    witness: Option<LegacyWitnessServer>,
) -> Running {
    let rng = SystemRandom::new();
    let static_key = KeyPair::generate(&rng).unwrap();
    let (to_mesh, from_interface) = mpsc::channel(16);
    let (to_interface, from_mesh) = mpsc::channel(16);
    let (snapshot_tx, snapshots) = watch::channel(Snapshot::default());
    let (shutdown_tx, shutdown) = watch::channel(false);
    let (local_tx, local_networks) = watch::channel(local);
    let (_, native_keys) = watch::channel(None);
    let (_, dns) = watch::channel(DnsSettings::default());
    let (_, route_overrides) = watch::channel(Vec::new());
    let (_, foreign_routes) = watch::channel(Vec::new());
    let task = tokio::spawn(run_with_migration_and_witness(
        settings,
        static_key,
        listeners,
        Channels {
            from_interface,
            to_interface,
            snapshots: snapshot_tx,
            local_networks,
            native_keys,
            dns,
            paths,
            waypoint_updates: None,
            route_policy: watch::channel(RoutePolicy::default()).1,
            host_groups,
            route_overrides,
            foreign_routes,
            shutdown,
            border: None,
        },
        migration,
        witness,
    ));
    Running {
        to_mesh,
        from_mesh,
        snapshots,
        local_networks: local_tx,
        shutdown: shutdown_tx,
        task,
    }
}

fn ipv4_packet(source: [u8; 4], destination: [u8; 4]) -> Vec<u8> {
    let mut packet = vec![0u8; 28];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&28u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&source);
    packet[16..20].copy_from_slice(&destination);
    packet
}

async fn two_nodes(transport: Transport) {
    let mut server = settings("10.144.0.1/24", "full");
    server.peers.clear();
    server.listen = vec![ListenConfig {
        transport,
        port: 0,
        address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    }];
    let listeners = Listeners::bind(&server).await.unwrap();
    let port = listeners.local_addrs().unwrap()[0].1.port();
    let mut client = settings("10.144.0.2/24", "full");
    client.peers = vec![PeerEndpoint {
        server: "127.0.0.1".into(),
        port,
        transport,
    }];
    client.listen.clear();
    let client_listeners = Listeners::bind(&client).await.unwrap();

    let mut a = start(server, listeners).await;
    let b = start(client, client_listeners).await;

    // Node IDs are new every start; the first snapshot names them.
    let id_of = |running: &Running| {
        let mut snapshots = running.snapshots.clone();
        async move {
            loop {
                let id = snapshots.borrow().peer_id;
                if id != 0 {
                    return id;
                }
                snapshots.changed().await.unwrap();
            }
        }
    };
    let a_id = timeout(Duration::from_secs(5), id_of(&a)).await.unwrap();
    let b_id = timeout(Duration::from_secs(5), id_of(&b)).await.unwrap();

    // Wait until both know each other's address.
    timeout(Duration::from_secs(20), async {
        let mut snapshots = b.snapshots.clone();
        loop {
            if snapshots
                .borrow()
                .routes
                .iter()
                .any(|route| route.0 == a_id)
            {
                break;
            }
            snapshots.changed().await.unwrap();
        }
    })
    .await
    .expect("the nodes find each other");
    sleep(Duration::from_secs(2)).await;

    let packet = ipv4_packet([10, 144, 0, 2], [10, 144, 0, 1]);
    b.to_mesh.send(packet.clone()).await.unwrap();
    let received = timeout(Duration::from_secs(5), a.from_mesh.recv())
        .await
        .expect("delivered in time");
    assert_eq!(received, Some(packet));
    assert_eq!(a.snapshots.borrow().neighbours, vec![b_id]);
    let members = b.snapshots.borrow().members.clone();
    let member = members
        .iter()
        .find(|member| member.peer_id == a_id)
        .expect("a is listed");
    assert_eq!(member.addresses, [IpAddr::V4(Ipv4Addr::new(10, 144, 0, 1))]);
    assert_eq!((member.hops, member.via.is_empty()), (1, true));
    assert_eq!(b.snapshots.borrow().rejected_advertisements, 0);
}

#[test]
fn only_a_refusal_marks_the_dial_task() {
    let refused = Arc::new(AtomicBool::new(false));
    note_refusal(CloseReason::Timeout, Some(&refused));
    assert!(!refused.load(Ordering::Relaxed));
    note_refusal(CloseReason::NotNative(7), None);
    note_refusal(CloseReason::NotNative(7), Some(&refused));
    assert!(refused.load(Ordering::Relaxed));
    // The dial task reads it once, then waits as a refused peer.
    let mut delay = DialDelay::new();
    assert_eq!(
        delay.after(Duration::ZERO, refused.swap(false, Ordering::Relaxed)),
        REFUSED_MIN
    );
    assert!(!refused.load(Ordering::Relaxed));
}

#[tokio::test]
async fn a_new_list_ends_the_wait_of_a_refused_peer() {
    let (keys_tx, mut keys) = watch::channel(None);
    let mut delay = DialDelay::new();
    let wait = delay.after(Duration::ZERO, true);
    assert_eq!(wait, REFUSED_MIN);
    let started = Instant::now();
    let waiting = redial_wait(REFUSED_MAX, &mut delay, &mut keys);
    let update = async {
        sleep(Duration::from_millis(50)).await;
        keys_tx.send(Some(vec![[1; 32]])).unwrap();
        std::future::pending::<()>().await;
    };
    tokio::select! {
        () = waiting => {}
        () = update => unreachable!(),
    }
    assert!(started.elapsed() < Duration::from_secs(5));
    // Refusals start over: the next one waits the least again.
    assert_eq!(delay.after(Duration::ZERO, true), REFUSED_MIN);
}

/// Waits until `running`'s snapshot passes `check`.
async fn wait_for(running: &Running, check: impl Fn(&Snapshot) -> bool) {
    let mut snapshots = running.snapshots.clone();
    timeout(Duration::from_secs(20), async {
        loop {
            if check(&snapshots.borrow()) {
                break;
            }
            snapshots.changed().await.unwrap();
        }
    })
    .await
    .expect("the snapshot comes in time");
}

#[tokio::test]
async fn witness_reobservation_tracks_writer_without_timer_churn() {
    let subnet = IpNet::parse("192.168.40.0/24").unwrap();
    let mut server = settings("10.144.0.1/24", "full");
    server.relay = true;
    server.advertise_subnets = vec![subnet];
    server.peers.clear();
    server.listen = vec![ListenConfig {
        transport: Transport::Tcp,
        port: 0,
        address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    }];
    let listeners = Listeners::bind(&server).await.unwrap();
    let port = listeners.local_addrs().unwrap()[0].1.port();
    let mut client = settings("10.144.0.2/24", "full");
    client.relay = true;
    client.peers = vec![PeerEndpoint {
        server: "127.0.0.1".into(),
        port,
        transport: Transport::Tcp,
    }];
    let client_listeners = Listeners::bind(&client).await.unwrap();
    let server = start(server, listeners).await;
    let (handle, witness) = LegacyWitnessServer::channel();
    let (_, paths) = watch::channel(Vec::new());
    let (_, groups) = watch::channel(HostGroupUpdate::default());
    let client = start_driver_with_witness(
        client,
        client_listeners,
        Some(LocalNetworks::default()),
        paths,
        groups,
        None,
        Some(witness),
    );
    wait_for(&client, |snapshot| snapshot.system_routes.contains(&subnet)).await;
    let first = timeout(Duration::from_secs(5), handle.observe(vec![subnet]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.paths.len(), 1);
    assert_eq!(first.paths[0].prefix, subnet);
    assert_eq!(first.paths[0].advertiser, first.paths[0].next_hop);
    assert!(handle
        .observe(vec![subnet; crate::routes::MAX_SUBNETS_PER_PEER + 1])
        .await
        .is_none());

    client
        .to_mesh
        .send(ipv4_packet([10, 144, 0, 2], [192, 168, 40, 1]))
        .await
        .unwrap();
    sleep(Duration::from_millis(1200)).await;
    let unchanged = handle.observe(vec![subnet]).await.unwrap();
    assert_eq!(unchanged.revision, first.revision);
    assert_eq!(unchanged.paths, first.paths);

    server.task.abort();
    wait_for(&client, |snapshot| snapshot.neighbours.is_empty()).await;
    let after = handle.observe(vec![subnet]).await.unwrap();
    assert!(after.revision > first.revision);
    assert!(after.paths.is_empty());
    client.task.abort();
}

async fn start_migration_driver(migration: mpsc::Receiver<MigrationRoutes>, lan: IpNet) -> Running {
    let mut node = settings("10.144.0.1/24", "full");
    node.relay = true;
    node.peers.clear();
    node.listen.clear();
    node.advertise_subnets = vec![lan];
    let listeners = Listeners::bind(&node).await.unwrap();
    let (_, paths) = watch::channel(Vec::new());
    let (_, host_groups) = watch::channel(HostGroupUpdate::default());
    start_driver(
        node,
        listeners,
        Some(LocalNetworks::default()),
        paths,
        host_groups,
        Some(migration),
    )
}

fn queue_migration(
    sender: &mpsc::Sender<MigrationRoutes>,
    generation: u64,
    prefixes: Vec<IpNet>,
) -> oneshot::Receiver<Result<(), &'static str>> {
    let (applied, result) = oneshot::channel();
    assert!(sender
        .try_send(MigrationRoutes {
            generation,
            prefixes,
            applied,
        })
        .is_ok());
    result
}

async fn migration_ack(
    result: oneshot::Receiver<Result<(), &'static str>>,
) -> Result<(), &'static str> {
    timeout(Duration::from_secs(5), result)
        .await
        .expect("the driver answers in time")
        .expect("the driver acknowledges the update")
}

#[tokio::test]
async fn a_closed_migration_channel_discards_buffered_grants_and_withdraws_routes() {
    let lan = IpNet::parse("192.168.30.0/24").unwrap();
    let installed = IpNet::parse("10.230.0.0/24").unwrap();
    let replacement = IpNet::parse("10.231.0.0/24").unwrap();
    let (sender, migration) = mpsc::channel(1);
    let running = start_migration_driver(migration, lan).await;
    assert_eq!(
        migration_ack(queue_migration(&sender, 1, vec![installed])).await,
        Ok(()),
    );
    assert!(running.snapshots.borrow().advertising.contains(&installed));

    // 提交替换与关闭通道之间不让出执行权。
    let buffered = queue_migration(&sender, 2, vec![replacement]);
    drop(sender);
    assert!(timeout(Duration::from_secs(5), buffered)
        .await
        .expect("the discarded update is released")
        .is_err());
    assert_eq!(running.snapshots.borrow().advertising, [lan]);
    running.task.abort();
}

#[tokio::test]
async fn stale_migration_generations_cannot_change_published_routes() {
    let lan = IpNet::parse("192.168.30.0/24").unwrap();
    let migrated = IpNet::parse("10.230.0.0/24").unwrap();
    let (sender, migration) = mpsc::channel(1);
    let running = start_migration_driver(migration, lan).await;
    assert_eq!(
        migration_ack(queue_migration(&sender, 1, vec![migrated])).await,
        Ok(()),
    );
    let advertising = running.snapshots.borrow().advertising.clone();
    assert!(advertising.contains(&migrated));

    // Even a rejected mutation advances the generation. A delayed
    // revocation must not overwrite the still-applied rules.
    assert_eq!(
        migration_ack(queue_migration(&sender, 3, vec![lan])).await,
        Err("invalid migration prefixes for this network"),
    );
    assert_eq!(
        migration_ack(queue_migration(&sender, 2, Vec::new())).await,
        Err("stale migration generation"),
    );
    assert_eq!(running.snapshots.borrow().advertising, advertising);

    assert_eq!(
        migration_ack(queue_migration(&sender, 4, Vec::new())).await,
        Ok(()),
    );
    assert_eq!(
        migration_ack(queue_migration(&sender, 4, vec![migrated])).await,
        Err("stale migration generation"),
    );
    assert_eq!(running.snapshots.borrow().advertising, [lan]);
    running.task.abort();
}

#[tokio::test]
async fn a_withdrawing_driver_acknowledges_revocation_and_refuses_new_grants() {
    let lan = IpNet::parse("192.168.30.0/24").unwrap();
    let migrated = IpNet::parse("10.230.0.0/24").unwrap();
    let (sender, migration) = mpsc::channel(1);
    let running = start_migration_driver(migration, lan).await;
    let mut owner = MigrationRouteSender::new(sender);
    assert_eq!(
        timeout(Duration::from_secs(5), owner.replace(vec![migrated]))
            .await
            .expect("the initial grant is answered in time"),
        Ok(()),
    );
    assert!(running.snapshots.borrow().advertising.contains(&migrated));

    running.shutdown.send(true).unwrap();
    wait_for(&running, |snapshot| snapshot.withdrawing).await;
    assert!(running.snapshots.borrow().advertising.is_empty());
    assert_eq!(
        timeout(Duration::from_secs(5), owner.replace(vec![migrated]))
            .await
            .expect("the late grant is answered in time"),
        Err("network is shutting down"),
    );
    assert_eq!(
        timeout(Duration::from_secs(5), owner.replace(Vec::new()))
            .await
            .expect("the revocation is answered in time"),
        Ok(()),
    );
    {
        let snapshot = running.snapshots.borrow();
        assert!(snapshot.withdrawing);
        assert!(snapshot.advertising.is_empty());
    }

    timeout(Duration::from_secs(10), running.task)
        .await
        .expect("the node stops after withdrawal")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn no_subnet_is_installed_before_the_local_networks_are_read() {
    let config = serde_json::json!({
        "config_version": 1,
        "network": {"name": "office", "secret": "s3cr3t", "kind": "legacy"},
        "node": {"address": "10.144.0.1/24", "role": "full"},
        "peers": [{"server": "peer.example", "port": 40000}],
        "subnets": {"advertise": ["192.168.10.0/24"]},
    });
    let mut server: MeshSettings = serde_json::from_value::<MeshConfig>(config)
        .unwrap()
        .validate()
        .unwrap();
    server.peers.clear();
    // Port 0 is refused in a configuration; a test binds any free one.
    server.listen = vec![ListenConfig {
        transport: Transport::Tcp,
        port: 0,
        address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    }];
    let listeners = Listeners::bind(&server).await.unwrap();
    let port = listeners.local_addrs().unwrap()[0].1.port();
    let mut client = settings("10.144.0.2/24", "full");
    client.peers = vec![PeerEndpoint {
        server: "127.0.0.1".into(),
        port,
        transport: Transport::Tcp,
    }];
    client.listen.clear();
    let client_listeners = Listeners::bind(&client).await.unwrap();
    let a = start(server, listeners).await;
    let b = start_with(client, client_listeners, None).await;
    let subnet = IpNet::parse("192.168.10.0/24").unwrap();

    wait_for(&a, |snapshot| snapshot.local_networks_read).await;
    wait_for(&b, |snapshot| !snapshot.members.is_empty()).await;
    sleep(Duration::from_secs(2)).await;
    assert!(b.snapshots.borrow().system_routes.is_empty());
    assert!(!b.snapshots.borrow().local_networks_read);

    b.local_networks
        .send(Some(LocalNetworks::default()))
        .unwrap();
    wait_for(&b, |snapshot| snapshot.system_routes == [subnet]).await;
    assert!(b.snapshots.borrow().local_networks_read);

    // A later failed read keeps what is known.
    b.local_networks.send(None).unwrap();
    sleep(Duration::from_secs(2)).await;
    assert_eq!(b.snapshots.borrow().system_routes, [subnet]);
    assert!(b.snapshots.borrow().local_networks_read);
}

#[tokio::test]
async fn an_aborted_driver_frees_its_listening_port() {
    let mut server = settings("10.144.0.1/24", "full");
    server.peers.clear();
    server.listen = vec![ListenConfig {
        transport: Transport::Tcp,
        port: 0,
        address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    }];
    let listeners = Listeners::bind(&server).await.unwrap();
    let address = listeners.local_addrs().unwrap()[0].1;
    let rng = SystemRandom::new();
    let (_to_mesh, from_interface) = mpsc::channel(16);
    let (to_interface, _from_mesh) = mpsc::channel(16);
    let (snapshot_tx, mut snapshots) = watch::channel(Snapshot::default());
    let (_shutdown_tx, shutdown) = watch::channel(false);
    let (_local, local_networks) = watch::channel(Some(LocalNetworks::default()));
    let (_keys, native_keys) = watch::channel(None);
    let (_dns, dns) = watch::channel(DnsSettings::default());
    let (_groups, host_groups) = watch::channel(HostGroupUpdate::default());
    let (_paths, paths) = watch::channel(Vec::new());
    let (_overrides, route_overrides) = watch::channel(Vec::new());
    let (_foreign, foreign_routes) = watch::channel(Vec::new());
    let task = tokio::spawn(run(
        server,
        KeyPair::generate(&rng).unwrap(),
        listeners,
        Channels {
            from_interface,
            to_interface,
            snapshots: snapshot_tx,
            local_networks,
            native_keys,
            dns,
            paths,
            waypoint_updates: None,
            route_policy: watch::channel(RoutePolicy::default()).1,
            host_groups,
            route_overrides,
            foreign_routes,
            shutdown,
            border: None,
        },
    ));
    // Running: the first snapshot is out.
    timeout(Duration::from_secs(5), snapshots.changed())
        .await
        .expect("started")
        .unwrap();
    task.abort();
    let _ = task.await;
    // The accept loop went with it: the port can be bound again.
    timeout(Duration::from_secs(5), async {
        loop {
            if TcpListener::bind(address).await.is_ok() {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the port is free again");
}

#[tokio::test]
async fn a_dns_change_sent_before_the_driver_runs_is_applied() {
    let mut node = settings("10.144.0.1/24", "full");
    node.peers.clear();
    node.listen = vec![ListenConfig {
        transport: Transport::Tcp,
        port: 0,
        address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    }];
    let listeners = Listeners::bind(&node).await.unwrap();
    let rng = SystemRandom::new();
    let (_to_mesh, from_interface) = mpsc::channel(16);
    let (to_interface, _from_mesh) = mpsc::channel(16);
    let (snapshot_tx, mut snapshots) = watch::channel(Snapshot::default());
    let (_shutdown_tx, shutdown) = watch::channel(false);
    let (_local, local_networks) = watch::channel(Some(LocalNetworks::default()));
    let (_keys, native_keys) = watch::channel(None);
    let (dns_tx, dns) = watch::channel(node.dns.clone());
    let (_groups, host_groups) = watch::channel(HostGroupUpdate::default());
    let (_paths, paths) = watch::channel(Vec::new());
    let (_overrides, route_overrides) = watch::channel(Vec::new());
    let (_foreign, foreign_routes) = watch::channel(Vec::new());
    // `mesh_set_dns` right after the network was saved: sent after the
    // receiver was handed over, before the driver looked at it.
    dns_tx.send_replace(DnsSettings {
        enabled: true,
        suffix: "home.internal".into(),
        ..node.dns.clone()
    });
    let task = tokio::spawn(run(
        node,
        KeyPair::generate(&rng).unwrap(),
        listeners,
        Channels {
            from_interface,
            to_interface,
            snapshots: snapshot_tx,
            local_networks,
            native_keys,
            dns,
            paths,
            waypoint_updates: None,
            route_policy: watch::channel(RoutePolicy::default()).1,
            host_groups,
            route_overrides,
            foreign_routes,
            shutdown,
            border: None,
        },
    ));
    timeout(Duration::from_secs(5), async {
        loop {
            let applied = snapshots
                .borrow_and_update()
                .names
                .as_ref()
                .is_some_and(|names| names.enabled() && names.suffix() == "home.internal");
            if applied {
                break;
            }
            snapshots.changed().await.unwrap();
        }
    })
    .await
    .expect("the change is applied");
    task.abort();
    let _ = task.await;
}

#[tokio::test]
async fn a_route_policy_sent_while_the_driver_runs_is_applied_and_published() {
    // The driver harness has no peers with latencies to tell the routes
    // of the two policies apart; this proves the select branch runs: the
    // new policy reaches the node and the snapshot it publishes. The
    // per-policy next-hop change is covered by `node.rs`
    // `set_route_policy_changes_the_routes_in_force` (square topology,
    // next hops 101 and 103 swap); keep both: this test catches a
    // missing select branch, that one a policy that does not invalidate
    // the routes. Real traffic across a policy change is covered by
    // `tests/hot_paths.rs`.
    let mut node = settings("10.144.0.1/24", "full");
    node.peers.clear();
    node.listen = vec![ListenConfig {
        transport: Transport::Tcp,
        port: 0,
        address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    }];
    assert_eq!(node.route_policy, RoutePolicy::Hops);
    let listeners = Listeners::bind(&node).await.unwrap();
    let rng = SystemRandom::new();
    let (_to_mesh, from_interface) = mpsc::channel(16);
    let (to_interface, _from_mesh) = mpsc::channel(16);
    let (snapshot_tx, mut snapshots) = watch::channel(Snapshot::default());
    let (_shutdown_tx, shutdown) = watch::channel(false);
    let (_local, local_networks) = watch::channel(Some(LocalNetworks::default()));
    let (_keys, native_keys) = watch::channel(None);
    let (_dns, dns) = watch::channel(node.dns.clone());
    let (_groups, host_groups) = watch::channel(HostGroupUpdate::default());
    let (_paths, paths) = watch::channel(Vec::new());
    let (policy_tx, route_policy) = watch::channel(node.route_policy);
    let (_overrides, route_overrides) = watch::channel(Vec::new());
    let (_foreign, foreign_routes) = watch::channel(Vec::new());
    let task = tokio::spawn(run(
        node,
        KeyPair::generate(&rng).unwrap(),
        listeners,
        Channels {
            from_interface,
            to_interface,
            snapshots: snapshot_tx,
            local_networks,
            native_keys,
            dns,
            paths,
            waypoint_updates: None,
            route_policy,
            host_groups,
            route_overrides,
            foreign_routes,
            shutdown,
            border: None,
        },
    ));
    // Running, on the configured policy.
    timeout(Duration::from_secs(5), async {
        while snapshots.borrow().peer_id == 0 {
            snapshots.changed().await.unwrap();
        }
    })
    .await
    .expect("started");
    assert_eq!(snapshots.borrow().route_policy, RoutePolicy::Hops);
    policy_tx.send_replace(RoutePolicy::Latency);
    timeout(Duration::from_secs(5), async {
        while snapshots.borrow_and_update().route_policy != RoutePolicy::Latency {
            snapshots.changed().await.unwrap();
        }
    })
    .await
    .expect("the policy is applied");
    policy_tx.send_replace(RoutePolicy::Hops);
    timeout(Duration::from_secs(5), async {
        while snapshots.borrow_and_update().route_policy != RoutePolicy::Hops {
            snapshots.changed().await.unwrap();
        }
    })
    .await
    .expect("and back");
    task.abort();
    let _ = task.await;
}

#[tokio::test]
async fn a_native_keys_change_sent_before_the_driver_runs_is_applied() {
    let rng = SystemRandom::new();
    let key = KeyPair::generate(&rng).unwrap();
    let other = KeyPair::generate(&rng).unwrap();
    let mut node = settings("10.144.0.1/24", "full");
    node.peers.clear();
    node.kind = crate::config::NetworkKind::Managed;
    node.native_keys = Some(vec![key.public(), other.public()]);
    node.listen = vec![ListenConfig {
        transport: Transport::Tcp,
        port: 0,
        address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    }];
    let listeners = Listeners::bind(&node).await.unwrap();
    let (_to_mesh, from_interface) = mpsc::channel(16);
    let (to_interface, _from_mesh) = mpsc::channel(16);
    let (snapshot_tx, mut snapshots) = watch::channel(Snapshot::default());
    let (_shutdown_tx, shutdown) = watch::channel(false);
    let (_local, local_networks) = watch::channel(Some(LocalNetworks::default()));
    let (keys_tx, native_keys) = watch::channel(node.native_keys.clone());
    let (_dns, dns) = watch::channel(node.dns.clone());
    let (_groups, host_groups) = watch::channel(HostGroupUpdate::default());
    let (_paths, paths) = watch::channel(Vec::new());
    let (_overrides, route_overrides) = watch::channel(Vec::new());
    let (_foreign, foreign_routes) = watch::channel(Vec::new());
    // The panel takes this node off the list while it starts: sent
    // after the receiver was handed over, before the driver looked.
    keys_tx.send_replace(Some(vec![other.public()]));
    let task = tokio::spawn(run(
        node,
        key,
        listeners,
        Channels {
            from_interface,
            to_interface,
            snapshots: snapshot_tx,
            local_networks,
            native_keys,
            dns,
            paths,
            waypoint_updates: None,
            route_policy: watch::channel(RoutePolicy::default()).1,
            host_groups,
            route_overrides,
            foreign_routes,
            shutdown,
            border: None,
        },
    ));
    timeout(Duration::from_secs(5), async {
        loop {
            if snapshots.borrow_and_update().waiting_for_native_keys {
                break;
            }
            snapshots.changed().await.unwrap();
        }
    })
    .await
    .expect("the narrowed list is applied");
    task.abort();
    let _ = task.await;
}

#[tokio::test]
async fn routing_changes_sent_before_the_driver_runs_are_applied() {
    let mut node = settings("10.144.0.1/24", "full");
    node.peers.clear();
    node.listen.clear();
    node.instance_id = Some("test-gateway".into());
    let listeners = Listeners::bind(&node).await.unwrap();
    let path = CustomPath {
        bidirectional: false,
        target: PathTarget::Peer("10.144.0.7".parse().unwrap()),
        via: vec!["10.144.0.3".parse().unwrap()],
    };
    let cidr = IpNet::parse("192.168.10.0/24").unwrap();
    let (paths_tx, paths) = watch::channel(node.paths.clone());
    let (groups_tx, host_groups) = watch::channel(HostGroupUpdate {
        groups: node.host_groups.clone(),
        withheld: Vec::new(),
    });
    // Both receivers exist, but the driver has yet to start.
    paths_tx.send(vec![path.clone()]).unwrap();
    groups_tx
        .send(HostGroupUpdate {
            groups: vec![HostGroup {
                cidr,
                gateway: "test-gateway".into(),
                backup_gateway: None,
            }],
            withheld: Vec::new(),
        })
        .unwrap();

    let local = Some(LocalNetworks::default());
    let running = start_with_routing(node, listeners, local, paths, host_groups).await;
    wait_for(&running, |snapshot| {
        snapshot
            .paths
            .iter()
            .any(|current| current.target == path.target && current.via == path.via)
    })
    .await;
    wait_for(&running, |snapshot| snapshot.advertising.contains(&cidr)).await;
}

#[tokio::test]
async fn two_nodes_over_tcp() {
    two_nodes(Transport::Tcp).await;
}

#[tokio::test]
async fn two_nodes_over_udp() {
    two_nodes(Transport::Udp).await;
}

#[test]
fn a_refused_peer_backs_off_from_five_seconds_to_five_minutes() {
    let mut delay = DialDelay::new();
    // Ordinary failures double from the first delay.
    assert_eq!(delay.after(Duration::ZERO, false), REDIAL_MIN * 2);
    let redial = delay.redial;
    let waits: Vec<u64> = (0..8)
        .map(|_| delay.after(Duration::ZERO, true).as_secs())
        .collect();
    assert_eq!(waits, vec![5, 10, 20, 40, 80, 160, 300, 300]);
    // Refusals are not failed connections.
    assert_eq!(delay.redial, redial);
    // A new list starts the refusals over.
    delay.new_list();
    assert_eq!(delay.after(Duration::ZERO, true), REFUSED_MIN);
    // So does a connection the node did not refuse.
    delay.after(STABLE, false);
    assert_eq!(delay.after(Duration::ZERO, true), REFUSED_MIN);
    assert_eq!(delay.after(STABLE, false), REDIAL_MIN);
}

#[tokio::test]
async fn a_repeated_syn_gets_the_same_sack_and_no_new_session() {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    let (events, mut event_rx) = mpsc::channel(16);
    let shared = Shared {
        events,
        next_conn: Arc::new(AtomicU64::new(1)),
        stun: StunWaiters::default(),
        p2p: true,
    };
    let server = tokio::spawn(serve_udp(Arc::new(socket), shared));
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    client.connect(address).await.unwrap();
    let mut buffer = [0u8; 64];
    for _ in 0..2 {
        client.send(&udp::syn(7, 99)).await.unwrap();
        let n = timeout(Duration::from_secs(2), client.recv(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            udp::parse(&buffer[..n]),
            Datagram::Sack {
                conn_id: 7,
                magic: 99
            }
        );
    }
    let first = event_rx.recv().await.unwrap();
    assert!(matches!(first, Event::Opened { .. }));
    sleep(Duration::from_millis(100)).await;
    assert!(event_rx.try_recv().is_err(), "one session only");
    server.abort();
}

fn refused(kind: Refusal, remote: Option<&str>) -> RefusalInfo {
    RefusalInfo {
        kind,
        remote: remote.map(|text| text.parse().unwrap()),
    }
}

#[test]
fn a_handshake_refusal_explains_only_a_network_without_neighbours() {
    let mismatch = refused(Refusal::SecurityMismatch, Some("192.0.2.5:40000"));
    let alone = Snapshot {
        refusal: Some(mismatch),
        ..Snapshot::default()
    };
    assert_eq!(alone.join_refusal(), Some(mismatch));
    assert_eq!(alone.unencrypted_refusal(), None);
    let joined = Snapshot {
        neighbours: vec![7],
        ..alone
    };
    assert_eq!(joined.join_refusal(), None);
    assert_eq!(Snapshot::default().join_refusal(), None);
}

#[test]
fn unencrypted_traffic_is_a_failure_alone_and_an_alert_with_neighbours() {
    let plain = refused(Refusal::UnencryptedRefused, Some("192.0.2.9:40000"));
    // With a neighbour the network works: an alert, not a failure.
    let joined = Snapshot {
        neighbours: vec![7],
        refusal: Some(plain),
        ..Snapshot::default()
    };
    assert_eq!(joined.join_refusal(), None);
    assert_eq!(joined.unencrypted_refusal(), Some(plain));
    // Without one it explains why the network has no peer.
    let alone = Snapshot {
        refusal: Some(plain),
        ..Snapshot::default()
    };
    assert_eq!(alone.join_refusal(), Some(plain));
    assert_eq!(alone.unencrypted_refusal(), None);
    // No record: neither.
    let none = Snapshot {
        neighbours: vec![7],
        ..Snapshot::default()
    };
    assert_eq!(none.join_refusal(), None);
    assert_eq!(none.unencrypted_refusal(), None);
}

#[test]
fn the_refusal_warning_names_the_network_the_peer_and_the_code() {
    let line = refusal_warning(
        "office",
        &refused(Refusal::SecretMismatch, Some("192.0.2.5:40000")),
    );
    assert!(line.starts_with("mesh: warning: network office: refused 192.0.2.5:40000: "));
    assert!(line.contains(": secret_mismatch: "), "{line}");
    let line = refusal_warning("office", &refused(Refusal::HandshakeRefused, None));
    assert!(line.contains("refused an unknown address: handshake_refused: "));
}

#[test]
fn a_refusal_is_warned_about_once_per_peer_address_and_reason() {
    let start = Instant::now();
    let mut warned = RefusalWarnings::default();
    let from_a = refused(Refusal::SecurityMismatch, Some("192.0.2.5:40000"));
    assert!(warned.due(&from_a, start));
    // Another source port of the same host is the same peer.
    let again = refused(Refusal::SecurityMismatch, Some("192.0.2.5:40001"));
    assert!(!warned.due(&again, start + Duration::from_secs(29)));
    // Another reason or another host is news.
    assert!(warned.due(
        &refused(Refusal::SecretMismatch, Some("192.0.2.5:1")),
        start
    ));
    assert!(warned.due(
        &refused(Refusal::SecurityMismatch, Some("192.0.2.6:1")),
        start
    ));
    assert!(warned.due(&again, start + REFUSAL_WARN_EVERY));
}

/// Runs a listening hub until shutdown and says how long it took to
/// stop after the signal.
async fn stop_time(advertise: &[&str]) -> Duration {
    let mut hub = settings("10.144.0.1/24", "full");
    hub.peers.clear();
    hub.listen = vec![ListenConfig {
        transport: Transport::Tcp,
        port: 0,
        address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    }];
    hub.advertise_subnets = advertise
        .iter()
        .map(|text| IpNet::parse(text).unwrap())
        .collect();
    let listeners = Listeners::bind(&hub).await.unwrap();
    let rng = SystemRandom::new();
    let (_to_mesh, from_interface) = mpsc::channel(16);
    let (to_interface, _from_mesh) = mpsc::channel(16);
    let (snapshot_tx, mut snapshots) = watch::channel(Snapshot::default());
    let (shutdown_tx, shutdown) = watch::channel(false);
    let (_keep_networks, local_networks) = watch::channel(Some(LocalNetworks::default()));
    let (_keep_keys, native_keys) = watch::channel(None);
    let (_keep_dns, dns) = watch::channel(DnsSettings::default());
    let (_keep_groups, host_groups) = watch::channel(HostGroupUpdate::default());
    let (_keep_paths, paths) = watch::channel(Vec::new());
    let (_keep_overrides, route_overrides) = watch::channel(Vec::new());
    let (_keep_routes, foreign_routes) = watch::channel(Vec::new());
    let task = tokio::spawn(run(
        hub,
        KeyPair::generate(&rng).unwrap(),
        listeners,
        Channels {
            from_interface,
            to_interface,
            snapshots: snapshot_tx,
            local_networks,
            native_keys,
            dns,
            paths,
            waypoint_updates: None,
            route_policy: watch::channel(RoutePolicy::default()).1,
            host_groups,
            route_overrides,
            foreign_routes,
            shutdown,
            border: None,
        },
    ));
    timeout(Duration::from_secs(5), async {
        while snapshots.borrow().peer_id == 0 {
            snapshots.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    let signalled = Instant::now();
    shutdown_tx.send(true).unwrap();
    timeout(Duration::from_secs(10), task)
        .await
        .expect("the node stops")
        .unwrap()
        .unwrap();
    let took = signalled.elapsed();
    if !advertise.is_empty() {
        assert!(snapshots.borrow().withdrawing);
        assert!(snapshots.borrow().advertising.is_empty());
    }
    took
}

#[tokio::test]
async fn a_node_that_advertises_waits_after_withdrawing_before_it_stops() {
    // Spec §15.7 rule 6: withdraw, then close WITHDRAW_WAIT later.
    let took = stop_time(&["192.168.50.0/24"]).await;
    assert!(took >= WITHDRAW_WAIT, "{took:?}");
    assert!(took < WITHDRAW_WAIT + Duration::from_secs(2), "{took:?}");
    // Nothing to withdraw: it stops at once.
    let took = stop_time(&[]).await;
    assert!(took < Duration::from_secs(1), "{took:?}");
}

fn test_shared() -> (Shared, mpsc::Receiver<Event>) {
    let (events, event_rx) = mpsc::channel(64);
    (
        Shared {
            events,
            next_conn: Arc::new(AtomicU64::new(1)),
            stun: StunWaiters::default(),
            p2p: true,
        },
        event_rx,
    )
}

async fn stun_answer(client: &UdpSocket, id: stun::TransactionId) -> Option<SocketAddr> {
    let mut buffer = [0u8; 128];
    let n = timeout(Duration::from_millis(300), client.recv(&mut buffer))
        .await
        .ok()?
        .ok()?;
    let (answered, mapped) = stun::parse_response(&buffer[..n])?;
    assert_eq!(answered, id);
    Some(mapped)
}

#[tokio::test]
async fn a_listener_answers_binding_requests_with_the_source_address_and_not_too_often() {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    let (shared, _events) = test_shared();
    let server = tokio::spawn(serve_udp(Arc::new(socket), shared));
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    client.connect(address).await.unwrap();
    let own = client.local_addr().unwrap();
    let id = [7u8; 12];
    client.send(&stun::binding_request(&id)).await.unwrap();
    assert_eq!(stun_answer(&client, id).await, Some(own));
    // A burst gets at most the per-source limit in all.
    let mut answered = 1;
    for _ in 0..40 {
        client.send(&stun::binding_request(&id)).await.unwrap();
    }
    while stun_answer(&client, id).await.is_some() {
        answered += 1;
    }
    assert!(
        answered <= stun::PER_SOURCE_PER_SECOND as usize + 1,
        "{answered} answers"
    );
    // A request that is not a plain Binding gets no answer.
    let mut bad = stun::binding_request(&id);
    bad[0] = 0x00;
    bad[1] = 0x11;
    sleep(Duration::from_millis(1100)).await;
    client.send(&bad).await.unwrap();
    assert_eq!(stun_answer(&client, id).await, None);
    server.abort();
}

#[tokio::test]
async fn with_p2p_off_a_listener_answers_no_binding_request_but_still_takes_a_syn() {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    let (mut shared, _events) = test_shared();
    shared.p2p = false;
    let server = tokio::spawn(serve_udp(Arc::new(socket), shared));
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    client.connect(address).await.unwrap();
    let id = [9u8; 12];
    client.send(&stun::binding_request(&id)).await.unwrap();
    assert_eq!(stun_answer(&client, id).await, None);
    // A configured peer still connects: the Syn gets its Sack.
    let mut buffer = [0u8; 64];
    client.send(&udp::syn(7, 99)).await.unwrap();
    let n = timeout(Duration::from_secs(2), client.recv(&mut buffer))
        .await
        .expect("a Sack")
        .unwrap();
    assert_eq!(
        udp::parse(&buffer[..n]),
        Datagram::Sack {
            conn_id: 7,
            magic: 99
        }
    );
    server.abort();
}

#[tokio::test]
async fn a_punch_socket_answers_no_binding_request() {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    let (shared, _events) = test_shared();
    let (_commands, cmds) = mpsc::channel(4);
    let server = tokio::spawn(serve_endpoint(
        Arc::new(socket),
        shared,
        EndpointKind::Punch { reclaim: false },
        cmds,
    ));
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    client.connect(address).await.unwrap();
    let id = [1u8; 12];
    client.send(&stun::binding_request(&id)).await.unwrap();
    assert_eq!(stun_answer(&client, id).await, None);
    server.abort();
}

#[tokio::test]
async fn a_punch_socket_takes_a_syn_only_from_an_allowed_address() {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    let (shared, mut events) = test_shared();
    let (commands, cmds) = mpsc::channel(4);
    let server = tokio::spawn(serve_endpoint(
        Arc::new(socket),
        shared,
        EndpointKind::Punch { reclaim: false },
        cmds,
    ));
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    client.connect(address).await.unwrap();
    let mut buffer = [0u8; 64];
    client.send(&udp::syn(5, 6)).await.unwrap();
    assert!(
        timeout(Duration::from_millis(300), client.recv(&mut buffer))
            .await
            .is_err(),
        "no Sack for an address nobody asked for"
    );
    assert!(events.try_recv().is_err());
    commands
        .send(UdpCmd::Allow {
            from: client.local_addr().unwrap(),
            until: Instant::now() + Duration::from_secs(5),
        })
        .await
        .unwrap();
    // The command is taken before the datagram.
    sleep(Duration::from_millis(100)).await;
    client.send(&udp::syn(5, 6)).await.unwrap();
    let n = timeout(Duration::from_secs(2), client.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        udp::parse(&buffer[..n]),
        Datagram::Sack {
            conn_id: 5,
            magic: 6
        }
    );
    assert!(matches!(events.recv().await, Some(Event::Opened { .. })));
    server.abort();
}

#[tokio::test]
async fn a_socket_dials_a_session_from_itself_and_hole_punching_packets_are_ignored() {
    // The listener.
    let listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_address = listener.local_addr().unwrap();
    let (listener_shared, mut listener_events) = test_shared();
    let (_listener_cmds, cmds) = mpsc::channel(4);
    let listening = tokio::spawn(serve_endpoint(
        Arc::new(listener),
        listener_shared,
        EndpointKind::Listener,
        cmds,
    ));
    // The dialling socket, a punch socket.
    let dialer = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    let dialer_address = dialer.local_addr().unwrap();
    let (dialer_shared, mut dialer_events) = test_shared();
    let (commands, cmds) = mpsc::channel(4);
    let dialing = tokio::spawn(serve_endpoint(
        dialer.clone(),
        dialer_shared,
        EndpointKind::Punch { reclaim: false },
        cmds,
    ));
    let (done, answered) = oneshot::channel();
    let up = Arc::new(AtomicBool::new(false));
    commands
        .send(UdpCmd::Dial {
            remote: listener_address,
            conn_id: 11,
            magic: 12,
            refused: Arc::new(AtomicBool::new(false)),
            up: Some(up.clone()),
            done,
            openers: 0,
        })
        .await
        .unwrap();
    assert_eq!(
        timeout(Duration::from_secs(2), answered).await.unwrap(),
        Ok(true)
    );
    // The listener saw an inbound session from the dialer's address,
    // the dialer its own outbound one.
    // The writers stay alive: dropping one closes its session, and the
    // Closed event would then reach the listener's channel.
    let _listener_writer = match listener_events.recv().await {
        Some(Event::Opened {
            inbound,
            remote,
            writer,
            ..
        }) => {
            assert_eq!(remote, Some(dialer_address));
            assert_eq!(inbound, Some((dialer_address, link::Transport::Udp)));
            writer
        }
        _ => panic!("the listener opened no session"),
    };
    let _dialer_writer = match dialer_events.recv().await {
        Some(Event::Opened {
            inbound,
            remote,
            up: opened_up,
            writer,
            ..
        }) => {
            assert_eq!(inbound, None);
            assert_eq!(remote, Some(listener_address));
            assert!(Arc::ptr_eq(&opened_up.unwrap(), &up));
            writer
        }
        _ => panic!("the dialler opened no session"),
    };
    // A hole punching packet reaches nobody.
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    peer.send_to(&udp::hole_punch(3, [9; 16]), listener_address)
        .await
        .unwrap();
    sleep(Duration::from_millis(100)).await;
    assert!(listener_events.try_recv().is_err());
    listening.abort();
    dialing.abort();
}

/// A dialling punch socket and a bare socket standing for the member:
/// the dial runs as `punch` says. Returns the member's socket and the
/// dial's task; the task is aborted by the test.
async fn bare_member_and_dial(
    punch: bool,
) -> (
    UdpSocket,
    tokio::task::JoinHandle<bool>,
    tokio::task::JoinHandle<()>,
) {
    let member = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let member_address = member.local_addr().unwrap();
    let dialer = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    let (shared, events) = test_shared();
    // Opened events are not read; keep the channel alive.
    std::mem::forget(events);
    let (commands, cmds) = mpsc::channel(8);
    let serving = tokio::spawn(serve_endpoint(
        dialer,
        shared,
        EndpointKind::Punch { reclaim: false },
        cmds,
    ));
    let dialing = tokio::spawn(async move {
        let rng = SystemRandom::new();
        let cancel = Cancel::default();
        endpoint_dial(
            &commands,
            member_address,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            &cancel,
            &rng,
            punch,
        )
        .await
    });
    (member, dialing, serving)
}

#[derive(Debug, PartialEq, Eq)]
enum Got {
    Syn { conn_id: u32, magic: u64 },
    HolePunch,
    Other,
}

async fn next_datagram(member: &UdpSocket, wait: Duration) -> Option<(Got, SocketAddr)> {
    let mut buffer = [0u8; 64];
    let (n, from) = timeout(wait, member.recv_from(&mut buffer))
        .await
        .ok()?
        .ok()?;
    let got = match udp::parse(&buffer[..n]) {
        Datagram::Syn { conn_id, magic } => Got::Syn { conn_id, magic },
        Datagram::HolePunch { .. } => Got::HolePunch,
        _ => Got::Other,
    };
    Some((got, from))
}

#[tokio::test]
async fn a_punching_dial_leads_with_hole_punch_packets_and_resends_its_syn_until_the_sack() {
    let (member, dialing, serving) = bare_member_and_dial(true).await;
    let wait = Duration::from_secs(1);
    // The openers come first, from the socket the Syn comes from.
    let (first, from) = next_datagram(&member, wait).await.unwrap();
    assert!(first == Got::HolePunch);
    let (second, again) = next_datagram(&member, wait).await.unwrap();
    assert!(second == Got::HolePunch);
    assert_eq!(from, again);
    let (syn, syn_from) = next_datagram(&member, wait).await.unwrap();
    assert_eq!(syn_from, from);
    let Got::Syn { conn_id, magic } = syn else {
        panic!("the Syn does not lead: {syn:?}");
    };
    // Resent about every 200 ms with the same conn_id and magic.
    let started = Instant::now();
    for _ in 0..2 {
        let (resent, _) = next_datagram(&member, wait).await.unwrap();
        assert_eq!(resent, Got::Syn { conn_id, magic });
    }
    assert!(started.elapsed() >= Duration::from_millis(300));
    assert!(started.elapsed() < Duration::from_millis(700));
    // The Sack stops it.
    member
        .send_to(&udp::sack(conn_id, magic), from)
        .await
        .unwrap();
    sleep(Duration::from_millis(50)).await;
    while next_datagram(&member, Duration::from_millis(10))
        .await
        .is_some()
    {}
    assert!(
        next_datagram(&member, Duration::from_millis(700))
            .await
            .is_none(),
        "a Syn after the Sack"
    );
    dialing.abort();
    serving.abort();
}

#[tokio::test]
async fn a_punching_syn_is_resent_for_the_window_and_no_longer() {
    let (member, dialing, serving) = bare_member_and_dial(true).await;
    let mut syns = Vec::new();
    let mut punches = 0;
    let end = Instant::now() + Duration::from_millis(3600);
    while let Some((datagram, _)) =
        next_datagram(&member, end.saturating_duration_since(Instant::now())).await
    {
        match datagram {
            Got::HolePunch => {
                assert!(syns.is_empty(), "a HolePunch after the Syn");
                punches += 1;
            }
            Got::Syn { conn_id, magic } => syns.push((conn_id, magic)),
            other @ Got::Other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(punches, usize::from(direct::PUNCH_OPENERS));
    // The first Syn and the resends at 200 ms steps short of 3 s.
    assert!(
        (13..=15).contains(&syns.len()),
        "{} Syns in the window",
        syns.len()
    );
    assert!(syns.iter().all(|syn| *syn == syns[0]));
    assert!(!dialing.await.unwrap());
    serving.abort();
}

#[tokio::test]
async fn an_ordinary_dial_sends_one_syn_and_no_hole_punch_packet() {
    let (member, dialing, serving) = bare_member_and_dial(false).await;
    let (first, _) = next_datagram(&member, Duration::from_secs(1))
        .await
        .unwrap();
    assert!(matches!(first, Got::Syn { .. }));
    assert!(
        next_datagram(&member, Duration::from_millis(900))
            .await
            .is_none(),
        "a dial that is not a punch never sends again"
    );
    dialing.abort();
    serving.abort();
}

#[tokio::test]
async fn a_dial_without_a_sack_ends_with_no_session() {
    // Nothing listens at the address: the Sack never comes.
    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let silent_address = silent.local_addr().unwrap();
    let dialer = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    let (shared, mut events) = test_shared();
    let (commands, cmds) = mpsc::channel(4);
    let dialing = tokio::spawn(serve_endpoint(
        dialer,
        shared,
        EndpointKind::Punch { reclaim: false },
        cmds,
    ));
    let rng = SystemRandom::new();
    let cancel = Cancel::default();
    let connected = endpoint_dial(
        &commands,
        silent_address,
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        &cancel,
        &rng,
        false,
    )
    .await;
    assert!(!connected);
    assert!(events.try_recv().is_err());
    dialing.abort();
}

#[tokio::test]
async fn a_measurement_collects_the_answers_of_the_listeners_it_asks() {
    // Two servers, one probing socket: both answer with the prober's
    // address, so the node would call it a cone.
    let mut servers = Vec::new();
    let mut addresses = Vec::new();
    for _ in 0..2 {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        addresses.push(socket.local_addr().unwrap());
        let (shared, _events) = test_shared();
        servers.push(tokio::spawn(serve_udp(Arc::new(socket), shared)));
    }
    let prober = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    let own = prober.local_addr().unwrap();
    let (shared, mut events) = test_shared();
    let (_commands, cmds) = mpsc::channel(4);
    let serving = tokio::spawn(serve_endpoint(
        prober.clone(),
        shared.clone(),
        EndpointKind::Punch { reclaim: false },
        cmds,
    ));
    let probe = nat::Probe {
        endpoint: Endpoint::Punch(0),
        round: 4,
        servers: addresses.clone(),
        names: Vec::new(),
    };
    tokio::spawn(stun_probe(prober, probe, shared));
    match timeout(Duration::from_secs(5), events.recv())
        .await
        .unwrap()
    {
        Some(Event::StunDone {
            endpoint,
            round,
            samples,
        }) => {
            assert_eq!((endpoint, round), (Endpoint::Punch(0), 4));
            assert_eq!(samples.len(), 2);
            for (sample, server) in samples.iter().zip(&addresses) {
                assert_eq!((sample.server, sample.mapped), (*server, own));
            }
        }
        _ => panic!("no measurement result"),
    }
    serving.abort();
    for server in servers {
        server.abort();
    }
}
