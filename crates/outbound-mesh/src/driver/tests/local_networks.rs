use super::*;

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
