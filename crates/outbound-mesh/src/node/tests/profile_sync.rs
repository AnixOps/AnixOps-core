use super::*;
use crate::route::profile::AddressUpdate;
use crate::rpc::packet::split;
use crate::rpc::snapshot::{self, Snapshot};

fn profile_settings(address: &str) -> MeshSettings {
    MeshSettings {
        network_name: "sample".into(),
        network_secret: zeroize::Zeroizing::new("sample-secret".into()),
        kind: NetworkKind::Legacy,
        security: SecurityMode::Default,
        cipher: Default::default(),
        address: IpNet::parse(address).unwrap(),
        address_v6: None,
        role: Role::Full,
        hostname: None,
        mtu: 1400,
        relay: true,
        waypoint_relay: false,
        listen: Vec::new(),
        stun: Vec::new(),
        p2p: false,
        peers: Vec::new(),
        accept_subnets: Vec::new(),
        advertise_subnets: Vec::new(),
        route_policy: RoutePolicy::default(),
        system_routes: None,
        paths: Vec::new(),
        native_keys: None,
        private_key: None,
        dns: Default::default(),
        host_groups: Vec::new(),
        instance_id: None,
        withheld_groups: Vec::new(),
        external_bridge: None,
        external_routes: Vec::new(),
        region_info: None,
        address_allocations: None,
    }
}

fn profile_pair() -> Net {
    Net::with(vec![
        profile_settings("192.0.2.1/24"),
        profile_settings("192.0.2.2/24"),
    ])
}

fn enable_profile(node: &mut Node, now: Instant) {
    let keep = [AddressUpdate::Keep; 2];
    assert_eq!(node.update_profile_addresses(keep, now), Ok(false));
    assert!(!node.profile_initial_sync_ready());
    assert!(node.enable_profile_sync());
    assert_eq!(node.update_profile_addresses(keep, now), Ok(true));

    // Exercise the route protocol with a documentation address in the test fixture.
    let mut own = node.sync.own().clone();
    own.profile_auto_addrs.ipv4 = own.ipv4.take().map(|ip| (ip, own.network_length));
    own.network_length = 0;
    node.sync.set_own(own, now);
}

fn connected_profiles() -> Net {
    let mut net = profile_pair();
    for node in &mut net.nodes {
        enable_profile(node, net.now);
    }
    net.link(0, 1);
    net.settle();
    net
}

fn exchange(net: &mut Net) {
    for _ in 0..5 {
        net.tick(Duration::from_secs(1));
    }
}

fn receive_snapshot(
    local: &mut Node,
    transaction: i64,
    connection: ConnId,
    snapshot: &Snapshot,
    now: Instant,
) {
    let body = RpcResponse {
        result: Ok(snapshot.encode()),
        runtime_us: 0,
    }
    .encode();
    let descriptor = local.descriptor(snapshot::SERVICE, snapshot::METHOD);
    let rng = SystemRandom::new();
    for piece in split(101, 100, transaction, &descriptor, false, &body) {
        local.rpc_piece(101, Some(connection), &piece.encode(), &rng, now);
    }
}

#[test]
fn profiles_exchange_snapshots_on_the_requesting_connection_and_session() {
    let mut net = connected_profiles();
    assert!(!net.nodes[0].profile_initial_sync_ready());
    net.tick(Duration::from_secs(1));

    let sessions = net.nodes[0].sync.snapshot_request(101).unwrap();
    let mut snapshot = net.nodes[1].sync.snapshot_response(100, sessions).unwrap();
    assert_eq!(snapshot.items.as_ref().unwrap().len(), 1);
    let now = net.now;
    let local = &mut net.nodes[0];
    let conn = local.next_hop_conn(101, false).unwrap();
    let transaction = local.call(
        101,
        CallKind::InitialSnapshot(sessions),
        sessions.encode(),
        now,
    );
    receive_snapshot(local, transaction, conn + 100, &snapshot, now);
    assert!(local.calls.contains_key(&transaction));
    assert!(!local.profile_initial_sync_ready());

    snapshot.sessions.responder = sessions.responder.wrapping_add(1);
    receive_snapshot(local, transaction, conn, &snapshot, now);
    assert!(local.sync.snapshot_request(101).is_some());
    assert!(!local.profile_initial_sync_ready());

    net.settle();
    exchange(&mut net);
    assert!(net.nodes.iter_mut().all(Node::profile_initial_sync_ready));
    let advertised = net.nodes[1].sync.info(100).unwrap();
    assert_eq!(
        advertised.profile_auto_addrs.ipv4,
        net.nodes[0].sync.own().profile_auto_addrs.ipv4,
    );
    assert!(advertised.ipv4.is_none());
}

#[test]
fn profile_session_rebuild_accepts_the_unchanged_remote_session() {
    let mut net = connected_profiles();
    net.tick(Duration::from_secs(1));
    let old = net.nodes[0].sync.snapshot_request(101).unwrap();
    let snapshot = net.nodes[1].sync.snapshot_response(100, old).unwrap();
    exchange(&mut net);
    assert!(net.nodes.iter_mut().all(Node::profile_initial_sync_ready));

    let now = net.now;
    let local = &mut net.nodes[0];
    let conn = local.next_hop_conn(101, false).unwrap();
    local.sync.invalidate_profile_peer(101);
    let current = local.sync.snapshot_request(101).unwrap();
    assert_ne!(current.requester, old.requester);
    assert_eq!(current.responder, old.responder);
    let transaction = local.call(
        101,
        CallKind::InitialSnapshot(current),
        current.encode(),
        now,
    );
    receive_snapshot(local, transaction, conn, &snapshot, now);
    assert_eq!(local.sync.snapshot_request(101), Some(current));
    assert!(!local.profile_initial_sync_ready());

    net.settle();
    exchange(&mut net);
    assert!(net.nodes.iter_mut().all(Node::profile_initial_sync_ready));
}

#[test]
fn adding_a_parallel_link_and_then_closing_the_original_restarts_sync() {
    let mut net = connected_profiles();
    exchange(&mut net);
    assert!(net.nodes.iter_mut().all(Node::profile_initial_sync_ready));
    let original = net.nodes[0].next_hop_conn(101, false).unwrap();

    net.link(0, 1);
    net.settle();
    assert!(net.nodes.iter().all(|node| node.conns.len() == 2));
    for node in &mut net.nodes {
        assert!(!node.profile_initial_sync_ready());
    }
    exchange(&mut net);
    assert!(net.nodes.iter_mut().all(Node::profile_initial_sync_ready));

    let (remote, remote_conn) = net.wires.remove(&(0, original)).unwrap();
    assert_eq!(net.wires.remove(&(remote, remote_conn)), Some((0, original)));
    net.nodes[0].disconnected(original, net.now);
    net.nodes[remote].disconnected(remote_conn, net.now);
    for node in &mut net.nodes {
        assert_eq!(node.conns.len(), 1);
        assert!(!node.profile_initial_sync_ready());
    }
    exchange(&mut net);
    assert!(net.nodes.iter_mut().all(Node::profile_initial_sync_ready));
}

#[test]
fn unsupported_snapshot_keeps_profile_waiting_without_i22() {
    let mut net = profile_pair();
    enable_profile(&mut net.nodes[0], net.now);
    net.link(0, 1);
    net.settle();
    net.tick(Duration::from_secs(1));
    assert!(net.nodes[0].sync.snapshot_request(101).is_some());
    exchange(&mut net);

    assert!(net.nodes[0].sync.info(101).unwrap().ipv4.is_some());
    let advertised = net.nodes[1].sync.info(100).unwrap();
    assert!(advertised.profile_auto_addrs.ipv4.is_some());
    assert!(net.nodes[0].sync.snapshot_request(101).is_none());
    assert!(!net.nodes[0].profile_initial_sync_ready());
    assert!(!net.nodes[1].enable_profile_sync());
}
