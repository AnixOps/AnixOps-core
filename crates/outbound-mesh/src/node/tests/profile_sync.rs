use super::*;
use crate::route::profile::AddressUpdate;
use crate::rpc::packet::split;
use crate::rpc::snapshot::{self, Snapshot};

mod identity;
mod runtime;

fn profile_settings(address: &str) -> MeshSettings {
    MeshSettings {
        network_name: "sample".into(),
        network_secret: zeroize::Zeroizing::new("sample-secret".into()),
        kind: NetworkKind::Legacy,
        security: SecurityMode::Default,
        cipher: Default::default(),
        address: IpNet::parse(address).unwrap(),
        address_v6: None,
        auto_address: None,
        role: Role::Full,
        hostname: None,
        mtu: 1400,
        relay: true,
        waypoint_relay: false,
        bidirectional_waypoint: Default::default(),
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

fn parallel_profiles() -> (Net, [(ConnId, ConnId); 2]) {
    let mut net = connected_profiles();
    net.link(0, 1);
    net.settle();
    let mut wires = net
        .wires
        .iter()
        .filter_map(|(&(from, local), &(_, remote))| (from == 0).then_some((local, remote)));
    let links = [wires.next().unwrap(), wires.next().unwrap()];
    (net, links)
}

fn prefer_connection(node: &mut Node, preferred: ConnId) {
    for (&conn, state) in &mut node.conns {
        let millis = if conn == preferred { 1 } else { 2 };
        state.rtt = Some(Duration::from_millis(millis));
    }
}

fn take_rpc_request(node: &mut Node) -> (ConnId, Vec<u8>) {
    let Some(Action::Send { conn, packet }) = node.poll_action() else {
        panic!("expected an outbound RPC request");
    };
    let header = NodeHeader::decode(&packet).unwrap();
    assert_eq!(header.packet_type, packet_type::RPC_REQ);
    assert!(node.poll_action().is_none());
    (conn, packet)
}

fn receive_snapshot(net: &mut Net, transaction: i64, connection: ConnId, snapshot: &Snapshot) {
    let now = net.now;
    let body = RpcResponse {
        result: Ok(snapshot.encode()),
        runtime_us: 0,
    }
    .encode();
    let descriptor = net.nodes[0].descriptor(snapshot::SERVICE, snapshot::METHOD);
    let rng = SystemRandom::new();
    for piece in split(101, 100, transaction, &descriptor, false, &body) {
        let packet = link::seal(
            &mut net.nodes[1].crypto(),
            101,
            100,
            100,
            packet_type::RPC_RESP,
            &piece.encode(),
            now,
        )
        .unwrap();
        net.nodes[0].receive(connection, &packet, &rng, now);
    }
}

#[test]
fn profiles_exchange_snapshots_on_the_requesting_connection_and_session() {
    let (mut net, [(conn, remote_conn), (other_conn, _)]) = parallel_profiles();
    prefer_connection(&mut net.nodes[0], conn);
    prefer_connection(&mut net.nodes[1], remote_conn);
    assert!(!net.nodes[0].profile_initial_sync_ready());
    net.tick(Duration::from_secs(1));

    let sessions = net.nodes[0].sync.snapshot_request(101).unwrap();
    let mut snapshot = net.nodes[1].sync.snapshot_response(100, sessions).unwrap();
    assert_eq!(snapshot.items.as_ref().unwrap().len(), 1);
    let now = net.now;
    let transaction = net.nodes[0].call(
        101,
        CallKind::InitialSnapshot(sessions),
        sessions.encode(),
        now,
    );
    receive_snapshot(&mut net, transaction, other_conn, &snapshot);
    assert!(net.nodes[0].calls.contains_key(&transaction));
    assert!(!net.nodes[0].profile_initial_sync_ready());

    snapshot.sessions.responder = sessions.responder.wrapping_add(1);
    receive_snapshot(&mut net, transaction, conn, &snapshot);
    assert!(!net.nodes[0].calls.contains_key(&transaction));
    assert!(net.nodes[0].sync.snapshot_request(101).is_some());
    assert!(!net.nodes[0].profile_initial_sync_ready());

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
fn a_newer_own_version_does_not_reopen_a_committed_barrier() {
    let (mut net, _) = parallel_profiles();
    net.settle();
    exchange(&mut net);
    assert!(net.nodes[0].profile_initial_sync_ready());
    assert!(net.nodes[0].profile_initial_sync_holds());

    // Publishing our own information again (the active claim) outpaces the
    // neighbour's answer: a new commit waits for it, an installed address does
    // not lose its barrier.
    let now = net.now;
    net.nodes[0].sync.refresh_own_version(now);
    assert!(!net.nodes[0].profile_initial_sync_ready());
    assert!(net.nodes[0].profile_initial_sync_holds());
}

#[test]
fn a_parallel_link_cannot_supply_a_missing_route_batch() {
    let (mut net, [(left, right), (other_left, other_right)]) = parallel_profiles();
    let now = net.now;
    let rng = SystemRandom::new();
    prefer_connection(&mut net.nodes[0], left);

    // Deliver the candidate acknowledgment and snapshot before the other peer's route batch.
    net.nodes[0].push_sync(now, (0, 0));
    net.settle();
    assert!(net.nodes[0].sync.snapshot_request(101).is_some());
    net.nodes[0].poll_snapshots(now);
    net.settle();
    assert!(net.nodes[0].sync.snapshot_request(101).is_none());
    assert!(!net.nodes[0].profile_initial_sync_ready());

    prefer_connection(&mut net.nodes[1], other_right);
    assert_eq!(net.nodes[1].next_hop_conn(100, false), Some(other_right));
    net.nodes[1].push_sync(now, (0, 0));
    let (conn, packet) = take_rpc_request(&mut net.nodes[1]);
    net.nodes[0].receive(other_left, &packet, &rng, now);
    assert!(!net.nodes[0].profile_initial_sync_ready());
    assert_eq!(conn, right);

    net.nodes[0].receive(left, &packet, &rng, now);
    net.settle();
    assert!(net.nodes[0].profile_initial_sync_ready());
    exchange(&mut net);
    assert!(net.nodes[1].profile_initial_sync_ready());
}

#[test]
fn opposite_rtt_preferences_converge_without_moving_a_live_round() {
    let (mut net, [(left, right), (other_left, other_right)]) = parallel_profiles();
    let now = net.now;
    let rng = SystemRandom::new();
    prefer_connection(&mut net.nodes[0], left);
    prefer_connection(&mut net.nodes[1], other_right);
    for node in &mut net.nodes {
        node.push_sync(now, (0, 0));
    }
    let (first_left, packet_left) = take_rpc_request(&mut net.nodes[0]);
    let (first_right, packet_right) = take_rpc_request(&mut net.nodes[1]);
    assert_eq!((first_left, first_right), (left, other_right));
    net.nodes[0].receive(other_left, &packet_right, &rng, now);
    net.nodes[1].receive(right, &packet_left, &rng, now);
    net.settle();
    exchange(&mut net);
    assert!(net.nodes.iter_mut().all(Node::profile_initial_sync_ready));

    // A lower RTT on the alternate wire does not change the route sync
    // path. The higher peer also rejects a batch from the same round there.
    prefer_connection(&mut net.nodes[0], other_left);
    assert_eq!(net.nodes[0].next_hop_conn(101, false), Some(other_left));
    let now = net.now;
    let mut updated = net.nodes[0].sync.own().clone();
    let old_version = updated.version;
    updated.hostname = Some("renamed".into());
    net.nodes[0].sync.set_own(updated, now);
    net.nodes[0].push_sync(now, (0, 0));
    let (conn, packet) = take_rpc_request(&mut net.nodes[0]);
    net.nodes[1].receive(other_right, &packet, &rng, now);
    assert_eq!(net.nodes[1].sync.info(100).unwrap().version, old_version);
    assert_eq!(conn, left);

    net.nodes[1].receive(right, &packet, &rng, now);
    net.settle();
    let info = net.nodes[1].sync.info(100).unwrap();
    assert_eq!(info.hostname.as_deref(), Some("renamed"));
    assert!(net.nodes.iter_mut().all(Node::profile_initial_sync_ready));
}

#[test]
fn profile_session_rebuild_accepts_the_unchanged_remote_session() {
    let mut net = connected_profiles();
    net.tick(Duration::from_secs(1));
    let old = net.nodes[0].sync.snapshot_request(101).unwrap();
    let snapshot = net.nodes[1].sync.snapshot_response(100, old).unwrap();
    exchange(&mut net);
    assert!(net.nodes.iter_mut().all(Node::profile_initial_sync_ready));
    assert!(net.nodes.iter_mut().all(Node::profile_initial_sync_holds));

    let now = net.now;
    let local = &mut net.nodes[0];
    let conn = local.next_hop_conn(101, false).unwrap();
    local.sync.invalidate_profile_peer(101);
    // A rebuilt session starts without evidence: an installed address loses
    // its barrier at once, not only a new commit.
    assert!(!local.profile_initial_sync_holds());
    let current = local.sync.snapshot_request(101).unwrap();
    assert_ne!(current.requester, old.requester);
    assert_eq!(current.responder, old.responder);
    let transaction = local.call(
        101,
        CallKind::InitialSnapshot(current),
        current.encode(),
        now,
    );
    receive_snapshot(&mut net, transaction, conn, &snapshot);
    let local = &mut net.nodes[0];
    assert_eq!(local.sync.snapshot_request(101), Some(current));
    assert!(!local.profile_initial_sync_ready());
    assert!(!local.profile_initial_sync_holds());

    net.settle();
    exchange(&mut net);
    assert!(net.nodes.iter_mut().all(Node::profile_initial_sync_ready));
    assert!(net.nodes.iter_mut().all(Node::profile_initial_sync_holds));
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
        assert!(!node.profile_initial_sync_holds());
    }
    exchange(&mut net);
    assert!(net.nodes.iter_mut().all(Node::profile_initial_sync_ready));
    assert!(net.nodes.iter_mut().all(Node::profile_initial_sync_holds));

    let (remote, remote_conn) = net.wires.remove(&(0, original)).unwrap();
    assert_eq!(
        net.wires.remove(&(remote, remote_conn)),
        Some((0, original))
    );
    net.nodes[0].disconnected(original, net.now);
    net.nodes[remote].disconnected(remote_conn, net.now);
    for node in &mut net.nodes {
        assert_eq!(node.conns.len(), 1);
        assert!(!node.profile_initial_sync_ready());
        assert!(!node.profile_initial_sync_holds());
    }
    exchange(&mut net);
    assert!(net.nodes.iter_mut().all(Node::profile_initial_sync_ready));
    assert!(net.nodes.iter_mut().all(Node::profile_initial_sync_holds));
}

#[test]
fn a_new_neighbour_ends_a_committed_barrier() {
    let mut net = Net::with(vec![
        profile_settings("192.0.2.1/24"),
        profile_settings("192.0.2.2/24"),
        profile_settings("192.0.2.3/24"),
    ]);
    for node in &mut net.nodes {
        enable_profile(node, net.now);
    }
    net.link(0, 1);
    net.settle();
    exchange(&mut net);
    assert!(net.nodes[0].profile_initial_sync_ready());
    assert!(net.nodes[0].profile_initial_sync_holds());

    // The third member joins node 0 directly: its sync has not started, so the
    // barrier the installed address was committed under is gone.
    net.link(0, 2);
    net.settle();
    assert!(!net.nodes[0].profile_initial_sync_holds());
    assert!(!net.nodes[0].profile_initial_sync_ready());
    exchange(&mut net);
    assert!(net.nodes[0].profile_initial_sync_holds());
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

#[test]
fn attested_legacy_snapshots_let_profile_finish_the_initial_sync() {
    let mut net = profile_pair();
    enable_profile(&mut net.nodes[0], net.now);
    net.nodes[0].attest_legacy_snapshots(true);
    net.link(0, 1);
    net.settle();
    net.tick(Duration::from_secs(1));
    exchange(&mut net);

    assert!(net.nodes[0].sync.snapshot_request(101).is_none());
    assert!(net.nodes[0].profile_initial_sync_ready());
}
