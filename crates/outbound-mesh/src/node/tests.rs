use super::*;
use crate::config::{CustomPath, MeshConfig};
use crate::direct::IpList;
use crate::route::messages::{SyncRouteRequest, SyncRouteResponse};
use crate::rpc::packet::{RpcError, RpcRequest, RpcResponse};
use ring::rand::SystemRandom;

mod profile_sync;

/// `secure`: a managed network (secure mode); otherwise a legacy
/// network in the default mode.
fn settings(address: &str, secure: bool) -> MeshSettings {
    settings_with_secret(address, secure, "s3cr3t")
}

fn settings_with_secret(address: &str, secure: bool, secret: &str) -> MeshSettings {
    let mut network = serde_json::json!({"name": "office", "secret": secret});
    if !secure {
        network["kind"] = serde_json::json!("legacy");
    }
    let config = serde_json::json!({
        "config_version": 1,
        "network": network,
        "node": {"address": address, "role": "full", "waypoint_relay": true},
        "peers": [{"server": "peer.example", "port": 40000}],
    });
    let config: MeshConfig = serde_json::from_value(config).expect("config parses");
    config.validate().expect("config is valid")
}

#[test]
fn migration_routes_can_be_revoked_without_withdrawing_the_lan() {
    let lan = IpNet::parse("192.168.30.0/24").unwrap();
    let legacy = IpNet::parse("10.230.0.0/24").unwrap();
    let mut settings = settings("10.144.0.1/24", true);
    settings.advertise_subnets = vec![lan];
    let mut net = Net::with(vec![settings]);
    let node = &mut net.nodes[0];
    assert_eq!(node.own_info().proxy_cidrs, vec![lan.to_string()]);
    node.set_migration_subnets(vec![legacy], net.now).unwrap();
    assert_eq!(
        node.own_info().proxy_cidrs,
        vec![lan.to_string(), legacy.to_string()]
    );
    let overlaps_lan = IpNet::parse("192.168.30.128/25").unwrap();
    assert!(node
        .set_migration_subnets(vec![overlaps_lan], net.now)
        .is_err());
    assert_eq!(
        node.own_info().proxy_cidrs,
        vec![lan.to_string(), legacy.to_string()]
    );
    node.set_migration_subnets(Vec::new(), net.now).unwrap();
    assert_eq!(node.own_info().proxy_cidrs, vec![lan.to_string()]);
}

#[test]
fn migration_never_displaces_backbone_routes() {
    let lan = IpNet::parse("192.168.30.0/24").unwrap();
    let legacy = IpNet::parse("10.230.0.0/24").unwrap();
    let overlapping_summary = IpNet::parse("10.230.0.0/16").unwrap();
    let mut settings = settings("10.144.0.1/24", true);
    settings.advertise_subnets = vec![lan];
    let mut net = Net::with(vec![settings]);
    let node = &mut net.nodes[0];

    node.set_migration_subnets(vec![legacy], net.now).unwrap();
    assert_eq!(node.set_border(&[overlapping_summary], net.now), 0);
    assert!(node.set_migration_subnets(vec![legacy], net.now).is_err());
    assert_eq!(
        node.own_info().proxy_cidrs,
        vec![lan.to_string(), overlapping_summary.to_string()]
    );

    node.set_border(&[], net.now);
    assert_eq!(node.own_info().proxy_cidrs, vec![lan.to_string()]);
    node.set_migration_subnets(vec![legacy], net.now).unwrap();
    let full: Vec<IpNet> = (0..routes::MAX_SUBNETS_PER_PEER - 1)
        .map(|index| IpNet::parse(&format!("10.30.{index}.0/24")).unwrap())
        .collect();
    assert_eq!(node.set_border(&full, net.now), 0);
    let expected: Vec<String> = std::iter::once(&lan)
        .chain(&full)
        .map(IpNet::to_string)
        .collect();
    assert_eq!(node.own_info().proxy_cidrs, expected);
    assert!(node.set_migration_subnets(vec![legacy], net.now).is_err());
}

struct Net {
    nodes: Vec<Node>,
    /// (node index, conn) -> (node index, conn)
    wires: BTreeMap<(usize, ConnId), (usize, ConnId)>,
    delivered: Vec<(usize, Vec<u8>)>,
    to_backbone: Vec<(usize, Vec<u8>)>,
    now: Instant,
    /// A node that silently drops type-40 packets addressed to it, as
    /// an implementation without custom paths does.
    drops_type_40: Option<usize>,
    /// Direct connection attempts the nodes asked for: (node index,
    /// member, attempt, candidates).
    dials: Vec<(usize, u32, u64, Vec<direct::Target>)>,
    /// Hole punching packets the nodes asked for: (node index, port,
    /// destination).
    punches: Vec<(usize, u16, SocketAddr)>,
    /// NAT measurements the nodes asked for.
    probes: Vec<(usize, nat::Probe)>,
    /// Punch sockets the nodes asked to open: (node index, id).
    opens: Vec<(usize, u32)>,
    /// `SendPunchPacketCone` packets the nodes asked for: (node index,
    /// socket, destination, transaction ID, schedule).
    cones: Vec<(usize, Endpoint, SocketAddr, u32, direct::ConeSchedule)>,
    /// Syns of hole punching the nodes asked for: (node index, member,
    /// attempt, socket, destination).
    punch_dials: Vec<(usize, u32, u64, Endpoint, SocketAddr)>,
}

impl Net {
    fn new(addresses: &[&str], secure: bool) -> Self {
        Self::with(
            addresses
                .iter()
                .map(|address| settings(address, secure))
                .collect(),
        )
    }

    fn with(settings: Vec<MeshSettings>) -> Self {
        let rng = SystemRandom::new();
        let now = Instant::now();
        let keys: Vec<KeyPair> = settings
            .iter()
            .map(|_| KeyPair::generate(&rng).unwrap())
            .collect();
        // A managed network lists every node of the test as ours.
        let native: Vec<[u8; LEN]> = keys.iter().map(KeyPair::public).collect();
        let nodes = settings
            .into_iter()
            .zip(keys)
            .enumerate()
            .map(|(i, (mut settings, key))| {
                if settings.kind == NetworkKind::Managed {
                    settings.native_keys = Some(native.clone());
                }
                let mut identity = Identity::generate(&rng).unwrap();
                identity.peer_id = 100 + i as u32;
                Node::with_identity(settings, identity, key, &rng, now).unwrap()
            })
            .collect();
        Self {
            nodes,
            wires: BTreeMap::new(),
            delivered: Vec::new(),
            to_backbone: Vec::new(),
            now,
            drops_type_40: None,
            dials: Vec::new(),
            punches: Vec::new(),
            probes: Vec::new(),
            opens: Vec::new(),
            cones: Vec::new(),
            punch_dials: Vec::new(),
        }
    }

    fn link(&mut self, a: usize, b: usize) {
        let rng = SystemRandom::new();
        let conn = (self.wires.len() as u64 + 1) * 10;
        self.wires.insert((a, conn), (b, conn + 1));
        self.wires.insert((b, conn + 1), (a, conn));
        self.nodes[b].accept(conn + 1, self.now);
        self.nodes[a].connect(conn, None, &rng, self.now).unwrap();
    }

    /// Moves packets until nothing is left to do.
    fn settle(&mut self) {
        let rng = SystemRandom::new();
        for _ in 0..10_000 {
            let mut moved = false;
            for i in 0..self.nodes.len() {
                while let Some(action) = self.nodes[i].poll_action() {
                    moved = true;
                    match action {
                        Action::Send { conn, packet } => {
                            if let Some(&(j, peer_conn)) = self.wires.get(&(i, conn)) {
                                let dropped = self.drops_type_40 == Some(j)
                                    && NodeHeader::decode(&packet).is_some_and(|header| {
                                        header.packet_type == packet_type::WAYPOINT
                                            && header.to == self.nodes[j].local.id
                                    });
                                if !dropped {
                                    self.nodes[j].receive(peer_conn, &packet, &rng, self.now);
                                }
                            }
                        }
                        Action::Deliver(packet) => self.delivered.push((i, packet)),
                        Action::ToBackbone(packet) => self.to_backbone.push((i, packet)),
                        Action::DirectDial {
                            peer,
                            attempt,
                            targets,
                            ..
                        } => self.dials.push((i, peer, attempt, targets)),
                        Action::HolePunch { port, to } => self.punches.push((i, port, to)),
                        Action::StunProbe(probe) => self.probes.push((i, probe)),
                        Action::PunchOpen { id } => self.opens.push((i, id)),
                        Action::PunchCone {
                            endpoint,
                            to,
                            transaction_id,
                            schedule,
                        } => self.cones.push((i, endpoint, to, transaction_id, schedule)),
                        Action::PunchDial {
                            peer,
                            attempt,
                            endpoint,
                            remote,
                        } => self.punch_dials.push((i, peer, attempt, endpoint, remote)),
                        Action::Close { .. } | Action::DirectCancel { .. } => {}
                    }
                }
            }
            if !moved {
                return;
            }
        }
        panic!("the network did not settle");
    }

    fn tick(&mut self, by: Duration) {
        let rng = SystemRandom::new();
        self.now += by;
        for node in &mut self.nodes {
            node.tick(&rng, self.now, (0, 0));
        }
        self.settle();
    }
}

/// Cuts the wire between `a` and `b`, as a crash of one of them would.
fn unlink(net: &mut Net, a: usize, b: usize) {
    let cut: Vec<((usize, ConnId), (usize, ConnId))> = net
        .wires
        .iter()
        .filter(|((i, _), (j, _))| (*i == a && *j == b) || (*i == b && *j == a))
        .map(|(&from, &to)| (from, to))
        .collect();
    for (from, _) in &cut {
        net.wires.remove(from);
        let now = net.now;
        net.nodes[from.0].disconnected(from.1, now);
    }
    net.settle();
}

const GROUP: &str = "10.127.1.0/24";

/// A full node of a secure network with one host group whose gateway
/// is `gw-a` and standby `gw-b`; `instance` is this device's ID.
fn group_settings(address: &str, instance: Option<&str>, advertise: &[&str]) -> MeshSettings {
    let config = serde_json::json!({
        "config_version": 1,
        "network": {"name": "office", "secret": "s3cr3t"},
        "node": {"address": address, "role": "full"},
        "peers": [{"server": "peer.example", "port": 40000}],
        "subnets": {"advertise": advertise},
        "host_groups": [{"cidr": GROUP, "gateway": "gw-a", "backup_gateway": "gw-b"}],
    });
    let config: MeshConfig = serde_json::from_value(config).expect("config parses");
    let mut settings = config.validate().expect("config is valid");
    settings.instance_id = instance.map(str::to_owned);
    settings
}

fn group() -> IpNet {
    IpNet::parse(GROUP).unwrap()
}

fn in_group() -> IpAddr {
    "10.127.1.20".parse().unwrap()
}

fn advertised_by(net: &Net, observer: usize, peer: u32) -> Vec<String> {
    net.nodes[observer]
        .route_sync()
        .info(peer)
        .map(|info| info.proxy_cidrs.clone())
        .unwrap_or_default()
}

/// Node 0 is a plain member, node 1 the gateway, node 2 the standby
/// gateway; both gateways connect to node 0 and to each other.
fn gateway_pair() -> Net {
    let mut net = Net::with(vec![
        group_settings("10.144.0.1/24", Some("member"), &[GROUP]),
        group_settings("10.144.0.2/24", Some("gw-a"), &[]),
        group_settings("10.144.0.3/24", Some("gw-b"), &[]),
    ]);
    net.link(0, 1);
    net.link(0, 2);
    net.link(1, 2);
    net.settle();
    for _ in 0..6 {
        net.tick(Duration::from_secs(1));
    }
    net
}

#[test]
fn the_gateway_advertises_the_group_range_and_others_do_not() {
    let net = gateway_pair();
    // Node 0 lists the range in subnets.advertise but is no gateway:
    // a group's range comes from its gateways only.
    assert!(net.nodes[0].advertising().is_empty());
    assert_eq!(net.nodes[1].advertising(), &[group()]);
    // The standby stays quiet while the gateway is reachable.
    assert!(net.nodes[2].advertising().is_empty());
    assert!(net.nodes[2].standing_in().is_empty());
    assert_eq!(advertised_by(&net, 0, 101), vec![GROUP.to_owned()]);
    assert!(advertised_by(&net, 0, 102).is_empty());
    assert_eq!(
        net.nodes[0].route_table().lookup(in_group()),
        Ok(PeerId(101))
    );
    // Both gateways carry the range: packets from it are taken.
    assert!(net.nodes[1].settings().carried_subnets().contains(&group()));
    assert!(net.nodes[2].settings().carried_subnets().contains(&group()));
    assert!(net.nodes[0].settings().carried_subnets().is_empty());
}

#[test]
fn a_gateway_that_stops_withdraws_and_the_standby_takes_over_in_time() {
    let mut net = gateway_pair();
    let version = net.nodes[1].route_sync().own().version;
    let now = net.now;
    assert!(net.nodes[1].withdraw(now, (0, 0)));
    assert!(net.nodes[1].is_withdrawn());
    assert!(net.nodes[1].advertising().is_empty());
    assert!(net.nodes[1].route_sync().own().version > version);
    // Pushed at once, without waiting for a tick.
    net.settle();
    assert!(advertised_by(&net, 0, 101).is_empty());
    assert!(net.nodes[0].route_table().lookup(in_group()).is_err());
    // The standby advertises the range before the gateway closes its
    // connections (WITHDRAW_WAIT later).
    let mut waited = Duration::ZERO;
    while net.nodes[0].route_table().lookup(in_group()) != Ok(PeerId(102)) {
        assert!(
            waited < WITHDRAW_WAIT,
            "the standby did not take over in time"
        );
        net.tick(Duration::from_secs(1));
        waited += Duration::from_secs(1);
    }
    assert_eq!(net.nodes[2].standing_in(), &[group()]);
    assert_eq!(advertised_by(&net, 0, 102), vec![GROUP.to_owned()]);
    // Ticks keep the withdrawn gateway quiet.
    net.tick(Duration::from_secs(1));
    assert!(net.nodes[1].advertising().is_empty());
    // Withdrawing again has nothing left to wait for.
    let now = net.now;
    assert!(!net.nodes[1].withdraw(now, (0, 0)));
}

#[test]
fn the_standby_steps_back_when_the_gateway_returns() {
    let mut net = gateway_pair();
    let now = net.now;
    net.nodes[1].withdraw(now, (0, 0));
    net.settle();
    net.tick(Duration::from_secs(1));
    net.tick(Duration::from_secs(1));
    assert_eq!(net.nodes[2].standing_in(), &[group()]);
    // The gateway advertises again (as after a restart).
    net.nodes[1].withdrawn = false;
    net.tick(Duration::from_secs(1));
    net.tick(Duration::from_secs(1));
    assert!(net.nodes[2].standing_in().is_empty());
    assert!(advertised_by(&net, 0, 102).is_empty());
    assert_eq!(
        net.nodes[0].route_table().lookup(in_group()),
        Ok(PeerId(101))
    );
}

#[test]
fn the_standby_takes_over_when_the_gateway_fails() {
    let mut net = gateway_pair();
    unlink(&mut net, 0, 1);
    unlink(&mut net, 1, 2);
    for _ in 0..5 {
        net.tick(Duration::from_secs(1));
    }
    assert_eq!(net.nodes[2].standing_in(), &[group()]);
    assert_eq!(
        net.nodes[0].route_table().lookup(in_group()),
        Ok(PeerId(102))
    );
    // Both gone: the range is unreachable.
    unlink(&mut net, 0, 2);
    net.tick(Duration::from_secs(1));
    assert!(net.nodes[0].route_table().lookup(in_group()).is_err());
}

#[test]
fn a_standby_that_just_started_waits_before_advertising() {
    let mut net = Net::with(vec![
        group_settings("10.144.0.1/24", Some("member"), &[]),
        group_settings("10.144.0.3/24", Some("gw-b"), &[]),
    ]);
    net.link(0, 1);
    net.settle();
    net.tick(Duration::from_secs(1));
    net.tick(Duration::from_secs(1));
    assert!(net.nodes[1].standing_in().is_empty());
    net.tick(Duration::from_secs(1));
    net.tick(Duration::from_secs(1));
    assert_eq!(net.nodes[1].standing_in(), &[group()]);
    // Nothing to stand in for without the group.
    let now = net.now;
    net.nodes[1].set_host_groups(Vec::new(), Vec::new(), now);
    assert!(net.nodes[1].standing_in().is_empty());
    assert!(net.nodes[1].advertising().is_empty());
    assert!(!net.nodes[1].settings().carried_subnets().contains(&group()));
}

#[test]
fn host_groups_change_while_running() {
    let mut net = gateway_pair();
    // The group moves away (its gateway changed region): node 1 stops
    // advertising the range at once.
    let now = net.now;
    net.nodes[1].set_host_groups(Vec::new(), Vec::new(), now);
    assert!(net.nodes[1].advertising().is_empty());
    net.tick(Duration::from_secs(1));
    assert!(advertised_by(&net, 0, 101).is_empty());
    // And comes back.
    let now = net.now;
    let groups = net.nodes[0].settings().host_groups.clone();
    net.nodes[1].set_host_groups(groups, Vec::new(), now);
    assert_eq!(net.nodes[1].advertising(), &[group()]);
    net.tick(Duration::from_secs(1));
    assert_eq!(advertised_by(&net, 0, 101), vec![GROUP.to_owned()]);
}

#[test]
fn an_access_node_named_as_gateway_advertises_nothing() {
    let mut settings = group_settings("10.144.0.2/24", Some("gw-a"), &[]);
    settings.role = Role::Access;
    assert!(settings.gateway_groups().is_empty());
    assert!(settings.carried_subnets().is_empty());
    assert!(advertising(&settings, &[], false).is_empty());
    let mut unnamed = group_settings("10.144.0.2/24", None, &[]);
    assert!(advertising(&unnamed, &[], false).is_empty());
    unnamed.instance_id = Some("gw-a".into());
    assert_eq!(advertising(&unnamed, &[], false), vec![group()]);
    assert!(advertising(&unnamed, &[], true).is_empty());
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

fn three_in_a_row(secure: bool) -> Net {
    let mut net = Net::new(&["10.144.0.1/24", "10.144.0.2/24", "10.144.0.3/24"], secure);
    net.link(0, 1);
    net.link(1, 2);
    net.settle();
    for _ in 0..6 {
        net.tick(Duration::from_secs(1));
    }
    net
}

/// A square: 0–1–2 and 0–3–2. Node 0 reaches node 2 through node 1 by
/// default (the smaller first hop).
fn square(secure: bool) -> Net {
    let mut net = Net::new(
        &[
            "10.144.0.1/24",
            "10.144.0.2/24",
            "10.144.0.3/24",
            "10.144.0.4/24",
        ],
        secure,
    );
    net.link(0, 1);
    net.link(1, 2);
    net.link(0, 3);
    net.link(3, 2);
    net.settle();
    for _ in 0..6 {
        net.tick(Duration::from_secs(1));
    }
    net
}

/// Node 0's path to node 2 through node 3.
fn path_through_node_3(net: &mut Net) {
    let rng = SystemRandom::new();
    let path = CustomPath {
        bidirectional: false,
        target: crate::config::PathTarget::Peer(IpAddr::from([10, 144, 0, 3])),
        via: vec![IpAddr::from([10, 144, 0, 4])],
    };
    net.nodes[0].set_paths(vec![path], &rng, net.now);
    net.settle();
}

/// Ticks until node 0's first path leaves `pending`: a few seconds.
fn warm_up(net: &mut Net) {
    for _ in 0..5 {
        net.tick(Duration::from_secs(1));
        if net.nodes[0].path_status(net.now)[0].state != "pending" {
            return;
        }
    }
}

/// A TCP SYN (or SYN-ACK) with one MSS option and a correct checksum.
fn tcp_syn(source: [u8; 4], destination: [u8; 4], mss: u16, flags: u8) -> Vec<u8> {
    let mut ip = vec![0x45, 0, 0, 44, 0, 1, 0x40, 0, 64, 6, 0, 0];
    ip.extend_from_slice(&source);
    ip.extend_from_slice(&destination);
    let mut tcp = vec![
        0x30, 0x39, 0x00, 0x50, 0, 0, 0, 1, 0, 0, 0, 0, 0x60, flags, 0xff, 0xff, 0, 0, 0, 0, 2, 4,
    ];
    tcp.extend_from_slice(&mss.to_be_bytes());
    let mut sum = 0u32;
    let mut words = source.to_vec();
    words.extend_from_slice(&destination);
    words.extend_from_slice(&[0, 6]);
    words.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
    words.extend_from_slice(&tcp);
    for pair in words.chunks(2) {
        sum += u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    tcp[16..18].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    ip.extend_from_slice(&tcp);
    ip
}

fn mss_of(ip: &[u8]) -> u16 {
    u16::from_be_bytes([ip[42], ip[43]])
}

fn custom_path_carries_data(secure: bool) {
    let mut net = square(secure);
    assert_eq!(net.nodes[0].paths()[&102].next_hop, 101);
    path_through_node_3(&mut net);
    // Asked at once; warm-up needs one probe answered in full.
    assert_eq!(net.nodes[0].path_status(net.now)[0].state, "pending");
    assert_eq!(
        net.nodes[0].paths.capability(103),
        crate::waypoint::Capability::Supported
    );
    // The waypoint asks about node 0 when the first probe arrives, so
    // the second or third probe completes warm-up.
    warm_up(&mut net);
    let status = net.nodes[0].path_status(net.now);
    assert_eq!(status[0].state, "active");
    assert_eq!(status[0].id, "peer:10.144.0.3");
    assert_eq!(status[0].reason, None);
    // The status shows the route through the waypoint.
    assert_eq!(net.nodes[0].custom_route(102), Some(vec![103, 102]));
    assert_eq!(net.nodes[0].custom_route(101), None);
    assert_eq!(
        net.nodes[0].custom_routes().get(&102),
        Some(&vec![103, 102])
    );
    assert_eq!(net.nodes[0].custom_routes().len(), 1);

    // The first packet may set up the end-to-end session first.
    let warm = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
    send(&mut net, 0, &warm);
    net.delivered.clear();
    let through_1 = net.nodes[1].counters().relayed;
    let through_3 = net.nodes[3].counters().relayed;
    let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
    send(&mut net, 0, &packet);
    assert_eq!(net.delivered, vec![(2, packet)]);
    assert_eq!(net.nodes[1].counters().relayed, through_1);
    assert_eq!(net.nodes[3].counters().relayed, through_3 + 1);

    // A SYN out lowers its MSS for one encapsulation; a SYN-ACK back
    // from the destination is lowered on the way in.
    net.delivered.clear();
    let syn = tcp_syn([10, 144, 0, 1], [10, 144, 0, 3], 1460, 0x02);
    send(&mut net, 0, &syn);
    assert_eq!(net.delivered.len(), 1);
    assert_eq!(mss_of(&net.delivered[0].1), waypoint::max_mss(0, false));
    net.delivered.clear();
    let syn_ack = tcp_syn([10, 144, 0, 3], [10, 144, 0, 1], 1460, 0x12);
    send(&mut net, 2, &syn_ack);
    assert_eq!(net.delivered.len(), 1);
    assert_eq!(net.delivered[0].0, 0);
    assert_eq!(mss_of(&net.delivered[0].1), waypoint::max_mss(0, false));
    // Untouched without a path.
    net.delivered.clear();
    let other = tcp_syn([10, 144, 0, 1], [10, 144, 0, 2], 1460, 0x02);
    send(&mut net, 0, &other);
    assert_eq!(mss_of(&net.delivered[0].1), 1460);
}

#[test]
fn a_custom_path_carries_data_through_its_waypoint() {
    custom_path_carries_data(false);
}

#[test]
fn a_custom_path_carries_data_in_the_secure_mode() {
    custom_path_carries_data(true);
}

/// A node with no paths of its own and `waypoint_relay` off: the
/// default until custom paths are released (spec §17.2.4).
fn square_with_node_3_off(secure: bool) -> Net {
    let addresses = [
        "10.144.0.1/24",
        "10.144.0.2/24",
        "10.144.0.3/24",
        "10.144.0.4/24",
    ];
    let mut all: Vec<MeshSettings> = addresses
        .iter()
        .map(|address| settings(address, secure))
        .collect();
    all[3].waypoint_relay = false;
    let mut net = Net::with(all);
    net.link(0, 1);
    net.link(1, 2);
    net.link(0, 3);
    net.link(3, 2);
    net.settle();
    for _ in 0..6 {
        net.tick(Duration::from_secs(1));
    }
    net
}

fn paths_off_by_default(secure: bool) {
    let mut net = square_with_node_3_off(secure);
    path_through_node_3(&mut net);
    // Node 3 answers like an implementation without the service.
    net.tick(Duration::from_secs(1));
    assert_eq!(
        net.nodes[0].paths.capability(103),
        crate::waypoint::Capability::Unsupported
    );
    for _ in 0..12 {
        net.tick(Duration::from_secs(1));
    }
    // Never encapsulated: at most the first-hop policy (spec §17.2.3),
    // whose expected route still starts at node 3.
    assert_eq!(net.nodes[0].path_status(net.now)[0].state, "first_hop_only");
    assert_eq!(net.nodes[0].custom_route(102), Some(vec![103, 102]));

    // A type-40 packet for node 3 is dropped and counted, not relayed.
    let dropped = net.nodes[3].path_counters().dropped;
    let relayed = net.nodes[3].counters().relayed;
    let transit = waypoint::encode_transit(
        100,
        102,
        &[],
        waypoint::Body::Data(&ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3])),
    );
    let now = net.now;
    assert!(net.nodes[0].originate(103, packet_type::WAYPOINT, &transit, now));
    net.delivered.clear();
    net.settle();
    assert_eq!(net.nodes[3].path_counters().dropped, dropped + 1);
    assert_eq!(net.nodes[3].counters().relayed, relayed);
    assert!(net.delivered.is_empty());
    // Dropped before it is read: a waypoint would have asked about the
    // packet's origin (spec §17.2.5 rule 6) and learnt its answer.
    net.tick(Duration::from_secs(1));
    net.tick(Duration::from_secs(1));
    assert_eq!(
        net.nodes[3].paths.capability(100),
        crate::waypoint::Capability::Pending
    );
    assert_eq!(net.nodes[3].path_counters().dropped_queries, 0);
}

#[test]
fn a_node_without_paths_or_waypoint_relay_refuses_the_extension() {
    paths_off_by_default(false);
}

#[test]
fn a_secure_node_without_paths_or_waypoint_relay_refuses_the_extension() {
    paths_off_by_default(true);
}

#[test]
fn a_waypoint_that_drops_type_40_is_found_by_probes() {
    let mut net = square(false);
    path_through_node_3(&mut net);
    warm_up(&mut net);
    assert_eq!(net.nodes[0].path_status(net.now)[0].state, "active");
    // Node 3 keeps answering that it relays but drops type 40 without
    // a word: only probes can tell (spec §17.2.6).
    net.drops_type_40 = Some(3);
    let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
    let mut fell_back = None;
    let mut states = Vec::new();
    for second in 0..60 {
        send(&mut net, 0, &packet);
        net.tick(Duration::from_secs(1));
        let state = net.nodes[0].path_status(net.now)[0].state;
        states.push(state);
        if state == "fallback" {
            fell_back = Some(second);
            break;
        }
    }
    // Three probes of ten seconds each, plus their 3 s wait.
    assert!(
        fell_back.is_some_and(|second| second >= 20),
        "fell back at {fell_back:?}; states {states:?}; status {:?}; counters {:?}",
        net.nodes[0].path_status(net.now),
        net.nodes[0].path_counters(),
    );
    let status = net.nodes[0].path_status(net.now);
    assert_eq!(status[0].reason, Some(crate::waypoint::Reason::NoEcho));
    assert_eq!(net.nodes[0].custom_route(102), None);
    assert_eq!(status[0].unreachable, Some(IpAddr::from([10, 144, 0, 4])));
    // Traffic takes the default route again.
    net.delivered.clear();
    let through_1 = net.nodes[1].counters().relayed;
    send(&mut net, 0, &packet);
    assert_eq!(net.delivered, vec![(2, packet)]);
    assert_eq!(net.nodes[1].counters().relayed, through_1 + 1);
}

#[test]
fn every_node_answers_the_capability_query() {
    let mut net = square(false);
    // An access node answers that it does not relay.
    net.nodes[3].settings.role = Role::Access;
    path_through_node_3(&mut net);
    assert_eq!(
        net.nodes[0].paths.capability(103),
        crate::waypoint::Capability::NotRelay
    );
    let status = net.nodes[0].path_status(net.now);
    // A neighbour that does not relay cannot even keep the first hop.
    assert_eq!(status[0].state, "fallback");
    assert_eq!(status[0].reason, Some(crate::waypoint::Reason::NotRelay));
    assert_eq!(status[0].unreachable, Some(IpAddr::from([10, 144, 0, 4])));
}

/// First-hop policy (b) end to end (review of #376, L4): node 3
/// relays but does not encapsulate, so node 0's packets for node 2 are
/// plain Data forced onto the connection with node 3, which routes them
/// on by itself (spec §17.2.3).
fn first_hop_policy_end_to_end(secure: bool) {
    let mut net = square_with_node_3_off(secure);
    assert_eq!(net.nodes[0].paths()[&102].next_hop, 101);
    path_through_node_3(&mut net);
    for _ in 0..3 {
        net.tick(Duration::from_secs(1));
    }
    let status = net.nodes[0].path_status(net.now);
    assert_eq!(status[0].state, "first_hop_only");
    // Node 3 does not encapsulate: the status names it (spec §17.2.7).
    assert_eq!(status[0].reason, Some(crate::waypoint::Reason::Unsupported));
    assert_eq!(status[0].unreachable, Some(IpAddr::from([10, 144, 0, 4])));

    let warm = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
    send(&mut net, 0, &warm);
    net.delivered.clear();
    let through_1 = net.nodes[1].counters().relayed;
    let through_3 = net.nodes[3].counters().relayed;
    let dropped = net.nodes[3].path_counters().dropped;
    let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
    send(&mut net, 0, &packet);
    assert_eq!(net.delivered, vec![(2, packet)]);
    assert_eq!(net.nodes[1].counters().relayed, through_1);
    assert_eq!(net.nodes[3].counters().relayed, through_3 + 1);
    // No type 40 was sent to the node that does not take it.
    assert_eq!(net.nodes[3].path_counters().dropped, dropped);
}

/// Review of the R8 audit, M-1: a direct neighbour with `relay: false`
/// and no paths of its own answers the capability query with Error 3
/// (recorded as "unsupported"), yet drops what it would pass on. It
/// must not be the first hop: the path falls back, names it, and the
/// traffic keeps the default route (spec §17.2.3 (b), R9).
fn a_non_relaying_neighbour_is_no_first_hop(secure: bool) {
    let addresses = [
        "10.144.0.1/24",
        "10.144.0.2/24",
        "10.144.0.3/24",
        "10.144.0.4/24",
    ];
    let mut all: Vec<MeshSettings> = addresses
        .iter()
        .map(|address| settings(address, secure))
        .collect();
    all[3].relay = false;
    all[3].waypoint_relay = false;
    let mut net = Net::with(all);
    net.link(0, 1);
    net.link(1, 2);
    net.link(0, 3);
    net.link(3, 2);
    net.settle();
    for _ in 0..6 {
        net.tick(Duration::from_secs(1));
    }
    path_through_node_3(&mut net);
    for _ in 0..3 {
        net.tick(Duration::from_secs(1));
    }
    // It answered like an implementation without the service.
    assert_eq!(
        net.nodes[0].paths.capability(103),
        crate::waypoint::Capability::Unsupported
    );
    let status = net.nodes[0].path_status(net.now);
    assert_eq!(status[0].state, "fallback");
    assert_eq!(status[0].reason, Some(crate::waypoint::Reason::NotRelay));
    assert_eq!(status[0].unreachable, Some(IpAddr::from([10, 144, 0, 4])));
    assert_eq!(net.nodes[0].custom_route(102), None);

    // The traffic reaches node 2 by the default route, not through
    // node 3.
    let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
    send(&mut net, 0, &packet);
    net.delivered.clear();
    let through_1 = net.nodes[1].counters().relayed;
    let unroutable = net.nodes[3].counters().unroutable;
    send(&mut net, 0, &packet);
    assert_eq!(net.delivered, vec![(2, packet)]);
    assert_eq!(net.nodes[1].counters().relayed, through_1 + 1);
    assert_eq!(net.nodes[3].counters().unroutable, unroutable);
}

#[test]
fn a_non_relaying_neighbour_is_no_first_hop_in_the_default_mode() {
    a_non_relaying_neighbour_is_no_first_hop(false);
}

#[test]
fn a_non_relaying_neighbour_is_no_first_hop_in_the_secure_mode() {
    a_non_relaying_neighbour_is_no_first_hop(true);
}

#[test]
fn the_first_hop_policy_carries_data_through_a_relaying_neighbour() {
    first_hop_policy_end_to_end(false);
}

#[test]
fn the_first_hop_policy_carries_data_in_the_secure_mode() {
    first_hop_policy_end_to_end(true);
}

/// A path error end to end (review of #376, L4): the last waypoint
/// reports the destination unreachable while node 0 still reaches it,
/// so node 0 falls back for 30 seconds and names the destination (spec
/// §17.2.5 rules 6 and 7, §17.2.7). The same error from a node that is
/// not on the path is refused.
fn path_error_end_to_end(secure: bool) {
    let mut net = square(secure);
    path_through_node_3(&mut net);
    warm_up(&mut net);
    assert_eq!(net.nodes[0].path_status(net.now)[0].state, "active");
    let error = waypoint::encode_error(&waypoint::PathError {
        code: waypoint::ErrorCode::DestinationUnreachable,
        origin: 100,
        destination: 102,
        failed: 102,
    });

    let refused = net.nodes[0].path_counters().refused_errors;
    let now = net.now;
    assert!(net.nodes[1].originate(100, packet_type::WAYPOINT, &error, now));
    net.settle();
    assert_eq!(net.nodes[0].path_counters().refused_errors, refused + 1);
    assert_eq!(net.nodes[0].path_status(net.now)[0].state, "active");

    assert!(net.nodes[3].originate(100, packet_type::WAYPOINT, &error, now));
    net.settle();
    let status = net.nodes[0].path_status(net.now);
    assert_eq!(status[0].state, "fallback");
    assert_eq!(status[0].reason, Some(crate::waypoint::Reason::Unreachable));
    assert_eq!(status[0].unreachable, Some(IpAddr::from([10, 144, 0, 3])));
    // Default routing meanwhile: through node 1.
    let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
    net.delivered.clear();
    let through_1 = net.nodes[1].counters().relayed;
    send(&mut net, 0, &packet);
    assert_eq!(net.delivered, vec![(2, packet)]);
    assert_eq!(net.nodes[1].counters().relayed, through_1 + 1);
    for second in 1..30 {
        net.tick(Duration::from_secs(1));
        assert_eq!(
            net.nodes[0].path_status(net.now)[0].state,
            "fallback",
            "second {second}"
        );
    }
    // The hold is the wait: back once it ends.
    net.tick(Duration::from_secs(1));
    assert_eq!(net.nodes[0].path_status(net.now)[0].state, "active");
}

#[test]
fn a_path_error_from_the_last_waypoint_holds_the_path_back() {
    path_error_end_to_end(false);
}

#[test]
fn a_path_error_holds_the_path_back_in_the_secure_mode() {
    path_error_end_to_end(true);
}

/// In a managed network a peer off the native key list never gets a
/// connection (no neighbour, `last_not_native` set). The effective
/// check here is that: the packet injected afterwards is unencrypted
/// and would be dropped anyway, and it arrives on a connection that
/// was never authenticated, so it is not processed (review of #376,
/// L4; spec §8.3.1, §17.2.5).
#[test]
fn type_40_from_a_peer_off_the_native_key_list_is_not_read() {
    let mut net = Net::new(&["10.144.0.1/24", "10.144.0.2/24"], true);
    unlist(&mut net, 0, 1);
    net.link(1, 0);
    net.settle();
    assert!(net.nodes[0].neighbours().is_empty());
    assert_eq!(net.nodes[0].last_not_native(), Some(101));
    let (&(_, conn), _) = net
        .wires
        .iter()
        .find(|((i, _), _)| *i == 0)
        .expect("node 0's end of the wire");
    let counters = net.nodes[0].path_counters();
    let transit = waypoint::encode_transit(
        101,
        100,
        &[],
        waypoint::Body::Data(&ipv4_packet([10, 144, 0, 2], [10, 144, 0, 1])),
    );
    let mut packet = NodeHeader::new(101, 100, packet_type::WAYPOINT, transit.len() as u32)
        .encode()
        .to_vec();
    packet.extend_from_slice(&transit);
    let rng = SystemRandom::new();
    net.delivered.clear();
    net.nodes[0].receive(conn, &packet, &rng, net.now);
    net.settle();
    assert!(net.delivered.is_empty());
    assert_eq!(net.nodes[0].path_counters(), counters);
    assert!(net.nodes[0].neighbours().is_empty());
    assert_eq!(
        net.nodes[0].paths.capability(101),
        crate::waypoint::Capability::Pending
    );
}

/// The only connection of `node` in the test network.
fn only_conn(net: &Net, node: usize) -> ConnId {
    let mut ends = net.wires.keys().filter(|(i, _)| *i == node);
    let &(_, conn) = ends.next().expect("the node has a connection");
    assert!(ends.next().is_none(), "one connection only");
    conn
}

fn refused_by(kind: Refusal, remote: &str) -> Option<RefusalInfo> {
    Some(RefusalInfo {
        kind,
        remote: Some(remote.parse().unwrap()),
    })
}

/// Node 1 dials node 0; the addresses are the underlay ones.
fn dial_with_addresses(net: &mut Net) -> (ConnId, ConnId) {
    net.link(1, 0);
    let dialer = only_conn(net, 1);
    let server = only_conn(net, 0);
    net.nodes[1].set_remote(dialer, "192.0.2.10:40000".parse().unwrap());
    net.nodes[0].set_remote(server, "192.0.2.11:51000".parse().unwrap());
    (dialer, server)
}

#[test]
fn a_mode_mismatch_is_named_by_the_server_and_only_seen_by_the_client() {
    // Default dials secure, then secure dials default (spec §5.2).
    for (server_secure, dialer_secure) in [(true, false), (false, true)] {
        let mut net = Net::with(vec![
            settings("10.144.0.1/24", server_secure),
            settings("10.144.0.2/24", dialer_secure),
        ]);
        let (dialer, _) = dial_with_addresses(&mut net);
        net.settle();
        assert_eq!(
            net.nodes[0].last_refusal(),
            refused_by(Refusal::SecurityMismatch, "192.0.2.11:51000")
        );
        assert_eq!(net.nodes[0].refusal_count(), 1);
        assert!(net.nodes[0].neighbours().is_empty());
        // The server closed without an answer: the client has nothing
        // to go on until its connection ends.
        assert_eq!(net.nodes[1].last_refusal(), None);
        let now = net.now;
        net.nodes[1].peer_closed(dialer, now);
        assert_eq!(
            net.nodes[1].last_refusal(),
            refused_by(Refusal::HandshakeRefused, "192.0.2.10:40000")
        );
        // Held for ten minutes, then gone.
        net.tick(REFUSAL_HOLD - Duration::from_secs(1));
        assert!(net.nodes[0].last_refusal().is_some());
        net.tick(Duration::from_secs(2));
        assert_eq!(net.nodes[0].last_refusal(), None);
    }
}

#[test]
fn a_wrong_secret_is_named_by_the_server_and_by_the_client_once_it_is_closed() {
    let mut net = Net::with(vec![
        settings("10.144.0.1/24", false),
        settings_with_secret("10.144.0.2/24", false, "another"),
    ]);
    let (dialer, _) = dial_with_addresses(&mut net);
    net.settle();
    assert_eq!(
        net.nodes[0].last_refusal(),
        refused_by(Refusal::SecretMismatch, "192.0.2.11:51000")
    );
    // The answer carries zeros, which a credential node gives too
    // (spec §6.4): the client is up and cannot tell yet.
    assert_eq!(net.nodes[1].neighbours(), vec![100]);
    assert_eq!(net.nodes[1].last_refusal(), None);
    let now = net.now;
    net.nodes[1].peer_closed(dialer, now);
    assert_eq!(
        net.nodes[1].last_refusal(),
        refused_by(Refusal::SecretMismatch, "192.0.2.10:40000")
    );
    assert!(net.nodes[1].neighbours().is_empty());
}

#[test]
fn an_all_zero_answer_that_is_followed_by_traffic_is_no_refusal() {
    let mut net = Net::with(vec![
        settings("10.144.0.1/24", false),
        settings_with_secret("10.144.0.2/24", false, "another"),
    ]);
    let (dialer, _) = dial_with_addresses(&mut net);
    net.settle();
    // The peer talks: it is a node that merely holds no secret.
    let ping = link::packet(100, 101, packet_type::PING, &1u32.to_le_bytes());
    let rng = SystemRandom::new();
    let now = net.now;
    net.nodes[1].receive(dialer, &ping, &rng, now);
    let count = net.nodes[1].refusal_count();
    net.nodes[1].peer_closed(dialer, now);
    assert_eq!(net.nodes[1].last_refusal(), None);
    assert_eq!(net.nodes[1].refusal_count(), count);
}

#[test]
fn a_peer_that_works_ends_an_earlier_refusal() {
    let mut net = Net::with(vec![
        settings("10.144.0.1/24", false),
        settings_with_secret("10.144.0.2/24", false, "another"),
        settings("10.144.0.3/24", false),
    ]);
    dial_with_addresses(&mut net);
    net.settle();
    assert!(net.nodes[0].last_refusal().is_some());
    net.link(2, 0);
    net.settle();
    assert_eq!(net.nodes[0].neighbours(), vec![102]);
    assert_eq!(net.nodes[0].last_refusal(), None);
}

#[test]
fn a_handshake_nobody_answers_is_a_refusal_for_the_client_only() {
    let mut net = Net::with(vec![
        settings("10.144.0.1/24", true),
        settings("10.144.0.2/24", true),
    ]);
    dial_with_addresses(&mut net);
    // Nothing is delivered: the first packet is lost.
    let rng = SystemRandom::new();
    let later = net.now + Duration::from_secs(6);
    net.nodes[1].tick(&rng, later, (0, 0));
    net.nodes[0].tick(&rng, later, (0, 0));
    assert_eq!(
        net.nodes[1].last_refusal(),
        refused_by(Refusal::HandshakeRefused, "192.0.2.10:40000")
    );
    // A connection that never sent anything is no refusal.
    assert_eq!(net.nodes[0].last_refusal(), None);
}

#[test]
fn a_server_whose_client_leaves_after_msg2_records_a_refused_handshake() {
    let mut net = Net::with(vec![
        settings("10.144.0.1/24", true),
        settings("10.144.0.2/24", true),
    ]);
    let (_, server) = dial_with_addresses(&mut net);
    // Only the first packet reaches the server; its answer is lost and
    // the client goes away.
    let first = match net.nodes[1].poll_action() {
        Some(Action::Send { packet, .. }) => packet,
        other => panic!("the first packet was expected, got {other:?}"),
    };
    let rng = SystemRandom::new();
    let now = net.now;
    net.nodes[0].receive(server, &first, &rng, now);
    assert_eq!(net.nodes[0].last_refusal(), None);
    net.nodes[0].peer_closed(server, now);
    assert_eq!(
        net.nodes[0].last_refusal(),
        refused_by(Refusal::HandshakeRefused, "192.0.2.11:51000")
    );
}

#[test]
fn plain_data_is_refused_with_the_peer_named_and_the_record_expires() {
    let mut net = Net::with(vec![
        settings("10.144.0.1/24", false),
        settings("10.144.0.2/24", false),
    ]);
    dial_with_addresses(&mut net);
    net.settle();
    assert_eq!(net.nodes[0].neighbours(), vec![101]);
    assert_eq!(net.nodes[0].last_refusal(), None);
    let server = only_conn(&net, 0);
    let plain = link::packet(
        101,
        100,
        packet_type::DATA,
        &ipv4_packet([10, 144, 0, 2], [10, 144, 0, 1]),
    );
    let rng = SystemRandom::new();
    let now = net.now;
    net.nodes[0].receive(server, &plain, &rng, now);
    assert_eq!(net.nodes[0].counters().unencrypted, 1);
    assert_eq!(
        net.nodes[0].last_refusal(),
        refused_by(Refusal::UnencryptedRefused, "192.0.2.11:51000")
    );
    // Unencrypted traffic is held for a minute after the last packet.
    net.tick(UNENCRYPTED_HOLD + Duration::from_secs(1));
    assert_eq!(net.nodes[0].last_refusal(), None);
}

#[test]
fn a_border_node_carries_other_regions_both_ways() {
    let mut net = three_in_a_row(false);
    let version = net.nodes[2].sync.own().version;
    let left_out = net.nodes[2].set_border(&[IpNet::parse("10.20.0.0/16").unwrap()], net.now);
    assert_eq!(left_out, 0);
    assert!(net.nodes[2].sync.own().version > version);
    for _ in 0..6 {
        net.tick(Duration::from_secs(1));
    }
    // The members learn the summary and route it to the border node.
    assert_eq!(
        net.nodes[0]
            .route_table()
            .lookup("10.20.1.1".parse().unwrap()),
        Ok(PeerId(102))
    );
    let out = ipv4_packet([10, 144, 0, 1], [10, 20, 1, 1]);
    net.nodes[0].send_ip(&out, net.now).unwrap();
    net.settle();
    assert_eq!(net.to_backbone, vec![(2, out)]);
    assert!(net.delivered.is_empty());

    // The reply from the backbone reaches the member.
    let back = ipv4_packet([10, 20, 1, 1], [10, 144, 0, 1]);
    net.nodes[2].send_from_backbone(&back, net.now).unwrap();
    net.settle();
    assert_eq!(net.delivered, vec![(0, back)]);
    // Only sources the border node carries.
    let spoofed = ipv4_packet([10, 30, 1, 1], [10, 144, 0, 1]);
    assert_eq!(
        net.nodes[2].send_from_backbone(&spoofed, net.now),
        Err(Denied::ForeignSource)
    );

    // Withdrawn: the members forget the route.
    net.nodes[2].set_border(&[], net.now);
    for _ in 0..6 {
        net.tick(Duration::from_secs(1));
    }
    assert!(net.nodes[0]
        .route_table()
        .lookup("10.20.1.1".parse().unwrap())
        .is_err());
}

/// `mesh_set_policy`: the cached routes are dropped and the next lookup
/// follows the new policy. Node 0 reaches node 2 through node 1 or
/// node 3, two hops either way; the measured latencies favour node 3.
#[test]
fn set_route_policy_changes_the_routes_in_force() {
    let mut net = square(false);
    let now = net.now;
    let node = &mut net.nodes[0];
    assert_eq!(node.policy_metric(), Metric::Hops);
    assert_eq!(node.paths()[&102].next_hop, 101);
    // Fills the latency cache while no latency is known: still node 1.
    assert_eq!(node.compute_routes(Metric::Latency)[&102].next_hop, 101);
    let edge = |map: &mut GlobalPeerMap, a: u32, b: u32, ms: i32| {
        map.map.entry(a).or_default().insert(b, ms);
        map.map.entry(b).or_default().insert(a, ms);
    };
    let mut map = GlobalPeerMap::default();
    edge(&mut map, 100, 101, 50);
    edge(&mut map, 101, 102, 50);
    edge(&mut map, 100, 103, 5);
    edge(&mut map, 103, 102, 5);
    node.peer_map = map;
    // Same policy: nothing changes.
    node.set_route_policy(RoutePolicy::Hops, now);
    assert_eq!(node.paths()[&102].next_hop, 101);
    node.set_route_policy(RoutePolicy::Latency, now);
    assert_eq!(node.settings().route_policy, RoutePolicy::Latency);
    assert_eq!(node.policy_metric(), Metric::Latency);
    assert_eq!(node.paths()[&102].next_hop, 103);
    node.set_route_policy(RoutePolicy::Hops, now);
    assert_eq!(node.paths()[&102].next_hop, 101);
}

#[test]
fn nodes_learn_the_network_and_relay_data() {
    let mut net = three_in_a_row(false);
    assert_eq!(net.nodes[0].neighbours(), vec![101]);
    let paths = net.nodes[0].paths();
    assert_eq!(paths[&102].next_hop, 101);
    assert_eq!(paths[&102].hops, 2);

    let relayed = net.nodes[1].counters().relayed;
    let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
    net.nodes[0].send_ip(&packet, net.now).unwrap();
    net.settle();
    assert_eq!(net.delivered, vec![(2, packet)]);
    assert_eq!(net.nodes[1].counters().relayed, relayed + 1);
}

/// Takes node `j`'s static key off node `i`'s native key list.
fn unlist(net: &mut Net, i: usize, j: usize) {
    let removed = net.nodes[j].static_public();
    let node = &mut net.nodes[i];
    let keep: Vec<[u8; LEN]> = node
        .settings
        .native_keys
        .clone()
        .unwrap_or_default()
        .into_iter()
        .filter(|key| *key != removed)
        .collect();
    let now = net.now;
    node.set_native_keys(Some(keep), now);
}

#[test]
fn a_member_dropped_from_the_list_while_running_is_disconnected() {
    let mut net = Net::new(&["10.144.0.1/24", "10.144.0.2/24"], true);
    net.link(0, 1);
    net.settle();
    assert_eq!(net.nodes[0].neighbours(), vec![101]);
    unlist(&mut net, 0, 1);
    net.settle();
    assert!(net.nodes[0].neighbours().is_empty());
    assert!(net.nodes[0].route_sync().info(101).is_none());
    let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 2]);
    assert!(net.nodes[0].send_ip(&packet, net.now).is_err());
}

#[test]
fn a_managed_network_refuses_peers_off_the_native_key_list() {
    // As the client: the server is refused after msg2.
    let mut net = Net::new(&["10.144.0.1/24", "10.144.0.2/24"], true);
    unlist(&mut net, 0, 1);
    net.link(0, 1);
    net.settle();
    assert!(net.nodes[0].neighbours().is_empty());
    assert_eq!(net.nodes[0].last_not_native(), Some(101));
    assert!(!net.nodes[0].waits_for_native_keys());

    // As the server: the client is refused after msg3.
    let mut net = Net::new(&["10.144.0.1/24", "10.144.0.2/24"], true);
    unlist(&mut net, 0, 1);
    net.link(1, 0);
    net.settle();
    assert!(net.nodes[0].neighbours().is_empty());
    assert_eq!(net.nodes[0].last_not_native(), Some(101));

    // Listed, the same nodes connect.
    let mut net = Net::new(&["10.144.0.1/24", "10.144.0.2/24"], true);
    net.link(0, 1);
    net.settle();
    assert_eq!(net.nodes[0].neighbours(), vec![101]);
    assert_eq!(net.nodes[0].last_not_native(), None);
}

#[test]
fn a_refusal_is_reported_until_a_handshake_a_new_list_or_ten_minutes() {
    let refused = || {
        let mut net = Net::new(&["10.144.0.1/24", "10.144.0.2/24"], true);
        let full = net.nodes[0].settings.native_keys.clone();
        unlist(&mut net, 0, 1);
        net.link(0, 1);
        net.settle();
        assert_eq!(net.nodes[0].last_not_native(), Some(101));
        (net, full)
    };

    // Still reported just before ten minutes, gone at ten.
    let (mut net, _) = refused();
    net.tick(NOT_NATIVE_HOLD - Duration::from_secs(1));
    assert_eq!(net.nodes[0].last_not_native(), Some(101));
    net.tick(Duration::from_secs(1));
    assert_eq!(net.nodes[0].last_not_native(), None);

    // A new list clears it.
    let (mut net, full) = refused();
    let now = net.now;
    net.nodes[0].set_native_keys(full, now);
    assert_eq!(net.nodes[0].last_not_native(), None);

    // So does a handshake with the refused peer.
    let mut net = Net::new(&["10.144.0.1/24", "10.144.0.2/24"], true);
    net.nodes[0].not_native = Some((101, net.now));
    net.link(0, 1);
    net.settle();
    assert_eq!(net.nodes[0].neighbours(), vec![101]);
    assert_eq!(net.nodes[0].last_not_native(), None);
}

#[test]
fn a_relay_handshake_started_before_the_list_changed_is_dropped() {
    let mut net = three_in_a_row(true);
    let key = SessionKey {
        namespace: Namespace::Relay,
        network: net.nodes[0].local.network_name.clone(),
        peer_id: 102,
    };
    // The latency centre's calls may already have set up a relay
    // session with node 2; start from none, so that the packet waits
    // for a new handshake.
    net.nodes[0].sessions.invalidate(&key);
    net.nodes[0].relays.remove(&102);
    let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
    net.nodes[0].send_ip(&packet, net.now).unwrap();
    // msg1 goes out; the answer is not delivered yet.
    net.nodes[0].wake(&SystemRandom::new(), net.now);
    assert!(net.nodes[0]
        .relays
        .get(&102)
        .is_some_and(|relay| relay.initiator.is_some()));
    // Node 2 is dropped while its msg2 is on the way.
    unlist(&mut net, 0, 2);
    assert!(!net.nodes[0].relays.contains_key(&102));
    net.settle();
    assert!(net.nodes[0].sessions.get(&key).is_none());
    assert!(net.delivered.is_empty());
}

#[test]
fn a_node_off_the_list_is_not_routed_to_or_relayed_to() {
    let mut net = three_in_a_row(true);
    assert!(net.nodes[0].paths().contains_key(&102));
    // Node 0 learns that node 2 is not ours: its information goes, and
    // no relay handshake starts towards it.
    unlist(&mut net, 0, 2);
    net.tick(Duration::from_secs(1));
    assert!(net.nodes[0].route_sync().info(102).is_none());
    let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
    assert!(net.nodes[0].send_ip(&packet, net.now).is_err());
}

#[test]
fn a_managed_network_waits_without_its_own_key_on_the_list() {
    let mut net = Net::new(&["10.144.0.1/24"], true);
    assert!(!net.nodes[0].waits_for_native_keys());
    unlist(&mut net, 0, 0);
    assert!(net.nodes[0].waits_for_native_keys());
    let legacy = Net::new(&["10.144.0.1/24"], false);
    assert!(!legacy.nodes[0].waits_for_native_keys());
}

/// Node `i` receives, from its neighbour `from`, information under its
/// own ID with another route ID and a newer version (spec §12.3 rule 1).
fn forge_own_info(net: &mut Net, i: usize, from: u32) {
    let forged = RoutePeerInfo {
        peer_id: net.nodes[i].id(),
        route_id: 1,
        version: 50,
        ..RoutePeerInfo::default()
    };
    let request = SyncRouteRequest {
        my_peer_id: from,
        my_session_id: 1,
        peer_infos: vec![forged],
        ..SyncRouteRequest::default()
    };
    let now = net.now;
    net.nodes[i].sync.on_request(from, request, now);
}

#[test]
fn an_announced_key_change_of_a_bound_node_is_refused_and_reported() {
    let mut net = Net::new(&["10.144.0.1/24", "10.144.0.2/24"], true);
    net.link(0, 1);
    net.settle();
    net.tick(Duration::from_secs(1));
    let bound = net.nodes[1].static_public();
    assert_eq!(net.nodes[0].expected_key(101), Some(bound));
    assert!(net.nodes[0].refused_key_changes().is_empty());
    // Node 1's information now announces another key.
    let mut changed = net.nodes[0].route_sync().info(101).unwrap().clone();
    changed.version += 1;
    changed.noise_pubkey = vec![9; LEN];
    let request = SyncRouteRequest {
        my_peer_id: 101,
        my_session_id: 1,
        peer_infos: vec![changed],
        ..SyncRouteRequest::default()
    };
    let now = net.now;
    // Even a listed key does not replace the binding.
    let mut listed = net.nodes[0].settings.native_keys.clone().unwrap();
    listed.push([9; LEN]);
    net.nodes[0].set_native_keys(Some(listed), now);
    net.nodes[0].sync.on_request(101, request, now);
    assert_eq!(
        net.nodes[0].route_sync().info(101).unwrap().noise_pubkey,
        vec![9; LEN]
    );
    assert_eq!(net.nodes[0].expected_key(101), Some(bound));
    assert_eq!(net.nodes[0].refused_key_changes(), vec![101]);
}

#[test]
fn an_rpc_body_over_four_mebibytes_is_not_sent() {
    let mut net = Net::new(&["10.144.0.1/24", "10.144.0.2/24"], true);
    net.link(0, 1);
    net.settle();
    let now = net.now;
    let node = &mut net.nodes[0];
    while node.poll_action().is_some() {}
    let descriptor = node.descriptor(ROUTE_SERVICE, METHOD_SYNC_ROUTE_INFO);
    let body = vec![0; MAX_RPC_BODY + 1];
    node.send_rpc(101, 1, &descriptor, (true, None), &body, now);
    assert_eq!(node.counters().oversize_rpc, 1);
    assert!(node.poll_action().is_none());
}

#[test]
fn a_taken_id_is_replaced_at_most_once_in_ten_minutes() {
    let mut net = three_in_a_row(false);
    let old = net.nodes[0].id();
    assert_eq!(net.nodes[0].route_sync().own().version, 1);
    forge_own_info(&mut net, 0, 101);
    net.tick(Duration::from_secs(1));
    let new = net.nodes[0].id();
    assert_ne!(new, old);
    assert_eq!(net.nodes[0].route_sync().own().peer_id, new);
    assert_eq!(net.nodes[0].route_sync().own().version, 1);
    assert_eq!(net.nodes[0].counters().id_renewals, 1);
    assert!(!net.nodes[0].duplicate_id());
    assert!(net.nodes[0].neighbours().is_empty());

    // The other side sees the close; the driver dials again.
    let now = net.now;
    net.nodes[1].disconnected(11, now);
    net.link(0, 1);
    net.settle();
    for _ in 0..6 {
        net.tick(Duration::from_secs(1));
    }
    assert_eq!(net.nodes[0].neighbours(), vec![101]);
    assert_eq!(net.nodes[2].paths()[&new].next_hop, 101);

    // Again within ten minutes: only a warning.
    forge_own_info(&mut net, 0, 101);
    net.tick(Duration::from_secs(1));
    assert_eq!(net.nodes[0].id(), new);
    assert!(net.nodes[0].duplicate_id());
    assert_eq!(net.nodes[0].counters().id_renewals, 1);

    // Later it changes again.
    net.now += ID_RENEW_INTERVAL;
    forge_own_info(&mut net, 0, 101);
    net.tick(Duration::from_secs(1));
    assert_ne!(net.nodes[0].id(), new);
    assert!(!net.nodes[0].duplicate_id());
    assert_eq!(net.nodes[0].counters().id_renewals, 2);
}

/// Nodes 0 and 2 already share a relay session once node 2 has
/// reported to the latency centre, the smallest ID (node 0). Drops it
/// on both ends so that a test sees a handshake from the start.
fn without_relay_session(net: &mut Net) {
    let ids = [net.nodes[0].id(), net.nodes[2].id()];
    for (i, peer) in [(0, ids[1]), (2, ids[0])] {
        let node = &mut net.nodes[i];
        let key = SessionKey {
            namespace: Namespace::Relay,
            network: node.settings.network_name.clone(),
            peer_id: peer,
        };
        node.sessions.invalidate(&key);
    }
}

/// Sends `packet` from node `i` and lets any relay handshake run.
fn send(net: &mut Net, i: usize, packet: &[u8]) {
    let rng = SystemRandom::new();
    net.nodes[i].send_ip(packet, net.now).unwrap();
    net.nodes[i].wake(&rng, net.now);
    net.settle();
}

#[test]
fn secure_nodes_behind_a_relay_set_up_a_session_and_exchange_data() {
    let mut net = three_in_a_row(true);
    without_relay_session(&mut net);
    assert_eq!(net.nodes[0].neighbours(), vec![101]);
    assert_eq!(net.nodes[0].paths()[&102].next_hop, 101);

    let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
    send(&mut net, 0, &packet);
    assert_eq!(net.delivered, vec![(2, packet)]);
    assert_eq!(net.nodes[0].next_wake(), None);

    // The answering node's session became current with that packet.
    let reply = ipv4_packet([10, 144, 0, 3], [10, 144, 0, 1]);
    send(&mut net, 2, &reply);
    assert_eq!(net.delivered[1..], [(0, reply)]);
    assert_eq!(net.nodes[2].next_wake(), None);
    // The relay only carried packets.
    assert!(net.delivered.iter().all(|(i, _)| *i != 1));
}

/// Packets relayed through node 1 keep using the relay session after
/// node 0 and node 2 connect directly (review of #376, M2): none fails
/// under the direct session, so neither session is discarded.
#[test]
fn relayed_packets_survive_a_direct_connection_coming_up() {
    let mut net = three_in_a_row(true);
    let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
    send(&mut net, 0, &packet);
    assert_eq!(net.delivered, vec![(2, packet.clone())]);
    // Node 0 and node 2 connect directly; node 0 still has packets in
    // flight through node 1, sealed under the relay session.
    net.link(0, 2);
    net.settle();
    assert!(net.nodes[2].neighbours().contains(&100));
    let (_, to_2) = net
        .wires
        .iter()
        .find(|((i, _), (j, _))| *i == 1 && *j == 2)
        .map(|(_, to)| *to)
        .unwrap();
    let rng = SystemRandom::new();
    net.delivered.clear();
    let dropped = net.nodes[2].counters().dropped;
    for _ in 0..12 {
        let sealed = {
            let mut crypto = net.nodes[0].crypto();
            link::seal(
                &mut crypto,
                100,
                102,
                101,
                packet_type::DATA,
                &packet,
                net.now,
            )
            .unwrap()
        };
        net.nodes[2].receive(to_2, &sealed, &rng, net.now);
        net.settle();
    }
    assert_eq!(net.nodes[2].counters().dropped, dropped);
    assert_eq!(net.delivered.len(), 12);
    // The direct session is intact too.
    net.delivered.clear();
    send(&mut net, 0, &packet);
    assert_eq!(net.delivered, vec![(2, packet)]);
    assert_eq!(net.nodes[2].counters().dropped, dropped);
}

/// The other direction of the case above (review of #376, I11): node 0
/// drops its direct connection with node 2 and goes back through node
/// 1 with the relay session, while node 2 still has node 0 as a direct
/// neighbour. The arrival path's session opens the packets at once, so
/// nothing fails and no session is discarded.
#[test]
fn relayed_packets_survive_a_direct_connection_going_down_on_one_side() {
    let mut net = three_in_a_row(true);
    let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
    send(&mut net, 0, &packet);
    net.link(0, 2);
    net.settle();
    net.tick(Duration::from_secs(1));
    assert!(net.nodes[0].neighbours().contains(&102));
    assert!(net.nodes[2].neighbours().contains(&100));
    net.delivered.clear();
    send(&mut net, 0, &packet);
    assert_eq!(net.delivered, vec![(2, packet.clone())]);

    // Only node 0 notices: its end of the direct wire goes away.
    let (&from, _) = net
        .wires
        .iter()
        .find(|((i, _), (j, _))| *i == 0 && *j == 2)
        .expect("the direct wire");
    net.wires.remove(&from);
    let now = net.now;
    net.nodes[0].disconnected(from.1, now);
    net.settle();
    net.tick(Duration::from_secs(1));
    assert!(!net.nodes[0].neighbours().contains(&102));
    assert!(net.nodes[2].neighbours().contains(&100));
    assert_eq!(net.nodes[0].paths()[&102].next_hop, 101);

    let dropped = net.nodes[2].counters().dropped;
    let through_1 = net.nodes[1].counters().relayed;
    net.delivered.clear();
    for _ in 0..12 {
        send(&mut net, 0, &packet);
    }
    assert_eq!(net.delivered.len(), 12);
    assert!(net.delivered.iter().all(|(i, p)| *i == 2 && *p == packet));
    assert!(net.nodes[1].counters().relayed >= through_1 + 12);
    assert_eq!(net.nodes[2].counters().dropped, dropped);
    // Node 2's direct session with node 0 is still there.
    let direct = SessionKey {
        namespace: Namespace::Direct,
        network: net.nodes[2].settings.network_name.clone(),
        peer_id: 100,
    };
    assert!(net.nodes[2].sessions.get(&direct).is_some());
}

#[test]
fn an_established_relay_session_ends_when_its_peer_leaves_the_list() {
    let mut net = three_in_a_row(true);
    without_relay_session(&mut net);
    let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
    send(&mut net, 0, &packet);
    assert_eq!(net.delivered, vec![(2, packet.clone())]);
    let key = SessionKey {
        namespace: Namespace::Relay,
        network: net.nodes[0].settings.network_name.clone(),
        peer_id: net.nodes[2].id(),
    };
    assert!(net.nodes[0].sessions.get(&key).is_some());
    unlist(&mut net, 0, 2);
    assert!(net.nodes[0].sessions.get(&key).is_none());
    assert!(!net.nodes[0].relays.contains_key(&key.peer_id));
    // Nothing reaches it any more, through a new handshake or not.
    net.tick(Duration::from_secs(1));
    assert!(net.nodes[0].send_ip(&packet, net.now).is_err());
    net.settle();
    assert_eq!(net.delivered.len(), 1);
}

#[test]
fn a_relay_answer_clears_a_refusal_only_once_its_session_takes_effect() {
    let mut net = three_in_a_row(true);
    without_relay_session(&mut net);
    let refused = net.nodes[0].id();
    net.nodes[2].not_native = Some((refused, net.now));
    // The relay loses everything towards node 0: node 2 answers msg1,
    // but its session stays pending, so the refusal stays.
    let wires = net.wires.clone();
    net.wires
        .retain(|&(from, _), &mut (to, _)| !(from == 1 && to == 0));
    let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
    send(&mut net, 0, &packet);
    assert!(net.delivered.is_empty());
    assert_eq!(net.nodes[2].last_not_native(), Some(refused));
    // With the answer through, the first packet makes it current.
    net.wires = wires;
    let answering = net.nodes[2].id();
    net.nodes[0].relays.remove(&answering);
    send(&mut net, 0, &packet);
    assert_eq!(net.delivered, vec![(2, packet)]);
    assert_eq!(net.nodes[2].last_not_native(), None);
}

#[test]
fn both_ends_starting_at_once_end_with_one_session() {
    let mut net = three_in_a_row(true);
    without_relay_session(&mut net);
    let rng = SystemRandom::new();
    let there = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
    let back = ipv4_packet([10, 144, 0, 3], [10, 144, 0, 1]);
    net.nodes[0].send_ip(&there, net.now).unwrap();
    net.nodes[2].send_ip(&back, net.now).unwrap();
    net.nodes[0].wake(&rng, net.now);
    net.nodes[2].wake(&rng, net.now);
    net.settle();
    net.delivered.sort();
    assert_eq!(net.delivered, vec![(0, back), (2, there)]);
    assert_eq!(net.nodes[0].next_wake(), None);
    assert_eq!(net.nodes[2].next_wake(), None);
}

#[test]
fn an_unanswered_relay_handshake_is_retried_then_given_up() {
    let mut net = three_in_a_row(true);
    without_relay_session(&mut net);
    let rng = SystemRandom::new();
    // The relay loses everything towards node 2.
    net.wires
        .retain(|&(from, _), &mut (to, _)| !(from == 1 && to == 2));
    let unroutable = net.nodes[0].counters().unroutable;
    let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
    send(&mut net, 0, &packet);
    let mut waits = Vec::new();
    let mut last = net.now;
    while let Some(at) = net.nodes[0].next_wake() {
        waits.push(at - last);
        last = at;
        net.now = at;
        net.nodes[0].wake(&rng, net.now);
        net.settle();
        assert!(waits.len() <= 5, "never gives up");
    }
    assert_eq!(
        waits,
        [200, 400, 800, 1600].map(Duration::from_millis).to_vec()
    );
    assert!(net.delivered.is_empty());
    assert_eq!(net.nodes[0].counters().unroutable, unroutable + 1);
}

#[test]
fn at_most_a_queue_of_packets_waits_for_a_relay_session() {
    let mut net = three_in_a_row(true);
    without_relay_session(&mut net);
    net.wires
        .retain(|&(from, _), &mut (to, _)| !(from == 1 && to == 2));
    let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
    for _ in 0..RELAY_QUEUE {
        net.nodes[0].send_ip(&packet, net.now).unwrap();
    }
    assert_eq!(net.nodes[0].send_ip(&packet, net.now), Err(Denied::NoRoute));
}

#[test]
fn members_share_the_system_routes_fairly() {
    let net = |i: u32| IpNet::parse(&format!("10.{}.{}.0/24", i / 256, i % 256)).unwrap();
    let near: Vec<IpNet> = (0..10).map(net).collect();
    let few: Vec<IpNet> = (100..102).map(net).collect();
    let one = vec![net(200)];
    let (chosen, truncated) = fair_share(&[near.clone(), few.clone(), one.clone()], 10);
    assert_eq!(chosen.len(), 10);
    assert_eq!(truncated, 3);
    // The members with few subnets keep all of theirs; the rest of the
    // room goes to the one with many.
    assert!(few.iter().chain(&one).all(|subnet| chosen.contains(subnet)));
    assert_eq!(near.iter().filter(|s| chosen.contains(s)).count(), 7);
    // In address order, not text order.
    let mut sorted = chosen.clone();
    sorted.sort_by_key(|subnet| (subnet.network(), subnet.prefix()));
    assert_eq!(chosen, sorted);

    // A flood from one member cannot push out another's routes.
    let flood: Vec<IpNet> = (0..MAX_SYSTEM_ROUTES as u32 * 2).map(net).collect();
    let real = vec![IpNet::parse("192.168.50.0/24").unwrap()];
    let (chosen, truncated) = fair_share(&[flood, real.clone()], MAX_SYSTEM_ROUTES);
    assert!(chosen.contains(&real[0]));
    assert_eq!(chosen.len(), MAX_SYSTEM_ROUTES);
    assert_eq!(truncated, MAX_SYSTEM_ROUTES + 1);

    // A subnet two members route counts once.
    let (chosen, truncated) = fair_share(&[vec![net(1), net(2)], vec![net(1)]], 10);
    assert_eq!(chosen, [net(1), net(2)]);
    assert_eq!(truncated, 0);
    assert_eq!(fair_share(&[], 10), (Vec::new(), 0));
}

#[test]
fn a_subnet_packet_goes_to_the_nearest_advertiser() {
    let member = |address: &str, advertise: &[&str]| {
        let config = serde_json::json!({
            "config_version": 1,
            "network": {"name": "office", "secret": "s3cr3t", "kind": "legacy"},
            "node": {"address": address, "role": "full"},
            "peers": [{"server": "peer.example", "port": 40000}],
            "subnets": {"advertise": advertise},
        });
        serde_json::from_value::<MeshConfig>(config)
            .unwrap()
            .validate()
            .unwrap()
    };
    // 0–1–2 and 0–3: nodes 2 and 3 both advertise 192.168.40.0/24.
    // Node 3 is the nearer one but has the larger ID.
    let mut net = Net::with(vec![
        member("10.144.0.1/24", &[]),
        member("10.144.0.2/24", &[]),
        member("10.144.0.3/24", &["192.168.40.0/24"]),
        member("10.144.0.4/24", &["192.168.40.0/24"]),
    ]);
    net.link(0, 1);
    net.link(1, 2);
    net.link(0, 3);
    net.settle();
    for _ in 0..6 {
        net.tick(Duration::from_secs(1));
    }
    let prefix = IpNet::parse("192.168.40.0/24").unwrap();
    let initial = net.nodes[0].legacy_subnet_paths(&[prefix]).unwrap();
    assert_eq!(initial.len(), 1);
    assert_eq!(initial[0].advertiser, PeerId(103));
    assert_eq!(initial[0].next_hop, PeerId(103));
    assert_eq!(initial[0].connection, 50);
    let legacy = net.nodes[0].legacy.take();
    assert!(net.nodes[0].legacy_subnet_paths(&[prefix]).is_none());
    net.nodes[0].legacy = legacy;
    net.nodes[0].settings.role = Role::Access;
    assert!(net.nodes[0].legacy_subnet_paths(&[prefix]).is_none());
    net.nodes[0].settings.role = Role::Full;
    assert!(net.nodes[0]
        .legacy_subnet_paths(&vec![prefix; routes::MAX_SUBNETS_PER_PEER + 1])
        .is_none());
    let packet = ipv4_packet([10, 144, 0, 1], [192, 168, 40, 9]);
    let now = net.now;
    net.nodes[0].send_ip(&packet, now).unwrap();
    net.settle();
    assert_eq!(net.delivered, [(3, packet.clone())]);
    // With node 3 gone, node 2 takes over.
    unlink(&mut net, 0, 3);
    for _ in 0..6 {
        net.tick(Duration::from_secs(1));
    }
    let replacement = net.nodes[0].legacy_subnet_paths(&[prefix]).unwrap();
    assert_eq!(replacement.len(), 1);
    assert_eq!(replacement[0].advertiser, PeerId(102));
    assert_eq!(replacement[0].next_hop, PeerId(101));
    assert_eq!(replacement[0].connection, 10);
    net.nodes[0].settings.relay = false;
    assert!(net.nodes[0].legacy_subnet_paths(&[prefix]).is_none());
    net.nodes[0].settings.relay = true;
    let rng = SystemRandom::new();
    net.nodes[0].set_paths(
        vec![CustomPath {
            bidirectional: false,
            target: crate::config::PathTarget::Subnet(prefix),
            via: vec![IpAddr::from([10, 144, 0, 2])],
        }],
        &rng,
        net.now,
    );
    assert!(net.nodes[0].legacy_subnet_paths(&[prefix]).is_none());
    net.nodes[0].set_paths(Vec::new(), &rng, net.now);
    net.delivered.clear();
    let now = net.now;
    net.nodes[0].send_ip(&packet, now).unwrap();
    net.settle();
    assert_eq!(net.delivered, [(2, packet)]);
}

#[test]
fn managed_subnet_observation_reports_only_live_admitted_link_facts() {
    let prefix = IpNet::parse("192.168.40.0/24").unwrap();
    let first = settings("10.144.0.1/24", true);
    let mut second = settings("10.144.0.2/24", true);
    second.advertise_subnets = vec![prefix];
    let mut net = Net::with(vec![first, second]);
    net.link(0, 1);
    net.settle();
    for _ in 0..6 {
        net.tick(Duration::from_secs(1));
    }
    let paths = net.nodes[0].managed_subnet_paths(&[prefix]).unwrap();
    assert_eq!(paths.len(), 1);
    assert_eq!(paths[0].path.advertiser, PeerId(101));
    assert_eq!(paths[0].path.next_hop, PeerId(101));
    assert_eq!(paths[0].path.connection, 10);
    assert_eq!(
        paths[0].announced_admitted_key,
        paths[0].next_hop_admitted_key
    );
    let end = paths[0]
        .end_session
        .expect("direct native session is established");
    assert_eq!(end.namespace, Namespace::Direct);
    assert_eq!(end.peer_static, paths[0].announced_admitted_key);
    assert_eq!(
        paths[0].claimed_instance,
        net.nodes[1].own_info().inst_id.to_string()
    );
    unlink(&mut net, 0, 1);
    for _ in 0..6 {
        net.tick(Duration::from_secs(1));
    }
    assert!(net.nodes[0]
        .managed_subnet_paths(&[prefix])
        .unwrap()
        .is_empty());
}

#[test]
fn managed_subnet_observation_distinguishes_relay_session_from_remembered_key() {
    let prefix = IpNet::parse("192.168.40.0/24").unwrap();
    let first = settings("10.144.0.1/24", true);
    let middle = settings("10.144.0.2/24", true);
    let mut last = settings("10.144.0.3/24", true);
    last.advertise_subnets = vec![prefix];
    let mut net = Net::with(vec![first, middle, last]);
    net.link(0, 1);
    net.link(1, 2);
    net.settle();
    for _ in 0..6 {
        net.tick(Duration::from_secs(1));
    }
    without_relay_session(&mut net);
    let before = net.nodes[0].managed_subnet_paths(&[prefix]).unwrap();
    assert_eq!(before.len(), 1);
    assert!(before[0].end_session.is_none());
    let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
    send(&mut net, 0, &packet);
    let after = net.nodes[0].managed_subnet_paths(&[prefix]).unwrap();
    let session = after[0]
        .end_session
        .expect("end-to-end relay session established");
    assert_eq!(session.namespace, Namespace::Relay);
    assert_eq!(session.peer_static, after[0].announced_admitted_key);
    without_relay_session(&mut net);
    assert!(net.nodes[0].managed_subnet_paths(&[prefix]).unwrap()[0]
        .end_session
        .is_none());
}

/// A `to_subnet` path ends at a subnet proxy (spec §17.2.5, size, rule
/// 2): the SYN to a host behind it and the SYN-ACK that host sends back
/// through the proxy both have their MSS lowered, at the points where
/// they enter and leave the network.
fn subnet_path_lowers_the_mss_both_ways(secure: bool) {
    let addresses = [
        "10.144.0.1/24",
        "10.144.0.2/24",
        "10.144.0.3/24",
        "10.144.0.4/24",
    ];
    let mut all: Vec<MeshSettings> = addresses
        .iter()
        .map(|address| settings(address, secure))
        .collect();
    all[2].advertise_subnets = vec![IpNet::parse("192.168.40.0/24").unwrap()];
    let mut net = Net::with(all);
    net.link(0, 1);
    net.link(1, 2);
    net.link(0, 3);
    net.link(3, 2);
    net.settle();
    for _ in 0..6 {
        net.tick(Duration::from_secs(1));
    }
    let rng = SystemRandom::new();
    let path = CustomPath {
        bidirectional: false,
        target: crate::config::PathTarget::Subnet(IpNet::parse("192.168.40.0/24").unwrap()),
        via: vec![IpAddr::from([10, 144, 0, 4])],
    };
    net.nodes[0].set_paths(vec![path], &rng, net.now);
    net.settle();
    warm_up(&mut net);
    let status = net.nodes[0].path_status(net.now);
    assert_eq!(status[0].state, "active", "{status:?}");

    let warm = ipv4_packet([10, 144, 0, 1], [192, 168, 40, 9]);
    send(&mut net, 0, &warm);
    net.delivered.clear();
    let through_3 = net.nodes[3].counters().relayed;
    let syn = tcp_syn([10, 144, 0, 1], [192, 168, 40, 9], 1460, 0x02);
    send(&mut net, 0, &syn);
    assert_eq!(net.delivered.len(), 1);
    assert_eq!(net.delivered[0].0, 2);
    assert_eq!(mss_of(&net.delivered[0].1), waypoint::max_mss(0, false));
    assert_eq!(net.nodes[3].counters().relayed, through_3 + 1);
    // The host behind node 2 answers; node 2 forwards it into the
    // network by default routing, and node 0 lowers it on arrival.
    net.delivered.clear();
    let syn_ack = tcp_syn([192, 168, 40, 9], [10, 144, 0, 1], 1460, 0x12);
    send(&mut net, 2, &syn_ack);
    assert_eq!(net.delivered.len(), 1);
    assert_eq!(net.delivered[0].0, 0);
    assert_eq!(mss_of(&net.delivered[0].1), waypoint::max_mss(0, false));
    // A smaller MSS is left alone.
    net.delivered.clear();
    let small = tcp_syn([192, 168, 40, 9], [10, 144, 0, 1], 1200, 0x12);
    send(&mut net, 2, &small);
    assert_eq!(mss_of(&net.delivered[0].1), 1200);
}

#[test]
fn a_subnet_path_lowers_the_mss_both_ways() {
    subnet_path_lowers_the_mss_both_ways(false);
}

#[test]
fn a_subnet_path_lowers_the_mss_both_ways_in_the_secure_mode() {
    subnet_path_lowers_the_mss_both_ways(true);
}

#[test]
fn system_routes_skip_local_networks_and_follow_the_configured_limit() {
    let advertising = |address: &str, extra: serde_json::Value| {
        let mut config = serde_json::json!({
            "config_version": 1,
            "network": {"name": "office", "secret": "s3cr3t", "kind": "legacy"},
            "node": {"address": address, "role": "full"},
            "peers": [{"server": "peer.example", "port": 40000}],
        });
        for (key, value) in extra.as_object().unwrap() {
            config[key] = value.clone();
        }
        serde_json::from_value::<MeshConfig>(config)
            .unwrap()
            .validate()
            .unwrap()
    };
    let mut net = Net::with(vec![
        advertising(
            "10.144.0.1/24",
            serde_json::json!({"routing": {"system_routes": ["192.168.0.0/16"]}}),
        ),
        advertising(
            "10.144.0.2/24",
            serde_json::json!({"subnets": {"advertise": ["192.168.10.0/24", "172.16.5.0/24"]}}),
        ),
    ]);
    net.link(0, 1);
    net.settle();
    for _ in 0..4 {
        net.tick(Duration::from_secs(1));
    }
    let routes = |net: &Net| -> Vec<String> {
        net.nodes[0]
            .system_routes()
            .iter()
            .map(ToString::to_string)
            .collect()
    };
    // 172.16.5.0/24 is outside routing.system_routes.
    assert_eq!(routes(&net), ["192.168.10.0/24"]);
    assert!(net.nodes[0]
        .route_table()
        .lookup("172.16.5.9".parse().unwrap())
        .is_ok());
    // This machine sits on 192.168.10.0/24 itself.
    net.nodes[0].set_local_networks(&[IpNet::parse("192.168.10.7/24").unwrap()]);
    assert!(routes(&net).is_empty());
    // The user routes it through the mesh anyway; the override outlives
    // a rescan of the interfaces and ends when it is withdrawn.
    net.nodes[0].set_route_overrides(&[IpNet::parse("192.168.10.0/24").unwrap()]);
    assert_eq!(routes(&net), ["192.168.10.0/24"]);
    net.nodes[0].set_local_networks(&[IpNet::parse("192.168.10.7/24").unwrap()]);
    assert_eq!(routes(&net), ["192.168.10.0/24"]);
    // Only the very subnet: a wider override does not cover it.
    net.nodes[0].set_route_overrides(&[IpNet::parse("192.168.0.0/16").unwrap()]);
    assert!(routes(&net).is_empty());
    net.nodes[0].set_route_overrides(&[]);
    assert!(routes(&net).is_empty());
    // A local network is not another mesh program's route.
    assert!(net.nodes[0].foreign_overlaps().is_empty());
    net.nodes[0].set_local_networks(&[]);
    assert_eq!(routes(&net), ["192.168.10.0/24"]);
    // Another mesh program carries 192.168.0.0/16: kept local and
    // reported apart.
    net.nodes[0].set_foreign_routes(&[IpNet::parse("192.168.0.0/16").unwrap()]);
    assert!(routes(&net).is_empty());
    assert_eq!(
        net.nodes[0].foreign_overlaps(),
        [IpNet::parse("192.168.10.0/24").unwrap()]
    );
    net.nodes[0].set_foreign_routes(&[]);
    assert_eq!(routes(&net), ["192.168.10.0/24"]);
    assert!(net.nodes[0].foreign_overlaps().is_empty());
}

#[test]
fn route_sync_is_only_served_to_the_connection_neighbour() {
    // Node 0 is not node 2's neighbour: its request arrives over the
    // connection to node 1 and is dropped without an answer.
    let mut net = three_in_a_row(false);
    let dropped = net.nodes[2].counters().dropped;
    let request = SyncRouteRequest {
        my_peer_id: 100,
        ..SyncRouteRequest::default()
    };
    net.nodes[0].call(102, CallKind::SyncRoute, request.encode(), net.now);
    net.settle();
    assert_eq!(net.nodes[2].counters().dropped, dropped + 1);
    assert!(net.nodes[0]
        .calls
        .values()
        .any(|call| call.peer == 102 && call.kind == CallKind::SyncRoute));
}

#[test]
fn route_sync_answers_count_only_from_the_connection_neighbour() {
    // Node 0 has a route sync call out to node 2, which is not its
    // neighbour; an answer from node 2 arrives over the connection to
    // node 1 and is dropped, the call stays open.
    let mut net = three_in_a_row(false);
    net.nodes[0].call(
        102,
        CallKind::SyncRoute,
        SyncRouteRequest::default().encode(),
        net.now,
    );
    let transaction = *net.nodes[0]
        .calls
        .iter()
        .find(|(_, call)| call.peer == 102 && call.kind == CallKind::SyncRoute)
        .unwrap()
        .0;
    let descriptor = net.nodes[2].descriptor(ROUTE_SERVICE, METHOD_SYNC_ROUTE_INFO);
    let body = RpcResponse {
        result: Ok(SyncRouteResponse::default().encode()),
        runtime_us: 0,
    }
    .encode();
    let dropped = net.nodes[0].counters().dropped;
    let now = net.now;
    net.nodes[2].send_rpc(100, transaction, &descriptor, (false, None), &body, now);
    net.settle();
    assert_eq!(net.nodes[0].counters().dropped, dropped + 1);
    assert!(net.nodes[0].calls.contains_key(&transaction));
}

#[test]
fn a_lost_neighbour_takes_its_route_sync_calls_with_it() {
    let mut net = three_in_a_row(false);
    net.nodes[0].call(
        101,
        CallKind::SyncRoute,
        SyncRouteRequest::default().encode(),
        net.now,
    );
    assert!(net.nodes[0].calls.values().any(|call| call.peer == 101));
    let conns: Vec<ConnId> = net.nodes[0].conns.keys().copied().collect();
    for conn in conns {
        net.nodes[0].disconnected(conn, net.now);
    }
    assert!(!net.nodes[0]
        .calls
        .values()
        .any(|call| call.peer == 101 && call.kind == CallKind::SyncRoute));
}

#[test]
fn every_start_gets_new_ids_and_keeps_the_static_key() {
    let rng = SystemRandom::new();
    let now = Instant::now();
    let key = KeyPair::generate(&rng).unwrap();
    let private = key.private();
    let first = Node::new(
        settings("10.144.0.1/24", true),
        KeyPair::from_private(*private),
        &rng,
        now,
    )
    .unwrap();
    let second = Node::new(settings("10.144.0.1/24", true), key, &rng, now).unwrap();
    let (a, b) = (first.sync.own(), second.sync.own());
    assert_ne!(first.id(), second.id());
    assert_ne!(a.route_id, b.route_id);
    assert_ne!(a.inst_id, b.inst_id);
    assert_eq!(a.noise_pubkey, b.noise_pubkey);
}

#[test]
fn broadcasts_reach_direct_neighbours_only() {
    // Node 1 sits between nodes 0 and 2: its broadcast reaches both;
    // node 0's reaches node 1 and is not relayed to node 2.
    let mut net = three_in_a_row(false);
    let packet = ipv4_packet([10, 144, 0, 2], [10, 144, 0, 255]);
    net.nodes[1].send_ip(&packet, net.now).unwrap();
    net.settle();
    net.delivered.sort();
    assert_eq!(net.delivered, vec![(0, packet.clone()), (2, packet)]);

    net.delivered.clear();
    let relayed = net.nodes[1].counters().relayed;
    let packet = ipv4_packet([10, 144, 0, 1], [224, 0, 0, 251]);
    net.nodes[0].send_ip(&packet, net.now).unwrap();
    net.settle();
    assert_eq!(net.delivered, vec![(1, packet)]);
    assert_eq!(net.nodes[1].counters().relayed, relayed);
}

#[test]
fn a_broadcast_without_neighbours_is_not_sent() {
    let mut net = Net::new(&["10.144.0.1/24"], false);
    let packet = ipv4_packet([10, 144, 0, 1], [255, 255, 255, 255]);
    assert_eq!(net.nodes[0].send_ip(&packet, net.now), Err(Denied::NoRoute));
    net.settle();
    assert!(net.delivered.is_empty());
}

#[test]
fn public_destinations_never_leave() {
    let mut net = three_in_a_row(false);
    let packet = ipv4_packet([10, 144, 0, 1], [8, 8, 8, 8]);
    assert_eq!(
        net.nodes[0].send_ip(&packet, net.now),
        Err(Denied::NotIntranet)
    );
    assert_eq!(net.nodes[0].counters().refused_outgoing, 1);
}

#[test]
fn spoofed_sources_are_refused_on_arrival() {
    let mut net = three_in_a_row(false);
    // Node 1 claims node 3's address as its source.
    let packet = ipv4_packet([10, 144, 0, 3], [10, 144, 0, 1]);
    assert!(net.nodes[1].originate(100, packet_type::DATA, &packet, net.now));
    net.settle();
    assert!(net.delivered.is_empty());
    assert_eq!(net.nodes[0].counters().refused_incoming, 1);
}

#[test]
fn neighbours_in_the_secure_mode_exchange_data() {
    let mut net = Net::new(&["10.144.0.1/24", "10.144.0.2/24"], true);
    net.link(0, 1);
    net.settle();
    for _ in 0..4 {
        net.tick(Duration::from_secs(1));
    }
    let packet = ipv4_packet([10, 144, 0, 2], [10, 144, 0, 1]);
    net.nodes[1].send_ip(&packet, net.now).unwrap();
    net.settle();
    assert_eq!(net.delivered, vec![(0, packet)]);
}

#[test]
fn keep_alive_measures_and_closes_silent_connections() {
    let mut net = three_in_a_row(false);
    assert!(net.nodes[0].latency(101).is_some());
    // Cut the wires: pings go unanswered.
    net.wires.clear();
    for _ in 0..(PING_MISSES * 40) {
        net.tick(Duration::from_secs(1));
        if net.nodes[0].neighbours().is_empty() {
            break;
        }
    }
    assert!(net.nodes[0].neighbours().is_empty());
}

#[test]
fn path_latency_sums_the_edges_and_needs_every_one() {
    let mut net = three_in_a_row(false);
    let node = &mut net.nodes[0];
    // The direct edge is the live round-trip time.
    assert_eq!(node.path_latency(&[101]), Some(0));
    assert_eq!(node.path_latency(&[]), None);
    // The edge 101 to 102 is not in the centre's table yet.
    assert_eq!(node.path_latency(&[101, 102]), None);
    // Known in the reverse direction only: still counted.
    node.peer_map.map.entry(102).or_default().insert(101, 9);
    assert_eq!(node.path_latency(&[101, 102]), Some(9));
    // Both directions: the one along the path wins.
    node.peer_map.map.entry(101).or_default().insert(102, 7);
    assert_eq!(node.path_latency(&[101, 102]), Some(7));
    // A path starting at a node that is not a neighbour has no
    // measured first edge.
    assert_eq!(node.path_latency(&[102]), None);
    // The routes are not touched.
    assert_eq!(node.paths()[&102].next_hop, 101);
}

#[test]
fn the_transport_of_a_neighbour_follows_its_connection() {
    let mut net = three_in_a_row(false);
    // `link(0, 1)` makes connection 10 on node 0 and 11 on node 1;
    // `link(1, 2)` makes 30 on node 1 and 31 on node 2.
    assert_eq!(net.nodes[0].transport(101), None);
    net.nodes[0].set_transport(10, link::Transport::Udp);
    assert_eq!(net.nodes[0].transport(101), Some(link::Transport::Udp));
    net.nodes[1].set_transport(11, link::Transport::Udp);
    net.nodes[1].set_transport(30, link::Transport::Tcp);
    assert_eq!(net.nodes[1].transport(100), Some(link::Transport::Udp));
    assert_eq!(net.nodes[1].transport(102), Some(link::Transport::Tcp));
    // Not a neighbour of node 0.
    assert_eq!(net.nodes[0].transport(102), None);
}

#[test]
fn keep_alive_answers_reach_a_node_that_does_not_relay() {
    let mut first = settings("10.144.0.1/24", false);
    let mut second = settings("10.144.0.2/24", false);
    first.relay = false;
    second.relay = false;
    let mut net = Net::with(vec![first, second]);
    net.link(0, 1);
    net.settle();
    // Far beyond the time silent connections are closed after.
    for _ in 0..90 {
        net.tick(Duration::from_secs(1));
    }
    assert_eq!(net.nodes[0].neighbours(), vec![101]);
    assert_eq!(net.nodes[1].neighbours(), vec![100]);
    // The simulated time stands still while packets move.
    assert_eq!(net.nodes[0].latency(101), Some(Duration::ZERO));
    assert_eq!(net.nodes[1].latency(100), Some(Duration::ZERO));
}

#[test]
fn close_action_names_the_peer_of_an_established_connection() {
    let mut net = Net::new(&["10.144.0.1/24", "10.144.0.2/24"], false);
    net.link(0, 1);
    net.settle();
    net.wires.clear();
    let rng = SystemRandom::new();
    let mut closed = None;
    for _ in 0..(PING_MISSES * 40) {
        net.now += Duration::from_secs(1);
        net.nodes[0].tick(&rng, net.now, (0, 0));
        while let Some(action) = net.nodes[0].poll_action() {
            if let Action::Close { peer, .. } = action {
                closed = Some(peer);
            }
        }
        if closed.is_some() {
            break;
        }
    }
    assert_eq!(closed, Some(Some(101)));
}

#[test]
fn unknown_services_get_an_error() {
    let mut net = three_in_a_row(false);
    let descriptor = net.nodes[0].descriptor("NoSuchRpc", 1);
    let request = RpcRequest {
        request: Vec::new(),
        timeout_ms: 1000,
    }
    .encode();
    assert_eq!(
        net.nodes[1].serve(100, &descriptor, &request, net.now),
        Err(RpcError::InvalidService)
    );
    let descriptor = net.nodes[0].descriptor(ROUTE_SERVICE, 9);
    assert_eq!(
        net.nodes[1].serve(100, &descriptor, &request, net.now),
        Err(RpcError::InvalidMethod)
    );
}

/// A UDP DNS query from `source` to `resolver`, port 53.
fn dns_packet(source: [u8; 4], resolver: [u8; 4], name: &str) -> Vec<u8> {
    let message = crate::dns::message::tests::query(5, name, crate::dns::message::TYPE_A, None);
    let total = 28 + message.len();
    let mut packet = ipv4_packet(source, resolver);
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[20..22].copy_from_slice(&50000u16.to_be_bytes());
    packet[22..24].copy_from_slice(&53u16.to_be_bytes());
    packet[24..26].copy_from_slice(&((8 + message.len()) as u16).to_be_bytes());
    packet.extend_from_slice(&message);
    packet
}

/// The A records of the DNS answer in a UDP packet node `i` delivered.
fn delivered_answer(net: &Net, i: usize) -> Vec<Vec<u8>> {
    let (_, packet) = net
        .delivered
        .iter()
        .rev()
        .find(|(node, _)| *node == i)
        .expect("an answer");
    assert_eq!(&packet[12..16], &[10, 144, 0, 254], "from the resolver");
    let parsed = crate::dns::message::tests::parse_answer(&packet[28..]);
    parsed
        .records
        .into_iter()
        .map(|(_, _, data)| data)
        .collect()
}

#[test]
fn members_names_answer_at_the_resolver_address() {
    let named = |address: &str, hostname: &str, dns: serde_json::Value| {
        let config = serde_json::json!({
            "config_version": 1,
            "network": {"name": "office", "secret": "s3cr3t", "kind": "legacy"},
            "node": {"address": address, "role": "full", "hostname": hostname},
            "peers": [{"server": "peer.example", "port": 40000}],
            "dns": dns,
        });
        let config: MeshConfig = serde_json::from_value(config).unwrap();
        config.validate().unwrap()
    };
    let dns = serde_json::json!({
        "enabled": true,
        "region": "cn",
        "resolver_address": "10.144.0.254",
    });
    let mut net = Net::with(vec![
        named("10.144.0.1/24", "alpha", dns.clone()),
        named("10.144.0.2/24", "beta", dns.clone()),
        named("10.144.0.3/24", "gamma", dns.clone()),
    ]);
    net.link(0, 1);
    net.link(1, 2);
    net.settle();
    for _ in 0..6 {
        net.tick(Duration::from_secs(1));
    }
    let listed: Vec<&str> = net.nodes[0]
        .names()
        .entries()
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    assert_eq!(listed, ["alpha.cn", "beta.cn", "gamma.cn"]);

    // Answered on node 0 itself, never sent into the mesh.
    let sent = net.nodes[0].counters();
    let query = dns_packet([10, 144, 0, 1], [10, 144, 0, 254], "gamma.cn.mesh.internal");
    send(&mut net, 0, &query);
    assert_eq!(delivered_answer(&net, 0), [vec![10, 144, 0, 3]]);
    assert_eq!(net.nodes[0].counters(), sent);
    assert!(net.delivered.iter().all(|(node, _)| *node == 0));

    // A new dns section takes effect without a restart.
    net.nodes[0].set_dns(
        named(
            "10.144.0.1/24",
            "alpha",
            serde_json::json!({
                "enabled": true,
                "region": "cn",
                "names": [{"name": "gamma.cn", "address": "10.144.0.9"}],
                "resolver_address": "10.144.0.254",
            }),
        )
        .dns,
    );
    assert!(net.nodes[0].is_up(10));
    send(&mut net, 0, &query);
    assert_eq!(
        delivered_answer(&net, 0),
        [vec![10, 144, 0, 9], vec![10, 144, 0, 3]]
    );

    // Without a resolver address the packet goes into the mesh as usual
    // and, with no member at that address, is refused.
    net.nodes[0].set_dns(
        named(
            "10.144.0.1/24",
            "alpha",
            serde_json::json!({"enabled": true}),
        )
        .dns,
    );
    assert_eq!(net.nodes[0].send_ip(&query, net.now), Err(Denied::NoRoute));
}

#[test]
fn the_smallest_id_is_the_latency_centre() {
    let mut net = three_in_a_row(false);
    for _ in 0..20 {
        net.tick(Duration::from_secs(1));
    }
    // Node 100 serves the map; node 102 fetched it through node 101.
    assert!(net.nodes[2].peer_map.digest.is_some());
    assert!(net.nodes[2].peer_map.map.contains_key(&101));
}
/// `settings`, listening on TCP and UDP.
fn listening(address: &str, secure: bool) -> MeshSettings {
    let mut settings = settings(address, secure);
    settings.listen = [ListenTransport::Tcp, ListenTransport::Udp]
        .into_iter()
        .map(|transport| crate::config::ListenConfig {
            transport,
            port: 11010,
            address: None,
        })
        .collect();
    settings
}

fn bound() -> Vec<(ListenTransport, SocketAddr)> {
    vec![
        (ListenTransport::Tcp, "0.0.0.0:11010".parse().unwrap()),
        (ListenTransport::Udp, "[::]:11010".parse().unwrap()),
    ]
}

/// Three listening nodes in a row (0-1-2); node 2 has its listeners and
/// an interface address set before anything runs.
fn listening_row(secure: bool) -> Net {
    let mut net = Net::with(vec![
        listening("10.144.0.1/24", secure),
        listening("10.144.0.2/24", secure),
        listening("10.144.0.3/24", secure),
    ]);
    net.nodes[2].set_listeners(&bound());
    net.nodes[2].set_local_networks(&[IpNet::parse("192.168.1.7/24").unwrap()]);
    net.link(0, 1);
    net.link(1, 2);
    net.settle();
    net
}

fn tick_for(net: &mut Net, seconds: u32) {
    for _ in 0..seconds {
        net.tick(Duration::from_secs(1));
    }
}

fn ask(net: &mut Net, node: usize, method: u32, body: Vec<u8>) -> Result<Vec<u8>, RpcError> {
    let descriptor = net.nodes[node].descriptor(direct::SERVICE, method);
    let request = RpcRequest {
        request: body,
        timeout_ms: 5000,
    }
    .encode();
    let now = net.now;
    net.nodes[node].serve(101, &descriptor, &request, now)
}

#[test]
fn only_a_node_that_listens_lets_others_connect_to_it() {
    let net = Net::with(vec![
        listening("10.144.0.1/24", false),
        settings("10.144.0.2/24", false),
    ]);
    assert!(!net.nodes[0].own_info().features.disable_p2p);
    assert!(net.nodes[1].own_info().features.disable_p2p);
    // An access node never listens.
    let config = serde_json::json!({
        "config_version": 1,
        "network": {"name": "office", "secret": "s3cr3t", "kind": "legacy"},
        "node": {"address": "10.144.0.9/24", "role": "access"},
        "peers": [{"server": "peer.example", "port": 40000}],
    });
    let config: MeshConfig = serde_json::from_value(config).unwrap();
    let access = Net::with(vec![config.validate().unwrap()]);
    assert!(access.nodes[0].own_info().features.disable_p2p);
}

#[test]
fn get_ip_list_names_the_bound_listeners_and_the_interfaces_outside_the_mesh() {
    let mut net = Net::with(vec![listening("10.144.0.1/24", false)]);
    // Nothing is announced before the driver bound the listeners.
    let empty = ask(&mut net, 0, direct::METHOD_GET_IP_LIST, Vec::new()).unwrap();
    assert_eq!(IpList::decode(&empty), Ok(IpList::default()));
    net.nodes[0].set_listeners(&[
        (ListenTransport::Tcp, "0.0.0.0:41234".parse().unwrap()),
        (ListenTransport::Udp, "192.168.1.5:41234".parse().unwrap()),
    ]);
    net.nodes[0].set_local_networks(
        &[
            // Interfaces: a LAN address twice, a public one, the mesh's
            // own subnet, link-local ones and an IPv6 address.
            "192.168.1.5/24",
            "192.168.1.5/24",
            "203.0.113.7/24",
            "10.144.0.1/24",
            "169.254.3.3/16",
            "fe80::1/64",
            "fd00::5/64",
        ]
        .map(|text| IpNet::parse(text).unwrap()),
    );
    let list =
        IpList::decode(&ask(&mut net, 0, direct::METHOD_GET_IP_LIST, Vec::new()).unwrap()).unwrap();
    assert_eq!(
        list.listeners,
        vec!["tcp://0.0.0.0:41234", "udp://192.168.1.5:41234"]
    );
    assert_eq!(
        list.interface_ipv4,
        vec![
            "192.168.1.5".parse::<std::net::Ipv4Addr>().unwrap(),
            "203.0.113.7".parse().unwrap(),
        ]
    );
    assert_eq!(
        list.interface_ipv6,
        vec!["fd00::5".parse::<std::net::Ipv6Addr>().unwrap()]
    );
    // The public addresses wait for STUN.
    assert_eq!((list.public_ipv4, list.public_ipv6), (None, None));
}

#[test]
fn an_access_node_answers_get_ip_list_with_nothing() {
    let config = serde_json::json!({
        "config_version": 1,
        "network": {"name": "office", "secret": "s3cr3t", "kind": "legacy"},
        "node": {"address": "10.144.0.9/24", "role": "access"},
        "peers": [{"server": "peer.example", "port": 40000}],
    });
    let config: MeshConfig = serde_json::from_value(config).unwrap();
    let mut net = Net::with(vec![config.validate().unwrap()]);
    // Even if a caller handed it listeners, an access node announces none.
    net.nodes[0].set_listeners(&bound());
    net.nodes[0].set_local_networks(&[IpNet::parse("192.168.1.5/24").unwrap()]);
    let answer = ask(&mut net, 0, direct::METHOD_GET_IP_LIST, Vec::new()).unwrap();
    assert!(answer.is_empty());
    // And it has no listener to punch from.
    let request = direct::HolePunchRequest {
        connector: "198.51.100.7:40000".parse().unwrap(),
        listener_port: 11010,
    };
    assert_eq!(
        ask(
            &mut net,
            0,
            direct::METHOD_SEND_UDP_HOLE_PUNCH_PACKET,
            request.encode()
        ),
        Err(RpcError::Execution)
    );
}

#[test]
fn a_hole_punch_packet_is_sent_only_for_a_real_listener_and_a_real_address() {
    let mut net = Net::with(vec![listening("10.144.0.1/24", false)]);
    net.nodes[0].set_listeners(&bound());
    let call = |net: &mut Net, connector: &str, port: u32| {
        let request = direct::HolePunchRequest {
            connector: connector.parse().unwrap(),
            listener_port: port,
        };
        ask(
            net,
            0,
            direct::METHOD_SEND_UDP_HOLE_PUNCH_PACKET,
            request.encode(),
        )
    };
    // Not a UDP listener of this node: the TCP port is not one, nor is
    // an unused port or one past 16 bits.
    assert_eq!(
        call(&mut net, "198.51.100.7:40000", 80),
        Err(RpcError::Execution)
    );
    assert_eq!(
        call(&mut net, "198.51.100.7:40000", 70_000),
        Err(RpcError::Execution)
    );
    // Addresses no packet is sent to.
    for refused in [
        "127.0.0.1:40000",
        "0.0.0.0:40000",
        "224.0.0.1:40000",
        "255.255.255.255:40000",
        "[::1]:40000",
        "198.51.100.7:0",
    ] {
        assert_eq!(
            call(&mut net, refused, 11010),
            Err(RpcError::Execution),
            "{refused}"
        );
    }
    // A request that does not decode.
    assert_eq!(
        ask(
            &mut net,
            0,
            direct::METHOD_SEND_UDP_HOLE_PUNCH_PACKET,
            vec![0x10, 7]
        ),
        Err(RpcError::Decode)
    );
    net.settle();
    assert!(net.punches.is_empty());
    // The real thing: one packet, from the listener on that port.
    assert_eq!(call(&mut net, "198.51.100.7:40000", 11010), Ok(Vec::new()));
    net.settle();
    assert_eq!(
        net.punches,
        vec![(0, 11010, "198.51.100.7:40000".parse().unwrap())]
    );
    // One caller may ask twice a second, not three times.
    assert_eq!(call(&mut net, "198.51.100.8:40000", 11010), Ok(Vec::new()));
    assert_eq!(
        call(&mut net, "198.51.100.9:40000", 11010),
        Err(RpcError::Execution)
    );
    net.settle();
    assert_eq!(net.punches.len(), 2);
    // The next second it may again.
    net.now += Duration::from_secs(1);
    assert_eq!(call(&mut net, "198.51.100.9:40000", 11010), Ok(Vec::new()));
    // An unknown method of the service is an error of its own.
    assert_eq!(
        ask(&mut net, 0, 3, Vec::new()),
        Err(RpcError::InvalidMethod)
    );
}

fn ask_punch(net: &mut Net, node: usize, method: u32, body: Vec<u8>) -> Result<Vec<u8>, RpcError> {
    let descriptor = net.nodes[node].descriptor(direct::PUNCH_SERVICE, method);
    let request = RpcRequest {
        request: body,
        timeout_ms: 5000,
    }
    .encode();
    let now = net.now;
    net.nodes[node].serve(101, &descriptor, &request, now)
}

/// A listening node with `node.p2p` set as given.
fn listening_p2p(address: &str, p2p: bool) -> MeshSettings {
    let mut settings = listening(address, false);
    settings.p2p = p2p;
    settings
}

#[test]
fn with_p2p_off_a_listening_node_announces_disable_p2p() {
    let net = Net::with(vec![
        listening_p2p("10.144.0.1/24", true),
        listening_p2p("10.144.0.2/24", false),
    ]);
    assert!(!net.nodes[0].own_info().features.disable_p2p);
    assert!(net.nodes[1].own_info().features.disable_p2p);
}

#[test]
fn with_p2p_off_the_direct_and_punch_services_are_not_offered() {
    let mut net = Net::with(vec![listening_p2p("10.144.0.1/24", false)]);
    net.nodes[0].set_listeners(&bound());
    net.nodes[0].set_local_networks(&[IpNet::parse("192.168.1.7/24").unwrap()]);
    let hole = direct::HolePunchRequest {
        connector: "198.51.100.7:40000".parse().unwrap(),
        listener_port: 11010,
    };
    for (method, body) in [
        (direct::METHOD_GET_IP_LIST, Vec::new()),
        (direct::METHOD_SEND_UDP_HOLE_PUNCH_PACKET, hole.encode()),
    ] {
        assert_eq!(
            ask(&mut net, 0, method, body),
            Err(RpcError::InvalidMethod),
            "method {method}"
        );
    }
    for method in [
        direct::METHOD_SELECT_PUNCH_LISTENER,
        direct::METHOD_SEND_PUNCH_PACKET_CONE,
    ] {
        assert_eq!(
            ask_punch(&mut net, 0, method, Vec::new()),
            Err(RpcError::InvalidMethod),
            "method {method}"
        );
    }
    // Nothing was sent as a result.
    net.settle();
    assert!(net.punches.is_empty() && net.cones.is_empty());
    // The same node with the switch on answers the first call.
    let mut on = Net::with(vec![listening_p2p("10.144.0.1/24", true)]);
    on.nodes[0].set_listeners(&bound());
    assert!(ask(&mut on, 0, direct::METHOD_GET_IP_LIST, Vec::new()).is_ok());
}

#[test]
fn with_p2p_off_no_nat_is_measured_and_no_punch_socket_opens() {
    for (p2p, measures) in [(true, true), (false, false)] {
        let mut settings = settings("10.144.0.2/24", false);
        settings.stun = vec!["192.0.2.1:3478".into()];
        settings.p2p = p2p;
        let mut net = Net::with(vec![settings]);
        net.nodes[0].set_local_networks(&[IpNet::parse("192.168.1.7/24").unwrap()]);
        for _ in 0..3 {
            net.tick(Duration::from_secs(1));
        }
        assert_eq!(
            !net.opens.is_empty() || !net.probes.is_empty(),
            measures,
            "p2p {p2p}"
        );
        assert!(net.nodes[0].own_info().features.disable_p2p);
    }
}

#[test]
fn with_p2p_off_a_member_is_not_tried_and_shows_the_local_reason() {
    // 0 and 1 are legacy full nodes (they try every member); 2 has the
    // switch off. 0 and 2 are not neighbours: 1 relays between them.
    let mut net = Net::with(vec![
        listening_p2p("10.144.0.1/24", true),
        listening_p2p("10.144.0.2/24", true),
        listening_p2p("10.144.0.3/24", false),
    ]);
    for node in &mut net.nodes {
        node.set_listeners(&bound());
        node.set_local_networks(&[IpNet::parse("192.168.1.7/24").unwrap()]);
    }
    net.link(0, 1);
    net.link(1, 2);
    net.settle();
    for _ in 0..10 {
        net.tick(Duration::from_secs(1));
    }
    let shown = |net: &Net, node: usize, peer: u32| {
        let status = net.nodes[node].direct_status(peer).unwrap();
        (status.state, status.reason)
    };
    // 2 tries nobody and names its own setting; its configured link
    // stays up.
    assert_eq!(
        shown(&net, 2, 100),
        (
            direct::State::Disabled,
            Some(direct::Reason::LocalDisableP2p)
        )
    );
    assert_eq!(shown(&net, 2, 101), (direct::State::Connected, None));
    assert!(net.dials.iter().all(|(node, ..)| *node != 2));
    // 0 sees that 2 asks not to be connected to and does not try it.
    assert_eq!(
        shown(&net, 0, 102),
        (
            direct::State::Disabled,
            Some(direct::Reason::PeerDisableP2p)
        )
    );
    assert!(net.dials.iter().all(|(_, peer, ..)| *peer != 102));
}

#[test]
fn the_punch_service_serves_methods_one_and_two_only() {
    let mut net = Net::with(vec![listening("10.144.0.1/24", false)]);
    net.nodes[0].set_listeners(&bound());
    // Methods 3-5 (symmetric punching) and anything else are not served.
    for method in [0, 3, 4, 5, 6] {
        assert_eq!(
            ask_punch(&mut net, 0, method, Vec::new()),
            Err(RpcError::InvalidMethod),
            "method {method}"
        );
    }
    // No mapped address is known yet: there is no socket to name.
    assert_eq!(
        ask_punch(
            &mut net,
            0,
            direct::METHOD_SELECT_PUNCH_LISTENER,
            direct::SelectRequest::default().encode()
        ),
        Err(RpcError::Execution)
    );
    // A socket that is not one of this node's: nothing is sent.
    let cone = direct::ConeRequest {
        listener_mapped: "203.0.113.7:40001".parse().unwrap(),
        dest: "198.51.100.9:5000".parse().unwrap(),
        transaction_id: 1,
        schedule: direct::CONE_ASK,
    };
    assert_eq!(
        ask_punch(
            &mut net,
            0,
            direct::METHOD_SEND_PUNCH_PACKET_CONE,
            cone.encode()
        ),
        Err(RpcError::Execution)
    );
    // A body that does not decode.
    assert_eq!(
        ask_punch(
            &mut net,
            0,
            direct::METHOD_SEND_PUNCH_PACKET_CONE,
            vec![0x10, 7]
        ),
        Err(RpcError::Decode)
    );
}

#[test]
fn a_node_that_does_not_know_its_nat_does_not_invite_connections() {
    // A node without a listener, whose NAT has not been measured, cannot
    // be punched towards: it announces `disable_p2p` and no NAT type.
    let net = Net::with(vec![settings("10.144.0.2/24", false)]);
    let info = net.nodes[0].own_info();
    assert!(info.features.disable_p2p);
    assert_eq!(info.udp_nat, 0);
}

#[test]
fn a_legacy_full_node_connects_to_every_member_and_waits_longer_after_each_failure() {
    let mut net = listening_row(false);
    tick_for(&mut net, 12);
    // Node 0 asked node 2 (through node 1) and has its candidates.
    let dials: Vec<_> = net.dials.iter().filter(|dial| dial.0 == 0).collect();
    assert_eq!(dials.len(), 1);
    let (_, peer, attempt, targets) = dials[0].clone();
    assert_eq!(peer, 102);
    let at = |transport| direct::Target {
        transport,
        address: "192.168.1.7:11010".parse().unwrap(),
    };
    assert_eq!(
        targets,
        vec![at(ListenTransport::Tcp), at(ListenTransport::Udp)]
    );
    let status = net.nodes[0].direct_status(102).unwrap();
    assert_eq!(status.state, direct::State::Trying);
    // Its neighbour is shown as connected.
    assert_eq!(
        net.nodes[0].direct_status(101).unwrap().state,
        direct::State::Connected
    );
    // Node 0 announces no listener, so node 2 finds nothing to try.
    let status = net.nodes[2].direct_status(100).unwrap();
    assert_eq!(
        (status.state, status.reason),
        (direct::State::Backoff, Some(direct::Reason::NoCandidates))
    );
    // Every candidate failed: the member waits at least 24 s.
    let rng = SystemRandom::new();
    let now = net.now;
    net.nodes[0].direct_finished(102, attempt, false, &rng, now);
    let status = net.nodes[0].direct_status(102).unwrap();
    assert_eq!(
        (status.state, status.reason, status.failures),
        (
            direct::State::Backoff,
            Some(direct::Reason::AllCandidatesFailed),
            1
        )
    );
    tick_for(&mut net, 20);
    assert_eq!(net.dials.iter().filter(|dial| dial.0 == 0).count(), 1);
    // And at most 36 s; the second wait is twice as long.
    tick_for(&mut net, 20);
    let again: Vec<_> = net.dials.iter().filter(|dial| dial.0 == 0).collect();
    assert_eq!(again.len(), 2);
    let attempt = again[1].2;
    let now = net.now;
    net.nodes[0].direct_finished(102, attempt, false, &rng, now);
    assert_eq!(net.nodes[0].direct_status(102).unwrap().failures, 2);
    tick_for(&mut net, 40);
    assert_eq!(net.dials.iter().filter(|dial| dial.0 == 0).count(), 2);
}

#[test]
fn a_member_that_became_a_neighbour_is_connected_and_its_attempt_is_cancelled() {
    let mut net = listening_row(false);
    tick_for(&mut net, 12);
    assert_eq!(
        net.nodes[0].direct_status(102).unwrap().state,
        direct::State::Trying
    );
    // The link comes up some other way (node 2 dials node 0).
    net.link(2, 0);
    net.settle();
    tick_for(&mut net, 2);
    let status = net.nodes[0].direct_status(102).unwrap();
    assert_eq!(
        (status.state, status.reason, status.failures),
        (direct::State::Connected, None, 0)
    );
    assert_eq!(net.nodes[0].direct.trying(), 0);
}

#[test]
fn a_managed_node_connects_only_to_members_it_exchanges_packets_with() {
    let mut net = listening_row(true);
    tick_for(&mut net, 15);
    assert!(net.dials.is_empty());
    let status = net.nodes[0].direct_status(102).unwrap();
    assert_eq!(
        (status.state, status.reason),
        (
            direct::State::NotAttempted,
            Some(direct::Reason::OnDemandIdle)
        )
    );
    // A packet to node 2 makes it worth a direct connection.
    send(&mut net, 0, &ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]));
    tick_for(&mut net, 5);
    let dials: Vec<_> = net.dials.iter().filter(|dial| dial.0 == 0).collect();
    assert_eq!(dials.len(), 1);
    assert_eq!(dials[0].1, 102);
    assert_eq!(
        net.nodes[0].direct_status(102).unwrap().state,
        direct::State::Trying
    );
    // Node 1 is a neighbour and never needs one.
    assert_eq!(
        net.nodes[0].direct_status(101).unwrap().state,
        direct::State::Connected
    );
}
