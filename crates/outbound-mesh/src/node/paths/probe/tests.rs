use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use ring::rand::SystemRandom;

use super::{ProbeDestination, ProbeHopKind};
use crate::config::{
    Cipher, CustomPath, MeshSettings, NetworkKind, PathTarget, Role, RoutePolicy, SecurityMode,
};
use crate::net::IpNet;
use crate::node::{Identity, Node};
use crate::paths::{Answer, Route as PathRoute};
use crate::route::messages::{ConnGraph, RoutePeerInfo, SyncRouteRequest};
use crate::routes::{Denied, PeerId};
use crate::secure::noise::KeyPair;

#[cfg(feature = "runtime")]
use {
    crate::driver::PathQuery,
    crate::node::Action,
    crate::ResolvedProbe,
    crate::waypoint::{self, Body, Capabilities, Echo, EchoStatus, Payload},
    crate::wire::{flags, packet_type, NodeHeader, HEADER_LEN},
    tokio::sync::oneshot,
};

fn fixture() -> (Node, Instant) {
    // Member 3 can be reached through 2 or 4. The path to 6 continues
    // beyond 5, the final visible hop for the cross-region fixture.
    let edges = [
        (1, 2),
        (1, 4),
        (2, 3),
        (3, 4),
        (2, 5),
        (5, 6),
        (4, 7),
        (5, 7),
    ];
    fixture_with_edges(&edges)
}

fn fixture_with_edges(edges: &[(usize, usize)]) -> (Node, Instant) {
    let settings = MeshSettings {
        network_name: "sample".to_owned(),
        network_secret: Default::default(),
        kind: NetworkKind::Legacy,
        security: SecurityMode::Default,
        cipher: Cipher::Aes128Gcm,
        address: IpNet::parse("192.0.2.1/24").unwrap(),
        address_v6: IpNet::parse("2001:db8::1/64"),
        auto_address: None,
        role: Role::Full,
        hostname: Some("sample-source".to_owned()),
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
        route_policy: RoutePolicy::Hops,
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
    };
    let rng = SystemRandom::new();
    let now = Instant::now();
    let mut identity = Identity::generate(&rng).unwrap();
    identity.peer_id = 1;
    let key = KeyPair::generate(&rng).unwrap();
    let mut node = Node::with_identity(settings, identity, key, &rng, now).unwrap();
    for peer in [2, 4] {
        node.sync.neighbour_up(peer, &rng, now).unwrap();
        node.accept(u64::from(peer), now);
        node.conns.get_mut(&u64::from(peer)).unwrap().peer = Some(peer);
    }
    let result = node.sync.on_request(
        2,
        SyncRouteRequest {
            my_peer_id: 2,
            peer_infos: (2..=7)
                .map(|peer| RoutePeerInfo {
                    peer_id: peer,
                    cost: 1,
                    ipv4: Some(ipv4_address(peer)),
                    version: 1,
                    ..RoutePeerInfo::default()
                })
                .collect(),
            conn_graph: Some(ConnGraph {
                peers: (1..=7).map(|peer| (peer, 1)).collect(),
                edges: edges
                    .iter()
                    .flat_map(|&(a, b)| [(a - 1, b - 1), (b - 1, a - 1)])
                    .collect(),
            }),
            ..SyncRouteRequest::default()
        },
        now,
    );
    assert_eq!(result.error, None);
    (node, now)
}

fn ipv4_address(peer: u32) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, u8::try_from(peer).unwrap())
}

fn address(peer: u32, ipv6: bool) -> IpAddr {
    if ipv6 {
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::try_from(peer).unwrap()).into()
    } else {
        ipv4_address(peer).into()
    }
}

fn admit_probe_routes(node: &mut Node, peers: &[(u32, &[IpNet])]) {
    node.routes.allow_documentation_routes();
    for &(id, subnets) in peers {
        let addresses = [address(id, true), address(id, false)];
        let update = node.routes.set_peer(PeerId(id), &addresses, subnets);
        assert_eq!(update.addresses, addresses);
        assert_eq!(update.subnets.as_slice(), subnets);
    }
}

#[test]
fn visible_path_uses_selected_member_and_advertiser_in_each_family() {
    let (node, _) = fixture();
    let relay = ProbeHopKind::Relay {
        prefix_matches: true,
    };
    let cases = [
        (
            2,
            ProbeDestination::Member,
            PathRoute::Default,
            1,
            &[(2, ProbeHopKind::Destination)][..],
        ),
        (
            3,
            ProbeDestination::Member,
            PathRoute::Default,
            2,
            &[(2, relay), (3, ProbeHopKind::Destination)],
        ),
        (
            3,
            ProbeDestination::Member,
            PathRoute::Encapsulate(vec![4]),
            2,
            &[(4, ProbeHopKind::Waypoint), (3, ProbeHopKind::Destination)],
        ),
        (
            5,
            ProbeDestination::Advertised,
            PathRoute::Default,
            3,
            &[(2, relay), (5, ProbeHopKind::Gateway)],
        ),
    ];
    for ipv6 in [false, true] {
        assert_eq!(node.paths()[&6].path, [2, 5, 6]);
        for (peer, destination, route, terminal, expected) in &cases {
            let path = node
                .probe_route(*peer, *destination, route, |id| Some(address(id, ipv6)))
                .unwrap()
                .path;
            let hops: Vec<_> = path
                .hops
                .iter()
                .map(|hop| (hop.address, hop.kind))
                .collect();
            let expected: Vec<_> = expected
                .iter()
                .map(|&(id, kind)| (Some(address(id, ipv6)), kind))
                .collect();
            assert_eq!(hops, expected);
            assert_eq!(path.destination_hop, *terminal);
        }
    }
}

#[test]
fn advertised_target_preserves_its_waypoint_and_missing_address_slot() {
    let (mut node, _) = fixture();
    let measured = Duration::from_millis(17);
    node.conns.get_mut(&4).unwrap().rtt = Some(measured);
    let path = node
        .probe_route(
            3,
            ProbeDestination::Advertised,
            &PathRoute::Encapsulate(vec![4]),
            |id| (id == 3).then(|| address(id, true)),
        )
        .unwrap()
        .path;
    assert_eq!(path.destination_hop, 3);
    assert_eq!(path.hops[0].kind, ProbeHopKind::Waypoint);
    assert_eq!(path.hops[0].address, None);
    assert_eq!(path.hops[0].measured_rtt, Some(measured));
    assert_eq!(path.hops[1].kind, ProbeHopKind::Gateway);
    assert_eq!(path.hops[1].address, Some(address(3, true)));
    assert_eq!(path.hops[1].measured_rtt, None);
}

#[test]
fn oversized_packet_uses_the_default_route_for_this_query() {
    let (node, now) = fixture();
    let measure = |len| {
        let route = node.probe_outbound_route(3, PathRoute::Encapsulate(vec![4]), len, now);
        node.probe_route(3, ProbeDestination::Member, &route, |id| {
            Some(address(id, false))
        })
        .unwrap()
        .path
    };
    // The complete outer length is 1424, then 1425.
    assert_eq!(measure(1324).hops[0].kind, ProbeHopKind::Waypoint);
    assert_eq!(measure(1325).hops[0].address, Some(address(2, false)));
    assert_eq!(measure(1324).hops[0].kind, ProbeHopKind::Waypoint);
}

#[test]
fn relay_measurement_requires_the_same_forwarding_prefix() {
    let (node, _) = fixture();
    let path = node
        .probe_route(6, ProbeDestination::Member, &PathRoute::FirstHop(4), |id| {
            Some(address(id, false))
        })
        .unwrap()
        .path;
    assert_eq!(path.destination_hop, 4);
    assert_eq!(path.hops[0].address, Some(address(4, false)));
    assert_eq!(path.hops[2].address, Some(address(5, false)));
    assert_eq!(
        path.hops[2].kind,
        ProbeHopKind::Relay {
            prefix_matches: false
        }
    );
}

#[test]
fn probe_selects_the_member_and_nearest_advertiser_for_ipv4_and_mapped_targets() {
    let (mut node, now) = fixture();
    let subnet = [IpNet::parse("198.51.100.0/24").unwrap()];
    // Both 3 and 4 advertise the subnet. Node 4 is one hop closer.
    admit_probe_routes(&mut node, &[(2, &[]), (3, &subnet), (4, &subnet)]);
    let cases = [
        (
            ipv4_address(2),
            2,
            ProbeDestination::Member,
            1,
            ProbeHopKind::Destination,
        ),
        (
            Ipv4Addr::new(198, 51, 100, 2),
            4,
            ProbeDestination::Advertised,
            2,
            ProbeHopKind::Gateway,
        ),
    ];
    for (destination, peer, kind, terminal, hop_kind) in cases {
        for query in [destination.into(), destination.to_ipv6_mapped().into()] {
            let path = node.probe_path(query, 60, now).unwrap();
            assert_eq!(path.destination_kind, kind, "{query}");
            assert_eq!(path.destination_hop, terminal, "{query}");
            assert_eq!(path.hops.len(), 1, "{query}");
            assert_eq!(path.hops[0].kind, hop_kind, "{query}");
            assert_eq!(path.hops[0].address, Some(address(peer, false)), "{query}");
        }
    }
}

#[test]
fn probe_reports_the_local_address_when_a_forced_first_hop_returns_to_it() {
    let (mut node, now) = fixture_with_edges(&[(1, 2), (1, 4)]);
    admit_probe_routes(&mut node, &[(2, &[]), (4, &[])]);
    let rng = SystemRandom::new();
    let destination = ipv4_address(2);
    node.set_paths(
        vec![CustomPath {
            target: PathTarget::Peer(destination.into()),
            via: vec![address(4, false)],
            bidirectional: false,
        }],
        &rng,
        now,
    );
    node.paths.answered(4, Answer::InvalidService, now);
    node.path_round(&rng, now);

    for query in [destination.into(), destination.to_ipv6_mapped().into()] {
        let path = node.probe_path(query, 60, now).unwrap();
        assert_eq!(path.destination_kind, ProbeDestination::Member);
        assert_eq!(path.destination_hop, 3);
        let hops: Vec<_> = path
            .hops
            .iter()
            .map(|hop| (hop.address, hop.kind))
            .collect();
        assert_eq!(
            hops,
            [
                (
                    Some(address(4, false)),
                    ProbeHopKind::Relay {
                        prefix_matches: true,
                    },
                ),
                (
                    Some(address(1, false)),
                    ProbeHopKind::Relay {
                        prefix_matches: false,
                    },
                ),
                (Some(address(2, false)), ProbeHopKind::Destination),
            ]
        );
    }
}

#[test]
fn a_remote_region_ends_the_visible_path_at_its_entry_border() {
    let relay = |prefix_matches| ProbeHopKind::Relay { prefix_matches };
    // Peer 6 carries the other region's summary prefixes; the real hosts
    // behind it never appear. Local relays before it shift the hop number.
    let region = [
        IpNet::parse("198.51.100.0/24").unwrap(),
        IpNet::parse("2001:db8:1::/64").unwrap(),
    ];
    let (mut node, now) = fixture();
    admit_probe_routes(&mut node, &[(2, &[]), (5, &[]), (6, &region)]);
    for (destination, ipv6) in [("198.51.100.20", false), ("2001:db8:1::20", true)] {
        let destination: IpAddr = destination.parse().unwrap();
        let path = node.probe_path(destination, 60, now).unwrap();
        assert_eq!(path.destination_kind, ProbeDestination::Advertised);
        let hops: Vec<_> = path
            .hops
            .iter()
            .map(|hop| (hop.address, hop.kind))
            .collect();
        assert_eq!(
            hops,
            [
                (Some(address(2, ipv6)), relay(true)),
                (Some(address(5, ipv6)), relay(true)),
                (Some(address(6, ipv6)), ProbeHopKind::Gateway),
            ]
        );
        // L = 3 local hops; N = L is the border and N = L + 1 the host.
        assert_eq!(path.destination_hop, hops.len() + 1);
    }

    let (mut node, now) = fixture();
    admit_probe_routes(&mut node, &[(2, &[]), (5, &region)]);
    for (destination, ipv6) in [("198.51.100.20", false), ("2001:db8:1::20", true)] {
        let path = node
            .probe_path(destination.parse().unwrap(), 60, now)
            .unwrap();
        assert_eq!(path.hops.len(), 2);
        assert_eq!(path.hops[1].address, Some(address(5, ipv6)));
        assert_eq!(path.hops[1].kind, ProbeHopKind::Gateway);
        // Without the extra local relay the remote host is one hop sooner.
        assert_eq!(path.destination_hop, 3);
    }
}

#[test]
fn out_of_scope_destinations_have_no_probe_path() {
    let (node, now) = fixture();
    for ipv6 in [false, true] {
        let destination = address(3, ipv6);
        assert_eq!(node.routes.lookup(destination), Err(Denied::NotIntranet));
        assert!(node.probe_path(destination, 60, now).is_none());
    }
}

#[cfg(feature = "runtime")]
fn outgoing_probe(node: &mut Node) -> u64 {
    while let Some(Action::Send { conn, packet }) = node.poll_action() {
        let header = NodeHeader::decode(&packet).unwrap();
        if header.packet_type != packet_type::WAYPOINT {
            continue;
        }
        assert_eq!(conn, 4);
        assert_eq!(header.to, 4);
        assert!(header.has(flags::ENCRYPTED));
        let mut payload = packet[HEADER_LEN..].to_vec();
        node.legacy.as_ref().unwrap().open(&mut payload).unwrap();
        let Some(Payload::Transit(transit)) = waypoint::decode(&payload) else {
            continue;
        };
        assert_eq!(transit.origin, 1);
        assert_eq!(transit.destination, 6);
        assert_eq!(transit.remaining, [5]);
        let Body::Probe(token) = transit.body else {
            panic!("expected a type-40 Probe body");
        };
        return token;
    }
    panic!("expected a type-40 Probe");
}

#[cfg(feature = "runtime")]
fn inject_echo(node: &mut Node, echo: &Echo, bidirectional: bool, now: Instant) {
    let mut payload = waypoint::encode_echo(echo);
    if bidirectional {
        payload[3] |= super::super::BIDIRECTIONAL_ECHO;
    }
    let mut header = NodeHeader::new(
        echo.waypoint,
        1,
        packet_type::WAYPOINT,
        payload.len() as u32,
    );
    header.flags |= flags::ENCRYPTED;
    let mut packet = header.encode().to_vec();
    node.legacy.as_ref().unwrap().seal(&mut payload).unwrap();
    packet.extend_from_slice(&payload);
    node.receive_up(4, 4, &packet, &SystemRandom::new(), now);
}

/// Activates a strict custom path 1 -> 4 -> 5 -> `destination` (peer 6).
/// Returns the Echo template of the destination for later injections.
#[cfg(feature = "runtime")]
fn activate_two_waypoint_path(node: &mut Node, destination: IpAddr, now: Instant) -> Echo {
    let rng = SystemRandom::new();
    admit_probe_routes(node, &[(4, &[]), (5, &[]), (6, &[])]);
    node.set_paths(
        vec![CustomPath {
            target: PathTarget::Peer(destination),
            via: vec![address(4, false), address(5, false)],
            bidirectional: false,
        }],
        &rng,
        now,
    );
    for id in [4, 5] {
        node.paths
            .answered(id, Answer::Capabilities(Capabilities::local(true)), now);
    }
    node.path_round(&rng, now);
    let mut echo = Echo {
        origin: 1,
        destination: 6,
        waypoint: 4,
        token: outgoing_probe(node),
        status: EchoStatus::Forwarded,
    };
    inject_echo(node, &echo, false, now);
    echo.waypoint = 5;
    inject_echo(node, &echo, false, now);
    echo
}

#[cfg(feature = "runtime")]
#[test]
fn dedicated_sample_uses_the_effective_sequence_and_matching_one_way_echo() {
    let (mut node, now) = fixture();
    let destination = address(6, false);
    let mut echo = activate_two_waypoint_path(&mut node, destination, now);

    let packet_len = 1320; // Complete encapsulation is 1424 bytes for two waypoints.
    let expected = node
        .resolved_probe_path(destination, packet_len, now)
        .unwrap();
    assert_eq!(expected.peer, 6);
    assert_eq!(expected.forwarding, [4, 7, 5, 6]);
    assert_eq!(expected.path.hops[1].address, None);
    assert_eq!(expected.path.hops[2].address, Some(address(5, false)));
    assert_eq!(expected.path.hops[2].kind, ProbeHopKind::Waypoint);
    let sample = |node: &mut Node, len, route| {
        let (reply, result) = oneshot::channel();
        node.sample_waypoint(
            PathQuery {
                destination,
                packet_len: len,
                reply,
                sample: Some((route, 3, now + Duration::from_secs(3))),
                echo: None,
            },
            now,
        );
        result
    };
    assert_eq!(
        sample(&mut node, packet_len + 1, expected.clone()).try_recv(),
        Err(oneshot::error::TryRecvError::Closed)
    );
    let mut stale = expected.clone();
    stale.forwarding[1] = 3;
    assert_eq!(
        sample(&mut node, packet_len, stale).try_recv(),
        Err(oneshot::error::TryRecvError::Closed)
    );
    assert!(node.poll_action().is_none());
    let measured = Duration::from_millis(17);
    node.conns.get_mut(&4).unwrap().rtt = Some(measured);
    let sent = node
        .resolved_probe_path(destination, packet_len, now)
        .unwrap();
    assert_eq!(expected.path.hops[0].measured_rtt, None);
    assert_eq!(sent.path.hops[0].measured_rtt, Some(measured));
    let mut result = sample(&mut node, packet_len, expected);
    let sample_token = outgoing_probe(&mut node);
    assert_ne!(sample_token, echo.token);
    inject_echo(&mut node, &echo, false, now);
    echo.token = sample_token;
    inject_echo(&mut node, &echo, true, now);
    echo.waypoint = 4;
    inject_echo(&mut node, &echo, false, now);
    assert_eq!(result.try_recv(), Err(oneshot::error::TryRecvError::Empty));
    echo.waypoint = 5;
    echo.status = EchoStatus::Unreachable;
    inject_echo(&mut node, &echo, false, now);
    assert_eq!(result.try_recv(), Ok(Some(sent)));
}

#[cfg(feature = "runtime")]
fn route_echo(
    node: &mut Node,
    destination: IpAddr,
    packet_len: usize,
    expected: ResolvedProbe,
    now: Instant,
) -> oneshot::Receiver<Option<ResolvedProbe>> {
    let (reply, result) = oneshot::channel();
    node.send_route_echo(
        PathQuery {
            destination,
            packet_len,
            sample: None,
            echo: Some((b"gateway-echo".to_vec(), expected)),
            reply,
        },
        now,
    );
    result
}

#[cfg(feature = "runtime")]
#[test]
fn gateway_echo_keeps_the_waypoints_of_the_selected_route() {
    let (mut node, now) = fixture();
    let destination = address(6, false);
    activate_two_waypoint_path(&mut node, destination, now);
    let packet_len = 1320;
    let expected = node
        .resolved_probe_path(destination, packet_len, now)
        .unwrap();
    assert_eq!(expected.path.hops[0].kind, ProbeHopKind::Waypoint);

    // A route that moved since the measurement sends nothing.
    let mut stale = expected.clone();
    stale.forwarding[1] = 3;
    let _kept = route_echo(&mut node, destination, packet_len, stale, now);
    assert!(node.poll_action().is_none());

    // The Echo is encapsulated through the waypoints, not sent as Data.
    let _kept = route_echo(&mut node, destination, packet_len, expected, now);
    let Some(Action::Send { conn, packet }) = node.poll_action() else {
        panic!("expected the Echo to leave through the first waypoint");
    };
    assert_eq!(conn, 4);
    let header = NodeHeader::decode(&packet).unwrap();
    assert_eq!(header.packet_type, packet_type::WAYPOINT);
    assert_eq!(header.to, 4);
    let mut payload = packet[HEADER_LEN..].to_vec();
    node.legacy.as_ref().unwrap().open(&mut payload).unwrap();
    let Some(Payload::Transit(transit)) = waypoint::decode(&payload) else {
        panic!("expected a transit payload");
    };
    assert_eq!((transit.origin, transit.destination), (1, 6));
    assert_eq!(transit.remaining, [5]);
    assert!(matches!(transit.body, Body::Data(_)));
    assert!(node.poll_action().is_none());
}

#[cfg(feature = "runtime")]
#[test]
fn gateway_echo_without_a_custom_path_takes_the_default_route() {
    let (mut node, now) = fixture();
    let destination = address(3, false);
    admit_probe_routes(&mut node, &[(2, &[]), (3, &[])]);
    let expected = node.resolved_probe_path(destination, 60, now).unwrap();
    let _kept = route_echo(&mut node, destination, 60, expected, now);
    let Some(Action::Send { packet, .. }) = node.poll_action() else {
        panic!("expected the Echo on the default route");
    };
    assert_eq!(
        NodeHeader::decode(&packet).unwrap().packet_type,
        packet_type::DATA
    );
}
