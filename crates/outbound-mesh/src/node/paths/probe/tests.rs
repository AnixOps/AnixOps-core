use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use ring::rand::SystemRandom;

use super::{ProbeDestination, ProbeHopKind};
use crate::config::{Cipher, MeshSettings, NetworkKind, Role, RoutePolicy, SecurityMode};
use crate::net::IpNet;
use crate::node::{Identity, Node};
use crate::paths::Route as PathRoute;
use crate::route::messages::{ConnGraph, RoutePeerInfo, SyncRouteRequest};
use crate::routes::PeerId;
use crate::secure::noise::KeyPair;

fn fixture() -> (Node, Instant) {
    let settings = MeshSettings {
        network_name: "sample".to_owned(),
        network_secret: Default::default(),
        kind: NetworkKind::Legacy,
        security: SecurityMode::Default,
        cipher: Cipher::Aes128Gcm,
        address: IpNet::parse("192.0.2.1/24").unwrap(),
        address_v6: IpNet::parse("2001:db8::1/64"),
        role: Role::Full,
        hostname: Some("sample-source".to_owned()),
        mtu: 1400,
        relay: true,
        waypoint_relay: false,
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
    // Compute real routes without admitting documentation addresses to the data plane.
    // The source reaches member 3 through 2 by default and can instead go through 4.
    // The path to 6 continues past 5, the last visible hop for the cross-region fixture.
    let edges = [(1, 2), (1, 4), (2, 3), (3, 4), (2, 5), (5, 6), (4, 7), (5, 7)];
    let result = node.sync.on_request(
        2,
        SyncRouteRequest {
            my_peer_id: 2,
            peer_infos: (2..=7)
                .map(|peer| RoutePeerInfo {
                    peer_id: peer,
                    cost: 1,
                    version: 1,
                    ..RoutePeerInfo::default()
                })
                .collect(),
            conn_graph: Some(ConnGraph {
                peers: (1..=7).map(|peer| (peer, 1)).collect(),
                edges: edges
                    .into_iter()
                    .flat_map(|(a, b)| [(a - 1, b - 1), (b - 1, a - 1)])
                    .collect(),
            }),
            ..SyncRouteRequest::default()
        },
        now,
    );
    assert_eq!(result.error, None);
    (node, now)
}

fn address(peer: u32, ipv6: bool) -> IpAddr {
    if ipv6 {
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::try_from(peer).unwrap()).into()
    } else {
        Ipv4Addr::new(192, 0, 2, u8::try_from(peer).unwrap()).into()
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
                .probe_route(*peer, *destination, route.clone(), |id| {
                    Some(address(id, ipv6))
                })
                .unwrap();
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
            PathRoute::Encapsulate(vec![4]),
            |id| (id == 3).then(|| address(id, true)),
        )
        .unwrap();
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
        node.probe_route(3, ProbeDestination::Member, route, |id| {
            Some(address(id, false))
        })
        .unwrap()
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
        .probe_route(6, ProbeDestination::Member, PathRoute::FirstHop(4), |id| {
            Some(address(id, false))
        })
        .unwrap();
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
fn mapped_ipv4_targets_use_ipv4_member_and_gateway_hops() {
    let (node, now) = fixture();
    let peer = PeerId(2);
    let addresses = [address(2, true), address(2, false)];
    let cases = [
        (
            Ipv4Addr::new(192, 0, 2, 2),
            ProbeDestination::Member,
            1,
            ProbeHopKind::Destination,
        ),
        (
            Ipv4Addr::new(198, 51, 100, 2),
            ProbeDestination::Advertised,
            2,
            ProbeHopKind::Gateway,
        ),
    ];
    // Supply the resolved peer directly because documentation addresses
    // are outside the live route table's scope.
    for (destination, kind, terminal, hop_kind) in cases {
        for query in [destination.into(), destination.to_ipv6_mapped().into()] {
            let path = node
                .probe_path_to(query, peer, 60, now, |id| {
                    (id == peer).then_some(addresses.as_slice())
                })
                .unwrap();
            assert_eq!(path.destination_kind, kind, "{query}");
            assert_eq!(path.destination_hop, terminal, "{query}");
            assert_eq!(path.hops.len(), 1, "{query}");
            assert_eq!(path.hops[0].kind, hop_kind, "{query}");
            assert_eq!(path.hops[0].address, Some(addresses[1]), "{query}");
        }
    }
}

#[test]
fn out_of_scope_destinations_have_no_probe_path() {
    let (node, now) = fixture();
    for ipv6 in [false, true] {
        assert!(node.probe_path(address(3, ipv6), 60, now).is_none());
    }
}
