use super::*;
use crate::config::Cipher;
use crate::ping::tests::{error_for, reply_to};
use crate::ping::{echo_request_with_hop_limit, header_len, ECHO_HEADER};

fn settings(member: u8, secure: bool) -> MeshSettings {
    MeshSettings {
        network_name: "sample".to_owned(),
        network_secret: Default::default(),
        kind: if secure {
            NetworkKind::Managed
        } else {
            NetworkKind::Legacy
        },
        security: if secure {
            SecurityMode::ForwardSecrecy
        } else {
            SecurityMode::Default
        },
        cipher: Cipher::Aes128Gcm,
        address: IpNet::parse(&format!("192.0.2.{member}/24")).unwrap(),
        address_v6: IpNet::parse(&format!("2001:db8:1::{member}/64")),
        role: Role::Full,
        hostname: Some(format!("sample-{member}")),
        mtu: 1400,
        relay: true,
        waypoint_relay: false,
        bidirectional_waypoint: Default::default(),
        auto_address: None,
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
    }
}

fn topology(secure: bool) -> Net {
    let mut gateway = settings(2, secure);
    gateway.advertise_subnets = ["203.0.113.0/24", "2001:db8:2::/64"]
        .map(|prefix| IpNet::parse(prefix).unwrap())
        .to_vec();
    let mut net = Net::with(vec![settings(1, secure), gateway, settings(3, secure)]);
    for node in &mut net.nodes {
        node.routes.allow_documentation_routes();
    }
    // The gateway has read its interfaces (none match the advertised subnets);
    // before the first read it delivers nothing into the advertised subnets.
    net.nodes[1].set_local_networks(&[]);
    net.link(0, 1);
    net.link(0, 2);
    net.settle();
    for _ in 0..6 {
        net.tick(Duration::from_secs(1));
    }
    net
}

fn cases() -> [(IpAddr, IpAddr, IpAddr, u8); 2] {
    [
        ("192.0.2.1", "203.0.113.80", "198.51.100.7", 11),
        ("2001:db8:1::1", "2001:db8:2::80", "2001:db8:3::7", 3),
    ]
    .map(|(src, dst, router, kind)| {
        (
            src.parse().unwrap(),
            dst.parse().unwrap(),
            router.parse().unwrap(),
            kind,
        )
    })
}

fn assert_rejects_data(net: &mut Net, peer: usize, packet: &[u8]) {
    let receiver = net.nodes[0].id();
    let before = net.nodes[0].counters().refused_incoming;
    assert!(net.nodes[peer].originate(receiver, packet_type::DATA, packet, net.now));
    net.settle();
    assert!(net.delivered.is_empty());
    assert_eq!(net.nodes[0].counters().refused_incoming, before + 1);
}

fn assert_foreign(net: &mut Net, packet: &[u8]) {
    assert_eq!(
        net.nodes[1].send_ip(packet, net.now),
        Err(Denied::ForeignSource)
    );
}

fn check_return(net: &mut Net, src: IpAddr, dst: IpAddr, router: IpAddr, kind: u8) {
    let request = echo_request_with_hop_limit(src, dst, 17, 1, b"sample", 2).unwrap();
    let quote_len = header_len(src) + ECHO_HEADER;
    let error = error_for(&request, router, kind, 0, quote_len);
    assert_foreign(net, &error);
    send(net, 0, &request);
    assert_eq!(net.delivered.pop(), Some((1, request.clone())));

    let other = echo_request_with_hop_limit(src, dst, 17, 1, b"second", 2).unwrap();
    let wrong_quote = error_for(&other, router, kind, 0, quote_len);
    assert_foreign(net, &wrong_quote);
    assert_rejects_data(net, 1, &wrong_quote);
    assert_rejects_data(net, 2, &error);

    let member = net.nodes[2]
        .settings
        .local_addresses()
        .into_iter()
        .find(|member| member.is_ipv6() == src.is_ipv6())
        .unwrap();
    let wrong_source = error_for(&request, member, kind, 0, quote_len);
    assert_foreign(net, &wrong_source);
    assert_rejects_data(net, 1, &wrong_source);

    let ordinary = echo_request_with_hop_limit(router, src, 17, 1, b"sample", 2).unwrap();
    assert_foreign(net, &ordinary);
    assert_rejects_data(net, 1, &ordinary);

    send(net, 1, &error);
    assert_eq!(net.delivered.pop(), Some((0, error.clone())));
    assert_foreign(net, &error);
    assert_rejects_data(net, 1, &error);
}

#[test]
fn downstream_errors_traverse_both_nodes_with_the_actual_router_source() {
    for secure in [false, true] {
        let mut net = topology(secure);
        for (src, dst, router, kind) in cases() {
            check_return(&mut net, src, dst, router, kind);
        }
    }
}

#[test]
fn neither_node_accepts_an_error_after_completion_or_expiry() {
    let mut net = topology(true);
    for (src, dst, router, kind) in cases() {
        for (seq, finish) in [(1, Some(false)), (2, Some(true)), (3, None)] {
            let request = echo_request_with_hop_limit(src, dst, 17, seq, b"sample", 2).unwrap();
            let error = error_for(&request, router, kind, 0, request.len());
            send(&mut net, 0, &request);
            assert_eq!(net.delivered.pop(), Some((1, request.clone())));
            if let Some(is_error) = finish {
                let reply = if is_error {
                    error_for(&request, dst, kind, 0, request.len())
                } else {
                    reply_to(&request)
                };
                send(&mut net, 1, &reply);
                assert_eq!(net.delivered.pop(), Some((0, reply)));
            } else {
                net.tick(Duration::from_secs(4));
            }
            assert_foreign(&mut net, &error);
            assert_rejects_data(&mut net, 1, &error);
        }
    }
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
