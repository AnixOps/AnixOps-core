use serde_json::json;

use super::*;
use crate::config::{HostGroup, MeshConfig};
use crate::packet::tests::{ipv4, ipv6};

pub(super) fn settings(extra: serde_json::Value) -> MeshSettings {
    let mut config = json!({
        "config_version": 1,
        "network": {"name": "office", "secret": "s3cret"},
        "node": {"address": "10.144.144.5/24", "address_v6": "fd00:aa::5/64", "role": "access"},
        "peers": [{"server": "peer.example"}],
    });
    if let Some(accept) = extra.get("accept") {
        config["subnets"] = json!({"accept": accept});
    }
    serde_json::from_value::<MeshConfig>(config)
        .unwrap()
        .validate()
        .unwrap()
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn net(text: &str) -> IpNet {
    IpNet::parse(text).unwrap()
}

const A: PeerId = PeerId(1);
const B: PeerId = PeerId(2);

#[test]
fn routes_virtual_addresses_and_advertised_subnets() {
    let mut table = RouteTable::new(&settings(json!({})));
    let update = table.set_peer(A, &[ip("10.144.144.6")], &[net("192.168.10.0/24")]);
    assert!(update.refused_addresses.is_empty() && update.refused_subnets.is_empty());
    table.set_peer(
        B,
        &[ip("10.144.144.7"), ip("fd00:aa::7")],
        &[net("192.168.0.0/16")],
    );

    assert_eq!(table.lookup(ip("10.144.144.6")), Ok(A));
    assert_eq!(table.lookup(ip("fd00:aa::7")), Ok(B));
    assert_eq!(table.lookup(ip("::ffff:10.144.144.7")), Ok(B));
    // Longest prefix wins.
    assert_eq!(table.lookup(ip("192.168.10.20")), Ok(A));
    assert_eq!(table.lookup(ip("192.168.20.20")), Ok(B));
    // Inside the virtual subnet but held by nobody.
    assert_eq!(table.lookup(ip("10.144.144.99")), Err(Denied::NoRoute));
    assert_eq!(table.lookup(ip("172.16.0.1")), Err(Denied::NoRoute));
    assert_eq!(table.lookup(ip("10.144.144.5")), Err(Denied::Local));
}

#[test]
fn the_status_view_counts_refusals_and_claims_on_own_addresses() {
    let mut table = RouteTable::new(&settings(json!({})));
    table.set_peer(
        A,
        &[ip("10.144.144.5"), ip("10.144.144.6")],
        &[net("192.168.10.0/24"), net("8.8.8.0/24")],
    );
    table.set_peer(B, &[ip("10.144.144.7")], &[net("0.0.0.0/0")]);
    let view = table.peer(A).unwrap();
    assert_eq!(view.addresses, [ip("10.144.144.6")]);
    assert_eq!(view.subnets, [net("192.168.10.0/24")]);
    assert_eq!(table.refused_subnet_count(), 2);
    assert_eq!(table.address_conflicts(), [(A, ip("10.144.144.5"))]);

    // A new advertisement replaces the old counts.
    table.set_peer(A, &[ip("10.144.144.6")], &[]);
    table.remove_peer(B);
    assert_eq!(table.refused_subnet_count(), 0);
    assert!(table.address_conflicts().is_empty());
    assert!(table.peer(B).is_none());
}

#[test]
fn never_routes_public_destinations() {
    let mut table = RouteTable::new(&settings(json!({})));
    let update = table.set_peer(
        A,
        &[ip("10.144.144.6"), ip("8.8.8.8")],
        &[
            net("0.0.0.0/0"),
            net("::/0"),
            net("1.1.1.0/24"),
            net("10.0.0.0/7"),
        ],
    );
    assert_eq!(
        update.refused_addresses,
        vec![(ip("8.8.8.8"), Denied::NotIntranet)]
    );
    assert_eq!(update.refused_subnets.len(), 4);
    assert!(update
        .refused_subnets
        .iter()
        .all(|(_, denied)| *denied == Denied::NotIntranet));
    for destination in [
        "8.8.8.8",
        "1.1.1.1",
        "2606:4700::1111",
        "127.0.0.1",
        "169.254.1.1",
    ] {
        assert_eq!(
            table.lookup(ip(destination)),
            Err(Denied::NotIntranet),
            "{destination}"
        );
    }
}

#[test]
fn refuses_virtual_subnet_abuse_and_conflicts() {
    let mut table = RouteTable::new(&settings(json!({})));
    table.set_peer(A, &[ip("10.144.144.6")], &[]);
    let update = table.set_peer(
        B,
        &[
            ip("10.144.144.6"),
            ip("10.144.144.5"),
            ip("10.144.144.0"),
            ip("10.9.9.9"),
        ],
        &[net("10.144.0.0/16"), net("10.144.144.128/25")],
    );
    assert_eq!(
        update.refused_addresses,
        vec![
            (ip("10.144.144.6"), Denied::Conflict),
            (ip("10.144.144.5"), Denied::Local),
            (ip("10.144.144.0"), Denied::VirtualSubnet),
            (ip("10.9.9.9"), Denied::VirtualSubnet),
        ]
    );
    assert_eq!(
        update.refused_subnets,
        vec![
            (net("10.144.0.0/16"), Denied::VirtualSubnet),
            (net("10.144.144.128/25"), Denied::VirtualSubnet),
        ]
    );
    assert_eq!(table.lookup(ip("10.144.144.6")), Ok(A));
}

#[test]
fn allowed_subnets_narrow_what_is_accepted() {
    let mut table = RouteTable::new(&settings(json!({"accept": ["192.168.10.0/24"]})));
    let update = table.set_peer(
        A,
        &[ip("10.144.144.6")],
        &[net("192.168.0.0/16"), net("192.168.10.0/25")],
    );
    assert_eq!(update.subnets, vec![net("192.168.10.0/25")]);
    assert_eq!(
        update.refused_subnets,
        vec![(net("192.168.0.0/16"), Denied::NotAllowed)]
    );
    assert_eq!(table.lookup(ip("192.168.10.1")), Ok(A));
    assert_eq!(table.lookup(ip("192.168.10.200")), Err(Denied::NoRoute));
    assert_eq!(table.lookup(ip("192.168.11.1")), Err(Denied::NotAllowed));
    // Virtual addresses are always reachable.
    assert_eq!(table.lookup(ip("10.144.144.6")), Ok(A));
}

#[test]
fn same_subnet_goes_to_the_nearest_then_smallest_id() {
    let mut table = RouteTable::new(&settings(json!({})));
    table.set_peer(B, &[], &[net("192.168.5.0/24")]);
    table.set_peer(A, &[], &[net("192.168.5.0/24")]);
    let c = PeerId(3);
    table.set_peer(c, &[], &[net("192.168.5.0/24")]);
    assert_eq!(table.lookup(ip("192.168.5.1")), Ok(A));
    let hops = |peer: PeerId| match peer.0 {
        1 => Some(3),
        2 => Some(1),
        _ => Some(1),
    };
    assert_eq!(table.lookup_by(ip("192.168.5.1"), hops), Ok(B));
    // An unreachable advertiser is skipped.
    let hops = |peer: PeerId| (peer != B).then_some(1);
    assert_eq!(table.lookup_by(ip("192.168.5.1"), hops), Ok(A));
    assert_eq!(
        table.lookup_by(ip("192.168.5.1"), |_| None),
        Err(Denied::NoRoute)
    );
    table.remove_peer(A);
    assert_eq!(table.lookup(ip("192.168.5.1")), Ok(B));
    assert_eq!(table.peer_count(), 2);
}

#[test]
fn caps_what_one_peer_may_advertise() {
    let mut table = RouteTable::new(&settings(json!({})));
    // 172.16.0.0/24, 172.16.1.0/24, ... one more than the cap.
    let subnets: Vec<IpNet> = (0..=MAX_SUBNETS_PER_PEER as u32)
        .map(|i| IpNet::new(IpAddr::V4((0xac10_0000 | (i << 8)).into()), 24).unwrap())
        .collect();
    let update = table.set_peer(A, &[], &subnets);
    assert_eq!(update.subnets.len(), MAX_SUBNETS_PER_PEER);
    assert_eq!(
        update.refused_subnets,
        vec![(subnets[MAX_SUBNETS_PER_PEER], Denied::TooMany)]
    );
    let addresses: Vec<IpAddr> = (10..20).map(|i| ip(&format!("10.144.144.{i}"))).collect();
    let update = table.set_peer(B, &addresses, &[]);
    assert_eq!(update.addresses.len(), MAX_ADDRESSES_PER_PEER);
}

#[test]
fn outgoing_packets_must_come_from_this_node() {
    let mut table = RouteTable::new(&settings(json!({})));
    table.set_peer(A, &[ip("10.144.144.6")], &[]);
    assert_eq!(
        table.check_outgoing(&ipv4([10, 144, 144, 5], [10, 144, 144, 6], 0)),
        Ok(A)
    );
    assert_eq!(
        table.check_outgoing(&ipv4([10, 144, 144, 9], [10, 144, 144, 6], 0)),
        Err(Denied::ForeignSource)
    );
    assert_eq!(
        table.check_outgoing(&ipv4([10, 144, 144, 5], [8, 8, 8, 8], 0)),
        Err(Denied::NotIntranet)
    );
    assert!(matches!(
        table.check_outgoing(&[0x45]),
        Err(Denied::Malformed(_))
    ));
}

#[test]
fn a_node_advertising_a_subnet_carries_its_traffic_both_ways() {
    let mut config = settings(json!({}));
    config.advertise_subnets = vec![net("192.168.50.0/24")];
    let mut table = RouteTable::new(&config);
    table.set_peer(A, &[ip("10.144.144.6")], &[net("192.168.60.0/24")]);

    // From a peer to a host behind this node.
    assert_eq!(
        table.check_incoming(A, &ipv4([10, 144, 144, 6], [192, 168, 50, 20], 4)),
        Ok(())
    );
    // From the peer's own LAN to ours.
    assert_eq!(
        table.check_incoming(A, &ipv4([192, 168, 60, 9], [192, 168, 50, 20], 4)),
        Ok(())
    );
    // The source check still holds.
    assert_eq!(
        table.check_incoming(A, &ipv4([192, 168, 70, 9], [192, 168, 50, 20], 4)),
        Err(Denied::Spoofed)
    );
    // Outside what this node advertises.
    assert_eq!(
        table.check_incoming(A, &ipv4([10, 144, 144, 6], [192, 168, 51, 20], 4)),
        Err(Denied::NotForUs)
    );

    // Replies from a host behind this node leave with their own source.
    assert_eq!(
        table.check_outgoing(&ipv4([192, 168, 50, 20], [10, 144, 144, 6], 4)),
        Ok(A)
    );
    assert_eq!(
        table.check_outgoing(&ipv4([192, 168, 50, 20], [192, 168, 60, 9], 4)),
        Ok(A)
    );
    assert_eq!(
        table.check_outgoing(&ipv4([192, 168, 51, 20], [10, 144, 144, 6], 4)),
        Err(Denied::ForeignSource)
    );

    assert_eq!(
        table.classify_outgoing(&ipv4([192, 168, 50, 20], [10, 144, 144, 6], 4)),
        Ok(Outgoing::Peer(A))
    );
    // Broadcasts and multicasts still only from this node's address.
    assert_eq!(
        table.classify_outgoing(&ipv4([192, 168, 50, 20], [224, 0, 0, 251], 4)),
        Err(Denied::ForeignSource)
    );

    // A node that advertises nothing still only takes its own address.
    let plain = RouteTable::new(&settings(json!({})));
    assert_eq!(
        plain.check_outgoing(&ipv4([192, 168, 50, 20], [10, 144, 144, 6], 4)),
        Err(Denied::ForeignSource)
    );
}

#[test]
fn local_networks_are_never_taken_over() {
    let mut config = settings(json!({}));
    config.advertise_subnets = vec![net("192.168.50.0/24")];
    let mut table = RouteTable::new(&config);
    let update = table.set_peer(
        A,
        &[ip("10.144.144.6")],
        &[
            net("192.168.50.128/25"),
            net("192.168.60.0/24"),
            net("192.168.70.0/24"),
        ],
    );
    // Kept and shown, but not routed (spec §15.4).
    assert!(update.refused_subnets.is_empty());
    assert_eq!(update.local_conflicts, vec![net("192.168.50.128/25")]);
    assert_eq!(table.lookup(ip("192.168.50.200")), Err(Denied::NoRoute));
    assert_eq!(table.local_conflicts(), vec![(A, net("192.168.50.128/25"))]);
    // An interface network appears later: the overlapping route stops.
    let conflicts = table.set_local_networks(&[net("192.168.60.7/24")], &[]);
    assert_eq!(conflicts.len(), 2);
    assert!(conflicts.contains(&(A, net("192.168.60.0/24"))));
    assert_eq!(table.lookup(ip("192.168.60.1")), Err(Denied::NoRoute));
    assert_eq!(table.lookup(ip("192.168.70.1")), Ok(A));
    assert_eq!(table.system_routes(), vec![net("192.168.70.0/24")]);
    let from_lan = ipv4([192, 168, 60, 9], [10, 144, 144, 5], 0);
    assert_eq!(table.check_incoming(A, &from_lan), Err(Denied::Spoofed));
    // The user routes that subnet through the mesh after all; no new
    // advertisement is needed.
    table.set_local_networks(&[net("192.168.60.0/24")], &[net("192.168.60.0/24")]);
    assert_eq!(table.lookup(ip("192.168.60.1")), Ok(A));
    // An override never applies to what this node advertises itself.
    table.set_local_networks(&[], &[net("192.168.50.128/25")]);
    assert_eq!(table.lookup(ip("192.168.50.200")), Err(Denied::NoRoute));
}

#[test]
fn the_same_subnet_as_this_node_is_kept_for_detection() {
    let mut config = settings(json!({}));
    config.advertise_subnets = vec![net("192.168.50.0/24")];
    let mut table = RouteTable::new(&config);
    let update = table.set_peer(A, &[ip("10.144.144.6")], &[net("192.168.50.0/24")]);
    assert_eq!(update.subnets, vec![net("192.168.50.0/24")]);
    assert_eq!(update.local_conflicts, vec![net("192.168.50.0/24")]);
    assert!(table.system_routes().is_empty());
}

#[test]
fn nobody_singles_out_a_member_of_a_host_group() {
    let mut config = settings(json!({}));
    config.host_groups = vec![HostGroup {
        cidr: net("10.127.1.0/24"),
        gateway: "gw-a".into(),
        backup_gateway: None,
    }];
    let mut table = RouteTable::new(&config);
    table.set_peer(A, &[ip("10.144.144.6")], &[net("10.127.1.0/24")]);
    let update = table.set_peer(
        B,
        &[ip("10.144.144.7")],
        &[net("10.127.1.20/32"), net("10.127.0.0/16")],
    );
    // Kept and shown as a conflict, never routed (spec §15.4, §15.7).
    assert!(update.refused_subnets.is_empty());
    assert_eq!(update.local_conflicts, vec![net("10.127.1.20/32")]);
    assert_eq!(table.local_conflicts(), vec![(B, net("10.127.1.20/32"))]);
    assert_eq!(table.lookup(ip("10.127.1.20")), Ok(A));
    assert_eq!(table.lookup(ip("10.127.9.1")), Ok(B));
    assert!(!table.system_routes().contains(&net("10.127.1.20/32")));
    let member = ipv4([10, 127, 1, 20], [10, 144, 144, 5], 0);
    assert_eq!(table.check_incoming(A, &member), Ok(()));
    assert_eq!(table.check_incoming(B, &member), Err(Denied::Spoofed));
    // The group goes away: the longer prefix is an ordinary subnet again.
    table.set_host_groups(Vec::new());
    table.set_peer(
        B,
        &[ip("10.144.144.7")],
        &[net("10.127.1.20/32"), net("10.127.0.0/16")],
    );
    assert_eq!(table.lookup(ip("10.127.1.20")), Ok(B));
}

#[test]
fn broadcast_addresses_belong_to_nobody() {
    let mut table = RouteTable::new(&settings(json!({})));
    let update = table.set_peer(A, &[ip("10.144.144.255"), ip("10.144.144.0")], &[]);
    assert_eq!(update.refused_addresses.len(), 2);
}

#[test]
fn broadcast_and_multicast_go_to_every_neighbour() {
    let mut table = RouteTable::new(&settings(json!({})));
    table.set_peer(A, &[ip("10.144.144.6")], &[net("192.168.10.0/24")]);
    let from_us = |destination: [u8; 4]| ipv4([10, 144, 144, 5], destination, 4);
    for destination in [[10, 144, 144, 255], [255, 255, 255, 255], [224, 0, 0, 251]] {
        assert_eq!(
            table.classify_outgoing(&from_us(destination)),
            Ok(Outgoing::Neighbours),
            "{destination:?}"
        );
    }
    assert_eq!(
        table.classify_outgoing(&from_us([10, 144, 144, 6])),
        Ok(Outgoing::Peer(A))
    );
    // The network address and a directed broadcast of an advertised
    // subnet are not flooded.
    assert_eq!(
        table.classify_outgoing(&from_us([10, 144, 144, 0])),
        Err(Denied::NoRoute)
    );
    assert_eq!(
        table.classify_outgoing(&from_us([192, 168, 10, 255])),
        Ok(Outgoing::Peer(A))
    );
    let multicast_v6 = ipv6(
        "fd00:aa::5".parse().unwrap(),
        "ff02::fb".parse().unwrap(),
        0,
    );
    assert_eq!(
        table.classify_outgoing(&multicast_v6),
        Ok(Outgoing::Neighbours)
    );
    // Only this node's own packets.
    assert_eq!(
        table.classify_outgoing(&ipv4([10, 144, 144, 6], [255, 255, 255, 255], 4)),
        Err(Denied::ForeignSource)
    );
}

#[test]
fn delivered_broadcasts_still_need_the_peers_own_source() {
    let mut table = RouteTable::new(&settings(json!({})));
    table.set_peer(A, &[ip("10.144.144.6")], &[]);
    table.set_peer(B, &[ip("10.144.144.7")], &[]);
    let broadcast = |source: [u8; 4]| ipv4(source, [10, 144, 144, 255], 4);
    assert_eq!(
        table.check_incoming(A, &broadcast([10, 144, 144, 6])),
        Ok(())
    );
    assert_eq!(
        table.check_incoming(A, &ipv4([10, 144, 144, 6], [224, 0, 0, 251], 4)),
        Ok(())
    );
    assert_eq!(
        table.check_incoming(A, &broadcast([10, 144, 144, 7])),
        Err(Denied::Spoofed)
    );
    assert_eq!(
        table.check_incoming(A, &broadcast([8, 8, 8, 8])),
        Err(Denied::Spoofed)
    );
    // Another node's unicast is still not ours.
    assert_eq!(
        table.check_incoming(A, &ipv4([10, 144, 144, 6], [10, 144, 144, 7], 4)),
        Err(Denied::NotForUs)
    );
}

#[test]
fn incoming_packets_drop_spoofed_and_transit_traffic() {
    let mut table = RouteTable::new(&settings(json!({})));
    table.set_peer(
        A,
        &[ip("10.144.144.6"), ip("fd00:aa::6")],
        &[net("192.168.10.0/24")],
    );
    table.set_peer(B, &[ip("10.144.144.7")], &[]);

    let to_us = |source: [u8; 4]| ipv4(source, [10, 144, 144, 5], 4);
    assert_eq!(table.check_incoming(A, &to_us([10, 144, 144, 6])), Ok(()));
    assert_eq!(table.check_incoming(A, &to_us([192, 168, 10, 9])), Ok(()));
    assert_eq!(
        table.check_incoming(
            A,
            &ipv6(
                "fd00:aa::6".parse().unwrap(),
                "fd00:aa::5".parse().unwrap(),
                0
            )
        ),
        Ok(())
    );
    // B's address, delivered by A.
    assert_eq!(
        table.check_incoming(A, &to_us([10, 144, 144, 7])),
        Err(Denied::Spoofed)
    );
    // Public source.
    assert_eq!(
        table.check_incoming(A, &to_us([8, 8, 8, 8])),
        Err(Denied::Spoofed)
    );
    // Unknown peer.
    assert_eq!(
        table.check_incoming(PeerId(9), &to_us([10, 144, 144, 6])),
        Err(Denied::Spoofed)
    );
    // Reverse path: B advertises a wider subnet that covers A's; B may
    // not use sources in A's subnet, A may, and B keeps the rest.
    table.set_peer(B, &[ip("10.144.144.7")], &[net("192.168.0.0/16")]);
    assert_eq!(
        table.check_incoming(B, &to_us([192, 168, 10, 9])),
        Err(Denied::Spoofed)
    );
    assert_eq!(table.check_incoming(A, &to_us([192, 168, 10, 9])), Ok(()));
    assert_eq!(table.check_incoming(B, &to_us([192, 168, 20, 9])), Ok(()));
    assert_eq!(
        table.check_incoming(A, &to_us([192, 168, 20, 9])),
        Err(Denied::Spoofed)
    );
    // Two advertisers of the same subnet may both deliver from it.
    table.set_peer(B, &[ip("10.144.144.7")], &[net("192.168.10.0/24")]);
    assert_eq!(table.check_incoming(B, &to_us([192, 168, 10, 9])), Ok(()));
    // Transit through this node is never allowed.
    assert_eq!(
        table.check_incoming(A, &ipv4([10, 144, 144, 6], [10, 144, 144, 7], 0)),
        Err(Denied::NotForUs)
    );
    assert_eq!(
        table.check_incoming(A, &ipv4([10, 144, 144, 6], [1, 1, 1, 1], 0)),
        Err(Denied::NotForUs)
    );
}

#[test]
fn a_border_node_carries_the_other_regions_prefixes() {
    let mut table = RouteTable::new(&settings(json!({})));
    table.set_peer(A, &[ip("10.144.144.6")], &[net("192.168.10.0/24")]);
    // Another border node of this region advertises the same summary.
    table.set_peer(B, &[ip("10.144.144.7")], &[net("10.20.0.0/16")]);
    assert_eq!(table.lookup(ip("10.20.1.1")), Ok(B));
    // Public, this network's own and duplicate prefixes are left out.
    let left_out = table.set_border(&[
        net("10.20.0.0/16"),
        net("10.20.0.0/16"),
        net("8.8.0.0/16"),
        net("10.144.0.0/16"),
    ]);
    assert_eq!(left_out, 0);
    assert_eq!(table.border(), &[net("10.20.0.0/16")]);
    // What this node carries is not routed to the other advertiser.
    assert_eq!(table.lookup(ip("10.20.1.1")), Err(Denied::NoRoute));

    let to_region = ipv4([10, 144, 144, 6], [10, 20, 1, 1], 0);
    assert_eq!(table.check_incoming(A, &to_region), Ok(()));
    assert!(table.for_backbone(&to_region));
    assert!(!table.for_backbone(&ipv4([10, 144, 144, 6], [10, 144, 144, 5], 0)));
    // The source check still applies to packets for the backbone.
    assert_eq!(
        table.check_incoming(A, &ipv4([10, 144, 144, 7], [10, 20, 1, 1], 0)),
        Err(Denied::Spoofed)
    );
    // Other transit is still refused.
    assert_eq!(
        table.check_incoming(A, &ipv4([10, 144, 144, 6], [10, 30, 1, 1], 0)),
        Err(Denied::NotForUs)
    );

    // From the backbone: a source in a carried prefix, to this network.
    assert_eq!(
        table.classify_from_backbone(&ipv4([10, 20, 1, 1], [10, 144, 144, 6], 0)),
        Ok(A)
    );
    assert_eq!(
        table.classify_from_backbone(&ipv4([10, 20, 1, 1], [192, 168, 10, 3], 0)),
        Ok(A)
    );
    assert_eq!(
        table.classify_from_backbone(&ipv4([10, 30, 1, 1], [10, 144, 144, 6], 0)),
        Err(Denied::ForeignSource)
    );
    assert_eq!(
        table.classify_from_backbone(&ipv4([10, 20, 1, 1], [10, 20, 2, 2], 0)),
        Err(Denied::NoRoute)
    );
    assert_eq!(
        table.classify_from_backbone(&ipv4([10, 20, 1, 1], [10, 144, 144, 255], 0)),
        Err(Denied::NoRoute)
    );
    assert_eq!(
        table.classify_from_backbone(&ipv4([10, 20, 1, 1], [10, 144, 144, 5], 0)),
        Err(Denied::Local)
    );
    // The interface path still refuses foreign sources.
    assert_eq!(
        table.check_outgoing(&ipv4([10, 20, 1, 1], [10, 144, 144, 6], 0)),
        Err(Denied::ForeignSource)
    );

    // At most what one peer may advertise.
    let many: Vec<IpNet> = (0..=MAX_SUBNETS_PER_PEER as u32)
        .map(|i| net(&format!("10.{}.{}.0/24", 30 + i / 256, i % 256)))
        .collect();
    assert_eq!(table.set_border(&many), 1);
    assert_eq!(table.border().len(), MAX_SUBNETS_PER_PEER);

    // Withdrawn: the other advertiser is used again, nothing is taken.
    assert_eq!(table.set_border(&[]), 0);
    assert_eq!(table.lookup(ip("10.20.1.1")), Ok(B));
    assert_eq!(table.check_incoming(A, &to_region), Err(Denied::NotForUs));
}

#[test]
fn border_prefixes_leave_host_groups_to_their_gateways() {
    let mut table = RouteTable::new(&settings(json!({})));
    let offered = [
        net("10.20.0.0/16"),
        net("10.127.1.0/24"),
        net("10.127.1.64/26"),
        net("10.127.0.0/16"),
    ];
    assert_eq!(table.set_border(&offered), 0);
    assert_eq!(table.border().len(), 4);
    // A group moves into this region: its range and what lies inside
    // it are no longer carried from the backbone; a wider summary stays.
    table.set_host_groups(vec![net("10.127.1.0/24")]);
    assert_eq!(table.border(), &[net("10.20.0.0/16"), net("10.127.0.0/16")]);
    // The group leaves again: the prefixes come back without a new offer.
    table.set_host_groups(Vec::new());
    assert_eq!(table.border().len(), 4);

    // The room follows what this node carries itself.
    let many: Vec<IpNet> = (0..MAX_SUBNETS_PER_PEER as u32)
        .map(|i| net(&format!("10.{}.{}.0/24", 30 + i / 256, i % 256)))
        .collect();
    assert_eq!(table.set_border(&many), 0);
    table.set_advertised(vec![net("192.168.50.0/24"), net("192.168.60.0/24")]);
    assert_eq!(table.border().len(), MAX_SUBNETS_PER_PEER - 2);
    assert_eq!(table.border_left_out(), 2);
    table.set_advertised(Vec::new());
    assert_eq!(table.border().len(), MAX_SUBNETS_PER_PEER);
    assert_eq!(table.border_left_out(), 0);
}

#[test]
fn the_data_path_takes_the_nearest_reachable_advertiser() {
    let mut table = RouteTable::new(&settings(json!({})));
    table.set_peer(A, &[ip("10.144.144.6")], &[net("192.168.10.0/24")]);
    table.set_peer(B, &[ip("10.144.144.7")], &[net("192.168.10.0/24")]);
    let packet = ipv4([10, 144, 144, 5], [192, 168, 10, 9], 0);
    // Same distance: the smallest node ID.
    assert_eq!(table.check_outgoing(&packet), Ok(A));
    // B is nearer although A has the smaller ID (spec §15.2, R7).
    let hops = |peer: PeerId| Some(if peer == A { 3 } else { 1 });
    assert_eq!(table.check_outgoing_by(&packet, hops), Ok(B));
    assert_eq!(
        table.classify_outgoing_by(&packet, hops),
        Ok(Outgoing::Peer(B))
    );
    // An unreachable advertiser is skipped, however small its ID.
    let only_b = |peer: PeerId| (peer == B).then_some(4);
    assert_eq!(table.check_outgoing_by(&packet, only_b), Ok(B));
    assert_eq!(
        table.check_outgoing_by(&packet, |_| None),
        Err(Denied::NoRoute)
    );
}

#[test]
fn whole_subnet_selection_is_conservative_and_uses_lookup_order() {
    let mut table = RouteTable::new(&settings(json!({})));
    let prefix = net("192.168.10.0/24");
    table.set_peer(A, &[], &[prefix]);
    table.set_peer(B, &[], &[prefix]);
    let distances = |peer| Some(if peer == A { 3 } else { 1 });
    assert_eq!(
        table.whole_subnet_selection(prefix, distances),
        Some(WholeSubnetSelection {
            prefix,
            advertiser: B,
            hops: 1
        })
    );
    assert_eq!(table.whole_subnet_selection(prefix, |_| None), None);
    assert_eq!(
        table.whole_subnet_selection(net("192.168.10.4/24"), distances),
        None
    );
    assert_eq!(
        table.whole_subnet_selection(net("192.168.10.0/25"), distances),
        None
    );
    table.set_peer(A, &[], &[prefix, net("192.168.10.128/25")]);
    assert_eq!(
        table.whole_subnet_selection(prefix, |peer| (peer == B).then_some(1)),
        None
    );
    table.set_peer(A, &[], &[prefix]);
    table.set_local_networks(&[net("192.168.10.0/24")], &[]);
    assert_eq!(table.whole_subnet_selection(prefix, distances), None);
}
