//! Convergence, loop freedom, signature checks and the poisoning limits of §10
//! over simulated links.
#![cfg(feature = "routing")]

#[allow(dead_code)]
#[path = "support/routing.rs"]
mod net;

use std::net::IpAddr;

use mesh_native_graph::{Prefix, Role};
use mesh_native_node::routing::{
    advertise_digest, Announcement, Item, Message, RouteDrop, RouteOutput, Router, RouterConfig,
    Subject, Update,
};
use net::{Key, Net, NETWORK, UNIX};

const RING: [u32; 5] = [1, 2, 3, 4, 5];

fn ring(seed: u64) -> Net {
    let nodes: Vec<(u32, Role)> = RING.iter().map(|&node| (node, Role::Full)).collect();
    let mut net = Net::new(&nodes, seed);
    for (a, b) in [(1, 2), (2, 3), (3, 4), (4, 5), (5, 1)] {
        net.connect(a, b, 10);
    }
    net
}

/// In a ring of five every other node is one or two steps away, one way.
fn assert_shortest(net: &Net) {
    for source in RING {
        for target in RING.into_iter().filter(|&target| target != source) {
            let ahead = (target + 5 - source) % 5;
            let step = if ahead <= 2 { 1 } else { 4 };
            let expected = (source - 1 + step) % 5 + 1;
            assert_eq!(
                net.hop(source, target),
                Some(expected),
                "{source}->{target}"
            );
        }
    }
}

#[test]
fn a_ring_converges_on_shortest_paths() {
    let mut net = ring(1);
    net.run_for(60_000);
    assert_shortest(&net);
    // Two hops are reached through a next hop, neighbors directly.
    assert_eq!(net.applied.get(&(1, 3)), Some(&2));
    assert_eq!(net.applied.get(&(1, 2)), None);
}

#[test]
fn a_silent_link_is_routed_around_without_a_loop() {
    let mut net = ring(1);
    net.run_for(60_000);
    net.cut(1, 2);
    // Twelve seconds to notice, then a new seqno at the latest.
    net.run_for(40_000);
    assert_eq!(net.hop(1, 2), Some(5));
    assert_eq!(net.hop(2, 1), Some(3));
}

#[test]
fn a_partition_ends_without_counting_up() {
    let mut net = Net::full(&[1, 2, 3]);
    net.connect(1, 2, 10);
    net.connect(2, 3, 10);
    net.run_for(30_000);
    assert_eq!(net.hop(1, 3), Some(2));
    net.sever(2, 3);
    net.run_for(10_000);
    assert_eq!(net.hop(1, 3), None);
    assert_eq!(net.hop(2, 3), None);
    assert_eq!(net.applied.get(&(1, 3)), None);
}

#[test]
fn a_ring_with_loss_stays_loop_free_and_settles() {
    let mut net = ring(7);
    net.loss_percent = 3;
    net.run_for(300_000);
    net.loss_percent = 0;
    net.run_for(300_000);
    assert_shortest(&net);
}

/// 1 reaches 4 through 2; the other side, through 3, is much slower.
#[test]
fn starvation_ends_with_a_new_seqno_long_before_the_next_period() {
    let mut net = Net::full(&[1, 2, 3, 4]);
    net.connect(1, 2, 10);
    net.connect(2, 4, 10);
    net.connect(1, 3, 10);
    net.connect(3, 4, 100);
    net.run_for(60_000);
    assert_eq!(net.hop(1, 4), Some(2));
    net.sever(2, 4);
    net.run_for(15_000);
    assert_eq!(net.hop(1, 4), Some(3));
}

#[test]
fn a_suspect_next_hop_is_left_out_for_that_destination_only() {
    let mut net = Net::full(&[1, 2, 3, 4]);
    net.connect(1, 2, 10);
    net.connect(2, 4, 10);
    net.connect(1, 3, 15);
    net.connect(3, 4, 15);
    net.run_for(60_000);
    assert_eq!(net.hop(1, 4), Some(2));
    assert!(net.with(1, |router, env| router.suspect(env, 4)));
    assert_eq!(net.hop(1, 4), Some(3));
    assert_eq!(net.hop(1, 2), Some(2));
    // The demoted hop is no alternative: there is nothing to compare with.
    assert!(!net.with(1, |router, env| router.suspect(env, 4)));
    net.run_for(100_000);
    assert_eq!(net.hop(1, 4), Some(2));
}

#[test]
fn a_path_is_traced_hop_by_hop() {
    let mut net = Net::full(&[1, 2, 3, 4]);
    for (a, b) in [(1, 2), (2, 3), (3, 4)] {
        net.connect(a, b, 10);
    }
    net.run_for(60_000);
    let id = net.with(1, |router, env| router.trace(env, 4)).unwrap();
    net.run_for(1_000);
    let expected = RouteOutput::Trace {
        trace_id: id,
        path: vec![2, 3],
        truncated: false,
    };
    assert!(net.outputs.contains(&(1, expected)));
}

fn summary(second: u8) -> Prefix {
    let mut address = [0; 16];
    address[..2].copy_from_slice(&[10, second]);
    Prefix::new(4, 16, address).unwrap()
}

#[test]
fn a_border_summary_is_learned_and_withdrawn() {
    let nodes = [(1, Role::Full), (2, Role::Full), (3, Role::FullBorder)];
    let mut net = Net::new(&nodes, 1);
    net.directory.other_subnets = vec![summary(30)];
    net.connect(1, 2, 10);
    net.connect(2, 3, 10);
    net.with(3, |router, _| router.set_summaries([(summary(30), 5)]));
    net.run_for(30_000);
    let address: IpAddr = "10.30.1.1".parse().unwrap();
    let found = |net: &mut Net| net.with(1, |router, env| router.lookup_address(env, address));
    assert_eq!(found(&mut net), Some(3));
    net.with(3, |router, _| router.set_summaries([]));
    net.run_for(5_000);
    assert_eq!(found(&mut net), None);
}

/// Router 1 behind 3 behind 2: 3 is the nearer one, whatever its number.
fn line() -> Net {
    let nodes = [(1, Role::Full), (2, Role::Full), (3, Role::FullBorder)];
    let mut net = Net::new(&nodes, 1);
    net.connect(1, 3, 10);
    net.connect(3, 2, 10);
    net
}

fn lookup(net: &mut Net, address: &str) -> Option<u32> {
    let address: IpAddr = address.parse().unwrap();
    net.with(1, |router, env| router.lookup_address(env, address))
}

fn part(third: u8, len: u8) -> Prefix {
    let mut address = [0; 16];
    address[..3].copy_from_slice(&[10, 30, third]);
    Prefix::new(4, len, address).unwrap()
}

#[test]
fn the_longest_advertised_prefix_wins_over_distance() {
    let mut net = line();
    net.directory.owned = vec![(3, summary(30)), (2, part(2, 24))];
    net.run_for(30_000);
    assert_eq!(lookup(&mut net, "10.30.2.1"), Some(2));
    assert_eq!(lookup(&mut net, "10.30.9.1"), Some(3));
    assert_eq!(lookup(&mut net, "10.31.0.1"), None);
}

#[test]
fn the_nearer_of_two_owners_of_one_prefix_wins() {
    let mut net = line();
    net.directory.owned = vec![(2, part(2, 24)), (3, part(2, 24))];
    net.run_for(30_000);
    assert_eq!(lookup(&mut net, "10.30.2.1"), Some(3));
}

#[test]
fn an_advertised_prefix_in_another_region_beats_its_summary() {
    let mut net = line();
    net.directory.other_subnets = vec![summary(30)];
    net.directory.owned = vec![(2, part(2, 24))];
    net.with(3, |router, _| router.set_summaries([(summary(30), 5)]));
    net.run_for(30_000);
    assert_eq!(lookup(&mut net, "10.30.2.1"), Some(2));
    assert_eq!(lookup(&mut net, "10.30.9.1"), Some(3));
}

/// Router 1 with a measured link to 2, to feed updates by hand.
fn listener() -> Net {
    let nodes = [(1, Role::Full), (2, Role::Full), (3, Role::Full)];
    let mut net = Net::new(&nodes, 1);
    let probe = net.with(1, |router, env| {
        router.neighbor_up(env, 2, mesh_native_node::routing::LinkCarrier::Udp);
        router.tick(env);
        let sent = std::iter::from_fn(|| router.poll_output()).find_map(|output| match output {
            RouteOutput::Send { body, .. } => match Message::decode(&body) {
                Some(Message::Probe { seq, tx_us }) => Some((seq, tx_us)),
                _ => None,
            },
            _ => None,
        });
        sent.unwrap()
    });
    net.now = 20;
    let answer = Message::ProbeAck {
        seq: probe.0,
        tx_us: probe.1,
        load: 0,
        transit: true,
    };
    net.with(1, |router, env| {
        router.handle_control(env, 2, &answer.encode());
    });
    net
}

fn announcement(origin: u32, seqno: u16, ts: u64, signer: u32) -> Announcement {
    let subject = Subject::Node {
        adv_digest: advertise_digest(&[]),
    };
    let stamp = (seqno, ts as u32);
    Announcement::sign(&NETWORK, origin, stamp, subject, &Key::of(signer))
}

/// Feeds router 1 an announcement and its compact item from 2.
fn offer(net: &mut Net, held: Announcement, metric: u16, hops: u8) {
    let item = Item::Node {
        seqno: held.seqno,
        metric,
        hops,
        node: held.origin,
    };
    let update = Message::Update(Update {
        full: false,
        last: false,
        interval_s: 16,
        items: vec![Item::Announce(held), item],
    });
    net.with(1, |router, env| {
        router.handle_control(env, 2, &update.encode());
    });
}

fn dropped(net: &Net, reason: RouteDrop) -> u64 {
    net.routers[&1].dropped(reason)
}

#[test]
fn only_the_originator_can_announce_a_node() {
    let mut net = listener();
    offer(&mut net, announcement(3, 10, UNIX, 2), 20, 1);
    assert_eq!(dropped(&net, RouteDrop::BadSignature), 1);
    let mut forged = announcement(3, 10, UNIX, 3);
    forged.seqno = 11;
    offer(&mut net, forged, 20, 1);
    assert_eq!(dropped(&net, RouteDrop::BadSignature), 2);
    offer(&mut net, announcement(3, 10, UNIX - 4_000, 3), 20, 1);
    assert_eq!(dropped(&net, RouteDrop::Stale), 1);
    // Both the announcement and the item of a node outside the graph.
    offer(&mut net, announcement(77, 10, UNIX, 77), 20, 1);
    assert_eq!(dropped(&net, RouteDrop::Unauthorized), 2);
    // A full node may not summarize.
    let subject = Subject::Summary(summary(30));
    let claimed = Announcement::sign(&NETWORK, 3, (10, UNIX as u32), subject, &Key::of(3));
    offer(&mut net, claimed, 20, 1);
    assert_eq!(dropped(&net, RouteDrop::Unauthorized), 3);
    assert_eq!(net.hop(1, 3), None);

    offer(&mut net, announcement(3, 10, UNIX, 3), 2, 1);
    assert_eq!(dropped(&net, RouteDrop::Metric), 1);
    offer(&mut net, announcement(3, 10, UNIX, 3), 20, 1);
    let route = net.routers[&1].route(3).unwrap();
    assert_eq!((route.next_hop, route.metric, route.hops), (2, 32, 2));
    assert_eq!(net.applied.get(&(1, 3)), Some(&2));
    // An older announcement no longer counts.
    offer(&mut net, announcement(3, 9, UNIX - 10, 3), 20, 1);
    assert_eq!(dropped(&net, RouteDrop::Stale), 2);
}

#[test]
fn sixteen_invalid_announcements_pause_the_session() {
    let mut net = listener();
    for _ in 0..16 {
        offer(&mut net, announcement(3, 10, UNIX, 2), 20, 1);
    }
    assert_eq!(dropped(&net, RouteDrop::Paused), 0);
    offer(&mut net, announcement(3, 10, UNIX, 3), 20, 1);
    assert_eq!(dropped(&net, RouteDrop::Paused), 1);
    assert_eq!(net.hop(1, 3), None);
}

/// An originator can sign any number of valid announcements.
#[test]
fn one_destination_takes_one_verification_a_second() {
    let mut net = listener();
    offer(&mut net, announcement(3, 10, UNIX, 3), 20, 1);
    offer(&mut net, announcement(3, 11, UNIX + 1, 3), 20, 1);
    assert_eq!(dropped(&net, RouteDrop::RateLimited), 1);
    assert_eq!(net.routers[&1].route(3).unwrap().seqno, 10);
    net.now += 1_000;
    offer(&mut net, announcement(3, 11, UNIX + 1, 3), 20, 1);
    assert_eq!(net.routers[&1].route(3).unwrap().seqno, 11);
}

/// Members of a newer graph are no offence of the neighbor.
#[test]
fn unknown_members_do_not_pause_a_session() {
    let mut net = listener();
    for node in 100..120 {
        offer(&mut net, announcement(node, 10, UNIX, node), 20, 1);
    }
    offer(&mut net, announcement(3, 10, UNIX, 3), 20, 1);
    assert_eq!(dropped(&net, RouteDrop::Paused), 0);
    assert_eq!(net.hop(1, 3), Some(2));
}

/// 2 has more neighbors than it designates, so 5 is only a subscriber there.
#[test]
fn a_restarted_neighbor_is_asked_for_its_routes_again() {
    let config = RouterConfig {
        route_neighbors: 1,
        ..RouterConfig::DESKTOP
    };
    let mut net = Net::full(&[1, 2, 5]);
    let restart = |net: &mut Net| {
        let router = Router::new(2, Role::Full, config, Key::of(2));
        net.routers.insert(2, router);
        net.connect(1, 2, 10);
        net.connect(2, 5, 40);
    };
    restart(&mut net);
    net.run_for(60_000);
    assert_eq!(net.hop(5, 1), Some(2));
    restart(&mut net);
    net.run_for(70_000);
    assert_eq!(net.hop(5, 1), Some(2));
    net.run_for(120_000);
    assert_eq!(net.hop(5, 1), Some(2));
}

#[test]
fn an_access_node_is_never_a_transit() {
    let nodes = [(1, Role::Full), (2, Role::Access), (3, Role::Full)];
    let mut net = Net::new(&nodes, 1);
    net.connect(1, 2, 10);
    net.connect(2, 3, 10);
    net.run_for(60_000);
    assert_eq!(net.hop(1, 2), Some(2));
    assert_eq!(net.hop(1, 3), None);
}
