//! `mesh_set_relay` on the node (spec §14.2): relaying for other nodes
//! switches on and off while the node runs, and the members follow once they
//! have the new route information.

use super::*;

/// Sends a packet from node 0 to node 2 and returns whether it arrived.
fn reaches_node_2(net: &mut Net) -> bool {
    let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
    send(net, 0, &packet);
    std::mem::take(&mut net.delivered) == vec![(2, packet)]
}

/// Ticks until node 0's next hop towards node 2 is `hop`.
fn follows_route_to(net: &mut Net, hop: u32) -> bool {
    for _ in 0..10 {
        if net.nodes[0].paths()[&102].next_hop == hop {
            return true;
        }
        net.tick(Duration::from_secs(1));
    }
    net.nodes[0].paths()[&102].next_hop == hop
}

fn relayed(net: &Net, node: usize) -> u64 {
    net.nodes[node].counters().relayed
}

fn route_flips_with_the_switch(secure: bool) {
    let mut net = square(secure);
    // The smaller first hop, node 1, relays by default.
    assert_eq!(net.nodes[0].paths()[&102].next_hop, 101);
    assert!(!net.nodes[1].own_info().features.avoid_relay_data);
    // In the secure mode the session set-up passes through the relay too,
    // so the counters are compared by what changed, not by exact values.
    let (first, third) = (relayed(&net, 1), relayed(&net, 3));
    assert!(reaches_node_2(&mut net));
    assert!(relayed(&net, 1) > first);
    assert_eq!(relayed(&net, 3), third);

    // Off: node 1 asks not to be chosen as a relay, node 0 takes node 3.
    let version = net.nodes[1].own_info().version;
    let now = net.now;
    net.nodes[1].set_relay(false, now);
    assert!(net.nodes[1].own_info().features.avoid_relay_data);
    assert_eq!(net.nodes[1].own_info().version, version + 1);
    assert!(follows_route_to(&mut net, 103));
    let (first, third) = (relayed(&net, 1), relayed(&net, 3));
    assert!(reaches_node_2(&mut net));
    assert_eq!(relayed(&net, 1), first);
    assert!(relayed(&net, 3) > third);

    // The same value again publishes nothing new.
    let now = net.now;
    net.nodes[1].set_relay(false, now);
    assert_eq!(net.nodes[1].own_info().version, version + 1);

    // On: node 1 is the first hop again.
    net.nodes[1].set_relay(true, now);
    assert!(!net.nodes[1].own_info().features.avoid_relay_data);
    assert!(follows_route_to(&mut net, 101));
    let (first, third) = (relayed(&net, 1), relayed(&net, 3));
    assert!(reaches_node_2(&mut net));
    assert!(relayed(&net, 1) > first);
    assert_eq!(relayed(&net, 3), third);
}

#[test]
fn switching_relay_off_and_on_moves_the_route_in_the_default_mode() {
    route_flips_with_the_switch(false);
}

#[test]
fn switching_relay_off_and_on_moves_the_route_in_the_secure_mode() {
    route_flips_with_the_switch(true);
}

/// With no other way round, a node that no longer relays drops what it
/// would have passed on, counts it, and still serves traffic for itself.
fn a_node_off_relay_drops_what_it_would_pass_on(secure: bool) {
    let mut net = three_in_a_row(secure);
    assert!(reaches_node_2(&mut net));
    let passed = relayed(&net, 1);
    assert!(passed > 0);
    let now = net.now;
    net.nodes[1].set_relay(false, now);
    for _ in 0..3 {
        net.tick(Duration::from_secs(1));
    }
    let unroutable = net.nodes[1].counters().unroutable;
    assert!(!reaches_node_2(&mut net));
    assert_eq!(relayed(&net, 1), passed);
    assert!(net.nodes[1].counters().unroutable > unroutable);
    // Node 1 stays a destination.
    let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 2]);
    send(&mut net, 0, &packet);
    assert_eq!(std::mem::take(&mut net.delivered), vec![(1, packet)]);
    // Back on, it passes traffic again.
    let now = net.now;
    net.nodes[1].set_relay(true, now);
    for _ in 0..3 {
        net.tick(Duration::from_secs(1));
    }
    assert!(reaches_node_2(&mut net));
    assert!(relayed(&net, 1) > passed);
}

#[test]
fn a_node_that_stopped_relaying_drops_transit_packets_in_the_default_mode() {
    a_node_off_relay_drops_what_it_would_pass_on(false);
}

#[test]
fn a_node_that_stopped_relaying_drops_transit_packets_in_the_secure_mode() {
    a_node_off_relay_drops_what_it_would_pass_on(true);
}
