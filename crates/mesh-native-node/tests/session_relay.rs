//! Two layers of sessions over a simulated network: A and C speak end to end
//! through forwarding frames that B carries in its link sessions (§§5.1 to 5.4).

#[allow(dead_code)]
#[path = "support/sim.rs"]
mod sim;

use mesh_native_graph::Prefix;
use mesh_native_node::{Event, LinkDrop, LocalIdentity, NodeConfig, Output, PacketDrop, SendError};
use sim::{identity, packet, Directory, Net};

const A: u32 = 1;
const B: u32 = 2;
const C: u32 = 3;
const D: u32 = 4;
/// What is left of a 1452-byte datagram behind a next hop: M − 35 − 12 − 35.
const RELAYED_MTU: usize = 1_370;

struct Trio {
    a: LocalIdentity,
    b: LocalIdentity,
    c: LocalIdentity,
}

impl Trio {
    fn new() -> Self {
        Self {
            a: identity(A),
            b: identity(B),
            c: identity(C),
        }
    }

    /// A, B and C at indices 0, 1 and 2. B hands frames on, C keeps a link to
    /// it, and A reaches C through it.
    fn net(&self, seed: u64) -> Net<'_> {
        let mut net = Net::new(&[&self.a, &self.b, &self.c], seed);
        net.restart(1, &self.b, relaying());
        let now = net.now;
        assert!(net.nodes[2].run(now, |manager, env| manager.connect(env, B)));
        net.run_for(1_000);
        let now = net.now;
        assert!(net.nodes[0].run(now, |manager, env| manager.set_next_hop(env, C, Some(B))));
        net
    }
}

fn relaying() -> NodeConfig {
    NodeConfig {
        relay_handoff: true,
        ..NodeConfig::default()
    }
}

fn connect(net: &mut Net<'_>, at: usize, to: u32) {
    let now = net.now;
    assert!(net.nodes[at].run(now, |manager, env| manager.connect(env, to)));
}

fn route(net: &mut Net<'_>, at: usize, to: u32, hop: Option<u32>) {
    let now = net.now;
    assert!(net.nodes[at].run(now, |manager, env| manager.set_next_hop(env, to, hop)));
}

/// An IPv4 packet of `len` bytes from `source`, otherwise like [`packet`].
fn sized(tag: u32, source: u8, len: usize) -> Vec<u8> {
    let mut packet = packet(tag);
    packet.resize(len, 0);
    packet[2..4].copy_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
    packet[14..16].copy_from_slice(&[source, 1]);
    packet
}

fn controls(net: &Net<'_>, at: usize) -> Vec<(u32, bool, Vec<u8>)> {
    net.nodes[at]
        .events
        .iter()
        .filter_map(|event| match event {
            Event::Control {
                peer,
                relayed,
                body,
            } => Some((*peer, *relayed, body.clone())),
            _ => None,
        })
        .collect()
}

fn send_control(net: &mut Net<'_>, at: usize, to: u32, body: &[u8]) -> Result<(), SendError> {
    let now = net.now;
    net.nodes[at].run(now, |manager, env| manager.send_control(env, to, body))
}

#[test]
fn a_session_runs_end_to_end_through_a_next_hop() {
    let trio = Trio::new();
    let mut net = trio.net(1);
    net.send(0, C, &packet(1)).unwrap();
    net.run_for(3_000);
    assert_eq!(net.nodes[2].packets(), vec![packet(1)]);
    assert!(net.nodes[0].events.contains(&Event::SessionUp { peer: C }));
    assert!(net.nodes[2].events.contains(&Event::SessionUp { peer: A }));
    // C has no next hop of its own and answers by the link that brought A.
    net.send(2, A, &packet(2)).unwrap();
    net.run_for(1_000);
    assert_eq!(net.nodes[0].packets(), vec![packet(2)]);
    assert!(net.nodes[1].packets().is_empty());
    for node in &net.nodes {
        assert_eq!(node.manager.link_dropped(LinkDrop::Source), 0);
        assert_eq!(node.manager.link_dropped(LinkDrop::Frame), 0);
    }
    // Both ends rekey through the relay.
    for round in 0..80 {
        net.send(0, C, &packet(100 + 2 * round)).unwrap();
        net.send(2, A, &packet(101 + 2 * round)).unwrap();
        net.run_for(5_000);
    }
    assert_eq!(net.nodes[0].packets().len(), 81);
    assert_eq!(net.nodes[2].packets().len(), 81);
}

#[test]
fn a_next_hop_takes_its_share_of_the_mtu() {
    let trio = Trio::new();
    let mut net = trio.net(2);
    assert_eq!(
        net.send(0, C, &sized(1, 0, RELAYED_MTU + 1)),
        Err(SendError::Mtu {
            available: RELAYED_MTU
        })
    );
    let largest = sized(2, 0, RELAYED_MTU);
    net.send(0, C, &largest).unwrap();
    net.run_for(3_000);
    assert_eq!(net.nodes[2].packets(), vec![largest.clone()]);
    net.send(0, C, &largest).unwrap();
    net.run_for(1_000);
    assert_eq!(net.nodes[2].packets().len(), 2);
}

#[test]
fn a_forwarded_handshake_fits_the_smallest_link() {
    let trio = Trio::new();
    let mut net = Net::new(&[&trio.a, &trio.b, &trio.c], 15);
    // 691 bytes of fragment data, 48 of envelope, 12 of frame and 35 of link.
    for (at, identity) in [&trio.a, &trio.b, &trio.c].into_iter().enumerate() {
        let small = NodeConfig {
            datagram_mtu: 786,
            ..relaying()
        };
        net.restart(at, identity, small);
    }
    connect(&mut net, 2, B);
    // B hands nothing to C before their link is confirmed, and A would only
    // try again after five seconds (§3.10).
    net.run_for(1_000);
    route(&mut net, 0, C, Some(B));
    net.send(0, C, &packet(1)).unwrap();
    net.run_for(3_000);
    assert_eq!(net.nodes[2].packets(), vec![packet(1)]);
    // A byte less carries no handshake, so the route is refused.
    let smaller = NodeConfig {
        datagram_mtu: 785,
        ..NodeConfig::default()
    };
    net.restart(0, &trio.a, smaller);
    let now = net.now;
    assert!(!net.nodes[0].run(now, |manager, env| manager.set_next_hop(env, C, Some(B))));
}

#[test]
fn rules_and_addresses_judge_the_end_to_end_peer() {
    let trio = Trio::new();
    let mut net = trio.net(3);
    let now = net.now;
    net.nodes[2].run(now, |manager, env| {
        let directory = manager.directory_mut();
        for rule in &mut directory.rules.rules {
            rule.forwarded_ok = false;
        }
        let member = directory.members.get_mut(&A).unwrap();
        member.vaddr4 = [10, 200, 0, 1];
        // A may also speak for 10.200.7.0/24, and B for the whole network.
        let mut gateway = [0; 16];
        gateway[..3].copy_from_slice(&[10, 200, 7]);
        member.allowed_src = vec![Prefix::new(4, 24, gateway).unwrap(), {
            let mut own = [0; 16];
            own[..4].copy_from_slice(&[10, 200, 0, 1]);
            Prefix::new(4, 32, own).unwrap()
        }];
        manager.directory_changed(env);
    });
    // A's own address counts as direct although a relay carried the packet.
    net.send(0, C, &packet(1)).unwrap();
    // A host behind A does not, so the plain rule does not let it in.
    net.send(0, C, &sized(2, 7, 64)).unwrap();
    // B's certificate lends A nothing.
    net.send(0, C, &sized(3, 9, 64)).unwrap();
    net.run_for(3_000);
    assert_eq!(net.nodes[2].packets(), vec![packet(1)]);
    assert_eq!(net.nodes[2].manager.dropped(PacketDrop::Denied), 1);
    assert_eq!(net.nodes[2].manager.dropped(PacketDrop::Source), 1);
}

#[test]
fn nothing_is_forwarded_without_the_hand_off() {
    let trio = Trio::new();
    let mut net = trio.net(4);
    net.restart(1, &trio.b, NodeConfig::default());
    net.send(0, C, &packet(1)).unwrap();
    net.run_for(91_000);
    assert!(net.nodes[2].packets().is_empty());
    assert!(net.nodes[1].manager.link_dropped(LinkDrop::Transit) > 0);
    assert!(net.nodes[0]
        .events
        .contains(&Event::AttemptFailed { peer: C }));
}

#[test]
fn a_dead_link_fails_the_peers_behind_it() {
    let trio = Trio::new();
    let mut net = Net::new(&[&trio.a, &trio.b, &trio.c], 5);
    net.link.loss_percent = 100;
    let now = net.now;
    assert!(net.nodes[0].run(now, |manager, env| manager.set_next_hop(env, C, Some(B))));
    net.send(0, C, &packet(1)).unwrap();
    net.run_for(91_000);
    assert_eq!(
        net.nodes[0].events,
        vec![
            Event::AttemptFailed { peer: B },
            Event::AttemptFailed { peer: C },
        ]
    );
    assert_eq!(net.send(0, C, &packet(2)), Err(SendError::Unreachable));
}

#[test]
fn next_hops_do_not_nest() {
    let trio = Trio::new();
    let mut net = trio.net(6);
    let now = net.now;
    net.nodes[0].run(now, |manager, env| {
        assert!(!manager.set_next_hop(env, A, Some(B)));
        assert!(!manager.set_next_hop(env, B, Some(B)));
        assert!(!manager.set_next_hop(env, B, Some(A)));
        // C is reached through B, so B cannot go behind another node, and
        // nothing can go behind C.
        assert!(!manager.set_next_hop(env, B, Some(C)));
        assert!(!manager.set_next_hop(env, 9, Some(B)));
        assert!(manager.set_next_hop(env, C, None));
    });
    // Directly again.
    net.send(0, C, &packet(1)).unwrap();
    net.run_for(3_000);
    assert_eq!(net.nodes[2].packets(), vec![packet(1)]);
}

#[test]
fn answers_follow_the_peer_to_another_relay() {
    let trio = Trio::new();
    let d = identity(D);
    let mut net = Net::new(&[&trio.a, &trio.b, &trio.c, &d], 11);
    net.restart(1, &trio.b, relaying());
    net.restart(3, &d, relaying());
    connect(&mut net, 2, B);
    connect(&mut net, 2, D);
    connect(&mut net, 0, D);
    // C's links have to be up before a relay can hand anything to it.
    net.run_for(1_000);
    route(&mut net, 0, C, Some(B));
    net.send(0, C, &packet(1)).unwrap();
    net.run_for(3_000);
    assert_eq!(net.nodes[2].packets(), vec![packet(1)]);
    // B stops forwarding, and A moves to D within the same session.
    net.restart(1, &trio.b, NodeConfig::default());
    route(&mut net, 0, C, Some(D));
    net.send(0, C, &packet(2)).unwrap();
    net.run_for(1_000);
    assert_eq!(net.nodes[2].packets(), vec![packet(1), packet(2)]);
    net.send(2, A, &packet(3)).unwrap();
    net.run_for(1_000);
    assert_eq!(net.nodes[0].packets(), vec![packet(3)]);
}

#[test]
fn a_next_hop_that_came_through_a_relay_gets_a_link_of_its_own() {
    let trio = Trio::new();
    let mut net = Net::new(&[&trio.a, &trio.b, &trio.c], 12);
    net.restart(1, &trio.b, relaying());
    net.restart(2, &trio.c, relaying());
    connect(&mut net, 2, A);
    connect(&mut net, 2, B);
    net.run_for(1_000);
    // B sets up its session with A through C, which leaves A no link to B.
    route(&mut net, 1, A, Some(C));
    connect(&mut net, 1, A);
    // Past the five seconds in which A leaves the next attempt to B (§3.10).
    net.run_for(6_000);
    assert!(net.nodes[0].events.contains(&Event::SessionUp { peer: B }));
    assert_eq!(send_control(&mut net, 0, B, &[0x01]), Err(SendError::Route));
    route(&mut net, 0, C, Some(B));
    // This one finds no link and is lost, but asks for it.
    net.send(0, C, &packet(1)).unwrap();
    net.run_for(3_000);
    assert_eq!(send_control(&mut net, 0, B, &[0x01]), Ok(()));
    net.send(0, C, &packet(2)).unwrap();
    net.run_for(1_000);
    assert_eq!(net.nodes[2].packets(), vec![packet(2)]);
}

#[test]
fn a_next_hop_that_leaves_the_graph_is_no_longer_used() {
    let trio = Trio::new();
    // Gone altogether, or an access node from now on (§9.1).
    let changes: [fn(&mut Directory); 2] = [
        |directory| {
            directory.members.remove(&B);
        },
        |directory| directory.access_nodes.push(B),
    ];
    for change in changes {
        let mut net = trio.net(13);
        net.send(0, C, &packet(1)).unwrap();
        net.run_for(3_000);
        let now = net.now;
        for at in [0, 2] {
            net.nodes[at].run(now, |manager, env| {
                change(manager.directory_mut());
                manager.directory_changed(env);
            });
        }
        // C has no relayed session left and reaches A directly, once it may
        // start an attempt after answering that of A (§3.10).
        net.send(2, A, &packet(2)).unwrap();
        net.run_for(8_000);
        assert_eq!(net.nodes[0].packets(), vec![packet(2)]);
    }
}

#[test]
fn repeating_a_next_hop_keeps_the_running_attempt() {
    let trio = Trio::new();
    let mut net = trio.net(14);
    net.send(0, C, &packet(1)).unwrap();
    for _ in 0..50 {
        route(&mut net, 0, C, Some(B));
        net.run_for(1);
    }
    assert_eq!(net.nodes[2].packets(), vec![packet(1)]);
}

#[test]
fn a_source_node_the_handshake_does_not_prove_is_refused() {
    let trio = Trio::new();
    let mut net = trio.net(7);
    // The relay passes the frames of A off as another node's. Its own ID would
    // not do: a node never relays a frame that names itself as the source.
    net.tamper = Some(|frame| {
        if frame[4..8] == A.to_le_bytes() {
            frame[4..8].copy_from_slice(&D.to_le_bytes());
        }
    });
    net.send(0, C, &packet(1)).unwrap();
    net.run_for(3_000);
    assert!(net.nodes[2].packets().is_empty());
    assert!(net.nodes[2].manager.link_dropped(LinkDrop::Source) > 0);
    assert!(!net.nodes[2].events.contains(&Event::SessionUp { peer: A }));
}

#[test]
fn control_messages_reach_only_the_session_that_may_carry_them() {
    let trio = Trio::new();
    let mut net = trio.net(8);
    net.send(0, C, &packet(1)).unwrap();
    net.run_for(3_000);
    // End to end: a path probe passes, a link probe does not leave.
    send_control(&mut net, 0, C, &[0x21, 7]).unwrap();
    assert_eq!(send_control(&mut net, 0, C, &[0x01]), Err(SendError::Route));
    // The manager's own types and reserved ones are not the host's to send.
    for refused in [0x20, 0x27, 0x28, 0x70, 0xff] {
        assert_eq!(
            send_control(&mut net, 0, C, &[refused]),
            Err(SendError::Packet)
        );
    }
    // Hop by hop.
    send_control(&mut net, 0, B, &[0x01, 1]).unwrap();
    net.run_for(1_000);
    assert_eq!(controls(&net, 2), vec![(A, true, vec![0x21, 7])]);
    assert_eq!(controls(&net, 1), vec![(A, false, vec![0x01, 1])]);
}

/// The link is judged by its own probes, whatever way packets take.
#[test]
fn a_linked_peer_behind_a_next_hop_still_gets_link_messages_directly() {
    let trio = Trio::new();
    let mut net = trio.net(15);
    connect(&mut net, 0, B);
    net.run_for(3_000);
    route(&mut net, 0, C, None);
    connect(&mut net, 0, C);
    net.run_for(6_000);
    route(&mut net, 0, C, Some(B));
    send_control(&mut net, 0, C, &[0x01, 7]).unwrap();
    send_control(&mut net, 0, C, &[0x21, 8]).unwrap();
    net.run_for(1_000);
    let seen = controls(&net, 2);
    assert!(seen.contains(&(A, false, vec![0x01, 7])));
    assert!(seen.contains(&(A, true, vec![0x21, 8])));
}

#[test]
fn a_rekey_keeps_the_link_of_a_peer_behind_a_next_hop() {
    let trio = Trio::new();
    let mut net = trio.net(16);
    connect(&mut net, 0, B);
    net.run_for(3_000);
    route(&mut net, 0, C, None);
    connect(&mut net, 0, C);
    net.run_for(6_000);
    route(&mut net, 0, C, Some(B));
    for round in 0..60 {
        // Link probes both ways, as routing sends them. A link that turned into
        // a relayed session would refuse them.
        send_control(&mut net, 0, C, &[0x01, 7]).unwrap();
        send_control(&mut net, 2, A, &[0x01, 7]).unwrap();
        net.send(0, C, &packet(round)).unwrap();
        net.run_for(5_000);
    }
    let up = Event::SessionUp { peer: C };
    let sessions = net.nodes[0].events.iter().filter(|&event| *event == up);
    assert!(sessions.count() >= 3, "no rekey");
    assert_eq!(net.nodes[2].packets().len(), 60);
}

#[test]
fn a_hop_by_hop_message_out_of_a_frame_is_dropped() {
    let trio = Trio::new();
    let mut net = trio.net(9);
    let now = net.now;
    assert!(net.nodes[0].run(now, |manager, env| manager.set_next_hop(env, C, None)));
    net.send(0, C, &packet(1)).unwrap();
    net.run_for(3_000);
    // A link probe sealed for the direct session with C, then slipped into a
    // frame that B carries.
    let now = net.now;
    let datagram = net.nodes[0].run(now, |manager, env| {
        manager.send_control(env, C, &[0x01]).unwrap();
        match manager.poll_output() {
            Some(Output::Transmit { datagram, .. }) => datagram,
            other => panic!("no datagram: {other:?}"),
        }
    });
    let mut frame = vec![1, 8, 0, 0];
    frame.extend_from_slice(&A.to_le_bytes());
    frame.extend_from_slice(&C.to_le_bytes());
    frame.extend_from_slice(&datagram);
    assert!(net.nodes[1].run(now, |manager, env| manager.relay(env, A, C, &frame)));
    // Neither back where it came from nor past its last hop.
    assert!(!net.nodes[1].run(now, |manager, env| manager.relay(env, C, C, &frame)));
    frame[1] = 1;
    assert!(!net.nodes[1].run(now, |manager, env| manager.relay(env, A, C, &frame)));
    let relayed = net.nodes[1].run(now, |manager, _| manager.poll_output());
    let Some(Output::Transmit { to, datagram }) = relayed else {
        panic!("nothing relayed");
    };
    assert_eq!(to, net.nodes[2].address);
    let from = net.nodes[1].address;
    net.nodes[2].run(now, |manager, env| {
        manager.handle_datagram(env, from, &datagram);
    });
    assert_eq!(net.nodes[2].manager.link_dropped(LinkDrop::ControlType), 1);
    assert!(controls(&net, 2).is_empty());
}

#[test]
fn control_messages_are_rate_limited_per_link_session() {
    let trio = Trio::new();
    let mut net = Net::new(&[&trio.a, &trio.b], 10);
    net.send(0, B, &packet(1)).unwrap();
    net.run_for(2_000);
    for _ in 0..450 {
        send_control(&mut net, 0, B, &[0x01]).unwrap();
    }
    net.run_for(1);
    assert_eq!(controls(&net, 1).len(), 400);
    assert_eq!(net.nodes[1].manager.link_dropped(LinkDrop::ControlRate), 50);
    // Data is not charged, and the budget refills at 200 a second.
    net.send(0, B, &packet(2)).unwrap();
    net.run_for(999);
    for _ in 0..250 {
        send_control(&mut net, 0, B, &[0x01]).unwrap();
    }
    net.run_for(1);
    assert_eq!(controls(&net, 1).len(), 600);
    assert!(net.nodes[1].packets().contains(&packet(2)));
}
