//! Property tests of the session manager over a simulated datagram network.

#[path = "support/sim.rs"]
mod sim;

use std::collections::BTreeSet;
use std::net::SocketAddr;

use mesh_native_core::admission::HandshakeMac;
use mesh_native_core::fragment::{Carrier, Fragments, MessageKind};
use mesh_native_node::{Event, LocalIdentity, NodeConfig, Output, PacketDrop, SendError};
use sim::{address, identity, key, packet, Link, Member, Net};

const A: u32 = 1;
const B: u32 = 2;
const C: u32 = 3;

fn pair() -> (LocalIdentity, LocalIdentity) {
    (identity(A), identity(B))
}

/// Both directions deliver a fresh packet.
fn assert_connected(net: &mut Net<'_>, tag: u32) {
    net.send(0, B, &packet(tag)).unwrap();
    net.run_for(2_000);
    net.send(1, A, &packet(tag + 1)).unwrap();
    net.run_for(2_000);
    assert!(net.nodes[1].packets().contains(&packet(tag)));
    assert!(net.nodes[0].packets().contains(&packet(tag + 1)));
}

fn assert_no_duplicates(net: &Net<'_>) {
    for node in &net.nodes {
        let packets = node.packets();
        let unique: BTreeSet<&Vec<u8>> = packets.iter().collect();
        assert_eq!(unique.len(), packets.len());
    }
}

#[test]
fn a_queued_packet_follows_the_handshake() {
    let (a, b) = pair();
    let mut net = Net::new(&[&a, &b], 1);
    net.send(0, B, &packet(1)).unwrap();
    net.run_for(2_000);
    assert_eq!(net.nodes[1].packets(), vec![packet(1)]);
    assert_eq!(net.nodes[0].sessions_up(), 1);
    assert_eq!(net.nodes[1].sessions_up(), 1);
    assert_connected(&mut net, 10);
}

#[test]
fn loss_reordering_and_duplication_are_survived() {
    let (a, b) = pair();
    for seed in 1..=6 {
        let mut net = Net::new(&[&a, &b], seed);
        net.link = Link {
            loss_percent: 25,
            duplicate_percent: 15,
            max_delay_ms: 300,
        };
        for round in 0..60 {
            // A failed window may refuse packets for a while; that is allowed.
            let _ = net.send(0, B, &packet(2 * round));
            let _ = net.send(1, A, &packet(2 * round + 1));
            net.run_for(1_000);
        }
        assert_no_duplicates(&net);
        net.link = Link::CLEAN;
        // Past any open window, cooldown and rekey.
        net.run_for(200_000);
        assert_connected(&mut net, 1_000);
        net.run_for(15_000);
        assert_connected(&mut net, 2_000);
        assert_no_duplicates(&net);
    }
}

#[test]
fn simultaneous_initiation_leaves_one_session() {
    let (a, b) = pair();
    for seed in 1..=8 {
        let mut net = Net::new(&[&a, &b], seed);
        net.send(0, B, &packet(1)).unwrap();
        net.send(1, A, &packet(2)).unwrap();
        net.run_for(3_000);
        assert_eq!(net.nodes[0].sessions_up(), 1, "seed {seed}");
        assert_eq!(net.nodes[1].sessions_up(), 1, "seed {seed}");
        assert_eq!(net.nodes[1].packets(), vec![packet(1)]);
        assert_eq!(net.nodes[0].packets(), vec![packet(2)]);
    }
}

#[test]
fn rekeying_loses_nothing() {
    let (a, b) = pair();
    let mut net = Net::new(&[&a, &b], 3);
    let rounds = 80;
    for round in 0..rounds {
        net.send(0, B, &packet(2 * round)).unwrap();
        net.send(1, A, &packet(2 * round + 1)).unwrap();
        net.run_for(5_000);
    }
    assert_eq!(net.nodes[0].packets().len(), rounds as usize);
    assert_eq!(net.nodes[1].packets().len(), rounds as usize);
    // One session every two minutes over 400 seconds.
    assert!(net.nodes[0].sessions_up() >= 3);
    assert_no_duplicates(&net);
}

#[test]
fn a_restarted_peer_that_speaks_first_reconnects_at_once() {
    let (a, b) = pair();
    for restarted in [0, 1] {
        let mut net = Net::new(&[&a, &b], 4);
        assert_connected(&mut net, 1);
        net.run_for(10_000);
        let identity = if restarted == 0 { &a } else { &b };
        net.restart(restarted, identity, NodeConfig::default());
        let peer = if restarted == 0 { B } else { A };
        net.send(restarted, peer, &packet(50)).unwrap();
        net.run_for(2_000);
        assert!(net.nodes[1 - restarted].packets().contains(&packet(50)));
        assert_connected(&mut net, 60);
    }
}

#[test]
fn a_restarted_peer_is_recovered_by_the_next_rekey() {
    let (a, b) = pair();
    let mut net = Net::new(&[&a, &b], 5);
    assert_connected(&mut net, 1);
    net.restart(1, &b, NodeConfig::default());
    for round in 0..40 {
        net.send(0, B, &packet(100 + round)).unwrap();
        net.run_for(5_000);
    }
    assert!(net.nodes[1].packets().contains(&packet(139)));
    assert_connected(&mut net, 500);
}

#[test]
fn an_unreachable_peer_fails_the_window_and_cools_down() {
    let (a, b) = pair();
    let mut net = Net::new(&[&a, &b], 6);
    net.link.loss_percent = 100;
    net.send(0, B, &packet(1)).unwrap();
    net.run_for(89_000);
    assert!(net.nodes[0].events.is_empty());
    net.run_for(2_000);
    assert_eq!(net.nodes[0].events, vec![Event::AttemptFailed { peer: B }]);
    assert_eq!(net.send(0, B, &packet(2)), Err(SendError::Unreachable));
    net.run_for(30_000);
    net.link = Link::CLEAN;
    net.send(0, B, &packet(3)).unwrap();
    net.run_for(2_000);
    // What was queued for the failed window is gone.
    assert_eq!(net.nodes[1].packets(), vec![packet(3)]);
}

#[test]
fn removing_a_member_closes_its_sessions() {
    let (a, b) = pair();
    let mut net = Net::new(&[&a, &b], 7);
    assert_connected(&mut net, 1);
    let now = net.now;
    net.nodes[0].run(now, |manager, env| {
        manager.directory_mut().members.remove(&B);
        manager.directory_changed(env);
    });
    assert_eq!(net.send(0, B, &packet(10)), Err(SendError::UnknownPeer));
    net.send(1, A, &packet(11)).unwrap();
    net.run_for(200_000);
    assert!(!net.nodes[0].packets().contains(&packet(11)));
}

#[test]
fn a_new_address_is_validated_then_used() {
    let (a, b) = pair();
    let mut net = Net::new(&[&a, &b], 8);
    assert_connected(&mut net, 1);
    net.nodes[0].address = SocketAddr::from(([198, 51, 100, 7], 4100));
    net.send(0, B, &packet(10)).unwrap();
    net.run_for(1_000);
    net.send(1, A, &packet(11)).unwrap();
    net.run_for(1_000);
    assert!(net.nodes[0].packets().contains(&packet(11)));
}

#[test]
fn a_rotating_node_still_answers_its_previous_key() {
    let (a, b) = pair();
    let mut rotated = identity(B);
    rotated.current = key(B, 9);
    rotated.previous = Some(key(B, B as u8));
    let mut net = Net::new(&[&a, &b], 9);
    let now = net.now;
    // The rest of the network has not seen the new key yet.
    assert!(net.nodes[1].run(now, |manager, env| manager.set_identity(env, &rotated)));
    net.send(0, B, &packet(1)).unwrap();
    net.run_for(2_000);
    assert_eq!(net.nodes[1].packets(), vec![packet(1)]);
}

#[test]
fn a_node_answers_the_key_of_a_certificate_it_does_not_use_yet() {
    let (a, b) = pair();
    let next = key(B, 9);
    let mut net = Net::new(&[&a, &b], 9);
    let now = net.now;
    net.nodes[1].run(now, |manager, env| manager.accept_key(env, Some(&next)));
    // The other node's graph lists the new key already.
    net.nodes[0].run(now, |manager, env| {
        let members = &mut manager.directory_mut().members;
        let member = members.get_mut(&B).unwrap();
        member.static_public = next.secret.public_key();
        member.certificates = vec![next.certificate.clone()];
        manager.directory_changed(env);
    });
    net.send(0, B, &packet(1)).unwrap();
    net.run_for(2_000);
    assert_eq!(net.nodes[1].packets(), vec![packet(1)]);
}

#[test]
fn packets_that_cannot_be_carried_are_refused() {
    let (a, b) = pair();
    let mut net = Net::new(&[&a, &b], 10);
    assert_eq!(net.send(0, B, &[]), Err(SendError::Packet));
    let mut oversize = packet(1);
    oversize.resize(1_418, 0);
    assert_eq!(
        net.send(0, B, &oversize),
        Err(SendError::Mtu { available: 1_417 })
    );
    assert_eq!(net.send(0, 99, &packet(1)), Err(SendError::UnknownPeer));
}

#[test]
fn an_old_unanswered_initiation_does_not_block_the_peer() {
    let (a, b) = pair();
    let mut net = Net::new(&[&a, &b], 11);
    // The smaller node has a dead address for the larger one.
    net.nodes[0].run(0, |manager, env| {
        let members = &mut manager.directory_mut().members;
        members.get_mut(&B).unwrap().endpoint = SocketAddr::from(([203, 0, 113, 9], 4000));
        manager.directory_changed(env);
    });
    net.send(0, B, &packet(1)).unwrap();
    // The retries fall in 4 to 6 and 12 to 18 seconds.
    net.run_for(11_500);
    net.send(1, A, &packet(2)).unwrap();
    net.run_for(400);
    assert_eq!(net.nodes[0].packets(), vec![packet(2)]);
    assert_eq!(net.nodes[1].packets(), vec![packet(1)]);
}

#[test]
fn an_idle_peer_makes_room_for_another() {
    let (a, b, c) = (identity(A), identity(B), identity(C));
    let mut net = Net::new(&[&a, &b, &c], 12);
    let quiet = NodeConfig {
        persistent_keepalive_secs: 0,
        ..NodeConfig::default()
    };
    net.restart(
        0,
        &a,
        NodeConfig {
            max_peers: 1,
            ..quiet
        },
    );
    net.restart(1, &b, quiet);
    net.send(0, B, &packet(1)).unwrap();
    net.run_for(2_000);
    assert_eq!(net.nodes[1].packets(), vec![packet(1)]);
    assert_eq!(net.send(0, C, &packet(2)), Err(SendError::UnknownPeer));
    // Without traffic or persistent keepalives the session runs out.
    net.run_for(200_000);
    net.send(0, C, &packet(3)).unwrap();
    net.run_for(2_000);
    assert_eq!(net.nodes[2].packets(), vec![packet(3)]);
}

#[test]
fn a_responder_cannot_crowd_out_other_answers() {
    let (a, b, c) = (identity(A), identity(B), identity(C));
    let mut net = Net::new(&[&a, &b, &c], 13);
    let initiator = &mut net.nodes[0];
    initiator
        .run(0, |manager, env| manager.send(env, C, &packet(1)))
        .unwrap();
    let Some(Output::Transmit { datagram, .. }) = initiator.manager.poll_output() else {
        panic!("no message 1");
    };
    let index = u32::from_le_bytes(datagram[4..8].try_into().unwrap());
    // First fragments only, each of which would hold a slot.
    let mac = HandshakeMac::new(&a.network_id, &a.current.secret.public_key());
    for sender in 1..=64 {
        let message = [0; 1_400];
        let carrier = Carrier::Datagram { mtu: 1_200 };
        let first = Fragments::new(MessageKind::Response, sender, index, &message, carrier)
            .and_then(|mut fragments| fragments.next())
            .unwrap();
        let mut buffer = [0; 1_200];
        let forged = first
            .write(&mut buffer, |bytes| mac.mac1(bytes), |_| [0; 16])
            .unwrap();
        initiator.run(0, |manager, env| {
            manager.handle_datagram(env, address(C), forged);
        });
    }
    net.send(0, B, &packet(2)).unwrap();
    net.run_for(500);
    assert_eq!(net.nodes[1].packets(), vec![packet(2)]);
}

#[test]
fn unreachable_peers_do_not_block_a_rekey() {
    let (a, b) = pair();
    let mut net = Net::new(&[&a, &b], 14);
    assert_connected(&mut net, 1);
    // Just before the rekey at 120 seconds, fill the attempt pool with members
    // that never answer.
    net.run_for(100_000);
    let now = net.now;
    net.nodes[0].run(now, |manager, env| {
        for node in 10..18 {
            let member = manager.directory().members[&B].clone();
            let member = Member {
                static_public: key(node, node as u8).secret.public_key(),
                endpoint: address(node),
                ..member
            };
            manager.directory_mut().members.insert(node, member);
        }
        manager.directory_changed(env);
        for node in 10..18 {
            manager.send(env, node, &packet(node)).unwrap();
        }
    });
    net.run_for(25_000);
    net.send(0, B, &packet(10)).unwrap();
    net.run_for(2_000);
    assert_eq!(net.nodes[0].sessions_up(), 2);
}

#[test]
fn a_forged_source_or_a_denied_packet_never_reaches_the_host() {
    let (a, b) = pair();
    let mut net = Net::new(&[&a, &b], 15);
    let mut outside = packet(1);
    outside[12] = 11;
    assert_eq!(net.send(0, B, &outside), Err(SendError::Address));
    let mut elsewhere = packet(2);
    elsewhere[16..20].copy_from_slice(&[192, 168, 0, 1]);
    assert_eq!(net.send(0, B, &elsewhere), Err(SendError::Route));
    // A private source outside what A's certificate allows.
    let mut forged = packet(3);
    forged[12..16].copy_from_slice(&[192, 168, 0, 1]);
    net.send(0, B, &forged).unwrap();
    net.run_for(2_000);
    assert!(net.nodes[1].packets().is_empty());
    assert_eq!(net.nodes[1].manager.dropped(PacketDrop::Source), 1);
    let now = net.now;
    net.nodes[1].run(now, |manager, env| {
        manager.directory_mut().rules.rules.clear();
        manager.directory_changed(env);
    });
    net.send(0, B, &packet(4)).unwrap();
    net.run_for(2_000);
    assert!(net.nodes[1].packets().is_empty());
    assert_eq!(net.nodes[1].manager.dropped(PacketDrop::Denied), 1);
}
