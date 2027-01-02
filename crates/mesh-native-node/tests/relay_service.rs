//! The relay of §9 over the simulated network: B forwards between A and C
//! through a [`RelayService`], and what it may not do.

#![cfg(feature = "relay")]

#[allow(dead_code)]
#[path = "support/sim.rs"]
mod sim;

use mesh_native_core::MonoMs;
use mesh_native_graph::Role;
use mesh_native_node::{
    Event, LocalIdentity, NodeConfig, RelayConfig, RelayDrop, RelayService, ReservationClient,
};
use sim::{identity, packet, Directory, Net};

const A: u32 = 1;
const B: u32 = 2;
const C: u32 = 3;
const D: u32 = 4;

/// Changes a frame the relay holds, as a malicious one would.
type Tamper = fn(&mut Vec<u8>);

struct Nodes {
    a: LocalIdentity,
    b: LocalIdentity,
    c: LocalIdentity,
    d: LocalIdentity,
}

impl Nodes {
    fn new() -> Self {
        Self {
            a: identity(A),
            b: identity(B),
            c: identity(C),
            d: identity(D),
        }
    }

    /// A, B, C and D at indices 0 to 3. B hands frames to the test, C keeps a
    /// link to it and A reaches C through it.
    fn net(&self, seed: u64) -> Net<'_> {
        let mut net = Net::new(&[&self.a, &self.b, &self.c, &self.d], seed);
        let relaying = NodeConfig {
            relay_handoff: true,
            ..NodeConfig::default()
        };
        net.restart(1, &self.b, relaying);
        net.hold_transit = true;
        let now = net.now;
        assert!(net.nodes[2].run(now, |manager, env| manager.connect(env, B)));
        net.run_for(1_000);
        let now = net.now;
        assert!(net.nodes[0].run(now, |manager, env| manager.set_next_hop(env, C, Some(B))));
        net
    }
}

fn service(config: RelayConfig) -> RelayService {
    RelayService::new(B, Role::FullRelay, config)
}

/// Runs the network with `relay` serving node B. Returns the frames B was
/// handed, as they came.
fn serve(
    net: &mut Net<'_>,
    relay: &mut RelayService,
    millis: u64,
    tamper: Option<Tamper>,
) -> Vec<Vec<u8>> {
    let mut seen = Vec::new();
    for _ in 0..millis {
        net.run_for(1);
        for mut event in std::mem::take(&mut net.nodes[1].events) {
            if let Event::Transit { frame, .. } = &mut event {
                seen.push(frame.clone());
                if let Some(tamper) = tamper {
                    tamper(frame);
                }
            }
            let now = net.now;
            net.nodes[1].run(now, |manager, env| {
                relay.handle_event(manager, env, event, Some)
            });
        }
    }
    seen
}

/// A data frame of `len` bytes that claims to come from `src`.
fn frame(src: u32, dst: u32, len: usize) -> Vec<u8> {
    let mut frame = vec![1, 8, 0, 0];
    frame.extend_from_slice(&src.to_le_bytes());
    frame.extend_from_slice(&dst.to_le_bytes());
    frame.resize(len, 0);
    frame[12] = 4;
    frame
}

/// The payload type of a frame without a source route.
fn is_data(frame: &[u8]) -> bool {
    frame.get(12) == Some(&4)
}

fn offer(
    relay: &mut RelayService,
    directory: &Directory,
    now: u64,
    from: u32,
    len: usize,
) -> Result<(), RelayDrop> {
    let to = if from == C { A } else { C };
    relay.offer(MonoMs(now), directory, from, frame(from, to, len), Some)
}

fn directory(nodes: &Nodes) -> Directory {
    Directory::of(&[&nodes.a, &nodes.b, &nodes.c, &nodes.d])
}

#[test]
fn a_relay_carries_only_ciphertext() {
    let nodes = Nodes::new();
    let mut net = nodes.net(1);
    let mut relay = service(RelayConfig::DESKTOP);
    let sent = packet(0xfeed_c0de);
    net.send(0, C, &sent).unwrap();
    let seen = serve(&mut net, &mut relay, 3_000, None);
    assert_eq!(net.nodes[2].packets(), vec![sent.clone()]);
    net.send(2, A, &sent).unwrap();
    let back = serve(&mut net, &mut relay, 1_000, None);
    assert_eq!(net.nodes[0].packets(), vec![sent.clone()]);
    // Neither the addresses nor the content show anywhere B can look.
    let inner = &sent[12..24];
    for frame in seen.iter().chain(&back) {
        assert!(!frame.windows(inner.len()).any(|bytes| bytes == inner));
    }
    assert!(seen.iter().any(|frame| is_data(frame)));
    assert!(net.nodes[1].packets().is_empty());
    let (packets, bytes) = relay.forwarded();
    assert!(packets > 0 && bytes > 0);
}

#[test]
fn a_malicious_relay_can_only_lose_packets() {
    let nodes = Nodes::new();
    let mut net = nodes.net(2);
    let mut relay = service(RelayConfig::DESKTOP);
    net.send(0, C, &packet(1)).unwrap();
    serve(&mut net, &mut relay, 3_000, None);

    // A flipped bit of the ciphertext.
    net.send(0, C, &packet(2)).unwrap();
    let flip: Tamper = |frame| {
        if let Some(last) = frame.last_mut() {
            *last ^= 1;
        }
    };
    serve(&mut net, &mut relay, 100, Some(flip));
    assert_eq!(net.nodes[2].packets(), vec![packet(1)]);

    // The same frame again, and one made up.
    net.send(0, C, &packet(3)).unwrap();
    let seen = serve(&mut net, &mut relay, 100, None);
    let replayed = seen.iter().find(|frame| is_data(frame)).unwrap().clone();
    let forged = frame(A, C, 80);
    let now = net.now;
    net.nodes[1].run(now, |manager, env| {
        assert!(manager.relay(env, A, C, &replayed));
        assert!(manager.relay(env, A, C, &forged));
    });
    serve(&mut net, &mut relay, 100, None);
    assert_eq!(net.nodes[2].packets(), vec![packet(1), packet(3)]);

    // The session survives all of it.
    net.send(0, C, &packet(4)).unwrap();
    serve(&mut net, &mut relay, 100, None);
    assert_eq!(
        net.nodes[2].packets(),
        vec![packet(1), packet(3), packet(4)]
    );
}

#[test]
fn a_source_without_a_reservation_gets_the_small_budget() {
    let nodes = Nodes::new();
    let directory = directory(&nodes);
    let mut relay = service(RelayConfig::DESKTOP);
    // 128 KiB holds 65 frames of 1977 bytes with 35 of their link session.
    for _ in 0..65 {
        offer(&mut relay, &directory, 0, A, 1_977).unwrap();
    }
    assert_eq!(
        offer(&mut relay, &directory, 0, A, 1_977),
        Err(RelayDrop::SourceRate)
    );
    // Another claimed source buys nothing; another link session has its own.
    assert_eq!(
        relay.offer(MonoMs(0), &directory, A, frame(D, C, 1_977), Some),
        Err(RelayDrop::SourceRate)
    );
    offer(&mut relay, &directory, 0, D, 1_977).unwrap();
    // 4 Mbit/s: 5000 bytes more after 10 ms.
    offer(&mut relay, &directory, 10, A, 1_977).unwrap();
    offer(&mut relay, &directory, 10, A, 1_977).unwrap();
    assert_eq!(
        offer(&mut relay, &directory, 10, A, 1_977),
        Err(RelayDrop::SourceRate)
    );
    assert_eq!(relay.dropped(RelayDrop::SourceRate), 3);
}

#[test]
fn the_node_and_the_queues_have_their_own_limits() {
    let nodes = Nodes::new();
    let directory = directory(&nodes);
    let mut relay = service(RelayConfig {
        total_bytes_per_sec: 1_000,
        ..RelayConfig::DESKTOP
    });
    // The least burst of the node is 64 KiB.
    for _ in 0..64 {
        offer(&mut relay, &directory, 0, A, 977).unwrap();
    }
    assert_eq!(
        offer(&mut relay, &directory, 0, D, 977),
        Err(RelayDrop::TotalRate)
    );

    // Sources without a reservation together get half of the node's 100 000
    // bytes, but no less than 64 KiB.
    let mut relay = service(RelayConfig {
        total_bytes_per_sec: 1_000_000,
        ..RelayConfig::DESKTOP
    });
    for _ in 0..64 {
        offer(&mut relay, &directory, 0, A, 977).unwrap();
    }
    assert_eq!(
        offer(&mut relay, &directory, 0, D, 977),
        Err(RelayDrop::TotalRate)
    );

    let mut relay = service(RelayConfig::DESKTOP);
    for _ in 0..128 {
        offer(&mut relay, &directory, 0, A, 100).unwrap();
    }
    assert_eq!(
        offer(&mut relay, &directory, 0, A, 100),
        Err(RelayDrop::QueueFull)
    );
}

#[test]
fn a_queued_frame_goes_stale() {
    let nodes = Nodes::new();
    let mut net = nodes.net(3);
    let mut relay = service(RelayConfig::DESKTOP);
    let now = net.now;
    offer(&mut relay, net.nodes[1].manager.directory(), now, A, 100).unwrap();
    net.nodes[1].run(now + 101, |manager, env| relay.pump(manager, env));
    assert_eq!(relay.dropped(RelayDrop::Stale), 1);
    assert_eq!(relay.forwarded(), (0, 0));
}

#[test]
fn source_sessions_are_bounded_and_forgotten() {
    let nodes = Nodes::new();
    let directory = directory(&nodes);
    let mut relay = service(RelayConfig {
        max_sources: 1,
        ..RelayConfig::DESKTOP
    });
    offer(&mut relay, &directory, 0, A, 100).unwrap();
    assert_eq!(
        offer(&mut relay, &directory, 109_999, D, 100),
        Err(RelayDrop::SourcesFull)
    );
    // A full table is not searched again for every frame.
    assert_eq!(
        offer(&mut relay, &directory, 110_000, D, 100),
        Err(RelayDrop::SourcesFull)
    );
    offer(&mut relay, &directory, 110_999, D, 100).unwrap();
}

#[test]
fn source_state_goes_without_traffic() {
    let nodes = Nodes::new();
    let directory = directory(&nodes);
    let mut relay = service(RelayConfig::DESKTOP);
    assert_eq!(relay.next_deadline(), None);
    offer(&mut relay, &directory, 9_999, A, 100).unwrap();
    while let Some(at) = relay.next_deadline() {
        assert!(at.0 <= 9_999 + 120_000);
        relay.tick(at);
    }
}

#[test]
fn tiny_frames_do_not_stretch_a_budget() {
    let nodes = Nodes::new();
    let directory = directory(&nodes);
    // 64 KiB for the whole node, and only 48 bytes a frame if 35 are charged.
    let mut relay = service(RelayConfig {
        total_bytes_per_sec: 0,
        ..RelayConfig::DESKTOP
    });
    let taken = (0..2_000)
        .filter(|&at| {
            // A route of its own for each frame keeps the queues apart.
            let hop = 100 + at / 100;
            let tiny = frame(A, C, 13);
            relay
                .offer(MonoMs(0), &directory, A, tiny, |_| Some(hop))
                .is_ok()
        })
        .count();
    assert_eq!(taken, 1_365);
}

#[test]
fn only_eligible_frames_are_queued() {
    let nodes = Nodes::new();
    let mut directory = directory(&nodes);
    let mut relay = service(RelayConfig::DESKTOP);
    let mut refused = |directory: &Directory, from: u32, frame: Vec<u8>| {
        relay
            .offer(MonoMs(0), directory, from, frame, Some)
            .unwrap_err()
    };
    assert_eq!(
        refused(&directory, 9, frame(9, C, 100)),
        RelayDrop::Ineligible
    );
    assert_eq!(refused(&directory, A, frame(A, A, 100)), RelayDrop::Loop);
    assert_eq!(refused(&directory, A, frame(B, C, 100)), RelayDrop::Loop);
    assert_eq!(
        refused(&directory, A, frame(A, B, 100)),
        RelayDrop::Waypoint
    );
    assert_eq!(refused(&directory, A, vec![1; 5]), RelayDrop::Malformed);
    let mut spent = frame(A, C, 100);
    spent[1] = 1;
    assert_eq!(refused(&directory, A, spent), RelayDrop::Ttl);
    // An access node takes its own frames and is no next hop.
    directory.access_nodes.push(D);
    let through_d = relay.offer(MonoMs(0), &directory, A, frame(A, C, 100), |_| Some(D));
    assert_eq!(through_d, Err(RelayDrop::NoRoute));
    relay
        .offer(MonoMs(0), &directory, A, frame(A, D, 100), Some)
        .unwrap();
}

#[test]
fn the_role_and_the_local_switch_decide_who_relays() {
    let with = |enabled| RelayConfig {
        enabled,
        ..RelayConfig::DESKTOP
    };
    let relays = |role, enabled| RelayService::new(B, role, with(enabled)).enabled();
    assert!(relays(Role::Relay, None));
    assert!(relays(Role::FullBorder, None));
    assert!(relays(Role::FullRelay, None));
    assert!(!relays(Role::Full, None));
    assert!(relays(Role::Full, Some(true)));
    assert!(!relays(Role::Relay, Some(false)));
    assert!(!relays(Role::Access, Some(true)));
}

#[test]
fn an_access_node_is_never_a_next_hop() {
    let nodes = Nodes::new();
    let mut net = Net::new(&[&nodes.a, &nodes.b, &nodes.c], 4);
    let now = net.now;
    net.nodes[0].run(now, |manager, env| {
        manager.directory_mut().access_nodes.push(B);
        assert!(!manager.set_next_hop(env, C, Some(B)));
    });
}

/// C asks B for a reservation and both ends handle the answer.
fn reserve(net: &mut Net<'_>, relay: &mut RelayService, client: &mut ReservationClient) {
    let now = net.now;
    client.want(MonoMs(now), B, 0);
    net.nodes[2].run(now, |manager, env| client.pump(manager, env));
    serve(net, relay, 100, None);
    let now = MonoMs(net.now);
    for event in std::mem::take(&mut net.nodes[2].events) {
        client.handle_event(now, event);
    }
}

#[test]
fn a_reservation_raises_the_budget() {
    let nodes = Nodes::new();
    let mut net = nodes.net(5);
    let mut relay = service(RelayConfig::DESKTOP);
    let mut client = ReservationClient::default();
    reserve(&mut net, &mut relay, &mut client);
    assert_eq!(client.active(MonoMs(net.now), B), Some(16_000));
    assert_eq!(relay.reservations(), 1);
    // 512 KiB holds 260 frames of 1977 bytes with 35 of their link session.
    let now = net.now;
    let mut taken = 0;
    for _ in 0..300 {
        let directory = net.nodes[1].manager.directory();
        taken += u32::from(offer(&mut relay, directory, now, C, 1_977).is_ok());
        net.nodes[1].run(now, |manager, env| relay.pump(manager, env));
    }
    assert_eq!(taken, 260);
    assert_eq!(relay.dropped(RelayDrop::SourceRate), 40);
}

#[test]
fn a_relay_without_room_refuses() {
    let nodes = Nodes::new();
    for config in [
        RelayConfig {
            max_reservations: 0,
            ..RelayConfig::DESKTOP
        },
        RelayConfig {
            enabled: Some(false),
            ..RelayConfig::DESKTOP
        },
    ] {
        let mut net = nodes.net(6);
        let mut relay = service(config);
        let mut client = ReservationClient::default();
        reserve(&mut net, &mut relay, &mut client);
        assert_eq!(client.active(MonoMs(net.now), B), None);
        assert_eq!(relay.reservations(), 0);
        // Asked again a minute later, not at once.
        assert!(client.next_deadline().unwrap().0 >= net.now + 59_000);
    }
}

#[test]
fn a_source_over_its_rate_is_told_once_a_second() {
    let nodes = Nodes::new();
    let mut net = nodes.net(7);
    let mut relay = service(RelayConfig {
        total_bytes_per_sec: 0,
        ..RelayConfig::DESKTOP
    });
    // Nothing refills the node's 64 KiB, which these 33 frames use up.
    for at in 0..33 {
        let directory = net.nodes[1].manager.directory();
        let _ = offer(&mut relay, directory, at, D, 1_977);
    }
    let now = net.now;
    let events: Vec<_> = (0..3)
        .map(|_| Event::Transit {
            from: C,
            frame: frame(C, A, 1_977),
        })
        .collect();
    net.nodes[1].run(now, |manager, env| {
        for event in events {
            relay.handle_event(manager, env, event, Some);
        }
    });
    net.run_for(100);
    let busy = net.nodes[2]
        .events
        .iter()
        .filter(|event| matches!(event, Event::Control { body, .. } if body == &[0x42]))
        .count();
    assert_eq!(relay.dropped(RelayDrop::TotalRate), 4);
    assert_eq!(busy, 1);
}
