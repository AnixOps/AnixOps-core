//! The TCP carrier of the session manager over simulated connections (§7.2),
//! with UDP blocked.
#![cfg(feature = "tcp")]

#[allow(dead_code)]
#[path = "support/sim.rs"]
mod sim;

use std::collections::BTreeMap;
use std::net::SocketAddr;

use mesh_native_core::admission::AdmissionConfig;
use mesh_native_node::{ConnectionId, Event, LocalIdentity, NodeConfig, Output};
use sim::{address, identity, packet, Net};

const A: u32 = 1;
const B: u32 = 2;
const STEP_MS: u64 = 100;

/// Delivers stream bytes at once and in order; every datagram is lost.
struct Pipes<'key> {
    net: Net<'key>,
    /// Both ends of each connection.
    ends: BTreeMap<(usize, ConnectionId), (usize, ConnectionId)>,
    dials: u16,
    now: u64,
    /// Frames of this packet type are lost on their way.
    lose: Option<u8>,
    /// The other end does not learn that this node closed a connection.
    silent: Option<usize>,
}

impl<'key> Pipes<'key> {
    fn new(identities: &[&'key LocalIdentity]) -> Self {
        Self {
            net: Net::new(identities, 21),
            ends: BTreeMap::new(),
            dials: 0,
            now: 0,
            lose: None,
            silent: None,
        }
    }

    fn pump(&mut self) {
        let mut busy = true;
        while busy {
            busy = false;
            for at in 0..self.net.nodes.len() {
                if let Some(output) = self.net.nodes[at].manager.poll_output() {
                    busy = true;
                    self.carry(at, output);
                }
            }
        }
    }

    fn carry(&mut self, at: usize, output: Output) {
        let now = self.now;
        match output {
            Output::Event(event) => self.net.nodes[at].events.push(event),
            Output::Transmit { .. } => {}
            Output::Connect { connection, to } => self.open(at, connection, to),
            Output::Stream { connection, bytes } => {
                let Some(&(far, id)) = self.ends.get(&(at, connection)) else {
                    return;
                };
                // The type follows the two bytes of length.
                if bytes.get(2).copied() == self.lose {
                    return;
                }
                // Split, as a stream may split anywhere.
                for part in bytes.chunks(700) {
                    self.net.nodes[far].run(now, |manager, env| {
                        manager.handle_stream(env, id, part);
                    });
                }
            }
            Output::Disconnect { connection } => {
                if self.silent == Some(at) {
                    return;
                }
                if let Some((far, id)) = self.ends.remove(&(at, connection)) {
                    self.ends.remove(&(far, id));
                    self.net.nodes[far].run(now, |manager, env| manager.tcp_closed(env, id));
                }
            }
        }
    }

    fn open(&mut self, at: usize, connection: ConnectionId, to: SocketAddr) {
        let now = self.now;
        self.dials += 1;
        let source = SocketAddr::new(self.net.nodes[at].address.ip(), 50_000 + self.dials);
        let far = self.net.nodes.iter().position(|node| node.address == to);
        let accepted = far.and_then(|far| {
            let id = self.net.nodes[far].run(now, |manager, env| manager.tcp_accept(env, source));
            Some((far, id?))
        });
        match accepted {
            Some((far, id)) => {
                self.ends.insert((at, connection), (far, id));
                self.ends.insert((far, id), (at, connection));
                self.net.nodes[at].run(now, |manager, env| manager.tcp_opened(env, connection));
            }
            None => {
                self.net.nodes[at].run(now, |manager, env| manager.tcp_closed(env, connection));
            }
        }
    }

    fn run_for(&mut self, millis: u64) {
        let end = self.now + millis;
        self.pump();
        while self.now < end {
            self.now += STEP_MS;
            let now = self.now;
            for node in &mut self.net.nodes {
                node.run(now, |manager, env| manager.tick(env));
            }
            self.pump();
        }
    }

    fn send(&mut self, from: usize, to: u32, packet: &[u8]) {
        let now = self.now;
        let _ = self.net.nodes[from].run(now, |manager, env| manager.send(env, to, packet));
        self.pump();
    }

    fn fall_back(&mut self) -> Option<ConnectionId> {
        let now = self.now;
        let id = self.net.nodes[0].run(now, |manager, env| manager.connect_tcp(env, B, address(B)));
        self.pump();
        id
    }
}

/// A certificate large enough that message 1 exceeds an ordinary frame.
fn with_large_certificate(node: u32) -> LocalIdentity {
    let mut identity = identity(node);
    identity.current.certificate.resize(746, 7);
    identity
}

fn exchange(pipes: &mut Pipes<'_>, rounds: u32) {
    for round in 0..rounds {
        pipes.send(0, B, &packet(2 * round));
        pipes.send(1, A, &packet(2 * round + 1));
        pipes.run_for(5_000);
    }
    assert_eq!(pipes.net.nodes[0].packets().len(), rounds as usize);
    assert_eq!(pipes.net.nodes[1].packets().len(), rounds as usize);
}

#[test]
fn a_blocked_peer_is_reached_and_rekeyed_on_one_connection() {
    for (a, b) in [
        (identity(A), identity(B)),
        (with_large_certificate(A), with_large_certificate(B)),
    ] {
        let mut pipes = Pipes::new(&[&a, &b]);
        pipes.send(0, B, &packet(1_000));
        let first = pipes.fall_back().unwrap();
        pipes.run_for(1_000);
        assert_eq!(pipes.net.nodes[1].packets(), vec![packet(1_000)]);
        pipes.net.nodes[1].events.clear();
        exchange(&mut pipes, 80);
        // A new session every two minutes, all on the first connection.
        assert!(pipes.net.nodes[0].sessions_up() >= 3);
        assert_eq!(pipes.fall_back(), Some(first));
        assert_eq!(pipes.dials, 1);
        assert_eq!(pipes.net.nodes[1].manager.discarded_frames(), 0);
    }
}

#[test]
fn closing_the_connection_ends_its_sessions() {
    let (a, b) = (identity(A), identity(B));
    let mut pipes = Pipes::new(&[&a, &b]);
    let id = pipes.fall_back().unwrap();
    pipes.run_for(1_000);
    assert_eq!(
        pipes.net.nodes[0].events,
        vec![Event::SessionUp { peer: B }]
    );
    let now = pipes.now;
    pipes.net.nodes[0].run(now, |manager, env| manager.tcp_closed(env, id));
    pipes.run_for(1_000);
    pipes.send(1, A, &packet(1));
    pipes.run_for(1_000);
    assert!(pipes.net.nodes[0].packets().is_empty());
}

#[test]
fn an_accepted_connection_without_a_handshake_is_closed_in_time() {
    let (a, b) = (identity(A), identity(B));
    let mut pipes = Pipes::new(&[&a, &b]);
    // Message 1 arrives, the packet that would confirm the session does not.
    pipes.lose = Some(4);
    pipes.fall_back().unwrap();
    pipes.run_for(29_000);
    assert!(!pipes.ends.is_empty());
    pipes.run_for(2_000);
    assert!(pipes.ends.is_empty());
}

#[test]
fn an_expired_binding_gives_an_accepted_connection_a_new_time_limit() {
    let (a, b) = (identity(A), identity(B));
    let mut pipes = Pipes::new(&[&a, &b]);
    pipes.fall_back().unwrap();
    pipes.run_for(1_000);
    // No further handshake gets through, and the accepting end does not hear
    // that the dialler gave up.
    pipes.lose = Some(1);
    pipes.silent = Some(0);
    // Data keeps the connection from going idle until the session expires.
    for round in 0..35 {
        pipes.send(0, B, &packet(round));
        pipes.run_for(5_000);
    }
    // The binding ran out at 180 seconds.
    pipes.run_for(30_000);
    assert!(!pipes.ends.is_empty(), "closed before its time");
    pipes.run_for(10_000);
    assert!(pipes.ends.is_empty());
}

#[test]
fn a_next_hop_closes_the_dialled_connection_with_its_session() {
    let (a, b, c) = (identity(A), identity(B), identity(3));
    let mut pipes = Pipes::new(&[&a, &b, &c]);
    pipes.fall_back().unwrap();
    pipes.run_for(1_000);
    assert!(!pipes.ends.is_empty());
    let now = pipes.now;
    assert!(pipes.net.nodes[0].run(now, |manager, env| manager.set_next_hop(env, B, Some(3))));
    pipes.pump();
    assert!(pipes.ends.is_empty());
}

/// The outputs of one node after bytes on a fresh inbound connection.
fn answer_to(net: &mut Net<'_>, port: u16, bytes: &[u8]) -> Vec<Output> {
    let from = SocketAddr::new(address(A).ip(), port);
    let node = &mut net.nodes[1];
    let id = node
        .run(0, |manager, env| manager.tcp_accept(env, from))
        .unwrap();
    node.run(0, |manager, env| manager.handle_stream(env, id, bytes));
    std::iter::from_fn(|| node.manager.poll_output()).collect()
}

#[test]
fn a_connection_that_does_not_open_with_message_one_is_closed() {
    let (a, b) = (identity(A), identity(B));
    let mut net = Net::new(&[&a, &b], 22);
    let mut large_data = 2_100_u16.to_le_bytes().to_vec();
    large_data.push(4);
    // Longer than any message: 2 bytes of length, then 2128 of frame.
    let mut oversized = vec![0x50, 0x08, 1, 0];
    oversized.resize(2_130, 0);
    let frames: [&[u8]; 5] = [
        &[0, 0],
        &[3, 0, 4, 0, 0],
        &[0x99, 0x08],
        &large_data,
        &oversized,
    ];
    for (port, frame) in (1..).zip(frames) {
        let outputs = answer_to(&mut net, port, frame);
        assert!(
            matches!(outputs[..], [Output::Disconnect { .. }]),
            "{port}: {outputs:?}"
        );
    }
}

#[test]
fn inbound_connections_are_limited_and_time_out() {
    let (a, b) = (identity(A), identity(B));
    let mut net = Net::new(&[&a, &b], 23);
    let from = |port| SocketAddr::new(address(A).ip(), port);
    let node = &mut net.nodes[1];
    let accept = |node: &mut sim::Node<'_>, now, port| {
        node.run(now, |manager, env| manager.tcp_accept(env, from(port)))
    };
    // Four per source address.
    for port in 1..=4 {
        assert!(accept(node, 0, port).is_some());
    }
    assert!(accept(node, 0, 5).is_none());
    assert_eq!(
        node.manager.next_deadline().map(|at| at.0),
        Some(5_000),
        "the first frame is due"
    );
    node.run(5_000, |manager, env| manager.tick(env));
    let closed = std::iter::from_fn(|| node.manager.poll_output())
        .filter(|output| matches!(output, Output::Disconnect { .. }))
        .count();
    assert_eq!(closed, 4);
    assert!(accept(node, 5_000, 5).is_some());
}

#[test]
fn a_platform_that_does_not_listen_accepts_nothing() {
    let (a, b) = (identity(A), identity(B));
    let mut net = Net::new(&[&a, &b], 24);
    let phone = NodeConfig {
        admission: AdmissionConfig::IOS,
        ..NodeConfig::default()
    };
    net.restart(1, &b, phone);
    let accepted = net.nodes[1].run(0, |manager, env| manager.tcp_accept(env, address(A)));
    assert!(accepted.is_none());
}
