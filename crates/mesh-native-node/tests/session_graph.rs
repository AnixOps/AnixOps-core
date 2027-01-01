//! Two nodes of one adopted graph, with real certificates (§3.8).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::time::Duration;

use mesh_native_core::asymmetric::X25519Secret;
use mesh_native_core::{MonoMs, SecretBytes, WallTime};
use mesh_native_graph::{adopt, Clock, Enrollment, Snapshot, TrustState};
use mesh_native_node::{
    Env, Event, GraphDirectory, LocalIdentity, LocalKey, Manager, NodeConfig, Output, PacketDrop,
};

const FIXTURES: &str = include_str!("vectors/session.tsv");
const A: u32 = 5;
const B: u32 = 0x0102_0304;

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn array<const N: usize>(hex: &str) -> [u8; N] {
    bytes(hex).try_into().unwrap()
}

fn rows(kind: &'static str) -> BTreeMap<&'static str, Vec<&'static str>> {
    FIXTURES
        .lines()
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .filter(|fields| fields[0] == kind)
        .map(|fields| (fields[1], fields[2..].to_vec()))
        .collect()
}

fn value(name: &str) -> &'static str {
    rows("K")[name][0]
}

fn number(name: &str) -> u64 {
    u64::from_le_bytes(array(value(name)))
}

fn snapshot(name: &str) -> Snapshot {
    let graph = rows("G")[name].clone();
    let pages: Vec<Vec<u8>> = graph[1].split(',').map(bytes).collect();
    let pages: Vec<&[u8]> = pages.iter().map(Vec::as_slice).collect();
    let enrollment = Enrollment {
        network_id: array(value("network")),
        ca_key_hash: array(value("ca_hash")),
        min_graph_version: 1,
        root: None,
        ref_time: number("ref_time"),
    };
    let clock = Clock {
        wall: number("now"),
        elapsed: 0,
        reliable: true,
    };
    adopt(
        &enrollment,
        &TrustState::default(),
        clock,
        &bytes(graph[0]),
        &pages,
    )
    .unwrap()
    .0
}

fn identity(node: u32, which: &str) -> LocalIdentity {
    let secret = array(value(&format!("secret_{which}")));
    LocalIdentity {
        node_id: NonZeroU32::new(node).unwrap(),
        network_id: array(value("network")),
        current: LocalKey {
            secret: X25519Secret::from_bytes(&SecretBytes::from_ref(&secret)),
            certificate: bytes(value(&format!("cert_{which}"))),
        },
        previous: None,
    }
}

fn address(node: u32) -> SocketAddr {
    let last = if node == A { 1 } else { 2 };
    SocketAddr::from(([192, 0, 2, last], 4000))
}

/// A counter is enough: both managers only need distinct, nonzero draws.
fn run<T>(state: &mut u64, now: u64, operation: impl FnOnce(&mut Env<'_>) -> T) -> T {
    let mut entropy = |output: &mut [u8]| {
        for byte in output {
            *state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            *byte = (*state >> 56) as u8;
        }
    };
    let mut env = Env {
        now: MonoMs(now),
        wall: WallTime(Duration::from_millis(number("now") * 1000 + now)),
        entropy: &mut entropy,
    };
    operation(&mut env)
}

fn node<'key>(
    identity: &'key LocalIdentity,
    other: u32,
    state: &mut u64,
) -> Manager<'key, GraphDirectory> {
    let mut directory = GraphDirectory::new(snapshot("both"), MonoMs(0));
    directory.set_endpoint(other, address(other));
    run(state, 0, |env| {
        Manager::new(identity, directory, NodeConfig::default(), None, env).unwrap()
    })
}

/// Node ID, manager, entropy state and collected events.
type TestNode<'key> = (u32, Manager<'key, GraphDirectory>, u64, Vec<Event>);

/// Delivers datagrams both ways until neither side has anything left to say.
fn exchange(nodes: &mut [TestNode<'_>; 2], now: u64) {
    loop {
        let mut flying = Vec::new();
        for (id, manager, _, events) in nodes.iter_mut() {
            while let Some(output) = manager.poll_output() {
                match output {
                    Output::Transmit { to, datagram } => flying.push((address(*id), to, datagram)),
                    Output::Event(event) => events.push(event),
                    #[cfg(feature = "tcp")]
                    _ => {}
                }
            }
        }
        if flying.is_empty() {
            return;
        }
        for (from, to, datagram) in flying {
            let (_, manager, state, _) = nodes
                .iter_mut()
                .find(|(id, ..)| address(*id) == to)
                .unwrap();
            run(state, now, |env| {
                manager.handle_datagram(env, from, &datagram)
            });
        }
    }
}

/// A TCP SYN from node A's virtual address to node B's.
fn syn(port: u16) -> Vec<u8> {
    let mut packet = vec![0; 40];
    packet[0] = 0x45;
    packet[3] = 40;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&[10, 20, 4, 6]);
    packet[16..20].copy_from_slice(&[10, 20, 4, 5]);
    packet[20..22].copy_from_slice(&40_000_u16.to_be_bytes());
    packet[22..24].copy_from_slice(&port.to_be_bytes());
    packet[32] = 0x50;
    packet[33] = 0x02;
    packet
}

#[test]
fn the_graph_rules_and_addresses_bind_real_sessions() {
    let (a, b) = (identity(A, "a"), identity(B, "b"));
    let (mut state_a, mut state_b) = (1, 2);
    let node_a = node(&a, B, &mut state_a);
    let node_b = node(&b, A, &mut state_b);
    let mut nodes = [
        (A, node_a, state_a, Vec::new()),
        (B, node_b, state_b, Vec::new()),
    ];
    let mut forged = syn(22);
    forged[12..16].copy_from_slice(&[10, 30, 0, 1]);
    let (_, manager, state, _) = &mut nodes[0];
    for packet in [syn(23), forged] {
        run(state, 10, |env| manager.send(env, B, &packet)).unwrap();
    }
    exchange(&mut nodes, 10);
    assert_eq!(nodes[1].3, vec![Event::SessionUp { peer: A }]);
    assert_eq!(nodes[1].1.dropped(PacketDrop::Denied), 1);
    assert_eq!(nodes[1].1.dropped(PacketDrop::Source), 1);
}

#[test]
fn graph_members_handshake_and_a_revocation_ends_the_session() {
    let (a, b) = (identity(A, "a"), identity(B, "b"));
    let (mut state_a, mut state_b) = (1, 2);
    let node_a = node(&a, B, &mut state_a);
    let node_b = node(&b, A, &mut state_b);
    let mut nodes = [
        (A, node_a, state_a, Vec::new()),
        (B, node_b, state_b, Vec::new()),
    ];
    // The graph's one rule: group 0x1234 may reach TCP port 22.
    let packet = syn(22);

    let (_, manager, state, _) = &mut nodes[0];
    run(state, 10, |env| manager.send(env, B, &packet)).unwrap();
    exchange(&mut nodes, 10);
    assert_eq!(nodes[0].3, vec![Event::SessionUp { peer: B }]);
    assert_eq!(
        nodes[1].3,
        vec![
            Event::SessionUp { peer: A },
            Event::Packet {
                peer: A,
                packet: packet.clone()
            },
        ]
    );

    let (_, manager, state, _) = &mut nodes[0];
    manager
        .directory_mut()
        .replace(snapshot("b_revoked"), MonoMs(20));
    run(state, 20, |env| manager.directory_changed(env));
    // The new graph still lists B, for a certificate of a later generation. The
    // old session is gone, and the old certificate cannot open another one.
    run(state, 30, |env| manager.send(env, B, &packet)).unwrap();
    exchange(&mut nodes, 30);
    assert_eq!(nodes[0].3.len(), 1);
    assert_eq!(nodes[1].3.len(), 2);
}
