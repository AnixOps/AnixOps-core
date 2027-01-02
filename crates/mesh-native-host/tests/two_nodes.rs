//! Two hosts of one adopted graph, in memory (the certificates and graphs of
//! the session manager tests).

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use mesh_native_core::admission::replay::ResponderSnapshot;
use mesh_native_core::asymmetric::X25519Secret;
use mesh_native_core::{MonoMs, SecretBytes, WallTime};
use mesh_native_graph::{Certificate, Enrollment, GraphError, ItemKey, PendingSet, TrustState};
use mesh_native_host::{
    first_graph, Host, HostConfig, HostError, HostOutput, Kept, Platform, Store, StoreError, Stored,
};
use mesh_native_node::{Env, Event, LocalIdentity, LocalKey, Output, Restored, SendError};

const FIXTURES: &str = include_str!("../../mesh-native-node/tests/vectors/session.tsv");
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

/// A graph's manifest and pages.
fn graph(name: &str) -> (Vec<u8>, Vec<Vec<u8>>) {
    let graph = rows("G")[name].clone();
    (bytes(graph[0]), graph[1].split(',').map(bytes).collect())
}

fn enrollment() -> Enrollment {
    Enrollment {
        network_id: array(value("network")),
        ca_key_hash: array(value("ca_hash")),
        min_graph_version: 1,
        root: None,
        ref_time: number("ref_time"),
    }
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

/// Only the parts of the store the tests look at.
#[derive(Default)]
struct Memory {
    state: TrustState,
    manifest: Vec<u8>,
    pages: Vec<Vec<u8>>,
    pending: Option<PendingSet>,
    /// How many more times storing the pending set fails.
    pending_failures: u32,
}

impl Memory {
    fn stored(&self) -> Stored {
        Stored {
            state: self.state.clone(),
            manifest: self.manifest.clone(),
            pages: self.pages.clone(),
            pending: PendingSet::default(),
            replay: Restored::default(),
        }
    }
}

impl Store for Memory {
    fn save_graph(
        &mut self,
        state: &TrustState,
        manifest: &[u8],
        pages: &[&[u8]],
    ) -> Result<(), StoreError> {
        self.state = state.clone();
        self.manifest = manifest.to_vec();
        self.pages = pages.iter().map(|page| page.to_vec()).collect();
        Ok(())
    }

    fn save_pending(&mut self, pending: &PendingSet) -> Result<(), StoreError> {
        if self.pending_failures > 0 {
            self.pending_failures -= 1;
            return Err(StoreError);
        }
        self.pending = Some(pending.clone());
        Ok(())
    }

    fn save_replay(&mut self, _snapshot: ResponderSnapshot) -> Result<(), StoreError> {
        Ok(())
    }

    fn save_initiators(
        &mut self,
        _timestamps: &[(u32, [u8; 32], WallTime)],
    ) -> Result<(), StoreError> {
        Ok(())
    }
}

/// Signatures that verify nowhere: announcements are dropped, sessions work.
struct Unsigned;

impl Platform for Unsigned {
    fn sign(&self, _sign_pub: &[u8; 32], _message: &[u8]) -> [u8; 64] {
        [0; 64]
    }

    fn via_tunnel(&self, _address: IpAddr) -> bool {
        false
    }
}

fn address(node: u32) -> SocketAddr {
    let last = if node == A { 1 } else { 2 };
    SocketAddr::from(([192, 0, 2, last], 4000))
}

fn wall(now: u64) -> WallTime {
    WallTime(Duration::from_millis(number("now") * 1000 + now))
}

fn run<T>(seed: &mut u64, now: u64, operation: impl FnOnce(&mut Env<'_>) -> T) -> T {
    let mut entropy = |output: &mut [u8]| {
        for byte in output {
            *seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            *byte = (*seed >> 56) as u8;
        }
    };
    let mut env = Env {
        now: MonoMs(now),
        wall: wall(now),
        entropy: &mut entropy,
    };
    operation(&mut env)
}

fn enrolled() -> Stored {
    let (manifest, pages) = graph("both");
    let pages: Vec<&[u8]> = pages.iter().map(Vec::as_slice).collect();
    let mut store = Memory::default();
    first_graph(
        &enrollment(),
        Kept::default(),
        wall(0),
        true,
        &manifest,
        &pages,
        &mut store,
    )
    .unwrap()
}

fn open<'key>(identity: &'key LocalIdentity, stored: Stored, seed: &mut u64) -> Host<'key, Memory> {
    let (manifest, pages) = (stored.manifest.clone(), stored.pages.clone());
    let store = Memory {
        state: stored.state.clone(),
        manifest,
        pages,
        ..Memory::default()
    };
    open_with(identity, stored, store, seed)
}

fn open_with<'key>(
    identity: &'key LocalIdentity,
    stored: Stored,
    store: Memory,
    seed: &mut u64,
) -> Host<'key, Memory> {
    let config = HostConfig {
        clock_reliable: true,
        ..HostConfig::default()
    };
    run(seed, 0, |env| {
        let platform = Arc::new(Unsigned);
        Host::open(identity, enrollment(), stored, config, platform, store, env).unwrap()
    })
}

fn apply(
    host: &mut Host<'_, Memory>,
    name: &str,
    now: u64,
    seed: &mut u64,
) -> Result<(), HostError> {
    let (manifest, pages) = graph(name);
    let pages: Vec<&[u8]> = pages.iter().map(Vec::as_slice).collect();
    run(seed, now, |env| host.apply_graph(env, &manifest, &pages))
}

/// Delivers datagrams both ways until both are quiet, and returns what else
/// each side said.
fn exchange(
    nodes: &mut [(u32, Host<'_, Memory>, u64); 2],
    now: u64,
) -> BTreeMap<u32, Vec<HostOutput>> {
    let mut said: BTreeMap<u32, Vec<HostOutput>> = BTreeMap::new();
    for _ in 0..100 {
        let mut flying = Vec::new();
        for (id, host, _) in nodes.iter_mut() {
            while let Some(output) = host.poll_output() {
                match output {
                    HostOutput::Carrier(Output::Transmit { to, datagram }) => {
                        flying.push((address(*id), to, datagram));
                    }
                    other => said.entry(*id).or_default().push(other),
                }
            }
        }
        if flying.is_empty() {
            return said;
        }
        for (from, to, datagram) in flying {
            let (_, host, seed) = nodes
                .iter_mut()
                .find(|(id, ..)| address(*id) == to)
                .unwrap();
            run(seed, now, |env| host.handle_datagram(env, from, &datagram));
        }
    }
    panic!("the hosts never fell quiet");
}

/// A TCP SYN from node A's virtual address to port 22 of node B's.
fn syn() -> Vec<u8> {
    let mut packet = vec![0; 40];
    packet[0] = 0x45;
    packet[3] = 40;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&[10, 20, 4, 6]);
    packet[16..20].copy_from_slice(&[10, 20, 4, 5]);
    packet[20..22].copy_from_slice(&40_000_u16.to_be_bytes());
    packet[22..24].copy_from_slice(&22_u16.to_be_bytes());
    packet[32] = 0x50;
    packet[33] = 0x02;
    packet
}

#[test]
fn two_hosts_carry_a_packet_and_have_timers() {
    let (a, b) = (identity(A, "a"), identity(B, "b"));
    let (mut seed_a, mut seed_b) = (1, 2);
    let host_a = open(&a, enrolled(), &mut seed_a);
    let host_b = open(&b, enrolled(), &mut seed_b);
    let mut nodes = [(A, host_a, seed_a), (B, host_b, seed_b)];
    for (id, host, seed) in &mut nodes {
        let other = if *id == A { B } else { A };
        run(seed, 1, |env| host.set_endpoint(env, other, address(other)));
    }
    let (_, host, seed) = &mut nodes[0];
    let b_address = IpAddr::from([10, 20, 4, 5]);
    let found = run(seed, 10, |env| host.destination(env, b_address));
    assert_eq!(found, Some(B));
    assert!(host.tunnel_routes().contains(&(b_address, 32)));
    run(seed, 10, |env| host.send_packet(env, &syn())).unwrap();
    let said = exchange(&mut nodes, 10);
    let packet = HostOutput::Event(Event::Packet {
        peer: A,
        packet: syn(),
    });
    assert!(said[&B].contains(&packet));
    assert!(nodes[0].1.next_deadline(MonoMs(10)).is_some());
}

#[test]
fn a_restart_does_not_roll_the_graph_back() {
    let a = identity(A, "a");
    let mut seed = 1;
    let mut host = open(&a, enrolled(), &mut seed);
    apply(&mut host, "b_revoked", 10, &mut seed).unwrap();
    let stored = host.store().stored();
    drop(host);
    let mut host = open(&a, stored, &mut seed);
    assert!(matches!(
        apply(&mut host, "both", 20, &mut seed),
        Err(HostError::Graph(GraphError::Rollback))
    ));
}

#[test]
fn a_lost_graph_cache_does_not_reset_the_version() {
    let a = identity(A, "a");
    let mut seed = 1;
    let mut host = open(&a, enrolled(), &mut seed);
    apply(&mut host, "b_revoked", 10, &mut seed).unwrap();
    let kept = Kept {
        state: host.store().stored().state,
        ..Kept::default()
    };
    let (manifest, pages) = graph("both");
    let pages: Vec<&[u8]> = pages.iter().map(Vec::as_slice).collect();
    let mut store = Memory::default();
    let result = first_graph(
        &enrollment(),
        kept,
        wall(20),
        true,
        &manifest,
        &pages,
        &mut store,
    );
    assert!(matches!(
        result,
        Err(HostError::Graph(GraphError::Rollback))
    ));
}

#[test]
fn stored_restrictions_hold_before_the_first_session() {
    let a = identity(A, "a");
    let mut seed = 1;
    let mut stored = enrolled();
    // From a manifest newer than the stored graph.
    stored.pending = PendingSet::restore([(ItemKey::Suspension(B), 99)]).unwrap();
    let mut host = open(&a, stored, &mut seed);
    run(&mut seed, 1, |env| host.set_endpoint(env, B, address(B)));
    let sent = run(&mut seed, 10, |env| host.send(env, B, &syn()));
    assert_eq!(sent, Err(SendError::UnknownPeer));
}

#[test]
fn a_pending_set_that_was_not_stored_is_stored_later() {
    let a = identity(A, "a");
    let mut seed = 1;
    let mut stored = enrolled();
    // The stored graph is newer, so opening drops the item.
    stored.pending = PendingSet::restore([(ItemKey::Suspension(B), 1)]).unwrap();
    let store = Memory {
        pending_failures: 1,
        ..Memory::default()
    };
    let mut host = open_with(&a, stored, store, &mut seed);
    assert!(host.store().pending.is_none());
    assert_eq!(host.poll_output(), Some(HostOutput::StoreFailed));
    run(&mut seed, 1_000, |env| host.tick(env));
    assert_eq!(host.store().pending, Some(PendingSet::default()));
}

#[test]
fn a_certificate_for_another_key_is_refused() {
    let b = identity(B, "b");
    let mut wrong = identity(B, "b");
    wrong.current.secret = identity(A, "a").current.secret;
    let mut seed = 1;
    let mut host = open(&b, enrolled(), &mut seed);
    let staged = run(&mut seed, 5, |env| host.stage_identity(env, &wrong));
    assert!(matches!(staged, Err(HostError::Identity)));
}

#[test]
fn a_previous_key_ends_with_its_transition() {
    let b = identity(B, "b");
    let old = identity(A, "a").current.secret;
    let mut fields = Certificate::decode(&b.current.certificate)
        .unwrap()
        .fields()
        .clone();
    fields.static_pub = old.public_key();
    let certificate = Certificate::from_fields(&fields, &[0; 64])
        .unwrap()
        .encode();
    let mut rotated = identity(B, "b");
    rotated.previous = Some(LocalKey {
        secret: old,
        certificate,
    });
    let mut seed = 1;
    // The graph lists the certificate in use and no transition.
    let mut host = open(&rotated, enrolled(), &mut seed);
    assert!(host.transition_over());
    run(&mut seed, 5, |env| host.stage_identity(env, &b)).unwrap();
    assert!(!host.transition_over());
}

#[test]
fn a_revoked_certificate_is_replaced_at_once() {
    let b = identity(B, "b");
    let mut next = identity(B, "b");
    let mut fields = Certificate::decode(&next.current.certificate)
        .unwrap()
        .fields()
        .clone();
    fields.generation += 1;
    let generation = fields.generation;
    next.current.certificate = Certificate::from_fields(&fields, &[0; 64])
        .unwrap()
        .encode();
    let mut seed = 1;
    let mut host = open(&b, enrolled(), &mut seed);
    run(&mut seed, 5, |env| host.stage_identity(env, &next)).unwrap();
    while let Some(output) = host.poll_output() {
        assert_ne!(output, HostOutput::IdentitySwitched { generation });
    }
    apply(&mut host, "b_revoked", 10, &mut seed).unwrap();
    let mut said = Vec::new();
    while let Some(output) = host.poll_output() {
        said.push(output);
    }
    assert!(said.contains(&HostOutput::IdentitySwitched { generation }));
}
