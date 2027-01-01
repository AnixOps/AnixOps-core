//! Managers with a probing layer behind simulated NAT boxes, in virtual time.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};

use ed25519_dalek::{Signer, SigningKey};
use mesh_native_core::{MonoMs, WallTime};
use mesh_native_node::nat::{Exclusions, LocalSources, Nat, NatConfig, NatHost, Net, PathState};
use mesh_native_node::{Env, Event, Frame, LocalIdentity, Manager, NodeConfig, Output};

use crate::sim::{packet, Directory, Rng};

const PORT: u16 = 4000;
const BASE_WALL_SECS: u64 = 1_700_000_000;

/// Indices of the four nodes: two peers, the relay and a second reflector.
pub const A: usize = 0;
pub const B: usize = 1;
pub const C: usize = 2;
pub const D: usize = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    FullCone,
    Restricted,
    PortRestricted,
    /// A new, unrelated port for every destination.
    Symmetric,
}

/// Where a peer sits.
#[derive(Clone, Copy, Debug)]
pub enum Place {
    Public,
    Behind(Kind),
    /// Two boxes of this kind in a row.
    Double(Kind),
}

struct Boxed {
    kind: Kind,
    ip: IpAddr,
    ports: BTreeMap<(SocketAddr, Option<SocketAddr>), u16>,
    inside: BTreeMap<u16, SocketAddr>,
    sent: BTreeSet<(u16, SocketAddr)>,
}

impl Boxed {
    fn new(kind: Kind, ip: [u8; 4]) -> Self {
        Self {
            kind,
            ip: IpAddr::from(ip),
            ports: BTreeMap::new(),
            inside: BTreeMap::new(),
            sent: BTreeSet::new(),
        }
    }

    fn outward(&mut self, from: SocketAddr, to: SocketAddr, rng: &mut Rng) -> SocketAddr {
        let key = (from, (self.kind == Kind::Symmetric).then_some(to));
        let port = match self.ports.get(&key) {
            Some(&port) => port,
            None => {
                let mut port = 50_000 + self.ports.len() as u16;
                if self.kind == Kind::Symmetric {
                    port = 20_000 + (rng.draw() % 30_000) as u16;
                    while self.inside.contains_key(&port) {
                        port += 1;
                    }
                }
                self.ports.insert(key, port);
                self.inside.insert(port, from);
                port
            }
        };
        self.sent.insert((port, to));
        SocketAddr::new(self.ip, port)
    }

    fn inward(&self, port: u16, from: SocketAddr) -> Option<SocketAddr> {
        let open = match self.kind {
            Kind::FullCone => true,
            Kind::Restricted => self
                .sent
                .iter()
                .any(|&(held, to)| held == port && to.ip() == from.ip()),
            Kind::PortRestricted | Kind::Symmetric => self.sent.contains(&(port, from)),
        };
        self.inside.get(&port).copied().filter(|_| open)
    }
}

struct Host(u32);

fn signer(node: u32) -> SigningKey {
    SigningKey::from_bytes(&[node as u8 + 100; 32])
}

impl NatHost for Host {
    fn sign(&self, message: &[u8]) -> [u8; 64] {
        signer(self.0).sign(message).to_bytes()
    }

    fn sign_keys(&self, node: u32) -> Vec<[u8; 32]> {
        vec![signer(node).verifying_key().to_bytes()]
    }

    fn via_tunnel(&self, _address: IpAddr) -> bool {
        false
    }
}

pub struct Node<'key> {
    pub manager: Manager<'key, Directory>,
    pub nat: Nat,
    pub address: SocketAddr,
    /// Boxes on the way out, the innermost first.
    chain: Vec<usize>,
    pub events: Vec<Event>,
    rng: Rng,
}

fn wall(now: u64) -> WallTime {
    WallTime(std::time::Duration::from_millis(
        BASE_WALL_SECS * 1000 + now,
    ))
}

impl<'key> Node<'key> {
    pub fn run<T>(
        &mut self,
        now: u64,
        operation: impl FnOnce(&mut Manager<'key, Directory>, &mut Nat, &mut Env<'_>) -> T,
    ) -> T {
        let rng = &mut self.rng;
        let mut entropy = |output: &mut [u8]| rng.fill(output);
        let mut env = Env {
            now: MonoMs(now),
            wall: wall(now),
            entropy: &mut entropy,
        };
        operation(&mut self.manager, &mut self.nat, &mut env)
    }

    fn deadline(&self, now: u64) -> Option<u64> {
        let own = self.nat.next_deadline(&self.manager, MonoMs(now));
        let manager = self.manager.next_deadline();
        own.into_iter().chain(manager).map(|at| at.0).min()
    }

    pub fn sessions_up(&self, with: u32) -> usize {
        self.events
            .iter()
            .filter(|event| **event == Event::SessionUp { peer: with })
            .count()
    }

    pub fn received(&self, tag: u32) -> bool {
        let expected = packet(tag);
        self.events
            .iter()
            .any(|event| matches!(event, Event::Packet { packet, .. } if *packet == expected))
    }
}

fn config(node: u32) -> NodeConfig {
    NodeConfig {
        relay_handoff: node == 2,
        probe_events: true,
        ..NodeConfig::default()
    }
}

fn new_node<'key>(
    identity: &'key LocalIdentity,
    directory: Directory,
    address: SocketAddr,
    chain: Vec<usize>,
    seed: u64,
) -> Node<'key> {
    let node = identity.node_id.get();
    let mut rng = Rng::new(seed);
    let mut entropy = |output: &mut [u8]| rng.fill(output);
    let mut env = Env {
        now: MonoMs(0),
        wall: wall(0),
        entropy: &mut entropy,
    };
    let manager = Manager::new(identity, directory, config(node), None, &mut env).unwrap();
    let relay = NatConfig {
        reflect_service: node == 2 || node == 4,
        ..NatConfig::default()
    };
    let mut nat = Nat::new(relay, Box::new(Host(node)), &manager, &mut env);
    let virtual_net = Net::new(IpAddr::from([10, 0, 0, 0]), 8);
    let on_link = Net::new(address.ip(), 24);
    nat.set_filter(Exclusions(vec![virtual_net]), vec![on_link]);
    nat.set_local(LocalSources {
        port4: Some(PORT),
        port6: None,
        interfaces: vec![address.ip()],
    });
    if node == 1 || node == 3 {
        nat.set_reflectors(vec![2, 4]);
    }
    Node {
        manager,
        nat,
        address,
        chain,
        events: Vec::new(),
        rng,
    }
}

/// The boxes of one peer and its address.
fn place(boxes: &mut Vec<Boxed>, id: u8, place: Place) -> (SocketAddr, Vec<usize>) {
    let inner = SocketAddr::from(([192, 168, id, 2], PORT));
    let at = boxes.len();
    match place {
        Place::Public => (SocketAddr::from(([11, 0, 0, id], PORT)), Vec::new()),
        Place::Behind(kind) => {
            boxes.push(Boxed::new(kind, [11, 1, 0, id]));
            (inner, vec![at])
        }
        Place::Double(kind) => {
            boxes.push(Boxed::new(kind, [172, 16, id, 2]));
            boxes.push(Boxed::new(kind, [11, 1, 0, id]));
            (inner, vec![at, at + 1])
        }
    }
}

pub struct World<'key> {
    pub now: u64,
    pub nodes: Vec<Node<'key>>,
    boxes: Vec<Boxed>,
    /// By delivery time, then send order: source, node and bytes.
    flying: BTreeMap<(u64, u64), (SocketAddr, usize, Vec<u8>)>,
    sent: u64,
    rng: Rng,
    /// Nothing passes between the two peers.
    pub cut: bool,
    /// When each datagram from one peer to something other than the two
    /// infrastructure nodes left.
    pub peer_sends: Vec<(u64, usize)>,
    next_tag: u32,
}

impl<'key> World<'key> {
    /// `identities` are nodes 1 to 4 in order. With `shared`, both peers sit
    /// behind the one box of `a`.
    pub fn new(identities: &[&'key LocalIdentity; 4], a: Place, c: Place, shared: bool) -> Self {
        let mut boxes = Vec::new();
        let (a_address, a_chain) = place(&mut boxes, 1, a);
        let (c_address, c_chain) = if shared {
            let mut address = a_address;
            address.set_ip(IpAddr::from([192, 168, 1, 3]));
            (address, a_chain.clone())
        } else {
            place(&mut boxes, 3, c)
        };
        let public = |id: u8| SocketAddr::from(([11, 0, 0, id], PORT));
        let mut directory = Directory::of(&identities[..]);
        for (&id, member) in &mut directory.members {
            // Nothing tells one peer where the other is.
            member.endpoint = match id {
                2 | 4 => public(id as u8),
                _ => SocketAddr::from(([11, 9, 9, id as u8], 9_999)),
            };
        }
        let places = [
            (a_address, a_chain),
            (public(2), Vec::new()),
            (c_address, c_chain),
            (public(4), Vec::new()),
        ];
        let nodes = identities
            .iter()
            .zip(places)
            .enumerate()
            .map(|(at, (identity, (address, chain)))| {
                new_node(identity, directory.clone(), address, chain, at as u64 + 7)
            })
            .collect();
        Self {
            now: 0,
            nodes,
            boxes,
            flying: BTreeMap::new(),
            sent: 0,
            rng: Rng::new(99),
            cut: false,
            peer_sends: Vec::new(),
            next_tag: 0,
        }
    }

    /// Both peers set up link sessions with both infrastructure nodes.
    pub fn link_up(&mut self) {
        let now = self.now;
        for at in [A, C] {
            for to in [2, 4] {
                assert!(self.nodes[at].run(now, |manager, _, env| manager.connect(env, to)));
            }
        }
        self.run_for(1_000);
    }

    /// A reaches C through B.
    pub fn route_through_relay(&mut self) {
        let now = self.now;
        assert!(self.nodes[A].run(now, |manager, _, env| {
            manager.set_next_hop(env, 3, Some(2))
        }));
    }

    /// One packet from A to C every second; the tags of the sent ones.
    pub fn talk(&mut self, seconds: u64) -> std::ops::Range<u32> {
        let first = self.next_tag;
        for _ in 0..seconds {
            let now = self.now;
            let tag = self.next_tag;
            self.next_tag += 1;
            self.nodes[A].run(now, |manager, _, env| {
                let _ = manager.send(env, 3, &packet(tag));
            });
            self.run_for(1_000);
        }
        first..self.next_tag
    }

    pub fn direct(&self, at: usize, to: u32) -> bool {
        matches!(self.nodes[at].nat.path_state(to), PathState::Direct { .. })
    }

    /// The node `to` reaches from `at`, and the source it sees.
    fn route(&mut self, at: usize, to: SocketAddr) -> Option<(usize, SocketAddr)> {
        let mut from = self.nodes[at].address;
        let private = matches!(to.ip(), IpAddr::V4(ip) if ip.is_private());
        if private {
            let chain = &self.nodes[at].chain;
            let found = self
                .nodes
                .iter()
                .position(|node| node.address == to && node.chain == *chain);
            return found.map(|found| (found, from));
        }
        for &through in &self.nodes[at].chain {
            from = self.boxes[through].outward(from, to, &mut self.rng);
        }
        let mut target = to;
        // No hairpin: a box does not turn its own inside around.
        for &own in &self.nodes[at].chain {
            if self.boxes[own].ip == to.ip() {
                return None;
            }
        }
        while let Some(found) = self.boxes.iter().find(|held| held.ip == target.ip()) {
            target = found.inward(target.port(), from)?;
        }
        let found = self.nodes.iter().position(|node| node.address == target)?;
        Some((found, from))
    }

    fn launch(&mut self, at: usize, to: SocketAddr, bytes: Vec<u8>) {
        let infrastructure = [self.nodes[B].address, self.nodes[D].address];
        if (at == A || at == C) && !infrastructure.contains(&to) {
            self.peer_sends.push((self.now, at));
        }
        let Some((found, from)) = self.route(at, to) else {
            return;
        };
        let between = (at == A && found == C) || (at == C && found == A);
        if self.cut && between {
            return;
        }
        self.sent += 1;
        self.flying
            .insert((self.now + 1, self.sent), (from, found, bytes));
    }

    fn drain(&mut self) {
        let now = self.now;
        for at in 0..self.nodes.len() {
            while let Some(output) = self.nodes[at].manager.poll_output() {
                match output {
                    Output::Transmit { to, datagram } => self.launch(at, to, datagram),
                    Output::Event(Event::Transit { from, frame }) => {
                        let Some(target) = Frame::parse(&frame).map(|parsed| parsed.target())
                        else {
                            continue;
                        };
                        self.nodes[at].run(now, |manager, _, env| {
                            manager.relay(env, from, target, &frame);
                        });
                    }
                    Output::Event(event) => {
                        if matches!(event, Event::SessionUp { .. }) {
                            self.nodes[at].events.push(event.clone());
                        }
                        let rest = self.nodes[at].run(now, |manager, nat, env| {
                            nat.handle_event(manager, env, event)
                        });
                        let rest = rest.filter(|event| matches!(event, Event::Packet { .. }));
                        self.nodes[at].events.extend(rest);
                    }
                    // Only datagrams travel here.
                    #[cfg(feature = "tcp")]
                    _ => {}
                }
            }
        }
    }

    fn step(&mut self) {
        let now = self.now;
        while let Some(entry) = self.flying.first_entry() {
            if entry.key().0 > now {
                break;
            }
            let (from, to, bytes) = entry.remove();
            self.nodes[to].run(now, |manager, nat, env| {
                nat.handle_datagram(manager, env, from, &bytes);
            });
            self.drain();
        }
        for node in &mut self.nodes {
            if node.deadline(now).is_some_and(|at| at <= now) {
                node.run(now, |manager, nat, env| {
                    if manager.next_deadline().is_some_and(|at| at.0 <= now) {
                        manager.tick(env);
                    }
                    nat.tick(manager, env);
                });
            }
        }
        self.drain();
    }

    pub fn run_for(&mut self, millis: u64) {
        let end = self.now + millis;
        self.drain();
        loop {
            let arrival = self.flying.keys().next().map(|&(at, _)| at);
            let next = self.now + 1;
            let timer = self
                .nodes
                .iter()
                .filter_map(|node| node.deadline(self.now))
                .map(|at| at.max(next))
                .min();
            let Some(at) = arrival.into_iter().chain(timer).min() else {
                break;
            };
            if at > end {
                break;
            }
            self.now = at;
            self.step();
        }
        self.now = end;
    }
}
