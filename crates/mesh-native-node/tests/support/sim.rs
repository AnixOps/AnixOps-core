//! A deterministic network of session managers: virtual time, seeded loss,
//! duplication and reordering.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::num::NonZeroU32;

use mesh_native_core::asymmetric::X25519Secret;
use mesh_native_core::authorization::{PeerAuthorization, PeerIdentity};
use mesh_native_core::{MonoMs, SecretBytes, WallTime};
use mesh_native_node::{
    Env, Event, LocalIdentity, LocalKey, Manager, NodeConfig, Output, PeerDirectory, PeerGrant,
    PeerRecord, SendError, SourceIndex,
};

const NETWORK: [u8; 16] = *b"mesh-sim-network";
const BASE_WALL_SECS: u64 = 1_700_000_000;
const CERTIFICATE_LEN: usize = 204;

pub fn secret(seed: u8) -> X25519Secret {
    X25519Secret::from_bytes(&SecretBytes::from_ref(&[seed; 32]))
}

/// A stand-in certificate: the directory below only compares it.
pub fn certificate(node: u32, seed: u8) -> Vec<u8> {
    let mut certificate = vec![seed; CERTIFICATE_LEN];
    certificate[..4].copy_from_slice(&node.to_le_bytes());
    certificate
}

pub fn key(node: u32, seed: u8) -> LocalKey {
    LocalKey {
        secret: secret(seed),
        certificate: certificate(node, seed),
    }
}

pub fn identity(node: u32) -> LocalIdentity {
    LocalIdentity {
        node_id: NonZeroU32::new(node).unwrap(),
        network_id: NETWORK,
        current: key(node, node as u8),
        previous: None,
    }
}

pub fn address(node: u32) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, node as u8], 4000))
}

#[derive(Clone)]
pub struct Member {
    pub static_public: [u8; 32],
    pub certificates: Vec<Vec<u8>>,
    pub endpoint: SocketAddr,
    pub generation: u32,
}

/// Members and nothing else; certificate checks are the graph crate's job.
#[derive(Clone, Default)]
pub struct Directory {
    pub members: BTreeMap<u32, Member>,
}

impl Directory {
    pub fn of(identities: &[&LocalIdentity]) -> Self {
        let members = identities.iter().map(|identity| {
            let node = identity.node_id.get();
            let member = Member {
                static_public: identity.current.secret.public_key(),
                certificates: vec![identity.current.certificate.clone()],
                endpoint: address(node),
                generation: 1,
            };
            (node, member)
        });
        Self {
            members: members.collect(),
        }
    }
}

impl PeerDirectory for Directory {
    fn network_id(&self) -> [u8; 16] {
        NETWORK
    }

    fn graph_version(&self) -> u64 {
        1
    }

    fn now(&self, wall: WallTime, _monotonic: MonoMs) -> WallTime {
        wall
    }

    fn peer(&self, node_id: u32) -> Option<PeerRecord> {
        self.members.get(&node_id).map(|member| PeerRecord {
            static_public: member.static_public,
            endpoint: Some(member.endpoint),
        })
    }

    fn node_by_static_key(&self, static_public: &[u8; 32]) -> Option<u32> {
        self.members
            .iter()
            .find(|(_, member)| member.static_public == *static_public)
            .map(|(&node, _)| node)
    }

    fn authorize(&self, request: PeerAuthorization<'_>, _now_secs: u64) -> Option<PeerGrant> {
        let (PeerIdentity::Initiator { node_id } | PeerIdentity::Responder { node_id }) =
            request.identity;
        let member = self.members.get(&node_id.get())?;
        member
            .certificates
            .iter()
            .any(|held| held == request.certificate)
            .then_some(PeerGrant {
                generation: member.generation,
                static_key_hash: [0; 16],
                certificate_not_after: u64::MAX,
            })
    }

    fn permits(&self, node_id: u32, grant: &PeerGrant) -> bool {
        self.members
            .get(&node_id)
            .is_some_and(|member| member.generation == grant.generation)
    }

    fn fill_sources(&self, sources: &mut SourceIndex) {
        sources.set_members(
            self.members
                .iter()
                .map(|(&node, member)| (node, [member.endpoint])),
        );
    }
}

/// xorshift64*, for reproducible runs. Not a CSPRNG.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    pub fn draw(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn fill(&mut self, output: &mut [u8]) {
        for chunk in output.chunks_mut(8) {
            let bytes = self.draw().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }

    fn below(&mut self, limit: u64) -> u64 {
        self.draw() % limit.max(1)
    }
}

pub struct Node<'key> {
    pub manager: Manager<'key, Directory>,
    pub address: SocketAddr,
    pub events: Vec<Event>,
    rng: Rng,
}

impl<'key> Node<'key> {
    pub fn run<T>(
        &mut self,
        now: u64,
        operation: impl FnOnce(&mut Manager<'key, Directory>, &mut Env<'_>) -> T,
    ) -> T {
        let rng = &mut self.rng;
        let mut entropy = |output: &mut [u8]| rng.fill(output);
        let mut env = Env {
            now: MonoMs(now),
            wall: wall(now),
            entropy: &mut entropy,
        };
        operation(&mut self.manager, &mut env)
    }

    pub fn packets(&self) -> Vec<Vec<u8>> {
        self.events
            .iter()
            .filter_map(|event| match event {
                Event::Packet { packet, .. } => Some(packet.clone()),
                _ => None,
            })
            .collect()
    }

    pub fn sessions_up(&self) -> usize {
        self.events
            .iter()
            .filter(|event| matches!(event, Event::SessionUp { .. }))
            .count()
    }
}

fn wall(now: u64) -> WallTime {
    WallTime(std::time::Duration::from_millis(
        BASE_WALL_SECS * 1000 + now,
    ))
}

fn new_node(
    identity: &LocalIdentity,
    directory: Directory,
    config: NodeConfig,
    now: u64,
    mut rng: Rng,
) -> Node<'_> {
    let mut entropy = |output: &mut [u8]| rng.fill(output);
    let mut env = Env {
        now: MonoMs(now),
        wall: wall(now),
        entropy: &mut entropy,
    };
    let manager = Manager::new(identity, directory, config, None, &mut env).unwrap();
    Node {
        manager,
        address: address(identity.node_id.get()),
        events: Vec::new(),
        rng,
    }
}

struct Datagram {
    from: SocketAddr,
    to: SocketAddr,
    bytes: Vec<u8>,
}

#[derive(Clone, Copy)]
pub struct Link {
    pub loss_percent: u64,
    pub duplicate_percent: u64,
    /// Delay is drawn from `1..=max_delay_ms`, which reorders above 1. A tail
    /// fragment that overtakes the first one costs the whole message (§3.2).
    pub max_delay_ms: u64,
}

impl Link {
    pub const CLEAN: Self = Self {
        loss_percent: 0,
        duplicate_percent: 0,
        max_delay_ms: 1,
    };
}

pub struct Net<'key> {
    pub now: u64,
    pub link: Link,
    pub nodes: Vec<Node<'key>>,
    /// By delivery time, then send order.
    flying: BTreeMap<(u64, u64), Datagram>,
    sent: u64,
    rng: Rng,
}

impl<'key> Net<'key> {
    pub fn new(identities: &[&'key LocalIdentity], seed: u64) -> Self {
        let directory = Directory::of(identities);
        let nodes = identities
            .iter()
            .enumerate()
            .map(|(at, identity)| {
                let rng = Rng::new(seed.wrapping_add(at as u64 + 1));
                new_node(identity, directory.clone(), NodeConfig::default(), 0, rng)
            })
            .collect();
        Self {
            now: 0,
            link: Link::CLEAN,
            nodes,
            flying: BTreeMap::new(),
            sent: 0,
            rng: Rng::new(seed ^ 0xa5a5),
        }
    }

    /// Replaces a node's manager, as after a process restart without storage.
    pub fn restart(&mut self, at: usize, identity: &'key LocalIdentity, config: NodeConfig) {
        let directory = self.nodes[at].manager.directory().clone();
        let rng = Rng::new(self.rng.draw());
        self.nodes[at] = new_node(identity, directory, config, self.now, rng);
    }

    pub fn send(&mut self, from: usize, to: u32, packet: &[u8]) -> Result<(), SendError> {
        let now = self.now;
        let result = self.nodes[from].run(now, |manager, env| manager.send(env, to, packet));
        self.drain();
        result
    }

    fn drain(&mut self) {
        for at in 0..self.nodes.len() {
            while let Some(output) = self.nodes[at].manager.poll_output() {
                match output {
                    Output::Event(event) => self.nodes[at].events.push(event),
                    Output::Transmit { to, datagram } => {
                        let from = self.nodes[at].address;
                        self.launch(from, to, datagram);
                    }
                }
            }
        }
    }

    fn launch(&mut self, from: SocketAddr, to: SocketAddr, bytes: Vec<u8>) {
        if self.rng.below(100) < self.link.loss_percent {
            return;
        }
        let copies = 1 + u64::from(self.rng.below(100) < self.link.duplicate_percent);
        for _ in 0..copies {
            let at = self.now + 1 + self.rng.below(self.link.max_delay_ms);
            self.sent += 1;
            let datagram = Datagram {
                from,
                to,
                bytes: bytes.clone(),
            };
            self.flying.insert((at, self.sent), datagram);
        }
    }

    fn next_instant(&self) -> Option<u64> {
        let arrival = self.flying.keys().next().map(|&(at, _)| at);
        let timer = self
            .nodes
            .iter()
            .filter_map(|node| node.manager.next_deadline())
            .map(|at| at.0.max(self.now + 1))
            .min();
        arrival.into_iter().chain(timer).min()
    }

    /// Delivers what has arrived, then runs due timers (§3.10 ordering).
    fn step(&mut self) {
        while let Some(entry) = self.flying.first_entry() {
            if entry.key().0 > self.now {
                break;
            }
            let datagram = entry.remove();
            let now = self.now;
            if let Some(node) = self.nodes.iter_mut().find(|n| n.address == datagram.to) {
                node.run(now, |manager, env| {
                    manager.handle_datagram(env, datagram.from, &datagram.bytes);
                });
            }
            self.drain();
        }
        let now = self.now;
        for node in &mut self.nodes {
            if node.manager.next_deadline().is_some_and(|at| at.0 <= now) {
                node.run(now, |manager, env| manager.tick(env));
            }
        }
        self.drain();
    }

    pub fn run_for(&mut self, millis: u64) {
        let end = self.now + millis;
        self.drain();
        while let Some(at) = self.next_instant().filter(|&at| at <= end) {
            self.now = at;
            self.step();
        }
        self.now = end;
    }
}

/// An IPv4-shaped packet carrying `tag`.
pub fn packet(tag: u32) -> Vec<u8> {
    let mut packet = vec![0; 64];
    packet[0] = 0x45;
    packet[20..24].copy_from_slice(&tag.to_le_bytes());
    packet
}
