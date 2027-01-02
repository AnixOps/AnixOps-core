//! Source routes over the simulated network (§§5.2, 6.2 and 6.3): A reaches the
//! last node through the waypoints between them, which serve or refuse.

#![cfg(all(feature = "source-route", feature = "relay"))]

#[allow(dead_code)]
#[path = "support/sim.rs"]
mod sim;

use ed25519_dalek::{Signer, SigningKey};
use mesh_native_core::MonoMs;
use mesh_native_graph::{Capabilities, Role};
use mesh_native_node::source_route::{
    FallbackReason, PathConfig, PathDirectory, PathState, PathTarget, PathTopology, ReportSigner,
    Reporter, SourceRouter, Standing,
};
use mesh_native_node::{
    Event, LocalIdentity, NodeConfig, PeerDirectory, RelayConfig, RelayDrop, RelayService,
    SendError,
};
use sim::{identity, packet, Directory, Net};

const ID: u32 = 5;
/// M − 35 − 36 − 35 of a 1452-byte datagram (§4.6).
const SIX_WAYPOINT_MTU: usize = 1_346;

struct Key(SigningKey);

impl ReportSigner for Key {
    fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.0.sign(message).to_bytes()
    }
}

fn key(node: u32) -> SigningKey {
    SigningKey::from_bytes(&[node as u8; 32])
}

impl PathDirectory for Directory {
    fn path_network(&self) -> [u8; 16] {
        PeerDirectory::network_id(self)
    }

    fn standing(&self, node_id: u32) -> Standing {
        if self.members.contains_key(&node_id) {
            Standing::Allowed
        } else {
            Standing::NotAuthorized
        }
    }

    fn report_keys(&self, node_id: u32) -> Vec<[u8; 32]> {
        vec![key(node_id).verifying_key().to_bytes()]
    }
}

/// Every node is one hop further along the chain.
struct Line;

impl PathTopology for Line {
    fn destination(&self, target: &PathTarget) -> Option<u32> {
        match target {
            PathTarget::Node(node) => Some(*node),
            PathTarget::Subnet(_) => None,
        }
    }

    fn hops(&self, node: u32) -> Option<u8> {
        u8::try_from(node - 1).ok()
    }

    fn next_hop(&self, node: u32) -> Option<u32> {
        Some(node)
    }
}

fn identities(count: u32) -> Vec<LocalIdentity> {
    (1..=count).map(identity).collect()
}

/// A is node 1 at index 0, the destination is the last one.
struct Chain<'key> {
    net: Net<'key>,
    relays: Vec<RelayService>,
    router: SourceRouter,
    /// Frames each waypoint was handed, by index.
    seen: Vec<(usize, Vec<u8>)>,
    /// The waypoints find no next hop.
    no_route: bool,
}

impl<'key> Chain<'key> {
    fn new(
        identities: &'key [LocalIdentity],
        role: Role,
        (caps, enabled): (Capabilities, bool),
        strict: bool,
    ) -> Self {
        let all: Vec<&LocalIdentity> = identities.iter().collect();
        let mut net = Net::new(&all, 11);
        net.hold_transit = true;
        let last = identities.len() - 1;
        let mut relays = Vec::new();
        for (at, identity) in identities.iter().enumerate().take(last).skip(1) {
            let config = NodeConfig {
                relay_handoff: true,
                ..NodeConfig::default()
            };
            net.restart(at, identity, config);
            let node = identity.node_id.get();
            let mut relay = RelayService::new(node, role, RelayConfig::DESKTOP);
            relay.set_waypoint(caps, enabled);
            let network = net.nodes[at].manager.directory().path_network();
            let signer = Box::new(Key(key(node)));
            relay.set_reporter(Reporter::new(node, network, signer));
            relays.push(relay);
        }
        for at in 0..last {
            let now = net.now;
            let next = u32::try_from(at).unwrap() + 2;
            assert!(net.nodes[at].run(now, |manager, env| manager.connect(env, next)));
            net.run_for(1_000);
        }
        let destination = u32::try_from(last).unwrap() + 1;
        let mut router = SourceRouter::new(1);
        let path = PathConfig {
            route_id: ID,
            target: PathTarget::Node(destination),
            via: (2..destination).collect(),
            strict,
        };
        router.set_paths(MonoMs(net.now), vec![path]).unwrap();
        Self {
            net,
            relays,
            router,
            seen: Vec::new(),
            no_route: false,
        }
    }

    fn run(&mut self, millis: u64) {
        for _ in 0..millis {
            self.net.run_for(1);
            self.serve();
        }
    }

    fn serve(&mut self) {
        let now = self.net.now;
        let routed = !self.no_route;
        for (at, relay) in (1..).zip(&mut self.relays) {
            for event in std::mem::take(&mut self.net.nodes[at].events) {
                if let Event::Transit { frame, .. } = &event {
                    self.seen.push((at, frame.clone()));
                }
                self.net.nodes[at].run(now, |manager, env| {
                    relay.handle_event(manager, env, event, |target| routed.then_some(target))
                });
            }
        }
        let events = std::mem::take(&mut self.net.nodes[0].events);
        let router = &mut self.router;
        self.net.nodes[0].run(now, |manager, env| {
            for event in &events {
                router.on_event(manager, env, &Line, event);
            }
            router.pump(manager, env, &Line);
        });
    }

    fn state(&self) -> PathState {
        self.router.status(ID).unwrap().state
    }

    fn cause(&self) -> Option<(FallbackReason, u32)> {
        self.router.status(ID).unwrap().cause
    }

    fn delivered(&self) -> Vec<Vec<u8>> {
        self.net.nodes.last().unwrap().packets()
    }
}

/// An IPv4 packet of `len` bytes, otherwise like [`packet`].
fn sized(tag: u32, len: usize) -> Vec<u8> {
    let mut packet = packet(tag);
    packet.resize(len, 0);
    packet[2..4].copy_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
    packet
}

const SERVES: (Capabilities, bool) = (Capabilities::WAYPOINT, true);

#[test]
fn six_waypoints_carry_the_worst_case_mtu() {
    let identities = identities(8);
    let mut chain = Chain::new(&identities, Role::Full, SERVES, false);
    chain.run(3_000);
    assert_eq!(chain.state(), PathState::Active);
    let destination = 8;
    assert_eq!(
        chain
            .net
            .send(0, destination, &sized(1, SIX_WAYPOINT_MTU + 1)),
        Err(SendError::Mtu {
            available: SIX_WAYPOINT_MTU
        })
    );
    let largest = sized(2, SIX_WAYPOINT_MTU);
    chain.seen.clear();
    chain.net.send(0, destination, &largest).unwrap();
    chain.run(200);
    assert_eq!(chain.delivered(), vec![largest]);
    // With 35 bytes of link session each such frame fills the datagram.
    let full: Vec<_> = chain
        .seen
        .iter()
        .filter(|(_, frame)| frame.len() + 35 == 1_452)
        .collect();
    assert_eq!(full.len(), 6);
    for (at, frame) in full {
        let passed = u8::try_from(at - 1).unwrap();
        assert_eq!(frame[1..4], [21 - passed, 6, passed]);
    }
}

#[test]
fn a_waypoint_that_may_not_serve_says_so() {
    let identities = identities(3);
    for (role, waypoint) in [
        (Role::Full, (Capabilities::NATIVE_ONLY, true)),
        (Role::FullRelay, (Capabilities::WAYPOINT, false)),
        (Role::Access, SERVES),
    ] {
        let mut chain = Chain::new(&identities, role, waypoint, false);
        chain.run(3_000);
        assert_eq!(chain.cause(), Some((FallbackReason::PathError, 2)));
        assert!(chain.relays[0].dropped(RelayDrop::Waypoint) > 0);
        assert_eq!(chain.relays[0].forwarded(), (0, 0));
        // Default routing takes over.
        chain.net.send(0, 3, &packet(1)).unwrap();
        chain.run(100);
        assert_eq!(chain.delivered(), vec![packet(1)]);
    }
}

#[test]
fn a_strict_path_stops_at_a_refusing_waypoint() {
    let identities = identities(3);
    let mut chain = Chain::new(&identities, Role::Full, (SERVES.0, false), true);
    chain.run(3_000);
    assert_eq!(chain.state(), PathState::Blocked);
    assert_eq!(chain.net.send(0, 3, &packet(1)), Err(SendError::Blocked));
    chain.run(100);
    assert!(chain.delivered().is_empty());
}

#[test]
fn a_waypoint_without_a_route_names_the_next_node() {
    let identities = identities(3);
    let mut chain = Chain::new(&identities, Role::Full, SERVES, false);
    chain.no_route = true;
    chain.run(3_000);
    assert_eq!(chain.cause(), Some((FallbackReason::PathError, 3)));
}

/// Without this check an access node could take down anyone's path.
#[test]
fn an_access_node_cannot_have_the_path_of_another_reported() {
    let identities = identities(4);
    let all: Vec<&LocalIdentity> = identities.iter().collect();
    for (access_nodes, src, reported) in [
        (vec![], 4, true),
        (vec![1], 4, false),
        (vec![1], 1, true),
        // Not a member.
        (vec![], 9, false),
    ] {
        let mut net = Net::new(&all, 11);
        let config = NodeConfig {
            relay_handoff: true,
            ..NodeConfig::default()
        };
        net.restart(1, &identities[1], config);
        net.nodes[1].manager.directory_mut().access_nodes = access_nodes;
        let now = net.now;
        assert!(net.nodes[0].run(now, |manager, env| manager.connect(env, 2)));
        net.run_for(1_000);
        let mut relay = RelayService::new(2, Role::Full, RelayConfig::DESKTOP);
        relay.set_waypoint(SERVES.0, SERVES.1);
        relay.set_reporter(Reporter::new(2, [7; 16], Box::new(Key(key(2)))));
        // Out of hops: a complaint that anyone can provoke.
        let mut frame = vec![1, 1, 1, 0];
        for node in [src, 3u32, 2] {
            frame.extend_from_slice(&node.to_le_bytes());
        }
        frame.extend_from_slice(&[4; 40]);
        while net.nodes[1].manager.poll_output().is_some() {}
        let now = net.now;
        net.nodes[1].run(now, |manager, env| {
            let event = Event::Transit { from: 1, frame };
            relay.handle_event(manager, env, event, Some)
        });
        assert_eq!(relay.dropped(RelayDrop::Ttl), 1);
        let sent = net.nodes[1].manager.poll_output().is_some();
        assert_eq!(sent, reported, "{src}");
    }
}

#[test]
fn only_an_authorized_waypoint_passes_a_frame() {
    let identities = identities(3);
    let all: Vec<&LocalIdentity> = identities.iter().collect();
    let directory = Directory::of(&all);
    let frame = |route: &[u32]| {
        let len = u8::try_from(route.len()).unwrap();
        let mut frame = vec![1, 8, len, 0];
        frame.extend_from_slice(&1u32.to_le_bytes());
        frame.extend_from_slice(&3u32.to_le_bytes());
        for node in route {
            frame.extend_from_slice(&node.to_le_bytes());
        }
        frame.extend_from_slice(&[4; 40]);
        frame
    };
    let offer = |relay: &mut RelayService, from, route: &[u32]| {
        relay.offer(MonoMs(0), &directory, from, frame(route), Some)
    };
    let mut relay = RelayService::new(2, Role::Full, RelayConfig::DESKTOP);
    assert_eq!(offer(&mut relay, 1, &[2]), Err(RelayDrop::Waypoint));
    // A plain frame still needs the relay.
    assert_eq!(offer(&mut relay, 1, &[]), Err(RelayDrop::Disabled));
    relay.set_waypoint(Capabilities::WAYPOINT, true);
    assert_eq!(offer(&mut relay, 1, &[2]), Ok(()));
    assert_eq!(offer(&mut relay, 9, &[2]), Err(RelayDrop::Ineligible));
    assert_eq!(offer(&mut relay, 1, &[2, 2]), Err(RelayDrop::Malformed));
    // Waypoint frames draw on the same budget as any other.
    let refused = (0..2_000).find_map(|_| offer(&mut relay, 1, &[2]).err());
    assert!(matches!(
        refused,
        Some(RelayDrop::SourceRate | RelayDrop::QueueFull)
    ));
}
