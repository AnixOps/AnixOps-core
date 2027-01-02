//! A deterministic network of routers: virtual time, per link delay and seeded
//! loss. Every step checks that no destination's next hops form a loop.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use ed25519_dalek::{Signer, SigningKey};
use mesh_native_core::MonoMs;
use mesh_native_graph::{Prefix, Role};
use mesh_native_node::routing::{
    LinkCarrier, RouteEnv, RouteMember, RouteOutput, RouteSigner, Router, RouterConfig,
    RoutingDirectory,
};

pub const NETWORK: [u8; 16] = *b"mesh-sim-network";
pub const UNIX: u64 = 1_700_000_000;

pub struct Key(pub SigningKey);

impl Key {
    pub fn of(node: u32) -> Self {
        Self(SigningKey::from_bytes(&[node as u8; 32]))
    }
}

impl RouteSigner for Key {
    fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.0.sign(message).to_bytes()
    }
}

/// Members, the subnets of other regions and the advertised prefixes.
#[derive(Default)]
pub struct Directory {
    pub members: BTreeMap<u32, RouteMember>,
    pub other_subnets: Vec<Prefix>,
    /// `(node, prefix)`: what [`RoutingDirectory::owners`] answers from.
    pub owned: Vec<(u32, Prefix)>,
}

impl Directory {
    pub fn add(&mut self, node: u32, role: Role) {
        let member = RouteMember {
            sign_pub: Key::of(node).0.verifying_key().to_bytes(),
            prev_sign_pub: None,
            role,
            advertise: Vec::new(),
            transit: false,
        };
        self.members.insert(node, member);
    }
}

impl RoutingDirectory for Directory {
    fn routing_network(&self) -> [u8; 16] {
        NETWORK
    }

    fn member(&self, node_id: u32) -> Option<RouteMember> {
        self.members.get(&node_id).cloned()
    }

    fn in_other_region_subnet(&self, prefix: &Prefix) -> bool {
        self.other_subnets
            .iter()
            .any(|subnet| subnet.contains(prefix))
    }

    fn compatibility_address(&self, _address: IpAddr) -> bool {
        false
    }

    fn owners(&self, address: IpAddr) -> Vec<(u32, u8)> {
        self.owned
            .iter()
            .filter(|(_, prefix)| prefix.covers(address))
            .map(|&(node, prefix)| (node, prefix.prefix_len()))
            .collect()
    }
}

struct Flying {
    from: u32,
    to: u32,
    body: Vec<u8>,
}

pub struct Net {
    pub now: u64,
    pub directory: Directory,
    pub routers: BTreeMap<u32, Router<Key>>,
    /// One way delay of each direction.
    links: BTreeMap<(u32, u32), u64>,
    flying: BTreeMap<(u64, u64), Flying>,
    sent: u64,
    pub loss_percent: u64,
    seed: u64,
    /// Next hops each host was told to use.
    pub applied: BTreeMap<(u32, u32), u32>,
    pub outputs: Vec<(u32, RouteOutput)>,
}

impl Net {
    pub fn new(nodes: &[(u32, Role)], seed: u64) -> Self {
        let mut directory = Directory::default();
        for &(node, role) in nodes {
            directory.add(node, role);
        }
        let routers = nodes
            .iter()
            .map(|&(node, role)| {
                let router = Router::new(node, role, RouterConfig::DESKTOP, Key::of(node));
                (node, router)
            })
            .collect();
        Self {
            now: 0,
            directory,
            routers,
            links: BTreeMap::new(),
            flying: BTreeMap::new(),
            sent: 0,
            loss_percent: 0,
            seed: seed | 1,
            applied: BTreeMap::new(),
            outputs: Vec::new(),
        }
    }

    pub fn full(nodes: &[u32]) -> Self {
        let nodes: Vec<(u32, Role)> = nodes.iter().map(|&node| (node, Role::Full)).collect();
        Self::new(&nodes, 1)
    }

    /// Runs `operation` on one router with the current inputs.
    pub fn with<T>(
        &mut self,
        node: u32,
        operation: impl FnOnce(&mut Router<Key>, &RouteEnv<'_>) -> T,
    ) -> T {
        let env = RouteEnv {
            now: MonoMs(self.now),
            unix: UNIX + self.now / 1_000,
            directory: &self.directory,
        };
        let router = self.routers.get_mut(&node).unwrap();
        let result = operation(router, &env);
        self.drain(node);
        result
    }

    pub fn connect(&mut self, a: u32, b: u32, delay_ms: u64) {
        self.links.insert((a, b), delay_ms);
        self.links.insert((b, a), delay_ms);
        self.with(a, |router, env| {
            router.neighbor_up(env, b, LinkCarrier::Udp);
        });
        self.with(b, |router, env| {
            router.neighbor_up(env, a, LinkCarrier::Udp);
        });
    }

    /// Both ends see the session go.
    pub fn sever(&mut self, a: u32, b: u32) {
        self.cut(a, b);
        self.with(a, |router, env| router.neighbor_down(env, b));
        self.with(b, |router, env| router.neighbor_down(env, a));
    }

    /// The path goes silent; only probes will tell.
    pub fn cut(&mut self, a: u32, b: u32) {
        self.links.remove(&(a, b));
        self.links.remove(&(b, a));
    }

    fn lost(&mut self) -> bool {
        self.seed ^= self.seed >> 12;
        self.seed ^= self.seed << 25;
        self.seed ^= self.seed >> 27;
        self.seed.wrapping_mul(0x2545_f491_4f6c_dd1d) % 100 < self.loss_percent
    }

    fn drain(&mut self, node: u32) {
        while let Some(output) = self.routers.get_mut(&node).unwrap().poll_output() {
            match output {
                RouteOutput::Send { to, body } => {
                    let Some(&delay) = self.links.get(&(node, to)) else {
                        continue;
                    };
                    if self.lost() {
                        continue;
                    }
                    self.sent += 1;
                    let datagram = Flying {
                        from: node,
                        to,
                        body,
                    };
                    self.flying.insert((self.now + delay, self.sent), datagram);
                }
                RouteOutput::NextHop { node: dst, hop } => match hop {
                    Some(hop) => {
                        self.applied.insert((node, dst), hop);
                    }
                    None => {
                        self.applied.remove(&(node, dst));
                    }
                },
                other => self.outputs.push((node, other)),
            }
        }
    }

    pub fn run_for(&mut self, millis: u64) {
        let end = self.now + millis;
        loop {
            let arrival = self.flying.keys().next().map(|&(at, _)| at);
            let timer = self
                .routers
                .values()
                .map(|router| router.next_deadline().0.max(self.now))
                .min();
            let Some(at) = arrival.into_iter().chain(timer).min() else {
                break;
            };
            if at > end {
                break;
            }
            self.now = at;
            self.step();
            self.assert_loop_free();
        }
        self.now = end;
    }

    fn step(&mut self) {
        while let Some(entry) = self.flying.first_entry() {
            if entry.key().0 > self.now {
                break;
            }
            let datagram = entry.remove();
            self.with(datagram.to, |router, env| {
                router.handle_control(env, datagram.from, &datagram.body);
            });
        }
        let now = self.now;
        let due: Vec<u32> = self
            .routers
            .iter()
            .filter(|(_, router)| router.next_deadline().0 <= now)
            .map(|(&node, _)| node)
            .collect();
        for node in due {
            self.with(node, |router, env| router.tick(env));
        }
    }

    pub fn assert_loop_free(&self) {
        for &target in self.routers.keys() {
            for &source in self.routers.keys() {
                let mut at = source;
                let mut seen = BTreeSet::new();
                while at != target {
                    assert!(
                        seen.insert(at),
                        "loop towards {target} at {at}, {} ms",
                        self.now
                    );
                    let Some(route) = self.routers[&at].route(target) else {
                        break;
                    };
                    at = route.next_hop;
                }
            }
        }
    }

    pub fn hop(&self, node: u32, target: u32) -> Option<u32> {
        self.routers[&node]
            .route(target)
            .map(|route| route.next_hop)
    }
}
