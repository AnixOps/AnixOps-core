//! Routing on top of the session manager: link sessions become neighbors and
//! the route table sets the next hop of an end-to-end session.
#![cfg(feature = "routing")]

#[allow(dead_code)]
#[path = "support/sim.rs"]
mod sim;

use std::collections::BTreeMap;
use std::net::IpAddr;

use ed25519_dalek::{Signer, SigningKey};
use mesh_native_graph::{Prefix, Role};
use mesh_native_node::routing::{RouteMember, RouteSigner, Router, RouterConfig, RoutingDirectory};
use mesh_native_node::{Event, LocalIdentity, NodeConfig, PeerDirectory};
use sim::{identity, packet, Directory, Net};

struct Key(SigningKey);

impl RouteSigner for Key {
    fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.0.sign(message).to_bytes()
    }
}

fn key(node: u32) -> SigningKey {
    SigningKey::from_bytes(&[node as u8; 32])
}

impl RoutingDirectory for Directory {
    fn routing_network(&self) -> [u8; 16] {
        PeerDirectory::network_id(self)
    }

    fn member(&self, node_id: u32) -> Option<RouteMember> {
        self.members.contains_key(&node_id).then(|| RouteMember {
            sign_pub: key(node_id).verifying_key().to_bytes(),
            prev_sign_pub: None,
            role: Role::Full,
            advertise: Vec::new(),
            transit: false,
        })
    }

    fn in_other_region_subnet(&self, _prefix: &Prefix) -> bool {
        false
    }

    fn compatibility_address(&self, _address: IpAddr) -> bool {
        false
    }

    fn owners(&self, _address: IpAddr) -> Vec<(u32, u8)> {
        Vec::new()
    }
}

/// Lets every router see its manager's events and run, then advances time.
fn run(net: &mut Net<'_>, routers: &mut BTreeMap<usize, Router<Key>>, millis: u64) {
    for _ in 0..millis / 100 {
        net.run_for(100);
        let now = net.now;
        for (&at, router) in routers.iter_mut() {
            let events = std::mem::take(&mut net.nodes[at].events);
            net.nodes[at].run(now, |manager, env| {
                for event in &events {
                    router.on_event(manager, env, event);
                }
                router.pump(manager, env);
            });
            // What routing has seen is gone; keep the packets for the test.
            let packets = events
                .into_iter()
                .filter(|event| matches!(event, Event::Packet { .. }));
            net.nodes[at].events.extend(packets);
        }
    }
}

#[test]
fn routing_gives_the_manager_its_next_hop() {
    let identities: Vec<LocalIdentity> = (1..=3).map(identity).collect();
    let refs: Vec<&LocalIdentity> = identities.iter().collect();
    let mut net = Net::new(&refs, 3);
    let relaying = NodeConfig {
        relay_handoff: true,
        ..NodeConfig::default()
    };
    net.restart(1, &identities[1], relaying);
    let mut routers: BTreeMap<usize, Router<Key>> = (0..3)
        .map(|at| {
            let node = at as u32 + 1;
            let signer = Key(key(node));
            let router = Router::new(node, Role::Full, RouterConfig::DESKTOP, signer);
            (at, router)
        })
        .collect();
    // 1 and 3 each have a link session with 2 only.
    let now = net.now;
    assert!(net.nodes[0].run(now, |manager, env| manager.connect(env, 2)));
    assert!(net.nodes[2].run(now, |manager, env| manager.connect(env, 2)));
    run(&mut net, &mut routers, 60_000);
    assert_eq!(routers[&0].next_hop(3), Some(2));
    assert_eq!(routers[&2].next_hop(1), Some(2));

    net.send(0, 3, &packet(1)).unwrap();
    run(&mut net, &mut routers, 5_000);
    assert_eq!(net.nodes[2].packets(), vec![packet(1)]);
}
