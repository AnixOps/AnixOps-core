//! Traversal through simulated NATs (§§8.5 to 8.8). A and C start through the
//! relay B; where the NATs allow it the same session moves to a direct path.

#[allow(dead_code)]
#[path = "support/nat.rs"]
mod nat;
#[allow(dead_code)]
#[path = "support/sim.rs"]
mod sim;

use std::net::IpAddr;

use mesh_native_node::nat::{Exclusions, Net};
use mesh_native_node::LocalIdentity;
use nat::{Kind, Place, World, A, C};
use sim::identity;

fn identities() -> [LocalIdentity; 4] {
    [identity(1), identity(2), identity(3), identity(4)]
}

fn relayed(world: &mut World<'_>) {
    world.link_up();
    world.route_through_relay();
}

/// The path becomes direct on both ends and the session is the one made through
/// the relay.
fn upgrades(a: Place, c: Place, shared: bool) {
    let ids = identities();
    let mut world = World::new(&[&ids[0], &ids[1], &ids[2], &ids[3]], a, c, shared);
    relayed(&mut world);
    world.talk(30);
    assert!(world.direct(A, 3), "{a:?} {c:?}: A stays relayed");
    assert!(world.direct(C, 1), "{a:?} {c:?}: C stays relayed");
    let late = world.talk(3);
    for tag in late {
        assert!(world.nodes[C].received(tag), "{a:?} {c:?}: {tag} lost");
    }
    assert_eq!(world.nodes[A].sessions_up(3), 1, "{a:?} {c:?}");
    assert_eq!(world.nodes[C].sessions_up(1), 1, "{a:?} {c:?}");
}

/// The NATs allow no direct path: the relay keeps carrying, and probing stays
/// within its budgets.
fn stays_relayed(a: Place, c: Place) {
    let ids = identities();
    let mut world = World::new(&[&ids[0], &ids[1], &ids[2], &ids[3]], a, c, false);
    relayed(&mut world);
    let tags = world.talk(60);
    assert!(!world.direct(A, 3) && !world.direct(C, 1), "{a:?} {c:?}");
    for tag in tags {
        assert!(world.nodes[C].received(tag), "{a:?} {c:?}: {tag} lost");
    }
    for at in [A, C] {
        let times: Vec<u64> = world
            .peer_sends
            .iter()
            .filter(|&&(_, from)| from == at)
            .map(|&(time, _)| time)
            .collect();
        assert!(!times.is_empty(), "{a:?} {c:?}: nothing was probed");
        // Twenty per second and destination, and as many answers.
        let busiest = times
            .iter()
            .map(|&from| {
                times
                    .iter()
                    .filter(|&&t| t >= from && t < from + 1_000)
                    .count()
            })
            .max();
        assert!(busiest <= Some(40), "{a:?} {c:?}: {busiest:?} in a second");
        // One attempt, then a retry after 30 seconds.
        assert!(times.len() <= 200, "{a:?} {c:?}: {}", times.len());
    }
}

#[test]
fn public_and_cone_nats_reach_each_other_directly() {
    use Kind::{FullCone, PortRestricted, Restricted};
    upgrades(Place::Public, Place::Public, false);
    upgrades(Place::Behind(FullCone), Place::Behind(FullCone), false);
    upgrades(Place::Behind(Restricted), Place::Behind(Restricted), false);
    upgrades(
        Place::Behind(PortRestricted),
        Place::Behind(PortRestricted),
        false,
    );
    upgrades(Place::Public, Place::Behind(PortRestricted), false);
}

#[test]
fn a_symmetric_nat_gets_through_a_lenient_one() {
    let symmetric = Place::Behind(Kind::Symmetric);
    upgrades(symmetric, Place::Public, false);
    upgrades(symmetric, Place::Behind(Kind::FullCone), false);
    upgrades(symmetric, Place::Behind(Kind::Restricted), false);
}

#[test]
fn two_nats_in_a_row_are_crossed() {
    let double = Place::Double(Kind::PortRestricted);
    upgrades(double, Place::Behind(Kind::PortRestricted), false);
    upgrades(double, double, false);
}

#[test]
fn neighbours_use_their_own_network() {
    let behind = Place::Behind(Kind::Symmetric);
    upgrades(behind, behind, true);
}

#[test]
fn hard_nats_keep_the_relay() {
    let symmetric = Place::Behind(Kind::Symmetric);
    stays_relayed(symmetric, Place::Behind(Kind::PortRestricted));
    stays_relayed(symmetric, symmetric);
}

#[test]
fn a_lost_direct_path_falls_back_without_a_new_handshake() {
    let ids = identities();
    let cone = Place::Behind(Kind::PortRestricted);
    let mut world = World::new(&[&ids[0], &ids[1], &ids[2], &ids[3]], cone, cone, false);
    relayed(&mut world);
    world.talk(20);
    assert!(world.direct(A, 3) && world.direct(C, 1));
    world.cut = true;
    world.talk(12);
    assert!(!world.direct(A, 3) && !world.direct(C, 1));
    let after = world.talk(3);
    for tag in after {
        assert!(world.nodes[C].received(tag), "{tag} lost");
    }
    assert_eq!(world.nodes[A].sessions_up(3), 1);
    assert_eq!(world.nodes[C].sessions_up(1), 1);
}

#[test]
fn a_direct_path_that_turns_into_a_tunnel_is_left() {
    let ids = identities();
    let cone = Place::Behind(Kind::PortRestricted);
    let mut world = World::new(&[&ids[0], &ids[1], &ids[2], &ids[3]], cone, cone, false);
    relayed(&mut world);
    world.talk(20);
    assert!(world.direct(A, 3) && world.direct(C, 1));
    // A joins another network that covers the public address of C.
    let covered = Net::new(IpAddr::from([11, 1, 0, 3]), 32);
    let nat = &mut world.nodes[A].nat;
    nat.set_filter(Exclusions(vec![covered]), Vec::new());
    world.talk(1);
    assert!(!world.direct(A, 3));
    let tags = world.talk(12);
    // C still hears answers to its own probes, so only A has to leave.
    assert!(!world.direct(A, 3));
    for tag in tags {
        assert!(world.nodes[C].received(tag), "{tag} lost");
    }
    assert_eq!(world.nodes[A].sessions_up(3), 1);
}

#[test]
fn without_foreground_nothing_is_probed() {
    let ids = identities();
    let cone = Place::Behind(Kind::FullCone);
    let mut world = World::new(&[&ids[0], &ids[1], &ids[2], &ids[3]], cone, cone, false);
    for node in &mut world.nodes {
        node.nat.set_foreground(false);
    }
    relayed(&mut world);
    world.talk(20);
    assert!(world.peer_sends.is_empty());
    assert!(!world.direct(A, 3));
}

#[test]
fn a_probed_address_starts_the_first_session() {
    let ids = identities();
    let public = Place::Public;
    let mut world = World::new(&[&ids[0], &ids[1], &ids[2], &ids[3]], public, public, false);
    world.link_up();
    // The control plane carries both sets; there is no relay.
    let mapped = world.nodes[C].address;
    world.nodes[C].nat.set_mapped(vec![mapped]);
    let now = world.now;
    let set = world.nodes[C].run(now, |manager, nat, env| nat.local_set(manager, env));
    let set = set.unwrap();
    world.nodes[A].run(now, |manager, nat, env| {
        nat.import_set(manager, env, &set).unwrap();
        nat.published_to(env.now, 3);
    });
    let tags = world.talk(20);
    assert_eq!(world.nodes[A].sessions_up(3), 1);
    assert!(world.nodes[C].received(tags.end - 1));
}
