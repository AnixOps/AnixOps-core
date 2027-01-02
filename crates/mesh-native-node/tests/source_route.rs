//! The originator's path state machine of §6.4, its PathError checks (§6.5) and
//! probes (§6.6), driven without a network.

#![cfg(feature = "source-route")]

use std::collections::BTreeMap;

use ed25519_dalek::{Signer, SigningKey};
use mesh_native_core::MonoMs;
use mesh_native_graph::Prefix;
use mesh_native_node::source_route::{
    ConfigError, ErrorReason, FallbackReason, PathConfig, PathDirectory, PathEnv, PathError,
    PathOutput, PathState, PathTarget, PathTopology, ReportSigner, SourceRoute, SourceRouter,
    Standing,
};

const NETWORK: [u8; 16] = [7; 16];
const UNIX: u64 = 1_700_000_000;
const A: u32 = 1;
const W1: u32 = 2;
const W2: u32 = 3;
const C: u32 = 4;
const ID: u32 = 9;

struct Key(SigningKey);

impl ReportSigner for Key {
    fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.0.sign(message).to_bytes()
    }
}

fn key(node: u32) -> SigningKey {
    SigningKey::from_bytes(&[node as u8; 32])
}

struct World {
    hops: BTreeMap<u32, u8>,
    standing: BTreeMap<u32, Standing>,
    /// The link peer towards every node, if not the node itself.
    via: Option<u32>,
}

impl PathTopology for World {
    fn destination(&self, target: &PathTarget) -> Option<u32> {
        match target {
            PathTarget::Node(node) => Some(*node),
            PathTarget::Subnet(_) => Some(C),
        }
    }

    fn hops(&self, node: u32) -> Option<u8> {
        self.hops.get(&node).copied()
    }

    fn next_hop(&self, node: u32) -> Option<u32> {
        self.via.or(Some(node))
    }
}

impl PathDirectory for World {
    fn path_network(&self) -> [u8; 16] {
        NETWORK
    }

    fn standing(&self, node_id: u32) -> Standing {
        self.standing
            .get(&node_id)
            .copied()
            .unwrap_or(Standing::Allowed)
    }

    fn report_keys(&self, node_id: u32) -> Vec<[u8; 32]> {
        vec![key(node_id).verifying_key().to_bytes()]
    }
}

/// What the network does with a probe.
#[derive(Clone, Copy, PartialEq)]
enum Probe {
    Answered,
    Lost,
    Unsent,
}

struct Rig {
    router: SourceRouter,
    world: World,
    now: u64,
    draws: u64,
    probes: usize,
    route: Option<SourceRoute>,
}

impl Rig {
    /// A, waypoints W1 and W2, destination C, one hop apart each.
    fn new(strict: bool) -> Self {
        let world = World {
            hops: BTreeMap::from([(W1, 1), (W2, 2), (C, 3)]),
            standing: BTreeMap::new(),
            via: None,
        };
        let mut rig = Self {
            router: SourceRouter::new(A),
            world,
            now: 1_000,
            draws: 0,
            probes: 0,
            route: None,
        };
        let path = PathConfig {
            route_id: ID,
            target: PathTarget::Node(C),
            via: vec![W1, W2],
            strict,
        };
        rig.router.set_paths(MonoMs(rig.now), vec![path]).unwrap();
        rig
    }

    fn with<T>(&mut self, operation: impl FnOnce(&mut SourceRouter, &mut PathEnv<'_>) -> T) -> T {
        let draws = &mut self.draws;
        let mut entropy = |output: &mut [u8]| {
            *draws += 1;
            output.copy_from_slice(&draws.to_le_bytes());
        };
        let mut env = PathEnv {
            now: MonoMs(self.now),
            unix: UNIX + self.now / 1_000,
            directory: &self.world,
            topology: &self.world,
            entropy: &mut entropy,
        };
        operation(&mut self.router, &mut env)
    }

    /// Handles what the router wants done and returns it.
    fn drain(&mut self, probe: Probe) -> Vec<PathOutput> {
        let mut seen = Vec::new();
        while let Some(output) = self.router.poll_output() {
            match &output {
                PathOutput::Install { entry, .. } => {
                    self.route = entry.as_ref().map(|(_, route)| route.clone());
                }
                PathOutput::Probe {
                    route_id,
                    nonce,
                    node,
                    body,
                    ..
                } => {
                    self.probes += 1;
                    let mut answer = body.clone();
                    answer[0] = 0x22;
                    match probe {
                        Probe::Answered => self.with(|router, env| {
                            router.on_probe_ack(env, *node, &answer);
                        }),
                        Probe::Unsent => {
                            let now = MonoMs(self.now);
                            self.router.probe_unsent(now, *route_id, *nonce);
                        }
                        Probe::Lost => {}
                    }
                }
                _ => {}
            }
            seen.push(output);
        }
        seen
    }

    fn run(&mut self, millis: u64, probe: Probe) -> Vec<PathOutput> {
        let end = self.now + millis;
        let mut seen = self.drain(probe);
        while self.now < end {
            self.now += 100;
            self.with(|router, env| router.tick(env));
            seen.extend(self.drain(probe));
        }
        seen
    }

    fn state(&self) -> PathState {
        self.router.status(ID).unwrap().state
    }

    fn cause(&self) -> Option<(FallbackReason, u32)> {
        self.router.status(ID).unwrap().cause
    }

    fn report(&self, reporter: u32, failed: u32) -> PathError {
        PathError {
            reason: ErrorReason::NoRoute,
            target_node: A,
            reporter,
            failed_node: failed,
            dst_node: C,
            ts: u32::try_from(UNIX + self.now / 1_000).unwrap(),
            signature: [0; 64],
        }
    }

    fn deliver(&mut self, report: PathError) -> bool {
        let signed = report.clone().sign(&NETWORK, &Key(key(report.reporter)));
        self.with(|router, env| router.on_path_error(env, &signed.encode()))
    }
}

fn through() -> SourceRoute {
    SourceRoute::Via {
        waypoints: vec![W1, W2],
        strict: false,
    }
}

#[test]
fn probes_bring_a_path_up_and_down() {
    let mut rig = Rig::new(false);
    assert_eq!(rig.state(), PathState::Pending);
    rig.run(1_000, Probe::Answered);
    assert_eq!(rig.state(), PathState::Active);
    assert_eq!(rig.route, Some(through()));

    rig.run(30_000, Probe::Lost);
    assert_eq!(rig.state(), PathState::Fallback);
    assert_eq!(rig.cause(), Some((FallbackReason::ProbeTimeout, W1)));
    assert_eq!(rig.route, Some(SourceRoute::Usual));

    // Three answers ten seconds apart, not fewer.
    rig.run(15_000, Probe::Answered);
    assert_eq!(rig.state(), PathState::Fallback);
    rig.run(20_000, Probe::Answered);
    assert_eq!(rig.state(), PathState::Active);
    assert_eq!(rig.route, Some(through()));
}

#[test]
fn a_path_waits_at_most_thirty_seconds() {
    let mut rig = Rig::new(false);
    rig.run(29_000, Probe::Unsent);
    assert_eq!(rig.state(), PathState::Pending);
    assert_eq!(rig.route, Some(SourceRoute::Usual));
    rig.run(2_000, Probe::Unsent);
    assert_eq!(rig.cause(), Some((FallbackReason::ProbeTimeout, W1)));
}

#[test]
fn a_failed_precheck_sends_nothing() {
    for (standing, reason) in [
        (Standing::NotAuthorized, FallbackReason::NotAuthorized),
        (Standing::Revoked, FallbackReason::Revoked),
    ] {
        let mut rig = Rig::new(false);
        rig.world.standing.insert(W2, standing);
        rig.run(20_000, Probe::Answered);
        assert_eq!(rig.cause(), Some((reason, W2)));
        assert_eq!(rig.probes, 0);
    }
    let mut rig = Rig::new(false);
    rig.world.hops.remove(&W1);
    rig.world.hops.remove(&W2);
    rig.run(1_000, Probe::Answered);
    assert_eq!(rig.cause(), Some((FallbackReason::Unreachable, W1)));
    assert_eq!(rig.probes, 0);
    // Four hops a segment against a ttl of nine.
    rig.world.hops = BTreeMap::from([(W1, 4), (W2, 8), (C, 12)]);
    rig.run(1_000, Probe::Answered);
    assert_eq!(rig.cause(), Some((FallbackReason::HopLimit, C)));
    assert_eq!(rig.probes, 0);
    // The cause has to stay away while three probes come back.
    rig.world.hops = BTreeMap::from([(W1, 1), (W2, 2), (C, 3)]);
    rig.run(15_000, Probe::Answered);
    assert_eq!(rig.state(), PathState::Fallback);
    rig.run(10_000, Probe::Answered);
    assert_eq!(rig.state(), PathState::Active);
}

#[test]
fn a_strict_path_drops_instead_of_falling_back() {
    let mut rig = Rig::new(true);
    rig.drain(Probe::Lost);
    assert_eq!(rig.route, Some(SourceRoute::Blocked));
    rig.run(1_000, Probe::Answered);
    assert_eq!(rig.state(), PathState::Active);
    rig.world.standing.insert(W1, Standing::NotAuthorized);
    rig.run(1_000, Probe::Answered);
    assert_eq!(rig.state(), PathState::Blocked);
    assert_eq!(rig.cause(), Some((FallbackReason::NotAuthorized, W1)));
    assert_eq!(rig.route, Some(SourceRoute::Blocked));
}

#[test]
fn a_strict_path_keeps_the_waypoints_past_its_destination() {
    let mut rig = Rig::new(true);
    let mut address = [0; 16];
    address[0] = 10;
    let path = PathConfig {
        route_id: ID,
        target: PathTarget::Subnet(Prefix::new(4, 8, address).unwrap()),
        via: vec![C, W1],
        strict: true,
    };
    rig.router.set_paths(MonoMs(rig.now), vec![path]).unwrap();
    rig.run(1_000, Probe::Lost);
    // The advertiser is the first waypoint, so there is nothing to probe. The
    // packets may go to another one before the next tick.
    assert_eq!(rig.state(), PathState::Active);
    assert_eq!(rig.probes, 0);
    let waypoints = vec![C, W1];
    let strict = true;
    assert_eq!(rig.route, Some(SourceRoute::Via { waypoints, strict }));
}

#[test]
fn a_path_error_holds_the_path_down() {
    let mut rig = Rig::new(false);
    rig.run(1_000, Probe::Answered);
    let report = rig.report(W2, C);
    assert!(rig.deliver(report.clone()));
    assert_eq!(rig.cause(), Some((FallbackReason::PathError, C)));
    // The same report, or an older one, is taken once.
    assert!(!rig.deliver(report));
    rig.run(25_000, Probe::Answered);
    assert_eq!(rig.state(), PathState::Fallback);
    rig.run(15_000, Probe::Answered);
    assert_eq!(rig.state(), PathState::Active);
}

#[test]
fn a_full_quota_is_only_recorded() {
    let mut rig = Rig::new(false);
    rig.run(1_000, Probe::Answered);
    let report = PathError {
        reason: ErrorReason::Quota,
        ..rig.report(W2, W2)
    };
    assert!(!rig.deliver(report));
    assert_eq!(rig.state(), PathState::Active);
    assert_eq!(rig.route, Some(through()));
    // A later timeout blames the node it named.
    rig.run(30_000, Probe::Lost);
    assert_eq!(rig.cause(), Some((FallbackReason::ProbeTimeout, W2)));
}

#[test]
fn only_the_path_can_report_on_it() {
    let mut rig = Rig::new(false);
    rig.run(1_000, Probe::Answered);
    let good = rig.report(W1, W2);
    let refused = [
        // Not a waypoint, the destination or the first hop.
        PathError {
            reporter: 8,
            failed_node: 8,
            ..good.clone()
        },
        PathError {
            failed_node: 8,
            ..good.clone()
        },
        PathError {
            target_node: 8,
            ..good.clone()
        },
        PathError {
            dst_node: 8,
            ..good.clone()
        },
        PathError {
            ts: good.ts - 301,
            ..good.clone()
        },
        PathError {
            ts: good.ts + 301,
            ..good.clone()
        },
    ];
    for report in refused {
        assert!(!rig.deliver(report.clone()), "{report:?}");
    }
    // Signed by someone else.
    let forged = good.clone().sign(&NETWORK, &Key(key(8))).encode();
    assert!(!rig.with(|router, env| router.on_path_error(env, &forged)));
    assert_eq!(rig.state(), PathState::Active);
    // The next hop on the way to the first waypoint is heard too.
    rig.world.via = Some(7);
    assert!(rig.deliver(rig.report(7, 7)));
    assert_eq!(rig.cause(), Some((FallbackReason::PathError, 7)));
}

#[test]
fn signature_checks_have_a_budget() {
    let mut rig = Rig::new(false);
    rig.run(1_000, Probe::Answered);
    let good = rig.report(W1, W2);
    let forged = good.clone().sign(&NETWORK, &Key(key(8))).encode();
    for _ in 0..20 {
        assert!(!rig.with(|router, env| router.on_path_error(env, &forged)));
    }
    assert!(!rig.deliver(good.clone()));
    rig.now += 1_000;
    assert!(rig.deliver(good));
}

#[test]
fn comparison_and_measuring_probes() {
    let mut rig = Rig::new(false);
    rig.run(1_000, Probe::Answered);
    assert!(rig.with(|router, env| router.compare(env, C, W1, W2)));
    assert!(!rig.with(|router, env| router.compare(env, W2, W1, C)));
    // Only the alternative, which is asked second, answers.
    let probes: Vec<_> = std::iter::from_fn(|| rig.router.poll_output()).collect();
    assert_eq!(probes.len(), 2);
    let Some(PathOutput::Probe {
        route_id: 0,
        first_hop: Some(W2),
        body,
        ..
    }) = probes.last()
    else {
        panic!("no probe through the alternative");
    };
    let mut answer = body.clone();
    answer[0] = 0x22;
    rig.with(|router, env| router.on_probe_ack(env, C, &answer));
    let seen = rig.run(4_000, Probe::Answered);
    assert!(seen.contains(&PathOutput::Suspect { node: C }));

    assert!(rig.with(|router, env| router.measure(env, C, W1)));
    let Some(PathOutput::Probe { body, .. }) = rig.router.poll_output() else {
        panic!("no measuring probe");
    };
    rig.now += 40;
    let mut answer = body;
    answer[0] = 0x22;
    rig.with(|router, env| router.on_probe_ack(env, C, &answer));
    assert_eq!(rig.router.relay_cost_ms(MonoMs(rig.now), C), Some(40));
    let later = MonoMs(rig.now + 30_000);
    assert_eq!(rig.router.relay_cost_ms(later, C), None);
}

#[test]
fn a_comparison_needs_both_probes() {
    let mut rig = Rig::new(false);
    rig.run(1_000, Probe::Answered);
    assert!(rig.with(|router, env| router.compare(env, C, W1, W2)));
    let probes: Vec<_> = std::iter::from_fn(|| rig.router.poll_output()).collect();
    let [PathOutput::Probe { nonce, .. }, PathOutput::Probe { body, .. }] = &probes[..] else {
        panic!("not two probes");
    };
    // The one through the next hop in use never left.
    rig.router.probe_unsent(MonoMs(rig.now), 0, *nonce);
    let mut answer = body.clone();
    answer[0] = 0x22;
    rig.with(|router, env| router.on_probe_ack(env, C, &answer));
    let seen = rig.run(4_000, Probe::Answered);
    assert!(!seen.contains(&PathOutput::Suspect { node: C }));
}

#[test]
fn paths_are_checked() {
    let path = |route_id, target, via: &[u32]| PathConfig {
        route_id,
        target: PathTarget::Node(target),
        via: via.to_vec(),
        strict: false,
    };
    let mut router = SourceRouter::new(A);
    for (paths, error) in [
        (vec![path(0, C, &[W1])], ConfigError::RouteId),
        (
            vec![path(1, C, &[W1]), path(1, W2, &[W1])],
            ConfigError::RouteId,
        ),
        (vec![path(1, C, &[])], ConfigError::Via),
        (vec![path(1, C, &[5, 6, 7, 8, 9, 10, 11])], ConfigError::Via),
        (vec![path(1, C, &[W1, W1])], ConfigError::Via),
        (vec![path(1, C, &[A])], ConfigError::Via),
        (vec![path(1, C, &[C])], ConfigError::Via),
        (vec![path(1, A, &[W1])], ConfigError::Target),
        (
            vec![path(1, C, &[W1]), path(2, C, &[W2])],
            ConfigError::Target,
        ),
    ] {
        assert_eq!(router.set_paths(MonoMs(0), paths), Err(error));
        assert_eq!(router.poll_output(), None);
    }
    router
        .set_paths(MonoMs(0), vec![path(1, C, &[5, 6, 7, 8, 9, 10])])
        .unwrap();
    router.set_paths(MonoMs(0), Vec::new()).unwrap();
    let outputs: Vec<_> = std::iter::from_fn(|| router.poll_output()).collect();
    assert_eq!(
        outputs.last(),
        Some(&PathOutput::Install {
            route_id: 1,
            entry: None
        })
    );
}
