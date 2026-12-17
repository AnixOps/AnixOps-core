mod destinations;
mod mode;

use super::*;
use crate::waypoint::{Body, EchoStatus, ErrorCode};

const A: u32 = 1;
const W: u32 = 2;
const B: u32 = 3;
const X: u32 = 4;

/// 默认各节点一跳可达。
struct World {
    addresses: BTreeMap<u32, IpAddr>,
    unreachable: BTreeSet<u32>,
    direct: BTreeSet<u32>,
    /// Nodes whose route information says they do not relay.
    not_relaying: BTreeSet<u32>,
    unverified_direct: bool,
    secure_mode: bool,
}

fn address(id: u32) -> IpAddr {
    IpAddr::from([192, 0, 2, id as u8])
}

impl World {
    fn new() -> Self {
        Self {
            addresses: [W, B, X].into_iter().map(|id| (id, address(id))).collect(),
            unreachable: BTreeSet::new(),
            direct: [W].into_iter().collect(),
            not_relaying: BTreeSet::new(),
            unverified_direct: false,
            secure_mode: true,
        }
    }
}

impl Facts for World {
    fn self_id(&self) -> u32 {
        A
    }
    fn owners(&self, address: IpAddr) -> Vec<u32> {
        self.addresses
            .iter()
            .filter(|(id, own)| **own == address && self.reachable(**id))
            .map(|(id, _)| *id)
            .collect()
    }
    fn reachable(&self, id: u32) -> bool {
        self.addresses.contains_key(&id) && !self.unreachable.contains(&id)
    }
    fn direct(&self, id: u32) -> bool {
        self.direct.contains(&id)
    }
    fn relays(&self, id: u32) -> bool {
        self.addresses.contains_key(&id) && !self.not_relaying.contains(&id)
    }
    fn hops(&self, from: u32, to: u32) -> Option<u32> {
        Some(u32::from(from != to))
    }
    fn advertiser(&self, _subnet: &IpNet) -> Option<u32> {
        Some(B)
    }
    fn unverified_direct(&self) -> bool {
        self.unverified_direct
    }
    fn secure_mode(&self) -> bool {
        self.secure_mode
    }
    fn in_topology(&self, id: u32) -> bool {
        self.addresses.contains_key(&id)
    }
    fn version(&self, _id: u32) -> Option<u32> {
        Some(1)
    }
    fn address(&self, id: u32) -> Option<IpAddr> {
        self.addresses.get(&id).copied()
    }
}

fn path(via: &[u32]) -> CustomPath {
    CustomPath {
        target: PathTarget::Peer(address(B)),
        via: via.iter().map(|id| address(*id)).collect(),
        bidirectional: false,
    }
}

fn supported() -> Answer {
    Answer::Capabilities(Capabilities::local(true))
}

fn state(runtime: &PathRuntime, world: &World, now: Instant) -> (&'static str, Option<Reason>) {
    let status = runtime.status(world, now);
    (status[0].state, status[0].reason)
}

/// Answers every query from `answer` and every probe in full.
fn answer_all(
    runtime: &mut PathRuntime,
    world: &World,
    answer: impl Fn(u32) -> Answer,
    now: Instant,
) {
    for id in runtime.take_queries(world, now) {
        runtime.answered(id, answer(id), now);
    }
    runtime.evaluate(world, now);
}

fn echo_all(runtime: &mut PathRuntime, probe: &Probe) -> bool {
    let mut closed = false;
    for waypoint in &probe.waypoints {
        let echo = Echo {
            origin: A,
            destination: probe.destination,
            waypoint: *waypoint,
            token: probe.token,
            status: EchoStatus::Forwarded,
        };
        closed |= runtime.on_echo(&echo, *waypoint, A);
    }
    closed
}

fn counter() -> impl FnMut() -> u64 {
    let mut next = 0u64;
    move || {
        next += 1;
        next
    }
}

#[test]
fn a_path_warms_up_then_encapsulates_and_clamps() {
    let world = World::new();
    let t0 = Instant::now();
    let mut runtime = PathRuntime::new(vec![path(&[W, X])], true, t0);
    runtime.evaluate(&world, t0);
    assert_eq!(state(&runtime, &world, t0), ("pending", None));
    // Pending: default routing, MSS for the configured waypoints.
    let out = runtime
        .outbound(address(B), true, B, &[address(B)], &world, t0)
        .unwrap();
    assert_eq!(out.route, Route::Default);
    assert_eq!(out.mss, Some(waypoint::max_mss(1, false)));
    assert_eq!(runtime.take_queries(&world, t0), vec![W, X]);
    runtime.answered(W, supported(), t0);
    runtime.answered(X, supported(), t0);
    runtime.evaluate(&world, t0);
    // Warming up: still pending, a probe goes out at once.
    assert_eq!(state(&runtime, &world, t0).0, "pending");
    let mut random = counter();
    let probes = runtime.probes(&mut random, t0);
    assert_eq!(probes.len(), 1);
    assert_eq!(probes[0].waypoints, vec![W, X]);
    assert_eq!(probes[0].destination, B);
    // Only one a second while warming.
    assert!(runtime.probes(&mut random, t0).is_empty());
    assert!(echo_all(&mut runtime, &probes[0]));
    runtime.evaluate(&world, t0);
    assert_eq!(state(&runtime, &world, t0), ("active", None));
    let out = runtime
        .outbound(address(B), true, B, &[address(B)], &world, t0)
        .unwrap();
    assert_eq!(out.route, Route::Encapsulate(vec![W, X]));
    assert_eq!(out.mss, Some(waypoint::max_mss(1, false)));
    assert_eq!(
        runtime.inbound_mss(address(B), true, &[address(B)]),
        Some(waypoint::max_mss(1, false))
    );
    // Another destination has no path.
    assert!(runtime
        .outbound(address(X), true, X, &[address(X)], &world, t0)
        .is_none());
}

#[test]
fn path_errors_hold_the_path_for_thirty_seconds() {
    let world = World::new();
    let t0 = Instant::now();
    let mut runtime = PathRuntime::new(vec![path(&[W, X])], true, t0);
    runtime.evaluate(&world, t0);
    answer_all(&mut runtime, &world, |_| supported(), t0);
    let probe = runtime.probes(&mut counter(), t0).remove(0);
    echo_all(&mut runtime, &probe);
    runtime.evaluate(&world, t0);
    assert_eq!(state(&runtime, &world, t0).0, "active");
    // An error that does not fit the path is refused.
    let wrong = PathError {
        code: ErrorCode::NextUnreachable,
        origin: A,
        destination: B,
        failed: B,
    };
    assert!(!runtime.on_error(&wrong, W, &world, t0));
    assert_eq!(runtime.counters().refused_errors, 1);
    let error = PathError { failed: X, ..wrong };
    assert!(runtime.on_error(&error, W, &world, t0));
    runtime.evaluate(&world, t0);
    let status = runtime.status(&world, t0);
    assert_eq!(status[0].state, "fallback");
    assert_eq!(status[0].reason, Some(Reason::Unreachable));
    assert_eq!(status[0].unreachable, Some(address(X)));
    let t29 = t0 + Duration::from_secs(29);
    runtime.evaluate(&world, t29);
    assert_eq!(state(&runtime, &world, t29).0, "fallback");
    // The hold is the wait: back at once when it ends.
    let t30 = t0 + ERROR_HOLD;
    runtime.evaluate(&world, t30);
    assert_eq!(state(&runtime, &world, t30), ("active", None));
    // Code 3 only asks again.
    let not_relay = PathError {
        code: ErrorCode::NotRelay,
        failed: W,
        ..error
    };
    assert!(runtime.on_error(&not_relay, W, &world, t30));
    assert_eq!(runtime.take_queries(&world, t30), vec![W]);
    runtime.evaluate(&world, t30);
    assert_eq!(state(&runtime, &world, t30).0, "active");
}

#[test]
fn falling_back_is_immediate_and_recovery_waits_ten_seconds() {
    let mut world = World::new();
    let t0 = Instant::now();
    let mut runtime = PathRuntime::new(vec![path(&[W])], true, t0);
    runtime.evaluate(&world, t0);
    answer_all(&mut runtime, &world, |_| supported(), t0);
    let probe = runtime.probes(&mut counter(), t0).remove(0);
    echo_all(&mut runtime, &probe);
    runtime.evaluate(&world, t0);
    assert_eq!(state(&runtime, &world, t0).0, "active");
    world.unreachable.insert(W);
    let t1 = t0 + Duration::from_secs(1);
    runtime.evaluate(&world, t1);
    let status = runtime.status(&world, t1);
    assert_eq!(status[0].state, "fallback");
    assert_eq!(status[0].reason, Some(Reason::Unreachable));
    assert_eq!(status[0].unreachable, Some(address(W)));
    world.unreachable.clear();
    let t2 = t0 + Duration::from_secs(2);
    runtime.evaluate(&world, t2);
    assert_eq!(state(&runtime, &world, t2).0, "fallback");
    let t11 = t2 + Duration::from_secs(9);
    runtime.evaluate(&world, t11);
    assert_eq!(state(&runtime, &world, t11).0, "fallback");
    let t12 = t2 + RECOVERY;
    runtime.evaluate(&world, t12);
    assert_eq!(state(&runtime, &world, t12).0, "active");
}

#[test]
fn an_unreachable_waypoint_at_start_is_reported_after_a_short_grace() {
    // Audit L1 of #376: a few seconds of `pending`, then the node that
    // is down, not a `pending_timeout` a minute later.
    let mut world = World::new();
    world.unreachable.insert(W);
    let t0 = Instant::now();
    let mut runtime = PathRuntime::new(vec![path(&[W])], true, t0);
    answer_all(&mut runtime, &world, |_| supported(), t0);
    assert_eq!(state(&runtime, &world, t0).0, "pending");
    let early = t0 + START_GRACE - Duration::from_millis(100);
    runtime.evaluate(&world, early);
    assert_eq!(state(&runtime, &world, early).0, "pending");
    let late = t0 + START_GRACE;
    runtime.evaluate(&world, late);
    let status = runtime.status(&world, late);
    assert_eq!(status[0].state, "fallback");
    assert_eq!(status[0].reason, Some(Reason::Unreachable));
    assert_eq!(status[0].unreachable, Some(address(W)));
}

#[test]
fn partly_encapsulable_paths_and_first_hops() {
    let world = World::new();
    let t0 = Instant::now();
    let mut runtime = PathRuntime::new(vec![path(&[W, X])], true, t0);
    runtime.evaluate(&world, t0);
    answer_all(
        &mut runtime,
        &world,
        |id| {
            if id == W {
                supported()
            } else {
                Answer::InvalidService
            }
        },
        t0,
    );
    let probe = runtime.probes(&mut counter(), t0).remove(0);
    assert_eq!(probe.waypoints, vec![W]);
    echo_all(&mut runtime, &probe);
    runtime.evaluate(&world, t0);
    let status = runtime.status(&world, t0);
    assert_eq!(status[0].state, "first_hop_only");
    assert_eq!(status[0].reason, Some(Reason::Unsupported));
    assert_eq!(status[0].unreachable, Some(address(X)));
    let out = runtime
        .outbound(address(B), true, B, &[address(B)], &world, t0)
        .unwrap();
    assert_eq!(out.route, Route::Encapsulate(vec![W]));
    assert_eq!(out.mss, Some(waypoint::max_mss(0, false)));
    // Without encryption nothing is encapsulable: the first hop is
    // kept by the connection to the direct neighbour that relays.
    let mut plain = PathRuntime::new(vec![path(&[W, X])], false, t0);
    plain.evaluate(&world, t0);
    let plain_answer = Answer::Capabilities(Capabilities {
        version: 0,
        max_waypoints: 0,
        relay: true,
        bidirectional: false,
        external_bridge: false,
    });
    answer_all(&mut plain, &world, |_| plain_answer, t0);
    let status = plain.status(&world, t0);
    assert_eq!(status[0].state, "first_hop_only");
    assert_eq!(status[0].reason, Some(Reason::Unsupported));
    let out = plain
        .outbound(address(B), true, B, &[address(B)], &world, t0)
        .unwrap();
    assert_eq!(out.route, Route::FirstHop(W));
    assert_eq!(out.mss, None);
}

/// Audit M-1: a direct neighbour that answers Error 3 (recorded as
/// "unsupported") but whose route information says it does not relay
/// is no first hop; the path falls back, names it, and sends nothing
/// to it. One that relays still is.
#[test]
fn a_neighbour_that_does_not_relay_is_no_first_hop() {
    let t0 = Instant::now();
    let mut world = World::new();
    world.not_relaying.insert(W);
    let mut runtime = PathRuntime::new(vec![path(&[W])], true, t0);
    runtime.evaluate(&world, t0);
    answer_all(&mut runtime, &world, |_| Answer::InvalidService, t0);
    let status = runtime.status(&world, t0);
    assert_eq!(status[0].state, "fallback");
    assert_eq!(status[0].reason, Some(Reason::NotRelay));
    assert_eq!(status[0].unreachable, Some(address(W)));
    let out = runtime.outbound(address(B), true, B, &[address(B)], &world, t0);
    if let Some(out) = out {
        assert_eq!(out.route, Route::Default);
    }

    // The same answer from a neighbour that relays keeps the first hop.
    let world = World::new();
    let mut runtime = PathRuntime::new(vec![path(&[W])], true, t0);
    runtime.evaluate(&world, t0);
    answer_all(&mut runtime, &world, |_| Answer::InvalidService, t0);
    let status = runtime.status(&world, t0);
    assert_eq!(status[0].state, "first_hop_only");
    assert_eq!(status[0].reason, Some(Reason::Unsupported));
    let out = runtime
        .outbound(address(B), true, B, &[address(B)], &world, t0)
        .unwrap();
    assert_eq!(out.route, Route::FirstHop(W));
}

#[test]
fn a_direct_unverified_destination_falls_back() {
    let mut world = World::new();
    world.unverified_direct = true;
    world.direct.insert(B);
    let t0 = Instant::now();
    let mut runtime = PathRuntime::new(vec![path(&[W])], true, t0);
    runtime.evaluate(&world, t0);
    let status = runtime.status(&world, t0);
    assert_eq!(status[0].state, "fallback");
    assert_eq!(status[0].reason, Some(Reason::Unsupported));
    assert_eq!(status[0].unreachable, Some(address(B)));
}

#[test]
fn capability_answers_back_off() {
    let t0 = Instant::now();
    let mut cache = CapCache::new(t0);
    let kept: BTreeSet<u32> = [W].into_iter().collect();
    let all = |_: u32| true;
    let version = |_: u32| Some(1);
    cache.want(W, &kept, t0);
    assert_eq!(cache.capability(W), Capability::Pending);
    assert!(cache.pending(W));
    let mut now = t0;
    let ask = |cache: &mut CapCache, now: Instant| cache.take_due(all, version, &kept, now);
    assert_eq!(ask(&mut cache, now), vec![W]);
    // Out already: not asked twice.
    assert!(ask(&mut cache, now).is_empty());
    for wait in [5u64, 10, 60, 120] {
        cache.answered(W, Answer::Failed, now);
        assert_eq!(cache.capability(W), Capability::Unknown);
        assert!(!cache.pending(W));
        assert!(ask(&mut cache, now + Duration::from_secs(wait - 1)).is_empty());
        now += Duration::from_secs(wait);
        assert_eq!(ask(&mut cache, now), vec![W]);
    }
    assert!(cache.answered(W, supported(), now));
    assert!(ask(&mut cache, now + REFRESH - Duration::from_secs(1)).is_empty());
    cache.requery(W, now);
    assert_eq!(ask(&mut cache, now), vec![W]);
    assert!(!cache.answered(W, supported(), now));
    // A changed route information version asks again at once.
    let newer =
        |cache: &mut CapCache, now: Instant| cache.take_due(all, |_: u32| Some(2), &kept, now);
    assert_eq!(newer(&mut cache, now), vec![W]);
    for wait in [60u64, 120, 240, 480, 600, 600] {
        cache.answered(W, Answer::InvalidService, now);
        assert_eq!(cache.capability(W), Capability::Unsupported);
        assert!(newer(&mut cache, now + Duration::from_secs(wait - 1)).is_empty());
        now += Duration::from_secs(wait);
        assert_eq!(newer(&mut cache, now), vec![W]);
    }
    // Gone from the topology: forgotten.
    cache.retain(|_| false, now);
    assert!(cache.is_empty());
}

#[test]
fn at_most_sixteen_queries_are_out() {
    let t0 = Instant::now();
    let mut cache = CapCache::new(t0);
    let kept: BTreeSet<u32> = (100..120).collect();
    for id in &kept {
        cache.want(*id, &kept, t0);
    }
    let first = cache.take_due(|_| true, |_| None, &kept, t0);
    assert_eq!(first.len(), MAX_QUERIES);
    assert!(cache.take_due(|_| true, |_| None, &kept, t0).is_empty());
    cache.answered(first[0], Answer::Failed, t0);
    assert_eq!(cache.take_due(|_| true, |_| None, &kept, t0).len(), 1);
    // Nodes outside the topology are not asked.
    let mut other = CapCache::new(t0);
    other.want(7, &kept, t0);
    assert!(other.take_due(|_| false, |_| None, &kept, t0).is_empty());
}

#[test]
fn triggered_queries_are_rate_limited_and_take_turns() {
    let t0 = Instant::now();
    let mut cache = CapCache::new(t0);
    let kept = BTreeSet::new();
    // Source 50 asks for many nodes, source 60 for one.
    for id in 1000..1300u32 {
        cache.trigger(id, 50, true);
    }
    assert_eq!(cache.dropped(), (300 - MAX_QUEUE) as u64);
    cache.trigger(5000, 60, true);
    assert_eq!(cache.dropped(), (300 - MAX_QUEUE + 1) as u64);
    // Off the topology: dropped, never queued.
    let mut fresh = CapCache::new(t0);
    fresh.trigger(9, 50, false);
    assert_eq!(fresh.dropped(), 1);
    assert!(!fresh.pending(9));
    // Make room for source 60 and a protected node.
    let mut cache = CapCache::new(t0);
    for id in 1000..1010u32 {
        cache.trigger(id, 50, true);
    }
    cache.trigger(5000, 60, true);
    cache.forwarded(1009, t0);
    cache.trigger(1009, 50, true);
    assert!(cache.pending(5000));
    let first = cache.take_due(|_| true, |_| None, &kept, t0);
    // Four a second: the protected node, then the sources in turn.
    assert_eq!(first, vec![1009, 5000, 1000, 1001]);
    assert!(cache.take_due(|_| true, |_| None, &kept, t0).is_empty());
    let later = cache.take_due(|_| true, |_| None, &kept, t0 + Duration::from_secs(1));
    assert_eq!(later.len(), 4);
}

#[test]
fn echoes_are_limited_in_three_layers() {
    let t0 = Instant::now();
    let mut limits = Limits::new(t0);
    // (i) 32 per (source, outer sender).
    let sent = (0..40).filter(|_| limits.echo(A, A, t0)).count();
    assert_eq!(sent, ECHO_PAIR_RATE as usize);
    // Another pair is not affected.
    assert!(limits.echo(A, W, t0));
    // A second later the pair has its tokens again.
    assert!(limits.echo(A, A, t0 + Duration::from_secs(1)));
    // (ii) and (iii): one outer sender forging many sources is held to
    // 64 a second once the process bucket is below half; the first
    // waypoint's own echoes still pass.
    let mut limits = Limits::new(t0);
    let mut forged = 0;
    for origin in 0..2000u32 {
        if limits.echo(origin + 100, X, t0) {
            forged += 1;
        }
    }
    assert!(forged <= ECHO_SOURCE_RATE as usize + (ECHO_RATE / 2) as usize);
    let mut others = 0;
    for origin in 0..300u32 {
        if limits.echo(origin + 10_000, origin + 10_000, t0) {
            others += 1;
        }
    }
    assert!(others > 0);
    let total = forged + others;
    assert!(total <= ECHO_RATE as usize);
}

#[test]
fn echo_tables_are_hard_bounded() {
    // Audit L3 of #376: with every entry active, new keys are refused
    // and known keys keep their buckets.
    let t0 = Instant::now();
    let mut limits = Limits::new(t0);
    let busy = || {
        let mut bucket = Bucket::full(ECHO_PAIR_RATE, t0);
        bucket.take(t0);
        bucket
    };
    for key in 0..LIMITER_ENTRIES as u32 {
        limits.echo_pairs.insert((key, key + 1), busy());
        limits.echo_sources.insert(key + 1, busy());
    }
    assert!(!limits.echo(9_999_999, 9_999_999, t0));
    assert!(!limits.echo(1, 9_999_999, t0));
    assert_eq!(limits.echo_pairs.len(), LIMITER_ENTRIES);
    assert_eq!(limits.echo_sources.len(), LIMITER_ENTRIES);
    assert!(limits.echo(0, 1, t0));

    // Only the per-source table is full: a new outer sender other than
    // the origin is refused and the table does not grow, a known one
    // still passes.
    let mut limits = Limits::new(t0);
    for key in 0..LIMITER_ENTRIES as u32 {
        limits.echo_sources.insert(key + 1, busy());
    }
    assert!(!limits.echo(5_000_000, 5_000_001, t0));
    assert_eq!(limits.echo_sources.len(), LIMITER_ENTRIES);
    assert!(limits.echo(7_000_000, 1, t0));
}

#[test]
fn errors_are_limited_per_kind_and_overall() {
    let t0 = Instant::now();
    let mut limits = Limits::new(t0);
    let error = PathError {
        code: ErrorCode::NextUnreachable,
        origin: A,
        destination: B,
        failed: X,
    };
    assert!(limits.error(&error, t0));
    assert!(!limits.error(&error, t0 + Duration::from_millis(999)));
    assert!(limits.error(&error, t0 + Duration::from_secs(1)));
    let mut limits = Limits::new(t0);
    let sent = (0..100u32)
        .filter(|failed| {
            limits.error(
                &PathError {
                    failed: *failed,
                    ..error
                },
                t0,
            )
        })
        .count();
    assert_eq!(sent, ERROR_RATE as usize);
}

#[test]
fn the_error_budget_is_shared_by_every_node_of_the_process() {
    let t0 = Instant::now();
    let mut first = Limits::new(t0);
    let mut second = Limits::new(t0);
    second.errors = first.errors.clone();
    let mut sent = 0;
    for failed in 0..100u32 {
        for limits in [&mut first, &mut second] {
            let error = PathError {
                code: ErrorCode::NextUnreachable,
                origin: A,
                destination: B,
                failed,
            };
            sent += usize::from(limits.error(&error, t0));
        }
    }
    // 两个节点合计不超过每秒 64 个；一秒后预算回满。
    assert_eq!(sent, ERROR_RATE as usize);
    assert!(first.errors.take(t0 + Duration::from_secs(1)));
}

#[test]
fn a_waypoint_echoes_forwards_and_reports_only_to_known_sources() {
    let world = World::new();
    let t0 = Instant::now();
    let mut runtime = PathRuntime::new(Vec::new(), true, t0);
    // Probe from B (as source) through this node (1) to X.
    let transit = Transit {
        origin: B,
        destination: W,
        remaining: vec![X],
        body: Body::Probe(7),
    };
    let outer = Outer {
        from: B,
        forward_counter: 1,
        latency_first: false,
    };
    // Nothing known yet: X and B are queued; status 1, no echo sent.
    let out = runtime.relay(&transit, outer, true, &world, t0);
    assert_eq!(out, Relayed::default());
    assert!(runtime.caps.pending(X) && runtime.caps.pending(B));
    for id in runtime.take_queries(&world, t0) {
        runtime.answered(id, supported(), t0);
    }
    let out = runtime.relay(&transit, outer, true, &world, t0);
    let echo = out.echo.unwrap();
    assert_eq!((echo.waypoint, echo.token), (A, 7));
    assert_eq!(echo.status, EchoStatus::Forwarded);
    let next = out.next.unwrap();
    assert_eq!((next.to, next.forward_counter), (X, 2));
    // Not relaying: a probe is dropped without an error.
    let out = runtime.relay(&transit, outer, false, &world, t0);
    assert_eq!(out.next, None);
    assert_eq!(out.error, None, "probes never cause errors");
}
