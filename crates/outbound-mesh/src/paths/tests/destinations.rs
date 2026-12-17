use super::*;

fn bidirectional() -> Answer {
    Answer::Capabilities(Capabilities::decode(&[8, 1, 16, 6, 24, 1, 32, 1]).unwrap())
}

fn bidirectional_path(via: &[u32]) -> CustomPath {
    let mut config = path(via);
    config.bidirectional = true;
    config
}

fn subnet_path(via: &[u32]) -> CustomPath {
    let mut config = bidirectional_path(via);
    config.target = PathTarget::Subnet(IpNet::parse("198.51.100.0/24").unwrap());
    config
}

fn host(last: u8) -> IpAddr {
    IpAddr::from([198, 51, 100, last])
}

/// Answers the capability queries and lets the paths leave their fallback,
/// which takes 10 s (spec §17.2.3). Returns the time after that.
fn settle(
    runtime: &mut PathRuntime,
    world: &World,
    answer: impl Fn(u32) -> Answer,
    now: Instant,
) -> Instant {
    runtime.evaluate(world, now);
    answer_all(runtime, world, answer, now);
    let later = now + RECOVERY;
    runtime.evaluate(world, later);
    later
}

#[test]
fn a_confirmed_member_path_routes_to_the_bidirectional_data_plane() {
    let mut world = World::new();
    let now = Instant::now();
    let mut runtime = PathRuntime::new(vec![bidirectional_path(&[W])], true, now);
    let later = settle(&mut runtime, &world, |_| bidirectional(), now);
    assert_eq!(state(&runtime, &world, later), ("active", None));
    let owner = [address(B)];
    let out = runtime
        .outbound(address(B), true, B, &owner, &world, later)
        .unwrap();
    let Route::Bidirectional(route) = out.route.clone() else {
        panic!("not bidirectional: {:?}", out.route);
    };
    assert_eq!(
        (route.waypoints.as_slice(), route.destination),
        (&[W][..], B)
    );
    assert_eq!(out.mss, None);
    assert_eq!(runtime.inbound_mss(address(B), true, &owner), None);
    assert_eq!(runtime.kept_waypoints(B), Some(vec![W]));
    // No probe is sent for it yet and the revision stays while nothing changes.
    assert!(runtime.probes(&mut counter(), later).is_empty());
    let again = runtime
        .outbound(address(B), true, B, &owner, &world, later)
        .unwrap();
    assert_eq!(again.route, Route::Bidirectional(route));
    // The waypoint goes away: the path falls back at once and sends by default.
    world.unreachable.insert(W);
    runtime.evaluate(&world, later);
    assert_eq!(
        state(&runtime, &world, later),
        ("fallback", Some(Reason::Unreachable))
    );
    let out = runtime
        .outbound(address(B), true, B, &owner, &world, later)
        .unwrap();
    assert_eq!(out.route, Route::BidirectionalFallback { clear: false });
}

#[test]
fn a_member_path_whose_owner_differs_from_the_packets_node_does_not_bypass_the_pins() {
    let world = World::new();
    let now = Instant::now();
    let mut runtime = PathRuntime::new(vec![bidirectional_path(&[W])], true, now);
    let later = settle(&mut runtime, &world, |_| bidirectional(), now);
    assert_eq!(state(&runtime, &world, later), ("active", None));
    let owner = [address(B)];
    // 两次判定之间成员的所有者变了：旧登记作废并交给节点按流固定模式，
    // 不返回裸默认选路（§17.2.9）。
    let out = runtime
        .outbound(address(B), true, X, &owner, &world, later)
        .unwrap();
    assert_eq!(out.route, Route::BidirectionalFallback { clear: true });
    // 所有者一致时仍走双向。
    let out = runtime
        .outbound(address(B), true, B, &owner, &world, later)
        .unwrap();
    assert!(
        matches!(out.route, Route::Bidirectional(_)),
        "{:?}",
        out.route
    );
}

#[test]
fn each_gateway_of_a_subnet_path_is_judged_with_its_own_effective_waypoints() {
    let world = World::new();
    let now = Instant::now();
    let mut runtime = PathRuntime::new(vec![subnet_path(&[W, X])], true, now);
    let (to_b, to_x) = (host(8), host(130));
    runtime.evaluate(&world, now);
    for (destination, gateway) in [(to_b, B), (to_x, X)] {
        runtime.outbound(
            destination,
            false,
            gateway,
            &[address(gateway)],
            &world,
            now,
        );
    }
    // Only W declares support for bidirectional paths.
    let answer = |id| {
        if id == W {
            bidirectional()
        } else {
            supported()
        }
    };
    answer_all(&mut runtime, &world, answer, now);
    let later = now + RECOVERY;
    runtime.evaluate(&world, later);
    // B is behind both waypoints, X is itself the second one.
    let out = runtime
        .outbound(to_b, false, B, &[address(B)], &world, later)
        .unwrap();
    assert_eq!(out.route, Route::BidirectionalFallback { clear: true });
    let out = runtime
        .outbound(to_x, false, X, &[address(X)], &world, later)
        .unwrap();
    assert!(matches!(
        &out.route,
        Route::Bidirectional(route) if route.waypoints == [W] && route.destination == X
    ));
    let status = runtime.status_with(&world, &|_| Registration::Registered, later);
    assert_eq!(status[0].state, "mixed");
    assert_eq!((status[0].reason, status[0].unreachable), (None, None));
    assert_eq!(
        status[0].destinations,
        Some(vec![
            DestinationState {
                gateway: Some(address(B)),
                state: "fallback",
                reason: Some(Reason::BidirectionalUnsupported),
                unreachable: Some(address(X)),
                count: 1,
            },
            DestinationState {
                gateway: Some(address(X)),
                state: "active",
                reason: None,
                unreachable: None,
                count: 1,
            },
        ])
    );
}

#[test]
fn a_failed_capability_query_freezes_the_translated_flows_and_they_resume() {
    let world = World::new();
    let now = Instant::now();
    let mut runtime = PathRuntime::new(vec![bidirectional_path(&[W])], true, now);
    let later = settle(&mut runtime, &world, |_| bidirectional(), now);
    assert_eq!(state(&runtime, &world, later), ("active", None));
    let owner = [address(B)];
    let kept = BTreeSet::from([W]);
    // A refresh of W's capability times out while W stays reachable: the
    // fallback only freezes the flows (spec §17.2.9), it does not clear them.
    runtime.caps.requery(W, later);
    assert_eq!(
        runtime.caps.take_due(|_| true, |_| None, &kept, later),
        vec![W]
    );
    runtime.answered(W, Answer::Failed, later);
    runtime.evaluate(&world, later);
    let out = runtime
        .outbound(address(B), true, B, &owner, &world, later)
        .unwrap();
    assert_eq!(out.route, Route::BidirectionalFallback { clear: false });
    // The next refresh answers: the path comes back and routes through W again.
    let retry = later + Duration::from_secs(5);
    runtime.caps.requery(W, retry);
    assert_eq!(
        runtime.caps.take_due(|_| true, |_| None, &kept, retry),
        vec![W]
    );
    runtime.answered(W, bidirectional(), retry);
    // Recovery waits RECOVERY from the first healthy evaluation.
    runtime.evaluate(&world, retry);
    let recovered = retry + RECOVERY;
    runtime.evaluate(&world, recovered);
    let out = runtime
        .outbound(address(B), true, B, &owner, &world, recovered)
        .unwrap();
    assert!(
        matches!(out.route, Route::Bidirectional(_)),
        "{:?}",
        out.route
    );
}

#[test]
fn registration_results_decide_the_listed_states() {
    let world = World::new();
    let now = Instant::now();
    let mut runtime = PathRuntime::new(vec![subnet_path(&[W])], true, now);
    runtime.evaluate(&world, now);
    // The gateway is only known once a destination behind it is used.
    let owner = [address(B)];
    let (first, second) = (host(8), host(9));
    for destination in [first, second] {
        runtime.outbound(destination, false, B, &owner, &world, now);
    }
    answer_all(&mut runtime, &world, |_| bidirectional(), now);
    let later = now + RECOVERY;
    runtime.evaluate(&world, later);
    for destination in [first, second] {
        let out = runtime
            .outbound(destination, false, B, &owner, &world, later)
            .unwrap();
        assert!(matches!(out.route, Route::Bidirectional(_)));
    }
    let listed = |result: &dyn Fn(Target) -> Registration| {
        let status = runtime.status_with(&world, result, later);
        (status[0].state, status[0].destinations.clone().unwrap())
    };
    let expect = |state, reason, unreachable, count| DestinationState {
        gateway: Some(address(B)),
        state,
        reason,
        unreachable,
        count,
    };

    let (top, states) = listed(&|_| Registration::Registered);
    assert_eq!(top, "scoped");
    assert_eq!(states, vec![expect("active", None, None, 2)]);

    let capacity = Registration::Refused(Reason::BidirectionalCapacity);
    let (top, states) = listed(&|target: Target| {
        if target == Target::Subnet(second) {
            capacity
        } else {
            Registration::Registered
        }
    });
    assert_eq!(top, "mixed");
    let refused = expect(
        "fallback",
        Some(Reason::BidirectionalCapacity),
        Some(address(W)),
        1,
    );
    assert_eq!(states, vec![expect("active", None, None, 1), refused]);

    // A destination still waiting for its registration is not listed.
    let (top, states) = listed(&|_| Registration::Waiting);
    assert_eq!(top, "scoped");
    assert!(states.is_empty());
}

#[test]
fn idle_destinations_stay_listed_only_while_registered() {
    let world = World::new();
    let now = Instant::now();
    let mut runtime = PathRuntime::new(vec![bidirectional_path(&[W])], true, now);
    let later = settle(&mut runtime, &world, |_| bidirectional(), now);
    // A subnet host behind the member the path names.
    let owner = [address(B)];
    runtime.outbound(host(8), false, B, &owner, &world, later);
    let idle = later + USED_WINDOW;
    let listed = |runtime: &PathRuntime, result: Registration| {
        let status = runtime.status_with(&world, &|_| result, idle);
        status[0].destinations.clone().unwrap()
    };
    // The path's own state stays that of the member.
    assert_eq!(state(&runtime, &world, idle).0, "active");
    assert_eq!(listed(&runtime, Registration::Registered).len(), 1);
    assert!(listed(&runtime, Registration::Unknown).is_empty());
    // Past the longest an established connection stays tracked it is dropped.
    runtime.evaluate(&world, idle + Duration::from_secs(4 * 3600));
    assert!(listed(&runtime, Registration::Registered).is_empty());
}

#[test]
fn path_errors_do_not_change_a_bidirectional_path() {
    let world = World::new();
    let now = Instant::now();
    let mut runtime = PathRuntime::new(vec![bidirectional_path(&[W])], true, now);
    let later = settle(&mut runtime, &world, |_| bidirectional(), now);
    let error = PathError {
        code: ErrorCode::NextUnreachable,
        origin: A,
        destination: B,
        failed: B,
    };
    assert!(!runtime.on_error(&error, W, &world, later));
    assert_eq!(state(&runtime, &world, later), ("active", None));
}

#[test]
fn a_member_path_takes_its_top_level_state_from_the_members_registration() {
    let world = World::new();
    let now = Instant::now();
    let mut runtime = PathRuntime::new(vec![bidirectional_path(&[W])], true, now);
    let later = settle(&mut runtime, &world, |_| bidirectional(), now);
    let top = |result: &dyn Fn(Target) -> Registration| {
        let status = runtime.status_with(&world, result, later);
        (
            status[0].state,
            status[0].reason,
            status[0].unreachable,
            status[0].destinations.clone(),
        )
    };
    let peer = Target::Peer(address(B));
    let only_peer = |result: Registration| {
        move |target: Target| {
            if target == peer {
                result
            } else {
                Registration::Unknown
            }
        }
    };
    // Registered, or no attempt yet: the path's own judgement stands.
    assert_eq!(
        top(&only_peer(Registration::Registered)),
        ("active", None, None, Some(vec![]))
    );
    assert_eq!(
        top(&only_peer(Registration::Unknown)),
        ("active", None, None, Some(vec![]))
    );
    // Registration unfinished: shown as unavailable, no node is blamed.
    assert_eq!(
        top(&only_peer(Registration::Waiting)),
        (
            "fallback",
            Some(Reason::BidirectionalUnavailable),
            None,
            Some(vec![])
        )
    );
    // Denied, unavailable or at capacity: fallback with the waypoint named.
    for reason in [
        Reason::BidirectionalDenied,
        Reason::BidirectionalUnavailable,
        Reason::BidirectionalCapacity,
    ] {
        assert_eq!(
            top(&only_peer(Registration::Refused(reason))),
            ("fallback", Some(reason), Some(address(W)), Some(vec![]))
        );
    }
}

#[test]
fn denied_and_capacity_held_destinations_are_listed_as_fallback_not_active() {
    let world = World::new();
    let now = Instant::now();
    let mut runtime = PathRuntime::new(vec![subnet_path(&[W])], true, now);
    runtime.evaluate(&world, now);
    let owner = [address(B)];
    let (denied, held, fine) = (host(8), host(9), host(10));
    for destination in [denied, held, fine] {
        runtime.outbound(destination, false, B, &owner, &world, now);
    }
    answer_all(&mut runtime, &world, |_| bidirectional(), now);
    let later = now + RECOVERY;
    runtime.evaluate(&world, later);
    for destination in [denied, held, fine] {
        let out = runtime
            .outbound(destination, false, B, &owner, &world, later)
            .unwrap();
        assert!(matches!(out.route, Route::Bidirectional(_)));
    }
    let result = |target: Target| match target {
        Target::Subnet(address) if address == denied => {
            Registration::Refused(Reason::BidirectionalDenied)
        }
        Target::Subnet(address) if address == held => {
            Registration::Refused(Reason::BidirectionalCapacity)
        }
        _ => Registration::Registered,
    };
    let status = runtime.status_with(&world, &result, later);
    assert_eq!(status[0].state, "mixed");
    let states = status[0].destinations.clone().unwrap();
    let find = |state: &str, reason| {
        states
            .iter()
            .find(|item| item.state == state && item.reason == reason)
            .map(|item| item.count)
    };
    assert_eq!(find("active", None), Some(1));
    assert_eq!(find("fallback", Some(Reason::BidirectionalDenied)), Some(1));
    assert_eq!(
        find("fallback", Some(Reason::BidirectionalCapacity)),
        Some(1)
    );
}
