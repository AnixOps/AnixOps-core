use super::*;

#[test]
fn bidirectional_capability_is_cached_only_for_supporting_relays() {
    let now = Instant::now();
    let mut runtime = PathRuntime::new(Vec::new(), true, now);
    let kept = BTreeSet::from([W]);
    let remote = [8, 1, 16, 6, 24, 1, 32, 1];
    let legacy = &remote[..6];
    assert_eq!(Capabilities::local(true).encode().as_slice(), legacy);
    assert!(Capabilities::decode(&[32]).is_none());
    assert!(!runtime.supports_bidirectional(W));
    runtime.caps.want(W, &kept, now);
    for (wire, supported, changed) in [
        (legacy, false, true),
        (&remote, true, true),
        (&remote, true, false),
        (legacy, false, true),
        (&[8, 1, 32, 1], false, true),
        (&[24, 1, 32, 1], false, true),
    ] {
        let caps = Capabilities::decode(wire).unwrap();
        assert_eq!(caps.encode().as_slice(), wire);
        let cache = &mut runtime.caps;
        cache.requery(W, now);
        assert_eq!(cache.take_due(|_| true, |_| None, &kept, now), vec![W]);
        assert_eq!(cache.answered(W, Answer::Capabilities(caps), now), changed);
        assert_eq!(runtime.supports_bidirectional(W), supported);
    }
}

#[test]
fn a_waypoint_that_never_answers_times_out_and_comes_back_slowly() {
    let world = World::new();
    let t0 = Instant::now();
    let mut runtime = PathRuntime::new(vec![path(&[W])], true, t0);
    runtime.evaluate(&world, t0);
    assert_eq!(runtime.take_queries(&world, t0), vec![W]);
    let t59 = t0 + Duration::from_secs(59);
    runtime.evaluate(&world, t59);
    assert_eq!(state(&runtime, &world, t59).0, "pending");
    let t60 = t0 + PENDING_LIMIT;
    runtime.evaluate(&world, t60);
    let status = runtime.status(&world, t60);
    assert_eq!(status[0].state, "fallback");
    assert_eq!(status[0].reason, Some(Reason::PendingTimeout));
    assert_eq!(status[0].unreachable, Some(address(W)));
    // The answer arrives: no warm-up and no pending again; two clean
    // probe rounds and 10 s are needed.
    runtime.answered(W, supported(), t60);
    runtime.evaluate(&world, t60);
    assert_eq!(state(&runtime, &world, t60).1, Some(Reason::PendingTimeout));
    let mut random = counter();
    let mut now = t60;
    let mut rounds = 0;
    while state(&runtime, &world, now).0 == "fallback" {
        now += Duration::from_secs(1);
        runtime.close_rounds(now);
        for probe in runtime.probes(&mut random, now) {
            echo_all(&mut runtime, &probe);
            rounds += 1;
        }
        runtime.evaluate(&world, now);
        assert_ne!(state(&runtime, &world, now).0, "pending");
        assert!(now < t60 + Duration::from_secs(60));
    }
    assert_eq!(state(&runtime, &world, now), ("active", None));
    assert!(rounds >= 2);
    assert!(now >= t60 + RECOVERY);
}

#[test]
fn bidirectional_falls_back_without_confirmed_capabilities() {
    let world = World::new();
    let now = Instant::now();
    for answer in [supported(), Answer::InvalidService, Answer::Failed] {
        let mut config = path(&[W, X]);
        config.bidirectional = true;
        let mut runtime = PathRuntime::new(vec![config], true, now);
        assert_eq!(
            state(&runtime, &world, now),
            ("fallback", Some(Reason::BidirectionalUnsupported))
        );
        runtime.evaluate(&world, now);
        let mut queries = runtime.take_queries(&world, now);
        queries.sort_unstable();
        assert_eq!(queries, vec![W, X]);
        for id in queries {
            runtime.answered(id, answer, now);
        }
        runtime.evaluate(&world, now);
        let status = runtime.status(&world, now);
        assert!(status[0].bidirectional);
        assert_eq!(status[0].state, "fallback");
        assert_eq!(status[0].reason, Some(Reason::BidirectionalUnsupported));
        assert_eq!(status[0].unreachable, Some(address(W)));
        assert!(runtime.probes(&mut counter(), now).is_empty());
        let out = runtime
            .outbound(address(B), true, B, &[address(B)], &world, now)
            .unwrap();
        assert_eq!(out.route, Route::Default);
        assert_eq!(out.mss, None);
        assert_eq!(runtime.inbound_mss(address(B), true, &[address(B)]), None);
        assert!(runtime.kept_waypoints(B).is_none());
    }
}

#[test]
fn changing_direction_discards_one_way_state_and_rechecks_effective_waypoints() {
    let world = World::new();
    let now = Instant::now();
    let one_way = path(&[W]);
    let mut runtime = PathRuntime::new(vec![one_way.clone()], true, now);
    runtime.evaluate(&world, now);
    answer_all(&mut runtime, &world, |_| supported(), now);
    let probe = runtime.probes(&mut counter(), now).remove(0);
    echo_all(&mut runtime, &probe);
    runtime.evaluate(&world, now);
    assert_eq!(state(&runtime, &world, now).0, "active");

    let mut config = one_way;
    config.bidirectional = true;
    runtime.set_paths(vec![config.clone()], now);
    runtime.evaluate(&world, now);
    assert_eq!(
        state(&runtime, &world, now),
        ("fallback", Some(Reason::BidirectionalUnsupported))
    );
    assert!(!runtime.on_error(
        &PathError {
            code: ErrorCode::DestinationUnreachable,
            origin: A,
            destination: B,
            failed: B,
        },
        W,
        &world,
        now
    ));
    assert!(runtime.probes(&mut counter(), now).is_empty());

    config.target = PathTarget::Subnet(IpNet::parse("198.51.100.0/24").unwrap());
    config.via.insert(0, address(B));
    runtime.set_paths(vec![config.clone()], now);
    runtime.evaluate(&world, now);
    let status = runtime.status(&world, now);
    assert_eq!(status[0].via, config.via);
    assert_eq!(status[0].state, "fallback");
    assert_eq!(status[0].reason, Some(Reason::BidirectionalUnavailable));
    assert_eq!(status[0].unreachable, Some(address(B)));
    let reason = status[0].reason.unwrap().as_str();
    assert_eq!(reason, "bidirectional_unavailable");
}

#[test]
fn legacy_mode_takes_precedence_when_the_advertiser_is_the_first_waypoint() {
    let mut world = World::new();
    world.secure_mode = false;
    let now = Instant::now();
    let mut config = path(&[B, W]);
    config.target = PathTarget::Subnet(IpNet::parse("198.51.100.0/24").unwrap());
    config.bidirectional = true;
    for encrypted in [false, true] {
        let mut runtime = PathRuntime::new(vec![config.clone()], encrypted, now);
        runtime.evaluate(&world, now);
        let status = runtime.status(&world, now);
        assert_eq!(status[0].state, "fallback");
        assert_eq!(status[0].reason, Some(Reason::BidirectionalUnsupported));
        assert_eq!(status[0].unreachable, Some(address(B)));
        assert_eq!(status[0].via, config.via);
    }
}

#[test]
fn keyed_legacy_mode_cannot_use_bidirectional_paths() {
    let mut world = World::new();
    world.secure_mode = false;
    let now = Instant::now();
    let mut config = path(&[W]);
    config.bidirectional = true;
    let mut runtime = PathRuntime::new(vec![config], true, now);
    runtime.evaluate(&world, now);
    answer_all(&mut runtime, &world, |_| supported(), now);
    assert_eq!(
        state(&runtime, &world, now),
        ("fallback", Some(Reason::BidirectionalUnsupported))
    );
    assert!(runtime.probes(&mut counter(), now).is_empty());
}

impl World {
    pub(super) fn test_advertiser(&self, target: IpNet, bidirectional: bool) -> Option<u32> {
        if !bidirectional || self.advertisements.is_empty() {
            return Some(B);
        }
        let rows = self
            .advertisements
            .iter()
            .filter(|(net, _, id)| net.overlaps(&target) && self.reachable(*id))
            .map(|&(net, hops, id)| (net, hops, crate::routes::PeerId(id)));
        crate::routes::sole_selected_peer(target, rows).map(|peer| peer.0)
    }
}

#[test]
fn subnet_fallback_uses_all_selected_advertisers_regardless_of_packet_order() {
    let target = IpNet::parse("198.51.100.0/24").unwrap();
    let upper = IpNet::parse("198.51.100.128/25").unwrap();
    let mut world = World::new();
    world.advertisements = vec![(target, 1, B), (upper, 2, X)];
    let mut config = path(&[B, W]);
    config.target = PathTarget::Subnet(target);
    config.bidirectional = true;
    let now = Instant::now();
    let mut runtime = PathRuntime::new(vec![config], true, now);
    runtime.evaluate(&world, now);
    let fallback = ("fallback", Some(Reason::BidirectionalUnsupported));
    assert_eq!(state(&runtime, &world, now), fallback);
    for (last, gateway) in [(8, B), (130, X), (8, B)] {
        let dest = IpAddr::from([198, 51, 100, last]);
        let out = runtime
            .outbound(dest, false, gateway, &[address(gateway)], &world, now)
            .unwrap();
        assert_eq!(out.route, Route::Default);
        assert_eq!(state(&runtime, &world, now), fallback);
        assert_eq!(runtime.status(&world, now)[0].unreachable, Some(address(B)));
    }

    world.unreachable.insert(X);
    runtime.evaluate(&world, now);
    assert_eq!(
        state(&runtime, &world, now),
        ("fallback", Some(Reason::BidirectionalUnavailable))
    );
    world.unreachable.clear();
    runtime.evaluate(&world, now);
    assert_eq!(state(&runtime, &world, now), fallback);
}

#[test]
fn only_winning_prefixes_contribute_to_subnet_fallback() {
    let mut world = World::new();
    for (target, left, right) in [
        ("198.51.100.0/24", "198.51.100.0/25", "198.51.100.128/25"),
        ("2001:db8::/64", "2001:db8::/65", "2001:db8:0:0:8000::/65"),
    ] {
        let target = IpNet::parse(target).unwrap();
        let left = IpNet::parse(left).unwrap();
        let right = IpNet::parse(right).unwrap();
        world.advertisements = vec![(target, 1, X), (left, 2, B), (right, 2, B), (left, 2, X)];
        assert_eq!(world.advertiser(&target, true), Some(B));
        world.advertisements.reverse();
        assert_eq!(world.advertiser(&target, true), Some(B));
        world.advertisements.push((left, 1, X));
        assert_eq!(world.advertiser(&target, true), None);
        assert_eq!(world.advertiser(&left, true), Some(X));
    }
}
