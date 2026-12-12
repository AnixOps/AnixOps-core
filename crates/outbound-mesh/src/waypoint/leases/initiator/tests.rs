use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Barrier;
use std::time::Duration;

use super::*;
use crate::secure::session::Namespace;

fn subnet(host: u8) -> Target {
    Target::Subnet(Ipv4Addr::new(198, 51, 100, host).into())
}

fn session(waypoint: u8) -> RequestSession {
    RequestSession {
        peer: u32::from(waypoint),
        namespace: Namespace::Relay,
        generation: 1,
        identity: [waypoint; 32],
    }
}

fn route(gateway: u32, waypoint: u8) -> Route {
    Route::Verified {
        gateway,
        path_revision: 1,
        session: session(waypoint),
    }
}

fn finish(
    table: &mut Destinations,
    request: &Request,
    route: Route,
    reply: Reply,
    now: Instant,
) -> Update {
    table.finish(
        request.registration.target,
        route,
        request.token,
        Some(request.session),
        Some(reply),
        now,
    )
}

fn grant(table: &mut Destinations, target: Target, route: Route, id: u64, now: Instant) -> u64 {
    let request = table.observe(target, route, now).request.unwrap();
    let state = finish(table, &request, route, Reply::Granted(id), now).state;
    let State::Registered { scope, .. } = state else {
        panic!("有效响应应建立登记");
    };
    scope
}

#[test]
fn subnet_first_traffic_registers_exact_host_and_denial_stays_local() {
    let now = Instant::now();
    let mut table = Destinations::with_pool(Arc::default());
    let first = subnet(8);
    let second = Target::Subnet("2001:db8:2::8".parse().unwrap());
    let selected = route(30, 20);
    let unverified = Route::Fallback {
        waypoint: Some([20; 32]),
        reason: Reason::BidirectionalDenied,
    };
    let idle = table.refresh(first, selected, now);
    assert!(matches!(idle.state, State::Untracked));
    assert!(idle.request.is_none());

    let request = table.observe(first, selected, now).request.unwrap();
    assert_eq!(request.registration.target, first);
    assert_eq!(request.registration.final_peer_id, 30);
    assert_eq!(request.registration.registration_id, 0);
    let denied = table.observe(second, unverified, now);
    assert!(matches!(
        denied.state,
        State::Fallback(Reason::BidirectionalDenied)
    ));
    assert!(denied.request.is_none());
    let registered = finish(&mut table, &request, selected, Reply::Granted(150), now);
    assert!(matches!(registered.state, State::Registered { id: 150, .. }));

    let next = table.observe(second, route(31, 20), now).request.unwrap();
    assert_eq!(next.registration.target, second);
    assert_eq!(next.registration.final_peer_id, 31);
    let denied = finish(&mut table, &next, route(31, 20), Reply::Denied, now);
    assert!(matches!(
        denied.state,
        State::Fallback(Reason::BidirectionalDenied)
    ));
    assert!(matches!(
        table.refresh(first, selected, now).state,
        State::Registered { id: 150, .. }
    ));
}

#[test]
fn gateway_switch_retires_only_one_destination_and_rejects_late_replies() {
    let now = Instant::now();
    let mut table = Destinations::with_pool(Arc::default());
    let first = subnet(8);
    let other = subnet(9);
    let before = route(30, 20);
    let after = route(31, 20);
    let original = grant(&mut table, first, before, 150, now);
    let unaffected = grant(&mut table, other, before, 151, now);
    assert!(table.set_has_flows(first, original, true));
    let due = now + Duration::from_secs(20);
    let renewal = table.refresh(first, before, due).request.unwrap();

    let switched = table.observe(first, after, due);
    let retired = switched.retired.unwrap();
    assert_eq!(retired.target, first);
    assert_eq!(retired.scope, original);
    assert!(retired.revoke == Some((session(20), Revoke(150))));
    assert!(!table.set_has_flows(first, original, false));
    let new_gateway = switched.request.unwrap();
    assert_eq!(new_gateway.registration.final_peer_id, 31);
    assert_eq!(new_gateway.registration.registration_id, 0);
    let again = table.observe(first, before, due).request.unwrap();
    assert_ne!(again.token, renewal.token);
    assert_ne!(again.token, new_gateway.token);
    for stale in [renewal, new_gateway] {
        let update = finish(&mut table, &stale, before, Reply::Granted(150), due);
        assert!(update.request.is_none() && update.retired.is_none());
        assert!(!matches!(update.state, State::Registered { .. }));
    }
    let current = finish(&mut table, &again, before, Reply::Granted(152), due);
    assert!(matches!(
        current.state,
        State::Registered { id: 152, scope } if scope != original
    ));
    assert!(matches!(
        table.refresh(other, before, due).state,
        State::Registered { id: 151, scope } if scope == unaffected
    ));
}

#[test]
fn member_registration_requires_the_exact_authenticated_session() {
    let now = Instant::now();
    let mut table = Destinations::with_pool(Arc::default());
    let target = Target::Peer("192.0.2.30".parse().unwrap());
    let selected = route(30, 20);
    let request = table.observe(target, selected, now).request.unwrap();
    assert_eq!(request.registration.target, target);
    let wrong_session = RequestSession {
        namespace: Namespace::Direct,
        ..request.session
    };
    let update = table.finish(
        target,
        selected,
        request.token,
        Some(wrong_session),
        Some(Reply::Granted(150)),
        now,
    );
    assert!(!matches!(update.state, State::Registered { .. }));
    assert!(update.request.is_none());
    let current = finish(&mut table, &request, selected, Reply::Granted(150), now);
    let State::Registered { id: 150, scope } = current.state else {
        panic!("匹配的认证会话应建立登记");
    };
    let due = now + Duration::from_secs(20);
    let renewal = table.refresh(target, selected, due).request.unwrap();
    let changed = Route::Verified {
        gateway: 30,
        path_revision: 2,
        session: session(20),
    };
    let late = finish(&mut table, &renewal, changed, Reply::Granted(150), due);
    assert!(!matches!(late.state, State::Registered { .. }));
    let retired = late.retired.unwrap();
    assert_eq!(retired.scope, scope);
    assert!(retired.revoke == Some((session(20), Revoke(150))));
    let fresh = late.request.unwrap();
    let late = finish(&mut table, &fresh, selected, Reply::Granted(151), due);
    assert!(late.retired.unwrap().revoke == Some((session(20), Revoke(151))));
}

#[test]
fn duplicate_requires_immediate_renewal_and_respects_original_deadline() {
    let now = Instant::now();
    let mut table = Destinations::with_pool(Arc::default());
    let target = subnet(8);
    let selected = route(30, 20);
    let duplicate = Reply::Duplicate {
        id: 150,
        remaining_ms: 1,
    };
    let request = table.observe(target, selected, now).request.unwrap();
    let deadline = now + Duration::from_millis(1);
    let update = finish(&mut table, &request, selected, duplicate, deadline);
    assert!(matches!(
        update.state,
        State::Fallback(Reason::BidirectionalUnavailable)
    ));
    assert!(update.request.is_none());

    let retry = table.retry(target, selected, deadline).request.unwrap();
    let update = finish(&mut table, &retry, selected, duplicate, deadline);
    assert!(matches!(update.state, State::Pending));
    let renewal = update.request.unwrap();
    assert_eq!(renewal.registration.registration_id, 150);
    assert_ne!(renewal.token, retry.token);
    let received = deadline + Duration::from_micros(500);
    let confirmed = finish(&mut table, &renewal, selected, Reply::Granted(150), received);
    let State::Registered { id: 150, scope } = confirmed.state else {
        panic!("续期成功后应启用原登记");
    };
    assert!(table.set_has_flows(target, scope, true));
    let used = table.observe(target, selected, deadline + Duration::from_secs(10));
    assert!(used.request.is_none());
    let due = deadline + Duration::from_secs(20);
    assert!(table
        .refresh(target, selected, due - Duration::from_nanos(1))
        .request
        .is_none());
    let renewal = table.refresh(target, selected, due).request.unwrap();
    assert_eq!(renewal.registration.registration_id, 150);
    let expires = deadline + Duration::from_secs(60);
    let expired = table.refresh(target, selected, expires);
    assert!(!matches!(expired.state, State::Registered { .. }));
    assert_eq!(expired.retired.unwrap().scope, scope);
    assert!(!table.set_has_flows(target, scope, true));
    let late = finish(&mut table, &renewal, selected, Reply::Granted(150), expires);
    assert!(matches!(
        late.state,
        State::Registered { id: 150, scope: current } if current != scope
    ));
    assert!(!table.set_has_flows(target, scope, true));
}

#[test]
fn idle_subnet_state_is_pruned_at_sixty_seconds_unless_flows_remain() {
    let now = Instant::now();
    let mut table = Destinations::with_pool(Arc::default());
    let selected = route(30, 20);
    let idle = subnet(8);
    let in_use = subnet(9);
    let idle_scope = grant(&mut table, idle, selected, 150, now);
    let flow_scope = grant(&mut table, in_use, selected, 151, now);
    assert!(table.set_has_flows(in_use, flow_scope, true));

    let renew_at = now + Duration::from_secs(20);
    for (target, id) in [(idle, 150), (in_use, 151)] {
        let renewal = table.refresh(target, selected, renew_at).request.unwrap();
        let state = finish(&mut table, &renewal, selected, Reply::Granted(id), renew_at).state;
        assert!(matches!(state, State::Registered { id: actual, .. } if actual == id));
    }
    let expires = now + Duration::from_secs(60);
    assert!(table.prune_idle(expires - Duration::from_nanos(1)).is_empty());
    let retired = table.prune_idle(expires);
    let [retired] = retired.as_slice() else {
        panic!("仅无流的空闲目的应被清理");
    };
    assert_eq!(retired.target, idle);
    assert_eq!(retired.scope, idle_scope);
    assert!(retired.revoke == Some((session(20), Revoke(150))));
    assert!(table.set_has_flows(in_use, flow_scope, false));
    let retired = table.prune_idle(expires);
    assert_eq!(retired.len(), 1);
    assert_eq!(retired[0].target, in_use);
}

#[test]
fn pending_and_fallback_destinations_use_per_waypoint_capacity() {
    let now = Instant::now();
    let mut table = Destinations::with_pool(Arc::default());
    let missing = Route::Fallback {
        waypoint: None,
        reason: Reason::BidirectionalUnsupported,
    };
    for host in 1..=64 {
        let observed = table.observe(subnet(host), route(30, 20), now);
        let request = observed.request.unwrap();
        if host % 2 == 0 {
            let _ = finish(&mut table, &request, route(30, 20), Reply::Denied, now);
        }
        let _ = table.observe(subnet(host + 64), missing, now);
    }
    for (target, route) in [(subnet(129), route(30, 20)), (subnet(130), missing)] {
        let full = table.observe(target, route, now);
        assert!(matches!(
            full.state,
            State::Fallback(Reason::BidirectionalCapacity)
        ));
        assert!(full.request.is_none());
        assert!(table.remove(target).is_none());
    }
    let other_waypoint = table.observe(subnet(129), route(30, 21), now);
    assert!(other_waypoint.request.is_some());
    assert!(table.remove(subnet(2)).is_some());
    let free_slot = table.observe(subnet(131), route(30, 20), now);
    assert!(free_slot.request.is_some());
}

#[test]
fn networks_contend_for_the_last_process_slot_and_drop_releases_it() {
    let now = Instant::now();
    let pool = Arc::default();
    let mut left = Destinations::with_pool(Arc::clone(&pool));
    let mut right = Destinations::with_pool(Arc::clone(&pool));
    let mut bulk = Destinations::with_pool(pool);
    for index in 0..4095_u16 {
        let target = Target::Subnet(Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, index).into());
        let waypoint = (index / 64) as u8 + 1;
        let filled = bulk.observe(target, route(100, waypoint), now);
        assert!(filled.request.is_some());
    }
    let barrier = Barrier::new(2);
    let selected = route(30, 20);
    let contend = |table: &mut Destinations| {
        barrier.wait();
        table.observe(subnet(8), selected, now).state
    };
    let results = std::thread::scope(|scope| {
        let left = scope.spawn(|| contend(&mut left));
        let right = contend(&mut right);
        (left.join().unwrap(), right)
    });
    let (winner, mut loser) = match results {
        (State::Pending, State::Fallback(Reason::BidirectionalCapacity)) => (left, right),
        (State::Fallback(Reason::BidirectionalCapacity), State::Pending) => (right, left),
        _ => panic!("仅一个网络应取得最后一个目的名额"),
    };
    drop(winner);
    assert!(loser.observe(subnet(8), selected, now).request.is_some());
}
