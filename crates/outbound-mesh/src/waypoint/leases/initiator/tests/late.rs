use super::*;

fn send_initial(table: &mut Destinations, target: Target, route: Route, now: Instant) -> Request {
    let request = table.observe(target, route, now).request.unwrap();
    assert_eq!(request.registration.registration_id, 0);
    assert!(table.dispatch(&request, now));
    request
}

fn assert_ignored(update: Update) {
    assert!(matches!(update.state, State::Untracked));
    assert!(update.retired.is_none() && update.request.is_none());
}

#[test]
fn late_initial_reply_revokes_the_retired_scope_without_changing_the_current_one() {
    let sent = Instant::now();
    let now = sent + Duration::from_millis(50);
    let target = subnet(8);
    let before = route(30, 20);
    let after = route(31, 21);
    for reply in [
        Reply::Granted(150),
        Reply::Duplicate {
            id: 150,
            remaining_ms: 1000,
        },
    ] {
        let mut table = Destinations::with_pool(Arc::default());
        let old = send_initial(&mut table, target, before, sent);
        if matches!(reply, Reply::Duplicate { .. }) {
            let timeout = table.finish(target, before, old.token, None, None, now);
            assert!(matches!(
                timeout.state,
                State::Fallback(Reason::BidirectionalUnavailable)
            ));
            assert!(timeout.retired.is_none() && timeout.request.is_none());
        }
        let switched = table.observe(target, after, now);
        let retired = switched.retired.unwrap();
        assert!(retired.revoke.is_none());
        let new = switched.request.unwrap();
        assert!(table.dispatch(&new, now));
        let state = finish(&mut table, &new, after, Reply::Granted(151), now).state;
        let State::Registered { id: 151, scope } = state else {
            panic!("新网关应独立完成登记");
        };

        let wrong_target = table.finish(
            subnet(9),
            after,
            old.token,
            Some(old.session),
            Some(reply),
            now,
        );
        assert_ignored(wrong_target);
        let wrong_session = RequestSession {
            generation: old.session.generation + 1,
            ..old.session
        };
        let mismatched_session = table.finish(
            target,
            after,
            old.token,
            Some(wrong_session),
            Some(reply),
            now,
        );
        assert_ignored(mismatched_session);

        let late = finish(&mut table, &old, after, reply, now);
        assert!(matches!(late.state, State::Untracked));
        assert!(late.request.is_none());
        let cleanup = late.retired.unwrap();
        assert_eq!(cleanup.target, target);
        assert_eq!(cleanup.scope, retired.scope);
        assert!(cleanup.revoke == Some((old.session, Revoke(150))));
        assert_ignored(finish(&mut table, &old, after, reply, now));
        assert!(matches!(
            table.refresh(target, after, now).state,
            State::Registered { id: 151, scope: current } if current == scope
        ));
    }
}

#[test]
fn unsent_initial_request_cannot_produce_a_late_revocation() {
    let now = Instant::now();
    let target = subnet(8);
    let before = route(30, 20);
    let after = route(31, 21);
    let mut table = Destinations::with_pool(Arc::default());
    let unsent = table.observe(target, before, now).request.unwrap();
    assert!(table.observe(target, after, now).request.is_some());
    assert!(!table.dispatch(&unsent, now));
    assert_ignored(finish(&mut table, &unsent, after, Reply::Granted(150), now));
}

#[test]
fn late_initial_replies_at_the_conservative_deadline_are_ignored() {
    let now = Instant::now();
    let target = subnet(8);
    let before = route(30, 20);
    let after = route(31, 21);
    for (reply, elapsed) in [
        (Reply::Granted(150), Duration::from_secs(60)),
        (
            Reply::Duplicate {
                id: 150,
                remaining_ms: 1,
            },
            Duration::from_millis(1),
        ),
    ] {
        let mut table = Destinations::with_pool(Arc::default());
        let old = send_initial(&mut table, target, before, now);
        assert!(table.observe(target, after, now).request.is_some());
        assert_ignored(finish(&mut table, &old, after, reply, now + elapsed));
    }
}

#[test]
fn returning_to_the_original_gateway_preserves_a_potentially_reused_registration() {
    let now = Instant::now();
    let target = subnet(8);
    let before = route(30, 20);
    let after = route(31, 21);
    let reselected = Route::Verified {
        gateway: 30,
        path_revision: 2,
        session: RequestSession {
            generation: 2,
            ..session(20)
        },
    };
    for registered in [false, true] {
        let mut table = Destinations::with_pool(Arc::default());
        let old = send_initial(&mut table, target, before, now);
        assert!(table.observe(target, after, now).request.is_some());
        let replacement = table.observe(target, reselected, now).request.unwrap();
        if registered {
            assert!(table.dispatch(&replacement, now));
            let duplicate = Reply::Duplicate {
                id: 150,
                remaining_ms: 1000,
            };
            let renewal = finish(&mut table, &replacement, reselected, duplicate, now)
                .request
                .unwrap();
            assert!(table.dispatch(&renewal, now));
            let state = finish(&mut table, &renewal, reselected, Reply::Granted(150), now).state;
            assert!(matches!(state, State::Registered { id: 150, .. }));
        }
        assert_ignored(finish(
            &mut table,
            &old,
            reselected,
            Reply::Granted(150),
            now,
        ));
        let state = table.refresh(target, reselected, now).state;
        if registered {
            assert!(matches!(state, State::Registered { id: 150, .. }));
        } else {
            assert!(matches!(state, State::Pending));
            assert!(table.dispatch(&replacement, now));
        }
    }
}

#[test]
fn every_displaced_request_at_the_waypoint_limit_can_be_revoked() {
    let now = Instant::now();
    let before = route(30, 20);
    let after = route(31, 20);
    let mut table = Destinations::with_pool(Arc::default());
    let requests: Vec<_> = (1..=64)
        .map(|host| send_initial(&mut table, subnet(host), before, now))
        .collect();
    let retirements: Vec<_> = requests
        .iter()
        .map(|request| {
            let update = table.observe(request.registration.target, after, now);
            assert!(update.request.is_some());
            update.retired.unwrap()
        })
        .collect();
    let removed = subnet(64);
    assert!(table.remove(removed).is_some());

    for (index, (request, retired)) in requests.iter().zip(retirements).enumerate().rev() {
        let id = index as u64 + 1;
        let late = finish(&mut table, request, after, Reply::Granted(id), now);
        assert!(late.request.is_none());
        let cleanup = late.retired.unwrap();
        assert_eq!(cleanup.target, retired.target);
        assert_eq!(cleanup.scope, retired.scope);
        assert!(cleanup.revoke == Some((request.session, Revoke(id))));
    }
    let state = table.refresh(removed, after, now).state;
    assert!(matches!(state, State::Untracked));
}
