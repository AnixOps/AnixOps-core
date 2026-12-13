//! Who pushes to a neighbour that never pushes back (issue #702).

use ring::rand::SystemRandom;

use super::*;

fn node(id: u32, now: Instant) -> RouteSync {
    RouteSync::new(
        RoutePeerInfo {
            peer_id: id,
            route_id: u64::from(id),
            ..RoutePeerInfo::default()
        },
        now,
    )
}

fn push_from(peer: u32, initiator: bool) -> SyncRouteRequest {
    SyncRouteRequest {
        my_peer_id: peer,
        my_session_id: 1,
        is_initiator: initiator,
        ..SyncRouteRequest::default()
    }
}

/// An original node that picked another neighbour as its target never
/// pushes to this node, the greater ID, and forwards nothing it learned from
/// others until it is pushed to. Waiting 30 s left an access node without
/// the routes behind the original, past the lab's 45 s.
#[test]
fn a_neighbour_that_never_pushes_is_pushed_to_after_a_short_wait() {
    let now = Instant::now();
    let mut a = node(5, now);
    a.neighbour_up(3, &SystemRandom::new(), now).unwrap();
    // It answers with its own changes only, not as the initiator.
    a.on_request(3, push_from(3, false), now);
    assert!(!a.initiates(3, now));
    assert!(!a.initiates(3, now + FIRST_PUSH_WAIT - Duration::from_millis(1)));
    assert!(a.initiates(3, now + FIRST_PUSH_WAIT));
    let batches = a.poll(now + FIRST_PUSH_WAIT, (0, 0));
    assert_eq!(batches.len(), 1);
    assert!(batches[0].request.is_initiator);
}

/// A neighbour that does push as the initiator keeps the 30 s rule.
#[test]
fn a_neighbour_that_pushes_keeps_the_long_wait() {
    let now = Instant::now();
    let mut a = node(5, now);
    a.neighbour_up(3, &SystemRandom::new(), now).unwrap();
    let pushed = now + SYNC_INTERVAL;
    let response = a.on_request(3, push_from(3, true), pushed);
    assert!(!response.is_initiator);
    assert!(!a.initiates(3, now + FIRST_PUSH_WAIT));
    assert!(!a.initiates(3, now + PUSH_EXPIRY));
    assert!(a.initiates(3, pushed + PUSH_EXPIRY));
}
