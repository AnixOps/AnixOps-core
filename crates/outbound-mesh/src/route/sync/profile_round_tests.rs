use std::net::Ipv4Addr;

use ring::rand::SystemRandom;

use super::*;
use crate::rpc::snapshot::{Sessions, Snapshot};

fn neighbours(now: Instant, profile: [bool; 2]) -> (RouteSync, RouteSync) {
    let node = |id, profile| {
        let mut own = RoutePeerInfo {
            peer_id: u32::from(id),
            route_id: u64::from(id),
            ..RoutePeerInfo::default()
        };
        own.profile_auto_addrs.ipv4 = Some((Ipv4Addr::new(192, 0, 2, id), 29));
        let mut sync = RouteSync::new(own, now);
        if profile {
            sync.enable_profile_sync();
        }
        sync
    };
    let mut left = node(1, profile[0]);
    let mut right = node(2, profile[1]);
    let rng = SystemRandom::new();
    left.neighbour_up(right.id(), &rng, now).unwrap();
    right.neighbour_up(left.id(), &rng, now).unwrap();
    (left, right)
}

fn deliver(
    from: &mut RouteSync,
    to: &mut RouteSync,
    batch: SyncBatch,
    now: Instant,
) -> SyncRouteResponse {
    let request = SyncRouteRequest::decode(&batch.request.encode()).unwrap();
    let response = to.on_request(from.id(), request, now);
    assert_eq!(response.error, None);
    from.on_response(to.id(), batch.id, Ok(response), &SystemRandom::new(), now)
        .unwrap();
    response
}

fn settle(left: &mut RouteSync, right: &mut RouteSync, now: Instant) {
    for _ in 0..2 {
        for batch in left.poll(now, (0, 0)) {
            deliver(left, right, batch, now);
        }
        for batch in right.poll(now, (0, 0)) {
            deliver(right, left, batch, now);
        }
    }
    assert!(left.poll(now, (0, 0)).is_empty());
    assert!(right.poll(now, (0, 0)).is_empty());
}

fn batch(sync: &mut RouteSync, now: Instant) -> SyncBatch {
    let mut batches = sync.poll(now, (0, 0)).into_iter();
    let batch = batches.next().expect("one route sync batch");
    assert!(batches.next().is_none());
    batch
}

fn assert_full(batch: &SyncBatch, peer: u32) {
    let request = &batch.request;
    assert!(request.peer_infos.iter().any(|info| info.peer_id == peer));
    let graph = request.conn_graph.as_ref().expect("full connection graph");
    let rows = &graph.peers;
    assert!(rows.iter().any(|&(id, version)| id == peer && version != 0));
}

fn snapshot(requester: &RouteSync, responder: &RouteSync) -> Snapshot {
    let pair = requester.snapshot_request(responder.id()).unwrap();
    let snapshot = responder.snapshot_response(requester.id(), pair).unwrap();
    assert!(snapshot.items.is_some());
    snapshot
}

fn complete_restarted_round(
    left: &mut RouteSync,
    right: &mut RouteSync,
    previous: Sessions,
    old_snapshot: Option<Snapshot>,
    now: Instant,
) {
    let restarted = batch(left, now);
    assert_ne!(restarted.request.my_session_id, previous.requester);
    assert_full(&restarted, left.id());
    let reply = deliver(left, right, restarted, now);
    assert_eq!(reply.session_id, previous.responder);

    let current = snapshot(left, right);
    if let Some(old_snapshot) = old_snapshot {
        left.accept_snapshot(right.id(), old_snapshot);
        assert_eq!(left.snapshot_request(right.id()), Some(current.sessions));
    }
    left.accept_snapshot(right.id(), current);
    assert!(!left.initial_sync_ready());

    let resent = batch(right, now);
    assert_eq!(resent.request.my_session_id, previous.responder);
    assert_full(&resent, right.id());
    deliver(right, left, resent, now);
    assert!(left.initial_sync_ready());
}

#[test]
fn graph_deadline_rebuild_converges_with_the_same_remote_session() {
    let now = Instant::now();
    let (mut left, mut right) = neighbours(now, [true; 2]);
    settle(&mut left, &mut right, now);
    let old_snapshot = snapshot(&left, &right);
    let old_pair = old_snapshot.sessions;
    left.accept_snapshot(2, old_snapshot.clone());
    assert!(left.initial_sync_ready());

    left.next_row_version();
    let sent = now + SYNC_INTERVAL;
    for at in [sent, sent + GRAPH_DEADLINE] {
        let lost = batch(&mut left, at);
        assert!(lost.request.conn_graph.is_some());
        left.on_response(2, lost.id, Err(Failure::Error), &SystemRandom::new(), at)
            .unwrap();
    }
    let closed = sent + GRAPH_DEADLINE * 2;
    assert!(left.poll(closed, (0, 0)).is_empty());
    assert_eq!(left.take_graph_timeouts(), vec![2]);
    assert!(!left.initial_sync_ready());

    complete_restarted_round(
        &mut left,
        &mut right,
        old_pair,
        Some(old_snapshot),
        closed + REBUILD_FIRST,
    );
}

#[test]
fn stopped_restarts_profile_sync_with_the_same_remote_session() {
    let now = Instant::now();
    let (mut left, mut right) = neighbours(now, [true; 2]);
    settle(&mut left, &mut right, now);
    let old_snapshot = snapshot(&left, &right);
    left.accept_snapshot(2, old_snapshot.clone());
    assert!(left.initial_sync_ready());

    let refresh_at = now + REFRESH_INTERVAL;
    let refresh = batch(&mut left, refresh_at);
    let stopped = SyncRouteResponse {
        error: Some(sync_error::STOPPED),
        ..SyncRouteResponse::default()
    };
    let rng = SystemRandom::new();
    left.on_response(2, refresh.id, Ok(stopped), &rng, refresh_at)
        .unwrap();
    assert!(!left.initial_sync_ready());
    complete_restarted_round(
        &mut left,
        &mut right,
        old_snapshot.sessions,
        Some(old_snapshot),
        refresh_at + RETRY_MIN,
    );
}

#[test]
fn enabling_profile_after_sync_requests_fresh_evidence_from_the_neighbour() {
    let now = Instant::now();
    let (mut left, mut right) = neighbours(now, [false, true]);
    settle(&mut left, &mut right, now);
    let previous = Sessions {
        requester: left.sessions[&2].mine,
        responder: right.sessions[&1].mine,
    };
    left.enable_profile_sync();
    assert!(!left.initial_sync_ready());
    complete_restarted_round(&mut left, &mut right, previous, None, now);
}
