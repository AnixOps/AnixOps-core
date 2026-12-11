#[path = "support/index_entropy.rs"]
mod index_entropy;
use index_entropy::fixed_index;

use std::num::NonZeroU32;

use mesh_native_core::session::{
    yield_initiation, Carrier, CookieTimer, IndexTable, PacketKind, PeerSessions, ReceiveDrop,
    Retry, RetryAction, Role, Session, Slot,
};
use mesh_native_core::{
    data::{DataPayload, Padding},
    MonoMs,
};

#[path = "support/session.rs"]
mod support;
use support::{receive, session, MTU};

fn seconds(value: u64) -> MonoMs {
    MonoMs(value * 1000)
}

fn index(value: u32) -> NonZeroU32 {
    NonZeroU32::new(value).unwrap()
}

fn initiator(id: u32, carrier: Carrier, born: u64) -> Session {
    session(
        IndexTable::default()
            .reserve(1, &mut fixed_index(id))
            .unwrap(),
        index(id),
        Role::Initiator,
        carrier,
        seconds(born),
    )
    .unwrap()
}

fn responder(id: u32, carrier: Carrier, born: u64) -> Session {
    session(
        IndexTable::default()
            .reserve(1, &mut fixed_index(id))
            .unwrap(),
        index(id),
        Role::Responder,
        carrier,
        seconds(born),
    )
    .unwrap()
}

#[test]
fn keepalive_uses_real_send_and_ignores_empty_receives() {
    let mut peer = PeerSessions::default();
    assert!(peer
        .install_initiator(seconds(0), initiator(1, Carrier::Udp, 0), 0, MTU)
        .is_some());
    assert!(receive(
        &mut peer,
        seconds(1),
        index(1),
        Role::Initiator,
        0,
        PacketKind::Keepalive
    )
    .is_ok());
    assert!(!peer.tick(seconds(11)).keepalive);
    assert!(receive(
        &mut peer,
        seconds(12),
        index(1),
        Role::Initiator,
        1,
        PacketKind::Data
    )
    .is_ok());
    assert_eq!(peer.next_deadline(), Some(seconds(22)));
    assert!(!peer.tick(seconds(21)).keepalive);
    assert!(peer.tick(seconds(22)).keepalive);
    assert!(peer
        .send(seconds(22), DataPayload::Keepalive, Padding::None, 31)
        .is_none());
    assert!(peer.tick(seconds(22)).keepalive);
    assert!(peer
        .send(seconds(22), DataPayload::Keepalive, Padding::None, MTU)
        .is_some());
    assert_eq!(peer.next_deadline(), Some(seconds(47)));
    assert!(!peer.tick(seconds(46)).keepalive);
    assert!(peer.tick(seconds(47)).keepalive);
}

#[test]
fn passive_and_persistent_coalesce_and_current_traffic_cancels_passive() {
    let mut peer = PeerSessions::new(10).unwrap();
    assert!(peer.install_responder(seconds(0), responder(1, Carrier::Udp, 0)));
    assert!(peer
        .send(seconds(0), DataPayload::Forward(&[1]), Padding::None, MTU)
        .is_none());
    assert!(receive(
        &mut peer,
        seconds(0),
        index(1),
        Role::Responder,
        0,
        PacketKind::Data
    )
    .is_ok());
    assert!(peer.tick(seconds(10)).keepalive);
    assert!(peer
        .send(seconds(10), DataPayload::Forward(&[1]), Padding::None, MTU)
        .is_some());
    assert!(!peer.tick(seconds(10)).keepalive);
    assert!(peer.tick(seconds(20)).keepalive);
    assert!(PeerSessions::new(121).is_none());
}

#[test]
fn reject_boundary_drops_previous_and_invalidated_sessions_drop_immediately() {
    let mut table = IndexTable::default();
    let tracked = session(
        table.reserve(9, &mut fixed_index(1)).unwrap(),
        index(1),
        Role::Initiator,
        Carrier::Udp,
        seconds(0),
    )
    .unwrap();
    let mut peer = PeerSessions::new(0).unwrap();
    assert!(peer
        .install_initiator(seconds(0), tracked, 0, MTU)
        .is_some());
    assert!(peer
        .install_initiator(seconds(120), initiator(2, Carrier::Udp, 120), 1, MTU)
        .is_some());
    assert_eq!(peer.slot(seconds(179), index(1)), Some(Slot::Previous));
    assert!(receive(
        &mut peer,
        seconds(179),
        index(1),
        Role::Initiator,
        10,
        PacketKind::Data
    )
    .is_ok());
    assert_eq!(peer.next_deadline(), Some(seconds(180)));
    peer.tick(seconds(180));
    assert_eq!(table.peer(index(1)), None);
    assert!(receive(
        &mut peer,
        seconds(180),
        index(1),
        Role::Initiator,
        11,
        PacketKind::Data
    )
    .is_err());
    assert_eq!(peer.next_deadline(), Some(seconds(300)));
    assert!(peer.invalidate(index(2)));
    assert!(peer
        .send(seconds(180), DataPayload::Forward(&[1]), Padding::None, MTU)
        .is_none());
}

#[test]
fn a_failed_confirmation_and_an_occupied_standby_leave_live_sessions_intact() {
    let mut peer = PeerSessions::new(0).unwrap();
    assert!(peer
        .install_initiator(seconds(0), initiator(1, Carrier::Udp, 0), 0, 31)
        .is_none());
    assert_eq!(peer.slot(seconds(0), index(1)), None);
    assert!(peer
        .install_initiator(seconds(0), initiator(2, Carrier::Udp, 0), 0, MTU)
        .is_some());
    assert!(peer
        .install_initiator(seconds(1), initiator(3, Carrier::Udp, 1), 0, MTU)
        .is_some());
    assert!(peer
        .install_initiator(seconds(2), initiator(4, Carrier::Udp, 2), 0, MTU)
        .is_none());
    assert_eq!(peer.slot(seconds(2), index(3)), Some(Slot::Standby));
    assert!(peer.promote_standby(seconds(60), Carrier::Udp));
    assert_eq!(peer.slot(seconds(60), index(3)), Some(Slot::Current));
    assert_eq!(peer.slot(seconds(60), index(2)), Some(Slot::Previous));
    assert_eq!(peer.slot(seconds(180), index(3)), Some(Slot::Current));
    assert_eq!(peer.slot(seconds(181), index(3)), None);
}

#[test]
fn initiator_follows_only_authenticated_data_on_standby() {
    let mut peer = PeerSessions::new(0).unwrap();
    assert!(peer
        .install_initiator(seconds(0), initiator(1, Carrier::Udp, 0), 0, MTU)
        .is_some());
    assert!(peer
        .install_initiator(seconds(1), initiator(2, Carrier::Quic, 1), 0, MTU)
        .is_some());

    assert!(receive(
        &mut peer,
        seconds(2),
        index(2),
        Role::Responder,
        0,
        PacketKind::Keepalive
    )
    .is_err());
    assert_eq!(peer.slot(seconds(2), index(2)), Some(Slot::Standby));
    assert!(receive(
        &mut peer,
        seconds(3),
        index(2),
        Role::Initiator,
        0,
        PacketKind::Keepalive
    )
    .is_ok());
    assert_eq!(peer.slot(seconds(3), index(2)), Some(Slot::Standby));
    assert_eq!(peer.slot(seconds(3), index(1)), Some(Slot::Current));

    assert!(receive(
        &mut peer,
        seconds(4),
        index(2),
        Role::Initiator,
        1,
        PacketKind::Data
    )
    .is_ok());
    assert_eq!(peer.slot(seconds(4), index(1)), Some(Slot::Previous));
    let sent = peer
        .send(seconds(61), DataPayload::Forward(&[1]), Padding::None, MTU)
        .unwrap();
    assert_eq!(sent.0.index, index(2));
    assert_eq!(peer.slot(seconds(180), index(2)), Some(Slot::Current));
    assert_eq!(peer.slot(seconds(181), index(2)), None);
}

#[test]
fn cookie_rotation_and_glare() {
    let mut cookie = CookieTimer::new(seconds(10));
    assert!(!cookie.due(seconds(129)));
    assert!(cookie.due(seconds(130)));
    cookie.rotated(seconds(131));
    assert!(!cookie.due(seconds(250)));
    assert!(cookie.due(seconds(251)));
    assert!(yield_initiation(5, 3));
    assert!(!yield_initiation(3, 5));
}

#[test]
fn immediate_cookie_resend_preserves_retry_deadline_and_budget() {
    let mut retry = Retry::default();
    assert!(retry.start(seconds(0), 0));
    let initial = retry.message_id().unwrap();
    assert!(retry.cookie(seconds(1), initial));
    let immediate = retry.message_id().unwrap();
    assert!(!retry.cookie(seconds(2), initial));
    assert!(retry.cookie(seconds(2), immediate));
    let second_immediate = retry.message_id().unwrap();
    assert!(!retry.cookie(seconds(3), immediate));
    assert_eq!(retry.deadline(), Some(seconds(5)));
    assert_eq!(retry.tick(seconds(5), 0), RetryAction::Send);
    let scheduled = retry.message_id().unwrap();
    assert!(!retry.cookie(seconds(6), initial));
    assert!(!retry.cookie(seconds(6), second_immediate));
    assert!(retry.cookie(seconds(6), scheduled));
    assert!(!retry.cookie(seconds(7), scheduled));
    assert_eq!(retry.deadline(), Some(seconds(15)));
    for due in [15, 35, 75] {
        assert_eq!(retry.tick(seconds(due), 0), RetryAction::Send);
    }
    let last_scheduled = retry.message_id().unwrap();
    assert!(retry.cookie(seconds(76), last_scheduled));
    let final_message = retry.message_id().unwrap();
    assert_eq!(retry.deadline(), Some(seconds(90)));
    assert!(!retry.cookie(seconds(90), final_message));
    retry.cancel();
    assert_eq!(retry.message_id(), None);
    assert!(!retry.cookie(seconds(91), final_message));
    assert!(retry.start(seconds(91), 0));
    assert!(!retry.cookie(seconds(91), final_message));
}

#[test]
fn duplicate_index_does_not_replace_existing_pending_or_current_session() {
    let mut peer = PeerSessions::new(0).unwrap();
    assert!(peer.install_responder(seconds(0), responder(1, Carrier::Udp, 0)));
    assert!(!peer.install_responder(seconds(1), responder(1, Carrier::Quic, 1)));
    assert_eq!(peer.slot(seconds(1), index(1)), Some(Slot::Next));
    assert!(receive(
        &mut peer,
        seconds(1),
        index(1),
        Role::Responder,
        0,
        PacketKind::Keepalive
    )
    .is_ok());
    assert!(!peer.install_responder(seconds(2), responder(1, Carrier::Tcp, 2)));
    assert_eq!(peer.slot(seconds(2), index(1)), Some(Slot::Current));
    assert!(peer
        .send(seconds(2), DataPayload::Forward(&[1]), Padding::None, MTU)
        .is_some());
}

#[test]
fn reservation_rejects_zero_and_collision_across_peers() {
    let mut table = IndexTable::default();
    assert!(table.reserve(3, &mut fixed_index(0)).is_none());
    let guard = table.reserve(3, &mut fixed_index(11)).unwrap();
    assert!(table.reserve(5, &mut fixed_index(11)).is_none());
    assert_eq!(table.peer(guard.index()), Some(3));
    drop(guard);
    assert_eq!(table.peer(index(11)), None);
    assert!(table.reserve(5, &mut fixed_index(11)).is_some());
}

#[test]
fn responder_confirmation_requires_authentication_and_a_vacant_loser_slot() {
    let mut peer = PeerSessions::new(0).unwrap();
    for (winner, loser, time) in [(1, 2, 1), (3, 4, 2)] {
        let now = seconds(time);
        assert!(peer.install_responder(now, responder(winner, Carrier::Quic, time)));
        assert!(peer.install_responder(now, responder(loser, Carrier::Udp, time)));
        assert!(receive(
            &mut peer,
            now,
            index(loser),
            Role::Initiator,
            0,
            PacketKind::Keepalive
        )
        .is_err());
        assert_eq!(peer.slot(now, index(loser)), Some(Slot::Next));
        assert!(receive(
            &mut peer,
            now,
            index(winner),
            Role::Responder,
            0,
            PacketKind::Keepalive
        )
        .is_ok());
        let late = receive(
            &mut peer,
            now,
            index(loser),
            Role::Responder,
            0,
            PacketKind::Data,
        );
        if loser == 2 {
            assert!(late.is_ok());
        } else {
            assert_eq!(late, Err(ReceiveDrop::StandbyOccupied));
        }
    }
    assert_eq!(peer.slot(seconds(2), index(1)), Some(Slot::Previous));
    assert_eq!(peer.slot(seconds(2), index(2)), Some(Slot::Standby));
    assert!(receive(
        &mut peer,
        seconds(3),
        index(2),
        Role::Responder,
        1,
        PacketKind::Data
    )
    .is_ok());
    assert_eq!(peer.slot(seconds(3), index(2)), Some(Slot::Standby));
    assert_eq!(peer.slot(seconds(3), index(3)), Some(Slot::Current));
    assert_eq!(peer.slot(seconds(3), index(4)), None);
}

#[test]
fn pending_insert_preserves_the_live_entry_in_either_singleton_layout() {
    for remove in [1, 2] {
        let mut peer = PeerSessions::new(0).unwrap();
        assert!(peer.install_responder(seconds(0), responder(1, Carrier::Udp, 0)));
        assert!(peer.install_responder(seconds(0), responder(2, Carrier::Quic, 0)));
        assert!(peer.invalidate(index(remove)));
        assert!(peer.install_responder(seconds(1), responder(3, Carrier::Tcp, 1)));
        assert_eq!(peer.slot(seconds(1), index(3 - remove)), Some(Slot::Next));
        assert_eq!(peer.slot(seconds(1), index(3)), Some(Slot::Next));
    }
}

#[test]
fn later_promotion_does_not_extend_an_existing_grace_deadline() {
    let mut peer = PeerSessions::new(0).unwrap();
    assert!(peer.install_responder(seconds(0), responder(1, Carrier::Udp, 0)));
    assert!(peer.install_responder(seconds(0), responder(2, Carrier::Quic, 0)));
    assert!(receive(
        &mut peer,
        seconds(1),
        index(1),
        Role::Responder,
        0,
        PacketKind::Keepalive
    )
    .is_ok());
    assert!(peer.install_responder(seconds(8), responder(3, Carrier::Tcp, 8)));
    assert!(receive(
        &mut peer,
        seconds(9),
        index(3),
        Role::Responder,
        0,
        PacketKind::Keepalive
    )
    .is_ok());
    assert_eq!(peer.slot(seconds(10), index(2)), Some(Slot::Next));
    assert!(receive(
        &mut peer,
        seconds(11),
        index(2),
        Role::Responder,
        0,
        PacketKind::Keepalive
    )
    .is_err());
    assert_eq!(peer.slot(seconds(11), index(3)), Some(Slot::Current));
    assert_eq!(peer.slot(seconds(11), index(1)), Some(Slot::Previous));
}

#[test]
fn reservations_follow_retirement_and_rejected_installations() {
    let mut table = IndexTable::default();
    let make = |table: &mut IndexTable, id, role| {
        session(
            table.reserve(7, &mut fixed_index(id)).unwrap(),
            index(id),
            role,
            Carrier::Udp,
            seconds(0),
        )
        .unwrap()
    };
    let mut peer = PeerSessions::new(0).unwrap();
    assert!(peer.install_responder(seconds(0), make(&mut table, 1, Role::Responder)));
    assert!(table.reserve(9, &mut fixed_index(1)).is_none());
    assert!(peer.install_responder(seconds(0), make(&mut table, 2, Role::Responder)));
    assert!(peer.install_responder(seconds(0), make(&mut table, 3, Role::Responder)));
    assert_eq!(table.peer(index(1)), None);
    assert_eq!(table.peer(index(2)), Some(7));
    assert!(peer.invalidate(index(2)));
    assert_eq!(table.peer(index(2)), None);
    assert!(!peer.install_responder(seconds(0), make(&mut table, 2, Role::Initiator)));
    assert_eq!(table.peer(index(2)), None);

    for id in 4..=6 {
        assert!(peer
            .install_initiator(
                seconds(0),
                make(&mut table, id, Role::Initiator),
                u64::from(id),
                MTU
            )
            .is_some());
    }
    assert_eq!(table.peer(index(4)), None);
    assert_eq!(table.peer(index(3)), Some(7));
    assert_eq!(table.peer(index(5)), Some(7));
    assert_eq!(table.peer(index(6)), Some(7));
    drop(peer);
    assert_eq!(table.peer(index(3)), None);
    assert_eq!(table.peer(index(5)), None);
    assert_eq!(table.peer(index(6)), None);
}

#[test]
fn rejected_index_mismatch_releases_the_reservation() {
    let mut table = IndexTable::default();
    assert!(session(
        table.reserve(3, &mut fixed_index(1)).unwrap(),
        index(2),
        Role::Initiator,
        Carrier::Udp,
        seconds(0)
    )
    .is_none());
    assert_eq!(table.peer(index(1)), None);
}
