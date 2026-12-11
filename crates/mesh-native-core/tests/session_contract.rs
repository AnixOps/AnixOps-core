use std::{cell::Cell, num::NonZeroU32, rc::Rc, time::Duration};

use mesh_native_core::session::{
    yield_initiation, Carrier, CookieTimer, IndexTable, PacketKind, PeerSessions, Retry,
    RetryAction, Role, Session, Slot, REJECT_AFTER_MESSAGES, REKEY_AFTER_MESSAGES,
};
use mesh_native_core::SecretBytes;
use zeroize::ZeroizeOnDrop;

struct Codec {
    counter: u64,
    _key: SecretBytes,
    drops: Option<Rc<Cell<usize>>>,
}

impl Default for Codec {
    fn default() -> Self {
        Self {
            counter: 0,
            _key: SecretBytes::new([0; 32]),
            drops: None,
        }
    }
}

impl Codec {
    fn counter(&self) -> u64 {
        self.counter
    }

    fn seal(&mut self) -> bool {
        self.counter += 1;
        true
    }
}

impl Drop for Codec {
    fn drop(&mut self) {
        if let Some(drops) = &self.drops {
            drops.set(drops.get() + 1);
        }
    }
}

impl ZeroizeOnDrop for Codec {}

fn seconds(value: u64) -> Duration {
    Duration::from_secs(value)
}

fn index(value: u32) -> NonZeroU32 {
    NonZeroU32::new(value).unwrap()
}

fn session(id: u32, role: Role, carrier: Carrier, born: u64, codec: Codec) -> Session<Codec> {
    Session::new(
        IndexTable::default().reserve(id, 1).unwrap(),
        role,
        carrier,
        seconds(born),
        codec,
        Codec::counter,
    )
}

fn initiator(id: u32, carrier: Carrier, born: u64) -> Session<Codec> {
    session(id, Role::Initiator, carrier, born, Codec::default())
}

fn responder(id: u32, carrier: Carrier, born: u64) -> Session<Codec> {
    session(id, Role::Responder, carrier, born, Codec::default())
}

#[test]
fn keepalive_uses_real_send_and_ignores_empty_receives() {
    let mut peer = PeerSessions::default();
    assert!(peer.install_initiator(seconds(0), initiator(1, Carrier::Udp, 0), 0, Codec::seal));
    assert!(peer
        .receive(seconds(1), index(1), 0, |_| Some(PacketKind::Keepalive))
        .is_some());
    assert!(!peer.tick(seconds(11)).keepalive);
    assert!(peer
        .receive(seconds(12), index(1), 1, |_| Some(PacketKind::Data))
        .is_some());
    assert!(!peer.tick(seconds(21)).keepalive);
    assert!(peer.tick(seconds(22)).keepalive);
    assert!(peer
        .send(seconds(22), PacketKind::Keepalive, |_| false)
        .is_none());
    assert!(peer.tick(seconds(22)).keepalive);
    assert!(peer
        .send(seconds(22), PacketKind::Keepalive, Codec::seal)
        .is_some());
    assert!(!peer.tick(seconds(46)).keepalive);
    assert!(peer.tick(seconds(47)).keepalive);
}

#[test]
fn passive_and_persistent_coalesce_and_current_traffic_cancels_passive() {
    let mut peer = PeerSessions::new(10).unwrap();
    assert!(peer.install_responder(seconds(0), responder(1, Carrier::Udp, 0)));
    assert!(peer
        .send(seconds(0), PacketKind::Data, |_| panic!(
            "pending key used to send"
        ))
        .is_none());
    assert!(peer
        .receive(seconds(0), index(1), 0, |_| Some(PacketKind::Data))
        .is_some());
    assert!(peer.tick(seconds(10)).keepalive);
    assert!(peer
        .send(seconds(10), PacketKind::Data, Codec::seal)
        .is_some());
    assert!(!peer.tick(seconds(10)).keepalive);
    assert!(peer.tick(seconds(20)).keepalive);
    assert!(PeerSessions::<Codec>::new(121).is_none());
}

#[test]
fn message_threshold_checks_codec_counter_before_packet_operation() {
    let mut peer = PeerSessions::new(0).unwrap();
    assert!(peer.install_initiator(seconds(0), initiator(1, Carrier::Udp, 0), 0, Codec::seal));
    let result = peer
        .send(seconds(1), PacketKind::Data, |codec| {
            codec.counter = REKEY_AFTER_MESSAGES - 1;
            true
        })
        .unwrap();
    assert!(!result.rekey);
    assert!(
        !peer
            .send(seconds(2), PacketKind::Data, Codec::seal)
            .unwrap()
            .rekey
    );
    assert!(
        peer.send(seconds(3), PacketKind::Data, Codec::seal)
            .unwrap()
            .rekey
    );
    assert!(peer
        .receive(seconds(3), index(1), REJECT_AFTER_MESSAGES, |_| panic!(
            "rejected counter opened"
        ))
        .is_none());
    assert!(peer
        .receive(seconds(3), index(1), REJECT_AFTER_MESSAGES - 1, |codec| {
            codec.counter = REJECT_AFTER_MESSAGES;
            Some(PacketKind::Data)
        })
        .is_some());
    assert!(peer
        .send(seconds(4), PacketKind::Data, |_| panic!(
            "exhausted counter sealed"
        ))
        .is_none());
}

#[test]
fn reject_boundary_drops_previous_and_invalidated_sessions_drop_immediately() {
    let drops = Rc::new(Cell::new(0));
    let tracked = session(
        1,
        Role::Initiator,
        Carrier::Udp,
        0,
        Codec {
            drops: Some(Rc::clone(&drops)),
            counter: 0,
            _key: SecretBytes::new([0xA5; 32]),
        },
    );
    let mut peer = PeerSessions::new(0).unwrap();
    assert!(peer.install_initiator(seconds(0), tracked, 0, Codec::seal));
    assert!(peer.install_initiator(
        seconds(120),
        initiator(2, Carrier::Udp, 120),
        1,
        Codec::seal
    ));
    assert_eq!(peer.slot(seconds(179), index(1)), Some(Slot::Previous));
    assert!(peer
        .receive(seconds(179), index(1), 10, |_| Some(PacketKind::Data))
        .is_some());
    assert!(peer
        .receive(seconds(180), index(1), 11, |_| panic!("expired key opened"))
        .is_none());
    assert_eq!(drops.get(), 1);
    assert!(peer.invalidate(index(2)));
    assert!(peer
        .send(seconds(180), PacketKind::Data, |_| panic!(
            "invalidated key used"
        ))
        .is_none());
}

#[test]
fn a_failed_confirmation_and_an_occupied_standby_leave_live_sessions_intact() {
    let mut peer = PeerSessions::new(0).unwrap();
    assert!(!peer.install_initiator(seconds(0), initiator(1, Carrier::Udp, 0), 0, |_| false));
    assert_eq!(peer.slot(seconds(0), index(1)), None);
    assert!(peer.install_initiator(seconds(0), initiator(2, Carrier::Udp, 0), 0, Codec::seal));
    assert!(peer.install_initiator(seconds(1), initiator(3, Carrier::Udp, 1), 0, Codec::seal));
    assert!(
        !peer.install_initiator(seconds(2), initiator(4, Carrier::Udp, 2), 0, |_| panic!(
            "occupied standby confirmed"
        ))
    );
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
    assert!(peer.install_initiator(seconds(0), initiator(1, Carrier::Udp, 0), 0, Codec::seal));
    assert!(peer.install_initiator(seconds(1), initiator(2, Carrier::Quic, 1), 0, Codec::seal));

    assert!(peer.receive(seconds(2), index(2), 0, |_| None).is_none());
    assert_eq!(peer.slot(seconds(2), index(2)), Some(Slot::Standby));
    assert!(peer
        .receive(seconds(3), index(2), 0, |_| Some(PacketKind::Keepalive))
        .is_some());
    assert_eq!(peer.slot(seconds(3), index(2)), Some(Slot::Standby));
    assert_eq!(peer.slot(seconds(3), index(1)), Some(Slot::Current));

    assert!(peer
        .receive(seconds(4), index(2), 1, |_| Some(PacketKind::Data))
        .is_some());
    assert_eq!(peer.slot(seconds(4), index(1)), Some(Slot::Previous));
    let sent = peer
        .send(seconds(61), PacketKind::Data, Codec::seal)
        .unwrap();
    assert_eq!(sent.index, index(2));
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
    assert!(peer
        .receive(seconds(1), index(1), 0, |_| Some(PacketKind::Keepalive))
        .is_some());
    assert!(!peer.install_responder(seconds(2), responder(1, Carrier::Tcp, 2)));
    assert_eq!(peer.slot(seconds(2), index(1)), Some(Slot::Current));
    assert!(peer
        .send(seconds(2), PacketKind::Data, Codec::seal)
        .is_some());
}

#[test]
fn reservation_rejects_zero_and_collision_across_peers() {
    let mut table = IndexTable::default();
    assert!(table.reserve(0, 3).is_none());
    let guard = table.reserve(11, 3).unwrap();
    assert!(table.reserve(11, 5).is_none());
    assert_eq!(table.peer(guard.index()), Some(3));
    drop(guard);
    assert_eq!(table.peer(index(11)), None);
    assert!(table.reserve(11, 5).is_some());
}

#[test]
fn responder_confirmation_requires_authentication_and_a_vacant_loser_slot() {
    let mut peer = PeerSessions::new(0).unwrap();
    for (winner, loser, time) in [(1, 2, 1), (3, 4, 2)] {
        let now = seconds(time);
        assert!(peer.install_responder(now, responder(winner, Carrier::Quic, time)));
        assert!(peer.install_responder(now, responder(loser, Carrier::Udp, time)));
        assert!(peer.receive(now, index(loser), 0, |_| None).is_none());
        assert_eq!(peer.slot(now, index(loser)), Some(Slot::Next));
        assert!(peer
            .receive(now, index(winner), 0, |_| Some(PacketKind::Keepalive))
            .is_some());
        let late = peer.receive(now, index(loser), 0, |_| Some(PacketKind::Data));
        assert_eq!(late.is_some(), loser == 2);
    }
    assert_eq!(peer.slot(seconds(2), index(1)), Some(Slot::Previous));
    assert_eq!(peer.slot(seconds(2), index(2)), Some(Slot::Standby));
    assert!(peer
        .receive(seconds(3), index(2), 1, |_| Some(PacketKind::Data))
        .is_some());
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
    let confirm = |_: &mut Codec| Some(PacketKind::Keepalive);
    assert!(peer.install_responder(seconds(0), responder(1, Carrier::Udp, 0)));
    assert!(peer.install_responder(seconds(0), responder(2, Carrier::Quic, 0)));
    assert!(peer.receive(seconds(1), index(1), 0, confirm).is_some());
    assert!(peer.install_responder(seconds(8), responder(3, Carrier::Tcp, 8)));
    assert!(peer.receive(seconds(9), index(3), 0, confirm).is_some());
    assert_eq!(peer.slot(seconds(10), index(2)), Some(Slot::Next));
    assert!(peer.receive(seconds(11), index(2), 0, confirm).is_none());
    assert_eq!(peer.slot(seconds(11), index(3)), Some(Slot::Current));
    assert_eq!(peer.slot(seconds(11), index(1)), Some(Slot::Previous));
}

#[test]
fn reservations_follow_retirement_and_rejected_installations() {
    let mut table = IndexTable::default();
    let make = |table: &mut IndexTable, id, role| {
        Session::new(
            table.reserve(id, 7).unwrap(),
            role,
            Carrier::Udp,
            seconds(0),
            Codec::default(),
            Codec::counter,
        )
    };
    let mut peer = PeerSessions::new(0).unwrap();
    assert!(peer.install_responder(seconds(0), make(&mut table, 1, Role::Responder)));
    assert!(table.reserve(1, 9).is_none());
    assert!(peer.install_responder(seconds(0), make(&mut table, 2, Role::Responder)));
    assert!(peer.install_responder(seconds(0), make(&mut table, 3, Role::Responder)));
    assert_eq!(table.peer(index(1)), None);
    assert_eq!(table.peer(index(2)), Some(7));
    assert!(peer.invalidate(index(2)));
    assert_eq!(table.peer(index(2)), None);
    assert!(!peer.install_responder(seconds(0), make(&mut table, 2, Role::Initiator)));
    assert_eq!(table.peer(index(2)), None);

    for id in 4..=6 {
        assert!(peer.install_initiator(
            seconds(0),
            make(&mut table, id, Role::Initiator),
            u64::from(id),
            Codec::seal
        ));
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
