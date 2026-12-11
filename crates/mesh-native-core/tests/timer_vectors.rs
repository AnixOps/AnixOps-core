//! V15 independent reference traces. All timestamps are caller-supplied.
#[path = "support/index_entropy.rs"]
mod index_entropy;
use index_entropy::fixed_index;

use std::num::NonZeroU32;

use mesh_native_core::session::{
    Carrier, IndexTable, PacketKind, PeerSessions, Retry, RetryAction, Role, Session, Slot,
};
use mesh_native_core::{
    data::{DataPayload, Padding},
    MonoMs,
};

#[path = "support/session.rs"]
mod support;
use support::{receive, session, MTU};

fn rows<const N: usize>(text: &str) -> impl Iterator<Item = [&str; N]> {
    text.lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .map(|line| {
            line.split_whitespace()
                .collect::<Vec<_>>()
                .try_into()
                .unwrap()
        })
}

fn millis(value: &str) -> MonoMs {
    MonoMs(value.parse().unwrap())
}

#[test]
fn retry_windows() {
    let mut active = "";
    let mut retry = Retry::default();
    for [case, jitter, ms, event, expected] in rows(include_str!("vectors/v15-timers.txt")) {
        if active != case {
            active = case;
            retry = Retry::default();
        }
        let now = millis(ms);
        let jitter = jitter.parse().unwrap();
        let observed = match event {
            "start" | "traffic" if retry.start(now, jitter) => "send",
            "start" | "traffic" => "idle",
            "response" if retry.complete(now) => "complete",
            "response" => "idle",
            "tick" => match retry.tick(now, jitter) {
                RetryAction::Idle => "idle",
                RetryAction::Send => "send",
                RetryAction::Failed => "fail",
            },
            _ => panic!("unknown V15 retry event {event}"),
        };
        assert_eq!(observed, expected, "{case} at {ms} ms");
    }
}

fn index(id: &str) -> NonZeroU32 {
    assert_eq!(id.len(), 1);
    NonZeroU32::new(u32::from(id.as_bytes()[0])).unwrap()
}

fn carrier(value: &str) -> Carrier {
    match value {
        "udp" => Carrier::Udp,
        "quic" => Carrier::Quic,
        "tcp" => Carrier::Tcp,
        "relay" => Carrier::Relay,
        _ => panic!("unknown V15 carrier {value}"),
    }
}

fn round(group: &str) -> u64 {
    match group {
        "old" | "first" => 1,
        "race" | "retry" | "second" => 2,
        _ => panic!("unknown V15 group {group}"),
    }
}

fn check_slot(peer: &mut PeerSessions, table: &IndexTable, now: MonoMs, id: &str, expected: &str) {
    let actual = match peer.slot(now, index(id)) {
        Some(Slot::Current) => "current",
        Some(Slot::Previous) => "previous",
        Some(Slot::Standby) => "standby",
        Some(Slot::Next) => "next",
        None => "removed",
    };
    assert_eq!(actual, expected, "{id} at {now:?}");
    assert_eq!(table.peer(index(id)), (expected != "removed").then_some(1));
}

fn session_at(
    table: &mut IndexTable,
    id: &str,
    role: Role,
    bearer: Carrier,
    now: MonoMs,
) -> Session {
    session(
        table.reserve(1, &mut fixed_index(index(id).get())).unwrap(),
        index(id),
        role,
        bearer,
        now,
    )
    .unwrap()
}

#[test]
fn two_sided_races_and_retries() {
    let mut peers = [PeerSessions::default(), PeerSessions::default()];
    let mut tables = [IndexTable::default(), IndexTable::default()];
    let mut active = "";
    for (counter, [case, ms, side, group, op, id, bearer, slot, emission, others]) in
        rows(include_str!("vectors/v15-sessions.txt")).enumerate()
    {
        if active != case {
            active = case;
            peers = [PeerSessions::default(), PeerSessions::default()];
        }
        let now = millis(ms);
        let side_idx = match side {
            "I" => 0,
            "R" => 1,
            _ => panic!("unknown side {side}"),
        };
        let peer = &mut peers[side_idx];
        let table = &mut tables[side_idx];
        let mut emitted = false;
        match op {
            "stage" => {
                let s = session_at(table, id, Role::Responder, carrier(bearer), now);
                assert!(peer.install_responder(now, s));
            }
            "response" => {
                let s = session_at(table, id, Role::Initiator, carrier(bearer), now);
                emitted = peer.install_initiator(now, s, round(group), MTU).is_some();
                assert_eq!(emitted, slot != "removed");
            }
            "confirm" | "receive" => {
                let kind = if op == "confirm" {
                    PacketKind::Keepalive
                } else {
                    PacketKind::Data
                };
                let role = if side == "I" {
                    Role::Initiator
                } else {
                    Role::Responder
                };
                assert!(receive(peer, now, index(id), role, counter as u64, kind).is_ok());
            }
            "poll" => {
                peer.tick(now);
            }
            _ => panic!("unknown V15 session event {op}"),
        }
        assert_eq!(emitted, emission == "yes", "{case} {ms} {side} {op}");
        check_slot(peer, table, now, id, slot);
        if others != "-" {
            for item in others.split(',') {
                let (other, expected) = item.split_once(':').unwrap();
                check_slot(peer, table, now, other, expected);
            }
        }
    }
}

fn active_peer(role: Role) -> PeerSessions {
    let mut peer = PeerSessions::new(0).unwrap();
    let now = MonoMs(0);
    let s = session_at(&mut IndexTable::default(), "A", role, Carrier::Udp, now);
    match role {
        Role::Initiator => assert!(peer.install_initiator(now, s, 1, MTU).is_some()),
        Role::Responder => {
            assert!(peer.install_responder(now, s));
            assert!(receive(
                &mut peer,
                now,
                index("A"),
                Role::Responder,
                0,
                PacketKind::Keepalive
            )
            .is_ok());
        }
    }
    peer
}

fn threshold(name: &str, input: u64) -> &'static str {
    let role = if name.starts_with("responder") {
        Role::Responder
    } else {
        Role::Initiator
    };
    let mut peer = active_peer(role);
    let mut now = MonoMs(0);
    if name.ends_with("-age") || name.ends_with("-delay") {
        now = MonoMs(input);
    }
    let mut received_counter = 1;
    match name {
        "passive-keepalive-delay" => {
            assert!(receive(&mut peer, MonoMs(0), index("A"), role, 1, PacketKind::Data).is_ok());
            return if peer.tick(now).keepalive {
                "keepalive"
            } else {
                "idle"
            };
        }
        "previous-receive-age" => {
            let rekey = MonoMs(120_000);
            let fresh = session_at(
                &mut IndexTable::default(),
                "B",
                Role::Initiator,
                Carrier::Udp,
                rekey,
            );
            assert!(peer.install_initiator(rekey, fresh, 2, MTU).is_some());
        }
        "receive-count" => received_counter = input,
        "initiator-send-age"
        | "responder-send-age"
        | "initiator-receive-age"
        | "responder-receive-age" => {}
        _ => panic!("unknown V15 threshold {name}"),
    }
    let traffic = if name.contains("-send-") {
        peer.send(now, DataPayload::Forward(&[1]), Padding::None, MTU)
            .map(|(traffic, _)| traffic)
    } else {
        receive(
            &mut peer,
            now,
            index("A"),
            role,
            received_counter,
            PacketKind::Data,
        )
        .ok()
    };
    match traffic {
        Some(traffic) if traffic.rekey => "rekey",
        Some(_) => "live",
        None => "reject",
    }
}

#[test]
fn lifetime_and_counter_thresholds() {
    for [case, value, expected] in rows(include_str!("vectors/v15-thresholds.txt")) {
        // The session unit test applies these vectors to the actual codec counter.
        if case == "initiator-send-count" {
            continue;
        }
        assert_eq!(
            threshold(case, value.parse().unwrap()),
            expected,
            "{case} {value}"
        );
    }
}
