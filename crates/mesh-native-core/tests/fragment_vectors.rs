use std::cell::Cell;
use std::rc::Rc;

use mesh_native_core::admission::AdmissionConfig;
use mesh_native_core::fragment::{
    tcp_frame_limit, Carrier, Fragment, Fragments, MessageKind, ReassemblyPool, Receive,
};
use mesh_native_core::MonoMs;

const SENDER: u32 = 0x11223344;
const RECEIVER: u32 = 0x55667788;
const DIRECT: Carrier = Carrier::Datagram { mtu: 1200 };
const MINIMUM: Carrier = Carrier::Datagram { mtu: 739 };

fn payload(len: usize) -> Vec<u8> {
    (0..=u8::MAX).cycle().take(len).collect()
}

fn packets(kind: MessageKind, carrier: Carrier, body: &[u8]) -> Vec<Vec<u8>> {
    let receiver = if kind == MessageKind::Init {
        0
    } else {
        RECEIVER
    };
    Fragments::new(kind, SENDER, receiver, body, carrier)
        .unwrap()
        .map(|fragment| {
            let mut output = [0; 2200];
            fragment
                .write(
                    &mut output,
                    |authenticated| {
                        assert_eq!(authenticated[0], kind as u8);
                        [0xa1; 16]
                    },
                    |authenticated| {
                        assert_eq!(authenticated[authenticated.len() - 16..], [0xa1; 16]);
                        [0xb2; 16]
                    },
                )
                .unwrap()
                .to_vec()
        })
        .collect()
}

#[test]
fn v8_wire_headers_and_carrier_limits() {
    let vectors = include_str!("vectors/v8-fragments.hex");
    assert_eq!(vectors, include_str!("vectors/v8-fragments-python.hex"));
    for (name, kind, carrier, len) in [
        ("direct", MessageKind::Init, DIRECT, 1562),
        ("forwarded", MessageKind::Init, Carrier::Forwarded, 2072),
        ("minimum", MessageKind::Init, MINIMUM, 2072),
        ("response", MessageKind::Response, DIRECT, 1920),
        ("tcp", MessageKind::Init, Carrier::Tcp, 2072),
    ] {
        let body = payload(len);
        let packets = packets(kind, carrier, &body);
        let mut seen = 0;
        for line in vectors.lines() {
            let mut fields = line.split_ascii_whitespace();
            if fields.next() != Some(name) {
                continue;
            }
            let index = fields.next().unwrap().parse::<usize>().unwrap();
            let wire = &packets[index];
            let expected_len = fields.next().unwrap().parse::<usize>().unwrap();
            let header = fields.next().unwrap().as_bytes();
            let (pairs, remainder) = header.as_chunks::<2>();
            assert!(
                remainder.is_empty(),
                "{name} fragment {index} header hex must have even length"
            );
            assert_eq!(wire.len(), expected_len, "{name} fragment {index}");
            for (pair, actual) in pairs.iter().zip(wire) {
                let digits = std::str::from_utf8(pair).unwrap();
                assert_eq!(*actual, u8::from_str_radix(digits, 16).unwrap());
            }
            let fragment = Fragment::parse(wire, carrier).unwrap();
            assert_eq!(usize::from(fragment.frag_idx()), index);
            assert_eq!(usize::from(fragment.frag_count()), packets.len());
            assert_eq!(fragment.kind(), kind);
            assert_eq!(fragment.total_len(), len);
            let offset = fragment.frag_offset();
            assert_eq!(fragment.data(), &body[offset..offset + wire.len() - 48]);
            assert_eq!(fragment.mac1_input(), &wire[..wire.len() - 32]);
            assert_eq!(fragment.mac2_input(), &wire[..wire.len() - 16]);
            assert_eq!(fragment.mac1(), &[0xa1; 16]);
            let expected_mac2 = if carrier == Carrier::Tcp || kind == MessageKind::Response {
                [0; 16]
            } else {
                [0xb2; 16]
            };
            assert_eq!(fragment.mac2(), &expected_mac2);
            seen += 1;
        }
        assert_eq!(seen, packets.len());
    }
}

#[test]
fn v8_rejects_bad_headers_and_short_nonfinal_fragments() {
    let body = payload(1562);
    let [first, last]: [Vec<u8>; 2] = packets(MessageKind::Init, DIRECT, &body)
        .try_into()
        .unwrap();
    let too_small = Carrier::Datagram { mtu: 738 };
    assert!(Fragments::new(MessageKind::Init, SENDER, 0, &body, too_small).is_none());
    assert!(Fragment::parse(&last, too_small).is_none());
    assert!(Fragment::parse(&last, DIRECT).is_some());
    assert!(Fragment::parse(&first, Carrier::Forwarded).is_none());
    assert!(Fragment::parse(&first[..47], DIRECT).is_none());
    for (offset, value) in [(0, 9), (1, 2), (2, 4), (3, 1), (8, 1), (15, 0xff)] {
        let mut malformed = first.clone();
        malformed[offset] = value;
        assert!(Fragment::parse(&malformed, DIRECT).is_none());
    }
    let mut zero_sender = first.clone();
    zero_sender[4..8].fill(0);
    assert!(Fragment::parse(&zero_sender, DIRECT).is_none());
    for len in [1529_u16, 2073] {
        let mut illegal_length = first.clone();
        illegal_length[12..14].copy_from_slice(&len.to_le_bytes());
        assert!(Fragment::parse(&illegal_length, DIRECT).is_none());
    }
    let mut oversized = first.clone();
    oversized.push(0);
    assert!(Fragment::parse(&oversized, DIRECT).is_none());
    let mut short = first;
    drop(short.drain(16 + 690..16 + 1152));
    assert!(Fragment::parse(&short, DIRECT).is_none());
}

#[test]
fn v8_certificate_length_and_tcp_frame_boundaries() {
    assert!(MessageKind::Init.matches_certificate_len(1562, 236));
    assert!(!MessageKind::Init.matches_certificate_len(1562, 235));
    assert!(MessageKind::Response.matches_certificate_len(1920, 746));
    assert!(!MessageKind::Response.matches_certificate_len(1921, 747));
    let body = payload(2072);
    let mut frames = packets(MessageKind::Init, Carrier::Tcp, &body);
    let frame = &mut frames[0];
    assert_eq!(frame.len(), 2120);
    assert!(Fragment::parse(frame, Carrier::Tcp).is_some());
    assert!(Fragment::parse(frame, DIRECT).is_none());
    assert!(tcp_frame_limit(2120, None).is_some());
    assert!(tcp_frame_limit(2120, Some(1)).is_some());
    assert!(tcp_frame_limit(2200, Some(2)).is_some());
    assert!(tcp_frame_limit(2048, Some(4)).is_some());
    assert!(tcp_frame_limit(2049, Some(4)).is_none());
    assert!(tcp_frame_limit(2201, None).is_none());
    assert!(tcp_frame_limit(0, None).is_none());
    frame[2119] = 1;
    assert!(Fragment::parse(frame, Carrier::Tcp).is_none());
}

fn receive<'a>(pool: &'a mut ReassemblyPool<u32, ()>, source: u32, wire: &[u8]) -> Receive<'a, ()> {
    pool.receive(
        source,
        Fragment::parse(wire, Carrier::Forwarded)
            .unwrap()
            .authenticate(|fragment| fragment.mac1() == &[0xa1; 16])
            .unwrap(),
        MonoMs(0),
        |_, _, _| Some(()),
        |_, _| true,
    )
}

#[test]
fn v8_reassembly_admits_first_only_and_accepts_reordered_tails() {
    let expected = payload(2072);
    let wire = packets(MessageKind::Init, Carrier::Forwarded, &expected);
    let mut pool = ReassemblyPool::new(AdmissionConfig::IOS);

    assert!(matches!(receive(&mut pool, 1, &wire[2]), Receive::Dropped));
    assert_eq!(pool.unbound_tail_drops(), 1);
    assert_eq!(pool.active().count(), 0);
    assert!(matches!(receive(&mut pool, 1, &wire[0]), Receive::Pending));
    assert!(matches!(receive(&mut pool, 1, &wire[0]), Receive::Dropped));
    let mut conflicting_first = wire[0].clone();
    conflicting_first[16] ^= 1;
    assert!(matches!(
        receive(&mut pool, 1, &conflicting_first),
        Receive::Dropped
    ));
    assert!(matches!(receive(&mut pool, 2, &wire[1]), Receive::Dropped));
    assert!(matches!(receive(&mut pool, 1, &wire[2]), Receive::Pending));
    assert!(matches!(receive(&mut pool, 1, &wire[2]), Receive::Dropped));
    let Receive::Complete(message) = receive(&mut pool, 1, &wire[1]) else {
        panic!("complete after the two tails arrive out of order");
    };
    assert_eq!(message.kind, MessageKind::Init);
    assert_eq!(message.sender_index, SENDER);
    assert_eq!(message.receiver_index, 0);
    assert_eq!(message.data, expected.as_slice());
    assert_eq!(pool.unbound_tail_drops(), 2);
    assert_eq!(pool.active().count(), 0);
}

#[test]
fn v8_invalidates_overlapping_gapped_and_inconsistent_messages() {
    let body = payload(2072);
    let wire = packets(MessageKind::Init, Carrier::Forwarded, &body);
    let mut overlap = wire[2].clone();
    overlap[14..16].copy_from_slice(&1919_u16.to_le_bytes());
    let mut gap = wire[2].clone();
    gap.remove(16);
    let mut changed_total_len = wire[2].clone();
    changed_total_len[12..14].copy_from_slice(&2071_u16.to_le_bytes());
    changed_total_len.remove(16);
    let mut conflicting_duplicate = wire[1].clone();
    conflicting_duplicate[16] ^= 1;
    for invalid in [overlap, gap, changed_total_len, conflicting_duplicate] {
        let mut pool = ReassemblyPool::new(AdmissionConfig::IOS);
        assert!(matches!(receive(&mut pool, 1, &wire[0]), Receive::Pending));
        assert!(matches!(receive(&mut pool, 1, &wire[1]), Receive::Pending));
        assert!(matches!(receive(&mut pool, 1, &invalid), Receive::Dropped));
        assert_eq!(pool.active().count(), 0);
        assert!(matches!(receive(&mut pool, 1, &wire[2]), Receive::Dropped));
    }
}

#[test]
fn v8_tail_headers_are_bound_to_the_first_fragment() {
    let body = payload(1750);
    let init = packets(MessageKind::Init, Carrier::Forwarded, &body);
    let response = packets(MessageKind::Response, Carrier::Forwarded, &body);
    let mut changed_count = init[1].clone();
    changed_count[2] = 3;
    let mut changed_receiver = response[1].clone();
    changed_receiver[8] ^= 1;
    for (first, invalid_tail) in [
        (&init[0], &response[1]),
        (&init[0], &changed_count),
        (&response[0], &changed_receiver),
    ] {
        let mut pool = ReassemblyPool::new(AdmissionConfig::IOS);
        assert!(matches!(receive(&mut pool, 1, first), Receive::Pending));
        assert!(matches!(
            receive(&mut pool, 1, invalid_tail),
            Receive::Dropped
        ));
        assert_eq!(pool.active().count(), 0);
        assert_eq!(pool.unbound_tail_drops(), 0);
    }

    let mut changed_sender = init[1].clone();
    changed_sender[4] ^= 1;
    let mut pool = ReassemblyPool::new(AdmissionConfig::IOS);
    assert!(matches!(receive(&mut pool, 1, &init[0]), Receive::Pending));
    assert!(matches!(
        receive(&mut pool, 1, &changed_sender),
        Receive::Dropped
    ));
    assert_eq!(pool.active().count(), 1);
    assert_eq!(pool.unbound_tail_drops(), 1);
    assert!(matches!(
        receive(&mut pool, 1, &init[1]),
        Receive::Complete(_)
    ));
}

#[test]
fn bound_tails_use_current_policy_and_allow_authorized_retries() {
    let expected = payload(2072);
    let mut wire = packets(MessageKind::Init, Carrier::Forwarded, &expected);
    for packet in &mut wire[..2] {
        let mac2_start = packet.len() - 16;
        packet[mac2_start..].fill(0);
    }
    let mut denied_tail = wire[2].clone();
    denied_tail[14..16].copy_from_slice(&1919_u16.to_le_bytes());
    let mac2_start = denied_tail.len() - 16;
    denied_tail[mac2_start..].fill(0);
    wire.push(denied_tail);
    let parse = |index: usize| Fragment::parse(&wire[index], Carrier::Forwarded).unwrap();
    let require_mac2 = Cell::new(false);
    let tail_checks = Cell::new(0);
    let authorize_tail = |tail: &Fragment<'_>, context: &u32| {
        assert_eq!(*context, 7);
        tail_checks.set(tail_checks.get() + 1);
        !require_mac2.get() || tail.mac2() == &[0xb2; 16]
    };
    let mut pool = ReassemblyPool::new(AdmissionConfig::IOS);
    assert!(parse(0).authenticate(|_| false).is_none());
    assert!(matches!(
        pool.receive(
            1,
            parse(0).authenticate(|_| true).unwrap(),
            MonoMs(0),
            |_, _, first| {
                assert_eq!(first.mac2(), &[0; 16]);
                Some(7)
            },
            |_, _| panic!("admission owns the first-fragment checks")
        ),
        Receive::Pending
    ));
    assert!(matches!(
        pool.receive(
            1,
            parse(1).authenticate(|_| true).unwrap(),
            MonoMs(1),
            |_, _, _| panic!("tails cannot use first-fragment admission"),
            authorize_tail
        ),
        Receive::Pending
    ));
    require_mac2.set(true);
    assert!(matches!(
        pool.receive(
            1,
            parse(3).authenticate(|_| true).unwrap(),
            MonoMs(2),
            |_, _, _| panic!("tails cannot use first-fragment admission"),
            authorize_tail
        ),
        Receive::Dropped
    ));
    assert_eq!(pool.active().count(), 1);
    let Receive::Complete(message) = pool.receive(
        1,
        parse(2).authenticate(|_| true).unwrap(),
        MonoMs(3),
        |_, _, _| panic!("tails cannot use first-fragment admission"),
        authorize_tail,
    ) else {
        panic!("all authenticated fragments are now present");
    };
    assert_eq!(message.context, 7);
    assert_eq!(message.data, expected.as_slice());
    assert_eq!(tail_checks.get(), 3);
}

struct Permit(Rc<Cell<usize>>);

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

#[test]
fn reassembly_capacity_and_post_allocation_timeouts_stay_fixed() {
    let body = payload(2072);
    let wire = packets(MessageKind::Init, Carrier::Forwarded, &body);
    let released = Rc::new(Cell::new(0));
    let mut pool = ReassemblyPool::new(AdmissionConfig::IOS);
    for source in 0..=AdmissionConfig::IOS.reassembly_slots() {
        let first = Fragment::parse(&wire[0], Carrier::Forwarded)
            .unwrap()
            .authenticate(|_| true)
            .unwrap();
        let result = pool.receive(
            source,
            first,
            MonoMs(0),
            |_, _, _| Some(Permit(Rc::clone(&released))),
            |_, _| false,
        );
        if source < AdmissionConfig::IOS.reassembly_slots() {
            assert!(matches!(result, Receive::Pending));
        } else {
            assert!(matches!(result, Receive::Dropped));
        }
    }
    assert_eq!(pool.active().count(), 8);
    assert_eq!(released.get(), 0);
    for (now, expired) in [
        (999, 0),
        (1000, 3),
        (1499, 0),
        (1500, 2),
        (2999, 0),
        (3000, 3),
    ] {
        assert_eq!(pool.expire(MonoMs(now)), expired);
    }
    assert_eq!(pool.active().count(), 0);
    assert_eq!(released.get(), 8);
}
