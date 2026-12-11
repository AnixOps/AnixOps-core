use mesh_native_core::admission::limits::{ConnectedTransport, InboundConnections};
use mesh_native_core::admission::Known;
use mesh_native_core::admission::{
    Action, Admission, AdmissionConfig, AdmittedSlot, ConnectionState, CookieSecrets, Disposition,
    FirstReceive, HandshakeMac, IngressKey, InitiatorCookie, Source, SourceClassifier,
};
use mesh_native_core::fragment::{Fragment, ReassemblyPool, Receive};
use mesh_native_core::MonoMs;
use std::net::{Ipv4Addr, SocketAddr};

#[path = "support/source_classification.rs"]
mod source_classification;
use source_classification::EndpointEvidence;

const INDEX: u32 = 0x1234_5678;
const V7: &str = include_str!("vectors/v7_admission.hex");

fn key() -> HandshakeMac {
    HandshakeMac::new(
        &std::array::from_fn(|i| i as u8),
        &std::array::from_fn(|i| 32 + i as u8),
    )
}

fn fixture_bytes(output: &mut [u8], start: u8) {
    for (offset, byte) in output.iter_mut().enumerate() {
        *byte = start + offset as u8;
    }
}

fn salt(output: &mut [u8]) {
    fixture_bytes(output, 96);
}

fn gate() -> Admission {
    gate_for(AdmissionConfig::IOS)
}

fn gate_for(config: AdmissionConfig) -> Admission {
    let secret = CookieSecrets::new(MonoMs(0), &mut |out| fixture_bytes(out, 64));
    Admission::new(config, vec![key()], secret)
}

fn vector<const N: usize>(name: &str) -> [u8; N] {
    let value = V7
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key == name).then_some(value)
        })
        .expect("fixture field");
    assert_eq!(value.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&value[2 * i..2 * i + 2], 16).unwrap())
}

fn packet(index: u32, ordinal: u8) -> Vec<u8> {
    let (offset, length): (u16, usize) = if ordinal == 0 { (0, 960) } else { (960, 570) };
    let mut bytes = vec![0; 48 + length];
    bytes[..4].copy_from_slice(&[1, ordinal, 2, 0]);
    bytes[4..8].copy_from_slice(&index.to_le_bytes());
    bytes[12..14].copy_from_slice(&1530_u16.to_le_bytes());
    bytes[14..16].copy_from_slice(&offset.to_le_bytes());
    for (i, byte) in bytes[16..16 + length].iter_mut().enumerate() {
        *byte = ((i + usize::from(offset)) * 17 + 3) as u8;
    }
    let mac1 = key().mac1(&bytes[..16 + length]);
    bytes[16 + length..32 + length].copy_from_slice(&mac1);
    bytes
}

fn tcp_packet(index: u32) -> [u8; 2120] {
    let mut bytes = [0; 2120];
    bytes[..4].copy_from_slice(&[1, 0, 1, 0]);
    bytes[4..8].copy_from_slice(&index.to_le_bytes());
    bytes[12..14].copy_from_slice(&2072_u16.to_le_bytes());
    let mac1 = key().mac1(&bytes[..2088]);
    bytes[2088..2104].copy_from_slice(&mac1);
    bytes
}

fn inspect(
    gate: &mut Admission,
    now_ms: u64,
    source: Source,
    evidence: &dyn SourceClassifier,
    wire: &[u8],
) -> Disposition {
    let ingress = source
        .ingress_key(MonoMs(now_ms), None)
        .expect("datagram ingress");
    inspect_at(gate, now_ms, source, &ingress, evidence, wire)
}

fn inspect_at(
    gate: &mut Admission,
    now_ms: u64,
    source: Source,
    ingress: &IngressKey,
    evidence: &dyn SourceClassifier,
    wire: &[u8],
) -> Disposition {
    let parsed = Fragment::parse(wire, source.carrier(1200)).expect("valid test fragment");
    gate.inspect_first(MonoMs(now_ms), ingress, evidence, &parsed, &mut salt)
}

fn proceed(disposition: Disposition) -> AdmittedSlot {
    let Disposition::Proceed(first) = disposition else {
        panic!("expected fragment admission");
    };
    first
}

fn load(gate: &mut Admission) -> [AdmittedSlot; 2] {
    [1, 2].map(|n| {
        let source = Source::Udp(SocketAddr::from((Ipv4Addr::new(203, 0, 113, n), 3000)));
        proceed(inspect(
            gate,
            0,
            source,
            &EndpointEvidence::default(),
            &packet(u32::from(n), 0),
        ))
    })
}

fn with_mac2(mut wire: Vec<u8>, cookie: &InitiatorCookie, now: u64) -> Vec<u8> {
    let boundary = wire.len() - 16;
    let mac2 = cookie
        .mac2(MonoMs(now), &wire[..boundary])
        .expect("unexpired cookie");
    wire[boundary..].copy_from_slice(&mac2);
    wire
}

fn receive_first<'p>(
    gate: &mut Admission,
    pool: &'p mut ReassemblyPool<IngressKey, AdmittedSlot>,
    source: Source,
    evidence: &dyn SourceClassifier,
    wire: &[u8],
) -> FirstReceive<'p> {
    let now = MonoMs(0);
    let ingress = source.ingress_key(now, None).unwrap();
    let fragment = Fragment::parse(wire, source.carrier(1200)).unwrap();
    gate.receive_first(pool, now, &ingress, evidence, fragment, &mut salt)
}

fn fill_verified_slots(
    gate: &mut Admission,
    pool: &mut ReassemblyPool<IngressKey, AdmittedSlot>,
    count: u8,
) {
    for host in 1..=count {
        let addr = (Ipv4Addr::new(203, 0, 113, host), 3000).into();
        let source = Source::Udp(addr);
        let evidence = EndpointEvidence {
            sessions: &[(addr, u32::from(host))],
            ..EndpointEvidence::default()
        };
        let index = u32::from(host) * 2;
        let wire = packet(index, 0);
        let FirstReceive::Cookie(reply) = receive_first(gate, pool, source, &evidence, &wire)
        else {
            panic!("known UDP source needs a cookie");
        };
        let cookie = key()
            .open_reply(MonoMs(0), index, wire[976..992].try_into().unwrap(), &reply)
            .unwrap();
        let verified = with_mac2(packet(index + 1, 0), &cookie, 0);
        assert!(matches!(
            receive_first(gate, pool, source, &evidence, &verified),
            FirstReceive::Reassembly(Receive::Pending)
        ));
    }
}

#[test]
fn full_reassembly_pool_still_challenges_eligible_first_fragments() {
    let mut gate = gate();
    let mut pool = ReassemblyPool::new(AdmissionConfig::IOS);
    fill_verified_slots(&mut gate, &mut pool, 8);
    assert_eq!(pool.active().count(), 8);

    let source = Source::Udp("192.0.2.15:5353".parse().unwrap());
    let other = Source::Udp("192.0.2.16:5353".parse().unwrap());
    let evidence = EndpointEvidence::default();
    let wire = packet(INDEX, 0);
    let mut invalid = wire.clone();
    invalid[976] ^= 1;
    assert!(matches!(
        receive_first(&mut gate, &mut pool, source, &evidence, &invalid),
        FirstReceive::Reassembly(Receive::Dropped)
    ));
    let FirstReceive::Cookie(reply) = receive_first(&mut gate, &mut pool, source, &evidence, &wire)
    else {
        panic!("a full pool must still return a cookie");
    };
    let cookie = key()
        .open_reply(MonoMs(0), INDEX, wire[976..992].try_into().unwrap(), &reply)
        .unwrap();
    // Use a different address to isolate deduplication from the source rate limit.
    assert!(matches!(
        receive_first(&mut gate, &mut pool, other, &evidence, &wire),
        FirstReceive::Reassembly(Receive::Dropped)
    ));
    let fresh = packet(INDEX + 1, 0);
    assert!(matches!(
        receive_first(&mut gate, &mut pool, source, &evidence, &fresh),
        FirstReceive::Reassembly(Receive::Dropped)
    ));
    let retry = with_mac2(packet(INDEX + 2, 0), &cookie, 0);
    assert!(matches!(
        receive_first(&mut gate, &mut pool, source, &evidence, &retry),
        FirstReceive::Reassembly(Receive::Dropped)
    ));
    assert_eq!(pool.active().count(), 8);
}

#[test]
fn v7_cookie_round_trip_vectors_and_first_fragment_dedup() {
    for (label, source) in [
        ("ipv4", Source::Udp("192.0.2.15:5353".parse().unwrap())),
        ("ipv6", Source::Udp("[2001:db8::9]:5353".parse().unwrap())),
        (
            "fwd",
            Source::Forwarded {
                peer: 7,
                session: 0x1122_3344,
                src_node: 0x5566_7788,
            },
        ),
    ] {
        let mut gate = gate();
        let _busy = load(&mut gate);
        let evidence = EndpointEvidence {
            enabled_relay_peers: &[7],
            ..EndpointEvidence::default()
        };
        let first_wire = packet(INDEX, 0);
        let tail_wire = packet(INDEX, 1);
        let mac1 = vector::<16>("first_mac1");
        assert_eq!(first_wire[976..992], mac1);
        assert_eq!(tail_wire[586..602], vector::<16>("tail_mac1"));

        let Disposition::Cookie(reply) = inspect(&mut gate, 0, source, &evidence, &first_wire)
        else {
            panic!("expected cookie challenge under load");
        };
        assert_eq!(reply, vector::<56>(&format!("{label}_reply")));
        let cookie = key()
            .open_reply(MonoMs(0), INDEX, &mac1, &reply)
            .expect("valid pending reply");
        assert!(key()
            .open_reply(MonoMs(0), INDEX + 1, &mac1, &reply)
            .is_none());
        assert!(key()
            .open_reply(MonoMs(0), INDEX, &[0; 16], &reply)
            .is_none());
        assert!(cookie.mac2(MonoMs(120_000), &[]).is_none());
        let first_mac2 = vector::<16>(&format!("{label}_first_mac2"));
        let tail_mac2 = vector::<16>(&format!("{label}_tail_mac2"));
        assert_eq!(cookie.mac2(MonoMs(0), &first_wire[..992]), Some(first_mac2));
        assert_eq!(cookie.mac2(MonoMs(0), &tail_wire[..602]), Some(tail_mac2));
        assert!(matches!(
            inspect(&mut gate, 1, source, &evidence, &first_wire),
            Disposition::Drop
        ));

        let retransmit = with_mac2(packet(INDEX + 1, 0), &cookie, 1);
        let admitted = proceed(inspect(&mut gate, 1, source, &evidence, &retransmit));
        assert!(admitted.mac2_verified());
        let retransmit_tail = with_mac2(packet(INDEX + 1, 1), &cookie, 2);
        let tail = Fragment::parse(&retransmit_tail, source.carrier(1200)).unwrap();
        let ingress = source.ingress_key(MonoMs(2), None).unwrap();
        assert!(gate.verifies_tail_mac2(MonoMs(2), &ingress, &admitted, &tail));
        let unsigned_tail = packet(INDEX + 1, 1);
        let tail = Fragment::parse(&unsigned_tail, source.carrier(1200)).unwrap();
        assert!(!gate.verifies_tail_mac2(MonoMs(2), &ingress, &admitted, &tail));
    }
}

fn receive<'a>(
    gate: &mut Admission,
    pool: &'a mut ReassemblyPool<IngressKey, AdmittedSlot>,
    now_ms: u64,
    source: Source,
    wire: &[u8],
) -> Receive<'a, AdmittedSlot> {
    let ingress = source
        .ingress_key(MonoMs(now_ms), None)
        .expect("datagram ingress");
    receive_at(gate, pool, now_ms, source, &ingress, wire)
}

fn receive_at<'a>(
    gate: &mut Admission,
    pool: &'a mut ReassemblyPool<IngressKey, AdmittedSlot>,
    now_ms: u64,
    source: Source,
    ingress: &IngressKey,
    wire: &[u8],
) -> Receive<'a, AdmittedSlot> {
    pool.expire(MonoMs(now_ms));
    gate.refresh_load(MonoMs(now_ms));
    let fragment = Fragment::parse(wire, source.carrier(1200)).unwrap();
    if fragment.frag_idx() == 0 {
        match gate.receive_first(
            pool,
            MonoMs(now_ms),
            ingress,
            &EndpointEvidence::default(),
            fragment,
            &mut |_| panic!("unexpected cookie"),
        ) {
            FirstReceive::Reassembly(result) => result,
            FirstReceive::Cookie(_) => panic!("unexpected cookie"),
        }
    } else {
        gate.receive_tail(pool, MonoMs(now_ms), ingress, fragment)
    }
}

#[test]
fn v7_v25_two_unverified_slots_challenge_future_firsts_but_accept_bound_tails() {
    let mut gate = gate();
    let mut pool = ReassemblyPool::new(AdmissionConfig::IOS);
    let source = Source::Udp("192.0.2.15:5353".parse().unwrap());
    let other = Source::Udp("192.0.2.16:5353".parse().unwrap());
    let evidence = EndpointEvidence::default();
    let slots = [(source, INDEX), (other, 1)];
    for (source, index) in slots {
        assert!(matches!(
            receive(&mut gate, &mut pool, 0, source, &packet(index, 0)),
            Receive::Pending
        ));
    }
    assert_eq!(pool.active().count(), 2);
    assert!(pool.active().all(|(_, slot)| !slot.mac2_verified()));

    let newcomer = Source::Udp("192.0.2.17:5353".parse().unwrap());
    assert!(matches!(
        receive_first(&mut gate, &mut pool, newcomer, &evidence, &packet(2, 0)),
        FirstReceive::Cookie(_)
    ));
    assert_eq!(pool.active().count(), 2);

    for (source, index) in slots {
        let first = packet(index, 0);
        let tail = packet(index, 1);
        let Receive::Complete(complete) = receive(&mut gate, &mut pool, 2, source, &tail) else {
            panic!("the unsigned tail should finish the admitted reassembly");
        };
        assert_eq!(complete.data[..960], first[16..976]);
        assert_eq!(complete.data[960..], tail[16..586]);
        assert!(matches!(
            gate.stage_a(MonoMs(2), complete.context, None),
            Action::StageB(_)
        ));
    }
    assert_eq!(pool.active().count(), 0);
}

#[test]
fn v25_half_full_ios_pool_and_backpressure_hold_until_ten_seconds_after_both_clear() {
    let mut gate = gate();
    let mut pool = ReassemblyPool::new(AdmissionConfig::IOS);
    fill_verified_slots(&mut gate, &mut pool, 3);
    assert_eq!(pool.active().count(), 3);
    assert!(pool.active().all(|(_, slot)| slot.mac2_verified()));

    let evidence = EndpointEvidence::default();
    let source = Source::Udp("192.0.2.15:5353".parse().unwrap());
    assert!(matches!(
        receive(&mut gate, &mut pool, 0, source, &packet(INDEX, 0)),
        Receive::Pending
    ));
    assert_eq!(pool.active().count(), 4);
    assert!(matches!(
        receive_first(
            &mut gate,
            &mut pool,
            source,
            &evidence,
            &packet(INDEX + 1, 0)
        ),
        FirstReceive::Cookie(_)
    ));
    assert_eq!(pool.active().count(), 4);

    gate.set_backpressure(MonoMs(10), true);
    let Receive::Complete(complete) = receive(&mut gate, &mut pool, 20, source, &packet(INDEX, 1))
    else {
        panic!("an unsigned tail should finish even at half occupancy");
    };
    assert!(matches!(
        gate.stage_a(MonoMs(20), complete.context, None),
        Action::StageB(_)
    ));
    assert_eq!(pool.active().count(), 3);
    pool.expire(MonoMs(11_000));
    let now = MonoMs(11_000);
    let ingress = source.ingress_key(now, None).unwrap();
    let fresh = packet(INDEX + 2, 0);
    let first = Fragment::parse(&fresh, source.carrier(1200)).unwrap();
    assert!(matches!(
        gate.receive_first(&mut pool, now, &ingress, &evidence, first, &mut salt),
        FirstReceive::Cookie(_)
    ));
    assert_eq!(pool.active().count(), 0);
    gate.set_backpressure(MonoMs(11_020), false);
    assert!(matches!(
        inspect(&mut gate, 21_019, source, &evidence, &packet(INDEX + 3, 0)),
        Disposition::Cookie(_)
    ));
    assert!(matches!(
        inspect(&mut gate, 21_020, source, &evidence, &packet(INDEX + 4, 0)),
        Disposition::Proceed(_)
    ));
}

#[test]
fn v7_v25_known_challenge_leaves_idle_admission_open_and_verified_tails_require_mac2() {
    let mut gate = gate();
    let mut pool = ReassemblyPool::new(AdmissionConfig::IOS);
    let addr = "192.0.2.15:5353".parse().unwrap();
    let source = Source::Udp(addr);
    let other = Source::Udp("192.0.2.16:5353".parse().unwrap());
    let evidence = EndpointEvidence {
        sessions: &[(addr, 7)],
        ..EndpointEvidence::default()
    };
    let first = packet(INDEX, 0);
    let FirstReceive::Cookie(reply) =
        receive_first(&mut gate, &mut pool, source, &evidence, &first)
    else {
        panic!("known UDP source needs a cookie even when idle");
    };
    assert_eq!(pool.active().count(), 0);
    assert!(matches!(
        inspect(&mut gate, 0, other, &evidence, &packet(1, 0)),
        Disposition::Proceed(_)
    ));
    let cookie = key()
        .open_reply(
            MonoMs(0),
            INDEX,
            first[976..992].try_into().unwrap(),
            &reply,
        )
        .unwrap();
    let retry = with_mac2(packet(INDEX + 1, 0), &cookie, 0);
    assert!(matches!(
        receive_first(&mut gate, &mut pool, source, &evidence, &retry),
        FirstReceive::Reassembly(Receive::Pending)
    ));
    assert_eq!(pool.active().count(), 1);
    assert!(pool.active().all(|(_, slot)| slot.mac2_verified()));

    let unsigned_tail = packet(INDEX + 1, 1);
    let signed_tail = with_mac2(unsigned_tail.clone(), &cookie, 1);
    let mut invalid_tail = signed_tail.clone();
    *invalid_tail.last_mut().unwrap() ^= 1;
    for tail in [&unsigned_tail, &invalid_tail] {
        assert!(matches!(
            receive(&mut gate, &mut pool, 1, source, tail),
            Receive::Dropped
        ));
        assert_eq!(pool.active().count(), 1);
    }
    assert!(matches!(
        receive(&mut gate, &mut pool, 1, source, &signed_tail),
        Receive::Complete(_)
    ));
}

#[test]
fn v25_invalid_or_unbound_fragments_cannot_trigger_a_cookie() {
    let mut gate = gate();
    let source = Source::Udp("192.0.2.15:5353".parse().unwrap());
    let carrier = source.carrier(1200);
    let ingress = source.ingress_key(MonoMs(1), None).unwrap();
    let evidence = EndpointEvidence::default();
    let _busy = load(&mut gate);
    let tail_wire = packet(INDEX, 1);
    let tail = Fragment::parse(&tail_wire, carrier).unwrap();
    assert!(matches!(
        gate.inspect_first(MonoMs(1), &ingress, &evidence, &tail, &mut |_| panic!(
            "tail challenged"
        )),
        Disposition::Drop
    ));
    let mut malformed = packet(INDEX + 2, 0);
    malformed[3] = 1;
    assert!(Fragment::parse(&malformed, carrier).is_none());
    let mut bad_mac = packet(INDEX + 3, 0);
    bad_mac[16] ^= 1;
    let bad_mac = Fragment::parse(&bad_mac, carrier).unwrap();
    assert!(matches!(
        gate.inspect_first(MonoMs(1), &ingress, &evidence, &bad_mac, &mut |_| panic!(
            "invalid MAC challenged"
        )),
        Disposition::Drop
    ));
}

#[test]
fn v25_known_udp_gets_a_cookie_after_shared_budget_is_empty() {
    let mut gate = gate();
    let _busy = load(&mut gate);
    let evidence = EndpointEvidence::default();
    for i in 0..11 {
        let source = Source::Udp(SocketAddr::from((Ipv4Addr::new(198, 51, 100, i), 5000)));
        let result = inspect(
            &mut gate,
            0,
            source,
            &evidence,
            &packet(100 + u32::from(i), 0),
        );
        assert_eq!(matches!(result, Disposition::Cookie(_)), i < 10);
    }
    let known: SocketAddr = "192.0.2.15:5353".parse().unwrap();
    let evidence = EndpointEvidence {
        sessions: &[(known, 7)],
        registered: &[],
        ..EndpointEvidence::default()
    };
    let wire = packet(INDEX, 0);
    let Disposition::Cookie(reply) = inspect(&mut gate, 0, Source::Udp(known), &evidence, &wire)
    else {
        panic!("known UDP must still get the reserved challenge");
    };
    let cookie = key()
        .open_reply(MonoMs(0), INDEX, wire[976..992].try_into().unwrap(), &reply)
        .unwrap();
    let retry = with_mac2(packet(INDEX + 1, 0), &cookie, 1);
    let admitted = proceed(inspect(&mut gate, 1, Source::Udp(known), &evidence, &retry));
    assert!(admitted.mac2_verified());
}

#[test]
fn dedup_cache_pressure_preserves_the_oldest_live_key_for_ten_seconds() {
    let mut gate = gate();
    let (source, connection) = fill_shared_dedup(&mut gate, 348);
    let evidence = EndpointEvidence::default();
    let ingress = source.ingress_key(MonoMs(0), Some(&connection)).unwrap();
    assert!(matches!(
        inspect_at(&mut gate, 9999, source, &ingress, &evidence, &tcp_packet(1)),
        Disposition::Drop
    ));
    assert!(matches!(
        inspect_at(
            &mut gate,
            10000,
            source,
            &ingress,
            &evidence,
            &tcp_packet(1)
        ),
        Disposition::Proceed(_)
    ));
}

#[test]
fn a_burst_of_51_valid_first_fragments_requires_cookies_through_the_hold_down() {
    let mut gate = gate();
    let source = Source::Udp("192.0.2.9:1234".parse().unwrap());
    let evidence = EndpointEvidence::default();
    for id in 1..=50 {
        assert!(matches!(
            inspect(&mut gate, 0, source, &evidence, &packet(id, 0)),
            Disposition::Proceed(_)
        ));
    }
    assert!(matches!(
        inspect(&mut gate, 0, source, &evidence, &packet(51, 0)),
        Disposition::Cookie(_)
    ));
    assert!(matches!(
        inspect(&mut gate, 10_999, source, &evidence, &packet(52, 0)),
        Disposition::Cookie(_)
    ));
    assert!(matches!(
        inspect(&mut gate, 11_000, source, &evidence, &packet(53, 0)),
        Disposition::Proceed(_)
    ));
}

#[test]
fn cookie_rotation_accepts_only_the_current_and_previous_epochs() {
    let mut gate = gate();
    let addr = "192.0.2.15:5353".parse().unwrap();
    let source = Source::Udp(addr);
    let evidence = EndpointEvidence {
        sessions: &[(addr, 7)],
        registered: &[],
        ..EndpointEvidence::default()
    };
    let get_cookie = |gate: &mut Admission, now, index| {
        let first = packet(index, 0);
        let Disposition::Cookie(reply) = inspect(gate, now, source, &evidence, &first) else {
            panic!("expected a cookie for the known address");
        };
        key()
            .open_reply(
                MonoMs(now),
                index,
                first[976..992].try_into().unwrap(),
                &reply,
            )
            .unwrap()
    };
    let old = get_cookie(&mut gate, 119_999, 1);
    gate.rotate_cookie_secret(MonoMs(120_000), &mut |out| out.fill(0x71));
    let retry = with_mac2(packet(2, 0), &old, 120_000);
    assert!(matches!(
        inspect(&mut gate, 120_000, source, &evidence, &retry),
        Disposition::Proceed(_)
    ));
    let next = get_cookie(&mut gate, 121_000, 3);
    let stale = with_mac2(packet(4, 0), &old, 120_000);
    gate.rotate_cookie_secret(MonoMs(240_000), &mut |out| out.fill(0x72));
    assert!(matches!(
        inspect(&mut gate, 240_000, source, &evidence, &stale),
        Disposition::Cookie(_)
    ));
    let recent = with_mac2(packet(5, 0), &next, 240_000);
    assert!(matches!(
        inspect(&mut gate, 240_000, source, &evidence, &recent),
        Disposition::Proceed(_)
    ));
}

#[test]
fn releasing_unverified_slots_starts_the_ten_second_hold_down() {
    let mut gate = gate();
    let holding = load(&mut gate);
    let evidence = EndpointEvidence::default();
    let source = Source::Udp("192.0.2.10:12".parse().unwrap());
    drop(holding);
    gate.refresh_load(MonoMs(20));
    assert!(matches!(
        inspect(&mut gate, 10_019, source, &evidence, &packet(21, 0)),
        Disposition::Cookie(_)
    ));
    assert!(matches!(
        inspect(&mut gate, 10_020, source, &evidence, &packet(22, 0)),
        Disposition::Proceed(_)
    ));
}

#[test]
fn expiry_during_tail_receipt_starts_the_ten_second_hold_down() {
    let mut gate = gate();
    let mut pool = ReassemblyPool::new(AdmissionConfig::IOS);
    let source = Source::Udp("192.0.2.15:5353".parse().unwrap());
    let other = Source::Udp("192.0.2.16:5353".parse().unwrap());
    let evidence = EndpointEvidence::default();
    for (source, index) in [(source, 1), (other, 2)] {
        assert!(matches!(
            receive_first(&mut gate, &mut pool, source, &evidence, &packet(index, 0)),
            FirstReceive::Reassembly(Receive::Pending)
        ));
    }

    let now = MonoMs(3_000);
    let ingress = source.ingress_key(now, None).unwrap();
    let wire = packet(1, 1);
    let tail = Fragment::parse(&wire, source.carrier(1200)).unwrap();
    assert!(matches!(
        gate.receive_tail(&mut pool, now, &ingress, tail),
        Receive::Dropped
    ));
    assert_eq!(pool.active().count(), 0);
    assert!(matches!(
        inspect(&mut gate, 12_999, source, &evidence, &packet(3, 0)),
        Disposition::Cookie(_)
    ));
    assert!(matches!(
        inspect(&mut gate, 13_000, source, &evidence, &packet(4, 0)),
        Disposition::Proceed(_)
    ));
}

#[test]
fn known_cookie_and_verified_peer_have_separate_dedup_reservations() {
    for (platform, shared, replies_per_second) in [
        (AdmissionConfig::DESKTOP, 3072, 50),
        (AdmissionConfig::OPENWRT, 646, 25),
        (AdmissionConfig::ANDROID, 768, 10),
        (AdmissionConfig::IOS, 348, 10),
    ] {
        check_known_cookie_budget(platform, shared, replies_per_second);
    }
}

fn fill_shared_dedup(gate: &mut Admission, shared: u32) -> (Source, ConnectionState) {
    let unknown = EndpointEvidence::default();
    let address = "192.0.2.9:1234".parse().unwrap();
    let bulk = Source::Tcp(address);
    let mut connections =
        InboundConnections::new(AdmissionConfig::DESKTOP, ConnectedTransport::Tcp).unwrap();
    let connection = ConnectionState::open(connections.try_acquire(address, &unknown).unwrap());
    let ingress = bulk.ingress_key(MonoMs(0), Some(&connection)).unwrap();
    for sender in 1..=shared {
        assert!(matches!(
            inspect_at(gate, 0, bulk, &ingress, &unknown, &tcp_packet(sender)),
            Disposition::Proceed(_)
        ));
    }
    assert!(matches!(
        inspect_at(gate, 0, bulk, &ingress, &unknown, &tcp_packet(shared + 1)),
        Disposition::Drop
    ));
    // This source has fresh reply budget. Only the shared cache should block it.
    let other = Source::Udp("192.0.2.10:1234".parse().unwrap());
    assert!(matches!(
        inspect(gate, 0, other, &unknown, &packet(shared + 1, 0)),
        Disposition::Drop
    ));
    (bulk, connection)
}

fn fill_known_cookie_window(gate: &mut Admission, replies_per_second: u8) {
    for second in 0..10_u32 {
        // The caller already used one of the first second's replies.
        let first_host = if second == 0 { 2 } else { 1 };
        for host in first_host..=replies_per_second {
            let addr = SocketAddr::from((Ipv4Addr::new(198, 51, 100, host), 5000));
            let evidence = EndpointEvidence {
                sessions: &[(addr, 8)],
                ..EndpointEvidence::default()
            };
            let id = INDEX + 10 + second * u32::from(replies_per_second) + u32::from(host);
            let now_ms = u64::from(second) * 1000;
            assert!(
                matches!(
                    inspect(gate, now_ms, Source::Udp(addr), &evidence, &packet(id, 0)),
                    Disposition::Cookie(_)
                ),
                "reserved cookie missing in second {second} for host {host}"
            );
        }
    }
}

fn check_known_cookie_budget(config: AdmissionConfig, shared: u32, replies_per_second: u8) {
    let mut gate = gate_for(config);
    let _bulk = fill_shared_dedup(&mut gate, shared);

    let addr = "192.0.2.15:5353".parse().unwrap();
    let source = Source::Udp(addr);
    let evidence = EndpointEvidence {
        sessions: &[(addr, 7)],
        registered: &[],
        ..EndpointEvidence::default()
    };
    let first = packet(INDEX, 0);
    let Disposition::Cookie(reply) = inspect(&mut gate, 0, source, &evidence, &first) else {
        panic!("shared saturation blocked the known endpoint's cookie");
    };
    let cookie = key()
        .open_reply(
            MonoMs(0),
            INDEX,
            first[976..992].try_into().unwrap(),
            &reply,
        )
        .unwrap();

    fill_known_cookie_window(&mut gate, replies_per_second);

    let retry = with_mac2(packet(INDEX + 1, 0), &cookie, 9000);
    let mut pool = ReassemblyPool::new(config);
    let ingress = source.ingress_key(MonoMs(9000), None).unwrap();
    let first = Fragment::parse(&retry, source.carrier(1200)).unwrap();
    assert!(matches!(
        gate.receive_first(
            &mut pool,
            MonoMs(9000),
            &ingress,
            &evidence,
            first,
            &mut salt,
        ),
        FirstReceive::Reassembly(Receive::Pending)
    ));
    assert!(pool.active().all(|(_, slot)| slot.mac2_verified()));
    let wire = with_mac2(packet(INDEX + 1, 1), &cookie, 9000);
    let tail = Fragment::parse(&wire, source.carrier(1200)).unwrap();
    let Receive::Complete(message) = gate.receive_tail(&mut pool, MonoMs(9000), &ingress, tail)
    else {
        panic!("known peer lost its reserved admission");
    };
    assert!(matches!(
        gate.stage_a(MonoMs(9000), message.context, None),
        Action::StageB(_)
    ));
}

#[test]
fn a_rate_limited_cookie_request_is_still_deduplicated_in_shared_capacity() {
    let mut gate = gate();
    let addr = "192.0.2.15:5353".parse().unwrap();
    let source = Source::Udp(addr);
    let evidence = EndpointEvidence {
        sessions: &[(addr, 7)],
        registered: &[],
        ..EndpointEvidence::default()
    };
    assert!(matches!(
        inspect(&mut gate, 0, source, &evidence, &packet(1, 0)),
        Disposition::Cookie(_)
    ));
    let suppressed = packet(2, 0);
    assert!(matches!(
        inspect(&mut gate, 0, source, &evidence, &suppressed),
        Disposition::Drop
    ));
    assert!(matches!(
        inspect(&mut gate, 1000, source, &evidence, &suppressed),
        Disposition::Drop
    ));
    assert!(matches!(
        inspect(&mut gate, 10_000, source, &evidence, &suppressed),
        Disposition::Cookie(_)
    ));
}

#[test]
fn invalid_and_recorded_first_fragments_skip_classification() {
    let mut gate = gate();
    let source = Source::Udp("192.0.2.15:5353".parse().unwrap());
    let wire = packet(INDEX, 0);
    let forbidden = |_: Source| -> Known { panic!("unexpected classification") };
    let mut corrupt = wire.clone();
    corrupt[16] ^= 1;
    assert!(matches!(
        inspect(&mut gate, 0, source, &forbidden, &corrupt),
        Disposition::Drop
    ));
    assert!(matches!(
        inspect(&mut gate, 0, source, &|_| Known::Unknown, &wire),
        Disposition::Proceed(_)
    ));
    assert!(matches!(
        inspect(&mut gate, 1, source, &forbidden, &wire),
        Disposition::Drop
    ));
}

#[test]
fn slot_cannot_be_resumed_on_a_different_network() {
    let mut issuer = gate();
    let mut other = gate();
    let source = Source::Udp("192.0.2.2:443".parse().unwrap());
    let slot = proceed(inspect(
        &mut issuer,
        0,
        source,
        &|_| Known::Unknown,
        &packet(8, 0),
    ));
    let wire = packet(8, 1);
    let tail = Fragment::parse(&wire, source.carrier(1200)).unwrap();
    let ingress = source.ingress_key(MonoMs(1), None).unwrap();
    assert!(!other.verifies_tail_mac2(MonoMs(1), &ingress, &slot, &tail));
    assert!(matches!(other.stage_a(MonoMs(1), slot, None), Action::Drop));
}

#[test]
fn quic_connections_with_the_same_address_and_sender_index_reassemble_separately() {
    let mut gate = gate();
    let address = "192.0.2.15:5353".parse().unwrap();
    let source = Source::Quic(address);
    let mut connections =
        InboundConnections::new(AdmissionConfig::DESKTOP, ConnectedTransport::Quic).unwrap();
    let [mut a, mut b] = [0, 1].map(|_| {
        ConnectionState::open(
            connections
                .try_acquire(address, &|_| Known::Unknown)
                .unwrap(),
        )
    });
    let ingress_a = source.ingress_key(MonoMs(0), Some(&a)).unwrap();
    let ingress_b = source.ingress_key(MonoMs(0), Some(&b)).unwrap();
    assert!(source.ingress_key(MonoMs(0), None).is_none());
    let mut pool = ReassemblyPool::new(AdmissionConfig::IOS);
    let first_a = packet(INDEX, 0);
    let tail = packet(INDEX, 1);
    assert!(matches!(
        receive_at(&mut gate, &mut pool, 0, source, &ingress_a, &first_a),
        Receive::Pending
    ));
    assert!(matches!(
        receive_at(&mut gate, &mut pool, 0, source, &ingress_b, &tail),
        Receive::Dropped
    ));
    assert_eq!(pool.unbound_tail_drops(), 1);
    assert_eq!(pool.active().count(), 1);

    let mut first_b = packet(INDEX, 0);
    first_b[16] ^= 1;
    let mac1 = key().mac1(&first_b[..976]);
    first_b[976..992].copy_from_slice(&mac1);
    assert!(matches!(
        receive_at(&mut gate, &mut pool, 1, source, &ingress_b, &first_b),
        Receive::Pending
    ));
    assert_eq!(pool.active().count(), 2);
    for (ingress, first, connection) in [(ingress_a, first_a, &mut a), (ingress_b, first_b, &mut b)]
    {
        let Receive::Complete(message) =
            receive_at(&mut gate, &mut pool, 2, source, &ingress, &tail)
        else {
            panic!("connection lost its own reassembly slot");
        };
        assert_eq!(message.data[..960], first[16..976]);
        assert!(matches!(
            gate.stage_a(MonoMs(2), message.context, Some(connection)),
            Action::StageB(_)
        ));
    }
}
