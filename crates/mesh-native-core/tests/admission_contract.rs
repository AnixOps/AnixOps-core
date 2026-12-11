use mesh_native_core::admission::replay::{ReplayPeer, ResponderReplay};
use mesh_native_core::admission::Known;
use mesh_native_core::admission::{
    Admission, AdmissionConfig, AdmissionTime, AdmittedSlot, ConnectionAction, ConnectionState,
    CookieSecrets, Disposition, HandshakeMac, InitiatorCookie, ResponderHandshake, Response,
    Source, SourceClassifier,
};
use mesh_native_core::fragment::{Fragment, Platform as FragmentPlatform, ReassemblyPool, Receive};
use mesh_native_core::SecretBytes;
use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::time::Duration;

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

fn salt() -> [u8; 16] {
    std::array::from_fn(|i| 96 + i as u8)
}

fn gate<Message>() -> Admission<Message> {
    let secret = SecretBytes::new(std::array::from_fn(|i| 64 + i as u8));
    Admission::new(
        AdmissionConfig::IOS,
        vec![key()],
        CookieSecrets::new(0, secret),
    )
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

fn inspect<Message>(
    gate: &mut Admission<Message>,
    now_ms: u64,
    source: Source,
    evidence: &dyn SourceClassifier,
    wire: &[u8],
) -> Disposition {
    let parsed = Fragment::parse(wire, source.carrier(1200)).expect("valid test fragment");
    gate.inspect_first(now_ms, source, evidence, &parsed, salt)
}

fn proceed(disposition: Disposition) -> AdmittedSlot {
    let Disposition::Proceed(first) = disposition else {
        panic!("expected fragment admission");
    };
    first
}

fn load(gate: &mut Admission<()>) -> [AdmittedSlot; 2] {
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
        .mac2(now, &wire[..boundary])
        .expect("unexpired cookie");
    wire[boundary..].copy_from_slice(&mac2);
    wire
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
            .open_reply(0, INDEX, &mac1, &reply)
            .expect("valid pending reply");
        assert!(key().open_reply(0, INDEX + 1, &mac1, &reply).is_none());
        assert!(key().open_reply(0, INDEX, &[0; 16], &reply).is_none());
        assert!(cookie.mac2(120_000, &[]).is_none());
        let first_mac2 = vector::<16>(&format!("{label}_first_mac2"));
        let tail_mac2 = vector::<16>(&format!("{label}_tail_mac2"));
        assert_eq!(cookie.mac2(0, &first_wire[..992]), Some(first_mac2));
        assert_eq!(cookie.mac2(0, &tail_wire[..602]), Some(tail_mac2));
        assert!(matches!(
            inspect(&mut gate, 1, source, &evidence, &first_wire),
            Disposition::Drop
        ));

        let retransmit = with_mac2(packet(INDEX + 1, 0), &cookie, 1);
        let admitted = proceed(inspect(&mut gate, 1, source, &evidence, &retransmit));
        assert!(admitted.mac2_verified());
        let retransmit_tail = with_mac2(packet(INDEX + 1, 1), &cookie, 2);
        let tail = Fragment::parse(&retransmit_tail, source.carrier(1200)).unwrap();
        assert!(gate.verifies_tail_mac2(2, &admitted, &tail));
        let unsigned_tail = packet(INDEX + 1, 1);
        let tail = Fragment::parse(&unsigned_tail, source.carrier(1200)).unwrap();
        assert!(!gate.verifies_tail_mac2(2, &admitted, &tail));
    }
}

// The two callbacks share admission by routing first fragments and tails independently.
fn receive<'a>(
    gate: &mut Admission<()>,
    pool: &'a mut ReassemblyPool<Source, AdmittedSlot>,
    now_ms: u64,
    source: Source,
    wire: &[u8],
) -> Receive<'a, AdmittedSlot> {
    pool.expire(now_ms);
    gate.refresh_load(now_ms);
    let fragment = Fragment::parse(wire, source.carrier(1200)).unwrap();
    if fragment.frag_idx() == 0 {
        let mut admission = None;
        let Some(authenticated) = fragment.authenticate(|fragment| {
            let evidence = EndpointEvidence::default();
            if let Disposition::Proceed(first) =
                gate.inspect_first(now_ms, source, &evidence, fragment, || {
                    panic!("unexpected cookie")
                })
            {
                admission = Some(first);
            }
            admission.is_some()
        }) else {
            return Receive::Dropped;
        };
        pool.receive(
            source,
            authenticated,
            now_ms,
            |_, _, _| admission,
            |_, _| panic!("first fragment checked as a tail"),
        )
    } else {
        gate.receive_tail(pool, now_ms, source, fragment)
    }
}

#[test]
fn v25_reassembly_rechecks_mac2_when_load_changes() {
    let mut gate = gate();
    let mut pool = ReassemblyPool::new(FragmentPlatform::Ios);
    let source = Source::Udp("192.0.2.15:5353".parse().unwrap());
    let other = Source::Udp("192.0.2.16:5353".parse().unwrap());
    let evidence = EndpointEvidence::default();
    let first = packet(INDEX, 0);
    let tail = packet(INDEX, 1);
    assert!(matches!(
        receive(&mut gate, &mut pool, 0, source, &first),
        Receive::Pending
    ));
    assert!(matches!(
        receive(&mut gate, &mut pool, 0, other, &packet(1, 0)),
        Receive::Pending
    ));
    assert!(matches!(
        receive(&mut gate, &mut pool, 1, source, &tail),
        Receive::Dropped
    ));
    assert_eq!(pool.active().count(), 2);

    let fresh_first = packet(INDEX + 1, 0);
    let Disposition::Cookie(reply) = inspect(&mut gate, 1, source, &evidence, &fresh_first) else {
        panic!("expected a cookie after the pool reached the unverified limit");
    };
    let cookie = key()
        .open_reply(
            1,
            INDEX + 1,
            fresh_first[976..992].try_into().unwrap(),
            &reply,
        )
        .unwrap();
    let authenticated_tail = with_mac2(tail.clone(), &cookie, 2);
    let Receive::Complete(complete) = receive(&mut gate, &mut pool, 2, source, &authenticated_tail)
    else {
        panic!("valid MAC2 should finish the original reassembly");
    };
    assert_eq!(complete.data[..960], first[16..976]);
    assert_eq!(complete.data[960..], tail[16..586]);
    assert_eq!(
        gate.try_enqueue(2, complete.context, (), None),
        ConnectionAction::Allow
    );
}

#[test]
fn v25_invalid_or_unbound_fragments_cannot_trigger_a_cookie() {
    let mut gate = gate();
    let source = Source::Udp("192.0.2.15:5353".parse().unwrap());
    let carrier = source.carrier(1200);
    let evidence = EndpointEvidence::default();
    let _busy = load(&mut gate);
    let tail_wire = packet(INDEX, 1);
    let tail = Fragment::parse(&tail_wire, carrier).unwrap();
    assert!(matches!(
        gate.inspect_first(1, source, &evidence, &tail, || panic!("tail challenged")),
        Disposition::Drop
    ));
    let mut malformed = packet(INDEX + 2, 0);
    malformed[3] = 1;
    assert!(Fragment::parse(&malformed, carrier).is_none());
    let mut bad_mac = packet(INDEX + 3, 0);
    bad_mac[16] ^= 1;
    let bad_mac = Fragment::parse(&bad_mac, carrier).unwrap();
    assert!(matches!(
        gate.inspect_first(1, source, &evidence, &bad_mac, || panic!(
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
        .open_reply(0, INDEX, wire[976..992].try_into().unwrap(), &reply)
        .unwrap();
    let retry = with_mac2(packet(INDEX + 1, 0), &cookie, 1);
    let admitted = proceed(inspect(&mut gate, 1, Source::Udp(known), &evidence, &retry));
    assert!(admitted.mac2_verified());
}

#[derive(Default)]
struct HandshakeTrace(Vec<&'static str>, bool);

impl ResponderHandshake<u32> for HandshakeTrace {
    type Partial = u32;
    type Payload = ();
    type Authorized = ();
    type Reply = ();

    fn open_static(&mut self, local_key: usize, _: u32, node: u32) -> Option<([u8; 32], u32)> {
        assert_eq!(local_key, 0);
        self.0.push("open static");
        let mut public = [0; 32];
        public[..4].copy_from_slice(&node.to_le_bytes());
        Some((public, node))
    }

    fn identify(&mut self, mut static_public: [u8; 32]) -> Option<ReplayPeer> {
        self.0.push("find member");
        let node_id = NonZeroU32::new(u32::from_le_bytes(static_public[..4].try_into().ok()?))?;
        if self.1 {
            static_public[31] ^= 1;
        }
        Some(ReplayPeer {
            node_id,
            static_public,
        })
    }

    fn open_payload(&mut self, _: u32) -> Option<(Duration, ())> {
        self.0.push("open payload");
        Some((Duration::from_secs(100), ()))
    }

    fn authorize(&mut self, _: ReplayPeer, _: ()) -> Option<()> {
        self.0.push("verify certificate");
        Some(())
    }

    fn finish(&mut self, _: ()) -> Option<()> {
        self.0.push("encapsulate");
        Some(())
    }
}

fn enqueue(gate: &mut Admission<u32>, now_ms: u64, node: u8, sender_index: u32) {
    let source = Source::Udp(SocketAddr::from((Ipv4Addr::new(192, 0, node, 15), 5353)));
    let evidence = EndpointEvidence::default();
    let first = proceed(inspect(
        gate,
        now_ms,
        source,
        &evidence,
        &packet(sender_index, 0),
    ));
    assert_eq!(
        gate.try_enqueue(now_ms, first, u32::from(node), None),
        ConnectionAction::Allow
    );
}

#[test]
fn v25_stage_d_denial_leaves_timestamp_available_after_refill() {
    let wall = Duration::from_secs(100);
    let mut gate = gate();
    let mut replay = ResponderReplay::volatile(wall);
    let mut trace = HandshakeTrace::default();

    for node in 1..=16 {
        enqueue(&mut gate, 0, node, u32::from(node));
        let queued = gate.dequeue(0).expect("stage A");
        let at = AdmissionTime {
            monotonic_ms: 0,
            wall,
        };
        assert!(matches!(
            gate.respond(at, &mut replay, queued, None, &mut trace),
            Response::Reply(())
        ));
    }

    trace.0.clear();
    enqueue(&mut gate, 0, 17, 17);
    let queued = gate.dequeue(0).expect("stage A");
    let at = AdmissionTime {
        monotonic_ms: 0,
        wall,
    };
    assert!(matches!(
        gate.respond(at, &mut replay, queued, None, &mut trace),
        Response::Drop
    ));
    assert_eq!(
        trace.0,
        [
            "open static",
            "find member",
            "open payload",
            "verify certificate"
        ]
    );

    enqueue(&mut gate, 125, 17, 18);
    let queued = gate.dequeue(125).expect("stage A");
    let at = AdmissionTime {
        monotonic_ms: 125,
        wall,
    };
    assert!(matches!(
        gate.respond(at, &mut replay, queued, None, &mut trace),
        Response::Reply(())
    ));
}

#[test]
fn v25_node_bucket_runs_before_payload_and_certificate() {
    let wall = Duration::from_secs(100);
    let mut gate = gate();
    let mut replay = ResponderReplay::volatile(wall);
    let mut trace = HandshakeTrace::default();
    let at = AdmissionTime {
        monotonic_ms: 0,
        wall,
    };
    for index in 1..=3 {
        enqueue(&mut gate, 0, 1, index);
        let queued = gate.dequeue(0).expect("stage A");
        trace.0.clear();
        let _ = gate.respond(at, &mut replay, queued, None, &mut trace);
    }
    assert_eq!(trace.0, ["open static", "find member"]);
}

#[test]
fn dedup_cache_pressure_preserves_the_oldest_live_key_for_ten_seconds() {
    let mut gate = gate::<()>();
    let source = Source::Tcp("192.0.2.9:1234".parse().unwrap());
    let evidence = EndpointEvidence::default();
    let frame = |sender: u32| {
        let mut frame = vec![0; 1530 + 48];
        frame[0] = 1;
        frame[2] = 1;
        frame[4..8].copy_from_slice(&sender.to_le_bytes());
        frame[12..14].copy_from_slice(&1530_u16.to_le_bytes());
        let tag = key().mac1(&frame[..1546]);
        frame[1546..1562].copy_from_slice(&tag);
        frame
    };
    for sender in 1..=384 {
        assert!(matches!(
            inspect(&mut gate, 0, source, &evidence, &frame(sender)),
            Disposition::Proceed(_)
        ));
    }
    assert!(matches!(
        inspect(&mut gate, 1, source, &evidence, &frame(385)),
        Disposition::Drop
    ));
    assert!(matches!(
        inspect(&mut gate, 9999, source, &evidence, &frame(1)),
        Disposition::Drop
    ));
    assert!(matches!(
        inspect(&mut gate, 10000, source, &evidence, &frame(1)),
        Disposition::Proceed(_)
    ));
}

#[test]
fn a_burst_of_51_valid_first_fragments_requires_cookies_through_the_hold_down() {
    let mut gate = gate::<()>();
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
    let mut gate = gate::<()>();
    let addr = "192.0.2.15:5353".parse().unwrap();
    let source = Source::Udp(addr);
    let evidence = EndpointEvidence {
        sessions: &[(addr, 7)],
        registered: &[],
        ..EndpointEvidence::default()
    };
    let get_cookie = |gate: &mut Admission<()>, now, index| {
        let first = packet(index, 0);
        let Disposition::Cookie(reply) = inspect(gate, now, source, &evidence, &first) else {
            panic!("expected a cookie for the known address");
        };
        key()
            .open_reply(now, index, first[976..992].try_into().unwrap(), &reply)
            .unwrap()
    };
    let old = get_cookie(&mut gate, 119_999, 1);
    gate.rotate_cookie_secret(120_000, SecretBytes::new([0x71; 32]));
    let retry = with_mac2(packet(2, 0), &old, 120_000);
    assert!(matches!(
        inspect(&mut gate, 120_000, source, &evidence, &retry),
        Disposition::Proceed(_)
    ));
    let next = get_cookie(&mut gate, 121_000, 3);
    let stale = with_mac2(packet(4, 0), &old, 120_000);
    gate.rotate_cookie_secret(240_000, SecretBytes::new([0x72; 32]));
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
    let mut gate = gate::<()>();
    let holding = load(&mut gate);
    let evidence = EndpointEvidence::default();
    let source = Source::Udp("192.0.2.10:12".parse().unwrap());
    drop(holding);
    gate.refresh_load(20);
    assert!(matches!(
        inspect(&mut gate, 10_019, source, &evidence, &packet(21, 0)),
        Disposition::Cookie(_)
    ));
    assert!(matches!(
        inspect(&mut gate, 10_020, source, &evidence, &packet(22, 0)),
        Disposition::Proceed(_)
    ));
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

#[test]
fn v25_bound_connection_requires_the_identified_static_key() {
    let wall = Duration::from_secs(100);
    let mut gate = gate();
    let mut replay = ResponderReplay::volatile(wall);
    let mut trace = HandshakeTrace::default();
    use mesh_native_core::admission::limits::{ConnectedTransport, InboundConnections};
    let mut connections =
        InboundConnections::new(AdmissionConfig::DESKTOP, ConnectedTransport::Tcp).unwrap();
    let address = "192.0.2.15:5353".parse().unwrap();
    let mut connection = ConnectionState::open(
        connections
            .try_acquire(address, &EndpointEvidence::default())
            .unwrap(),
    );
    let at = AdmissionTime {
        monotonic_ms: 0,
        wall,
    };
    let source = Source::Tcp(address);
    let evidence = EndpointEvidence::default();
    for index in 1..=4 {
        let first = proceed(inspect(&mut gate, 0, source, &evidence, &tcp_packet(index)));
        assert_eq!(
            gate.try_enqueue(0, first, 1, Some(&mut connection)),
            ConnectionAction::Allow
        );
        let queued = gate.dequeue(0).expect("stage A");
        trace.1 = index > 1;
        trace.0.clear();
        let outcome = gate.respond(at, &mut replay, queued, Some(&mut connection), &mut trace);
        match index {
            1 => {
                let Response::ConnectedReply {
                    reply: (),
                    confirmation,
                } = outcome
                else {
                    panic!("expected message 2 with a pending connection binding");
                };
                assert!(!connection.is_authenticated());
                assert!(connection.confirm(&confirmation, 0));
            }
            4 => assert!(matches!(outcome, Response::Close)),
            _ => assert!(matches!(outcome, Response::Drop)),
        }
        if index > 1 {
            assert_eq!(trace.0, ["open static", "find member"]);
        }
    }
}

#[test]
fn queued_message_cannot_bind_a_replacement_connection_at_the_same_address() {
    use mesh_native_core::admission::limits::{ConnectedTransport, InboundConnections};
    let mut connections =
        InboundConnections::new(AdmissionConfig::DESKTOP, ConnectedTransport::Tcp).unwrap();
    let evidence = EndpointEvidence::default();
    let addr = "192.0.2.15:5353".parse().unwrap();
    let mut original = ConnectionState::open(connections.try_acquire(addr, &evidence).unwrap());
    let mut gate = gate();
    let first = proceed(inspect(
        &mut gate,
        0,
        Source::Tcp(addr),
        &evidence,
        &tcp_packet(1),
    ));
    assert_eq!(
        gate.try_enqueue(0, first, 1, Some(&mut original)),
        ConnectionAction::Allow
    );
    drop(original);
    let queued = gate.dequeue(1).unwrap();
    let mut replacement = ConnectionState::open(connections.try_acquire(addr, &evidence).unwrap());
    let wall = Duration::from_secs(100);
    let mut replay = ResponderReplay::volatile(wall);
    let mut trace = HandshakeTrace::default();
    let at = AdmissionTime {
        monotonic_ms: 1,
        wall,
    };
    assert!(matches!(
        gate.respond(at, &mut replay, queued, Some(&mut replacement), &mut trace),
        Response::Drop
    ));
    assert!(trace.0.is_empty());
    assert!(!replacement.is_authenticated());
}

#[test]
fn known_cookie_and_verified_peer_have_separate_dedup_reservations() {
    let mut gate = gate::<()>();
    let unknown = EndpointEvidence::default();
    let tcp = Source::Tcp("192.0.2.9:1234".parse().unwrap());
    for sender in 1..=384 {
        assert!(matches!(
            inspect(&mut gate, 0, tcp, &unknown, &tcp_packet(sender)),
            Disposition::Proceed(_)
        ));
    }
    assert!(matches!(
        inspect(&mut gate, 0, tcp, &unknown, &tcp_packet(385)),
        Disposition::Drop
    ));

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
        .open_reply(0, INDEX, first[976..992].try_into().unwrap(), &reply)
        .unwrap();

    let mut replies = 1;
    for second in 0..7_u8 {
        for host in 1..=10_u8 {
            let addr = SocketAddr::from((Ipv4Addr::new(198, 51, 100, host), 5000));
            let claimed = Source::Udp(addr);
            let claimed_known = EndpointEvidence {
                sessions: &[(addr, 8)],
                registered: &[],
                ..EndpointEvidence::default()
            };
            let id = INDEX + 10 + u32::from(second) * 10 + u32::from(host);
            let now_ms = u64::from(second) * 1000;
            let result = inspect(&mut gate, now_ms, claimed, &claimed_known, &packet(id, 0));
            replies += usize::from(matches!(result, Disposition::Cookie(_)));
        }
    }
    assert_eq!(replies, 64);

    let retry = with_mac2(packet(INDEX + 1, 0), &cookie, 6000);
    let mut pool = ReassemblyPool::new(FragmentPlatform::Ios);
    let parsed = Fragment::parse(&retry, source.carrier(1200)).unwrap();
    let mut slot = None;
    let first = parsed
        .authenticate(|fragment| {
            slot = Some(proceed(
                gate.inspect_first(6000, source, &evidence, fragment, salt),
            ));
            slot.as_ref().unwrap().mac2_verified()
        })
        .expect("known peer retry");
    assert!(matches!(
        pool.receive(source, first, 6000, |_, _, _| slot, |_, _| false),
        Receive::Pending
    ));
    let wire = with_mac2(packet(INDEX + 1, 1), &cookie, 6000);
    let tail = Fragment::parse(&wire, source.carrier(1200)).unwrap();
    let Receive::Complete(message) = gate.receive_tail(&mut pool, 6000, source, tail) else {
        panic!("known peer lost its reserved admission");
    };
    assert_eq!(
        gate.try_enqueue(6000, message.context, (), None),
        ConnectionAction::Allow
    );
    assert!(gate.dequeue(6000).is_some());
}

#[test]
fn a_rate_limited_cookie_request_is_still_deduplicated_in_shared_capacity() {
    let mut gate = gate::<()>();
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
    let mut gate = gate::<()>();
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
