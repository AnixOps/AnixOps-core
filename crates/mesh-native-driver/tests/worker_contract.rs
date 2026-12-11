//! Driver-to-core contracts for scheduled responder work.
use mesh_native_core::admission::limits::{ConnectedTransport, InboundConnections};
use mesh_native_core::admission::replay::{ReplayPeer, ResponderReplay};
use mesh_native_core::admission::{
    AdmissionConfig, AdmissionTime, AdmittedSlot, ConnectionAction, ConnectionState, CookieSecrets,
    Disposition, HandshakeMac, Known, Source,
};
use mesh_native_core::{fragment::Fragment, SecretBytes};
use mesh_native_driver::{Driver, ResponderHandshake, Response};
use std::{
    net::{Ipv4Addr, SocketAddr},
    num::NonZeroU32,
    time::Duration,
};

fn key() -> HandshakeMac {
    HandshakeMac::new(
        &std::array::from_fn(|i| i as u8),
        &std::array::from_fn(|i| 32 + i as u8),
    )
}

fn salt() -> [u8; 16] {
    std::array::from_fn(|i| 96 + i as u8)
}

fn gate<Message>() -> Driver<Message> {
    let secret = SecretBytes::new(std::array::from_fn(|i| 64 + i as u8));
    Driver::new(
        AdmissionConfig::IOS,
        vec![key()],
        CookieSecrets::new(0, secret),
    )
}

fn first_packet<const N: usize>(index: u32, fragments: u8, total: u16) -> [u8; N] {
    let mut wire = [0; N];
    wire[..4].copy_from_slice(&[1, 0, fragments, 0]);
    wire[4..8].copy_from_slice(&index.to_le_bytes());
    wire[12..14].copy_from_slice(&total.to_le_bytes());
    let boundary = N - 32;
    let mac1 = key().mac1(&wire[..boundary]);
    wire[boundary..boundary + 16].copy_from_slice(&mac1);
    wire
}

fn udp_first(index: u32) -> [u8; 1008] {
    first_packet(index, 2, 1530)
}

fn tcp_packet(index: u32) -> [u8; 2120] {
    first_packet(index, 1, 2072)
}

fn inspect<Message>(
    gate: &mut Driver<Message>,
    now_ms: u64,
    source: Source,
    wire: &[u8],
) -> Disposition {
    let parsed = Fragment::parse(wire, source.carrier(1200)).expect("valid test fragment");
    let ingress = source.ingress_key(now_ms, None).expect("datagram source");
    gate.admission_mut()
        .inspect_first(now_ms, &ingress, &unknown, &parsed, salt)
}

fn proceed(disposition: Disposition) -> AdmittedSlot {
    let Disposition::Proceed(first) = disposition else {
        panic!("expected fragment admission");
    };
    first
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

fn enqueue(gate: &mut Driver<u32>, now_ms: u64, node: u8, sender_index: u32) {
    let source = Source::Udp(SocketAddr::from((Ipv4Addr::new(192, 0, node, 15), 5353)));
    let first = proceed(inspect(gate, now_ms, source, &udp_first(sender_index)));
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

fn tcp_connections() -> InboundConnections {
    InboundConnections::new(AdmissionConfig::DESKTOP, ConnectedTransport::Tcp).unwrap()
}

fn tcp_slot(
    gate: &mut Driver<u32>,
    now_ms: u64,
    address: SocketAddr,
    index: u32,
    connection: &ConnectionState,
) -> AdmittedSlot {
    use mesh_native_core::fragment::{Platform, ReassemblyPool, Receive};

    let source = Source::Tcp(address);
    let wire = tcp_packet(index);
    let parsed = Fragment::parse(&wire, source.carrier(1200)).expect("valid TCP fragment");
    let ingress = source
        .ingress_key(now_ms, Some(connection))
        .expect("live connection");
    let context = proceed(
        gate.admission_mut()
            .inspect_first(now_ms, &ingress, &unknown, &parsed, salt),
    );
    let fragment = parsed
        .authenticate(|f| key().verifies_mac1(f.mac1_input(), f.mac1()))
        .unwrap();
    let mut pool = ReassemblyPool::new(Platform::Ios);
    let Receive::Complete(message) = pool.receive(
        ingress,
        fragment,
        now_ms,
        |_, _, _| Some(context),
        |_, _| false,
    ) else {
        panic!("expected complete TCP message 1");
    };
    message.context
}

#[test]
fn v25_bound_connection_requires_the_identified_static_key() {
    let wall = Duration::from_secs(100);
    let mut gate = gate();
    let mut replay = ResponderReplay::volatile(wall);
    let mut trace = HandshakeTrace::default();
    let mut connections = tcp_connections();
    let address = "192.0.2.15:5353".parse().unwrap();
    let mut connection = ConnectionState::open(connections.try_acquire(address, &unknown).unwrap());
    let at = AdmissionTime {
        monotonic_ms: 0,
        wall,
    };
    for index in 1..=4 {
        let first = tcp_slot(&mut gate, 0, address, index, &connection);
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
    let mut connections = tcp_connections();
    let addr = "192.0.2.15:5353".parse().unwrap();
    let mut original = ConnectionState::open(connections.try_acquire(addr, &unknown).unwrap());
    let mut gate = gate();
    let first = tcp_slot(&mut gate, 0, addr, 1, &original);
    assert_eq!(
        gate.try_enqueue(0, first, 1, Some(&mut original)),
        ConnectionAction::Allow
    );
    drop(original);
    let queued = gate.dequeue(1).unwrap();
    let mut replacement = ConnectionState::open(connections.try_acquire(addr, &unknown).unwrap());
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

fn unknown(_: Source) -> Known {
    Known::Unknown
}

#[test]
fn message_from_a_closed_connection_cannot_spend_the_replacement_connections_quota() {
    let mut connections = tcp_connections();
    let address = "192.0.2.15:5353".parse().unwrap();
    let mut gate = gate();
    let original = ConnectionState::open(connections.try_acquire(address, &unknown).unwrap());
    let old = tcp_slot(&mut gate, 0, address, 1, &original);
    drop(original);
    let mut replacement =
        ConnectionState::open(connections.try_acquire(address, &unknown).unwrap());
    assert_eq!(
        gate.try_enqueue(0, old, 1, Some(&mut replacement)),
        ConnectionAction::Drop
    );
    assert!(gate.dequeue(0).is_none());
    for index in 2..=4 {
        let fresh = tcp_slot(&mut gate, 0, address, index, &replacement);
        assert_eq!(
            gate.try_enqueue(0, fresh, 1, Some(&mut replacement)),
            ConnectionAction::Allow
        );
    }
}

#[test]
fn full_queue_challenges_and_dequeue_starts_the_cookie_cooldown() {
    let mut gate = gate();
    let probe = Source::Udp("198.51.100.9:5353".parse().unwrap());
    let mut connections = tcp_connections();
    let addresses =
        [1, 2, 3, 4].map(|host| SocketAddr::from((Ipv4Addr::new(203, 0, 113, host), 5353)));
    let mut active = addresses
        .map(|address| ConnectionState::open(connections.try_acquire(address, &unknown).unwrap()));
    for (index, (address, connection)) in addresses.into_iter().zip(&mut active).enumerate() {
        if index == 3 {
            drop(proceed(inspect(&mut gate, 0, probe, &udp_first(90))));
        }
        let slot = tcp_slot(&mut gate, 0, address, index as u32 + 1, connection);
        assert_eq!(
            gate.try_enqueue(0, slot, index as u32, Some(connection)),
            ConnectionAction::Allow
        );
    }

    let request = udp_first(91);
    let Disposition::Cookie(reply) = inspect(&mut gate, 100, probe, &request) else {
        panic!("queue pressure must challenge an unknown UDP source");
    };
    let cookie = key()
        .open_reply(100, 91, request[976..992].try_into().unwrap(), &reply)
        .expect("challenge authenticates the triggering fragment");

    let fifth = "203.0.113.5:5353".parse().unwrap();
    let mut connection = ConnectionState::open(connections.try_acquire(fifth, &unknown).unwrap());
    let slot = tcp_slot(&mut gate, 100, fifth, 5, &connection);
    assert_eq!(
        gate.try_enqueue_with(100, slot, Some(&mut connection), || {
            panic!("full queue constructed worker payload")
        }),
        ConnectionAction::Drop
    );

    assert!(gate.dequeue(200).is_some());
    let mut retry = udp_first(92);
    let mac2 = cookie.mac2(201, &retry[..992]).expect("unexpired cookie");
    retry[992..].copy_from_slice(&mac2);
    let verified = proceed(inspect(&mut gate, 201, probe, &retry));
    assert!(verified.mac2_verified());
    drop(verified);
    assert!(matches!(
        inspect(&mut gate, 10_199, probe, &udp_first(93)),
        Disposition::Cookie(_)
    ));
    assert!(matches!(
        inspect(&mut gate, 10_200, probe, &udp_first(94)),
        Disposition::Proceed(_)
    ));

    let slot = tcp_slot(&mut gate, 10_200, fifth, 6, &connection);
    assert_eq!(
        gate.try_enqueue_with(10_200, slot, Some(&mut connection), || 6),
        ConnectionAction::Allow
    );
}

#[test]
fn reassembled_message_runs_through_the_driver_and_is_replay_protected() {
    use mesh_native_core::fragment::{Platform, ReassemblyPool, Receive};
    let mut driver = gate();
    let mut pool = ReassemblyPool::new(Platform::Ios);
    let source = Source::Udp("192.0.2.6:5353".parse().unwrap());
    let wall = Duration::from_secs(100);
    let mut replay = ResponderReplay::volatile(wall);
    let mut handshake = HandshakeTrace::default();

    for index in 1..=2 {
        let now = u64::from(index);
        let ingress = source.ingress_key(now, None).unwrap();
        let wire = udp_first(index);
        let fragment = Fragment::parse(&wire, source.carrier(1200)).unwrap();
        let mut slot = None;
        let first = fragment
            .authenticate(|f| {
                slot = match driver
                    .admission_mut()
                    .inspect_first(now, &ingress, &unknown, f, salt)
                {
                    Disposition::Proceed(context) => Some(context),
                    _ => None,
                };
                slot.is_some()
            })
            .unwrap();
        assert!(matches!(
            pool.receive(ingress.clone(), first, now, |_, _, _| slot, |_, _| false),
            Receive::Pending
        ));

        let mut wire = first_packet::<618>(index, 2, 1530);
        wire[1] = 1;
        wire[14..16].copy_from_slice(&960_u16.to_le_bytes());
        let mac1 = key().mac1(&wire[..586]);
        wire[586..602].copy_from_slice(&mac1);
        let tail = Fragment::parse(&wire, source.carrier(1200)).unwrap();
        let Receive::Complete(message) = driver
            .admission_mut()
            .receive_tail(&mut pool, now, &ingress, tail)
        else {
            panic!("both fragments cover the complete authenticated message");
        };
        assert_eq!(message.data.len(), 1530);
        assert_eq!(
            driver.try_enqueue(now, message.context, 6, None),
            ConnectionAction::Allow
        );
        let work = driver.dequeue(now).unwrap();
        handshake.0.clear();
        let at = AdmissionTime {
            monotonic_ms: now,
            wall,
        };
        let response = driver.respond(at, &mut replay, work, None, &mut handshake);
        if index == 1 {
            assert!(matches!(response, Response::Reply(())));
        } else {
            assert!(matches!(response, Response::Drop));
            assert_eq!(handshake.0, ["open static", "find member", "open payload"]);
        }
    }
}
