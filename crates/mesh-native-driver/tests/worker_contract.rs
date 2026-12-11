//! Driver-to-core contracts for scheduled responder work.
#[path = "../../mesh-native-core/tests/support/index_entropy.rs"]
mod index_entropy;
use index_entropy::fixed_index;

use mesh_native_core::admission::limits::{ConnectedTransport, InboundConnections};
use mesh_native_core::admission::replay::{ReplayPeer, ResponderReplay};
use mesh_native_core::admission::{
    AdmissionConfig, AdmissionTime, AdmittedSlot, ConnectionAction, ConnectionState, CookieSecrets,
    Disposition, FirstReceive, HandshakeMac, Known, Source,
};
use mesh_native_core::asymmetric::X25519Secret;
use mesh_native_core::data::{DataPayload, Padding};
use mesh_native_core::handshake::{self, Initiation, Initiator, Timestamp};
use mesh_native_core::session::{
    Carrier, IndexReservation, IndexTable, PeerSessions, ReceiveDrop, Session,
};
use mesh_native_core::{fragment::Fragment, MonoMs, SecretBytes, WallTime};
use mesh_native_driver::{Driver, ResponderHandshake, Response};
use std::{
    cell::RefCell,
    net::{Ipv4Addr, SocketAddr},
    num::NonZeroU32,
    time::Duration,
};

const NETWORK: [u8; 16] = [21; 16];
const WALL: WallTime = WallTime(Duration::from_secs(100));

fn static_key(node: u8) -> X25519Secret {
    X25519Secret::from_bytes(&SecretBytes::from_ref(&[node; 32]))
}

fn key() -> HandshakeMac {
    HandshakeMac::new(&NETWORK, &static_key(90).public_key())
}

fn salt(out: &mut [u8]) {
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = 96 + i as u8;
    }
}

fn gate<Message>() -> Driver<Message> {
    Driver::new(
        AdmissionConfig::IOS,
        vec![key()],
        CookieSecrets::new(MonoMs(0), &mut |out| {
            for (i, byte) in out.iter_mut().enumerate() {
                *byte = 64 + i as u8;
            }
        }),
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
    let ingress = source
        .ingress_key(MonoMs(now_ms), None)
        .expect("datagram source");
    gate.admission_mut()
        .inspect_first(MonoMs(now_ms), &ingress, &unknown, &parsed, &mut salt)
}

fn proceed(disposition: Disposition) -> AdmittedSlot {
    let Disposition::Proceed(first) = disposition else {
        panic!("expected fragment admission");
    };
    first
}

struct HandshakeTrace {
    log: RefCell<Vec<&'static str>>,
    mismatch: bool,
    node: u8,
    local: X25519Secret,
    indices: IndexTable,
}

impl HandshakeTrace {
    fn new() -> Self {
        Self {
            log: RefCell::default(),
            mismatch: false,
            node: 1,
            local: static_key(90),
            indices: IndexTable::default(),
        }
    }
}

impl ResponderHandshake<Vec<u8>> for HandshakeTrace {
    type Authorized = (IndexReservation, u32);

    fn local_key(&self, local_key: usize) -> Option<(&[u8; 16], &X25519Secret)> {
        assert_eq!(local_key, 0);
        self.log.borrow_mut().push("open static");
        Some((&NETWORK, &self.local))
    }

    fn message<'a>(&self, message: &'a Vec<u8>) -> &'a [u8] {
        message
    }

    fn identify(&self, mut static_public: [u8; 32]) -> Option<ReplayPeer> {
        self.log.borrow_mut().push("find member");
        assert_eq!(static_public, static_key(self.node).public_key());
        if self.mismatch {
            static_public[31] ^= 1;
        }
        Some(ReplayPeer {
            node_id: NonZeroU32::new(u32::from(self.node))?,
            static_public,
        })
    }

    fn authorize(&mut self, _: ReplayPeer, payload: Initiation<'_>) -> Option<Self::Authorized> {
        self.log.borrow_mut().push("verify certificate");
        assert_eq!(payload.timestamp.seconds, 100);
        assert!(payload.certificate.iter().all(|byte| *byte == self.node));
        Some((
            self.indices
                .reserve(u32::from(self.node), &mut fixed_index(101))?,
            payload.sender_index,
        ))
    }

    fn response<'a>(
        &mut self,
        authorized: &'a Self::Authorized,
    ) -> Option<(&'a IndexReservation, handshake::Response<'a>)> {
        self.log.borrow_mut().push("encapsulate");
        Some((
            &authorized.0,
            handshake::Response {
                sender_index: 101,
                receiver_index: authorized.1,
                graph_version: 1,
                certificate: &[90; 746],
            },
        ))
    }

    fn entropy(&mut self, output: &mut [u8]) {
        output.fill(91);
    }
}

fn initiation<'a>(
    key: &'a X25519Secret,
    node: u8,
    index: u32,
    certificate: &[u8],
) -> (Vec<u8>, Initiator<'a>) {
    let index = IndexTable::default()
        .reserve(90, &mut fixed_index(index))
        .unwrap();
    Initiator::start(
        &NETWORK,
        key,
        &static_key(90).public_key(),
        &index,
        &mut |out| out.fill(node + index.index().get() as u8),
        Initiation {
            sender_index: index.index().get(),
            timestamp: Timestamp {
                seconds: 100,
                nanoseconds: 0,
            },
            graph_version: 1,
            certificate,
        },
    )
    .unwrap()
}

fn enqueue(gate: &mut Driver<Vec<u8>>, now_ms: u64, node: u8, sender_index: u32) {
    let source = Source::Udp(SocketAddr::from((Ipv4Addr::new(192, 0, node, 15), 5353)));
    let first = proceed(inspect(gate, now_ms, source, &udp_first(sender_index)));
    assert_eq!(
        gate.try_enqueue(
            MonoMs(now_ms),
            first,
            initiation(&static_key(node), node, sender_index, &[node; 204]).0,
            None
        ),
        ConnectionAction::Allow
    );
}

#[test]
fn v25_stage_d_denial_leaves_timestamp_available_after_refill() {
    let wall = WALL;
    let mut gate = gate();
    let mut replay = ResponderReplay::volatile(wall);
    let mut trace = HandshakeTrace::new();

    for node in 1..=16 {
        trace.node = node;
        enqueue(&mut gate, 0, node, u32::from(node));
        let queued = gate.dequeue(MonoMs(0)).expect("stage A");
        let at = AdmissionTime {
            monotonic_ms: MonoMs(0),
            wall,
        };
        assert!(matches!(
            gate.respond(at, &mut replay, queued, None, &mut trace),
            Response::Reply { .. }
        ));
    }

    trace.log.borrow_mut().clear();
    trace.node = 17;
    enqueue(&mut gate, 0, 17, 17);
    let queued = gate.dequeue(MonoMs(0)).expect("stage A");
    let at = AdmissionTime {
        monotonic_ms: MonoMs(0),
        wall,
    };
    assert!(matches!(
        gate.respond(at, &mut replay, queued, None, &mut trace),
        Response::Drop
    ));
    assert_eq!(
        *trace.log.borrow(),
        ["open static", "find member", "verify certificate"]
    );

    enqueue(&mut gate, 125, 17, 18);
    let queued = gate.dequeue(MonoMs(125)).expect("stage A");
    let at = AdmissionTime {
        monotonic_ms: MonoMs(125),
        wall,
    };
    assert!(matches!(
        gate.respond(at, &mut replay, queued, None, &mut trace),
        Response::Reply { .. }
    ));
}

#[test]
fn v25_node_bucket_runs_before_payload_and_certificate() {
    let wall = WALL;
    let mut gate = gate();
    let mut replay = ResponderReplay::volatile(wall);
    let mut trace = HandshakeTrace::new();
    let at = AdmissionTime {
        monotonic_ms: MonoMs(0),
        wall,
    };
    for index in 1..=3 {
        enqueue(&mut gate, 0, 1, index);
        let queued = gate.dequeue(MonoMs(0)).expect("stage A");
        trace.log.borrow_mut().clear();
        let _ = gate.respond(at, &mut replay, queued, None, &mut trace);
    }
    assert_eq!(*trace.log.borrow(), ["open static", "find member"]);
}

fn tcp_connections() -> InboundConnections {
    InboundConnections::new(AdmissionConfig::DESKTOP, ConnectedTransport::Tcp).unwrap()
}

fn tcp_slot<Message>(
    gate: &mut Driver<Message>,
    now_ms: u64,
    address: SocketAddr,
    index: u32,
    connection: &ConnectionState,
) -> AdmittedSlot {
    use mesh_native_core::fragment::{ReassemblyPool, Receive};

    let source = Source::Tcp(address);
    let wire = tcp_packet(index);
    let parsed = Fragment::parse(&wire, source.carrier(1200)).expect("valid TCP fragment");
    let ingress = source
        .ingress_key(MonoMs(now_ms), Some(connection))
        .expect("live connection");
    let mut pool = ReassemblyPool::new(AdmissionConfig::IOS);
    let FirstReceive::Reassembly(Receive::Complete(message)) = gate.admission_mut().receive_first(
        &mut pool,
        MonoMs(now_ms),
        &ingress,
        &unknown,
        parsed,
        &mut salt,
    ) else {
        panic!("expected complete TCP message 1");
    };
    message.context
}

#[test]
fn v25_bound_connection_requires_the_identified_static_key() {
    let wall = WALL;
    let mut gate = gate();
    let mut replay = ResponderReplay::volatile(wall);
    let mut trace = HandshakeTrace::new();
    let mut connections = tcp_connections();
    let address = "192.0.2.15:5353".parse().unwrap();
    let mut connection = ConnectionState::open(connections.try_acquire(address, &unknown).unwrap());
    let at = AdmissionTime {
        monotonic_ms: MonoMs(0),
        wall,
    };
    let initiator_key = static_key(1);
    for index in 1..=4 {
        let first = tcp_slot(&mut gate, 0, address, index, &connection);
        let (message, mut initiator) = initiation(&initiator_key, 1, index, &[1; 746]);
        assert_eq!(
            gate.try_enqueue(MonoMs(0), first, message, Some(&mut connection)),
            ConnectionAction::Allow
        );
        let queued = gate.dequeue(MonoMs(0)).expect("stage A");
        trace.mismatch = index > 1;
        trace.log.borrow_mut().clear();
        let outcome = gate.respond(at, &mut replay, queued, Some(&mut connection), &mut trace);
        match index {
            1 => {
                let Response::ConnectedReply {
                    mut reply,
                    authorized,
                } = outcome
                else {
                    panic!("expected message 2 with a pending connection binding");
                };
                assert!(!connection.is_authenticated());
                let mut sender = initiator
                    .finish(101, index, &reply.message)
                    .unwrap()
                    .into_data_session();
                let packet = sender
                    .send(DataPayload::Keepalive, Padding::None, 1200)
                    .unwrap();
                assert!(reply.session.receive(&packet, 1200).is_none());

                let session =
                    Session::new(authorized.0, Carrier::Tcp, MonoMs(0), reply.session).unwrap();
                let mut sessions = PeerSessions::default();
                assert!(sessions.install_responder(MonoMs(0), session));
                let mut unrelated = ConnectionState::default();
                assert!(matches!(
                    sessions.receive(MonoMs(0), &packet, 1200, Some(&mut unrelated)),
                    Err(ReceiveDrop::ConfirmationRejected)
                ));
                assert!(sessions
                    .receive(MonoMs(0), &packet, 1200, Some(&mut connection))
                    .is_ok());
                assert!(connection.is_authenticated());
            }
            4 => assert!(matches!(outcome, Response::Close)),
            _ => assert!(matches!(outcome, Response::Drop)),
        }
        if index > 1 {
            assert_eq!(*trace.log.borrow(), ["open static", "find member"]);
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
        gate.try_enqueue(
            MonoMs(0),
            first,
            initiation(&static_key(1), 1, 1, &[1; 746]).0,
            Some(&mut original)
        ),
        ConnectionAction::Allow
    );
    drop(original);
    let queued = gate.dequeue(MonoMs(1)).unwrap();
    let mut replacement = ConnectionState::open(connections.try_acquire(addr, &unknown).unwrap());
    let wall = WALL;
    let mut replay = ResponderReplay::volatile(wall);
    let mut trace = HandshakeTrace::new();
    let at = AdmissionTime {
        monotonic_ms: MonoMs(1),
        wall,
    };
    assert!(matches!(
        gate.respond(at, &mut replay, queued, Some(&mut replacement), &mut trace),
        Response::Drop
    ));
    assert!(trace.log.borrow().is_empty());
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
        gate.try_enqueue(MonoMs(0), old, 1, Some(&mut replacement)),
        ConnectionAction::Drop
    );
    assert!(gate.dequeue(MonoMs(0)).is_none());
    for index in 2..=4 {
        let fresh = tcp_slot(&mut gate, 0, address, index, &replacement);
        assert_eq!(
            gate.try_enqueue(MonoMs(0), fresh, 1, Some(&mut replacement)),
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
            gate.try_enqueue(MonoMs(0), slot, index as u32, Some(connection)),
            ConnectionAction::Allow
        );
    }

    let request = udp_first(91);
    let Disposition::Cookie(reply) = inspect(&mut gate, 100, probe, &request) else {
        panic!("queue pressure must challenge an unknown UDP source");
    };
    let cookie = key()
        .open_reply(
            MonoMs(100),
            91,
            request[976..992].try_into().unwrap(),
            &reply,
        )
        .expect("challenge authenticates the triggering fragment");

    let fifth = "203.0.113.5:5353".parse().unwrap();
    let mut connection = ConnectionState::open(connections.try_acquire(fifth, &unknown).unwrap());
    let slot = tcp_slot(&mut gate, 100, fifth, 5, &connection);
    assert_eq!(
        gate.try_enqueue_with(MonoMs(100), slot, Some(&mut connection), || {
            panic!("full queue constructed worker payload")
        }),
        ConnectionAction::Drop
    );

    assert!(gate.dequeue(MonoMs(200)).is_some());
    let mut retry = udp_first(92);
    let mac2 = cookie
        .mac2(MonoMs(201), &retry[..992])
        .expect("unexpired cookie");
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
        gate.try_enqueue_with(MonoMs(10_200), slot, Some(&mut connection), || 6),
        ConnectionAction::Allow
    );
}

#[test]
fn ios_completes_two_concurrent_udp_handshakes_without_cookies() {
    use mesh_native_core::fragment::{Fragments, MessageKind, ReassemblyPool, Receive};

    const MTU: usize = 1200;
    let at = AdmissionTime {
        monotonic_ms: MonoMs(0),
        wall: WALL,
    };
    let now = at.monotonic_ms;
    let mut driver = gate();
    let mut pool = ReassemblyPool::new(AdmissionConfig::IOS);
    let mut replay = ResponderReplay::volatile(at.wall);
    let mut handshake = HandshakeTrace::new();
    let mut admitted = Vec::new();
    let keys = [1, 2, 3].map(static_key);
    let mac = key();

    for (node, initiator_key) in (1..=3).zip(&keys) {
        let index = u32::from(node);
        let source = Source::Udp(SocketAddr::from((Ipv4Addr::new(192, 0, node, 15), 5353)));
        let carrier = source.carrier(MTU);
        let ingress = source.ingress_key(now, None).unwrap();
        let (body, initiator) = initiation(initiator_key, node, index, &[node; 204]);
        let mut fragments = Fragments::new(MessageKind::Init, index, 0, &body, carrier).unwrap();
        let [first, tail] = std::array::from_fn(|_| {
            fragments
                .next()
                .unwrap()
                .write(&mut [0; MTU], |bytes| mac.mac1(bytes), |_| [0; 16])
                .unwrap()
                .to_vec()
        });
        assert!(fragments.next().is_none());
        let fragment = Fragment::parse(&first, carrier).unwrap();
        let mac1 = *fragment.mac1();
        let outcome = driver
            .admission_mut()
            .receive_first(&mut pool, now, &ingress, &unknown, fragment, &mut salt);
        if node <= 2 {
            assert!(matches!(
                outcome,
                FirstReceive::Reassembly(Receive::Pending)
            ));
            assert_eq!(pool.active().count(), usize::from(node));
            admitted.push((node, ingress, carrier, tail, initiator));
        } else {
            let FirstReceive::Cookie(reply) = outcome else {
                panic!("new UDP initiations must be challenged with two unverified slots in use");
            };
            assert!(mac.open_reply(now, index, &mac1, &reply).is_some());
            assert_eq!(pool.active().count(), 2);
        }
    }

    for (node, ingress, carrier, tail, mut initiator) in admitted {
        let tail = Fragment::parse(&tail, carrier).unwrap();
        let Receive::Complete(message) = driver
            .admission_mut()
            .receive_tail(&mut pool, now, &ingress, tail)
        else {
            panic!("an admitted UDP handshake must accept its original tail");
        };
        assert_eq!(
            driver.try_enqueue(now, message.context, message.data.to_vec(), None),
            ConnectionAction::Allow
        );
        let work = driver.dequeue(now).unwrap();
        handshake.node = node;
        let Response::Reply { reply, .. } =
            driver.respond(at, &mut replay, work, None, &mut handshake)
        else {
            panic!("a completed UDP initiation must produce a Noise response");
        };
        assert!(initiator
            .finish(101, u32::from(node), &reply.message)
            .is_ok());
    }
    assert_eq!(pool.active().count(), 0);
}

#[test]
fn reassembled_message_runs_through_the_driver_and_is_replay_protected() {
    use mesh_native_core::fragment::{ReassemblyPool, Receive};
    let mut driver = gate();
    let mut pool = ReassemblyPool::new(AdmissionConfig::IOS);
    let source = Source::Udp("192.0.2.6:5353".parse().unwrap());
    let wall = WALL;
    let mut replay = ResponderReplay::volatile(wall);
    let mut handshake = HandshakeTrace::new();
    handshake.node = 6;
    let initiator_key = static_key(6);

    for index in 1..=2 {
        let now = u64::from(index);
        let ingress = source.ingress_key(MonoMs(now), None).unwrap();
        let (body, mut initiator) = initiation(&initiator_key, 6, index, &[6; 204]);
        assert_eq!(body.len(), 1530);
        let mut wire = udp_first(index);
        wire[16..976].copy_from_slice(&body[..960]);
        let mac1 = key().mac1(&wire[..976]);
        wire[976..992].copy_from_slice(&mac1);
        let fragment = Fragment::parse(&wire, source.carrier(1200)).unwrap();
        assert!(matches!(
            driver.admission_mut().receive_first(
                &mut pool,
                MonoMs(now),
                &ingress,
                &unknown,
                fragment,
                &mut salt,
            ),
            FirstReceive::Reassembly(Receive::Pending)
        ));

        let mut wire = first_packet::<618>(index, 2, 1530);
        wire[1] = 1;
        wire[14..16].copy_from_slice(&960_u16.to_le_bytes());
        wire[16..586].copy_from_slice(&body[960..]);
        let mac1 = key().mac1(&wire[..586]);
        wire[586..602].copy_from_slice(&mac1);
        let tail = Fragment::parse(&wire, source.carrier(1200)).unwrap();
        let Receive::Complete(message) =
            driver
                .admission_mut()
                .receive_tail(&mut pool, MonoMs(now), &ingress, tail)
        else {
            panic!("both fragments cover the complete authenticated message");
        };
        assert_eq!(message.data.len(), 1530);
        assert_eq!(
            driver.try_enqueue(MonoMs(now), message.context, message.data.to_vec(), None),
            ConnectionAction::Allow
        );
        let work = driver.dequeue(MonoMs(now)).unwrap();
        handshake.log.borrow_mut().clear();
        let at = AdmissionTime {
            monotonic_ms: MonoMs(now),
            wall,
        };
        let response = driver.respond(at, &mut replay, work, None, &mut handshake);
        if index == 1 {
            let Response::Reply { reply, .. } = response else {
                panic!("authenticated message 1 must produce message 2");
            };
            assert!(initiator.finish(101, index, &reply.message).is_ok());
        } else {
            assert!(matches!(response, Response::Drop));
            assert_eq!(*handshake.log.borrow(), ["open static", "find member"]);
        }
    }
}
