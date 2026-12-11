#[path = "../../mesh-native-core/tests/support/index_entropy.rs"]
mod index_entropy;
use index_entropy::fixed_index;

use mesh_native_core::admission::limits::{ConnectedTransport, InboundConnections};
use mesh_native_core::admission::replay::{ReplayPeer, ResponderReplay};
use mesh_native_core::admission::{
    AdmissionConfig, AdmissionTime, ConnectionAction, ConnectionState, CookieSecrets, Disposition,
    FirstReceive, HandshakeMac, Known, Source, StageState,
};
use mesh_native_core::asymmetric::X25519Secret;
use mesh_native_core::data::{DataPayload, Padding};
use mesh_native_core::fragment::{Fragment, ReassemblyPool, Receive};
use mesh_native_core::handshake::{Initiation, Initiator, Response as NoiseResponse, Timestamp};
use mesh_native_core::session::{
    Carrier, IndexReservation, IndexTable, PeerSessions, ReceiveDrop, Session, Slot,
};
use mesh_native_core::{MonoMs, SecretBytes, WallTime};
use mesh_native_driver::executor::{Dispatch, WorkerPool};
use mesh_native_driver::{
    respond_with, Driver, ResponderHandshake, ResponderState, Response, Work,
};
use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

const WALL: WallTime = WallTime(Duration::from_secs(100));
const NETWORK: [u8; 16] = [1; 16];

fn static_key(byte: u8) -> X25519Secret {
    X25519Secret::from_bytes(&SecretBytes::from_ref(&[byte; 32]))
}

fn key() -> HandshakeMac {
    HandshakeMac::new(&NETWORK, &static_key(2).public_key())
}

fn driver<M>() -> Driver<M> {
    Driver::new(
        AdmissionConfig::IOS,
        vec![key()],
        CookieSecrets::new(MonoMs(0), &mut |out| out.fill(3)),
    )
}

fn udp(host: u8) -> Source {
    Source::Udp(([192, 0, 2, host], 1234).into())
}

fn packet(index: u32, tail: bool, body: &[u8]) -> Vec<u8> {
    let (offset, size) = if tail { (960_u16, 570) } else { (0_u16, 960) };
    let mut wire = vec![0; size + 48];
    wire[..4].copy_from_slice(&[1, u8::from(tail), 2, 0]);
    wire[4..8].copy_from_slice(&index.to_le_bytes());
    wire[12..14].copy_from_slice(&1530_u16.to_le_bytes());
    wire[14..16].copy_from_slice(&offset.to_le_bytes());
    let start = usize::from(offset);
    wire[16..16 + size].copy_from_slice(&body[start..start + size]);
    let tag = key().mac1(&wire[..size + 16]);
    wire[size + 16..size + 32].copy_from_slice(&tag);
    wire
}

fn enqueue<M>(
    driver: &mut Driver<M>,
    source: Source,
    index: u32,
    message: M,
    connection: Option<&mut ConnectionState>,
) {
    enqueue_body(driver, source, index, &[0; 1530], connection, |_| message);
}

fn enqueue_body<M>(
    driver: &mut Driver<M>,
    source: Source,
    index: u32,
    body: &[u8],
    connection: Option<&mut ConnectionState>,
    build: impl FnOnce(&[u8]) -> M,
) {
    let mut pool = ReassemblyPool::new(AdmissionConfig::IOS);
    let ingress = source
        .ingress_key(MonoMs(0), connection.as_deref())
        .unwrap();
    let wire = packet(index, false, body);
    let first = Fragment::parse(&wire, source.carrier(1200)).unwrap();
    assert!(matches!(
        driver.admission_mut().receive_first(
            &mut pool,
            MonoMs(0),
            &ingress,
            &|_| Known::Unknown,
            first,
            &mut |out| out.fill(7),
        ),
        FirstReceive::Reassembly(Receive::Pending)
    ));
    let wire = packet(index, true, body);
    let tail = Fragment::parse(&wire, source.carrier(1200)).unwrap();
    let Receive::Complete(completed) =
        driver
            .admission_mut()
            .receive_tail(&mut pool, MonoMs(0), &ingress, tail)
    else {
        panic!("tail rejected");
    };
    assert_eq!(
        driver.try_enqueue_with(MonoMs(0), completed.context, connection, || build(
            completed.data
        )),
        ConnectionAction::Allow,
    );
}

#[test]
fn worker_count_is_checked_before_starting_any_thread() {
    let mut driver = driver::<u32>();
    let mut created = 0;
    let limit = AdmissionConfig::IOS.work_queue_capacity();
    let too_many = NonZeroUsize::new(limit + 1).unwrap();
    let result = WorkerPool::new(&mut driver, too_many, || {
        created += 1;
        |_: Work<u32>| ()
    });
    assert!(matches!(result, Err(error) if error.kind() == std::io::ErrorKind::InvalidInput));
    assert_eq!(created, 0);
}

#[test]
fn a_driver_has_one_pool_and_can_reopen_after_shutdown() {
    let mut owner = driver::<u32>();
    let mut other = driver::<u32>();
    let factory = || |_: Work<u32>| ();
    let mut pool = WorkerPool::new(&mut owner, NonZeroUsize::MIN, factory).unwrap();
    let duplicate = WorkerPool::new(&mut owner, NonZeroUsize::MIN, factory);
    assert!(matches!(duplicate, Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists));
    enqueue(&mut other, udp(1), 1, 1, None);
    assert_eq!(
        pool.try_dispatch(&mut other, MonoMs(0)),
        Dispatch::WrongDriver
    );
    assert_eq!(*other.dequeue(MonoMs(0)).unwrap().message(), 1);
    drop(pool);
    assert!(WorkerPool::new(&mut owner, NonZeroUsize::MIN, factory).is_ok());
}

#[test]
fn busy_worker_leaves_the_full_fair_queue_and_its_cookie_policy_in_place() {
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let mut release_rx = Some(release_rx);
    let mut driver = driver();
    let mut pool = WorkerPool::new(&mut driver, NonZeroUsize::MIN, || {
        let release = release_rx.take().unwrap();
        let started = started_tx.clone();
        move |work: Work<u32>| {
            if *work.message() == 0 {
                started.send(()).unwrap();
                let _ = release.recv();
            }
            *work.message()
        }
    })
    .unwrap();
    let release = release_tx;
    enqueue(&mut driver, udp(1), 1, 0, None);
    assert_eq!(pool.try_dispatch(&mut driver, MonoMs(0)), Dispatch::Started);
    started_rx.recv().unwrap();
    for (id, host) in [(1, 2), (2, 2), (3, 3), (4, 4)] {
        enqueue(&mut driver, udp(host), id + 1, id, None);
    }
    assert_eq!(pool.try_dispatch(&mut driver, MonoMs(0)), Dispatch::Busy);
    assert!(pool.try_next().is_none());
    let wire = packet(8, false, &[0; 1530]);
    let source = udp(8);
    let ingress = source.ingress_key(MonoMs(0), None).unwrap();
    let first = Fragment::parse(&wire, source.carrier(1200)).unwrap();
    let result = driver.admission_mut().inspect_first(
        MonoMs(0),
        &ingress,
        &|_| Known::Unknown,
        &first,
        &mut |out| out.fill(7),
    );
    assert!(matches!(result, Disposition::Cookie(_)));
    release.send(()).unwrap();
    assert_eq!(pool.wait_next().unwrap().result, Ok(0));
    for expected in [1, 3, 4, 2] {
        assert_eq!(pool.try_dispatch(&mut driver, MonoMs(0)), Dispatch::Started);
        assert_eq!(pool.wait_next().unwrap().result, Ok(expected));
    }
    assert_eq!(pool.try_dispatch(&mut driver, MonoMs(0)), Dispatch::Empty);
}

#[cfg(panic = "unwind")]
#[test]
fn a_panicking_worker_retires_and_leaves_other_work_in_the_driver() {
    use mesh_native_driver::executor::WorkerFailure;

    let mut driver = driver();
    enqueue(&mut driver, udp(1), 1, 1, None);
    enqueue(&mut driver, udp(2), 2, 2, None);
    let mut pool = WorkerPool::new(&mut driver, NonZeroUsize::MIN, || {
        |_: Work<u32>| -> u32 { panic!("worker callback failed") }
    })
    .unwrap();
    assert_eq!(pool.try_dispatch(&mut driver, MonoMs(0)), Dispatch::Started);
    let completion = pool.wait_next().unwrap();
    assert_eq!(completion.source, udp(1));
    assert_eq!(completion.result, Err(WorkerFailure::Panicked));
    assert_eq!(pool.try_dispatch(&mut driver, MonoMs(0)), Dispatch::Stopped);
    assert_eq!(*driver.dequeue(MonoMs(0)).unwrap().message(), 2);
}

struct Network {
    driver: Driver<RoutedMessage>,
    replay: ResponderReplay,
    connections: [ConnectionState; 2],
}

struct RoutedState<'a> {
    network: &'a Mutex<Network>,
    connection: usize,
}

impl ResponderState for RoutedState<'_> {
    fn with_state<T>(
        &mut self,
        _source: Source,
        decision: impl FnOnce(StageState<'_>) -> T,
    ) -> Option<T> {
        let mut network = self.network.lock().ok()?;
        let Network {
            driver,
            replay,
            connections,
        } = &mut *network;
        Some(decision(StageState {
            at: AdmissionTime {
                monotonic_ms: MonoMs(0),
                wall: WALL,
            },
            admission: driver.admission_mut(),
            replay,
            connection: connections.get_mut(self.connection),
        }))
    }
}

struct RoutedMessage {
    route: usize,
    noise: Vec<u8>,
}

struct Handshake {
    network: Arc<Mutex<Network>>,
    secret: X25519Secret,
    local_indices: IndexTable,
}

impl ResponderHandshake<RoutedMessage> for Handshake {
    type Authorized = (IndexReservation, u32);

    fn message<'a>(&self, message: &'a RoutedMessage) -> &'a [u8] {
        &message.noise
    }

    fn local_key(&self, index: usize) -> Option<(&[u8; 16], &X25519Secret)> {
        assert!(self.network.try_lock().is_ok());
        (index == 0).then_some((&NETWORK, &self.secret))
    }

    fn identify(&self, static_public: [u8; 32]) -> Option<ReplayPeer> {
        assert!(self.network.try_lock().is_ok());
        let member = (1..=2).find(|member| static_key(member + 2).public_key() == static_public)?;
        Some(ReplayPeer {
            node_id: NonZeroU32::new(u32::from(member))?,
            static_public,
        })
    }

    fn authorize(&mut self, peer: ReplayPeer, payload: Initiation<'_>) -> Option<Self::Authorized> {
        assert!(self.network.try_lock().is_ok());
        let member = peer.node_id.get();
        if payload.sender_index != member || payload.certificate != [member as u8; 204] {
            return None;
        }
        Some((
            self.local_indices
                .reserve(member, &mut fixed_index(member + 10))?,
            member,
        ))
    }

    fn response<'a>(
        &mut self,
        authorized: &'a Self::Authorized,
    ) -> Option<(&'a IndexReservation, NoiseResponse<'a>)> {
        let (index, remote) = authorized;
        Some((
            index,
            NoiseResponse {
                sender_index: index.index().get(),
                receiver_index: *remote,
                graph_version: 1,
                certificate: &[2; 204],
            },
        ))
    }

    fn entropy(&mut self, output: &mut [u8]) {
        assert!(self.network.try_lock().is_ok());
        output.fill(9);
    }
}

#[test]
fn threaded_responder_keeps_same_source_connections_distinct_and_loans_state_between_callbacks() {
    let mut driver = driver();
    let address = "192.0.2.3:1234".parse().unwrap();
    let source = Source::Quic(address);
    let mut inbound =
        InboundConnections::new(AdmissionConfig::DESKTOP, ConnectedTransport::Quic).unwrap();
    let mut indices = IndexTable::default();
    let secrets = [static_key(3), static_key(4)];
    let mut initiators = Vec::new();
    let connections = [0, 1].map(|route| {
        let member = route as u32 + 1;
        let reservation = indices.reserve(10, &mut fixed_index(member)).unwrap();
        let (noise, pending) = Initiator::start(
            &NETWORK,
            &secrets[route],
            &static_key(2).public_key(),
            &reservation,
            &mut |out| out.fill(member as u8),
            Initiation {
                sender_index: member,
                timestamp: Timestamp {
                    seconds: 100,
                    nanoseconds: 0,
                },
                graph_version: 1,
                certificate: &[member as u8; 204],
            },
        )
        .unwrap();
        initiators.push(pending);
        let permit = inbound.try_acquire(address, &|_| Known::Unknown).unwrap();
        let mut connection = ConnectionState::open(permit);
        enqueue_body(
            &mut driver,
            source,
            member,
            &noise,
            Some(&mut connection),
            |body| RoutedMessage {
                route,
                noise: body.to_vec(),
            },
        );
        connection
    });
    let network = Arc::new(Mutex::new(Network {
        driver,
        replay: ResponderReplay::volatile(WALL),
        connections,
    }));
    let mut pool = {
        let mut shared = network.lock().unwrap();
        WorkerPool::new(&mut shared.driver, NonZeroUsize::MIN, || {
            let network = Arc::clone(&network);
            let mut handshake = Handshake {
                network: Arc::clone(&network),
                secret: static_key(2),
                local_indices: IndexTable::default(),
            };
            move |work: Work<RoutedMessage>| {
                let route = work.message().route;
                let mut state = RoutedState {
                    network: &network,
                    connection: route,
                };
                let response = respond_with(&mut state, work, &mut handshake);
                (route, response)
            }
        })
        .unwrap()
    };
    for expected in 0..2 {
        assert_eq!(
            pool.try_dispatch(&mut network.lock().unwrap().driver, MonoMs(0)),
            Dispatch::Started
        );
        let completion = pool.wait_next().unwrap();
        assert_eq!(completion.source, source);
        let (route, Response::ConnectedReply { reply, authorized }) = completion.result.unwrap()
        else {
            panic!("expected a worker reply for the originating connection");
        };
        assert_eq!((route, authorized.1 as usize), (expected, expected + 1));
        let (reservation, remote) = authorized;
        let index = reservation.index();
        let confirmation = initiators[route]
            .finish(index.get(), remote, &reply.message)
            .unwrap()
            .into_data_session()
            .send(DataPayload::Keepalive, Padding::None, 1200)
            .unwrap();
        let mut sessions = PeerSessions::new(0).unwrap();
        let install_at = MonoMs(5_000);
        let expiry = MonoMs(180_000);
        let session = Session::new(reservation, Carrier::Quic, install_at, reply.session).unwrap();
        assert!(sessions.install_responder(install_at, session));
        assert_eq!(sessions.next_deadline(), Some(expiry));
        let mut network = network.lock().unwrap();
        assert!(matches!(
            sessions.receive(
                install_at,
                &confirmation,
                1200,
                Some(&mut network.connections[1 - route])
            ),
            Err(ReceiveDrop::ConfirmationRejected)
        ));
        assert!(sessions
            .receive(
                install_at,
                &confirmation,
                1200,
                Some(&mut network.connections[route])
            )
            .is_ok());
        let connection = &mut network.connections[route];
        assert!(connection.is_authenticated());
        let before_expiry = MonoMs(expiry.0 - 1);
        assert_eq!(
            connection.refresh(before_expiry, || panic!("binding expires with the session")),
            ConnectionAction::Allow
        );
        assert_eq!(sessions.slot(before_expiry, index), Some(Slot::Current));
        assert_eq!(connection.refresh(expiry, || None), ConnectionAction::Close);
        assert!(!connection.is_authenticated());
        assert_eq!(sessions.slot(expiry, index), None);
    }
}
