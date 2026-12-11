use mesh_native_core::admission::limits::{ConnectedTransport, InboundConnections};
use mesh_native_core::admission::replay::{ReplayPeer, ResponderReplay};
use mesh_native_core::admission::{
    AdmissionConfig, AdmissionTime, ConnectionAction, ConnectionState, CookieSecrets, Disposition,
    HandshakeMac, Known, Source, StageState,
};
use mesh_native_core::fragment::{Fragment, Platform, ReassemblyPool, Receive};
use mesh_native_core::SecretBytes;
use mesh_native_driver::executor::{Dispatch, WorkerPool};
use mesh_native_driver::{
    respond_with, Driver, ResponderHandshake, ResponderState, Response, Work,
};
use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

const WALL: Duration = Duration::from_secs(100);

fn key() -> HandshakeMac {
    HandshakeMac::new(&[1; 16], &[2; 32])
}

fn driver<M>() -> Driver<M> {
    Driver::new(
        AdmissionConfig::IOS,
        vec![key()],
        CookieSecrets::new(0, SecretBytes::new([3; 32])),
    )
}

fn udp(host: u8) -> Source {
    Source::Udp(([192, 0, 2, host], 1234).into())
}

fn packet(index: u32, tail: bool) -> Vec<u8> {
    let (offset, size) = if tail { (960_u16, 570) } else { (0_u16, 960) };
    let mut wire = vec![0; size + 48];
    wire[..4].copy_from_slice(&[1, u8::from(tail), 2, 0]);
    wire[4..8].copy_from_slice(&index.to_le_bytes());
    wire[12..14].copy_from_slice(&1530_u16.to_le_bytes());
    wire[14..16].copy_from_slice(&offset.to_le_bytes());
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
    let mut pool = ReassemblyPool::new(Platform::Ios);
    let ingress = source.ingress_key(0, connection.as_deref()).unwrap();
    let wire = packet(index, false);
    let first = Fragment::parse(&wire, source.carrier(1200)).unwrap();
    let Disposition::Proceed(context) =
        driver
            .admission_mut()
            .inspect_first(0, &ingress, &|_| Known::Unknown, &first, || [7; 16])
    else {
        panic!("first fragment rejected");
    };
    let first = first
        .authenticate(|f| key().verifies_mac1(f.mac1_input(), f.mac1()))
        .unwrap();
    assert!(matches!(
        pool.receive(
            ingress.clone(),
            first,
            0,
            |_, _, _| Some(context),
            |_, _| false
        ),
        Receive::Pending
    ));
    let wire = packet(index, true);
    let tail = Fragment::parse(&wire, source.carrier(1200)).unwrap();
    let Receive::Complete(completed) = driver
        .admission_mut()
        .receive_tail(&mut pool, 0, &ingress, tail)
    else {
        panic!("tail rejected");
    };
    assert_eq!(
        driver.try_enqueue(0, completed.context, message, connection),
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
    assert_eq!(pool.try_dispatch(&mut other, 0), Dispatch::WrongDriver);
    assert_eq!(*other.dequeue(0).unwrap().message(), 1);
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
    assert_eq!(pool.try_dispatch(&mut driver, 0), Dispatch::Started);
    started_rx.recv().unwrap();
    for (id, host) in [(1, 2), (2, 2), (3, 3), (4, 4)] {
        enqueue(&mut driver, udp(host), id + 1, id, None);
    }
    assert_eq!(pool.try_dispatch(&mut driver, 0), Dispatch::Busy);
    assert!(pool.try_next().is_none());
    let wire = packet(8, false);
    let source = udp(8);
    let ingress = source.ingress_key(0, None).unwrap();
    let first = Fragment::parse(&wire, source.carrier(1200)).unwrap();
    let result =
        driver
            .admission_mut()
            .inspect_first(0, &ingress, &|_| Known::Unknown, &first, || [7; 16]);
    assert!(matches!(result, Disposition::Cookie(_)));
    release.send(()).unwrap();
    assert_eq!(pool.wait_next().unwrap().result, Ok(0));
    for expected in [1, 3, 4, 2] {
        assert_eq!(pool.try_dispatch(&mut driver, 0), Dispatch::Started);
        assert_eq!(pool.wait_next().unwrap().result, Ok(expected));
    }
    assert_eq!(pool.try_dispatch(&mut driver, 0), Dispatch::Empty);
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
    assert_eq!(pool.try_dispatch(&mut driver, 0), Dispatch::Started);
    let completion = pool.wait_next().unwrap();
    assert_eq!(completion.source, udp(1));
    assert_eq!(completion.result, Err(WorkerFailure::Panicked));
    assert_eq!(pool.try_dispatch(&mut driver, 0), Dispatch::Stopped);
    assert_eq!(*driver.dequeue(0).unwrap().message(), 2);
}

struct Network {
    driver: Driver<usize>,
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
                monotonic_ms: 0,
                wall: WALL,
            },
            admission: driver.admission_mut(),
            replay,
            connection: connections.get_mut(self.connection),
        }))
    }
}

struct Handshake<'a>(&'a Mutex<Network>);

impl ResponderHandshake<usize> for Handshake<'_> {
    type Partial = usize;
    type Payload = usize;
    type Authorized = usize;
    type Reply = usize;

    fn open_static(&mut self, _: usize, _: u32, route: usize) -> Option<([u8; 32], usize)> {
        assert!(self.0.try_lock().is_ok());
        Some(([(route + 1) as u8; 32], route))
    }

    fn identify(&mut self, static_public: [u8; 32]) -> Option<ReplayPeer> {
        assert!(self.0.try_lock().is_ok());
        Some(ReplayPeer {
            node_id: NonZeroU32::new(u32::from(static_public[0]))?,
            static_public,
        })
    }

    fn open_payload(&mut self, route: usize) -> Option<(Duration, usize)> {
        assert!(self.0.try_lock().is_ok());
        Some((WALL, route))
    }

    fn authorize(&mut self, _: ReplayPeer, route: usize) -> Option<usize> {
        assert!(self.0.try_lock().is_ok());
        Some(route)
    }

    fn finish(&mut self, route: usize) -> Option<usize> {
        assert!(self.0.try_lock().is_ok());
        Some(route)
    }
}

#[test]
fn threaded_responder_keeps_same_source_connections_distinct_and_loans_state_between_callbacks() {
    let mut driver = driver();
    let address = "192.0.2.3:1234".parse().unwrap();
    let source = Source::Quic(address);
    let mut inbound =
        InboundConnections::new(AdmissionConfig::DESKTOP, ConnectedTransport::Quic).unwrap();
    let connections = [0, 1].map(|route| {
        let permit = inbound.try_acquire(address, &|_| Known::Unknown).unwrap();
        let mut connection = ConnectionState::open(permit);
        enqueue(
            &mut driver,
            source,
            route as u32 + 1,
            route,
            Some(&mut connection),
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
            move |work: Work<usize>| {
                let route = *work.message();
                let mut state = RoutedState {
                    network: &network,
                    connection: route,
                };
                let response = respond_with(&mut state, work, &mut Handshake(&network));
                (route, response)
            }
        })
        .unwrap()
    };
    for expected in 0..2 {
        assert_eq!(
            pool.try_dispatch(&mut network.lock().unwrap().driver, 0),
            Dispatch::Started
        );
        let completion = pool.wait_next().unwrap();
        assert_eq!(completion.source, source);
        let (
            route,
            Response::ConnectedReply {
                reply,
                confirmation,
            },
        ) = completion.result.unwrap()
        else {
            panic!("expected a worker reply for the originating connection");
        };
        assert_eq!((route, reply), (expected, expected));
        let mut network = network.lock().unwrap();
        assert!(!network.connections[1 - route].confirm(&confirmation, 0));
        assert!(network.connections[route].confirm(&confirmation, 0));
    }
}
