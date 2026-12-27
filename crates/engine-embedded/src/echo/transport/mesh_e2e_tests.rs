//! Path probes end to end: real mesh engines (one per node, on loopback,
//! the links delayed by relays that hold every chunk back) behind the
//! tunnel's raw ingress. Nothing is faked on the mesh side: the hops, their
//! addresses and the measured round trips come from the engines' own
//! topology and packets. Network addresses are in 10.144.0.0/24, the range
//! the other in-process mesh tests use.
//!
//! Covered: a direct peer, a relayed path and a dedicated waypoint; the
//! three probe modes; the deferred TCP handshake (one dial, the SYN is
//! released only after the real handshake, a refusal is a RST, an unreachable
//! address is an ICMP error) and the added connection time; a UDP port
//! unreachable mapped back to the flow.
//!
//! Not covered here: a destination behind a subnet gateway (the gateway
//! forwards through the host kernel, which a loopback engine does not have;
//! the namespace lab owns that) and cross-region paths (the border and
//! backbone live in a closed build). IPv6 is covered by the unit tests of
//! the ingress.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use engine_outbound::{TargetAddr, TcpOutbound, UdpEvent};
use etherparse::PacketBuilder;
use futures::channel::mpsc::Receiver as StackReceiver;
use futures::StreamExt;
use outbound_mesh::outbound::control::{answer, parse};
use outbound_mesh::outbound::registry::Registry;
use outbound_mesh::outbound::{Instance, MeshOutbound};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;

use super::Ingress;
use crate::connections::Dispatcher;
use crate::echo::enqueue_input_packet;
use crate::echo::tunnel_tests::routed;
use crate::routing::MeshRoute;
use crate::tunnel::{PacketWriter, TunnelStats};

const NETWORK: &str = "path-probe";
const A: Ipv4Addr = Ipv4Addr::new(10, 144, 0, 1);
const B: Ipv4Addr = Ipv4Addr::new(10, 144, 0, 2);
const W: Ipv4Addr = Ipv4Addr::new(10, 144, 0, 3);
const R: Ipv4Addr = Ipv4Addr::new(10, 144, 0, 4);
/// In the mesh range, but no member.
const NOBODY: Ipv4Addr = Ipv4Addr::new(10, 144, 0, 99);
/// Outside every mesh route (documentation range).
const OUTSIDE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 20);
/// One way, per link. A path of two links therefore takes at least four
/// times this for a round trip; the relays never answer early.
const LINK: Duration = Duration::from_millis(15);
/// One way, per link, of the faster hub links of the waypoint lab.
const FAST_LINK: Duration = Duration::from_millis(5);
/// Probes per hop whose minimum round trip is compared: a scheduler stall
/// only ever adds time, so the minimum is the least disturbed sample.
const SAMPLES: u16 = 5;
const SETTLE: Duration = Duration::from_secs(60);
const WAIT: Duration = Duration::from_secs(5);
/// Slack for a bound that the delays make a floor (a reply cannot come
/// sooner than the injected delay; timers may fire a little early).
const FLOOR_SLACK: f64 = 0.9;
/// The local part of a measured connection time that is not path round
/// trip: the engine's scheduling on a shared, loaded runner, twice (hold
/// the SYN, release it). The mesh stack and tunnel run on a handful of
/// threads here, so this is generous against the 60 ms path round trip.
const LOCAL_TOLERANCE: Duration = Duration::from_millis(60);

// ---------------------------------------------------------------------
// Links with a delay.

async fn relay(listener: std::net::TcpListener, target: u16, delay: Duration) {
    listener.set_nonblocking(true).unwrap();
    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
    while let Ok((client, _)) = listener.accept().await {
        tokio::spawn(async move {
            let Ok(server) = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, target)).await
            else {
                return;
            };
            // The nodes set TCP_NODELAY on their links (outbound-mesh
            // driver `run_tcp`); the delaying hop must too. With Nagle on,
            // a small write waits for the ACK of the one before it, and
            // the peer's delayed ACK (about 100 ms on macOS) then adds
            // whole timer periods to a single packet's time on the path.
            let _ = client.set_nodelay(true);
            let _ = server.set_nodelay(true);
            let (client_read, client_write) = client.into_split();
            let (server_read, server_write) = server.into_split();
            tokio::join!(
                pipe(client_read, server_write, delay),
                pipe(server_read, client_write, delay)
            );
        });
    }
}

/// Copies one direction, each chunk written `delay` after it was read.
async fn pipe(mut from: OwnedReadHalf, mut to: OwnedWriteHalf, delay: Duration) {
    let (queue, mut held) = mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
    let writer = async move {
        while let Some((due, chunk)) = held.recv().await {
            tokio::time::sleep_until(due).await;
            if to.write_all(&chunk).await.is_err() {
                break;
            }
        }
    };
    let reader = async move {
        let mut buffer = vec![0u8; 16 * 1024];
        loop {
            match from.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    let due = tokio::time::Instant::now() + delay;
                    if queue.send((due, buffer[..read].to_vec())).is_err() {
                        break;
                    }
                }
            }
        }
    };
    tokio::join!(reader, writer);
}

/// A port free on `127.0.0.1` for TCP: the mesh node listens with the `tcp`
/// transport on that address, and its peer dials it there.
///
/// The port is handed out before the code under test binds it, so nothing may
/// be able to take it in between. Asking the OS for port 0 and dropping the
/// socket does not give that: the OS hands out ports from its dynamic range,
/// and the other tests in this binary run concurrently and draw from the same
/// range with every outbound connection and `port: 0` bind, so one of them
/// can land on the port just released (Windows: `os error 10048`). So
/// candidates come from 20000..=32767, below every platform's default dynamic
/// range (Linux 32768-60999, Windows and macOS 49152-65535), where no
/// ephemeral bind or connect lands with default settings. On Linux the first
/// call reads `/proc/sys/net/ipv4/ip_local_port_range` and panics if a runner
/// has widened it to overlap that range (unreadable: no check; other OSes:
/// none). A process-wide counter walks that
/// range, so no two tests in this process get the same port, and its start is
/// offset by the process id so parallel CI jobs on one host mostly differ.
/// Each candidate must bind on TCP; one that fails (in use, or in a Windows
/// excluded range, 10013) just moves on to the next.
fn free_port() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    const FIRST: u16 = 20000;
    const LAST: u16 = 32767;
    const SPAN: u16 = LAST - FIRST + 1;
    // The scheme assumes 20000..=32767 is outside the OS dynamic range. On
    // Linux that range is a sysctl a runner may have widened: check it once
    // per process and fail loudly instead of colliding at random later.
    #[cfg(target_os = "linux")]
    {
        static CHECKED: std::sync::Once = std::sync::Once::new();
        CHECKED.call_once(|| {
            const FILE: &str = "/proc/sys/net/ipv4/ip_local_port_range";
            let Ok(text) = std::fs::read_to_string(FILE) else {
                return;
            };
            let mut numbers = text.split_whitespace().map(str::parse::<u32>);
            if let (Some(Ok(low)), Some(Ok(high))) = (numbers.next(), numbers.next()) {
                if low <= LAST as u32 && high >= FIRST as u32 {
                    panic!(
                        "{FILE} is {low} {high}, which overlaps the test port range \
                         {FIRST}..={LAST}: the test ports would collide with ephemeral \
                         ports. Fix the runner's sysctl (net.ipv4.ip_local_port_range) \
                         or move the test port range"
                    );
                }
            }
        });
    }
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let start = (std::process::id() % 6000) as u16 * 2;
    for _ in 0..SPAN {
        let step = NEXT.fetch_add(1, Ordering::Relaxed);
        let port = FIRST + ((start as u32 + step as u32) % SPAN as u32) as u16;
        if std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
            return port;
        }
    }
    panic!("no free port in {FIRST}..={LAST}");
}

// ---------------------------------------------------------------------
// The lab: engines driven through the JSON commands a client sends.

fn config(address: Ipv4Addr, listen: Option<u16>, peers: &[u16], waypoint: bool) -> Value {
    let listen: Vec<Value> = listen
        .map(|port| json!({"transport": "tcp", "port": port, "address": "127.0.0.1"}))
        .into_iter()
        .collect();
    let peers: Vec<Value> = peers
        .iter()
        .map(|port| json!({"server": "127.0.0.1", "port": port, "transport": "tcp"}))
        .collect();
    json!({
        "config_version": 1,
        "network": {"name": NETWORK, "secret": "s3cr3t", "kind": "legacy"},
        "node": {
            "address": format!("{address}/24"),
            "role": "full",
            "relay": true,
            "waypoint_relay": waypoint,
            "instance_id": format!("device-{}", address.to_string().replace('.', "-")),
            "listen": listen,
        },
        "peers": peers,
    })
}

fn control(registry: &Registry, request: Value) -> Value {
    answer(
        parse(request.to_string().as_bytes()).expect("a mesh command"),
        Some(registry),
    )
}

fn status(registry: &Registry) -> Value {
    control(registry, json!({"cmd": "mesh_status", "network": NETWORK}))
}

fn member(status: &Value, address: Ipv4Addr) -> Option<Value> {
    let address = address.to_string();
    status["members"]
        .as_array()?
        .iter()
        .find(|member| member["address"] == address.as_str())
        .cloned()
}

fn start(registry: &Registry, config: Value) -> Arc<Instance> {
    let saved = control(
        registry,
        json!({"cmd": "mesh_save_network", "config": config}),
    );
    assert_eq!(saved, json!({"ok": true}));
    registry
        .networks()
        .into_iter()
        .find(|state| state.settings.network_name == NETWORK)
        .and_then(|state| state.instance)
        .expect("the network runs")
}

fn settle(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + SETTLE;
    while !done() {
        assert!(Instant::now() < deadline, "not in time: {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

struct Lab {
    runtime: Runtime,
    /// Keeps every engine running.
    registries: Vec<Registry>,
    instances: BTreeMap<Ipv4Addr, Arc<Instance>>,
}

impl Lab {
    fn new() -> Self {
        Self {
            runtime: Runtime::new().unwrap(),
            registries: Vec::new(),
            instances: BTreeMap::new(),
        }
    }

    /// Starts the node `address`; its peers are reached over links that
    /// delay each direction by `delay` (`peers` are listen ports).
    fn node(
        &mut self,
        address: Ipv4Addr,
        listen: Option<u16>,
        peers: &[(u16, Duration)],
        waypoint: bool,
    ) {
        let ports: Vec<u16> = peers
            .iter()
            .map(|(target, delay)| {
                let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
                let port = listener.local_addr().unwrap().port();
                self.runtime.spawn(relay(listener, *target, *delay));
                port
            })
            .collect();
        let registry = Registry::new(self.runtime.handle().clone());
        let instance = start(&registry, config(address, listen, &ports, waypoint));
        self.registries.push(registry);
        self.instances.insert(address, instance);
    }

    fn registry(&self, index: usize) -> &Registry {
        &self.registries[index]
    }

    /// The first node started is the probing one, `A`.
    fn origin(&self) -> &Registry {
        self.registry(0)
    }

    fn outbound(&self, address: Ipv4Addr) -> MeshOutbound {
        MeshOutbound::from_instance(self.instances[&address].clone())
    }

    /// A node of `address` that accepts one connection on `port`; counts it.
    fn serve(&self, address: Ipv4Addr, port: u16) -> Arc<AtomicUsize> {
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = accepted.clone();
        let server = self.outbound(address);
        self.runtime.spawn(async move {
            if let Ok(stream) = server.accept_tcp(port).await {
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_secs(120)).await;
                drop(stream);
            }
        });
        // The listener exists before any SYN is sent.
        std::thread::sleep(Duration::from_millis(100));
        accepted
    }

    /// `A` dials `B`, which listens.
    fn direct() -> Self {
        let mut lab = Self::new();
        let port_b = free_port();
        // A is started first and retries until B listens.
        lab.node(A, None, &[(port_b, LINK)], false);
        lab.node(B, Some(port_b), &[], false);
        lab
    }

    /// `A` and `B` only dial the hub `R`: the path is A, R, B.
    fn relayed() -> Self {
        let mut lab = Self::new();
        let port_r = free_port();
        lab.node(A, None, &[(port_r, LINK)], false);
        lab.node(B, None, &[(port_r, LINK)], false);
        lab.node(R, Some(port_r), &[], false);
        lab
    }

    /// `A` and `B` dial two hubs: the waypoint `W` (slower links) and the
    /// relay `R` (faster links, so the default choice is not `W`).
    fn waypoint() -> Self {
        let mut lab = Self::new();
        let (port_w, port_r) = (free_port(), free_port());
        lab.node(A, None, &[(port_w, LINK), (port_r, FAST_LINK)], false);
        lab.node(B, None, &[(port_w, LINK), (port_r, FAST_LINK)], false);
        lab.node(W, Some(port_w), &[], true);
        lab.node(R, Some(port_r), &[], false);
        lab
    }
}

// ---------------------------------------------------------------------
// The raw ingress in front of node A.

struct Rig {
    input: mpsc::Sender<Vec<u8>>,
    candidates: (mpsc::Sender<Vec<u8>>, Arc<Dispatcher>),
    forwarded: StackReceiver<Vec<u8>>,
    replies: mpsc::UnboundedReceiver<Vec<u8>>,
    stats: Arc<TunnelStats>,
}

impl Rig {
    fn new(lab: &Lab, managed: bool) -> Self {
        let node: Arc<dyn TcpOutbound> = Arc::new(lab.outbound(A));
        let routed = routed(BTreeMap::from([(NETWORK.to_owned(), node.clone())]));
        routed.set_resolved_mesh_routes(Arc::new(move |address| {
            address.to_string().starts_with("10.144.0.").then(|| {
                if managed {
                    MeshRoute::Managed(NETWORK.to_owned(), node.clone())
                } else {
                    MeshRoute::Profile(NETWORK.to_owned())
                }
            })
        }));
        let dispatcher = Arc::new(Dispatcher::routed(routed));
        let stats = Arc::new(TunnelStats::default());
        let (report, replies) = mpsc::unbounded_channel();
        let sink: Arc<dyn PacketWriter> = Arc::new(move |packet: &[u8]| {
            let _ = report.send(packet.to_vec());
        });
        let mut ingress = Ingress::new(dispatcher.clone(), sink, stats.clone())
            .deferring(Arc::default(), Duration::from_secs(10));
        // The application's address is the mesh address of node A; the
        // host's own interfaces do not carry it.
        ingress.echo.is_own_address = |source| source == IpAddr::V4(A);
        let (input, receiver) = mpsc::channel(64);
        let (candidates, candidate_receiver) = mpsc::channel(64);
        let (stack, forwarded) = futures::channel::mpsc::channel(64);
        lab.runtime
            .spawn(ingress.run(receiver, candidate_receiver, stack));
        Self {
            input,
            candidates: (candidates, dispatcher),
            forwarded,
            replies,
            stats,
        }
    }

    fn send(&self, packet: &[u8]) {
        assert!(enqueue_input_packet(
            &self.input,
            Some(&self.candidates),
            packet,
            &self.stats
        ));
    }

    /// The next reply written to the application.
    fn reply(&mut self, lab: &Lab, wait: Duration) -> Option<Vec<u8>> {
        lab.runtime
            .block_on(async { tokio::time::timeout(wait, self.replies.recv()).await })
            .ok()
            .flatten()
    }

    /// The next packet the stack would see (a probe or SYN that reached its
    /// destination).
    fn released(&mut self, lab: &Lab, wait: Duration) -> Option<Vec<u8>> {
        lab.runtime
            .block_on(async { tokio::time::timeout(wait, self.forwarded.next()).await })
            .ok()
            .flatten()
    }

    /// Sends `make(attempt)` until a reply comes (the engines may not have
    /// learned the path yet); the reply and the time the last attempt took.
    fn probe(&mut self, lab: &Lab, make: impl Fn(u16) -> Vec<u8>) -> (Vec<u8>, Duration) {
        let deadline = Instant::now() + SETTLE;
        for attempt in 1.. {
            let began = Instant::now();
            self.send(&make(attempt));
            if let Some(reply) = self.reply(lab, WAIT) {
                return (reply, began.elapsed());
            }
            assert!(Instant::now() < deadline, "no reply to the probe");
        }
        unreachable!()
    }

    /// The smallest round trip of `SAMPLES` probes with fresh sequence
    /// numbers, and the last reply. Every reply must answer the probe just
    /// sent (same sequence number), so a late reply of an earlier sample is
    /// never taken for a later one. Wall-clock time of a single probe also
    /// holds scheduler stalls, which only add time: the minimum does not.
    fn probe_min(&mut self, lab: &Lab, make: impl Fn(u16) -> Vec<u8>) -> (Vec<u8>, Duration) {
        // Path discovery first (the engines may not know the path yet).
        let (mut last, mut best) = self.probe(lab, &make);
        for seq in 1000..1000 + SAMPLES {
            while self.reply(lab, Duration::from_millis(20)).is_some() {}
            let began = Instant::now();
            self.send(&make(seq));
            let reply = self.reply(lab, WAIT).expect("a reply to every sample");
            let took = began.elapsed();
            if let Some(answered) = reply_seq(&reply) {
                assert_eq!(answered, seq, "the reply answers another probe");
            }
            best = best.min(took);
            last = reply;
        }
        (last, best)
    }

    fn assert_quiet(&mut self, lab: &Lab) {
        assert!(self.reply(lab, Duration::from_millis(300)).is_none());
        assert!(self.forwarded.try_recv().is_err(), "nothing is released");
    }
}

fn echo(dst: Ipv4Addr, ttl: u8, seq: u16) -> Vec<u8> {
    let mut packet = Vec::new();
    PacketBuilder::ipv4(A.octets(), dst.octets(), ttl)
        .icmpv4_echo_request(0x5151, seq)
        .write(&mut packet, b"probe")
        .unwrap();
    packet
}

fn udp(dst: Ipv4Addr, ttl: u8) -> Vec<u8> {
    let mut packet = Vec::new();
    PacketBuilder::ipv4(A.octets(), dst.octets(), ttl)
        .udp(51000, 33434)
        .write(&mut packet, &[7; 32])
        .unwrap();
    packet
}

fn syn(dst: Ipv4Addr, port: u16, source_port: u16, ttl: u8) -> Vec<u8> {
    let mut packet = Vec::new();
    PacketBuilder::ipv4(A.octets(), dst.octets(), ttl)
        .tcp(source_port, port, 1000, 256)
        .syn()
        .write(&mut packet, &[])
        .unwrap();
    packet
}

/// Source address, ICMP type and code of an IPv4 ICMP reply.
fn icmp(reply: &[u8]) -> (Ipv4Addr, u8, u8) {
    assert_eq!(reply[0] >> 4, 4);
    assert_eq!(reply[9], 1, "ICMP");
    assert_eq!(&reply[16..20], &A.octets(), "to the application");
    (
        Ipv4Addr::new(reply[12], reply[13], reply[14], reply[15]),
        reply[20],
        reply[21],
    )
}

/// Sequence number of the echo request an ICMP reply answers: its own for an
/// echo reply, the quoted request's for an error (when enough is quoted).
fn reply_seq(reply: &[u8]) -> Option<u16> {
    let at = match reply[20] {
        0 => 26,
        _ if reply.len() >= 28 + 28 => 28 + 26,
        _ => return None,
    };
    Some(u16::from_be_bytes([reply[at], reply[at + 1]]))
}

const TIME_EXCEEDED: (u8, u8) = (11, 0);
const ECHO_REPLY: (u8, u8) = (0, 0);

/// A time-exceeded reply from `hop` quoting `original`.
fn assert_hop(reply: &[u8], hop: Ipv4Addr, original: &[u8]) {
    let (source, kind, code) = icmp(reply);
    assert_eq!((kind, code), TIME_EXCEEDED, "{reply:?}");
    assert_eq!(source, hop);
    assert!(reply[28..].starts_with(&original[..20.min(original.len())]));
}

fn floor(delay: Duration) -> Duration {
    delay.mul_f64(FLOOR_SLACK)
}

// ---------------------------------------------------------------------

#[test]
fn a_direct_peer_is_the_only_hop_and_a_closed_udp_port_is_mapped_back() {
    let lab = Lab::direct();
    settle("A sees B directly", || {
        member(&status(lab.origin()), B).is_some_and(|member| member["connection"] == "direct")
    });
    for managed in [true, false] {
        let mut rig = Rig::new(&lab, managed);
        for ttl in [1, 2, 64] {
            let (reply, _) = rig.probe(&lab, |seq| echo(B, ttl, seq));
            let (source, kind, code) = icmp(&reply);
            assert_eq!(source, B, "ttl {ttl}: the destination answers");
            assert_eq!((kind, code), ECHO_REPLY);
            assert_eq!(&reply[28..], b"probe", "ttl {ttl}");
        }
        rig.assert_quiet(&lab);
    }

    // B has nothing on UDP 33434: its port unreachable comes back to the
    // flow that sent the datagram, with the length of that datagram.
    let flow = lab.outbound(A);
    let target = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(B), 33434));
    let event = lab.runtime.block_on(async {
        let mut flow = flow.open_udp(&target).await.unwrap();
        flow.send.send(&[7; 32]).await.unwrap();
        tokio::time::timeout(WAIT, flow.recv.recv_event()).await
    });
    match event.expect("an answer in time").unwrap() {
        UdpEvent::PortUnreachable(refused) => assert_eq!(refused.payload_len, 32),
        other => panic!("expected a port unreachable, got {other:?}"),
    }
}

#[test]
fn a_relayed_path_lists_the_relay_then_the_destination_in_every_mode() {
    let lab = Lab::relayed();
    settle("A reaches B through R", || {
        member(&status(lab.origin()), B).is_some_and(|member| member["connection"] == "relay")
    });
    let accepted = lab.serve(B, 55002);
    let mut seen = BTreeSet::new();
    for managed in [true, false] {
        let mut rig = Rig::new(&lab, managed);

        let (first, first_rtt) = rig.probe_min(&lab, |seq| echo(B, 1, seq));
        assert_hop(&first, R, &echo(B, 1, 1)[..20]);
        let (last, last_rtt) = rig.probe_min(&lab, |seq| echo(B, 2, seq));
        let (source, kind, code) = icmp(&last);
        assert_eq!((source, (kind, code)), (B, ECHO_REPLY));
        // Measured, not made up: no sooner than the delays allow, and the
        // far hop takes longer than the near one.
        assert!(first_rtt >= floor(LINK * 2), "{first_rtt:?}");
        assert!(last_rtt >= floor(LINK * 4), "{last_rtt:?}");
        assert!(last_rtt > first_rtt, "{first_rtt:?} {last_rtt:?}");
        seen.extend([icmp(&first).0, source]);

        // UDP and TCP at the relay's hop: the same address, and the packet
        // goes no further (no dial, nothing for the stack).
        let datagram = udp(B, 1);
        rig.send(&datagram);
        let reply = rig.reply(&lab, WAIT).expect("udp hop 1");
        assert_hop(&reply, R, &datagram);
        seen.insert(icmp(&reply).0);
        let segment = syn(B, 55002, 41000, 1);
        rig.send(&segment);
        let reply = rig.reply(&lab, WAIT).expect("tcp hop 1");
        assert_hop(&reply, R, &segment);
        seen.insert(icmp(&reply).0);
        rig.assert_quiet(&lab);
        assert_eq!(accepted.load(Ordering::SeqCst), 0, "no connection yet");

        // At the destination the datagram goes on to the stack.
        let datagram = udp(B, 2);
        rig.send(&datagram);
        assert_eq!(rig.released(&lab, WAIT), Some(datagram));
    }
    // Only mesh addresses of nodes on the path ever show.
    assert_eq!(seen, BTreeSet::from([R, B]));

    // A SYN at the destination is held until the real handshake is done,
    // retransmissions do not dial again.
    let mut rig = Rig::new(&lab, true);
    let segment = syn(B, 55002, 41001, 64);
    let began = Instant::now();
    rig.send(&segment);
    rig.send(&segment);
    assert_eq!(rig.released(&lab, WAIT), Some(segment));
    assert!(began.elapsed() >= floor(LINK * 4), "{:?}", began.elapsed());
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(accepted.load(Ordering::SeqCst), 1, "dialed once");
    rig.assert_quiet(&lab);
}

#[test]
fn a_dedicated_waypoint_is_the_first_hop_of_a_custom_path() {
    let lab = Lab::waypoint();
    settle("A sees B and W", || {
        let status = status(lab.origin());
        member(&status, B).is_some() && member(&status, W).is_some()
    });
    let set = control(
        lab.origin(),
        json!({"cmd": "mesh_set_paths", "network": NETWORK, "paths": [
            {"to_peer": B.to_string(), "via": [W.to_string()]}
        ]}),
    );
    assert_eq!(set, json!({"ok": true}));
    settle("the path is active", || {
        status(lab.origin())["paths"][0]["state"] == "active"
    });
    let mut seen = BTreeSet::new();
    for managed in [true, false] {
        let mut rig = Rig::new(&lab, managed);
        let (first, first_rtt) = rig.probe_min(&lab, |seq| echo(B, 1, seq));
        assert_hop(&first, W, &echo(B, 1, 1)[..20]);
        let (last, last_rtt) = rig.probe_min(&lab, |seq| echo(B, 2, seq));
        let (source, kind, code) = icmp(&last);
        assert_eq!((source, (kind, code)), (B, ECHO_REPLY));
        assert!(first_rtt >= floor(LINK * 2), "{first_rtt:?}");
        // A, W, B out; B, R, A back (paths are outbound only).
        assert!(last_rtt >= floor(LINK * 2 + FAST_LINK * 2), "{last_rtt:?}");
        assert!(last_rtt > first_rtt, "{first_rtt:?} {last_rtt:?}");
        seen.extend([icmp(&first).0, source]);
        let datagram = udp(B, 1);
        rig.send(&datagram);
        let reply = rig.reply(&lab, WAIT).expect("udp hop 1");
        assert_hop(&reply, W, &datagram);
        seen.insert(icmp(&reply).0);
    }
    // The relay that is not on the path never shows.
    assert_eq!(seen, BTreeSet::from([W, B]));
}

#[test]
fn a_refusal_is_a_reset_and_an_unreachable_address_is_an_icmp_error() {
    let lab = Lab::relayed();
    settle("A reaches B through R", || {
        member(&status(lab.origin()), B).is_some_and(|member| member["connection"] == "relay")
    });
    for managed in [true, false] {
        let mut rig = Rig::new(&lab, managed);
        // Nothing listens on B:55003 (B's stack refuses).
        let segment = syn(B, 55003, 42000, 64);
        let reply = rig.probe(&lab, |_| segment.clone()).0;
        assert_eq!(reply[9], 6, "TCP");
        assert_eq!(&reply[12..16], &B.octets());
        assert_eq!(&reply[16..20], &A.octets());
        assert_eq!(reply[20 + 13], 0x14, "RST, ACK");
        assert_eq!(&reply[20 + 8..20 + 12], &1001u32.to_be_bytes());

        // A mesh address that no member has.
        let segment = syn(NOBODY, 55002, 42001, 64);
        let reply = rig.probe(&lab, |_| segment.clone()).0;
        let (source, kind, code) = icmp(&reply);
        assert_eq!((source, kind, code), (NOBODY, 3, 1), "host unreachable");
        assert!(reply[28..].starts_with(&segment[..20]));
    }
}

#[test]
fn the_deferred_handshake_adds_at_most_one_path_round_trip() {
    let lab = Lab::relayed();
    settle("A reaches B through R", || {
        member(&status(lab.origin()), B).is_some_and(|member| member["connection"] == "relay")
    });
    let mut rig = Rig::new(&lab, true);
    // Warm up the path.
    rig.probe(&lab, |seq| echo(B, 64, seq));
    let path_rtt = |rig: &mut Rig| {
        let (_, rtt) = rig.probe(&lab, |seq| echo(B, 64, seq));
        rtt
    };
    for pair in 0..10u16 {
        let port = 56000 + pair;
        lab.serve(B, port);
        let before = path_rtt(&mut rig);
        // Baseline: what the engine did before the change, a SYN passing
        // straight to the stack, which answers it at once.
        let plain = syn(OUTSIDE, port, 43000 + pair, 64);
        let began = Instant::now();
        rig.send(&plain);
        assert_eq!(rig.released(&lab, WAIT), Some(plain));
        let baseline = began.elapsed();
        // Candidate: held until the outbound handshake with B is done.
        let held = syn(B, port, 44000 + pair, 64);
        let began = Instant::now();
        rig.send(&held);
        assert_eq!(rig.released(&lab, WAIT), Some(held));
        let candidate = began.elapsed();
        let after = path_rtt(&mut rig);
        // The slower of the two echo round trips around the pair stands
        // for the path round trip of the outbound SYN to its SYN-ACK.
        let rtt = before.max(after);
        assert!(
            candidate >= floor(LINK * 4),
            "released before the handshake could finish: {candidate:?}"
        );
        assert!(
            candidate <= baseline + rtt + LOCAL_TOLERANCE,
            "pair {pair}: {candidate:?} against {baseline:?} and a path round trip of {rtt:?}"
        );
    }
}
