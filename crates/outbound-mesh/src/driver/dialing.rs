//! Dialing and the direct (hole punching) connections: the dial loops and their delays, the UDP sessions and the endpoint tasks.

use super::*;
use crate::config::PeerEndpoint;
use crate::nat;
use crate::wire::udp;
use crate::wire::udp::Datagram;
use std::net::Ipv4Addr;
use tokio::time::timeout;

/// Ends a direct connection attempt before a connection to the member is
/// open; once one is, the attempt leaves it alone.
#[derive(Default)]
pub(super) struct Cancel {
    pub(super) flag: AtomicBool,
    pub(super) notify: Notify,
}

impl Cancel {
    pub(super) fn cancel(&self) {
        self.flag.store(true, Ordering::Relaxed);
        // A permit is kept for an attempt that is not waiting just now.
        self.notify.notify_one();
    }

    fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::Relaxed)
    }
}

/// A local UDP socket the node sends from and the commands its task takes.
pub(super) struct EndpointHandle {
    pub(super) socket: Arc<UdpSocket>,
    pub(super) cmds: mpsc::Sender<UdpCmd>,
    /// The task of a punch socket; the listeners' tasks are in `tasks`.
    pub(super) task: Option<tokio::task::JoinHandle<()>>,
}

/// The driver's side of the direct connector (spec §20.2, §20.3): the
/// attempts that run, and the local UDP sockets hole punching packets leave
/// from and sessions are dialled from.
pub(super) struct DirectDriver {
    pub(super) shared: Shared,
    /// This node's UDP listeners by port, and its punch sockets.
    pub(super) endpoints: HashMap<Endpoint, EndpointHandle>,
    /// The attempt that runs for a member, by node ID.
    pub(super) running: HashMap<u32, (u64, Arc<Cancel>)>,
}

impl Drop for DirectDriver {
    fn drop(&mut self) {
        for handle in self.endpoints.values() {
            if let Some(task) = &handle.task {
                task.abort();
            }
        }
    }
}

/// Where a datagram to `to` goes on `socket`: an IPv4 destination of a
/// socket bound to an IPv6 address takes the mapped form; `None` when an
/// IPv6 destination cannot be reached from an IPv4 socket.
fn socket_target(socket: &UdpSocket, to: SocketAddr) -> Option<SocketAddr> {
    match (socket.local_addr().ok()?, to) {
        (SocketAddr::V6(_), SocketAddr::V4(v4)) => Some(SocketAddr::new(
            IpAddr::V6(v4.ip().to_ipv6_mapped()),
            v4.port(),
        )),
        (SocketAddr::V4(_), SocketAddr::V6(_)) => None,
        (_, to) => Some(to),
    }
}

/// A UDP socket on a system-chosen port, dual-stack where the system
/// allows it, for hole punching (spec §20.3).
fn bind_punch_socket() -> Option<UdpSocket> {
    let socket = std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))
        .or_else(|_| std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)))
        .ok()?;
    socket.set_nonblocking(true).ok()?;
    UdpSocket::from_std(socket).ok()
}

impl DirectDriver {
    pub(super) fn dial(
        &mut self,
        peer: u32,
        attempt: u64,
        targets: Vec<direct::Target>,
        endpoint: Option<Endpoint>,
        assisted: bool,
    ) {
        let cancel = Arc::new(Cancel::default());
        if let Some((_, old)) = self.running.insert(peer, (attempt, cancel.clone())) {
            old.cancel();
        }
        let cmds = endpoint
            .and_then(|endpoint| self.endpoints.get(&endpoint))
            .map(|handle| handle.cmds.clone());
        tokio::spawn(direct_dial(
            peer,
            attempt,
            targets,
            cancel,
            self.shared.clone(),
            cmds,
            assisted,
        ));
    }

    pub(super) fn cancel(&mut self, peer: u32) {
        if let Some((_, cancel)) = self.running.remove(&peer) {
            cancel.cancel();
        }
    }

    pub(super) fn finished(&mut self, peer: u32, attempt: u64) {
        if self
            .running
            .get(&peer)
            .is_some_and(|(current, _)| *current == attempt)
        {
            self.running.remove(&peer);
        }
    }

    /// One HolePunch datagram from the listener on `port` (spec §20.3: the
    /// connection ID is arbitrary, the content 16 random bytes). Nothing is
    /// sent when no listener has that port, or when the families differ.
    pub(super) fn punch(&self, port: u16, to: SocketAddr, rng: &dyn SecureRandom) {
        let Some(handle) = self.endpoints.get(&Endpoint::Listener(port)) else {
            return;
        };
        let Some(to) = socket_target(&handle.socket, to) else {
            return;
        };
        let mut random = [0u8; 16];
        let _ = rng.fill(&mut random);
        let datagram = udp::hole_punch(random_u32(rng), random);
        // A full send buffer drops the packet, like a lost one.
        let _ = handle.socket.try_send_to(&datagram, to);
    }

    /// Sends Binding requests from the socket of `probe` and reports what
    /// came back (spec §20.1).
    pub(super) fn stun_probe(&self, probe: nat::Probe) {
        let shared = self.shared.clone();
        match self.endpoints.get(&probe.endpoint) {
            Some(handle) => {
                tokio::spawn(stun_probe(handle.socket.clone(), probe, shared));
            }
            None => {
                // Nothing to send from: an empty answer, at once.
                tokio::spawn(async move {
                    let _ = shared
                        .events
                        .send(Event::StunDone {
                            endpoint: probe.endpoint,
                            round: probe.round,
                            samples: Vec::new(),
                        })
                        .await;
                });
            }
        }
    }

    /// Opens the punch socket `id` and tells the node about it, or that it
    /// could not be opened.
    pub(super) fn open_punch(&mut self, id: u32, node: &mut Node) {
        let Some(socket) = bind_punch_socket() else {
            node.punch_closed(id);
            return;
        };
        let port = socket.local_addr().map_or(0, |address| address.port());
        let socket = Arc::new(socket);
        let (cmds, cmd_rx) = mpsc::channel(64);
        let shared = self.shared.clone();
        let task = {
            let socket = socket.clone();
            tokio::spawn(async move {
                serve_endpoint(
                    socket,
                    shared.clone(),
                    EndpointKind::Punch {
                        reclaim: id != nat::BASE_PUNCH,
                    },
                    cmd_rx,
                )
                .await;
                let _ = shared.events.send(Event::PunchClosed { id }).await;
            })
        };
        self.endpoints.insert(
            Endpoint::Punch(id),
            EndpointHandle {
                socket,
                cmds,
                task: Some(task),
            },
        );
        node.punch_opened(id, port);
    }

    /// The packets of a `SendPunchPacketCone` call, from `endpoint` to
    /// `to`, batch by batch; the socket also takes a Syn from `to` for a
    /// while (spec §20.3 step 2, "我方设计").
    pub(super) fn punch_cone(
        &self,
        endpoint: Endpoint,
        to: SocketAddr,
        transaction_id: u32,
        schedule: direct::ConeSchedule,
    ) {
        let Some(handle) = self.endpoints.get(&endpoint) else {
            return;
        };
        let _ = handle.cmds.try_send(UdpCmd::Allow {
            from: nat::canonical(to),
            until: Instant::now() + PUNCH_ALLOW,
        });
        let Some(target) = socket_target(&handle.socket, to) else {
            return;
        };
        let socket = handle.socket.clone();
        punch_log!(
            "{} packets in {} batches {} ms apart from {:?} to {target}, Syn from it taken for {:?}",
            schedule.packets(),
            schedule.batches,
            schedule.interval_ms,
            socket.local_addr().ok(),
            PUNCH_ALLOW
        );
        tokio::spawn(async move {
            let rng = SystemRandom::new();
            for batch in 0..schedule.batches {
                for _ in 0..schedule.per_batch {
                    let mut random = [0u8; 16];
                    let _ = rng.fill(&mut random);
                    let datagram = udp::hole_punch(transaction_id, random);
                    let _ = socket.send_to(&datagram, target).await;
                }
                if batch + 1 < schedule.batches {
                    sleep(Duration::from_millis(u64::from(schedule.interval_ms))).await;
                }
            }
        });
    }

    /// The Syn of a hole punching (spec §20.3 step 3), from `endpoint` to
    /// the member's mapped address.
    pub(super) fn punch_dial(
        &mut self,
        peer: u32,
        attempt: u64,
        endpoint: Endpoint,
        remote: SocketAddr,
    ) {
        let cancel = Arc::new(Cancel::default());
        if let Some((_, old)) = self.running.insert(peer, (attempt, cancel.clone())) {
            old.cancel();
        }
        let cmds = self
            .endpoints
            .get(&endpoint)
            .map(|handle| handle.cmds.clone());
        tokio::spawn(punch_dial(
            peer,
            attempt,
            remote,
            cmds,
            cancel,
            self.shared.clone(),
        ));
    }
}

/// The task of a hole punching Syn: one session from a local socket.
pub(super) async fn punch_dial(
    peer: u32,
    attempt: u64,
    remote: SocketAddr,
    cmds: Option<mpsc::Sender<UdpCmd>>,
    cancel: Arc<Cancel>,
    shared: Shared,
) {
    let rng = SystemRandom::new();
    let up = Arc::new(AtomicBool::new(false));
    let connected = match cmds {
        Some(cmds) => {
            endpoint_dial(
                &cmds,
                remote,
                Arc::new(AtomicBool::new(false)),
                up,
                &cancel,
                &rng,
                true,
            )
            .await
        }
        None => false,
    };
    punch_log!("punch dial to {remote} for member {peer}: connected {connected}");
    let _ = shared
        .events
        .send(Event::DirectFinished {
            peer,
            attempt,
            connected,
        })
        .await;
}

/// A Syn from a shared local UDP socket to `remote`, then the wait for the
/// node to finish the handshake: whether the connection came up. An ordinary
/// dial sends its Syn once (spec §3.2). A hole punching one (`punch`) leads
/// it with [`direct::PUNCH_OPENERS`] HolePunch packets and sends the Syn
/// again, same `conn_id` and magic, every [`direct::PUNCH_SYN_RESEND`] until
/// the Sack comes or [`direct::PUNCH_SYN_WINDOW`] is over (spec §20.3.1 item
/// 7): the member's first packets may still be on their way, and a Syn that
/// reaches its NAT before them is dropped.
pub(super) async fn endpoint_dial(
    cmds: &mpsc::Sender<UdpCmd>,
    remote: SocketAddr,
    refused: Arc<AtomicBool>,
    up: Arc<AtomicBool>,
    cancel: &Cancel,
    rng: &SystemRandom,
    punch: bool,
) -> bool {
    let (conn_id, magic) = (random_u32(rng), random_u64(rng));
    let (done, answered) = oneshot::channel();
    let dial = UdpCmd::Dial {
        remote,
        conn_id,
        magic,
        refused,
        up: Some(up.clone()),
        done,
        openers: if punch { direct::PUNCH_OPENERS } else { 0 },
    };
    if cmds.send(dial).await.is_err() {
        return false;
    }
    let started = Instant::now();
    let mut resends: Box<dyn Iterator<Item = Duration> + Send> = if punch {
        Box::new(direct::punch_syn_offsets())
    } else {
        Box::new(std::iter::empty())
    };
    let mut next = resends.next();
    let mut answered = answered;
    let sack = loop {
        let resend_in =
            next.map(|offset| (started + offset).saturating_duration_since(Instant::now()));
        tokio::select! {
            answer = &mut answered => break matches!(answer, Ok(true)),
            _ = sleep(resend_in.unwrap_or_default()), if resend_in.is_some() => {
                let _ = cmds.send(UdpCmd::Resyn { remote, conn_id }).await;
                next = resends.next();
            }
            _ = sleep(SACK_TIMEOUT.saturating_sub(started.elapsed())) => {
                punch_log!("no Sack {conn_id:08x} from {remote} within {SACK_TIMEOUT:?}");
                break false;
            }
            _ = cancel.notify.notified() => break false,
        }
    };
    if !sack {
        return false;
    }
    let until = Instant::now() + HANDSHAKE_WAIT;
    while !up.load(Ordering::Relaxed) && Instant::now() < until {
        sleep(Duration::from_millis(100)).await;
    }
    up.load(Ordering::Relaxed)
}

/// Asks the servers of `probe` for the address they see, from `socket`
/// (spec §20.1): each request goes out again after 0.5, 1 and 1.5 s until
/// answered. Names are resolved here. The answers go to the node.
pub(super) async fn stun_probe(socket: Arc<UdpSocket>, probe: nat::Probe, shared: Shared) {
    let rng = SystemRandom::new();
    let mut servers = probe.servers;
    for name in &probe.names {
        let Some((host, port)) = name.rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port.parse::<u16>() else {
            continue;
        };
        let host = host
            .strip_prefix('[')
            .and_then(|inner| inner.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(found) = engine_outbound::happy_eyeballs::resolve(
            host,
            port,
            engine_outbound::happy_eyeballs::Transport::Udp,
        )
        .await
        {
            servers.extend(found);
        }
    }
    let mut unique: Vec<SocketAddr> = Vec::new();
    for server in servers {
        if !unique.contains(&server) {
            unique.push(server);
        }
    }
    unique.truncate(nat::MAX_SERVERS * 2);
    let (answers_tx, mut answers) = mpsc::channel::<(usize, SocketAddr)>(64);
    let mut ids: Vec<stun::TransactionId> = Vec::new();
    for index in 0..unique.len() {
        let mut id = [0u8; 12];
        let _ = rng.fill(&mut id);
        if let Ok(mut waiters) = shared.stun.lock() {
            waiters.insert(id, (answers_tx.clone(), index));
        }
        ids.push(id);
    }
    drop(answers_tx);
    let mut mapped: Vec<Option<SocketAddr>> = vec![None; unique.len()];
    for wait in STUN_WAITS {
        if mapped.iter().all(Option::is_some) {
            break;
        }
        for (index, server) in unique.iter().enumerate() {
            if mapped[index].is_some() {
                continue;
            }
            if let Some(to) = socket_target(&socket, *server) {
                let _ = socket
                    .send_to(&stun::binding_request(&ids[index]), to)
                    .await;
            }
        }
        let deadline = Instant::now() + wait;
        while mapped.iter().any(Option::is_none) {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            match timeout(left, answers.recv()).await {
                Ok(Some((index, address))) => {
                    if let Some(slot) = mapped.get_mut(index) {
                        *slot = Some(nat::canonical(address));
                    }
                }
                _ => break,
            }
        }
    }
    if let Ok(mut waiters) = shared.stun.lock() {
        for id in &ids {
            waiters.remove(id);
        }
    }
    let samples: Vec<Sample> = unique
        .iter()
        .zip(mapped)
        .filter_map(|(server, mapped)| {
            mapped.map(|mapped| Sample {
                server: *server,
                mapped,
            })
        })
        .collect();
    let _ = shared
        .events
        .send(Event::StunDone {
            endpoint: probe.endpoint,
            round: probe.round,
            samples,
        })
        .await;
}

/// Tries the candidates of one direct connection attempt one after the
/// other, until a connection comes up (the node finished the handshake) or
/// none is left (spec §20.2 step 2). A connection that came up is run
/// here until it ends, like any dialled connection. Nothing is logged for
/// a candidate that fails: most candidates of a member are not reachable.
///
/// With `endpoint`, the UDP candidates are dialled from that shared local
/// socket (spec §20.2 step 3), after [`direct::ASSIST_DELAY`] when
/// `assisted`; such a connection is not run here, the socket's task runs it.
async fn direct_dial(
    peer: u32,
    attempt: u64,
    targets: Vec<direct::Target>,
    cancel: Arc<Cancel>,
    shared: Shared,
    endpoint: Option<mpsc::Sender<UdpCmd>>,
    assisted: bool,
) {
    let rng = SystemRandom::new();
    let mut connected = false;
    let mut waited = false;
    for target in targets {
        if cancel.is_cancelled() {
            break;
        }
        let refused = Arc::new(AtomicBool::new(false));
        let up = Arc::new(AtomicBool::new(false));
        match target.transport {
            Transport::Tcp => {
                let stream = tokio::select! {
                    stream = timeout(DIRECT_CONNECT_TIMEOUT, TcpStream::connect(target.address)) => stream,
                    _ = cancel.notify.notified() => break,
                };
                if let Ok(Ok(stream)) = stream {
                    run_tcp(
                        stream,
                        None,
                        Some(refused),
                        Some(up.clone()),
                        shared.clone(),
                    )
                    .await;
                }
            }
            Transport::Udp => match &endpoint {
                Some(cmds) => {
                    // The member's packet leads the first Syn.
                    if assisted && !waited {
                        waited = true;
                        tokio::select! {
                            _ = sleep(direct::ASSIST_DELAY) => {}
                            _ = cancel.notify.notified() => break,
                        }
                    }
                    let _ = endpoint_dial(
                        cmds,
                        target.address,
                        refused,
                        up.clone(),
                        &cancel,
                        &rng,
                        false,
                    )
                    .await;
                }
                None => {
                    let (conn_id, magic) = (random_u32(&rng), random_u64(&rng));
                    let _ = dial_udp(
                        target.address,
                        conn_id,
                        magic,
                        refused,
                        Some(up.clone()),
                        shared.clone(),
                    )
                    .await;
                }
            },
        }
        if up.load(Ordering::Relaxed) {
            connected = true;
            break;
        }
        if shared.events.is_closed() {
            return;
        }
    }
    let _ = shared
        .events
        .send(Event::DirectFinished {
            peer,
            attempt,
            connected,
        })
        .await;
}

/// Aborts its tasks when dropped.
pub(super) struct AbortAll(pub(super) Vec<tokio::task::JoinHandle<()>>);

impl Drop for AbortAll {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

/// How long a dial task waits before dialing its peer again.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct DialDelay {
    pub(super) redial: Duration,
    /// Zero until the node refuses the peer as not native.
    pub(super) refused: Duration,
}

impl DialDelay {
    pub(super) fn new() -> Self {
        Self {
            redial: REDIAL_MIN,
            refused: Duration::ZERO,
        }
    }

    /// The wait after a connection that lasted `lasted`. A peer refused
    /// for a static key off the native key list waits from
    /// [`REFUSED_MIN`], doubling up to [`REFUSED_MAX`], and the refusal
    /// does not count as a failed connection (spec §8.3.1 rule 5).
    pub(super) fn after(&mut self, lasted: Duration, refused: bool) -> Duration {
        if refused {
            self.refused = if self.refused.is_zero() {
                REFUSED_MIN
            } else {
                (self.refused * 2).min(REFUSED_MAX)
            };
            return self.refused;
        }
        self.refused = Duration::ZERO;
        self.redial = if lasted >= STABLE {
            REDIAL_MIN
        } else {
            (self.redial * 2).min(REDIAL_MAX)
        };
        self.redial
    }

    /// A new native key list: refusals start over (spec §8.3.1 rule 5).
    pub(super) fn new_list(&mut self) {
        self.refused = Duration::ZERO;
    }
}

/// Keeps one configured peer connected (spec §3). A new native key list
/// ends the wait and dials at once.
pub(super) async fn dial(
    peer: PeerEndpoint,
    index: usize,
    shared: Shared,
    mut native_keys: watch::Receiver<Option<Vec<[u8; 32]>>>,
) {
    let rng = SystemRandom::new();
    let mut delay = DialDelay::new();
    let refused = Arc::new(AtomicBool::new(false));
    loop {
        // The engine's own lookup: under Fake-IP the system resolver would
        // answer a fake address (engine_outbound::host_resolver). The
        // preferred family comes first, as for every other dialer.
        let resolved = engine_outbound::happy_eyeballs::resolve(
            peer.server.as_str(),
            peer.port,
            match peer.transport {
                Transport::Tcp => engine_outbound::happy_eyeballs::Transport::Tcp,
                Transport::Udp => engine_outbound::happy_eyeballs::Transport::Udp,
            },
        )
        .await;
        let lasted = match resolved {
            Ok(addresses) => match addresses.into_iter().next() {
                Some(address) => match peer.transport {
                    _ if shared
                        .events
                        .send(Event::Dialing {
                            peer: index,
                            address: address.ip(),
                        })
                        .await
                        .is_err() =>
                    {
                        return;
                    }
                    Transport::Tcp => match TcpStream::connect(address).await {
                        Ok(stream) => {
                            run_tcp(stream, None, Some(refused.clone()), None, shared.clone()).await
                        }
                        Err(_) => Duration::ZERO,
                    },
                    Transport::Udp => {
                        let (conn_id, magic) = (random_u32(&rng), random_u64(&rng));
                        dial_udp(
                            address,
                            conn_id,
                            magic,
                            refused.clone(),
                            None,
                            shared.clone(),
                        )
                        .await
                        .unwrap_or(Duration::ZERO)
                    }
                },
                None => Duration::ZERO,
            },
            Err(_) => Duration::ZERO,
        };
        if shared.events.is_closed() {
            return;
        }
        let wait = delay.after(lasted, refused.swap(false, Ordering::Relaxed));
        redial_wait(wait, &mut delay, &mut native_keys).await;
    }
}

/// Tells a dial task that its connection closed because the node refused
/// the peer's static key (spec §8.3.1 rule 5), so that it waits as a
/// refused peer.
pub(super) fn note_refusal(reason: CloseReason, refused: Option<&Arc<AtomicBool>>) {
    if let (CloseReason::NotNative(_), Some(refused)) = (reason, refused) {
        refused.store(true, Ordering::Relaxed);
    }
}

/// Waits `wait` before the next dial. A new native key list ends the wait
/// at once and starts refusals over (spec §8.3.1 rule 5).
pub(super) async fn redial_wait(
    wait: Duration,
    delay: &mut DialDelay,
    native_keys: &mut watch::Receiver<Option<Vec<[u8; 32]>>>,
) {
    tokio::select! {
        _ = sleep(wait) => {}
        changed = native_keys.changed() => match changed {
            Ok(()) => delay.new_list(),
            // Only fixed lists from here on.
            Err(_) => sleep(wait).await,
        },
    }
}

/// A UDP connection this node opens: its own socket, one Syn, no resend
/// (spec §3.2).
async fn dial_udp(
    address: SocketAddr,
    conn_id: u32,
    magic: u64,
    refused: Arc<AtomicBool>,
    up: Option<Arc<AtomicBool>>,
    shared: Shared,
) -> io::Result<Duration> {
    let local: SocketAddr = match address {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = Arc::new(UdpSocket::bind(local).await?);
    socket.connect(address).await?;
    socket.send(&udp::syn(conn_id, magic)).await?;
    let mut buffer = vec![0u8; MAX_DATAGRAM];
    let answered = timeout(SACK_TIMEOUT, async {
        loop {
            let n = socket.recv(&mut buffer).await?;
            if udp::parse(&buffer[..n]) == (Datagram::Sack { conn_id, magic }) {
                return Ok::<(), io::Error>(());
            }
        }
    })
    .await;
    match answered {
        Ok(Ok(())) => {}
        Ok(Err(error)) => return Err(error),
        Err(_) => return Ok(Duration::ZERO),
    }

    let opened = Instant::now();
    let conn = shared.conn_id();
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(CONN_QUEUE);
    let closer = Arc::new(Notify::new());
    if shared
        .events
        .send(Event::Opened {
            conn,
            writer: tx,
            closer: closer.clone(),
            inbound: None,
            transport: link::Transport::Udp,
            refused: Some(refused),
            remote: Some(address),
            up,
        })
        .await
        .is_err()
    {
        return Ok(opened.elapsed());
    }
    let sender = socket.clone();
    let write = tokio::spawn(async move {
        while let Some(packet) = rx.recv().await {
            if let Some(datagram) = udp::data(conn_id, &packet) {
                let _ = sender.send(&datagram).await;
            }
        }
    });
    loop {
        let received = tokio::select! {
            received = socket.recv(&mut buffer) => received,
            _ = closer.notified() => break,
        };
        let Ok(n) = received else { break };
        if let Datagram::Data {
            conn_id: id,
            packet,
        } = udp::parse(&buffer[..n])
        {
            if id == conn_id
                && shared
                    .events
                    .send(Event::Packet {
                        conn,
                        packet: packet.to_vec(),
                    })
                    .await
                    .is_err()
            {
                break;
            }
        }
    }
    write.abort();
    let _ = shared.events.send(Event::Closed { conn }).await;
    Ok(opened.elapsed())
}

pub(super) struct UdpSession {
    pub(super) conn: ConnId,
    pub(super) magic: u64,
}

/// Commands to the task of a local UDP socket.
pub(super) enum UdpCmd {
    /// Open a session as the client: send Syn to `remote` and wait for the
    /// Sack (spec §3.2); `done` gets whether the session is open.
    Dial {
        remote: SocketAddr,
        conn_id: u32,
        magic: u64,
        refused: Arc<AtomicBool>,
        up: Option<Arc<AtomicBool>>,
        done: oneshot::Sender<bool>,
        /// HolePunch packets sent to `remote` just before the Syn (a hole
        /// punching dial, spec §20.3.1 item 7); 0 for an ordinary dial.
        openers: u8,
    },
    /// Send the Syn of the pending dial `conn_id` to `remote` once more,
    /// same `conn_id` and magic (a hole punching dial only).
    Resyn { remote: SocketAddr, conn_id: u32 },
    /// Take a Syn from `from` until `until` (a punch socket's window).
    Allow { from: SocketAddr, until: Instant },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum EndpointKind {
    /// A listening socket: takes a Syn from anyone, answers STUN.
    Listener,
    /// A hole punching socket (spec §20.3): takes a Syn only from an address
    /// it was told to punch towards, and answers and carries only the
    /// sessions it dialled or accepted so. Without any of that for
    /// [`nat::PUNCH_IDLE`], a socket with `reclaim` ends.
    Punch { reclaim: bool },
}

pub(super) struct PendingDial {
    pub(super) magic: u64,
    pub(super) refused: Arc<AtomicBool>,
    pub(super) up: Option<Arc<AtomicBool>>,
    pub(super) deadline: Instant,
    pub(super) done: oneshot::Sender<bool>,
}

/// Opens a session of the node on `socket`: the connection's reader and
/// writer, as for a listener's. `inbound`: the peer opened it (a Syn came);
/// else this node dialled it. `false` when the node has stopped.
#[allow(clippy::too_many_arguments)]
async fn open_session(
    socket: &Arc<UdpSocket>,
    shared: &Shared,
    sessions: &mut HashMap<(SocketAddr, u32), UdpSession>,
    gone_tx: &mpsc::Sender<(SocketAddr, u32)>,
    from: SocketAddr,
    conn_id: u32,
    magic: u64,
    inbound: bool,
    refused: Option<Arc<AtomicBool>>,
    up: Option<Arc<AtomicBool>>,
) -> bool {
    let conn = shared.conn_id();
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(CONN_QUEUE);
    let closer = Arc::new(Notify::new());
    if shared
        .events
        .send(Event::Opened {
            conn,
            writer: tx,
            closer: closer.clone(),
            inbound: inbound.then_some((from, link::Transport::Udp)),
            transport: link::Transport::Udp,
            refused,
            remote: Some(from),
            up,
        })
        .await
        .is_err()
    {
        return false;
    }
    sessions.insert((from, conn_id), UdpSession { conn, magic });
    let sender = socket.clone();
    let gone = gone_tx.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                packet = rx.recv() => match packet {
                    Some(packet) => {
                        if let Some(datagram) = udp::data(conn_id, &packet) {
                            let _ = sender.send_to(&datagram, from).await;
                        }
                    }
                    None => break,
                },
                _ = closer.notified() => break,
            }
        }
        let _ = gone.send((from, conn_id)).await;
    });
    true
}

/// A listening UDP socket: sessions by (address, conn_id), a repeated Syn
/// answered with the same Sack (spec §3.2). The driver itself runs
/// [`serve_endpoint`]; this is the listener without commands, for tests.
#[cfg(test)]
pub(super) async fn serve_udp(socket: Arc<UdpSocket>, shared: Shared) {
    // Nobody sends commands: the channel only has to stay open.
    let (_commands, cmds) = mpsc::channel(1);
    serve_endpoint(socket, shared, EndpointKind::Listener, cmds).await;
}

/// The task of one local UDP socket of the node: sessions by (address,
/// conn_id) both as a server (a Syn came: Sack, spec §3.2) and as a client
/// (a dial command: Syn, then the Sack), STUN answers and questions
/// (spec §20.1) and hole punching (spec §20.3). A listener takes new
/// sessions from anyone; a punch socket only from the addresses it was
/// told, for a while ([`UdpCmd::Allow`]). Ends when the node has stopped,
/// or, for a punch socket with `reclaim`, after standing idle.
pub(super) async fn serve_endpoint(
    socket: Arc<UdpSocket>,
    shared: Shared,
    kind: EndpointKind,
    mut cmds: mpsc::Receiver<UdpCmd>,
) {
    let mut sessions: HashMap<(SocketAddr, u32), UdpSession> = HashMap::new();
    // Dials waiting for their Sack, and the addresses a Syn is taken from,
    // both by address as an IPv4 address (a dual-stack socket reports
    // mapped ones).
    let mut pending: HashMap<(SocketAddr, u32), PendingDial> = HashMap::new();
    let mut allowed: HashMap<SocketAddr, Instant> = HashMap::new();
    let mut limiter = stun::Limiter::default();
    let (gone_tx, mut gone_rx) = mpsc::channel::<(SocketAddr, u32)>(CONN_QUEUE);
    let mut buffer = vec![0u8; MAX_DATAGRAM];
    let mut sweep = interval(Duration::from_secs(1));
    sweep.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut active = Instant::now();
    loop {
        let (n, from) = tokio::select! {
            received = socket.recv_from(&mut buffer) => match received {
                Ok(received) => received,
                Err(_) => continue,
            },
            gone = gone_rx.recv() => {
                if let Some(key) = gone {
                    if let Some(session) = sessions.remove(&key) {
                        let _ = shared.events.send(Event::Closed { conn: session.conn }).await;
                    }
                }
                continue;
            }
            Some(command) = cmds.recv() => {
                let now = Instant::now();
                active = now;
                match command {
                    UdpCmd::Dial { remote, conn_id, magic, refused, up, done, openers } => {
                        let key = (nat::canonical(remote), conn_id);
                        let target = socket_target(&socket, remote);
                        match target {
                            Some(target)
                                if pending.len() < MAX_PENDING_DIALS
                                    && sessions.len() < MAX_UDP_SESSIONS
                                    && !pending.contains_key(&key) =>
                            {
                                pending.insert(key, PendingDial {
                                    magic,
                                    refused,
                                    up,
                                    deadline: now + SACK_TIMEOUT + Duration::from_secs(1),
                                    done,
                                });
                                // The packets that open this side's NAT for the
                                // member's lead the Syn, from the same socket.
                                for _ in 0..openers {
                                    let rng = SystemRandom::new();
                                    let mut random = [0u8; 16];
                                    let _ = rng.fill(&mut random);
                                    let datagram = udp::hole_punch(random_u32(&rng), random);
                                    let _ = socket.send_to(&datagram, target).await;
                                }
                                if openers > 0 {
                                    punch_log!(
                                        "{openers} HolePunch then Syn {conn_id:08x} from {:?} to {target}",
                                        socket.local_addr().ok()
                                    );
                                }
                                let _ = socket.send_to(&udp::syn(conn_id, magic), target).await;
                            }
                            _ => {
                                let _ = done.send(false);
                            }
                        }
                    }
                    UdpCmd::Resyn { remote, conn_id } => {
                        let key = (nat::canonical(remote), conn_id);
                        if let (Some(dial), Some(target)) =
                            (pending.get(&key), socket_target(&socket, remote))
                        {
                            punch_log!("Syn {conn_id:08x} again to {target}");
                            let _ = socket.send_to(&udp::syn(conn_id, dial.magic), target).await;
                        }
                    }
                    UdpCmd::Allow { from, until } => {
                        let from = nat::canonical(from);
                        if allowed.len() < MAX_ALLOWED || allowed.contains_key(&from) {
                            allowed.insert(from, until);
                        }
                    }
                }
                continue;
            }
            _ = sweep.tick() => {
                let now = Instant::now();
                pending.retain(|_, dial| now < dial.deadline);
                allowed.retain(|_, until| now < *until);
                if matches!(kind, EndpointKind::Punch { reclaim: true })
                    && sessions.is_empty()
                    && pending.is_empty()
                    && allowed.is_empty()
                    && now.saturating_duration_since(active) >= nat::PUNCH_IDLE
                {
                    return;
                }
                continue;
            }
        };
        let now = Instant::now();
        active = now;
        match udp::parse(&buffer[..n]) {
            Datagram::Syn { conn_id, magic } => {
                if let Some(session) = sessions.get(&(from, conn_id)) {
                    if session.magic == magic {
                        let _ = socket.send_to(&udp::sack(conn_id, magic), from).await;
                    }
                    continue;
                }
                let accepted = match kind {
                    EndpointKind::Listener => true,
                    EndpointKind::Punch { .. } => allowed
                        .get(&nat::canonical(from))
                        .is_some_and(|until| now < *until),
                };
                if !accepted || sessions.len() >= MAX_UDP_SESSIONS {
                    continue;
                }
                if !open_session(
                    &socket,
                    &shared,
                    &mut sessions,
                    &gone_tx,
                    from,
                    conn_id,
                    magic,
                    true,
                    None,
                    None,
                )
                .await
                {
                    return;
                }
                let _ = socket.send_to(&udp::sack(conn_id, magic), from).await;
            }
            Datagram::Sack { conn_id, magic } => {
                let key = (nat::canonical(from), conn_id);
                if !pending.get(&key).is_some_and(|dial| dial.magic == magic) {
                    continue;
                }
                let Some(dial) = pending.remove(&key) else {
                    continue;
                };
                punch_log!("Sack {conn_id:08x} from {from}");
                if sessions.contains_key(&(from, conn_id)) || sessions.len() >= MAX_UDP_SESSIONS {
                    let _ = dial.done.send(false);
                    continue;
                }
                let opened = open_session(
                    &socket,
                    &shared,
                    &mut sessions,
                    &gone_tx,
                    from,
                    conn_id,
                    magic,
                    false,
                    Some(dial.refused),
                    dial.up,
                )
                .await;
                let _ = dial.done.send(opened);
                if !opened {
                    return;
                }
            }
            Datagram::Data { conn_id, packet } => {
                if let Some(session) = sessions.get(&(from, conn_id)) {
                    let _ = shared
                        .events
                        .send(Event::Packet {
                            conn: session.conn,
                            packet: packet.to_vec(),
                        })
                        .await;
                }
            }
            Datagram::Stun(bytes) => {
                if let Some(request) = stun::parse_request(bytes) {
                    // Only a listening socket answers, and only so often
                    // (spec §20.1); not at all with `node.p2p` off.
                    if kind == EndpointKind::Listener && shared.p2p && limiter.allow(from.ip(), now)
                    {
                        let response = stun::answer(&request, from);
                        let _ = socket.send_to(&response, from).await;
                        punch_log!("STUN Binding from {from} answered");
                    }
                } else if stun::is_binding_request(bytes) {
                    punch_log!(
                        "STUN Binding from {from} not answered: {} bytes, attribute types {:04x?}",
                        bytes.len(),
                        stun::attribute_types(bytes)
                    );
                } else if let Some((transaction, mapped)) = stun::parse_response(bytes) {
                    let waiter = shared
                        .stun
                        .lock()
                        .ok()
                        .and_then(|waiters| waiters.get(&transaction).cloned());
                    if let Some((channel, index)) = waiter {
                        let _ = channel.try_send((index, mapped));
                    }
                }
            }
            // A hole punching packet only opens the NAT in front of this
            // socket (spec §20.3).
            Datagram::HolePunch { .. } => {}
            Datagram::Ignored => {
                punch_log!(
                    "datagram from {from} ignored: {n} bytes, starts {:02x?}",
                    &buffer[..n.min(20)]
                );
            }
        }
    }
}
