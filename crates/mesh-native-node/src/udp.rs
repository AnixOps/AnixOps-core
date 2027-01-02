//! The UDP carrier (§7.2): one socket per address family around a [`Manager`].

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mesh_native_core::{MonoMs, WallTime};
use tokio::net::UdpSocket;
use tokio::time::Instant;

use crate::nat::Nat;
#[cfg(feature = "tcp")]
use crate::tcp_io::{Sockets, StreamEvent};
#[cfg(feature = "tcp")]
use crate::ConnectionId;
use crate::{
    Env, Event, LocalIdentity, Manager, NodeConfig, Output, PeerDirectory, Restored, SendError,
};

const BUFFER: usize = 65_535;
/// Events the host has not collected; the oldest are dropped beyond this.
const MAX_EVENTS: usize = 1024;

/// The host's CSPRNG.
pub type Entropy = Box<dyn FnMut(&mut [u8]) + Send>;

/// The addresses to listen on. The protocol has no default port.
#[derive(Clone, Copy, Default)]
pub struct Listen {
    pub v4: Option<SocketAddr>,
    pub v6: Option<SocketAddr>,
}

enum Wake {
    Datagram(bool, io::Result<(usize, SocketAddr)>),
    Timer,
    #[cfg(feature = "tcp")]
    Stream(StreamEvent),
}

/// A manager bound to its sockets. Drive it with [`Self::next_event`].
pub struct UdpNode<'key, D> {
    manager: Manager<'key, D>,
    nat: Option<Nat>,
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
    entropy: Entropy,
    epoch: Instant,
    buffer4: Vec<u8>,
    buffer6: Vec<u8>,
    events: VecDeque<Event>,
    #[cfg(feature = "tcp")]
    streams: Sockets,
}

fn wall() -> WallTime {
    WallTime(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default(),
    )
}

impl<'key, D: PeerDirectory> UdpNode<'key, D> {
    /// Call inside a tokio runtime with I/O and time enabled. The manager's
    /// monotonic clock starts at zero here, so a directory that records
    /// adoption times must take them from the same origin.
    pub async fn bind(
        listen: Listen,
        identity: &'key LocalIdentity,
        directory: D,
        config: NodeConfig,
        restored: Option<Restored>,
        mut entropy: Entropy,
    ) -> io::Result<Self> {
        let v4 = match listen.v4 {
            Some(address) => Some(UdpSocket::bind(address).await?),
            None => None,
        };
        let v6 = match listen.v6 {
            Some(address) => Some(UdpSocket::bind(address).await?),
            None => None,
        };
        let mut env = Env {
            now: MonoMs(0),
            wall: wall(),
            entropy: &mut *entropy,
        };
        let manager = Manager::new(identity, directory, config, restored, &mut env)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        Ok(Self {
            manager,
            nat: None,
            v4,
            v6,
            entropy,
            epoch: Instant::now(),
            buffer4: vec![0; BUFFER],
            buffer6: vec![0; BUFFER],
            events: VecDeque::new(),
            #[cfg(feature = "tcp")]
            streams: Sockets::default(),
        })
    }

    pub fn manager(&mut self) -> &mut Manager<'key, D> {
        &mut self.manager
    }

    /// Adds probing and NAT traversal (§8). Build it against
    /// [`Self::manager`] with [`Self::with_env`]; the manager needs
    /// `probe_events` on. The host keeps these sockets off the virtual
    /// interface (§8.2 point 6).
    pub fn attach_nat(&mut self, nat: Nat) {
        self.nat = Some(nat);
    }

    pub fn nat(&mut self) -> Option<&mut Nat> {
        self.nat.as_mut()
    }

    /// Gives a probing event to the layer that takes it.
    fn filtered(&mut self, event: Event) -> Option<Event> {
        let now = self.now();
        let mut env = Env {
            now,
            wall: wall(),
            entropy: &mut *self.entropy,
        };
        match self.nat.as_mut() {
            Some(nat) => nat.handle_event(&mut self.manager, &mut env, event),
            None => Some(event),
        }
    }

    pub fn local_addr_v4(&self) -> Option<SocketAddr> {
        self.v4.as_ref()?.local_addr().ok()
    }

    pub fn local_addr_v6(&self) -> Option<SocketAddr> {
        self.v6.as_ref()?.local_addr().ok()
    }

    fn now(&self) -> MonoMs {
        MonoMs(u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX))
    }

    /// Runs one manager operation with the current time and entropy.
    pub fn with_env<T>(
        &mut self,
        operation: impl FnOnce(&mut Manager<'key, D>, &mut Env<'_>) -> T,
    ) -> T {
        let now = self.now();
        let mut env = Env {
            now,
            wall: wall(),
            entropy: &mut *self.entropy,
        };
        operation(&mut self.manager, &mut env)
    }

    /// Accepts TCP connections on `address` too, and returns the bound address.
    #[cfg(feature = "tcp")]
    pub async fn listen_tcp(&mut self, address: SocketAddr) -> io::Result<SocketAddr> {
        self.streams.listen(address).await
    }

    /// Falls back to TCP for `peer` (§7.2). The connection is made while
    /// [`Self::next_event`] runs.
    #[cfg(feature = "tcp")]
    pub async fn connect_tcp(&mut self, peer: u32, to: SocketAddr) -> Option<ConnectionId> {
        let connection = self.with_env(|manager, env| manager.connect_tcp(env, peer, to));
        self.flush().await;
        connection
    }

    /// Sends one IP packet to a peer.
    pub async fn send(&mut self, peer: u32, packet: &[u8]) -> Result<(), SendError> {
        let result = self.with_env(|manager, env| manager.send(env, peer, packet));
        self.flush().await;
        result
    }

    /// Receives and runs timers until there is an event for the host.
    /// Cancelling it loses at most datagrams, never events.
    pub async fn next_event(&mut self) -> io::Result<Event> {
        loop {
            self.flush().await;
            if let Some(event) = self.events.pop_front() {
                return Ok(event);
            }
            self.wait().await?;
        }
    }

    async fn flush(&mut self) {
        while let Some(output) = self.manager.poll_output() {
            match output {
                Output::Transmit { to, datagram } => {
                    transmit(self.v4.as_ref(), self.v6.as_ref(), to, &datagram).await;
                }
                Output::Event(event) => {
                    let Some(event) = self.filtered(event) else {
                        continue;
                    };
                    if self.events.len() == MAX_EVENTS {
                        self.events.pop_front();
                    }
                    self.events.push_back(event);
                }
                #[cfg(feature = "tcp")]
                Output::Connect { connection, to } => self.streams.connect(connection, to),
                #[cfg(feature = "tcp")]
                Output::Stream { connection, bytes } => self.streams.send(connection, bytes),
                #[cfg(feature = "tcp")]
                Output::Disconnect { connection } => self.streams.close(connection),
            }
        }
    }

    async fn wait(&mut self) -> io::Result<()> {
        let now = self.now();
        let probing = self
            .nat
            .as_ref()
            .and_then(|nat| nat.next_deadline(&self.manager, now));
        let deadline = self
            .manager
            .next_deadline()
            .into_iter()
            .chain(probing)
            .min()
            .and_then(|at| self.epoch.checked_add(Duration::from_millis(at.0)));
        let datagram = async {
            tokio::select! {
                received = receive(self.v4.as_ref(), &mut self.buffer4) => {
                    Wake::Datagram(false, received)
                }
                received = receive(self.v6.as_ref(), &mut self.buffer6) => {
                    Wake::Datagram(true, received)
                }
                () = sleep(deadline) => Wake::Timer,
            }
        };
        #[cfg(feature = "tcp")]
        let wake = tokio::select! {
            wake = datagram => wake,
            event = self.streams.receive() => Wake::Stream(event),
        };
        #[cfg(not(feature = "tcp"))]
        let wake = datagram.await;
        #[cfg(feature = "tcp")]
        if let Wake::Stream(event) = wake {
            self.on_stream(event);
            return Ok(());
        }
        let now = self.now();
        let mut env = Env {
            now,
            wall: wall(),
            entropy: &mut *self.entropy,
        };
        match wake {
            Wake::Timer => {
                self.manager.tick(&mut env);
                if let Some(nat) = self.nat.as_mut() {
                    nat.tick(&mut self.manager, &mut env);
                }
            }
            Wake::Datagram(v6, Ok((length, from))) => {
                let buffer = if v6 { &self.buffer6 } else { &self.buffer4 };
                let datagram = &buffer[..length];
                match self.nat.as_mut() {
                    Some(nat) => nat.handle_datagram(&mut self.manager, &mut env, from, datagram),
                    None => self.manager.handle_datagram(&mut env, from, datagram),
                }
            }
            // Some hosts report an ICMP error of an earlier send here.
            Wake::Datagram(_, Err(error))
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused
                ) => {}
            Wake::Datagram(_, Err(error)) => return Err(error),
            // Handled above.
            #[cfg(feature = "tcp")]
            Wake::Stream(_) => {}
        }
        Ok(())
    }

    #[cfg(feature = "tcp")]
    fn on_stream(&mut self, event: StreamEvent) {
        match event {
            StreamEvent::Accepted(stream, from) => {
                // A refused connection is dropped, which closes it.
                if let Some(id) = self.with_env(|manager, env| manager.tcp_accept(env, from)) {
                    self.streams.attach(id, stream);
                }
            }
            StreamEvent::Connected(id, stream) => {
                if !self.streams.take_dial(id) {
                    return;
                }
                match stream {
                    Some(stream) => {
                        self.streams.attach(id, stream);
                        self.with_env(|manager, env| manager.tcp_opened(env, id));
                    }
                    None => self.with_env(|manager, env| manager.tcp_closed(env, id)),
                }
            }
            StreamEvent::Data(id, bytes) => {
                self.with_env(|manager, env| manager.handle_stream(env, id, &bytes));
            }
            StreamEvent::Closed(id) => {
                self.streams.close(id);
                self.with_env(|manager, env| manager.tcp_closed(env, id));
            }
        }
    }
}

/// A send failure is a lost datagram, which the protocol tolerates.
async fn transmit(v4: Option<&UdpSocket>, v6: Option<&UdpSocket>, to: SocketAddr, datagram: &[u8]) {
    let (socket, to) = match (to.ip(), v4, v6) {
        (IpAddr::V4(_), Some(socket), _) => (socket, to),
        // A single dual-stack socket takes the mapped form.
        (IpAddr::V4(ip), None, Some(socket)) => (
            socket,
            SocketAddr::new(IpAddr::V6(ip.to_ipv6_mapped()), to.port()),
        ),
        (IpAddr::V6(_), _, Some(socket)) => (socket, to),
        _ => return,
    };
    let _ = socket.send_to(datagram, to).await;
}

async fn receive(socket: Option<&UdpSocket>, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
    match socket {
        Some(socket) => socket.recv_from(buffer).await,
        None => std::future::pending().await,
    }
}

async fn sleep(deadline: Option<Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}
