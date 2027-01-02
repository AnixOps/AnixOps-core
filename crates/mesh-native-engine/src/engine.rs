//! The native plane of one managed network (feature `mesh-native`;
//! `docs/protocols/mesh-native.md`): the listen port with its UDP and TCP
//! carriers, the virtual interface, the system routes into it, the intranet
//! names answered on it, certificate and graph delivery, and the status.
//!
//! One [`Engine`] serves one network from that network's state directory. It
//! is not `Send`: run it on a current thread runtime of its own. It starts only
//! once the native plane is stored ([`PlaneGate`]), and the compatibility
//! network of the same ID may start again only after [`Engine::run`] has ended
//! and [`PlaneGate::stopped`] was called.
//!
//! [`crate::runner`] gives each engine its thread.

mod carriers;
mod delivery;
mod dns;
mod gate;
mod keyring;
mod policy;
mod status;
mod system;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use mesh_native_core::{MonoMs, WallTime};
use mesh_native_graph::{Certificate, Enrollment, GraphError};
use mesh_native_host::{Host, HostConfig, HostError, HostOutput};
use mesh_native_node::nat::{LocalSources, Net};
use mesh_native_node::{Env, Event, LocalIdentity, Output};
use outbound_mesh::control_device::NativeStatus;
use outbound_mesh::IpNet;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use crate::state::{Loaded, NetworkState, StateError};
use crate::warn;
use carriers::{Carriers, Received};
use system::{Routes, SystemPlatform};

pub use delivery::{adopt_graph, enrollment_request, RequestParameters};
pub use dns::{DnsFeed, PublishedNames};
pub use gate::PlaneGate;
pub use keyring::Keyring;
pub use policy::Policy;
pub use system::Tunnel;

/// The MTU of the virtual interface: small enough for every path of the
/// protocol, the relayed one included (§4.6).
pub const INTERFACE_MTU: u16 = 1280;

/// How often the machine's own addresses are read again.
const SCAN_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

#[derive(Debug)]
pub enum EngineError {
    State(StateError),
    /// The native plane is not stored as the network's plane.
    NotActive,
    /// The listen port cannot be bound.
    Port(io::Error),
    /// The delivered graph was refused; the one in use stays.
    Graph(GraphError),
    /// Pages of the delivered manifest that are neither held nor delivered.
    Missing(Vec<[u8; 32]>),
    /// The certificate and graph do not open a node.
    Host,
    /// The delivered certificate is stored and changes the role or the
    /// capabilities: stop this engine and start a new one to use it.
    Restart,
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::State(error) => error.fmt(f),
            Self::NotActive => f.write_str("the native plane is not active"),
            Self::Port(error) => write!(f, "native mesh listen port: {error}"),
            Self::Graph(error) => write!(f, "native mesh graph refused: {error:?}"),
            Self::Missing(pages) => write!(f, "native mesh graph: {} pages missing", pages.len()),
            Self::Host => f.write_str("native mesh node cannot be opened"),
            Self::Restart => f.write_str("native mesh engine must be started again"),
        }
    }
}

impl std::error::Error for EngineError {}

impl From<StateError> for EngineError {
    fn from(error: StateError) -> Self {
        Self::State(error)
    }
}

impl From<HostError> for EngineError {
    fn from(error: HostError) -> Self {
        match error {
            HostError::Graph(error) => Self::Graph(error),
            HostError::RoleChanged => Self::Restart,
            _ => Self::Host,
        }
    }
}

/// An answer channel of a [`Command`].
pub type Reply<T> = oneshot::Sender<Result<T, EngineError>>;

/// What the owner of a running engine asks of it.
pub enum Command {
    /// A certificate the control plane delivered.
    Certificate(Vec<u8>, Reply<()>),
    /// A manifest with the pages the engine does not hold yet.
    Graph {
        manifest: Vec<u8>,
        pages: Vec<Vec<u8>>,
        reply: Reply<()>,
    },
    /// The control plane could not be asked for a graph.
    RefreshFailed,
    /// The signed enrollment or renewal request.
    Request {
        parameters: Box<RequestParameters>,
        instance_id: String,
        reply: Reply<Vec<u8>>,
    },
    Status(oneshot::Sender<NativeStatus>),
    /// The machine's network changed.
    NetworkChanged,
    /// Close every session, release the port and the routes, and end.
    Stop,
}

/// What a running engine asks of its owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Notice {
    /// Fetch the current graph and send [`Command::Graph`].
    RefreshGraph,
}

/// The monotonic and wall clocks and the randomness of every call.
struct Clock {
    epoch: Instant,
    random: SystemRandom,
}

impl Clock {
    fn now(&self) -> MonoMs {
        MonoMs(u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX))
    }

    fn run<T>(&self, operation: impl FnOnce(&mut Env<'_>) -> T) -> T {
        let mut entropy = |output: &mut [u8]| {
            // Going on with predictable keys is worse than ending.
            if self.random.fill(output).is_err() {
                std::process::abort();
            }
        };
        operation(&mut Env {
            now: self.now(),
            wall: wall(),
            entropy: &mut entropy,
        })
    }
}

/// The generation of `next` if its role or capabilities are not those of
/// `held`: no running node can switch to it (§2.6).
fn role_change(held: &LocalIdentity, next: &LocalIdentity) -> Option<u32> {
    let held = Certificate::decode(&held.current.certificate).ok()?;
    let next = Certificate::decode(&next.current.certificate).ok()?;
    let (held, next) = (held.fields(), next.fields());
    (held.role != next.role || held.caps != next.caps).then_some(next.generation)
}

fn wall() -> WallTime {
    WallTime(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default(),
    )
}

/// What [`Engine::start`] needs besides the interface.
pub struct Settings<'a> {
    pub dir: &'a Path,
    /// The fixed port; 0 lets the system choose, as on an access node.
    pub listen_port: u16,
    /// The wall clock was synchronized within the last 24 hours (§11.4).
    pub clock_reliable: bool,
    pub dns: DnsFeed,
    /// The network's `subnets.accept` and `routing` settings.
    pub policy: Policy,
}

pub struct Engine<'key, T> {
    state: Arc<NetworkState>,
    dir: std::path::PathBuf,
    keyring: &'key Keyring,
    tunnel: T,
    _claim: Option<Box<dyn std::any::Any>>,
    host: Option<Host<'key, NetworkState>>,
    carriers: Carriers,
    clock: Clock,
    routes: Routes,
    resolver: dns::Resolver,
    policy: Policy,
    /// The pages of the graph in use, by hash.
    pages: BTreeMap<[u8; 32], Vec<u8>>,
    /// Members a session was reported with.
    peers: BTreeSet<u32>,
    /// This machine's own networks. `None` until they could be read: no route
    /// is installed before.
    local: Option<Vec<(IpAddr, u8)>>,
    /// The routes of other programs' virtual interfaces.
    foreign: Vec<IpNet>,
    clock_reliable: bool,
    /// Why the network carries nothing, or what last went wrong.
    failure: Option<&'static str>,
}

impl<'key, T: Tunnel> Engine<'key, T> {
    /// Binds the port and, if certificate and graph are stored, opens the
    /// node. Without them the network stays down until they are delivered.
    pub async fn start(
        settings: Settings<'_>,
        keyring: &'key Keyring,
        tunnel: T,
    ) -> Result<Self, EngineError> {
        let state = Arc::new(NetworkState::open(settings.dir)?);
        if !state.plane()?.is_active() {
            return Err(EngineError::NotActive);
        }
        let carriers = Carriers::bind(settings.listen_port)
            .await
            .map_err(EngineError::Port)?;
        let mut engine = Self {
            state,
            dir: settings.dir.to_path_buf(),
            keyring,
            _claim: tunnel.claim(),
            tunnel,
            host: None,
            carriers,
            clock: Clock {
                epoch: Instant::now(),
                random: SystemRandom::new(),
            },
            routes: Routes::default(),
            resolver: dns::Resolver::new(settings.dns, INTERFACE_MTU),
            policy: settings.policy,
            pages: BTreeMap::new(),
            peers: BTreeSet::new(),
            local: None,
            foreign: Vec::new(),
            clock_reliable: settings.clock_reliable,
            failure: None,
        };
        engine.open_host()?;
        // What the node asks for meanwhile waits for `run`.
        engine.scan(false);
        engine.resolver.refresh(engine.host.as_ref());
        Ok(engine)
    }

    /// Opens the node once certificate and graph are there; until then records
    /// what is missing. Unreadable state is an error.
    fn open_host(&mut self) -> Result<(), EngineError> {
        if self.host.is_some() {
            return Ok(());
        }
        let Some(mut identity) = self.state.identity()? else {
            self.failure = Some("certificate_pending");
            return Ok(());
        };
        let enrollment: Enrollment = self.state.enrollment()?.ok_or(StateError::Damaged("pin"))?;
        let Loaded::Graph(stored) = self.state.load()? else {
            self.failure = Some("graph_missing");
            return Ok(());
        };
        let mut renewed = self.state.renewed_identity()?;
        // A certificate with another role cannot be staged: it takes over now.
        // The control plane delivers it after the graph that lists it (§2.6).
        let changed = renewed
            .as_ref()
            .and_then(|next| role_change(&identity, next));
        if let (Some(generation), Some(next)) = (changed, renewed.take_if(|_| changed.is_some())) {
            self.state.identity_switched(generation)?;
            identity = next;
        }
        let identity = self.keyring.keep(identity);
        let pages = stored
            .pages
            .iter()
            .map(|page| (mesh_native_graph::page_hash(page), page.clone()))
            .collect();
        let mut config = HostConfig {
            clock_reliable: self.clock_reliable,
            ..HostConfig::default()
        };
        config.router.metric_mode = self.policy.metric_mode();
        let platform = Arc::new(SystemPlatform::new(
            Arc::clone(&self.state),
            self.routes.clone(),
        ));
        let store = NetworkState::open(&self.dir)?;
        let opened = self
            .clock
            .run(|env| Host::open(identity, enrollment, stored, config, platform, store, env));
        let mut host = match opened {
            Ok(host) => host,
            Err(error) => {
                self.failure = Some(match error {
                    HostError::Graph(_) => "graph_rejected",
                    _ => "certificate_refused",
                });
                return Ok(());
            }
        };
        // After every start: the renewed certificate waits for the graph anew.
        if let Some(next) = renewed {
            let next = self.keyring.keep(next);
            if self
                .clock
                .run(|env| host.stage_identity(env, next))
                .is_err()
            {
                self.failure = Some("certificate_refused");
            } else {
                self.failure = None;
            }
        } else {
            self.failure = None;
        }
        self.pages = pages;
        self.host = Some(host);
        Ok(())
    }

    /// Takes a delivered certificate: the one in use stays until the graph
    /// lets the new one take over.
    fn certificate(&mut self, bytes: &[u8]) -> Result<(), EngineError> {
        self.state.set_certificate(bytes)?;
        if self.host.is_none() {
            return self.open_host();
        }
        let Some(next) = self.state.renewed_identity()? else {
            return Ok(());
        };
        let next = self.keyring.keep(next);
        if let Some(host) = self.host.as_mut() {
            self.clock.run(|env| host.stage_identity(env, next))?;
        }
        Ok(())
    }

    /// Stops answering the previous static key once the graph has dropped the
    /// rotation (§2.6 point 4), also while the host still supplies that key.
    fn end_rotation(&mut self) {
        if !self.host.as_ref().is_some_and(Host::transition_over) {
            return;
        }
        if self.forget_previous().is_err() {
            self.failure = Some("state_unwritable");
        }
    }

    fn forget_previous(&mut self) -> Result<(), EngineError> {
        self.state.forget_previous()?;
        let Some(identity) = self.state.identity()? else {
            return Ok(());
        };
        let identity = self.keyring.keep(identity);
        if let Some(host) = self.host.as_mut() {
            self.clock.run(|env| host.stage_identity(env, identity))?;
        }
        Ok(())
    }

    /// Adopts a delivered graph, in the running node or, without one, on disk.
    fn graph(&mut self, manifest: &[u8], new: &[Vec<u8>]) -> Result<(), EngineError> {
        let pages = delivery::assemble(&self.pages, manifest, new)?;
        let parts: Vec<&[u8]> = pages.values().map(Vec::as_slice).collect();
        match self.host.as_mut() {
            Some(host) => {
                let applied = self.clock.run(|env| {
                    let applied = host.apply_graph(env, manifest, &parts);
                    // The refresh asked for has been answered either way.
                    host.refresh_done(env, true);
                    applied
                });
                applied?;
                self.pages = pages;
                Ok(())
            }
            None => {
                adopt_graph(&self.dir, self.clock_reliable, manifest, &parts)?;
                self.pages = pages;
                self.open_host()
            }
        }
    }

    /// Reads the machine's addresses and routes again; on a change, or when
    /// told of one, the probing layer and the routes follow. What cannot be
    /// read stays as it was.
    fn scan(&mut self, told: bool) {
        match self.tunnel.foreign_routes() {
            Ok(foreign) => self.foreign = foreign,
            Err(error) => warn("routes", &error.to_string()),
        }
        let local = match self.tunnel.local_networks() {
            Ok(local) => local,
            Err(error) => return warn("interfaces", &error.to_string()),
        };
        let changed = told || self.local.as_ref() != Some(&local);
        let sources = LocalSources {
            port4: self.carriers.port4(),
            port6: self.carriers.port6(),
            interfaces: local.iter().map(|&(address, _)| address).collect(),
        };
        let on_link = local
            .iter()
            .map(|&(address, prefix)| Net::new(address, prefix))
            .collect();
        self.local = Some(local);
        if let Some(host) = self.host.as_mut() {
            self.clock.run(|env| {
                host.set_local_sources(env, sources);
                host.set_filter(env, Vec::new(), on_link);
                if changed {
                    host.network_changed(env);
                }
            });
        }
        self.sync_routes();
    }

    /// Makes the routes into the interface those of the graph, less what
    /// overlaps a network of this machine.
    fn sync_routes(&mut self) {
        let Some(local) = &self.local else {
            return;
        };
        let wanted = self.host.as_ref().map(Host::tunnel_routes);
        let wanted = self.policy.system_routes(wanted.unwrap_or_default());
        self.routes
            .sync(&self.tunnel, &wanted, local, &self.foreign);
    }

    /// Carries out what the node asked for.
    async fn drain(&mut self, notices: Option<&mpsc::Sender<Notice>>) {
        while let Some(output) = self.host.as_mut().and_then(Host::poll_output) {
            match output {
                HostOutput::Carrier(output) => self.carrier(output).await,
                HostOutput::Event(Event::Packet { packet, .. }) => {
                    // A packet the interface refuses is a dropped packet.
                    if self.policy.accepts_from(&packet) {
                        let _ = self.tunnel.send(&packet).await;
                    }
                }
                HostOutput::Event(Event::SessionUp { peer } | Event::PathChanged { peer, .. }) => {
                    self.peers.insert(peer);
                }
                HostOutput::Event(_) | HostOutput::Report(_) => {}
                HostOutput::RefreshGraph | HostOutput::RefreshPage { .. } => {
                    // A full channel already holds the same request.
                    let _ = notices.map(|notices| notices.try_send(Notice::RefreshGraph));
                }
                HostOutput::IdentitySwitched { generation } => {
                    if self.state.identity_switched(generation).is_err() {
                        self.failure = Some("state_unwritable");
                    }
                }
                HostOutput::StoreFailed => self.failure = Some("state_unwritable"),
            }
        }
    }

    /// Nothing of the carriers goes to an address behind the interface: the
    /// tunnel would run inside itself (§8.2 point 6).
    async fn carrier(&mut self, output: Output) {
        match output {
            Output::Transmit { to, .. } if self.routes.covers(to.ip()) => {}
            Output::Connect { connection, to } if self.routes.covers(to.ip()) => {
                if let Some(host) = self.host.as_mut() {
                    self.clock.run(|env| {
                        host.with_manager(env, |manager, env| manager.tcp_closed(env, connection));
                    });
                }
            }
            Output::Transmit { to, datagram } => self.carriers.transmit(to, &datagram).await,
            Output::Connect { connection, to } => self.carriers.streams.connect(connection, to),
            Output::Stream { connection, bytes } => self.carriers.streams.send(connection, bytes),
            Output::Disconnect { connection } => self.carriers.streams.close(connection),
            // The host keeps events to itself.
            Output::Event(_) => {}
        }
    }

    /// Serves the network until [`Command::Stop`], the end of `commands` or a
    /// failure of the interface. Sessions are closed and routes removed however
    /// it ends.
    pub async fn run(
        mut self,
        mut commands: mpsc::Receiver<Command>,
        notices: mpsc::Sender<Notice>,
    ) -> io::Result<()> {
        let result = self.serve(&mut commands, &notices).await;
        self.close().await;
        result
    }

    async fn serve(
        &mut self,
        commands: &mut mpsc::Receiver<Command>,
        notices: &mpsc::Sender<Notice>,
    ) -> io::Result<()> {
        // One byte more than fits, so that a larger packet is seen as such.
        let mut packet = vec![0; usize::from(INTERFACE_MTU) + 1];
        let mut scan = Instant::now() + SCAN_EVERY;
        loop {
            self.drain(Some(notices)).await;
            self.resolver.refresh(self.host.as_ref());
            let now = self.clock.now();
            let due = self
                .host
                .as_ref()
                .and_then(|host| host.next_deadline(now))
                .and_then(|at| {
                    self.clock
                        .epoch
                        .checked_add(std::time::Duration::from_millis(at.0))
                })
                .map_or(scan, |at| at.min(scan));
            tokio::select! {
                command = commands.recv() => match command {
                    None | Some(Command::Stop) => return Ok(()),
                    Some(command) => self.command(command),
                },
                read = self.tunnel.recv(&mut packet) => {
                    let length = read?;
                    eprintln!("DBG engine read {length} {:?}", &packet[..length.min(20)]);
                    if length <= usize::from(INTERFACE_MTU) {
                        self.outgoing(&packet[..length]).await;
                    }
                }
                () = self.resolver.changed() => {}
                received = self.carriers.receive() => self.received(received),
                () = tokio::time::sleep_until(due) => {
                    if Instant::now() >= scan {
                        scan = Instant::now() + SCAN_EVERY;
                        self.scan(false);
                        self.end_rotation();
                    }
                    if let Some(host) = self.host.as_mut() {
                        self.clock.run(|env| host.tick(env));
                    }
                }
            }
        }
    }

    /// One packet read from the interface: a query to the resolver address
    /// is answered here, anything else goes to its member.
    async fn outgoing(&mut self, packet: &[u8]) {
        if let Some(replies) = self.resolver.handle(packet) {
            for reply in replies {
                // A packet the interface refuses is a dropped packet.
                let _ = self.tunnel.send(&reply).await;
            }
        } else if !self.policy.accepts_to(packet) {
            // A subnet that is not accepted has no member.
        } else if let Some(host) = self.host.as_mut() {
            // What finds no member is dropped.
            let sent = self.clock.run(|env| host.send_packet(env, packet));
            eprintln!("DBG engine send_packet ok={}", sent.is_ok());
        }
    }

    fn command(&mut self, command: Command) {
        match command {
            Command::Certificate(bytes, reply) => {
                let result = self.certificate(&bytes);
                self.sync_routes();
                // Nobody waiting for the answer is no failure.
                let _ = reply.send(result);
                self.scan_new_host();
            }
            Command::Graph {
                manifest,
                pages,
                reply,
            } => {
                let result = self.graph(&manifest, &pages);
                self.sync_routes();
                let _ = reply.send(result);
                self.scan_new_host();
            }
            Command::RefreshFailed => {
                if let Some(host) = self.host.as_mut() {
                    self.clock.run(|env| host.refresh_done(env, false));
                }
            }
            Command::Request {
                parameters,
                instance_id,
                reply,
            } => {
                let request = enrollment_request(&self.state, &parameters, &instance_id);
                let _ = reply.send(request);
            }
            Command::Status(reply) => {
                let _ = reply.send(self.status());
            }
            Command::NetworkChanged => {
                self.scan(true);
            }
            Command::Stop => {}
        }
    }

    /// A node that was just opened has not seen the machine's addresses.
    fn scan_new_host(&mut self) {
        if self.host.is_some() {
            self.scan(false);
        }
    }

    fn received(&mut self, received: Received) {
        let Some(host) = self.host.as_mut() else {
            // Dropping an accepted connection closes it.
            return;
        };
        self.carriers.deliver(received, host, &self.clock);
    }

    /// §13.9: SessionClose on every session, then the port and routes go.
    async fn close(mut self) {
        if let Some(host) = self.host.as_mut() {
            self.clock.run(|env| {
                host.with_manager(env, |manager, env| manager.close_sessions(env));
                host.persist(env, true);
            });
        }
        self.drain(None).await;
        self.carriers.streams.stop_listening().await;
        self.routes.clear(&self.tunnel);
    }
}
