//! The socket driver of one network (feature `runtime`): TCP and UDP
//! connections (spec §3.1, §3.2), dialing the configured peers again after a
//! loss, listening on full nodes, the handshake budget and the timers of
//! [`Node`]. IP packets come in and go out through two channels, so the
//! standalone node can attach a virtual interface and the client its own
//! TCP/IP stack.
//!
//! Every connection has a reader and a writer task; the node itself lives
//! in one task, so it needs no locks.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch, Notify};
use tokio::time::{interval, sleep, timeout, MissedTickBehavior};

use crate::config::{
    CustomPath, HostGroupUpdate, MeshSettings, PathTarget, PeerEndpoint, Role, RoutePolicy,
    SecurityMode, Transport,
};
use crate::direct;
use crate::dns::{DnsSettings, Names};
use crate::link::{self, Admission, CloseReason, HandshakeBudget, Refusal, Ticket};
use crate::nat::{self, Endpoint};
use crate::net::IpNet;
use crate::node::{Action, ConnId, Counters, Node, RefusalInfo, SyncOversize, WITHDRAW_WAIT};
use crate::paths::PathStatus;
use crate::routes::PeerId;
use crate::secure::noise::KeyPair;
use crate::stun::{self, Sample};
use crate::wire::tcp::{encode_frame, FrameDecoder};
use crate::wire::udp::{self, Datagram};

/// First delay before dialing a peer again.
pub const REDIAL_MIN: Duration = Duration::from_secs(1);
/// Longest delay before dialing a peer again.
pub const REDIAL_MAX: Duration = Duration::from_secs(30);
/// A connection that lasted this long resets the dial delay.
const STABLE: Duration = Duration::from_secs(30);
/// First delay before dialing a peer this node refused for a static key
/// off the native key list (spec §8.3.1 rule 5).
pub const REFUSED_MIN: Duration = Duration::from_secs(5);
/// Longest delay before dialing such a peer again.
pub const REFUSED_MAX: Duration = Duration::from_secs(5 * 60);
/// Whether the hole punching writes its steps to stderr: the environment
/// variable `ANIXOPS_MESH_DEBUG` names `punch` (spec §20.3.1 item 7). Only
/// addresses, counts and results are written, never keys.
fn punch_debug() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        std::env::var("ANIXOPS_MESH_DEBUG")
            .is_ok_and(|value| value.split(',').any(|word| word.trim() == "punch"))
    })
}

macro_rules! punch_log {
    ($($arg:tt)*) => {
        if punch_debug() {
            eprintln!("mesh: debug: punch: {}", format_args!($($arg)*));
        }
    };
}

/// A client waits this long for Sack; an ordinary dial never sends Syn again
/// (spec §3.2), a hole punching one does ([`direct::PUNCH_SYN_RESEND`]).
pub const SACK_TIMEOUT: Duration = Duration::from_secs(3);
/// Connection attempts that wait for another connection's session try again
/// after this long (spec §8.1).
const WAIT_FOR_SESSION_RETRY: Duration = Duration::from_millis(500);
/// Tries before such a connection is closed and redialled.
const WAIT_FOR_SESSION_TRIES: u32 = 20;
/// UDP sessions one listening socket keeps.
pub const MAX_UDP_SESSIONS: usize = 4096;
/// Packets queued for one connection before new ones are dropped.
const CONN_QUEUE: usize = 256;
/// Events queued for the node task.
const EVENT_QUEUE: usize = 4096;
/// Largest datagram read.
const MAX_DATAGRAM: usize = 65_535;
/// How long one candidate of a direct connection attempt may take to
/// connect (spec §20.2 step 2).
const DIRECT_CONNECT_TIMEOUT: Duration = SACK_TIMEOUT;
/// How long a punch socket takes a Syn from an address a member asked it to
/// punch towards (spec §20.3, "我方设计").
const PUNCH_ALLOW: Duration = Duration::from_secs(30);
/// Addresses one punch socket takes a Syn from at the same time.
const MAX_ALLOWED: usize = 16;
/// Dials from one shared UDP socket that wait for their Sack at once.
const MAX_PENDING_DIALS: usize = 64;
/// How long a session set up from a shared socket waits for the node to
/// finish the handshake before the attempt counts as failed.
const HANDSHAKE_WAIT: Duration = Duration::from_secs(8);
/// Waits for the answers of one STUN measurement: the requests go out again
/// after each.
const STUN_WAITS: [Duration; 3] = [
    Duration::from_millis(500),
    Duration::from_millis(1000),
    Duration::from_millis(1500),
];

/// Binding requests in flight, by transaction: where the answer goes (a
/// measurement's channel and the server's place in it).
type StunWaiters =
    Arc<std::sync::Mutex<HashMap<stun::TransactionId, (mpsc::Sender<(usize, SocketAddr)>, usize)>>>;

/// Sockets bound before the driver starts, so a caller can learn the ports
/// (a configured port 0) and fail early on a port in use.
pub struct Listeners {
    tcp: Vec<TcpListener>,
    /// Shared with the direct connector, which sends hole punching packets
    /// from them (spec §20.2 step 3).
    udp: Vec<Arc<UdpSocket>>,
}

impl Listeners {
    /// Binds every `listen` entry of a full node; access nodes listen on
    /// nothing (spec §1.3).
    pub async fn bind(settings: &MeshSettings) -> io::Result<Self> {
        let mut listeners = Self {
            tcp: Vec::new(),
            udp: Vec::new(),
        };
        if settings.role != Role::Full {
            return Ok(listeners);
        }
        for listen in &settings.listen {
            let address = SocketAddr::new(
                listen.address.unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
                listen.port,
            );
            match listen.transport {
                Transport::Tcp => listeners.tcp.push(TcpListener::bind(address).await?),
                Transport::Udp => listeners
                    .udp
                    .push(Arc::new(UdpSocket::bind(address).await?)),
            }
        }
        Ok(listeners)
    }

    /// The bound addresses, TCP first.
    pub fn local_addrs(&self) -> io::Result<Vec<(Transport, SocketAddr)>> {
        let mut out = Vec::new();
        for listener in &self.tcp {
            out.push((Transport::Tcp, listener.local_addr()?));
        }
        for socket in &self.udp {
            out.push((Transport::Udp, socket.local_addr()?));
        }
        Ok(out)
    }
}

/// What the driver reports to whoever runs it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub peer_id: u32,
    pub neighbours: Vec<u32>,
    /// Node ID, next hop and hop count of every reachable node.
    pub routes: Vec<(u32, u32, u32)>,
    pub counters: Counters,
    /// Oversized synchronisations, the last of each kind (spec §11.2,
    /// §12.2).
    pub sync_oversize: SyncOversize,
    /// This node's ID is taken and it changed ID less than ten minutes
    /// ago, so it only warns (spec §12.3).
    pub duplicate_id: bool,
    /// Subnets to route into the interface: accepted, not overlapping this
    /// machine's networks, within `routing.system_routes`. Empty until
    /// those networks were read once ([`Snapshot::local_networks_read`]).
    pub system_routes: Vec<IpNet>,
    /// The networks of this machine's other interfaces were read at least
    /// once. Until then no subnet is installed, so that a local network
    /// is never taken into the mesh (spec §15.4).
    pub local_networks_read: bool,
    /// This node's static public key in the network; `None` in the
    /// default mode, which has none.
    pub static_key: Option<[u8; 32]>,
    /// A managed network whose native key list lacks this node: no links
    /// are opened (spec §8.3.1 rule 1).
    pub waiting_for_native_keys: bool,
    /// The last peer refused for a key off the native key list.
    pub not_native: Option<u32>,
    /// The last handshake that did not complete, or unencrypted traffic
    /// refused, with the peer's address (spec §5.2 rule 6).
    pub refusal: Option<RefusalInfo>,
    /// Every reachable member, by node ID (requirement R16).
    pub members: Vec<Member>,
    /// Subnets refused from the members' current advertisements (R16, R17).
    pub rejected_advertisements: u64,
    /// Accepted subnets that overlap this node's own networks: kept, but
    /// neither routed nor installed (R17, spec §15.4).
    pub overlaps: Vec<IpNet>,
    /// Those of `overlaps` that overlap another mesh program's route
    /// rather than a network of this machine (spec §15.4).
    pub foreign_overlaps: Vec<IpNet>,
    /// Members that claim one of this node's virtual addresses (R29).
    pub address_conflicts: Vec<(u32, IpAddr)>,
    /// The intranet name list (R28): the names the status shows, and the
    /// answers for the engine's split DNS ([`Names::answer`]).
    pub names: Option<Arc<Names>>,
    /// The custom paths and their states, in configuration order (spec
    /// §17.2.7).
    pub paths: Vec<PathStatus>,
    /// What this node advertises now (field 5), host group ranges
    /// included (spec §15.7).
    pub advertising: Vec<IpNet>,
    /// Ordinary routes and backbone summaries sharing the migration budget.
    pub other_advertisements: usize,
    /// Host group ranges this node advertises as the standby gateway
    /// because the gateway is not online (spec §15.7 rule 5).
    pub standing_in: Vec<IpNet>,
    /// The node is stopping: it withdrew its advertisements and closes its
    /// connections [`WITHDRAW_WAIT`] later (spec §15.7 rule 6).
    pub withdrawing: bool,
    /// The other regions' summary prefixes this border node carries
    /// ([`Border`]); empty on other nodes.
    pub border: Vec<IpNet>,
    /// Prefixes this node would advertise that route information does not
    /// carry (limit of 256 entries); see [`Node::left_out_subnets`].
    pub left_out_subnets: usize,
    /// Routable subnets not installed because [`Snapshot::system_routes`]
    /// is full.
    pub system_routes_truncated: usize,
    /// Members announcing another static key than the one bound to their
    /// node ID (spec §12.3).
    pub refused_key_changes: Vec<u32>,
    /// This node's instance ID in the network, as a UUID text.
    pub instance: String,
    /// This node's NAT as measured (spec §20.1); `None` before the first
    /// snapshot of a running node.
    pub nat: Option<NatStatus>,
    /// The route policy in force (`routing.policy`, `mesh_set_policy`
    /// applied).
    pub route_policy: RoutePolicy,
}

/// One reachable member, as [`Snapshot::members`] lists it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Member {
    pub peer_id: u32,
    /// Its instance ID, as a UUID text; empty before its route information
    /// arrived.
    pub instance: String,
    /// The host name it advertises, if any.
    pub hostname: Option<String>,
    /// Its virtual addresses, as accepted.
    pub addresses: Vec<IpAddr>,
    /// The subnets it advertises, as accepted.
    pub subnets: Vec<IpNet>,
    /// Node IDs of the relays on the path, first hop first; empty for a
    /// direct connection.
    pub via: Vec<u32>,
    /// 1 for a direct connection.
    pub hops: u32,
    /// The fewest hops to it, whatever the path policy; the driver picks
    /// among the advertisers of a subnet by this count (spec §15.2), while
    /// `hops` and `via` follow the policy's path.
    pub fewest_hops: u32,
    /// Round-trip time to a direct neighbour, in milliseconds; for a member
    /// reached through relays the sum of the latencies of the edges along
    /// the shown path. `None` before the first keep-alive answer and when
    /// any edge is unmeasured (`mesh-status.md`, `members[].latencyMs`).
    pub latency_ms: Option<u32>,
    /// `tcp` or `udp`: the transport of the direct link to this member
    /// (the one with the lower round-trip time when both exist); `None` for
    /// a member shown as reached through relays.
    pub transport: Option<&'static str>,
    /// `auto`, `custom`, `first_hop_only` or `fallback`: the state of the
    /// custom path to this member, if it has one (`mesh-status.md`,
    /// `members[].pathState`).
    pub path_state: &'static str,
    /// The node that path names as unreachable.
    pub unreachable: Option<IpAddr>,
    /// The direct connection attempts to this member (spec §20.2); `None`
    /// for a member this node has no record of yet (`mesh-status.md`,
    /// `members[].direct`).
    pub direct: Option<DirectInfo>,
}

/// What the status shows of this node's NAT (spec §20.1;
/// `mesh-status.md`, `self.nat`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NatStatus {
    /// `unknown`, `open`, `cone` or `symmetric`.
    pub class: &'static str,
    /// The `NatType` value announced in the route information (spec §2.2).
    pub code: i32,
    pub mapped_v4: Option<SocketAddr>,
    pub mapped_v6: Option<SocketAddr>,
    /// Unix time of the last measurement, in seconds.
    pub checked_at: Option<i64>,
}

/// What the status shows of this node's own attempts to connect to a
/// member directly (`mesh-status.md`, `members[].direct`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectInfo {
    /// `connected`, `trying`, `backoff`, `disabled` or `not_attempted`.
    pub state: &'static str,
    /// Why, when there is a reason: `peer_disable_p2p`, `local_disable_p2p`, `no_candidates`,
    /// `all_candidates_failed`, `rpc_failed`, `connection_ended`,
    /// `on_demand_idle`, `no_route_info`, `queued`, `symmetric_nat`,
    /// `punch_failed`, `punch_no_socket`, `punch_select_failed`,
    /// `punch_cone_failed` or `nat_unknown`.
    pub reason: Option<&'static str>,
    /// Failed attempts in a row.
    pub failures: u32,
    /// `listener` or `punch`: how the connection that is up came up, when
    /// this node knows.
    pub method: Option<&'static str>,
}

enum Event {
    Opened {
        conn: ConnId,
        writer: mpsc::Sender<Vec<u8>>,
        closer: Arc<Notify>,
        /// The source of a connection a peer opened.
        inbound: Option<(SocketAddr, link::Transport)>,
        /// The transport of the connection, whichever side opened it.
        transport: link::Transport,
        /// For a connection a dial task opened: set when the node refuses
        /// the peer as not native, so that the task backs off.
        refused: Option<Arc<AtomicBool>>,
        /// The peer's underlay address, for the refusal records and their
        /// warnings.
        remote: Option<SocketAddr>,
        /// For a connection a direct connection attempt opened: set once
        /// the node finished the handshake, so that the attempt knows it
        /// succeeded.
        up: Option<Arc<AtomicBool>>,
    },
    /// The address the dial task of `peer` (its place in the peer list)
    /// connects to: a known member address for the handshake budget.
    Dialing {
        peer: usize,
        address: IpAddr,
    },
    Packet {
        conn: ConnId,
        packet: Vec<u8>,
    },
    Closed {
        conn: ConnId,
    },
    /// The task of a direct connection attempt ended: `connected` when a
    /// connection to the member came up.
    DirectFinished {
        peer: u32,
        attempt: u64,
        connected: bool,
    },
    /// A NAT measurement ended (spec §20.1): the servers that answered.
    StunDone {
        endpoint: Endpoint,
        round: u64,
        samples: Vec<Sample>,
    },
    /// A punch socket closed itself after standing idle.
    PunchClosed {
        id: u32,
    },
}

struct Open {
    writer: mpsc::Sender<Vec<u8>>,
    closer: Arc<Notify>,
    ticket: Option<Ticket>,
    refused: Option<Arc<AtomicBool>>,
    remote: Option<SocketAddr>,
    transport: link::Transport,
    up: Option<Arc<AtomicBool>>,
}

#[derive(Clone)]
struct Shared {
    events: mpsc::Sender<Event>,
    next_conn: Arc<AtomicU64>,
    /// The answers the UDP sockets hand to the NAT measurements.
    stun: StunWaiters,
    /// `node.p2p`: with `false` the UDP listeners answer no STUN request
    /// (spec §20.1.1).
    p2p: bool,
}

impl Shared {
    fn conn_id(&self) -> ConnId {
        self.next_conn.fetch_add(1, Ordering::Relaxed)
    }
}

fn unix_now() -> (i64, i32) {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    (
        i64::try_from(since.as_secs()).unwrap_or(i64::MAX),
        i32::try_from(since.subsec_nanos()).unwrap_or(0),
    )
}

fn random_u32(rng: &dyn SecureRandom) -> u32 {
    let mut bytes = [0u8; 4];
    let _ = rng.fill(&mut bytes);
    u32::from_le_bytes(bytes)
}

fn random_u64(rng: &dyn SecureRandom) -> u64 {
    let mut bytes = [0u8; 8];
    let _ = rng.fill(&mut bytes);
    u64::from_le_bytes(bytes)
}

/// How [`run`] talks to the virtual interface and its owner.
pub struct Channels {
    /// IP packets for the mesh.
    pub from_interface: mpsc::Receiver<Vec<u8>>,
    /// IP packets for this node.
    pub to_interface: mpsc::Sender<Vec<u8>>,
    /// The state after every timer tick.
    pub snapshots: watch::Sender<Snapshot>,
    /// The networks of this machine's other interfaces: advertised subnets
    /// that overlap them are neither routed nor installed (spec §15.4).
    /// `None` while they could not be read yet: then no subnet is installed
    /// ([`Snapshot::system_routes`] stays empty).
    pub local_networks: watch::Receiver<Option<Vec<IpNet>>>,
    /// A new `network.native_keys` for a managed network, applied without
    /// a restart (spec §8.3.1). The settings carry the value at start; a
    /// value the receiver has not seen yet when the driver starts is
    /// applied at once.
    pub native_keys: watch::Receiver<Option<Vec<[u8; 32]>>>,
    /// A new `dns` section, applied without a restart (R28). The settings
    /// carry the value at start; a value the receiver has not seen yet when
    /// the driver starts is applied at once.
    pub dns: watch::Receiver<DnsSettings>,
    /// A new list of custom paths, already validated, which replaces the
    /// current one at once (spec §17.2.8). The settings carry the value at
    /// start; a value not seen yet is applied at once.
    pub paths: watch::Receiver<Vec<CustomPath>>,
    /// A new route policy (`mesh_set_policy`), applied without a restart:
    /// the routes are worked out again. The settings carry the value at
    /// start; a value not seen yet is applied at once.
    pub route_policy: watch::Receiver<RoutePolicy>,
    /// New `host_groups` and the ranges among them this machine cannot
    /// carry, applied without a restart (spec §15.7). The settings carry
    /// the value at start; a value not seen yet is applied at once.
    pub host_groups: watch::Receiver<HostGroupUpdate>,
    /// Advertised subnets the user routes through the mesh although they
    /// overlap a network of this machine (`mesh_set_subnet_route`,
    /// spec §15.4); the value at start applies too.
    pub route_overrides: watch::Receiver<Vec<IpNet>>,
    /// Routes other mesh programs' virtual interfaces carry on this
    /// machine, as the system selects them: handled like `local_networks`
    /// and reported apart (spec §15.4).
    pub foreign_routes: watch::Receiver<Vec<IpNet>>,
    /// Stops the node when it turns true. A node that advertises subnets
    /// first withdraws them and keeps running for [`WITHDRAW_WAIT`] (spec
    /// §15.7 rule 6); the caller should allow for that.
    pub shutdown: watch::Receiver<bool>,
    /// A border node's side of the backbone; `None` on other nodes.
    pub border: Option<Border>,
}

/// What a border node exchanges with the backbone (spec §15.6, §17.3).
pub struct Border {
    /// The other regions' summary prefixes to carry: advertised to the
    /// members, packets to them go to `to_backbone`. Empty withdraws them.
    pub prefixes: watch::Receiver<Vec<IpNet>>,
    /// IP packets from this network for another region.
    pub to_backbone: mpsc::Sender<Vec<u8>>,
    /// IP packets the backbone delivered for this network; their sources
    /// must lie in `prefixes`. Shared, so that the channel outlives a
    /// restart of either side: the running driver holds the lock.
    pub from_backbone: Arc<tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>>,
}

/// An update from the local host forwarding owner of this exact driver.
pub struct MigrationRoutes {
    /// Strictly increasing mutation sequence for this driver's lifetime.
    pub generation: u64,
    /// Prefixes the host has actually made reachable. An empty set revokes
    /// the existing migration advertisements and their source admission.
    pub prefixes: Vec<IpNet>,
    /// Completes after the driver has applied the update and published its
    /// resulting snapshot, or returns the reason it rejected the update.
    pub applied: oneshot::Sender<Result<(), &'static str>>,
}

/// The single mutation owner for a driver's migration routes.
pub struct MigrationRouteSender {
    sender: mpsc::Sender<MigrationRoutes>,
    generation: u64,
}

/// Read-only observations are provisional and must be explicitly rechecked
/// immediately before and after host changes.
#[derive(Clone)]
pub struct LegacyWitnessHandle {
    requests: mpsc::Sender<LegacyWitnessRequest>,
    managed_requests: mpsc::Sender<ManagedWitnessRequest>,
}

pub struct LegacyWitnessServer {
    requests: mpsc::Receiver<LegacyWitnessRequest>,
    managed_requests: mpsc::Receiver<ManagedWitnessRequest>,
}

struct LegacyWitnessRequest {
    prefixes: Vec<IpNet>,
    reply: oneshot::Sender<Option<LegacyWitness>>,
}

#[derive(PartialEq, Eq)]
pub struct LegacyWitness {
    pub revision: u64,
    pub paths: Vec<crate::node::LegacySubnetPath>,
}

struct ManagedWitnessRequest {
    prefixes: Vec<IpNet>,
    reply: oneshot::Sender<Option<ManagedWitness>>,
}

/// Facts from managed routing, not an authorization or signed binding of
/// a route-info instance claim to the advertised key.
#[derive(PartialEq, Eq)]
pub struct ManagedWitness {
    pub revision: u64,
    pub paths: Vec<crate::node::ManagedSubnetPath>,
}

impl LegacyWitnessServer {
    pub fn channel() -> (LegacyWitnessHandle, Self) {
        let (requests, receiver) = mpsc::channel(1);
        let (managed_requests, managed_receiver) = mpsc::channel(1);
        (
            LegacyWitnessHandle {
                requests,
                managed_requests,
            },
            Self {
                requests: receiver,
                managed_requests: managed_receiver,
            },
        )
    }
}

impl LegacyWitnessHandle {
    /// A revision compares successive observations; it is not a live
    /// invalidation signal. Re-observe and compare the complete result.
    pub async fn observe(&self, prefixes: Vec<IpNet>) -> Option<LegacyWitness> {
        if prefixes.len() > crate::routes::MAX_SUBNETS_PER_PEER {
            return None;
        }
        let (reply, result) = oneshot::channel();
        self.requests
            .send(LegacyWitnessRequest { prefixes, reply })
            .await
            .ok()?;
        result.await.ok()?
    }

    /// Re-observation compares selected and adjacent-link facts only. The
    /// returned sequence cannot detect changes between observations.
    pub async fn observe_managed(&self, prefixes: Vec<IpNet>) -> Option<ManagedWitness> {
        if prefixes.len() > crate::routes::MAX_SUBNETS_PER_PEER {
            return None;
        }
        let (reply, result) = oneshot::channel();
        self.managed_requests
            .send(ManagedWitnessRequest { prefixes, reply })
            .await
            .ok()?;
        result.await.ok()?
    }
}

impl MigrationRouteSender {
    pub fn new(sender: mpsc::Sender<MigrationRoutes>) -> Self {
        Self {
            sender,
            generation: 0,
        }
    }

    /// Replace the complete installed set, or revoke it with an empty set.
    /// Every attempt consumes a generation, including rejected or lost ones.
    pub async fn replace(&mut self, prefixes: Vec<IpNet>) -> Result<(), &'static str> {
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or("migration generation exhausted")?;
        let (applied, result) = oneshot::channel();
        self.sender
            .send(MigrationRoutes {
                generation: self.generation,
                prefixes,
                applied,
            })
            .await
            .map_err(|_| "migration driver closed")?;
        result
            .await
            .map_err(|_| "migration update not acknowledged")?
    }
}

/// Runs one network until `shutdown` turns true.
pub async fn run(
    settings: MeshSettings,
    static_key: KeyPair,
    listeners: Listeners,
    channels: Channels,
) -> io::Result<()> {
    run_with_migration(settings, static_key, listeners, channels, None).await
}

/// Runs a network with an optional local channel for installed migration routes.
pub async fn run_with_migration(
    settings: MeshSettings,
    static_key: KeyPair,
    listeners: Listeners,
    channels: Channels,
    migration: Option<mpsc::Receiver<MigrationRoutes>>,
) -> io::Result<()> {
    run_with_migration_and_witness(settings, static_key, listeners, channels, migration, None).await
}

/// The witness channel is optional and never changes routing or transport.
pub async fn run_with_migration_and_witness(
    settings: MeshSettings,
    static_key: KeyPair,
    listeners: Listeners,
    channels: Channels,
    mut migration: Option<mpsc::Receiver<MigrationRoutes>>,
    witness: Option<LegacyWitnessServer>,
) -> io::Result<()> {
    let (mut witness_requests, mut managed_requests) = match witness {
        Some(server) => (Some(server.requests), Some(server.managed_requests)),
        None => (None, None),
    };
    let Channels {
        mut from_interface,
        to_interface,
        snapshots,
        mut local_networks,
        mut native_keys,
        mut dns,
        mut paths,
        mut route_policy,
        mut host_groups,
        mut route_overrides,
        mut foreign_routes,
        mut shutdown,
        border,
    } = channels;
    // Without a border the branches below never fire; the senders are kept
    // so that the receivers stay open.
    let (mut border_prefixes, to_backbone, from_backbone, _no_border) = match border {
        Some(border) => (
            border.prefixes,
            Some(border.to_backbone),
            border.from_backbone,
            None,
        ),
        None => {
            let (prefixes_tx, prefixes) = watch::channel(Vec::new());
            let (packets_tx, packets) = mpsc::channel(1);
            let packets = Arc::new(tokio::sync::Mutex::new(packets));
            (prefixes, None, packets, Some((prefixes_tx, packets_tx)))
        }
    };
    let mut from_backbone = from_backbone.lock_owned().await;
    // No receiver is marked unchanged here: one starts with its value seen
    // (made with the settings' value, or subscribed), so a value sent
    // after that and before the loop runs is newer than the settings and
    // is applied as soon as the loop runs. A `native_keys` list the panel
    // narrowed while the node started thus never goes unapplied.
    let rng = SystemRandom::new();
    let started = Instant::now();
    let peers = settings.peers.clone();
    let mut node = Node::new(settings, static_key, &rng, started)
        .map_err(|_| io::Error::other("mesh node keys could not be set up"))?;
    node.set_route_overrides(&route_overrides.borrow_and_update());
    node.set_foreign_routes(&foreign_routes.borrow_and_update());
    let mut local_read = false;
    if let Some(networks) = &*local_networks.borrow_and_update() {
        node.set_local_networks(networks);
        local_read = true;
    }
    let initial = border_prefixes.borrow_and_update().clone();
    if !initial.is_empty() {
        node.set_border(&initial, started);
    }
    if node.waits_for_native_keys() {
        // No listening, dialling or packets until the list holds this
        // node; the caller should not have bound listeners either.
        drop(listeners);
        publish(&snapshots, snapshot(&node, local_read));
        while !*shutdown.borrow_and_update() {
            if shutdown.changed().await.is_err() {
                break;
            }
        }
        return Ok(());
    }
    let (events, mut event_rx) = mpsc::channel(EVENT_QUEUE);
    let shared = Shared {
        events,
        next_conn: Arc::new(AtomicU64::new(1)),
        stun: StunWaiters::default(),
        p2p: node.settings().p2p,
    };
    // The listeners as bound (the ports of a configured port 0), for the
    // address list other members ask for, and the UDP sockets hole
    // punching packets are sent from (spec §20.2).
    node.set_listeners(&listeners.local_addrs().unwrap_or_default());
    let mut direct_driver = DirectDriver {
        shared: shared.clone(),
        endpoints: HashMap::new(),
        running: HashMap::new(),
    };
    // Aborted however `run` ends, even when its own task is aborted, so
    // that the listening sockets are freed.
    let mut tasks = AbortAll(Vec::new());
    for listener in listeners.tcp {
        tasks
            .0
            .push(tokio::spawn(accept_tcp(listener, shared.clone())));
    }
    for socket in listeners.udp {
        // The listener also dials and punches from itself (spec §20.2
        // step 3, §20.3), so the direct connector keeps its commands.
        let (cmds, cmd_rx) = mpsc::channel(64);
        if let Ok(address) = socket.local_addr() {
            direct_driver
                .endpoints
                .entry(Endpoint::Listener(address.port()))
                .or_insert_with(|| EndpointHandle {
                    socket: socket.clone(),
                    cmds,
                    task: None,
                });
        }
        tasks.0.push(tokio::spawn(serve_endpoint(
            socket,
            shared.clone(),
            EndpointKind::Listener,
            cmd_rx,
        )));
    }
    for (index, peer) in peers.into_iter().enumerate() {
        tasks.0.push(tokio::spawn(dial(
            peer,
            index,
            shared.clone(),
            native_keys.clone(),
        )));
    }

    let mut conns: HashMap<ConnId, Open> = HashMap::new();
    let mut budget = HandshakeBudget::new();
    // Addresses the dial tasks connect to, by peer.
    let mut dialed: HashMap<usize, IpAddr> = HashMap::new();
    // Outgoing connections waiting for a session another connection is
    // setting up: (connection, when to try again, tries so far).
    let mut waiting: Vec<(ConnId, Instant, u32)> = Vec::new();
    let mut ticks = interval(Duration::from_secs(1));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut warned = RefusalWarnings::default();
    // Set once the node withdrew its advertisements to stop: it closes
    // then (spec §15.7 rule 6).
    let mut closing_at: Option<Instant> = None;
    let mut migration_generation = None;
    let mut witness_revision = 0u64;
    let mut last_witness: Option<(Vec<IpNet>, Option<Vec<crate::node::LegacySubnetPath>>)> = None;
    let mut managed_revision = 0u64;
    let mut last_managed_witness: Option<(
        Vec<IpNet>,
        Option<Vec<crate::node::ManagedSubnetPath>>,
    )> = None;

    loop {
        // Relay handshakes due before the next tick (spec §9 retries).
        let wake_at = node
            .next_wake()
            .into_iter()
            .chain(waiting.iter().map(|(_, at, _)| *at))
            .min();
        tokio::select! {
            request = async {
                match managed_requests.as_mut() {
                    Some(requests) => requests.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(request) = request {
                    let paths = if local_read && closing_at.is_none() {
                        node.managed_subnet_paths(&request.prefixes).map(|paths| {
                            paths.into_iter().filter(|path| {
                                conns.get(&path.path.connection)
                                    .is_some_and(|open| !open.writer.is_closed())
                            }).collect()
                        })
                    } else {
                        None
                    };
                    let current = (request.prefixes, paths);
                    if last_managed_witness.as_ref() != Some(&current) {
                        let Some(next) = managed_revision.checked_add(1) else {
                            managed_requests = None;
                            continue;
                        };
                        managed_revision = next;
                        last_managed_witness = Some(current.clone());
                    }
                    let _ = request.reply.send(current.1.map(|paths| ManagedWitness {
                        revision: managed_revision,
                        paths,
                    }));
                } else {
                    managed_requests = None;
                }
            }
            request = async {
                match witness_requests.as_mut() {
                    Some(requests) => requests.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(request) = request {
                    let paths = if local_read && closing_at.is_none() {
                        node.legacy_subnet_paths(&request.prefixes).map(|paths| {
                            paths.into_iter().filter(|path| {
                                conns.get(&path.connection)
                                    .is_some_and(|open| !open.writer.is_closed())
                            }).collect()
                        })
                    } else {
                        None
                    };
                    let current = (request.prefixes, paths);
                    if last_witness.as_ref() != Some(&current) {
                        let Some(next) = witness_revision.checked_add(1) else {
                            // Never wrap and accidentally reuse an old observation.
                            witness_requests = None;
                            continue;
                        };
                        witness_revision = next;
                        last_witness = Some(current.clone());
                    }
                    let _ = request.reply.send(current.1.map(|paths| LegacyWitness {
                        revision: witness_revision,
                        paths,
                    }));
                } else {
                    witness_requests = None;
                }
            }
            changed = shutdown.changed(), if closing_at.is_none() => {
                if changed.is_err() || *shutdown.borrow() {
                    let now = Instant::now();
                    if !node.withdraw(now, unix_now()) {
                        break;
                    }
                    closing_at = Some(now + WITHDRAW_WAIT);
                    publish(&snapshots, snapshot(&node, local_read));
                }
            }
            _ = until(closing_at) => break,
            Ok(()) = host_groups.changed() => {
                let update = host_groups.borrow_and_update().clone();
                node.set_host_groups(update.groups, update.withheld, Instant::now());
                publish(&snapshots, snapshot(&node, local_read));
            }
            update = async {
                match migration.as_mut() {
                    Some(updates) => updates.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                // A closed channel invalidates every queued grant, even if
                // recv returned an item before reporting the closure.
                if update.is_none() || migration.as_ref().is_some_and(mpsc::Receiver::is_closed) {
                    migration = None;
                    let _ = node.set_migration_subnets(Vec::new(), Instant::now());
                    publish(&snapshots, snapshot(&node, local_read));
                } else if let Some(update) = update {
                    let result = if migration_generation.is_some_and(|last| update.generation <= last) {
                        Err("stale migration generation")
                    } else {
                        // Consume failed mutations too: a delayed retry must
                        // not overwrite a later replacement or revocation.
                        migration_generation = Some(update.generation);
                        if closing_at.is_some() && !update.prefixes.is_empty() {
                            Err("network is shutting down")
                        } else {
                            node.set_migration_subnets(update.prefixes, Instant::now())
                        }
                    };
                    if result.is_ok() {
                        publish(&snapshots, snapshot(&node, local_read));
                    }
                    let _ = update.applied.send(result);
                }
            }
            Ok(()) = local_networks.changed() => {
                // Once read, a later `None` keeps the networks known.
                if let Some(networks) = &*local_networks.borrow_and_update() {
                    node.set_local_networks(networks);
                    local_read = true;
                }
            }
            Ok(()) = border_prefixes.changed() => {
                let prefixes = border_prefixes.borrow_and_update().clone();
                node.set_border(&prefixes, Instant::now());
                publish(&snapshots, snapshot(&node, local_read));
            }
            Some(packet) = from_backbone.recv() => {
                // Refusals are counted by the node.
                let now = Instant::now();
                let _ = node.send_from_backbone(&packet, now);
                node.wake(&rng, now);
            }
            Ok(()) = foreign_routes.changed() => {
                node.set_foreign_routes(&foreign_routes.borrow_and_update());
            }
            Ok(()) = route_overrides.changed() => {
                node.set_route_overrides(&route_overrides.borrow_and_update());
            }
            Ok(()) = native_keys.changed() => {
                let keys = native_keys.borrow_and_update().clone();
                node.set_native_keys(keys, Instant::now());
                publish(&snapshots, snapshot(&node, local_read));
            }
            Ok(()) = dns.changed() => {
                let settings = dns.borrow_and_update().clone();
                node.set_dns(settings);
                publish(&snapshots, snapshot(&node, local_read));
            }
            Ok(()) = paths.changed() => {
                let list = paths.borrow_and_update().clone();
                node.set_paths(list, &rng, Instant::now());
                publish(&snapshots, snapshot(&node, local_read));
            }
            Ok(()) = route_policy.changed() => {
                let policy = *route_policy.borrow_and_update();
                node.set_route_policy(policy, Instant::now());
                publish(&snapshots, snapshot(&node, local_read));
            }
            event = event_rx.recv() => {
                let Some(event) = event else { break };
                let now = Instant::now();
                match event {
                    Event::Opened { conn, writer, closer, inbound, transport, refused, remote, up } => {
                        let mut open = Open { writer, closer, ticket: None, refused, remote, transport, up };
                        match inbound {
                            Some((address, transport)) => {
                                let member = dialed.values().any(|known| *known == address.ip());
                                match budget.admit(address, transport, member, now) {
                                    Admission::Dropped => {
                                        open.closer.notify_one();
                                        continue;
                                    }
                                    Admission::Admitted(ticket, evicted) => {
                                        open.ticket = Some(ticket);
                                        if let Some(evicted) = evicted {
                                            let victim = conns
                                                .iter()
                                                .find(|(_, other)| other.ticket == Some(evicted))
                                                .map(|(&id, _)| id);
                                            if let Some(victim) = victim {
                                                close(&mut conns, &mut node, &mut budget, victim, now);
                                            }
                                        }
                                    }
                                }
                                node.accept(conn, now);
                                node.set_transport(conn, transport);
                                if let Some(remote) = open.remote {
                                    node.set_remote(conn, remote);
                                }
                                conns.insert(conn, open);
                            }
                            None => {
                                conns.insert(conn, open);
                                match node.connect(conn, None, &rng, now) {
                                    Ok(()) => {
                                        node.set_transport(conn, transport);
                                        if let Some(remote) = remote {
                                            node.set_remote(conn, remote);
                                        }
                                    }
                                    // Tried again shortly, without holding up the node.
                                    Err(CloseReason::WaitForSession) => {
                                        waiting.push((conn, now + WAIT_FOR_SESSION_RETRY, 1));
                                    }
                                    Err(_) => close(&mut conns, &mut node, &mut budget, conn, now),
                                }
                            }
                        }
                    }
                    Event::Packet { conn, packet } => {
                        if conns.contains_key(&conn) {
                            node.receive(conn, &packet, &rng, now);
                            if node.is_up(conn) {
                                if let Some(open) = conns.get_mut(&conn) {
                                    if let Some(ticket) = open.ticket.take() {
                                        budget.finished(ticket, now);
                                    }
                                    if let Some(up) = &open.up {
                                        up.store(true, Ordering::Relaxed);
                                    }
                                }
                            }
                        }
                    }
                    Event::Dialing { peer, address } => {
                        dialed.insert(peer, address);
                    }
                    Event::DirectFinished { peer, attempt, connected } => {
                        direct_driver.finished(peer, attempt);
                        node.direct_finished(peer, attempt, connected, &rng, now);
                    }
                    Event::StunDone { endpoint, round, samples } => {
                        node.stun_finished(endpoint, round, &samples, &rng, now);
                    }
                    Event::PunchClosed { id } => {
                        direct_driver.endpoints.remove(&Endpoint::Punch(id));
                        node.punch_closed(id);
                    }
                    Event::Closed { conn } => {
                        waiting.retain(|(waiting_conn, _, _)| *waiting_conn != conn);
                        if let Some(open) = conns.remove(&conn) {
                            if let Some(ticket) = open.ticket {
                                budget.release(ticket);
                            }
                            if let Some(peer) = node.peer_of(conn) {
                                eprintln!(
                                    "mesh: warning: network {}: connection to node {peer} ended by the peer or the network",
                                    node.settings().network_name
                                );
                            }
                            node.peer_closed(conn, now);
                        }
                    }
                }
            }
            packet = from_interface.recv() => {
                let Some(packet) = packet else { break };
                // Refusals are counted by the node.
                let now = Instant::now();
                let _ = node.send_ip(&packet, now);
                node.wake(&rng, now);
            }
            _ = until(wake_at) => {
                let now = Instant::now();
                node.wake(&rng, now);
                let due: Vec<(ConnId, u32)> = waiting
                    .iter()
                    .filter(|(_, at, _)| *at <= now)
                    .map(|(conn, _, tries)| (*conn, *tries))
                    .collect();
                waiting.retain(|(_, at, _)| *at > now);
                for (conn, tries) in due {
                    if !conns.contains_key(&conn) {
                        continue;
                    }
                    match node.connect(conn, None, &rng, now) {
                        Ok(()) => {
                            if let Some(transport) = conns.get(&conn).map(|open| open.transport) {
                                node.set_transport(conn, transport);
                            }
                            if let Some(remote) = conns.get(&conn).and_then(|open| open.remote) {
                                node.set_remote(conn, remote);
                            }
                        }
                        Err(CloseReason::WaitForSession) if tries < WAIT_FOR_SESSION_TRIES => {
                            waiting.push((conn, now + WAIT_FOR_SESSION_RETRY, tries + 1));
                        }
                        Err(_) => close(&mut conns, &mut node, &mut budget, conn, now),
                    }
                }
            }
            _ = ticks.tick() => {
                node.tick(&rng, Instant::now(), unix_now());
                publish(&snapshots, snapshot(&node, local_read));
            }
        }
        carry_out(
            &mut node,
            &mut conns,
            &mut budget,
            &to_interface,
            to_backbone.as_ref(),
            &mut direct_driver,
            &rng,
        );
        warned.report(&node, Instant::now());
    }

    for open in conns.values() {
        open.closer.notify_one();
    }
    drop(tasks);
    Ok(())
}

/// Sleeps until `at`, or forever without one.
async fn until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(tokio::time::Instant::from_std(at)).await,
        None => std::future::pending().await,
    }
}

impl Snapshot {
    /// The refusal that explains why the network has no peer: a handshake
    /// that did not complete, or unencrypted traffic dropped, while no
    /// neighbour is up (a network with a neighbour works, and the refusal
    /// is only a warning on stderr; unencrypted traffic is also an alert,
    /// see [`Snapshot::unencrypted_refusal`]). It is `network.failure`.
    /// `docs/architecture/mesh-status.md`, "握手阶段被拒的记录".
    pub fn join_refusal(&self) -> Option<RefusalInfo> {
        self.refusal.filter(|_| self.neighbours.is_empty())
    }

    /// Unencrypted traffic refused from a peer while a neighbour is up: the
    /// network works, so this is an alert (`unencrypted_refused` in
    /// `alerts[]`), never `network.failure`. Without a neighbour the same
    /// record is [`Snapshot::join_refusal`].
    pub fn unencrypted_refusal(&self) -> Option<RefusalInfo> {
        self.refusal
            .filter(|info| !info.kind.is_handshake() && !self.neighbours.is_empty())
    }
}

/// A warning for the same peer address and reason is written at most this
/// often.
const REFUSAL_WARN_EVERY: Duration = Duration::from_secs(30);

/// Writes a warning on stderr for a new refusal (spec §5.2 rule 6), at most
/// one per peer address and reason in [`REFUSAL_WARN_EVERY`], so that a
/// peer that keeps dialing does not fill the log.
#[derive(Default)]
struct RefusalWarnings {
    seen: u64,
    last: HashMap<(Refusal, Option<IpAddr>), Instant>,
}

impl RefusalWarnings {
    fn report(&mut self, node: &Node, now: Instant) {
        let count = node.refusal_count();
        if count == self.seen {
            return;
        }
        self.seen = count;
        let Some(info) = node.last_refusal() else {
            return;
        };
        if self.due(&info, now) {
            eprintln!("{}", refusal_warning(&node.settings().network_name, &info));
        }
    }

    /// Whether `info` is worth a line now, and notes that it got one.
    fn due(&mut self, info: &RefusalInfo, now: Instant) -> bool {
        let key = (info.kind, info.remote.map(|address| address.ip()));
        let recent = |at: &Instant| now.saturating_duration_since(*at) < REFUSAL_WARN_EVERY;
        if self.last.get(&key).is_some_and(recent) {
            return false;
        }
        self.last.retain(|_, at| recent(at));
        if self.last.len() >= 256 {
            self.last.clear();
        }
        self.last.insert(key, now);
        true
    }
}

/// The warning line for a refusal; never carries the network secret.
fn refusal_warning(network: &str, info: &RefusalInfo) -> String {
    let remote = info.remote.map_or_else(
        || "an unknown address".to_owned(),
        |address| address.to_string(),
    );
    format!(
        "mesh: warning: network {network}: refused {remote}: {}: {}",
        info.kind.code(),
        info.kind.explain()
    )
}

fn snapshot(node: &Node, local_read: bool) -> Snapshot {
    let paths = node.path_status(Instant::now());
    Snapshot {
        route_policy: node.settings().route_policy,
        peer_id: node.id(),
        neighbours: node.neighbours(),
        routes: node
            .paths()
            .into_iter()
            .map(|(peer, route)| (peer, route.next_hop, route.hops))
            .collect(),
        counters: node.counters(),
        sync_oversize: node.sync_oversize().clone(),
        duplicate_id: node.duplicate_id(),
        system_routes: if local_read {
            node.system_routes()
        } else {
            Vec::new()
        },
        system_routes_truncated: if local_read {
            node.system_routes_truncated()
        } else {
            0
        },
        local_networks_read: local_read,
        refused_key_changes: node.refused_key_changes(),
        static_key: (node.settings().security == SecurityMode::ForwardSecrecy)
            .then(|| node.static_public()),
        waiting_for_native_keys: node.waits_for_native_keys(),
        not_native: node.last_not_native(),
        refusal: node.last_refusal(),
        members: members(node, &paths),
        rejected_advertisements: node.route_table().refused_subnet_count(),
        overlaps: overlaps(node),
        foreign_overlaps: node.foreign_overlaps(),
        address_conflicts: node
            .route_table()
            .address_conflicts()
            .into_iter()
            .map(|(peer, address)| (peer.0, address))
            .collect(),
        names: Some(Arc::clone(node.names())),
        paths,
        advertising: node.advertising().to_vec(),
        other_advertisements: node.non_migration_advertisement_count(),
        standing_in: node.standing_in().to_vec(),
        withdrawing: node.is_withdrawn(),
        border: node.route_table().border().to_vec(),
        left_out_subnets: node.left_out_subnets(),
        instance: node.own_info().inst_id.to_string(),
        nat: Some(nat_status(node)),
    }
}

/// The NAT of `node` for the status.
fn nat_status(node: &Node) -> NatStatus {
    let info = node.nat_info();
    NatStatus {
        class: crate::stun::NatClass::from_wire(info.nat_type).as_str(),
        code: info.nat_type,
        mapped_v4: info.mapped_v4,
        mapped_v6: info.mapped_v6,
        checked_at: info.checked_at.map(|(seconds, _)| seconds),
    }
}

/// `members[].pathState` and `unreachable` of a member with these
/// addresses: those of the `to_peer` path to it, if any. `active` is shown
/// as `custom` and `pending` as `auto`; a member that only a `to_subnet`
/// path covers stays `auto`.
fn member_path_state(paths: &[PathStatus], addresses: &[IpAddr]) -> (&'static str, Option<IpAddr>) {
    let path = paths.iter().find(|path| match path.target {
        PathTarget::Peer(address) => addresses.contains(&address),
        PathTarget::Subnet(_) => false,
    });
    match path {
        None => ("auto", None),
        Some(path) => {
            let state = match path.state {
                "active" => "custom",
                "pending" => "auto",
                other => other,
            };
            (state, path.unreachable)
        }
    }
}

fn members(node: &Node, paths: &[PathStatus]) -> Vec<Member> {
    let table = node.route_table();
    let fewest = node.fewest_hops();
    let custom = node.custom_routes();
    node.paths()
        .into_iter()
        .map(|(peer, route)| {
            let (addresses, subnets) = table
                .peer(PeerId(peer))
                .map(|view| (view.addresses.to_vec(), view.subnets.to_vec()))
                .unwrap_or_default();
            // A member with an `active` or `first_hop_only` custom path
            // shows the route it is expected to take (`mesh-status.md`,
            // `members[].path`).
            let path = custom
                .get(&peer)
                .cloned()
                .unwrap_or_else(|| route.path.clone());
            let via = match path.split_last() {
                Some((_, relays)) => relays.to_vec(),
                None => Vec::new(),
            };
            // The sum of the edge latencies along the shown path; only a
            // member shown as directly connected has a link transport.
            let latency_ms = node.path_latency(&path);
            let transport = if path.len() == 1 {
                node.transport(peer).map(|transport| match transport {
                    link::Transport::Tcp => "tcp",
                    link::Transport::Udp => "udp",
                })
            } else {
                None
            };
            let (path_state, unreachable) = member_path_state(paths, &addresses);
            let direct = node.direct_status(peer).map(|status| DirectInfo {
                state: status.state.as_str(),
                reason: status.reason.map(direct::Reason::as_str),
                failures: status.failures,
                method: status.method.map(direct::Method::as_str),
            });
            let info = node.peer_info(peer);
            Member {
                peer_id: peer,
                instance: info
                    .map(|info| info.inst_id.to_string())
                    .unwrap_or_default(),
                hostname: info.and_then(|info| info.hostname.clone()),
                addresses,
                subnets,
                via,
                hops: path.len() as u32,
                fewest_hops: fewest.get(&peer).copied().unwrap_or(route.hops),
                latency_ms,
                transport,
                path_state,
                unreachable,
                direct,
            }
        })
        .collect()
}

/// Accepted subnets overlapping this node's networks. The range of a host
/// group this node is a gateway of is not one: the other gateway
/// advertising it is expected (spec §15.7 rule 5).
fn overlaps(node: &Node) -> Vec<IpNet> {
    let groups: Vec<IpNet> = node
        .settings()
        .gateway_groups()
        .into_iter()
        .map(|(group, _)| group.cidr)
        .collect();
    let mut nets: Vec<IpNet> = node
        .route_table()
        .local_conflicts()
        .into_iter()
        .map(|(_, net)| net)
        .filter(|net| !groups.contains(net))
        .collect();
    nets.sort_by_key(ToString::to_string);
    nets.dedup();
    nets
}

/// Publishes `next` only when it differs, so that readers wake on changes.
fn publish(snapshots: &watch::Sender<Snapshot>, next: Snapshot) {
    snapshots.send_if_modified(|current| {
        if *current == next {
            false
        } else {
            *current = next;
            true
        }
    });
}

fn close(
    conns: &mut HashMap<ConnId, Open>,
    node: &mut Node,
    budget: &mut HandshakeBudget,
    conn: ConnId,
    now: Instant,
) {
    if let Some(open) = conns.remove(&conn) {
        open.closer.notify_one();
        if let Some(ticket) = open.ticket {
            budget.release(ticket);
        }
    }
    node.disconnected(conn, now);
}

fn carry_out(
    node: &mut Node,
    conns: &mut HashMap<ConnId, Open>,
    budget: &mut HandshakeBudget,
    to_interface: &mpsc::Sender<Vec<u8>>,
    to_backbone: Option<&mpsc::Sender<Vec<u8>>>,
    direct: &mut DirectDriver,
    rng: &dyn SecureRandom,
) {
    while let Some(action) = node.poll_action() {
        match action {
            Action::DirectDial {
                peer,
                attempt,
                targets,
                endpoint,
                assisted,
            } => direct.dial(peer, attempt, targets, endpoint, assisted),
            Action::DirectCancel { peer } => direct.cancel(peer),
            Action::HolePunch { port, to } => direct.punch(port, to, rng),
            Action::StunProbe(probe) => direct.stun_probe(probe),
            Action::PunchOpen { id } => direct.open_punch(id, node),
            Action::PunchCone {
                endpoint,
                to,
                transaction_id,
                schedule,
            } => direct.punch_cone(endpoint, to, transaction_id, schedule),
            Action::PunchDial {
                peer,
                attempt,
                endpoint,
                remote,
            } => direct.punch_dial(peer, attempt, endpoint, remote),
            Action::Send { conn, packet } => {
                if let Some(open) = conns.get(&conn) {
                    // A full queue drops the packet, like a full link.
                    let _ = open.writer.try_send(packet);
                }
            }
            Action::Deliver(packet) => {
                let _ = to_interface.try_send(packet);
            }
            Action::ToBackbone(packet) => {
                // A full queue drops the packet, like a full link.
                if let Some(to_backbone) = to_backbone {
                    let _ = to_backbone.try_send(packet);
                }
            }
            Action::Close { conn, reason, peer } => {
                if let Some(peer) = peer {
                    eprintln!(
                        "mesh: warning: network {}: connection to node {peer} closed: {reason:?}",
                        node.settings().network_name
                    );
                }
                if let Some(open) = conns.remove(&conn) {
                    note_refusal(reason, open.refused.as_ref());
                    open.closer.notify_one();
                    if let Some(ticket) = open.ticket {
                        budget.release(ticket);
                    }
                }
            }
        }
    }
}

async fn accept_tcp(listener: TcpListener, shared: Shared) {
    loop {
        let Ok((stream, address)) = listener.accept().await else {
            sleep(Duration::from_millis(100)).await;
            continue;
        };
        let shared = shared.clone();
        tokio::spawn(async move {
            run_tcp(
                stream,
                Some((address, link::Transport::Tcp)),
                None,
                None,
                shared,
            )
            .await;
        });
    }
}

/// Runs one TCP connection until it ends; returns how long it was open.
async fn run_tcp(
    stream: TcpStream,
    inbound: Option<(SocketAddr, link::Transport)>,
    refused: Option<Arc<AtomicBool>>,
    up: Option<Arc<AtomicBool>>,
    shared: Shared,
) -> Duration {
    let opened = Instant::now();
    let _ = stream.set_nodelay(true);
    let conn = shared.conn_id();
    // The dialed address, or the source of the connection a peer opened.
    let remote = inbound
        .as_ref()
        .map(|(address, _)| *address)
        .or_else(|| stream.peer_addr().ok());
    let (mut reader, mut writer) = stream.into_split();
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(CONN_QUEUE);
    let closer = Arc::new(Notify::new());
    if shared
        .events
        .send(Event::Opened {
            conn,
            writer: tx,
            closer: closer.clone(),
            inbound,
            transport: link::Transport::Tcp,
            refused,
            remote,
            up,
        })
        .await
        .is_err()
    {
        return opened.elapsed();
    }
    let write = tokio::spawn(async move {
        while let Some(packet) = rx.recv().await {
            let Ok(frame) = encode_frame(&packet) else {
                continue;
            };
            if writer.write_all(&frame).await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    });
    let mut decoder = FrameDecoder::new();
    let mut buffer = vec![0u8; 8192];
    'read: loop {
        let read = tokio::select! {
            read = reader.read(&mut buffer) => read,
            _ = closer.notified() => break 'read,
        };
        let Ok(n) = read else { break };
        if n == 0 {
            break;
        }
        if let Err(e) = decoder.push(&buffer[..n]) {
            eprintln!("mesh: warning: closing a connection: {e}");
            break;
        }
        loop {
            match decoder.next_packet() {
                Ok(Some(packet)) => {
                    if shared
                        .events
                        .send(Event::Packet { conn, packet })
                        .await
                        .is_err()
                    {
                        break 'read;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    eprintln!("mesh: warning: closing a connection: {e}");
                    break 'read;
                }
            }
        }
    }
    write.abort();
    let _ = shared.events.send(Event::Closed { conn }).await;
    opened.elapsed()
}

/// Ends a direct connection attempt before a connection to the member is
/// open; once one is, the attempt leaves it alone.
#[derive(Default)]
struct Cancel {
    flag: AtomicBool,
    notify: Notify,
}

impl Cancel {
    fn cancel(&self) {
        self.flag.store(true, Ordering::Relaxed);
        // A permit is kept for an attempt that is not waiting just now.
        self.notify.notify_one();
    }

    fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::Relaxed)
    }
}

/// A local UDP socket the node sends from and the commands its task takes.
struct EndpointHandle {
    socket: Arc<UdpSocket>,
    cmds: mpsc::Sender<UdpCmd>,
    /// The task of a punch socket; the listeners' tasks are in `tasks`.
    task: Option<tokio::task::JoinHandle<()>>,
}

/// The driver's side of the direct connector (spec §20.2, §20.3): the
/// attempts that run, and the local UDP sockets hole punching packets leave
/// from and sessions are dialled from.
struct DirectDriver {
    shared: Shared,
    /// This node's UDP listeners by port, and its punch sockets.
    endpoints: HashMap<Endpoint, EndpointHandle>,
    /// The attempt that runs for a member, by node ID.
    running: HashMap<u32, (u64, Arc<Cancel>)>,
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
    fn dial(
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

    fn cancel(&mut self, peer: u32) {
        if let Some((_, cancel)) = self.running.remove(&peer) {
            cancel.cancel();
        }
    }

    fn finished(&mut self, peer: u32, attempt: u64) {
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
    fn punch(&self, port: u16, to: SocketAddr, rng: &dyn SecureRandom) {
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
    fn stun_probe(&self, probe: nat::Probe) {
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
    fn open_punch(&mut self, id: u32, node: &mut Node) {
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
    fn punch_cone(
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
    fn punch_dial(&mut self, peer: u32, attempt: u64, endpoint: Endpoint, remote: SocketAddr) {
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
async fn punch_dial(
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
async fn endpoint_dial(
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
async fn stun_probe(socket: Arc<UdpSocket>, probe: nat::Probe, shared: Shared) {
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
struct AbortAll(Vec<tokio::task::JoinHandle<()>>);

impl Drop for AbortAll {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

/// How long a dial task waits before dialing its peer again.
#[derive(Debug, PartialEq, Eq)]
struct DialDelay {
    redial: Duration,
    /// Zero until the node refuses the peer as not native.
    refused: Duration,
}

impl DialDelay {
    fn new() -> Self {
        Self {
            redial: REDIAL_MIN,
            refused: Duration::ZERO,
        }
    }

    /// The wait after a connection that lasted `lasted`. A peer refused
    /// for a static key off the native key list waits from
    /// [`REFUSED_MIN`], doubling up to [`REFUSED_MAX`], and the refusal
    /// does not count as a failed connection (spec §8.3.1 rule 5).
    fn after(&mut self, lasted: Duration, refused: bool) -> Duration {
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
    fn new_list(&mut self) {
        self.refused = Duration::ZERO;
    }
}

/// Keeps one configured peer connected (spec §3). A new native key list
/// ends the wait and dials at once.
async fn dial(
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
fn note_refusal(reason: CloseReason, refused: Option<&Arc<AtomicBool>>) {
    if let (CloseReason::NotNative(_), Some(refused)) = (reason, refused) {
        refused.store(true, Ordering::Relaxed);
    }
}

/// Waits `wait` before the next dial. A new native key list ends the wait
/// at once and starts refusals over (spec §8.3.1 rule 5).
async fn redial_wait(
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

struct UdpSession {
    conn: ConnId,
    magic: u64,
}

/// Commands to the task of a local UDP socket.
enum UdpCmd {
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
enum EndpointKind {
    /// A listening socket: takes a Syn from anyone, answers STUN.
    Listener,
    /// A hole punching socket (spec §20.3): takes a Syn only from an address
    /// it was told to punch towards, and answers and carries only the
    /// sessions it dialled or accepted so. Without any of that for
    /// [`nat::PUNCH_IDLE`], a socket with `reclaim` ends.
    Punch { reclaim: bool },
}

struct PendingDial {
    magic: u64,
    refused: Arc<AtomicBool>,
    up: Option<Arc<AtomicBool>>,
    deadline: Instant,
    done: oneshot::Sender<bool>,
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
async fn serve_udp(socket: Arc<UdpSocket>, shared: Shared) {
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
async fn serve_endpoint(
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
                    if kind == EndpointKind::Listener
                        && shared.p2p
                        && limiter.allow(from.ip(), now)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{HostGroup, ListenConfig, MeshConfig};

    fn settings(address: &str, role: &str) -> MeshSettings {
        let config = serde_json::json!({
            "config_version": 1,
            "network": {"name": "office", "secret": "s3cr3t", "kind": "legacy"},
            "node": {"address": address, "role": role},
            "peers": [{"server": "peer.example", "port": 40000}],
        });
        let config: MeshConfig = serde_json::from_value(config).unwrap();
        config.validate().unwrap()
    }

    #[test]
    fn a_member_takes_the_state_of_its_to_peer_path() {
        let ip = |text: &str| -> IpAddr { text.parse().unwrap() };
        let path = |target, state, unreachable| PathStatus {
            id: String::new(),
            target,
            via: vec![ip("10.144.0.3")],
            state,
            reason: None,
            unreachable,
        };
        let seven = PathTarget::Peer(ip("10.144.0.7"));
        let subnet = PathTarget::Subnet(IpNet::parse("192.168.10.0/24").unwrap());
        let of = |state, unreachable| {
            member_path_state(
                &[
                    path(subnet, "fallback", None),
                    path(seven, state, unreachable),
                ],
                &[ip("10.144.0.7")],
            )
        };
        assert_eq!(of("active", None), ("custom", None));
        assert_eq!(of("pending", None), ("auto", None));
        assert_eq!(
            of("first_hop_only", Some(ip("10.144.0.4"))).0,
            "first_hop_only"
        );
        assert_eq!(
            of("fallback", Some(ip("10.144.0.3"))),
            ("fallback", Some(ip("10.144.0.3")))
        );
        // Another member, a node only a subnet path covers, and no paths.
        let paths = [path(seven, "active", None), path(subnet, "active", None)];
        assert_eq!(
            member_path_state(&paths, &[ip("10.144.0.8")]),
            ("auto", None)
        );
        assert_eq!(member_path_state(&[], &[ip("10.144.0.7")]), ("auto", None));
    }

    struct Running {
        to_mesh: mpsc::Sender<Vec<u8>>,
        from_mesh: mpsc::Receiver<Vec<u8>>,
        snapshots: watch::Receiver<Snapshot>,
        local_networks: watch::Sender<Option<Vec<IpNet>>>,
        shutdown: watch::Sender<bool>,
        task: tokio::task::JoinHandle<io::Result<()>>,
    }

    async fn start(settings: MeshSettings, listeners: Listeners) -> Running {
        start_with(settings, listeners, Some(Vec::new())).await
    }

    async fn start_with(
        settings: MeshSettings,
        listeners: Listeners,
        local: Option<Vec<IpNet>>,
    ) -> Running {
        let (_, paths) = watch::channel(Vec::new());
        let (_, host_groups) = watch::channel(HostGroupUpdate::default());
        start_with_routing(settings, listeners, local, paths, host_groups).await
    }

    async fn start_with_routing(
        settings: MeshSettings,
        listeners: Listeners,
        local: Option<Vec<IpNet>>,
        paths: watch::Receiver<Vec<CustomPath>>,
        host_groups: watch::Receiver<HostGroupUpdate>,
    ) -> Running {
        start_driver(settings, listeners, local, paths, host_groups, None)
    }

    fn start_driver(
        settings: MeshSettings,
        listeners: Listeners,
        local: Option<Vec<IpNet>>,
        paths: watch::Receiver<Vec<CustomPath>>,
        host_groups: watch::Receiver<HostGroupUpdate>,
        migration: Option<mpsc::Receiver<MigrationRoutes>>,
    ) -> Running {
        start_driver_with_witness(
            settings,
            listeners,
            local,
            paths,
            host_groups,
            migration,
            None,
        )
    }

    fn start_driver_with_witness(
        settings: MeshSettings,
        listeners: Listeners,
        local: Option<Vec<IpNet>>,
        paths: watch::Receiver<Vec<CustomPath>>,
        host_groups: watch::Receiver<HostGroupUpdate>,
        migration: Option<mpsc::Receiver<MigrationRoutes>>,
        witness: Option<LegacyWitnessServer>,
    ) -> Running {
        let rng = SystemRandom::new();
        let static_key = KeyPair::generate(&rng).unwrap();
        let (to_mesh, from_interface) = mpsc::channel(16);
        let (to_interface, from_mesh) = mpsc::channel(16);
        let (snapshot_tx, snapshots) = watch::channel(Snapshot::default());
        let (shutdown_tx, shutdown) = watch::channel(false);
        let (local_tx, local_networks) = watch::channel(local);
        let (_, native_keys) = watch::channel(None);
        let (_, dns) = watch::channel(DnsSettings::default());
        let (_, route_overrides) = watch::channel(Vec::new());
        let (_, foreign_routes) = watch::channel(Vec::new());
        let task = tokio::spawn(run_with_migration_and_witness(
            settings,
            static_key,
            listeners,
            Channels {
                from_interface,
                to_interface,
                snapshots: snapshot_tx,
                local_networks,
                native_keys,
                dns,
                paths,
                route_policy: watch::channel(RoutePolicy::default()).1,
                host_groups,
                route_overrides,
                foreign_routes,
                shutdown,
                border: None,
            },
            migration,
            witness,
        ));
        Running {
            to_mesh,
            from_mesh,
            snapshots,
            local_networks: local_tx,
            shutdown: shutdown_tx,
            task,
        }
    }

    fn ipv4_packet(source: [u8; 4], destination: [u8; 4]) -> Vec<u8> {
        let mut packet = vec![0u8; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet
    }

    async fn two_nodes(transport: Transport) {
        let mut server = settings("10.144.0.1/24", "full");
        server.peers.clear();
        server.listen = vec![ListenConfig {
            transport,
            port: 0,
            address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        }];
        let listeners = Listeners::bind(&server).await.unwrap();
        let port = listeners.local_addrs().unwrap()[0].1.port();
        let mut client = settings("10.144.0.2/24", "full");
        client.peers = vec![PeerEndpoint {
            server: "127.0.0.1".into(),
            port,
            transport,
        }];
        client.listen.clear();
        let client_listeners = Listeners::bind(&client).await.unwrap();

        let mut a = start(server, listeners).await;
        let b = start(client, client_listeners).await;

        // Node IDs are new every start; the first snapshot names them.
        let id_of = |running: &Running| {
            let mut snapshots = running.snapshots.clone();
            async move {
                loop {
                    let id = snapshots.borrow().peer_id;
                    if id != 0 {
                        return id;
                    }
                    snapshots.changed().await.unwrap();
                }
            }
        };
        let a_id = timeout(Duration::from_secs(5), id_of(&a)).await.unwrap();
        let b_id = timeout(Duration::from_secs(5), id_of(&b)).await.unwrap();

        // Wait until both know each other's address.
        timeout(Duration::from_secs(20), async {
            let mut snapshots = b.snapshots.clone();
            loop {
                if snapshots
                    .borrow()
                    .routes
                    .iter()
                    .any(|route| route.0 == a_id)
                {
                    break;
                }
                snapshots.changed().await.unwrap();
            }
        })
        .await
        .expect("the nodes find each other");
        sleep(Duration::from_secs(2)).await;

        let packet = ipv4_packet([10, 144, 0, 2], [10, 144, 0, 1]);
        b.to_mesh.send(packet.clone()).await.unwrap();
        let received = timeout(Duration::from_secs(5), a.from_mesh.recv())
            .await
            .expect("delivered in time");
        assert_eq!(received, Some(packet));
        assert_eq!(a.snapshots.borrow().neighbours, vec![b_id]);
        let members = b.snapshots.borrow().members.clone();
        let member = members
            .iter()
            .find(|member| member.peer_id == a_id)
            .expect("a is listed");
        assert_eq!(member.addresses, [IpAddr::V4(Ipv4Addr::new(10, 144, 0, 1))]);
        assert_eq!((member.hops, member.via.is_empty()), (1, true));
        assert_eq!(b.snapshots.borrow().rejected_advertisements, 0);
    }

    #[test]
    fn only_a_refusal_marks_the_dial_task() {
        let refused = Arc::new(AtomicBool::new(false));
        note_refusal(CloseReason::Timeout, Some(&refused));
        assert!(!refused.load(Ordering::Relaxed));
        note_refusal(CloseReason::NotNative(7), None);
        note_refusal(CloseReason::NotNative(7), Some(&refused));
        assert!(refused.load(Ordering::Relaxed));
        // The dial task reads it once, then waits as a refused peer.
        let mut delay = DialDelay::new();
        assert_eq!(
            delay.after(Duration::ZERO, refused.swap(false, Ordering::Relaxed)),
            REFUSED_MIN
        );
        assert!(!refused.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn a_new_list_ends_the_wait_of_a_refused_peer() {
        let (keys_tx, mut keys) = watch::channel(None);
        let mut delay = DialDelay::new();
        let wait = delay.after(Duration::ZERO, true);
        assert_eq!(wait, REFUSED_MIN);
        let started = Instant::now();
        let waiting = redial_wait(REFUSED_MAX, &mut delay, &mut keys);
        let update = async {
            sleep(Duration::from_millis(50)).await;
            keys_tx.send(Some(vec![[1; 32]])).unwrap();
            std::future::pending::<()>().await;
        };
        tokio::select! {
            () = waiting => {}
            () = update => unreachable!(),
        }
        assert!(started.elapsed() < Duration::from_secs(5));
        // Refusals start over: the next one waits the least again.
        assert_eq!(delay.after(Duration::ZERO, true), REFUSED_MIN);
    }

    /// Waits until `running`'s snapshot passes `check`.
    async fn wait_for(running: &Running, check: impl Fn(&Snapshot) -> bool) {
        let mut snapshots = running.snapshots.clone();
        timeout(Duration::from_secs(20), async {
            loop {
                if check(&snapshots.borrow()) {
                    break;
                }
                snapshots.changed().await.unwrap();
            }
        })
        .await
        .expect("the snapshot comes in time");
    }

    #[tokio::test]
    async fn witness_reobservation_tracks_writer_without_timer_churn() {
        let subnet = IpNet::parse("192.168.40.0/24").unwrap();
        let mut server = settings("10.144.0.1/24", "full");
        server.relay = true;
        server.advertise_subnets = vec![subnet];
        server.peers.clear();
        server.listen = vec![ListenConfig {
            transport: Transport::Tcp,
            port: 0,
            address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        }];
        let listeners = Listeners::bind(&server).await.unwrap();
        let port = listeners.local_addrs().unwrap()[0].1.port();
        let mut client = settings("10.144.0.2/24", "full");
        client.relay = true;
        client.peers = vec![PeerEndpoint {
            server: "127.0.0.1".into(),
            port,
            transport: Transport::Tcp,
        }];
        let client_listeners = Listeners::bind(&client).await.unwrap();
        let server = start(server, listeners).await;
        let (handle, witness) = LegacyWitnessServer::channel();
        let (_, paths) = watch::channel(Vec::new());
        let (_, groups) = watch::channel(HostGroupUpdate::default());
        let client = start_driver_with_witness(
            client,
            client_listeners,
            Some(Vec::new()),
            paths,
            groups,
            None,
            Some(witness),
        );
        wait_for(&client, |snapshot| snapshot.system_routes.contains(&subnet)).await;
        let first = timeout(Duration::from_secs(5), handle.observe(vec![subnet]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.paths.len(), 1);
        assert_eq!(first.paths[0].prefix, subnet);
        assert_eq!(first.paths[0].advertiser, first.paths[0].next_hop);
        assert!(handle
            .observe(vec![subnet; crate::routes::MAX_SUBNETS_PER_PEER + 1])
            .await
            .is_none());

        client
            .to_mesh
            .send(ipv4_packet([10, 144, 0, 2], [192, 168, 40, 1]))
            .await
            .unwrap();
        sleep(Duration::from_millis(1200)).await;
        let unchanged = handle.observe(vec![subnet]).await.unwrap();
        assert_eq!(unchanged.revision, first.revision);
        assert_eq!(unchanged.paths, first.paths);

        server.task.abort();
        wait_for(&client, |snapshot| snapshot.neighbours.is_empty()).await;
        let after = handle.observe(vec![subnet]).await.unwrap();
        assert!(after.revision > first.revision);
        assert!(after.paths.is_empty());
        client.task.abort();
    }

    async fn start_migration_driver(
        migration: mpsc::Receiver<MigrationRoutes>,
        lan: IpNet,
    ) -> Running {
        let mut node = settings("10.144.0.1/24", "full");
        node.relay = true;
        node.peers.clear();
        node.listen.clear();
        node.advertise_subnets = vec![lan];
        let listeners = Listeners::bind(&node).await.unwrap();
        let (_, paths) = watch::channel(Vec::new());
        let (_, host_groups) = watch::channel(HostGroupUpdate::default());
        start_driver(
            node,
            listeners,
            Some(Vec::new()),
            paths,
            host_groups,
            Some(migration),
        )
    }

    fn queue_migration(
        sender: &mpsc::Sender<MigrationRoutes>,
        generation: u64,
        prefixes: Vec<IpNet>,
    ) -> oneshot::Receiver<Result<(), &'static str>> {
        let (applied, result) = oneshot::channel();
        assert!(sender
            .try_send(MigrationRoutes {
                generation,
                prefixes,
                applied,
            })
            .is_ok());
        result
    }

    async fn migration_ack(
        result: oneshot::Receiver<Result<(), &'static str>>,
    ) -> Result<(), &'static str> {
        timeout(Duration::from_secs(5), result)
            .await
            .expect("the driver answers in time")
            .expect("the driver acknowledges the update")
    }

    #[tokio::test]
    async fn a_closed_migration_channel_discards_buffered_grants_and_withdraws_routes() {
        let lan = IpNet::parse("192.168.30.0/24").unwrap();
        let installed = IpNet::parse("10.230.0.0/24").unwrap();
        let replacement = IpNet::parse("10.231.0.0/24").unwrap();
        let (sender, migration) = mpsc::channel(1);
        let running = start_migration_driver(migration, lan).await;
        assert_eq!(
            migration_ack(queue_migration(&sender, 1, vec![installed])).await,
            Ok(()),
        );
        assert!(running.snapshots.borrow().advertising.contains(&installed));

        // On the current-thread runtime there is no yield between queuing
        // the replacement and closing the channel.
        let buffered = queue_migration(&sender, 2, vec![replacement]);
        drop(sender);
        assert!(timeout(Duration::from_secs(5), buffered)
            .await
            .expect("the discarded update is released")
            .is_err());
        assert_eq!(running.snapshots.borrow().advertising, [lan]);
        running.task.abort();
    }

    #[tokio::test]
    async fn stale_migration_generations_cannot_change_published_routes() {
        let lan = IpNet::parse("192.168.30.0/24").unwrap();
        let migrated = IpNet::parse("10.230.0.0/24").unwrap();
        let (sender, migration) = mpsc::channel(1);
        let running = start_migration_driver(migration, lan).await;
        assert_eq!(
            migration_ack(queue_migration(&sender, 1, vec![migrated])).await,
            Ok(()),
        );
        let advertising = running.snapshots.borrow().advertising.clone();
        assert!(advertising.contains(&migrated));

        // Even a rejected mutation advances the generation. A delayed
        // revocation must not overwrite the still-applied rules.
        assert_eq!(
            migration_ack(queue_migration(&sender, 3, vec![lan])).await,
            Err("invalid migration prefixes for this network"),
        );
        assert_eq!(
            migration_ack(queue_migration(&sender, 2, Vec::new())).await,
            Err("stale migration generation"),
        );
        assert_eq!(running.snapshots.borrow().advertising, advertising);

        assert_eq!(
            migration_ack(queue_migration(&sender, 4, Vec::new())).await,
            Ok(()),
        );
        assert_eq!(
            migration_ack(queue_migration(&sender, 4, vec![migrated])).await,
            Err("stale migration generation"),
        );
        assert_eq!(running.snapshots.borrow().advertising, [lan]);
        running.task.abort();
    }

    #[tokio::test]
    async fn a_withdrawing_driver_acknowledges_revocation_and_refuses_new_grants() {
        let lan = IpNet::parse("192.168.30.0/24").unwrap();
        let migrated = IpNet::parse("10.230.0.0/24").unwrap();
        let (sender, migration) = mpsc::channel(1);
        let running = start_migration_driver(migration, lan).await;
        let mut owner = MigrationRouteSender::new(sender);
        assert_eq!(
            timeout(Duration::from_secs(5), owner.replace(vec![migrated]))
                .await
                .expect("the initial grant is answered in time"),
            Ok(()),
        );
        assert!(running.snapshots.borrow().advertising.contains(&migrated));

        running.shutdown.send(true).unwrap();
        wait_for(&running, |snapshot| snapshot.withdrawing).await;
        assert!(running.snapshots.borrow().advertising.is_empty());
        assert_eq!(
            timeout(Duration::from_secs(5), owner.replace(vec![migrated]))
                .await
                .expect("the late grant is answered in time"),
            Err("network is shutting down"),
        );
        assert_eq!(
            timeout(Duration::from_secs(5), owner.replace(Vec::new()))
                .await
                .expect("the revocation is answered in time"),
            Ok(()),
        );
        {
            let snapshot = running.snapshots.borrow();
            assert!(snapshot.withdrawing);
            assert!(snapshot.advertising.is_empty());
        }

        timeout(Duration::from_secs(10), running.task)
            .await
            .expect("the node stops after withdrawal")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn no_subnet_is_installed_before_the_local_networks_are_read() {
        let config = serde_json::json!({
            "config_version": 1,
            "network": {"name": "office", "secret": "s3cr3t", "kind": "legacy"},
            "node": {"address": "10.144.0.1/24", "role": "full"},
            "peers": [{"server": "peer.example", "port": 40000}],
            "subnets": {"advertise": ["192.168.10.0/24"]},
        });
        let mut server: MeshSettings = serde_json::from_value::<MeshConfig>(config)
            .unwrap()
            .validate()
            .unwrap();
        server.peers.clear();
        // Port 0 is refused in a configuration; a test binds any free one.
        server.listen = vec![ListenConfig {
            transport: Transport::Tcp,
            port: 0,
            address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        }];
        let listeners = Listeners::bind(&server).await.unwrap();
        let port = listeners.local_addrs().unwrap()[0].1.port();
        let mut client = settings("10.144.0.2/24", "full");
        client.peers = vec![PeerEndpoint {
            server: "127.0.0.1".into(),
            port,
            transport: Transport::Tcp,
        }];
        client.listen.clear();
        let client_listeners = Listeners::bind(&client).await.unwrap();
        let _a = start(server, listeners).await;
        let b = start_with(client, client_listeners, None).await;
        let subnet = IpNet::parse("192.168.10.0/24").unwrap();

        // The subnet is accepted, but the networks of this machine are not
        // known yet: nothing is installed.
        wait_for(&b, |snapshot| !snapshot.members.is_empty()).await;
        sleep(Duration::from_secs(2)).await;
        assert!(b.snapshots.borrow().system_routes.is_empty());
        assert!(!b.snapshots.borrow().local_networks_read);

        // Read: the subnet is not one of them, so it is installed.
        b.local_networks.send(Some(Vec::new())).unwrap();
        wait_for(&b, |snapshot| snapshot.system_routes == [subnet]).await;
        assert!(b.snapshots.borrow().local_networks_read);

        // A later failed read keeps what is known.
        b.local_networks.send(None).unwrap();
        sleep(Duration::from_secs(2)).await;
        assert_eq!(b.snapshots.borrow().system_routes, [subnet]);
        assert!(b.snapshots.borrow().local_networks_read);
    }

    #[tokio::test]
    async fn an_aborted_driver_frees_its_listening_port() {
        let mut server = settings("10.144.0.1/24", "full");
        server.peers.clear();
        server.listen = vec![ListenConfig {
            transport: Transport::Tcp,
            port: 0,
            address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        }];
        let listeners = Listeners::bind(&server).await.unwrap();
        let address = listeners.local_addrs().unwrap()[0].1;
        let rng = SystemRandom::new();
        let (_to_mesh, from_interface) = mpsc::channel(16);
        let (to_interface, _from_mesh) = mpsc::channel(16);
        let (snapshot_tx, mut snapshots) = watch::channel(Snapshot::default());
        let (_shutdown_tx, shutdown) = watch::channel(false);
        let (_local, local_networks) = watch::channel(Some(Vec::new()));
        let (_keys, native_keys) = watch::channel(None);
        let (_dns, dns) = watch::channel(DnsSettings::default());
        let (_groups, host_groups) = watch::channel(HostGroupUpdate::default());
        let (_paths, paths) = watch::channel(Vec::new());
        let (_overrides, route_overrides) = watch::channel(Vec::new());
        let (_foreign, foreign_routes) = watch::channel(Vec::new());
        let task = tokio::spawn(run(
            server,
            KeyPair::generate(&rng).unwrap(),
            listeners,
            Channels {
                from_interface,
                to_interface,
                snapshots: snapshot_tx,
                local_networks,
                native_keys,
                dns,
                paths,
                route_policy: watch::channel(RoutePolicy::default()).1,
                host_groups,
                route_overrides,
                foreign_routes,
                shutdown,
                border: None,
            },
        ));
        // Running: the first snapshot is out.
        timeout(Duration::from_secs(5), snapshots.changed())
            .await
            .expect("started")
            .unwrap();
        task.abort();
        let _ = task.await;
        // The accept loop went with it: the port can be bound again.
        timeout(Duration::from_secs(5), async {
            loop {
                if TcpListener::bind(address).await.is_ok() {
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the port is free again");
    }

    #[tokio::test]
    async fn a_dns_change_sent_before_the_driver_runs_is_applied() {
        let mut node = settings("10.144.0.1/24", "full");
        node.peers.clear();
        node.listen = vec![ListenConfig {
            transport: Transport::Tcp,
            port: 0,
            address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        }];
        let listeners = Listeners::bind(&node).await.unwrap();
        let rng = SystemRandom::new();
        let (_to_mesh, from_interface) = mpsc::channel(16);
        let (to_interface, _from_mesh) = mpsc::channel(16);
        let (snapshot_tx, mut snapshots) = watch::channel(Snapshot::default());
        let (_shutdown_tx, shutdown) = watch::channel(false);
        let (_local, local_networks) = watch::channel(Some(Vec::new()));
        let (_keys, native_keys) = watch::channel(None);
        let (dns_tx, dns) = watch::channel(node.dns.clone());
        let (_groups, host_groups) = watch::channel(HostGroupUpdate::default());
        let (_paths, paths) = watch::channel(Vec::new());
        let (_overrides, route_overrides) = watch::channel(Vec::new());
        let (_foreign, foreign_routes) = watch::channel(Vec::new());
        // `mesh_set_dns` right after the network was saved: sent after the
        // receiver was handed over, before the driver looked at it.
        dns_tx.send_replace(DnsSettings {
            enabled: true,
            suffix: "home.internal".into(),
            ..node.dns.clone()
        });
        let task = tokio::spawn(run(
            node,
            KeyPair::generate(&rng).unwrap(),
            listeners,
            Channels {
                from_interface,
                to_interface,
                snapshots: snapshot_tx,
                local_networks,
                native_keys,
                dns,
                paths,
                route_policy: watch::channel(RoutePolicy::default()).1,
                host_groups,
                route_overrides,
                foreign_routes,
                shutdown,
                border: None,
            },
        ));
        timeout(Duration::from_secs(5), async {
            loop {
                let applied = snapshots
                    .borrow_and_update()
                    .names
                    .as_ref()
                    .is_some_and(|names| names.enabled() && names.suffix() == "home.internal");
                if applied {
                    break;
                }
                snapshots.changed().await.unwrap();
            }
        })
        .await
        .expect("the change is applied");
        task.abort();
        let _ = task.await;
    }

    #[tokio::test]
    async fn a_route_policy_sent_while_the_driver_runs_is_applied_and_published() {
        // The driver harness has no peers with latencies to tell the routes
        // of the two policies apart; this proves the select branch runs: the
        // new policy reaches the node and the snapshot it publishes. The
        // per-policy next-hop change is covered by `node.rs`
        // `set_route_policy_changes_the_routes_in_force` (square topology,
        // next hops 101 and 103 swap); keep both: this test catches a
        // missing select branch, that one a policy that does not invalidate
        // the routes. Real traffic across a policy change is covered by
        // `tests/hot_paths.rs`.
        let mut node = settings("10.144.0.1/24", "full");
        node.peers.clear();
        node.listen = vec![ListenConfig {
            transport: Transport::Tcp,
            port: 0,
            address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        }];
        assert_eq!(node.route_policy, RoutePolicy::Hops);
        let listeners = Listeners::bind(&node).await.unwrap();
        let rng = SystemRandom::new();
        let (_to_mesh, from_interface) = mpsc::channel(16);
        let (to_interface, _from_mesh) = mpsc::channel(16);
        let (snapshot_tx, mut snapshots) = watch::channel(Snapshot::default());
        let (_shutdown_tx, shutdown) = watch::channel(false);
        let (_local, local_networks) = watch::channel(Some(Vec::new()));
        let (_keys, native_keys) = watch::channel(None);
        let (_dns, dns) = watch::channel(node.dns.clone());
        let (_groups, host_groups) = watch::channel(HostGroupUpdate::default());
        let (_paths, paths) = watch::channel(Vec::new());
        let (policy_tx, route_policy) = watch::channel(node.route_policy);
        let (_overrides, route_overrides) = watch::channel(Vec::new());
        let (_foreign, foreign_routes) = watch::channel(Vec::new());
        let task = tokio::spawn(run(
            node,
            KeyPair::generate(&rng).unwrap(),
            listeners,
            Channels {
                from_interface,
                to_interface,
                snapshots: snapshot_tx,
                local_networks,
                native_keys,
                dns,
                paths,
                route_policy,
                host_groups,
                route_overrides,
                foreign_routes,
                shutdown,
                border: None,
            },
        ));
        // Running, on the configured policy.
        timeout(Duration::from_secs(5), async {
            while snapshots.borrow().peer_id == 0 {
                snapshots.changed().await.unwrap();
            }
        })
        .await
        .expect("started");
        assert_eq!(snapshots.borrow().route_policy, RoutePolicy::Hops);
        policy_tx.send_replace(RoutePolicy::Latency);
        timeout(Duration::from_secs(5), async {
            while snapshots.borrow_and_update().route_policy != RoutePolicy::Latency {
                snapshots.changed().await.unwrap();
            }
        })
        .await
        .expect("the policy is applied");
        policy_tx.send_replace(RoutePolicy::Hops);
        timeout(Duration::from_secs(5), async {
            while snapshots.borrow_and_update().route_policy != RoutePolicy::Hops {
                snapshots.changed().await.unwrap();
            }
        })
        .await
        .expect("and back");
        task.abort();
        let _ = task.await;
    }

    #[tokio::test]
    async fn a_native_keys_change_sent_before_the_driver_runs_is_applied() {
        let rng = SystemRandom::new();
        let key = KeyPair::generate(&rng).unwrap();
        let other = KeyPair::generate(&rng).unwrap();
        let mut node = settings("10.144.0.1/24", "full");
        node.peers.clear();
        node.kind = crate::config::NetworkKind::Managed;
        node.native_keys = Some(vec![key.public(), other.public()]);
        node.listen = vec![ListenConfig {
            transport: Transport::Tcp,
            port: 0,
            address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        }];
        let listeners = Listeners::bind(&node).await.unwrap();
        let (_to_mesh, from_interface) = mpsc::channel(16);
        let (to_interface, _from_mesh) = mpsc::channel(16);
        let (snapshot_tx, mut snapshots) = watch::channel(Snapshot::default());
        let (_shutdown_tx, shutdown) = watch::channel(false);
        let (_local, local_networks) = watch::channel(Some(Vec::new()));
        let (keys_tx, native_keys) = watch::channel(node.native_keys.clone());
        let (_dns, dns) = watch::channel(node.dns.clone());
        let (_groups, host_groups) = watch::channel(HostGroupUpdate::default());
        let (_paths, paths) = watch::channel(Vec::new());
        let (_overrides, route_overrides) = watch::channel(Vec::new());
        let (_foreign, foreign_routes) = watch::channel(Vec::new());
        // The panel takes this node off the list while it starts: sent
        // after the receiver was handed over, before the driver looked.
        keys_tx.send_replace(Some(vec![other.public()]));
        let task = tokio::spawn(run(
            node,
            key,
            listeners,
            Channels {
                from_interface,
                to_interface,
                snapshots: snapshot_tx,
                local_networks,
                native_keys,
                dns,
                paths,
                route_policy: watch::channel(RoutePolicy::default()).1,
                host_groups,
                route_overrides,
                foreign_routes,
                shutdown,
                border: None,
            },
        ));
        timeout(Duration::from_secs(5), async {
            loop {
                if snapshots.borrow_and_update().waiting_for_native_keys {
                    break;
                }
                snapshots.changed().await.unwrap();
            }
        })
        .await
        .expect("the narrowed list is applied");
        task.abort();
        let _ = task.await;
    }

    #[tokio::test]
    async fn routing_changes_sent_before_the_driver_runs_are_applied() {
        let mut node = settings("10.144.0.1/24", "full");
        node.peers.clear();
        node.listen.clear();
        node.instance_id = Some("test-gateway".into());
        let listeners = Listeners::bind(&node).await.unwrap();
        let path = CustomPath {
            target: PathTarget::Peer("10.144.0.7".parse().unwrap()),
            via: vec!["10.144.0.3".parse().unwrap()],
        };
        let cidr = IpNet::parse("192.168.10.0/24").unwrap();
        let (paths_tx, paths) = watch::channel(node.paths.clone());
        let (groups_tx, host_groups) = watch::channel(HostGroupUpdate {
            groups: node.host_groups.clone(),
            withheld: Vec::new(),
        });
        // Both receivers exist, but the driver has yet to start.
        paths_tx.send(vec![path.clone()]).unwrap();
        groups_tx
            .send(HostGroupUpdate {
                groups: vec![HostGroup {
                    cidr,
                    gateway: "test-gateway".into(),
                    backup_gateway: None,
                }],
                withheld: Vec::new(),
            })
            .unwrap();

        let running =
            start_with_routing(node, listeners, Some(Vec::new()), paths, host_groups).await;
        wait_for(&running, |snapshot| {
            snapshot
                .paths
                .iter()
                .any(|current| current.target == path.target && current.via == path.via)
        })
        .await;
        wait_for(&running, |snapshot| snapshot.advertising.contains(&cidr)).await;
    }

    #[tokio::test]
    async fn two_nodes_over_tcp() {
        two_nodes(Transport::Tcp).await;
    }

    #[tokio::test]
    async fn two_nodes_over_udp() {
        two_nodes(Transport::Udp).await;
    }

    #[test]
    fn a_refused_peer_backs_off_from_five_seconds_to_five_minutes() {
        let mut delay = DialDelay::new();
        // Ordinary failures double from the first delay.
        assert_eq!(delay.after(Duration::ZERO, false), REDIAL_MIN * 2);
        let redial = delay.redial;
        let waits: Vec<u64> = (0..8)
            .map(|_| delay.after(Duration::ZERO, true).as_secs())
            .collect();
        assert_eq!(waits, vec![5, 10, 20, 40, 80, 160, 300, 300]);
        // Refusals are not failed connections.
        assert_eq!(delay.redial, redial);
        // A new list starts the refusals over.
        delay.new_list();
        assert_eq!(delay.after(Duration::ZERO, true), REFUSED_MIN);
        // So does a connection the node did not refuse.
        delay.after(STABLE, false);
        assert_eq!(delay.after(Duration::ZERO, true), REFUSED_MIN);
        assert_eq!(delay.after(STABLE, false), REDIAL_MIN);
    }

    #[tokio::test]
    async fn a_repeated_syn_gets_the_same_sack_and_no_new_session() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        let (events, mut event_rx) = mpsc::channel(16);
        let shared = Shared {
            events,
            next_conn: Arc::new(AtomicU64::new(1)),
            stun: StunWaiters::default(),
            p2p: true,
        };
        let server = tokio::spawn(serve_udp(Arc::new(socket), shared));
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        client.connect(address).await.unwrap();
        let mut buffer = [0u8; 64];
        for _ in 0..2 {
            client.send(&udp::syn(7, 99)).await.unwrap();
            let n = timeout(Duration::from_secs(2), client.recv(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                udp::parse(&buffer[..n]),
                Datagram::Sack {
                    conn_id: 7,
                    magic: 99
                }
            );
        }
        let first = event_rx.recv().await.unwrap();
        assert!(matches!(first, Event::Opened { .. }));
        sleep(Duration::from_millis(100)).await;
        assert!(event_rx.try_recv().is_err(), "one session only");
        server.abort();
    }

    fn refused(kind: Refusal, remote: Option<&str>) -> RefusalInfo {
        RefusalInfo {
            kind,
            remote: remote.map(|text| text.parse().unwrap()),
        }
    }

    #[test]
    fn a_handshake_refusal_explains_only_a_network_without_neighbours() {
        let mismatch = refused(Refusal::SecurityMismatch, Some("192.0.2.5:40000"));
        let alone = Snapshot {
            refusal: Some(mismatch),
            ..Snapshot::default()
        };
        assert_eq!(alone.join_refusal(), Some(mismatch));
        assert_eq!(alone.unencrypted_refusal(), None);
        let joined = Snapshot {
            neighbours: vec![7],
            ..alone
        };
        assert_eq!(joined.join_refusal(), None);
        assert_eq!(Snapshot::default().join_refusal(), None);
    }

    #[test]
    fn unencrypted_traffic_is_a_failure_alone_and_an_alert_with_neighbours() {
        let plain = refused(Refusal::UnencryptedRefused, Some("192.0.2.9:40000"));
        // With a neighbour the network works: an alert, not a failure.
        let joined = Snapshot {
            neighbours: vec![7],
            refusal: Some(plain),
            ..Snapshot::default()
        };
        assert_eq!(joined.join_refusal(), None);
        assert_eq!(joined.unencrypted_refusal(), Some(plain));
        // Without one it explains why the network has no peer.
        let alone = Snapshot {
            refusal: Some(plain),
            ..Snapshot::default()
        };
        assert_eq!(alone.join_refusal(), Some(plain));
        assert_eq!(alone.unencrypted_refusal(), None);
        // No record: neither.
        let none = Snapshot {
            neighbours: vec![7],
            ..Snapshot::default()
        };
        assert_eq!(none.join_refusal(), None);
        assert_eq!(none.unencrypted_refusal(), None);
    }

    #[test]
    fn the_refusal_warning_names_the_network_the_peer_and_the_code() {
        let line = refusal_warning(
            "office",
            &refused(Refusal::SecretMismatch, Some("192.0.2.5:40000")),
        );
        assert!(line.starts_with("mesh: warning: network office: refused 192.0.2.5:40000: "));
        assert!(line.contains(": secret_mismatch: "), "{line}");
        let line = refusal_warning("office", &refused(Refusal::HandshakeRefused, None));
        assert!(line.contains("refused an unknown address: handshake_refused: "));
    }

    #[test]
    fn a_refusal_is_warned_about_once_per_peer_address_and_reason() {
        let start = Instant::now();
        let mut warned = RefusalWarnings::default();
        let from_a = refused(Refusal::SecurityMismatch, Some("192.0.2.5:40000"));
        assert!(warned.due(&from_a, start));
        // Another source port of the same host is the same peer.
        let again = refused(Refusal::SecurityMismatch, Some("192.0.2.5:40001"));
        assert!(!warned.due(&again, start + Duration::from_secs(29)));
        // Another reason or another host is news.
        assert!(warned.due(
            &refused(Refusal::SecretMismatch, Some("192.0.2.5:1")),
            start
        ));
        assert!(warned.due(
            &refused(Refusal::SecurityMismatch, Some("192.0.2.6:1")),
            start
        ));
        assert!(warned.due(&again, start + REFUSAL_WARN_EVERY));
    }

    /// Runs a listening hub until shutdown and says how long it took to
    /// stop after the signal.
    async fn stop_time(advertise: &[&str]) -> Duration {
        let mut hub = settings("10.144.0.1/24", "full");
        hub.peers.clear();
        hub.listen = vec![ListenConfig {
            transport: Transport::Tcp,
            port: 0,
            address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        }];
        hub.advertise_subnets = advertise
            .iter()
            .map(|text| IpNet::parse(text).unwrap())
            .collect();
        let listeners = Listeners::bind(&hub).await.unwrap();
        let rng = SystemRandom::new();
        let (_to_mesh, from_interface) = mpsc::channel(16);
        let (to_interface, _from_mesh) = mpsc::channel(16);
        let (snapshot_tx, mut snapshots) = watch::channel(Snapshot::default());
        let (shutdown_tx, shutdown) = watch::channel(false);
        let (_keep_networks, local_networks) = watch::channel(Some(Vec::new()));
        let (_keep_keys, native_keys) = watch::channel(None);
        let (_keep_dns, dns) = watch::channel(DnsSettings::default());
        let (_keep_groups, host_groups) = watch::channel(HostGroupUpdate::default());
        let (_keep_paths, paths) = watch::channel(Vec::new());
        let (_keep_overrides, route_overrides) = watch::channel(Vec::new());
        let (_keep_routes, foreign_routes) = watch::channel(Vec::new());
        let task = tokio::spawn(run(
            hub,
            KeyPair::generate(&rng).unwrap(),
            listeners,
            Channels {
                from_interface,
                to_interface,
                snapshots: snapshot_tx,
                local_networks,
                native_keys,
                dns,
                paths,
                route_policy: watch::channel(RoutePolicy::default()).1,
                host_groups,
                route_overrides,
                foreign_routes,
                shutdown,
                border: None,
            },
        ));
        timeout(Duration::from_secs(5), async {
            while snapshots.borrow().peer_id == 0 {
                snapshots.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
        let signalled = Instant::now();
        shutdown_tx.send(true).unwrap();
        timeout(Duration::from_secs(10), task)
            .await
            .expect("the node stops")
            .unwrap()
            .unwrap();
        let took = signalled.elapsed();
        if !advertise.is_empty() {
            assert!(snapshots.borrow().withdrawing);
            assert!(snapshots.borrow().advertising.is_empty());
        }
        took
    }

    #[tokio::test]
    async fn a_node_that_advertises_waits_after_withdrawing_before_it_stops() {
        // Spec §15.7 rule 6: withdraw, then close WITHDRAW_WAIT later.
        let took = stop_time(&["192.168.50.0/24"]).await;
        assert!(took >= WITHDRAW_WAIT, "{took:?}");
        assert!(took < WITHDRAW_WAIT + Duration::from_secs(2), "{took:?}");
        // Nothing to withdraw: it stops at once.
        let took = stop_time(&[]).await;
        assert!(took < Duration::from_secs(1), "{took:?}");
    }

    fn test_shared() -> (Shared, mpsc::Receiver<Event>) {
        let (events, event_rx) = mpsc::channel(64);
        (
            Shared {
                events,
                next_conn: Arc::new(AtomicU64::new(1)),
                stun: StunWaiters::default(),
                p2p: true,
            },
            event_rx,
        )
    }

    async fn stun_answer(client: &UdpSocket, id: stun::TransactionId) -> Option<SocketAddr> {
        let mut buffer = [0u8; 128];
        let n = timeout(Duration::from_millis(300), client.recv(&mut buffer))
            .await
            .ok()?
            .ok()?;
        let (answered, mapped) = stun::parse_response(&buffer[..n])?;
        assert_eq!(answered, id);
        Some(mapped)
    }

    #[tokio::test]
    async fn a_listener_answers_binding_requests_with_the_source_address_and_not_too_often() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        let (shared, _events) = test_shared();
        let server = tokio::spawn(serve_udp(Arc::new(socket), shared));
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        client.connect(address).await.unwrap();
        let own = client.local_addr().unwrap();
        let id = [7u8; 12];
        client.send(&stun::binding_request(&id)).await.unwrap();
        assert_eq!(stun_answer(&client, id).await, Some(own));
        // A burst gets at most the per-source limit in all.
        let mut answered = 1;
        for _ in 0..40 {
            client.send(&stun::binding_request(&id)).await.unwrap();
        }
        while stun_answer(&client, id).await.is_some() {
            answered += 1;
        }
        assert!(
            answered <= stun::PER_SOURCE_PER_SECOND as usize + 1,
            "{answered} answers"
        );
        // A request that is not a plain Binding gets no answer.
        let mut bad = stun::binding_request(&id);
        bad[0] = 0x00;
        bad[1] = 0x11;
        sleep(Duration::from_millis(1100)).await;
        client.send(&bad).await.unwrap();
        assert_eq!(stun_answer(&client, id).await, None);
        server.abort();
    }

    #[tokio::test]
    async fn with_p2p_off_a_listener_answers_no_binding_request_but_still_takes_a_syn() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        let (mut shared, _events) = test_shared();
        shared.p2p = false;
        let server = tokio::spawn(serve_udp(Arc::new(socket), shared));
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        client.connect(address).await.unwrap();
        let id = [9u8; 12];
        client.send(&stun::binding_request(&id)).await.unwrap();
        assert_eq!(stun_answer(&client, id).await, None);
        // A configured peer still connects: the Syn gets its Sack.
        let mut buffer = [0u8; 64];
        client.send(&udp::syn(7, 99)).await.unwrap();
        let n = timeout(Duration::from_secs(2), client.recv(&mut buffer))
            .await
            .expect("a Sack")
            .unwrap();
        assert_eq!(
            udp::parse(&buffer[..n]),
            Datagram::Sack {
                conn_id: 7,
                magic: 99
            }
        );
        server.abort();
    }

    #[tokio::test]
    async fn a_punch_socket_answers_no_binding_request() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        let (shared, _events) = test_shared();
        let (_commands, cmds) = mpsc::channel(4);
        let server = tokio::spawn(serve_endpoint(
            Arc::new(socket),
            shared,
            EndpointKind::Punch { reclaim: false },
            cmds,
        ));
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        client.connect(address).await.unwrap();
        let id = [1u8; 12];
        client.send(&stun::binding_request(&id)).await.unwrap();
        assert_eq!(stun_answer(&client, id).await, None);
        server.abort();
    }

    #[tokio::test]
    async fn a_punch_socket_takes_a_syn_only_from_an_allowed_address() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        let (shared, mut events) = test_shared();
        let (commands, cmds) = mpsc::channel(4);
        let server = tokio::spawn(serve_endpoint(
            Arc::new(socket),
            shared,
            EndpointKind::Punch { reclaim: false },
            cmds,
        ));
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        client.connect(address).await.unwrap();
        let mut buffer = [0u8; 64];
        client.send(&udp::syn(5, 6)).await.unwrap();
        assert!(
            timeout(Duration::from_millis(300), client.recv(&mut buffer))
                .await
                .is_err(),
            "no Sack for an address nobody asked for"
        );
        assert!(events.try_recv().is_err());
        commands
            .send(UdpCmd::Allow {
                from: client.local_addr().unwrap(),
                until: Instant::now() + Duration::from_secs(5),
            })
            .await
            .unwrap();
        // The command is taken before the datagram.
        sleep(Duration::from_millis(100)).await;
        client.send(&udp::syn(5, 6)).await.unwrap();
        let n = timeout(Duration::from_secs(2), client.recv(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            udp::parse(&buffer[..n]),
            Datagram::Sack {
                conn_id: 5,
                magic: 6
            }
        );
        assert!(matches!(events.recv().await, Some(Event::Opened { .. })));
        server.abort();
    }

    #[tokio::test]
    async fn a_socket_dials_a_session_from_itself_and_hole_punching_packets_are_ignored() {
        // The listener.
        let listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let listener_address = listener.local_addr().unwrap();
        let (listener_shared, mut listener_events) = test_shared();
        let (_listener_cmds, cmds) = mpsc::channel(4);
        let listening = tokio::spawn(serve_endpoint(
            Arc::new(listener),
            listener_shared,
            EndpointKind::Listener,
            cmds,
        ));
        // The dialling socket, a punch socket.
        let dialer = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let dialer_address = dialer.local_addr().unwrap();
        let (dialer_shared, mut dialer_events) = test_shared();
        let (commands, cmds) = mpsc::channel(4);
        let dialing = tokio::spawn(serve_endpoint(
            dialer.clone(),
            dialer_shared,
            EndpointKind::Punch { reclaim: false },
            cmds,
        ));
        let (done, answered) = oneshot::channel();
        let up = Arc::new(AtomicBool::new(false));
        commands
            .send(UdpCmd::Dial {
                remote: listener_address,
                conn_id: 11,
                magic: 12,
                refused: Arc::new(AtomicBool::new(false)),
                up: Some(up.clone()),
                done,
                openers: 0,
            })
            .await
            .unwrap();
        assert_eq!(
            timeout(Duration::from_secs(2), answered).await.unwrap(),
            Ok(true)
        );
        // The listener saw an inbound session from the dialer's address,
        // the dialer its own outbound one.
        // The writers stay alive: dropping one closes its session, and the
        // Closed event would then reach the listener's channel.
        let _listener_writer = match listener_events.recv().await {
            Some(Event::Opened {
                inbound,
                remote,
                writer,
                ..
            }) => {
                assert_eq!(remote, Some(dialer_address));
                assert_eq!(inbound, Some((dialer_address, link::Transport::Udp)));
                writer
            }
            _ => panic!("the listener opened no session"),
        };
        let _dialer_writer = match dialer_events.recv().await {
            Some(Event::Opened {
                inbound,
                remote,
                up: opened_up,
                writer,
                ..
            }) => {
                assert_eq!(inbound, None);
                assert_eq!(remote, Some(listener_address));
                assert!(Arc::ptr_eq(&opened_up.unwrap(), &up));
                writer
            }
            _ => panic!("the dialler opened no session"),
        };
        // A hole punching packet reaches nobody.
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        peer.send_to(&udp::hole_punch(3, [9; 16]), listener_address)
            .await
            .unwrap();
        sleep(Duration::from_millis(100)).await;
        assert!(listener_events.try_recv().is_err());
        listening.abort();
        dialing.abort();
    }

    /// A dialling punch socket and a bare socket standing for the member:
    /// the dial runs as `punch` says. Returns the member's socket and the
    /// dial's task; the task is aborted by the test.
    async fn bare_member_and_dial(
        punch: bool,
    ) -> (
        UdpSocket,
        tokio::task::JoinHandle<bool>,
        tokio::task::JoinHandle<()>,
    ) {
        let member = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let member_address = member.local_addr().unwrap();
        let dialer = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let (shared, events) = test_shared();
        // Opened events are not read; keep the channel alive.
        std::mem::forget(events);
        let (commands, cmds) = mpsc::channel(8);
        let serving = tokio::spawn(serve_endpoint(
            dialer,
            shared,
            EndpointKind::Punch { reclaim: false },
            cmds,
        ));
        let dialing = tokio::spawn(async move {
            let rng = SystemRandom::new();
            let cancel = Cancel::default();
            endpoint_dial(
                &commands,
                member_address,
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(false)),
                &cancel,
                &rng,
                punch,
            )
            .await
        });
        (member, dialing, serving)
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Got {
        Syn { conn_id: u32, magic: u64 },
        HolePunch,
        Other,
    }

    async fn next_datagram(member: &UdpSocket, wait: Duration) -> Option<(Got, SocketAddr)> {
        let mut buffer = [0u8; 64];
        let (n, from) = timeout(wait, member.recv_from(&mut buffer))
            .await
            .ok()?
            .ok()?;
        let got = match udp::parse(&buffer[..n]) {
            Datagram::Syn { conn_id, magic } => Got::Syn { conn_id, magic },
            Datagram::HolePunch { .. } => Got::HolePunch,
            _ => Got::Other,
        };
        Some((got, from))
    }

    #[tokio::test]
    async fn a_punching_dial_leads_with_hole_punch_packets_and_resends_its_syn_until_the_sack() {
        let (member, dialing, serving) = bare_member_and_dial(true).await;
        let wait = Duration::from_secs(1);
        // The openers come first, from the socket the Syn comes from.
        let (first, from) = next_datagram(&member, wait).await.unwrap();
        assert!(first == Got::HolePunch);
        let (second, again) = next_datagram(&member, wait).await.unwrap();
        assert!(second == Got::HolePunch);
        assert_eq!(from, again);
        let (syn, syn_from) = next_datagram(&member, wait).await.unwrap();
        assert_eq!(syn_from, from);
        let Got::Syn { conn_id, magic } = syn else {
            panic!("the Syn does not lead: {syn:?}");
        };
        // Resent about every 200 ms with the same conn_id and magic.
        let started = Instant::now();
        for _ in 0..2 {
            let (resent, _) = next_datagram(&member, wait).await.unwrap();
            assert_eq!(resent, Got::Syn { conn_id, magic });
        }
        assert!(started.elapsed() >= Duration::from_millis(300));
        assert!(started.elapsed() < Duration::from_millis(700));
        // The Sack stops it.
        member
            .send_to(&udp::sack(conn_id, magic), from)
            .await
            .unwrap();
        sleep(Duration::from_millis(50)).await;
        while next_datagram(&member, Duration::from_millis(10))
            .await
            .is_some()
        {}
        assert!(
            next_datagram(&member, Duration::from_millis(700))
                .await
                .is_none(),
            "a Syn after the Sack"
        );
        dialing.abort();
        serving.abort();
    }

    #[tokio::test]
    async fn a_punching_syn_is_resent_for_the_window_and_no_longer() {
        let (member, dialing, serving) = bare_member_and_dial(true).await;
        let mut syns = Vec::new();
        let mut punches = 0;
        let end = Instant::now() + Duration::from_millis(3600);
        while let Some((datagram, _)) =
            next_datagram(&member, end.saturating_duration_since(Instant::now())).await
        {
            match datagram {
                Got::HolePunch => {
                    assert!(syns.is_empty(), "a HolePunch after the Syn");
                    punches += 1;
                }
                Got::Syn { conn_id, magic } => syns.push((conn_id, magic)),
                other @ Got::Other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(punches, usize::from(direct::PUNCH_OPENERS));
        // The first Syn and the resends at 200 ms steps short of 3 s.
        assert!(
            (13..=15).contains(&syns.len()),
            "{} Syns in the window",
            syns.len()
        );
        assert!(syns.iter().all(|syn| *syn == syns[0]));
        assert!(!dialing.await.unwrap());
        serving.abort();
    }

    #[tokio::test]
    async fn an_ordinary_dial_sends_one_syn_and_no_hole_punch_packet() {
        let (member, dialing, serving) = bare_member_and_dial(false).await;
        let (first, _) = next_datagram(&member, Duration::from_secs(1))
            .await
            .unwrap();
        assert!(matches!(first, Got::Syn { .. }));
        assert!(
            next_datagram(&member, Duration::from_millis(900))
                .await
                .is_none(),
            "a dial that is not a punch never sends again"
        );
        dialing.abort();
        serving.abort();
    }

    #[tokio::test]
    async fn a_dial_without_a_sack_ends_with_no_session() {
        // Nothing listens at the address: the Sack never comes.
        let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let silent_address = silent.local_addr().unwrap();
        let dialer = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let (shared, mut events) = test_shared();
        let (commands, cmds) = mpsc::channel(4);
        let dialing = tokio::spawn(serve_endpoint(
            dialer,
            shared,
            EndpointKind::Punch { reclaim: false },
            cmds,
        ));
        let rng = SystemRandom::new();
        let cancel = Cancel::default();
        let connected = endpoint_dial(
            &commands,
            silent_address,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            &cancel,
            &rng,
            false,
        )
        .await;
        assert!(!connected);
        assert!(events.try_recv().is_err());
        dialing.abort();
    }

    #[tokio::test]
    async fn a_measurement_collects_the_answers_of_the_listeners_it_asks() {
        // Two servers, one probing socket: both answer with the prober's
        // address, so the node would call it a cone.
        let mut servers = Vec::new();
        let mut addresses = Vec::new();
        for _ in 0..2 {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            addresses.push(socket.local_addr().unwrap());
            let (shared, _events) = test_shared();
            servers.push(tokio::spawn(serve_udp(Arc::new(socket), shared)));
        }
        let prober = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let own = prober.local_addr().unwrap();
        let (shared, mut events) = test_shared();
        let (_commands, cmds) = mpsc::channel(4);
        let serving = tokio::spawn(serve_endpoint(
            prober.clone(),
            shared.clone(),
            EndpointKind::Punch { reclaim: false },
            cmds,
        ));
        let probe = nat::Probe {
            endpoint: Endpoint::Punch(0),
            round: 4,
            servers: addresses.clone(),
            names: Vec::new(),
        };
        tokio::spawn(stun_probe(prober, probe, shared));
        match timeout(Duration::from_secs(5), events.recv())
            .await
            .unwrap()
        {
            Some(Event::StunDone {
                endpoint,
                round,
                samples,
            }) => {
                assert_eq!((endpoint, round), (Endpoint::Punch(0), 4));
                assert_eq!(samples.len(), 2);
                for (sample, server) in samples.iter().zip(&addresses) {
                    assert_eq!((sample.server, sample.mapped), (*server, own));
                }
            }
            _ => panic!("no measurement result"),
        }
        serving.abort();
        for server in servers {
            server.abort();
        }
    }
}
