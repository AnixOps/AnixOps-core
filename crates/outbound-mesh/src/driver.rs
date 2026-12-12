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
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch, Notify};
use tokio::time::{interval, sleep, MissedTickBehavior};

use self::dialing::{
    dial, note_refusal, serve_endpoint, AbortAll, DirectDriver, EndpointHandle, EndpointKind,
};
pub use self::start::{run, run_with_migration, run_with_migration_and_witness};
#[cfg(feature = "outbound")]
pub(crate) use self::start::run_with_path_queries;
pub(crate) use self::start::PathQuery;
use crate::config::{
    CustomPath, HostGroupUpdate, MeshSettings, PathTarget, Role, RoutePolicy, SecurityMode,
    Transport,
};
use crate::direct;
use crate::dns::{DnsSettings, Names};
use crate::link::{self, Admission, CloseReason, HandshakeBudget, Refusal, Ticket};
use crate::nat::Endpoint;
use crate::net::IpNet;
use crate::node::{Action, ConnId, Counters, Node, RefusalInfo, SyncOversize, WITHDRAW_WAIT};
use crate::paths::PathStatus;
use crate::routes::PeerId;
use crate::secure::noise::KeyPair;
use crate::stun::{self, Sample};
use crate::wire::tcp::{encode_frame, FrameDecoder};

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

async fn run_inner(
    settings: MeshSettings,
    static_key: KeyPair,
    listeners: Listeners,
    channels: Channels,
    mut migration: Option<mpsc::Receiver<MigrationRoutes>>,
    witness: Option<LegacyWitnessServer>,
    mut path_queries: Option<mpsc::Receiver<PathQuery>>,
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
        drop(path_queries.take());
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
            query = start::next_path_query(&mut path_queries) => {
                if let Some(query) = query {
                    if !query.reply.is_closed() && !*shutdown.borrow() {
                        let path = node.probe_path(query.destination, query.packet_len, Instant::now());
                        let _ = query.reply.send(path);
                    }
                } else {
                    path_queries = None;
                }
            }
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
                    drop(path_queries.take());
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

mod dialing;
mod start;

#[cfg(test)]
mod tests;
