//! One node of one network, without I/O: connections and their handshakes,
//! keep-alive (spec §10), peer RPC (spec §11) with route synchronisation
//! (spec §12) and the latency centre (spec §13.3), forwarding (spec §14) and
//! the virtual-network traffic with its intranet checks (spec §15).
//!
//! The driver owns the sockets and the virtual interface. It tells the node
//! about connections ([`Node::connect`], [`Node::accept`],
//! [`Node::receive`], [`Node::disconnected`]), hands it IP packets from the
//! interface ([`Node::send_ip`]), calls [`Node::tick`] about once a second,
//! and carries out the [`Action`]s the node queues.
//!
//! Broadcast and multicast go to every direct neighbour (spec §15.3).
//!
//! In the secure mode a node that is not a neighbour is reached over an
//! end-to-end relay session (spec §9): packets for it wait (at most
//! [`RELAY_QUEUE`]) while relay msg1 goes out, retried as new handshakes
//! after 200, 400 and 800 ms and given up 1.6 s after the last; when both
//! ends start at once the smaller node ID stays the initiator. The
//! answering side keeps its packets until the initiator's first packet
//! makes the pending session current.
//!
//! Custom paths (spec §17.2) run in [`crate::paths`]: this node answers
//! `MeshPathRpc`, asks waypoints, relays type 40 as a waypoint and sends
//! its own traffic, probes, errors and echoes.
//!
//! Not here yet: shared nodes (spec §16).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ring::error::Unspecified;
use ring::rand::SecureRandom;

use crate::config::{
    GatewayRole, MeshSettings, NetworkKind, Role, RoutePolicy, SecurityMode,
    Transport as ListenTransport,
};
use crate::direct::{self, Connector};
use crate::dns::intercept::Interceptor;
use crate::dns::{Names, NetworkView};
use crate::legacy::keys::digest;
use crate::legacy::LegacyCipher;
use crate::link::{self, CloseReason, Crypto, Dropped, Handshaking, Link, Refusal, Step, Up};
use crate::nat::{self, Endpoint, Nat};
use crate::net::IpNet;
use crate::paths::{Answer, Facts, PathRuntime};
use crate::proactive;
use crate::route::center::{self, CentreServer, GlobalPeerMap, PeerMap, ReportPeers};
use crate::route::messages::{FeatureFlags, RoutePeerInfo, Uuid};
use crate::route::sync::{Failure, RouteSync};
use crate::route::topology::{Metric, Route};
use crate::routes::{self, Denied, PeerId, RouteTable};
use crate::rpc::reassembly::Reassembler;
use crate::secure::handshake::{
    keeps_initiating, relay_respond, HandshakeError, Local, RelayAnswer, RelayInitiator,
};
use crate::secure::messages::Action as SessionAction;
use crate::secure::noise::{KeyPair, LEN};
use crate::secure::session::{Namespace, SessionKey, Sessions};
use crate::waypoint::{self, Capabilities};
use crate::wire::header::relay_in_place;
use crate::wire::{flags, packet_type, NodeHeader, HEADER_LEN};

/// The driver's name for one connection.
pub type ConnId = u64;

/// A point-in-time route-table selection and its live link. This does not
/// authorize a prefix or prove the identity of its remote advertiser.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LegacySubnetPath {
    pub prefix: IpNet,
    pub advertiser: PeerId,
    pub hops: u32,
    pub connection: ConnId,
    pub next_hop: PeerId,
}

/// Managed selection facts only. `claimed_instance` and the admitted key in
/// route information are not a signed binding to a gateway or region.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedSubnetPath {
    pub path: LegacySubnetPath,
    pub claimed_instance: String,
    pub announced_admitted_key: [u8; LEN],
    pub next_hop_admitted_key: [u8; LEN],
    /// A currently installed end session, never a remembered ended binding
    /// or an in-progress handshake. This does not authenticate route info.
    pub end_session: Option<ManagedEndSession>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManagedEndSession {
    pub namespace: Namespace,
    pub peer_static: [u8; LEN],
    pub generation: u32,
}

/// Packets kept for one destination while its relay session is being set
/// up (spec §9).
pub const RELAY_QUEUE: usize = 32;
/// First wait for relay msg2; doubled for each new attempt (spec §9).
pub const RELAY_RETRY_START: Duration = Duration::from_millis(200);
/// New attempts after the first relay msg1 (spec §9).
pub const RELAY_RETRIES: u32 = 3;
/// How long packets wait for a session this node answered, pending until
/// the initiator's first packet arrives (spec §9 rule 2), before this node
/// starts a handshake of its own.
pub const RELAY_PENDING_WAIT: Duration = Duration::from_secs(10);

/// A relay session being set up with a node that is not a neighbour.
struct Relay {
    initiator: Option<RelayInitiator>,
    /// msg1 sent so far by this node.
    attempts: u32,
    /// When to send the next msg1 (or give up); `None` while waiting for
    /// nothing.
    due: Option<Instant>,
    queue: VecDeque<(u8, Vec<u8>)>,
}

/// Largest RPC body this node sends (spec §11.2); larger ones are dropped
/// and counted.
pub const MAX_RPC_BODY: usize = 4 * 1024 * 1024;

/// A refusal for a key off the native key list is reported for this long
/// unless another follows (docs/architecture/mesh-status.md).
pub const NOT_NATIVE_HOLD: Duration = Duration::from_secs(10 * 60);

/// A handshake that did not complete is reported for this long unless
/// another follows (docs/architecture/mesh-status.md, "握手阶段被拒的记录").
pub const REFUSAL_HOLD: Duration = Duration::from_secs(10 * 60);

/// Unencrypted traffic is reported for this long after the last packet.
pub const UNENCRYPTED_HOLD: Duration = Duration::from_secs(60);

/// Most subnets installed as system routes for one network: as many as
/// [`routes::MAX_SUBNETS_PER_PEER`] for sixteen advertising members; any
/// further subnets are not installed.
pub const MAX_SYSTEM_ROUTES: usize = 16 * routes::MAX_SUBNETS_PER_PEER;

/// Route synchronisation service (spec §11.4).
pub const ROUTE_SERVICE: &str = "OspfRouteRpc";
/// `SyncRouteInfo` method.
pub const METHOD_SYNC_ROUTE_INFO: u32 = 1;
/// First keep-alive interval (spec §10).
pub const PING_START: Duration = Duration::from_secs(1);
/// Longest keep-alive interval (spec §10).
pub const PING_MAX: Duration = Duration::from_secs(32);
/// A ping unanswered this long is missed (spec §10).
pub const PING_TIMEOUT: Duration = Duration::from_secs(2);
/// Missed pings in a row that close a connection (spec §10).
pub const PING_MISSES: u32 = 5;
/// A node changes its ID because of a conflict at most this often; past
/// that it only warns, so that a member forging information cannot make
/// it change again and again (spec §12.3).
pub const ID_RENEW_INTERVAL: Duration = Duration::from_secs(600);
/// How long a node that stops keeps its connections after withdrawing its
/// subnet advertisements, so that the network moves to another advertiser
/// first (spec §15.7 rule 6).
pub const WITHDRAW_WAIT: Duration = Duration::from_secs(3);
/// How long a standby gateway must have had a direct neighbour before it
/// may advertise a host group range: time for the first route
/// synchronisation to show whether the gateway is online (spec §15.7
/// rule 5).
pub const STANDBY_SETTLE: Duration = Duration::from_secs(3);
/// How long a capability query waits (spec §17.2.4).
pub const PATH_QUERY_TIMEOUT_MS: u32 = 5000;
/// How long a member that asked this node to punch towards it counts as
/// the reason a direct connection with it came up.
pub const PUNCHED_MEMORY: Duration = Duration::from_secs(30);
/// Version string announced in route information (spec §12.3).
pub const VERSION_STRING: &str = "2.6.4-compat";

/// Something the driver must do.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// Write a node packet on a connection.
    Send { conn: ConnId, packet: Vec<u8> },
    /// Write an IP packet to the virtual interface.
    Deliver(Vec<u8>),
    /// Hand an IP packet for another region to the backbone (border nodes,
    /// [`Node::set_border`]).
    ToBackbone(Vec<u8>),
    /// Close a connection.
    ///
    /// `peer` is the neighbour when the connection had finished its
    /// handshake.
    Close {
        conn: ConnId,
        reason: CloseReason,
        peer: Option<u32>,
    },
    /// Connect to the member `peer` on its own, trying `targets` one after
    /// the other (spec §20.2 step 2). The driver reports the end of the
    /// attempt with [`Node::direct_finished`], `attempt` as given.
    DirectDial {
        peer: u32,
        attempt: u64,
        targets: Vec<direct::Target>,
        /// When set, the UDP candidates are dialled from this local UDP
        /// socket, whose mapped address the member was told (spec §20.2
        /// step 3); otherwise each from a new socket.
        endpoint: Option<Endpoint>,
        /// The member was asked to send a hole punching packet: the first
        /// Syn waits [`direct::ASSIST_DELAY`].
        assisted: bool,
    },
    /// Stop the attempt to connect to `peer`, unless a connection is open
    /// already.
    DirectCancel { peer: u32 },
    /// Send one hole punching datagram from this node's UDP listener on
    /// `port` to `to` (spec §20.2 step 3).
    HolePunch { port: u16, to: SocketAddr },
    /// Send Binding requests from a local UDP socket and report the
    /// answers with [`Node::stun_finished`] (spec §20.1).
    StunProbe(nat::Probe),
    /// Open the punch socket `id` (a UDP socket on a system-chosen port that
    /// takes part in hole punching only) and report it with
    /// [`Node::punch_opened`]; [`Node::punch_closed`] when it cannot be
    /// opened.
    PunchOpen { id: u32 },
    /// Send the hole punching packets of a `SendPunchPacketCone` call from
    /// `endpoint` to `to` (spec §20.3 step 2), and let the socket take a Syn
    /// from `to` for a while.
    PunchCone {
        endpoint: Endpoint,
        to: SocketAddr,
        transaction_id: u32,
        schedule: direct::ConeSchedule,
    },
    /// Send a Syn to `remote` from the local socket `endpoint` and carry on
    /// as with any UDP connection (spec §20.3 step 3). The driver reports
    /// the end with the same event as a direct connection attempt.
    PunchDial {
        peer: u32,
        attempt: u64,
        endpoint: Endpoint,
        remote: SocketAddr,
    },
}

/// Counters for the status (requirement R16).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// IP packets refused before sending: not intranet, no route.
    pub refused_outgoing: u64,
    /// IP packets from peers refused by the source and destination checks.
    pub refused_incoming: u64,
    /// Packets for this node that failed the receive checks.
    pub dropped: u64,
    /// Data or RPC that arrived without encryption (spec §7.6, §8.7).
    pub unencrypted: u64,
    /// Packets relayed for other nodes.
    pub relayed: u64,
    /// Packets that could not be relayed or sent: no route, hop limit.
    pub unroutable: u64,
    /// Times this node took new node and route IDs after a conflict.
    pub id_renewals: u64,
    /// Node information refused: over a limit or malformed (spec §12.3).
    pub refused_infos: u64,
    /// Information of new nodes refused past the storage budget.
    pub refused_over_budget: u64,
    /// Connection graphs refused: over the limits or malformed (§12.4).
    pub refused_graphs: u64,
    /// Connection rows refused past the stored edge limit (§12.4).
    pub refused_rows: u64,
    /// Connection graphs sent cut short: past the limits of §12.4, or
    /// halved for delivery (§12.2).
    pub cut_graphs: u64,
    /// Node information off the native key list (spec §8.3.1 rule 4).
    pub refused_not_native: u64,
    /// RPC bodies not sent for being over [`MAX_RPC_BODY`].
    pub oversize_rpc: u64,
    /// RPC calls dropped for a body over 8 MiB (spec §11.2).
    pub oversize_calls: u64,
    /// Route sync sessions closed because a connection graph could not be
    /// delivered in time (spec §12.2).
    pub graph_timeouts: u64,
    /// Nodes refused or reachable nodes evicted because the node table is
    /// full (spec §12.3, §12.4).
    pub refused_at_capacity: u64,
    /// Route sync batches a neighbour answered with an error, or whose call
    /// failed: closed sessions may come from the link or the neighbour.
    pub sync_errors: u64,
}

/// Oversized synchronisations, for the alert of spec §11.2 and §12.2; each
/// kind keeps its last occurrence while the node runs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncOversize {
    /// A route sync call from the direct neighbour `.0`, over that
    /// connection, was dropped at `.1` bytes, over the 8 MiB limit.
    pub received: Option<(u32, usize)>,
    /// The neighbours whose sessions were closed at the last check that
    /// closed any: the connection graph, even cut by half, was not
    /// answered within twice 60 seconds.
    pub undelivered: Vec<u32>,
}

impl SyncOversize {
    pub fn is_empty(&self) -> bool {
        self.received.is_none() && self.undelivered.is_empty()
    }
}

#[derive(Default)]
struct Ping {
    seq: u32,
    outstanding: Option<(u32, Instant)>,
    misses: u32,
    interval: Duration,
    next_at: Option<Instant>,
}

struct Conn {
    link: Link,
    peer: Option<u32>,
    ping: Ping,
    rtt: Option<Duration>,
    /// The peer's underlay address, when the driver told it
    /// ([`Node::set_remote`]).
    remote: Option<SocketAddr>,
    /// The transport the driver carries this connection on
    /// ([`Node::set_transport`]).
    transport: Option<link::Transport>,
    /// This node opened the connection (dialled), as opposed to accepted it.
    outbound: bool,
    /// A packet arrived on this connection after the handshake.
    heard: bool,
}

impl Conn {
    /// What the peer's side of this connection amounts to when it ends
    /// now, without having worked.
    fn abandoned(&self) -> Option<Refusal> {
        if self.peer.is_none() {
            if self.link.awaiting_peer() {
                return Some(Refusal::HandshakeRefused);
            }
            return None;
        }
        // A default-mode server that does not know this node's digest
        // answers with zeros and closes; a credential node answers with
        // zeros too (spec §6.4) but goes on talking, so the answer counts
        // only together with the silence after it.
        if self.link.zero_digest_reply() && !self.heard {
            return Some(Refusal::SecretMismatch);
        }
        None
    }
}

/// The last handshake this node refused or that was refused to it, and
/// where it came from (spec §5.2 rule 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefusalInfo {
    pub kind: Refusal,
    /// The peer's underlay address, when known.
    pub remote: Option<SocketAddr>,
}

struct RefusalRecord {
    info: RefusalInfo,
    at: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CallKind {
    SyncRoute,
    ReportPeers,
    GetPeerMap,
    /// `MeshPathRpc.Capabilities` (spec §17.2.4).
    PathCaps,
    /// `DirectConnectorRpc.GetIpList` (spec §20.2 step 1). The attempt
    /// number in `batch` is 0 for the question to a neighbour about its UDP
    /// listening ports, which serve as STUN servers (spec §20.1).
    GetIpList,
    /// `UdpHolePunchRpc.SelectPunchListener` (spec §20.3 step 1).
    SelectPunch,
    /// `UdpHolePunchRpc.SendPunchPacketCone` (spec §20.3 step 2).
    PunchCone,
    /// `DirectConnectorRpc.SendUdpHolePunchPacket` (spec §20.2 step 3);
    /// the answer is of no use.
    PunchAssist,
}

struct Outgoing {
    peer: u32,
    kind: CallKind,
    deadline: Instant,
    /// The route sync batch the call carries, or the direct connection
    /// attempt it belongs to (0 for other calls).
    batch: u64,
}

/// The node's identity in its network: node ID, instance ID and route ID,
/// generated anew by [`Node::new`] at every start (spec §12.3). The static
/// key is kept per network by the caller and passed in.
struct Identity {
    peer_id: u32,
    inst_id: Uuid,
    route_id: u64,
}

impl Identity {
    fn generate(rng: &dyn SecureRandom) -> Result<Self, Unspecified> {
        let mut bytes = [0u8; 28];
        rng.fill(&mut bytes)?;
        let mut peer_id = [0u8; 4];
        peer_id.copy_from_slice(&bytes[..4]);
        let mut inst_id = [0u8; 16];
        inst_id.copy_from_slice(&bytes[4..20]);
        let mut route_id = [0u8; 8];
        route_id.copy_from_slice(&bytes[20..]);
        Ok(Self {
            // 0 is no node (spec §4.1).
            peer_id: u32::from_le_bytes(peer_id).max(1),
            inst_id: Uuid(inst_id),
            route_id: u64::from_le_bytes(route_id),
        })
    }
}

pub struct Node {
    settings: MeshSettings,
    local: Local,
    legacy: Option<LegacyCipher>,
    sessions: Sessions,
    sync: RouteSync,
    routes: RouteTable,
    /// The system routes chosen from `routes`, and how many routable
    /// subnets did not fit; chosen again whenever `routes` changes.
    system_routes: Vec<IpNet>,
    system_routes_truncated: usize,
    /// Networks of this machine's other interfaces, as last reported.
    local_networks: Vec<IpNet>,
    /// Routes other mesh programs carry on this machine (spec §15.4).
    foreign_routes: Vec<IpNet>,
    /// Overlapping subnets the user routes through the mesh anyway.
    route_overrides: Vec<IpNet>,
    conns: BTreeMap<ConnId, Conn>,
    reassembler: Reassembler,
    calls: BTreeMap<i64, Outgoing>,
    next_transaction: i64,
    centre: CentreServer,
    peer_map: GlobalPeerMap,
    /// When, to which centre and what this node last reported.
    last_report: Option<(Instant, u32, PeerMap)>,
    /// When and from which centre this node last fetched the map.
    last_fetch: Option<(Instant, u32)>,
    actions: VecDeque<Action>,
    counters: Counters,
    duplicate_id: bool,
    sync_oversize: SyncOversize,
    /// The last peer refused for a static key off the native key list
    /// (spec §8.3.1 rule 5), and when.
    not_native: Option<(u32, Instant)>,
    /// The last handshake that did not complete, or unencrypted traffic
    /// refused (spec §5.2 rule 6, §7.6).
    refusal: Option<RefusalRecord>,
    /// How many refusals were recorded, so that the driver can tell a new
    /// one from the one it already reported.
    refusals: u64,
    /// When this node last took a new identity after a conflict.
    renewed_at: Option<Instant>,
    /// Relay sessions being set up, by destination (secure mode only).
    relays: BTreeMap<u32, Relay>,
    /// The intranet name list (requirement R28), built again when the
    /// members or the `dns` settings change.
    names: Arc<Names>,
    /// Answers the resolver address on the virtual interface.
    resolver: Interceptor,
    /// What this node advertises now in field 5 (spec §15.2, §15.7).
    advertising: Vec<IpNet>,
    /// Other mesh destinations actually carried by host migration rules.
    migration_subnets: Vec<IpNet>,
    /// Host group ranges this node advertises as the standby gateway
    /// because no other reachable member does (spec §15.7 rule 5).
    standing_in: Vec<IpNet>,
    /// Since when this node has had a direct neighbour without a break.
    neighbours_since: Option<Instant>,
    /// The node withdrew its advertisements to stop (spec §15.7 rule 6).
    withdrawn: bool,
    /// Custom paths and the capability cache (spec §17.2).
    paths: PathRuntime,
    /// Which members are connected to on this node's own initiative, and
    /// the state of each (spec §20.2).
    direct: Connector,
    /// The listeners the driver bound, with their actual ports.
    listeners: Vec<(ListenTransport, SocketAddr)>,
    /// Limits `SendUdpHolePunchPacket` (spec §20.2 step 3).
    punch: direct::PunchLimiter,
    /// NAT discovery (spec §20.1) and the sockets of hole punching.
    nat: Nat,
    /// Neighbours whose UDP listening ports were asked for.
    stun_asked: BTreeSet<u32>,
    /// The hole punching in progress, by member (spec §20.3).
    punches: BTreeMap<u32, direct::PunchSession>,
    /// Limits the callers of `UdpHolePunchRpc` (spec §20.3).
    cone_limit: direct::PunchLimiter,
    /// Members that asked this node to punch towards them lately: a direct
    /// connection that comes up with one of them is a punched one.
    punched: BTreeMap<u32, Instant>,
    /// Wall-clock time of the last tick.
    clock: (i64, i32),
    /// Cached shortest-path routing tables (invalidated on topology/peer_map changes).
    route_cache: std::sync::Mutex<RouteCache>,
}

#[derive(Default)]
struct RouteCache {
    hops: Option<BTreeMap<u32, Route>>,
    latency: Option<BTreeMap<u32, Route>>,
}

/// Routes from any node of the topology, with the latencies the centre
/// measured (spec §13).
fn routes_from(
    sync: &RouteSync,
    peer_map: &GlobalPeerMap,
    source: u32,
    metric: Metric,
) -> BTreeMap<u32, Route> {
    let map = &peer_map.map;
    sync.topology().routes(source, metric, |a, b| {
        map.get(&a)
            .and_then(|row| row.get(&b))
            .and_then(|&ms| u64::try_from(ms).ok())
    })
}

/// What custom paths need to know about the network (spec §17.2.3).
struct NodeFacts<'a> {
    id: u32,
    sync: &'a RouteSync,
    peer_map: &'a GlobalPeerMap,
    routes: &'a RouteTable,
    metric: Metric,
    own: BTreeMap<u32, Route>,
    direct: BTreeSet<u32>,
    unverified_direct: bool,
    /// Routes from other nodes, computed when first asked.
    others: RefCell<BTreeMap<u32, BTreeMap<u32, Route>>>,
}

fn node_facts<'a>(
    id: u32,
    settings: &MeshSettings,
    sync: &'a RouteSync,
    peer_map: &'a GlobalPeerMap,
    conns: &BTreeMap<ConnId, Conn>,
    routes: &'a RouteTable,
) -> NodeFacts<'a> {
    let metric = match settings.route_policy {
        RoutePolicy::Hops => Metric::Hops,
        RoutePolicy::Latency => Metric::Latency,
    };
    NodeFacts {
        id,
        sync,
        peer_map,
        routes,
        metric,
        own: routes_from(sync, peer_map, id, metric),
        direct: conns.values().filter_map(|conn| conn.peer).collect(),
        unverified_direct: settings.security == SecurityMode::ForwardSecrecy
            && settings.native_keys.is_none(),
        others: RefCell::new(BTreeMap::new()),
    }
}

fn info_addresses(info: &RoutePeerInfo) -> impl Iterator<Item = IpAddr> {
    info.ipv4
        .map(IpAddr::V4)
        .into_iter()
        .chain(info.ipv6.map(|(v6, _)| IpAddr::V6(v6)))
}

impl Facts for NodeFacts<'_> {
    fn self_id(&self) -> u32 {
        self.id
    }

    fn owners(&self, address: IpAddr) -> Vec<u32> {
        self.sync
            .infos()
            .filter(|info| info.peer_id != self.id && self.reachable(info.peer_id))
            .filter(|info| info_addresses(info).any(|own| own == address))
            .map(|info| info.peer_id)
            .collect()
    }

    fn reachable(&self, id: u32) -> bool {
        self.direct.contains(&id) || self.own.contains_key(&id)
    }

    fn direct(&self, id: u32) -> bool {
        self.direct.contains(&id)
    }

    fn relays(&self, id: u32) -> bool {
        self.sync
            .info(id)
            .is_some_and(|info| !info.features.avoid_relay_data)
    }

    fn hops(&self, from: u32, to: u32) -> Option<u32> {
        if from == to {
            return Some(0);
        }
        if from == self.id {
            return self.own.get(&to).map(|route| route.hops);
        }
        let mut others = self.others.borrow_mut();
        let routes = others
            .entry(from)
            .or_insert_with(|| routes_from(self.sync, self.peer_map, from, self.metric));
        routes.get(&to).map(|route| route.hops)
    }

    fn advertiser(&self, subnet: &IpNet) -> Option<u32> {
        self.routes
            .lookup_by(subnet.network(), |peer| {
                self.own.get(&peer.0).map(|route| route.hops)
            })
            .ok()
            .map(|peer| peer.0)
    }

    fn unverified_direct(&self) -> bool {
        self.unverified_direct
    }

    fn in_topology(&self, id: u32) -> bool {
        self.sync.info(id).is_some()
    }

    fn version(&self, id: u32) -> Option<u32> {
        self.sync.info(id).map(|info| info.version)
    }

    fn address(&self, id: u32) -> Option<IpAddr> {
        self.sync
            .info(id)
            .and_then(|info| info_addresses(info).next())
    }
}

/// The facts of `$node` for its path runtime, borrowing only the fields the
/// runtime does not live in.
macro_rules! facts {
    ($node:expr) => {
        node_facts(
            $node.local.id,
            &$node.settings,
            &$node.sync,
            &$node.peer_map,
            &$node.conns,
            &$node.routes,
        )
    };
}

/// What a node advertises (field 5): nothing on access nodes and after
/// [`Node::withdraw`]; otherwise `subnets.advertise` without host group
/// ranges, the ranges of the groups it is the gateway of, and the ranges it
/// stands in for as the standby gateway.
fn advertising(settings: &MeshSettings, standing_in: &[IpNet], withdrawn: bool) -> Vec<IpNet> {
    if withdrawn || settings.role != Role::Full {
        return Vec::new();
    }
    let mut out = settings.plain_advertised();
    for (group, role) in settings.gateway_groups() {
        let advertised = match role {
            GatewayRole::Gateway => true,
            GatewayRole::Backup => standing_in.contains(&group.cidr),
        };
        if advertised && !out.contains(&group.cidr) {
            out.push(group.cidr);
        }
    }
    out
}

fn own_info(
    settings: &MeshSettings,
    identity: &Identity,
    static_key: &KeyPair,
    advertise: &[IpNet],
) -> RoutePeerInfo {
    let ipv4 = match settings.address.address() {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(_) => None,
    };
    let ipv6 = settings.address_v6.and_then(|net| match net.address() {
        IpAddr::V6(v6) => Some((v6, u32::from(net.prefix()))),
        IpAddr::V4(_) => None,
    });
    let relays = settings.role == Role::Full && settings.relay;
    // Other nodes may connect on their own only to a node that listens
    // (spec §20.2), and never to one with `node.p2p` off (spec §20.2.1).
    let direct = settings.p2p && settings.role == Role::Full && !settings.listen.is_empty();
    let advertise = advertise.iter().map(|net| net.to_string()).collect();
    RoutePeerInfo {
        peer_id: identity.peer_id,
        inst_id: identity.inst_id,
        cost: 1,
        ipv4,
        proxy_cidrs: advertise,
        hostname: settings.hostname.clone(),
        // IDs are new at every start, so the version starts at 1
        // (spec §12.3).
        version: 1,
        version_string: VERSION_STRING.into(),
        features: FeatureFlags::ours(relays, direct),
        route_id: identity.route_id,
        network_length: u32::from(settings.address.prefix()),
        ipv6,
        noise_pubkey: match settings.security {
            SecurityMode::ForwardSecrecy => static_key.public().to_vec(),
            SecurityMode::Default => Vec::new(),
        },
        ..RoutePeerInfo::default()
    }
}

/// The static keys a managed network admits (spec §8.3.1); `None` for a
/// legacy network, which admits every key.
fn admitted_keys(settings: &MeshSettings) -> Option<Vec<[u8; LEN]>> {
    match settings.kind {
        NetworkKind::Managed => Some(settings.native_keys.clone().unwrap_or_default()),
        NetworkKind::Legacy => None,
    }
}

fn random_u32(rng: &dyn SecureRandom) -> u32 {
    let mut bytes = [0u8; 4];
    let _ = rng.fill(&mut bytes);
    u32::from_le_bytes(bytes)
}

fn random_i64(rng: &dyn SecureRandom) -> Result<i64, Unspecified> {
    let mut bytes = [0u8; 8];
    rng.fill(&mut bytes)?;
    // Positive, with room to count up.
    Ok((u64::from_le_bytes(bytes) >> 2) as i64)
}

impl Node {
    /// A node of the network `settings` describes (already validated),
    /// with the network's static key. Node, instance and route IDs are new
    /// every time.
    pub fn new(
        settings: MeshSettings,
        static_key: KeyPair,
        rng: &dyn SecureRandom,
        now: Instant,
    ) -> Result<Self, Unspecified> {
        let identity = Identity::generate(rng)?;
        Self::with_identity(settings, identity, static_key, rng, now)
    }

    fn with_identity(
        settings: MeshSettings,
        identity: Identity,
        static_key: KeyPair,
        rng: &dyn SecureRandom,
        now: Instant,
    ) -> Result<Self, Unspecified> {
        let secret = settings.network_secret.as_bytes().to_vec();
        let legacy = match settings.security {
            SecurityMode::Default => {
                LegacyCipher::new(settings.cipher, &secret).map_err(|_| Unspecified)?
            }
            SecurityMode::ForwardSecrecy => None,
        };
        let advertise = advertising(&settings, &[], false);
        let info = own_info(&settings, &identity, &static_key, &advertise);
        let local = Local {
            id: identity.peer_id,
            static_key,
            network_name: settings.network_name.clone(),
            node_name: settings
                .hostname
                .clone()
                .unwrap_or_else(|| format!("node-{}", identity.peer_id)),
            digest: Some(digest(settings.network_name.as_bytes(), &secret)),
            secret: Some(secret),
            cipher: settings.cipher,
            trusted_keys: Vec::new(),
            native_keys: admitted_keys(&settings),
        };
        let routes = RouteTable::new(&settings);
        let mut seed = [0u8; 8];
        rng.fill(&mut seed)?;
        let resolver = Interceptor::new(u64::from_le_bytes(seed), settings.mtu);
        let host_groups: Vec<IpNet> = settings
            .host_groups
            .iter()
            .map(|group| group.cidr)
            .collect();
        let names = Arc::new(Names::build(
            &settings.dns,
            &NetworkView {
                virtual_subnets: &settings.virtual_subnets(),
                host_groups: &host_groups,
                local_addresses: &settings.local_addresses(),
                own_hostname: settings.hostname.as_deref(),
                members: &[],
            },
        ));
        // Without encryption no inner packet can be (spec §17.2.5 rule 3).
        let encrypted = settings.security == SecurityMode::ForwardSecrecy || legacy.is_some();
        let paths = PathRuntime::new(settings.paths.clone(), encrypted, now);
        Ok(Self {
            local,
            legacy,
            sessions: Sessions::new(),
            sync: {
                let mut sync = RouteSync::new(info, now);
                sync.set_admitted(admitted_keys(&settings));
                sync
            },
            routes,
            system_routes: Vec::new(),
            system_routes_truncated: 0,
            local_networks: Vec::new(),
            foreign_routes: Vec::new(),
            route_overrides: Vec::new(),
            conns: BTreeMap::new(),
            reassembler: Reassembler::new(),
            calls: BTreeMap::new(),
            next_transaction: random_i64(rng)?,
            centre: CentreServer::new(),
            peer_map: GlobalPeerMap::default(),
            last_report: None,
            last_fetch: None,
            actions: VecDeque::new(),
            counters: Counters::default(),
            duplicate_id: false,
            sync_oversize: SyncOversize::default(),
            not_native: None,
            refusal: None,
            refusals: 0,
            renewed_at: None,
            relays: BTreeMap::new(),
            names,
            resolver,
            advertising: advertise,
            migration_subnets: Vec::new(),
            standing_in: Vec::new(),
            neighbours_since: None,
            withdrawn: false,
            paths,
            direct: Connector::new(direct::always_attempts(settings.kind, settings.role))
                .with_p2p(settings.p2p)
                .with_budget(proactive::applies(settings.kind, settings.role)),
            listeners: Vec::new(),
            punch: direct::PunchLimiter::default(),
            nat: Nat::new(settings.stun.clone()),
            stun_asked: BTreeSet::new(),
            punches: BTreeMap::new(),
            cone_limit: direct::PunchLimiter::default(),
            punched: BTreeMap::new(),
            clock: (0, 0),
            route_cache: std::sync::Mutex::new(RouteCache::default()),
            settings,
        })
    }

    pub fn id(&self) -> u32 {
        self.local.id
    }

    /// This node's own route information, as it advertises it.
    pub fn own_info(&self) -> &RoutePeerInfo {
        self.sync.own()
    }

    /// The route information a reachable member last advertised.
    pub fn peer_info(&self, id: u32) -> Option<&RoutePeerInfo> {
        self.sync.info(id)
    }

    pub fn settings(&self) -> &MeshSettings {
        &self.settings
    }

    pub fn counters(&self) -> Counters {
        let refused = self.sync.refused();
        Counters {
            refused_infos: refused.infos,
            refused_over_budget: refused.over_budget,
            refused_graphs: refused.graphs,
            refused_rows: refused.rows,
            cut_graphs: refused.cut_graphs,
            refused_not_native: refused.not_native,
            graph_timeouts: refused.graph_timeouts,
            refused_at_capacity: refused.at_capacity,
            sync_errors: refused.error_answers,
            ..self.counters
        }
    }

    pub fn route_table(&self) -> &RouteTable {
        &self.routes
    }

    /// Observe only caller-supplied candidate prefixes. This follows the
    /// ordinary advertiser ordering and, with custom paths absent, the same
    /// next-hop selection as `send_data`. It is not a Control grant, a host
    /// FIB proof, or a per-advertiser identity assertion: legacy membership
    /// uses a network-wide secret. The driver must recheck the live socket
    /// and invalidate this observation when routes or connections change.
    pub fn legacy_subnet_paths(&self, prefixes: &[IpNet]) -> Option<Vec<LegacySubnetPath>> {
        if prefixes.len() > routes::MAX_SUBNETS_PER_PEER
            || self.settings.kind != NetworkKind::Legacy
            || self.settings.role != Role::Full
            || !self.settings.relay
            || self.legacy.is_none()
            || self.withdrawn
            || !self.settings.paths.is_empty()
            || !self.paths.paths().is_empty()
        {
            return None;
        }
        let hops = self.compute_routes(Metric::Hops);
        let mut observed = Vec::new();
        for &prefix in prefixes {
            let Some(selection) = self
                .routes
                .whole_subnet_selection(prefix, |peer| hops.get(&peer.0).map(|route| route.hops))
            else {
                continue;
            };
            let Some(connection) = self.next_hop_conn(
                selection.advertiser.0,
                self.settings.route_policy == RoutePolicy::Latency,
            ) else {
                continue;
            };
            let Some(conn) = self.conns.get(&connection) else {
                continue;
            };
            let Some(up) = conn.link.up() else {
                continue;
            };
            if conn.peer != Some(up.peer_id) || up.security != SecurityMode::Default {
                continue;
            }
            observed.push(LegacySubnetPath {
                prefix,
                advertiser: selection.advertiser,
                hops: selection.hops,
                connection,
                next_hop: PeerId(up.peer_id),
            });
        }
        Some(observed)
    }

    /// Observe managed route and authenticated adjacent-link facts. A
    /// relayed route-info claim does not authenticate its instance ID or
    /// authorize its prefix: those require an independent Control binding.
    pub fn managed_subnet_paths(&self, prefixes: &[IpNet]) -> Option<Vec<ManagedSubnetPath>> {
        if prefixes.len() > routes::MAX_SUBNETS_PER_PEER
            || self.settings.kind != NetworkKind::Managed
            || self.settings.security != SecurityMode::ForwardSecrecy
            || self.settings.role != Role::Full
            || !self.settings.relay
            || self.waits_for_native_keys()
            || self.withdrawn
            || !self.settings.paths.is_empty()
            || !self.paths.paths().is_empty()
        {
            return None;
        }
        let hops = self.compute_routes(Metric::Hops);
        let mut observed = Vec::new();
        for &prefix in prefixes {
            let Some(selection) = self
                .routes
                .whole_subnet_selection(prefix, |peer| hops.get(&peer.0).map(|route| route.hops))
            else {
                continue;
            };
            let Some(info) = self.sync.info(selection.advertiser.0) else {
                continue;
            };
            let Ok(announced) = <[u8; LEN]>::try_from(&info.noise_pubkey[..]) else {
                continue;
            };
            if !self.settings.admits(&announced)
                || self
                    .bound_key(selection.advertiser.0)
                    .is_some_and(|bound| bound != announced)
            {
                continue;
            }
            let Some(connection) = self.next_hop_conn(
                selection.advertiser.0,
                self.settings.route_policy == RoutePolicy::Latency,
            ) else {
                continue;
            };
            let Some(conn) = self.conns.get(&connection) else {
                continue;
            };
            let Some(up) = conn.link.up() else { continue };
            let Some(adjacent_key) = up.peer_static else {
                continue;
            };
            if conn.peer != Some(up.peer_id)
                || up.security != SecurityMode::ForwardSecrecy
                || up.auth.is_none()
                || !self.settings.admits(&adjacent_key)
                || (up.peer_id == selection.advertiser.0 && adjacent_key != announced)
            {
                continue;
            }
            // `link::seal` uses Direct only when the selected advertiser is
            // the next hop, and Relay otherwise. `get` excludes pending and
            // grace-period ended sessions, unlike `bound_static`.
            let session_namespace = if up.peer_id == selection.advertiser.0 {
                Namespace::Direct
            } else {
                Namespace::Relay
            };
            let session_key = SessionKey {
                namespace: session_namespace,
                network: self.local.network_name.clone(),
                peer_id: selection.advertiser.0,
            };
            let end_session = self.sessions.get(&session_key).and_then(|session| {
                let key = session.peer_static();
                (key == announced
                    && self.settings.admits(&key)
                    && (session_namespace != Namespace::Direct || session.connections() > 0))
                    .then_some(ManagedEndSession {
                        namespace: session_namespace,
                        peer_static: key,
                        generation: session.generation(),
                    })
            });
            observed.push(ManagedSubnetPath {
                path: LegacySubnetPath {
                    prefix,
                    advertiser: selection.advertiser,
                    hops: selection.hops,
                    connection,
                    next_hop: PeerId(up.peer_id),
                },
                claimed_instance: info.inst_id.to_string(),
                announced_admitted_key: announced,
                next_hop_admitted_key: adjacent_key,
                end_session,
            });
        }
        Some(observed)
    }

    pub fn route_sync(&self) -> &RouteSync {
        &self.sync
    }

    /// This node's ID is taken by another node and it could not change
    /// it yet (at most once in [`ID_RENEW_INTERVAL`], spec §12.3): a
    /// warning. Cleared when the node takes a new ID.
    pub fn duplicate_id(&self) -> bool {
        self.duplicate_id
    }

    /// The last oversized synchronisation; kept while the node runs, so an
    /// operator sizing a network sees it (spec §11.2, §12.2).
    pub fn sync_oversize(&self) -> &SyncOversize {
        &self.sync_oversize
    }

    /// The last peer refused because its static key is off the native key
    /// list (spec §8.3.1 rule 5), for the status reason `peer_not_native`.
    /// It clears when that peer completes a handshake, when the list
    /// changes, or [`NOT_NATIVE_HOLD`] after the last refusal.
    pub fn last_not_native(&self) -> Option<u32> {
        self.not_native.map(|(peer, _)| peer)
    }

    /// The last handshake that did not complete, with the peer's address
    /// (spec §5.2 rule 6): a mode or secret mismatch, a handshake the peer
    /// closed or never answered, or unencrypted traffic. It clears when a
    /// peer sends a packet after its handshake, or after
    /// [`REFUSAL_HOLD`] ([`UNENCRYPTED_HOLD`] for unencrypted traffic).
    pub fn last_refusal(&self) -> Option<RefusalInfo> {
        self.refusal.as_ref().map(|record| record.info)
    }

    /// How many refusals [`last_refusal`](Self::last_refusal) has held so
    /// far.
    pub fn refusal_count(&self) -> u64 {
        self.refusals
    }

    /// The driver tells where a connection leads; names the peer in the
    /// refusal records and warnings.
    pub fn set_remote(&mut self, conn: ConnId, remote: SocketAddr) {
        if let Some(state) = self.conns.get_mut(&conn) {
            state.remote = Some(remote);
        }
    }

    /// Tells which transport the driver carries `conn` on.
    pub fn set_transport(&mut self, conn: ConnId, transport: link::Transport) {
        if let Some(state) = self.conns.get_mut(&conn) {
            state.transport = Some(transport);
        }
    }

    fn refusal_expired(&self, now: Instant) -> bool {
        let Some(record) = &self.refusal else {
            return false;
        };
        let hold = if record.info.kind.is_handshake() {
            REFUSAL_HOLD
        } else {
            UNENCRYPTED_HOLD
        };
        now.saturating_duration_since(record.at) >= hold
    }

    fn refuse(&mut self, remote: Option<SocketAddr>, kind: Refusal, now: Instant) {
        self.refusal = Some(RefusalRecord {
            info: RefusalInfo { kind, remote },
            at: now,
        });
        self.refusals += 1;
    }

    fn refused_not_native(&mut self, peer: u32, now: Instant) {
        self.not_native = Some((peer, now));
    }

    /// `peer` completed a handshake: a refusal of it is over.
    fn admitted_peer(&mut self, peer: u32) {
        if self.not_native.is_some_and(|(refused, _)| refused == peer) {
            self.not_native = None;
        }
    }

    /// This node's static public key in the network.
    pub fn static_public(&self) -> [u8; LEN] {
        self.local.static_key.public()
    }

    /// A managed network waits while its native key list lacks this
    /// node's key (spec §8.3.1 rule 1): the driver opens no links.
    pub fn waits_for_native_keys(&self) -> bool {
        self.settings.waits_for_native_keys(&self.static_public())
    }

    /// Another node holds this node's ID (spec §5.3, §12.2, §12.3): take
    /// new node, instance and route IDs, unless that happened less than
    /// [`ID_RENEW_INTERVAL`] ago; then only warn.
    fn id_conflict(&mut self, rng: &dyn SecureRandom, now: Instant) {
        let recent = self
            .renewed_at
            .is_some_and(|at| now.saturating_duration_since(at) < ID_RENEW_INTERVAL);
        if recent || self.renew_identity(rng, now).is_err() {
            self.duplicate_id = true;
        }
    }

    /// Starts again under a new identity: every connection closes (the
    /// driver dials again), and everything learnt under the old ID goes.
    /// The static key, the settings and this machine's networks stay.
    fn renew_identity(&mut self, rng: &dyn SecureRandom, now: Instant) -> Result<(), Unspecified> {
        let identity = Identity::generate(rng)?;
        let next_transaction = random_i64(rng)?;
        let conns: Vec<ConnId> = self.conns.keys().copied().collect();
        for conn in conns {
            self.close(conn, CloseReason::IdConflict, now);
        }
        self.local.id = identity.peer_id;
        if self.settings.hostname.is_none() {
            self.local.node_name = format!("node-{}", identity.peer_id);
        }
        self.sync = RouteSync::new(
            own_info(
                &self.settings,
                &identity,
                &self.local.static_key,
                &self.announced(),
            ),
            now,
        );
        self.sync.set_admitted(admitted_keys(&self.settings));
        self.announce_nat(now);
        self.sessions = Sessions::new();
        self.reassembler = Reassembler::new();
        self.calls.clear();
        self.punches.clear();
        self.stun_asked.clear();
        self.next_transaction = next_transaction;
        self.centre = CentreServer::new();
        self.peer_map = GlobalPeerMap::default();
        self.last_report = None;
        self.last_fetch = None;
        self.relays.clear();
        self.duplicate_id = false;
        self.renewed_at = Some(now);
        self.counters.id_renewals += 1;
        self.refresh_routes();
        Ok(())
    }

    /// Whether the connection finished its handshake.
    pub fn is_up(&self, conn: ConnId) -> bool {
        self.conns
            .get(&conn)
            .is_some_and(|state| state.peer.is_some())
    }

    /// The neighbour of a connection that finished its handshake.
    pub fn peer_of(&self, conn: ConnId) -> Option<u32> {
        self.conns.get(&conn).and_then(|state| state.peer)
    }

    /// Direct neighbours that have a connection up.
    pub fn neighbours(&self) -> Vec<u32> {
        let mut peers: Vec<u32> = self.conns.values().filter_map(|conn| conn.peer).collect();
        peers.sort_unstable();
        peers.dedup();
        peers
    }

    /// The latest round-trip time to a neighbour, from keep-alive.
    pub fn latency(&self, peer: u32) -> Option<Duration> {
        self.conns
            .values()
            .filter(|conn| conn.peer == Some(peer))
            .filter_map(|conn| conn.rtt)
            .min()
    }

    /// The transport of the direct link to a neighbour: with several
    /// connections, the one with the lowest round-trip time (unmeasured
    /// ones last, then the oldest).
    pub fn transport(&self, peer: u32) -> Option<link::Transport> {
        self.conns
            .iter()
            .filter(|(_, conn)| conn.peer == Some(peer))
            .min_by_key(|(id, conn)| (conn.rtt.is_none(), conn.rtt, **id))
            .and_then(|(_, conn)| conn.transport)
    }

    /// The sum of the edge latencies along `path` (first hop first, the
    /// destination last) from this node, in milliseconds. The first edge is
    /// this node's own round-trip time; the others come from the latency
    /// centre's table, either direction. `None` when the path is empty or
    /// any edge is unmeasured. Routing never uses this: it only describes a
    /// path already chosen.
    pub fn path_latency(&self, path: &[u32]) -> Option<u32> {
        let (first, rest) = path.split_first()?;
        let ms = |rtt: Duration| u32::try_from(rtt.as_millis()).unwrap_or(u32::MAX);
        let mut total = ms(self.latency(*first)?);
        let map = &self.peer_map.map;
        let mut from = *first;
        for &to in rest {
            let edge = |a: u32, b: u32| map.get(&a).and_then(|row| row.get(&b)).copied();
            let edge = edge(from, to).or_else(|| edge(to, from))?;
            total = total.saturating_add(u32::try_from(edge).ok()?);
            from = to;
        }
        Some(total)
    }

    /// Routes to every reachable node, by the configured policy.
    pub fn paths(&self) -> BTreeMap<u32, Route> {
        self.compute_routes(self.policy_metric())
    }

    /// The next action to carry out.
    pub fn poll_action(&mut self) -> Option<Action> {
        self.actions.pop_front()
    }

    fn policy_metric(&self) -> Metric {
        match self.settings.route_policy {
            RoutePolicy::Hops => Metric::Hops,
            RoutePolicy::Latency => Metric::Latency,
        }
    }

    /// The fewest hops to each reachable member, whatever the path
    /// policy: what [`send_ip`](Self::send_ip) chooses a subnet's
    /// advertiser by.
    pub fn fewest_hops(&self) -> BTreeMap<u32, u32> {
        self.compute_routes(Metric::Hops)
            .into_iter()
            .map(|(peer, route)| (peer, route.hops))
            .collect()
    }

    fn invalidate_routes(&self) {
        let mut cache = self.route_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.hops = None;
        cache.latency = None;
    }

    fn compute_routes(&self, metric: Metric) -> BTreeMap<u32, Route> {
        let mut cache = self.route_cache.lock().unwrap_or_else(|e| e.into_inner());
        let slot = match metric {
            Metric::Hops => &mut cache.hops,
            Metric::Latency => &mut cache.latency,
        };
        if let Some(cached) = slot {
            return cached.clone();
        }
        let computed = routes_from(&self.sync, &self.peer_map, self.local.id, metric);
        *slot = Some(computed.clone());
        computed
    }

    fn cached_next_hop(&self, metric: Metric, to: u32) -> Option<u32> {
        let mut cache = self.route_cache.lock().unwrap_or_else(|e| e.into_inner());
        let slot = match metric {
            Metric::Hops => &mut cache.hops,
            Metric::Latency => &mut cache.latency,
        };
        let routes = slot
            .get_or_insert_with(|| routes_from(&self.sync, &self.peer_map, self.local.id, metric));
        routes.get(&to).map(|r| r.next_hop)
    }

    fn with_handshake<T>(
        &mut self,
        rng: &dyn SecureRandom,
        now: Instant,
        f: impl FnOnce(&mut Handshaking<'_>, &mut BTreeMap<ConnId, Conn>) -> T,
    ) -> T {
        let mut hs = Handshaking {
            local: &self.local,
            security: self.settings.security,
            sessions: &mut self.sessions,
            rng,
            now,
        };
        f(&mut hs, &mut self.conns)
    }

    /// The driver opened a connection; `known_peer` is the node it expects
    /// to reach, if known. The first packet is queued.
    pub fn connect(
        &mut self,
        conn: ConnId,
        known_peer: Option<u32>,
        rng: &dyn SecureRandom,
        now: Instant,
    ) -> Result<(), CloseReason> {
        let (link, first) = self.with_handshake(rng, now, |hs, _| Link::client(hs, known_peer))?;
        self.conns.insert(
            conn,
            Conn {
                link,
                peer: None,
                ping: Ping::default(),
                rtt: None,
                remote: None,
                transport: None,
                outbound: true,
                heard: false,
            },
        );
        self.actions.push_back(Action::Send {
            conn,
            packet: first,
        });
        Ok(())
    }

    /// A peer opened a connection.
    pub fn accept(&mut self, conn: ConnId, now: Instant) {
        self.conns.insert(
            conn,
            Conn {
                link: Link::server(now),
                peer: None,
                ping: Ping::default(),
                rtt: None,
                remote: None,
                transport: None,
                outbound: false,
                heard: false,
            },
        );
    }

    /// The peer or the network ended the connection. Before the handshake
    /// finished, or after it without a single packet from a peer that
    /// answered the digest with zeros, that is a refusal this node records
    /// (spec §5.2 rule 6); then as [`disconnected`](Self::disconnected).
    pub fn peer_closed(&mut self, conn: ConnId, now: Instant) {
        self.record_abandoned(conn, now);
        self.disconnected(conn, now);
    }

    fn record_abandoned(&mut self, conn: ConnId, now: Instant) {
        let Some(state) = self.conns.get(&conn) else {
            return;
        };
        if let Some(kind) = state.abandoned() {
            let remote = state.remote;
            self.refuse(remote, kind, now);
        }
    }

    /// The connection closed on the driver's side.
    pub fn disconnected(&mut self, conn: ConnId, now: Instant) {
        let Some(mut state) = self.conns.remove(&conn) else {
            return;
        };
        state.link.close(&mut self.sessions);
        if let Some(peer) = state.peer {
            if self.settings.security == SecurityMode::ForwardSecrecy {
                self.sessions.release(&self.direct_key(peer), now);
            }
            if !self.conns.values().any(|other| other.peer == Some(peer)) {
                // A late answer or timeout must not land on the next
                // connection's synchronisation.
                self.calls
                    .retain(|_, call| !(call.peer == peer && call.kind == CallKind::SyncRoute));
                self.sync.neighbour_down(peer);
                self.refresh_routes();
            }
        }
    }

    fn close(&mut self, conn: ConnId, reason: CloseReason, now: Instant) {
        let peer = self.conns.get(&conn).and_then(|state| state.peer);
        self.disconnected(conn, now);
        self.actions.push_back(Action::Close { conn, reason, peer });
    }

    fn direct_key(&self, peer: u32) -> crate::secure::session::SessionKey {
        crate::secure::session::SessionKey {
            namespace: crate::secure::session::Namespace::Direct,
            network: self.settings.network_name.clone(),
            peer_id: peer,
        }
    }

    /// One node packet arrived on a connection.
    pub fn receive(&mut self, conn: ConnId, packet: &[u8], rng: &dyn SecureRandom, now: Instant) {
        let Some(state) = self.conns.get(&conn) else {
            return;
        };
        let peer = state.peer;
        match peer {
            None => self.handshake(conn, packet, rng, now),
            Some(neighbour) => self.receive_up(conn, neighbour, packet, rng, now),
        }
    }

    fn handshake(&mut self, conn: ConnId, packet: &[u8], rng: &dyn SecureRandom, now: Instant) {
        let step = self.with_handshake(rng, now, |hs, conns| {
            conns
                .get_mut(&conn)
                .map(|state| state.link.handshake(hs, packet))
        });
        let Some(step) = step else { return };
        match step {
            Step::Send(out) => {
                for packet in out {
                    self.actions.push_back(Action::Send { conn, packet });
                }
            }
            Step::Up(out, up) => {
                for packet in out {
                    self.actions.push_back(Action::Send { conn, packet });
                }
                self.connection_up(conn, up, rng, now);
            }
            Step::Close(out, reason) => {
                for packet in out {
                    self.actions.push_back(Action::Send { conn, packet });
                }
                let remote = self.conns.get(&conn).and_then(|state| state.remote);
                self.close(conn, reason, now);
                if let Some(kind) = reason.refusal() {
                    self.refuse(remote, kind, now);
                }
                if let CloseReason::NotNative(peer) = reason {
                    self.refused_not_native(peer, now);
                }
                // Only after the server proved the network secret (§5.3).
                if reason == CloseReason::IdConflict {
                    self.id_conflict(rng, now);
                }
            }
        }
    }

    fn connection_up(&mut self, conn: ConnId, up: Up, rng: &dyn SecureRandom, now: Instant) {
        let Some(state) = self.conns.get_mut(&conn) else {
            return;
        };
        state.peer = Some(up.peer_id);
        state.ping = Ping {
            interval: PING_START,
            next_at: Some(now + PING_START),
            ..Ping::default()
        };
        // A completed handshake already shows that a peer works; waiting for
        // its first packet would leave the record up until the next ping,
        // as a server is up before it hears anything more. A zero-digest
        // answer proves nothing yet (spec §6.4): that link counts only
        // once it is heard (`receive_up`).
        let proven = !state.link.zero_digest_reply();
        if proven && matches!(&self.refusal, Some(record) if record.info.kind.is_handshake()) {
            self.refusal = None;
        }
        self.admitted_peer(up.peer_id);
        if self.sync.neighbour_up(up.peer_id, rng, now).is_err() {
            self.close(conn, CloseReason::Unexpected, now);
            return;
        }
        self.invalidate_routes();
        self.refresh_routes();
    }

    fn crypto(&mut self) -> Crypto<'_> {
        match self.settings.security {
            SecurityMode::Default => Crypto::Default(self.legacy.as_ref()),
            SecurityMode::ForwardSecrecy => Crypto::Secure {
                sessions: &mut self.sessions,
                network: &self.settings.network_name,
            },
        }
    }

    fn receive_up(
        &mut self,
        conn: ConnId,
        neighbour: u32,
        packet: &[u8],
        rng: &dyn SecureRandom,
        now: Instant,
    ) {
        if let Some(state) = self.conns.get_mut(&conn) {
            let first = !std::mem::replace(&mut state.heard, true);
            if first && matches!(&self.refusal, Some(record) if record.info.kind.is_handshake()) {
                // A peer works: what refused before is over.
                self.refusal = None;
            }
        }
        let Some(header) = NodeHeader::decode(packet) else {
            self.counters.dropped += 1;
            return;
        };
        // The answer to our own ping keeps the ping's header (spec §10), so
        // `from` is this node and `to` the neighbour: it is not a packet to
        // relay. Ping and Pong are never encrypted (spec §7).
        if header.packet_type == packet_type::PONG
            && header.from == self.local.id
            && header.to == neighbour
        {
            if header.has(flags::ENCRYPTED) {
                self.counters.dropped += 1;
                return;
            }
            match packet.get(HEADER_LEN..) {
                Some(payload) => self.pong(conn, payload, now),
                None => self.counters.dropped += 1,
            }
            return;
        }
        if header.to != self.local.id {
            self.forward(packet);
            return;
        }
        // The session follows the arrival path (spec §8.7): the relay
        // session for a packet relayed to us, the direct one for a packet
        // from the neighbour itself. A direct neighbour's packet may still
        // arrive relayed under the direct session, as the inner packet of a
        // custom path does (spec §17.2.5), or while the direct connection
        // comes up or goes: then the other session is tried too, without
        // counting a failure unless both fail (review of #376, M2).
        let direct =
            (header.from != neighbour && self.is_neighbour(header.from)).then_some(header.from);
        let mut crypto = self.crypto();
        let inbound = match link::open_either(&mut crypto, neighbour, direct, packet, now) {
            Ok(inbound) => inbound,
            Err(Dropped::Unencrypted) => {
                self.counters.unencrypted += 1;
                let remote = self.conns.get(&conn).and_then(|state| state.remote);
                self.refuse(remote, Refusal::UnencryptedRefused, now);
                return;
            }
            Err(_) => {
                self.counters.dropped += 1;
                return;
            }
        };
        let from = inbound.header.from;
        if inbound.relay_session {
            // Opened by a relay session with `from`: its handshake took
            // effect, which clears an earlier refusal (spec §8.3.1 rule 5).
            self.admitted_peer(from);
        }
        match inbound.header.packet_type {
            packet_type::PING => {
                // Same header, type changed (spec §10).
                let mut pong = packet[..HEADER_LEN].to_vec();
                pong[8] = packet_type::PONG;
                pong.extend_from_slice(&inbound.payload);
                self.actions.push_back(Action::Send { conn, packet: pong });
            }
            packet_type::PONG => self.pong(conn, &inbound.payload, now),
            packet_type::DATA => match self.routes.check_incoming(PeerId(from), &inbound.payload) {
                Ok(()) => {
                    self.direct.note_traffic(from, now);
                    let delivered = self.clamp_inbound(from, inbound.payload);
                    if self.routes.for_backbone(&delivered) {
                        self.actions.push_back(Action::ToBackbone(delivered));
                    } else {
                        self.actions.push_back(Action::Deliver(delivered));
                    }
                }
                Err(_) => self.counters.refused_incoming += 1,
            },
            packet_type::WAYPOINT => {
                self.waypoint_packet(conn, neighbour, &inbound.header, &inbound.payload, rng, now)
            }
            packet_type::RPC_REQ | packet_type::RPC_RESP => {
                self.rpc_piece(from, neighbour, &inbound.payload, rng, now)
            }
            packet_type::RELAY_HANDSHAKE => self.relay_msg1(from, &inbound.payload, rng, now),
            packet_type::RELAY_HANDSHAKE_ACK => self.relay_msg2(from, &inbound.payload, now),
            _ => self.counters.dropped += 1,
        }
        // A packet that decrypted under the session this node answered
        // makes it current (spec §9 rule 2): what waited can go now.
        if inbound.was_encrypted
            && from != neighbour
            && self
                .relays
                .get(&from)
                .is_some_and(|relay| relay.initiator.is_none())
        {
            self.flush_relay(from, now);
        }
        self.wake(rng, now);
    }

    fn pong(&mut self, conn: ConnId, payload: &[u8], now: Instant) {
        let Some(state) = self.conns.get_mut(&conn) else {
            return;
        };
        let Ok(seq) = <[u8; 4]>::try_from(payload).map(u32::from_le_bytes) else {
            return;
        };
        if let Some((expected, sent)) = state.ping.outstanding {
            if expected == seq {
                state.rtt = Some(now.saturating_duration_since(sent));
                state.ping.outstanding = None;
                state.ping.misses = 0;
                state.ping.interval = (state.ping.interval * 2).min(PING_MAX);
            }
        }
    }

    /// Relays a packet for another node (spec §14).
    fn forward(&mut self, packet: &[u8]) {
        if self.settings.role == Role::Access || !self.settings.relay {
            self.counters.unroutable += 1;
            return;
        }
        let mut packet = packet.to_vec();
        if !relay_in_place(&mut packet) {
            self.counters.unroutable += 1;
            return;
        }
        let Some(header) = NodeHeader::decode(&packet) else {
            return;
        };
        match self.next_hop_conn(header.to, header.has(flags::LATENCY_FIRST)) {
            Some(conn) => {
                self.counters.relayed += 1;
                self.actions.push_back(Action::Send { conn, packet });
            }
            None => self.counters.unroutable += 1,
        }
    }

    /// The connection to the next hop towards `to` (spec §13, §14): the
    /// neighbour itself when direct, with the lowest ping on that neighbour.
    fn next_hop_conn(&self, to: u32, latency_first: bool) -> Option<ConnId> {
        let next_hop = if self.conns.values().any(|conn| conn.peer == Some(to)) {
            to
        } else {
            let metric = if latency_first {
                Metric::Latency
            } else {
                Metric::Hops
            };
            self.cached_next_hop(metric, to)?
        };
        self.conns
            .iter()
            .filter(|(_, conn)| conn.peer == Some(next_hop))
            .min_by_key(|(_, conn)| conn.rtt.unwrap_or(Duration::MAX))
            .map(|(&id, _)| id)
    }

    /// Sends a packet this node originates (spec §7.5, §8.7, §14).
    fn originate(&mut self, to: u32, kind: u8, payload: &[u8], now: Instant) -> bool {
        let latency_first = self.settings.route_policy == RoutePolicy::Latency;
        let Some(conn) = self.next_hop_conn(to, latency_first) else {
            self.counters.unroutable += 1;
            return false;
        };
        let Some(next_hop) = self.conns.get(&conn).and_then(|c| c.peer) else {
            return false;
        };
        let from = self.local.id;
        let secure = self.settings.security == SecurityMode::ForwardSecrecy;
        let mut crypto = self.crypto();
        let mut packet = match link::seal(&mut crypto, from, to, next_hop, kind, payload, now) {
            Ok(packet) => packet,
            // No end-to-end session with a node behind a relay yet: keep the
            // packet and set one up (spec §9).
            Err(Dropped::NoSession | Dropped::SessionEnded) if secure && next_hop != to => {
                return self.queue_for_relay(to, kind, payload, now);
            }
            Err(_) => {
                self.counters.unroutable += 1;
                return false;
            }
        };
        if latency_first && packet.len() > 9 {
            packet[9] |= flags::LATENCY_FIRST;
        }
        self.actions.push_back(Action::Send { conn, packet });
        true
    }

    /// An IP packet from the virtual interface.
    ///
    /// A broadcast or multicast goes to every direct neighbour, addressed
    /// to each of them, and is not relayed further (spec §15.3).
    pub fn send_ip(&mut self, packet: &[u8], now: Instant) -> Result<(), Denied> {
        // Queries to the network's resolver address are answered here and
        // never routed (spec §15.9.2 item 8).
        if let Some(replies) = self.resolver.handle(packet, &self.names, now) {
            self.actions
                .extend(replies.into_iter().map(Action::Deliver));
            return Ok(());
        }
        // Among several advertisers of a subnet the one with the fewest hops
        // is used (spec §15.2, requirement R7); unreachable ones are
        // skipped. The count is fixed to hops, whatever the path policy,
        // so that changing latencies do not move the gateway from packet
        // to packet; the next hop towards it still follows the policy.
        // The paths are only worked out when a subnet destination needs
        // them.
        let paths = std::cell::OnceCell::new();
        let hops = |peer: PeerId| {
            paths
                .get_or_init(|| self.compute_routes(Metric::Hops))
                .get(&peer.0)
                .map(|route: &Route| route.hops)
        };
        let outgoing = match self.routes.classify_outgoing_by(packet, hops) {
            Ok(outgoing) => outgoing,
            Err(denied) => {
                self.counters.refused_outgoing += 1;
                return Err(denied);
            }
        };
        let sent = match outgoing {
            routes::Outgoing::Peer(peer) => self.send_data(peer.0, packet, now),
            routes::Outgoing::Neighbours => {
                let mut any = false;
                for neighbour in self.neighbours() {
                    any |= self.originate(neighbour, packet_type::DATA, packet, now);
                }
                any
            }
        };
        if !sent {
            return Err(Denied::NoRoute);
        }
        Ok(())
    }

    fn is_neighbour(&self, peer: u32) -> bool {
        self.conns.values().any(|conn| conn.peer == Some(peer))
    }

    /// Whether this node relays for others (spec §17.2.4 `relay`): a full
    /// node with relaying on.
    fn relays_for_others(&self) -> bool {
        self.settings.role == Role::Full && self.settings.relay
    }

    /// Whether this node serves as a waypoint (spec §17.2.4): it relays
    /// and `node.waypoint_relay` is on.
    fn relays_waypoints(&self) -> bool {
        self.relays_for_others() && self.settings.waypoint_relay
    }

    /// Whether custom paths are on for this network (spec §17.2.4): this
    /// node has paths of its own or serves as a waypoint. Otherwise it
    /// answers `MeshPathRpc` like an implementation without the service
    /// (Error 3) and drops every type-40 packet, counted.
    fn paths_on(&self) -> bool {
        self.settings.waypoint_relay || !self.paths.paths().is_empty()
    }

    /// Whether this network's packets are encrypted. Without encryption no
    /// inner packet can be (spec §17.2.5 rule 3), so there is no
    /// encapsulation at all (spec §17.2.1 rule 6).
    fn encrypted(&self) -> bool {
        self.settings.security == SecurityMode::ForwardSecrecy || self.legacy.is_some()
    }

    /// This node's `MeshPathRpc.Capabilities` answer (spec §17.2.4):
    /// version 0 in a network without encryption, `relay` as configured.
    fn capabilities(&self) -> Capabilities {
        let mut caps = Capabilities::local(self.relays_waypoints());
        if !self.encrypted() {
            caps.version = 0;
            caps.max_waypoints = 0;
        }
        caps
    }

    fn is_member_address(&self, address: IpAddr) -> bool {
        self.settings
            .virtual_subnets()
            .iter()
            .any(|subnet| subnet.contains(address))
    }

    fn peer_addresses(&self, peer: u32) -> Vec<IpAddr> {
        self.routes
            .peer(PeerId(peer))
            .map(|view| view.addresses.to_vec())
            .unwrap_or_default()
    }

    /// Lowers the MSS of a TCP SYN or SYN-ACK from `from` whose source
    /// matches a path (spec §17.2.5, size, rule 2), before it reaches the
    /// interface.
    fn clamp_inbound(&self, from: u32, mut ip: Vec<u8>) -> Vec<u8> {
        if self.paths.paths().is_empty() {
            return ip;
        }
        let Some((source, _)) = waypoint::tcp_syn_addresses(&ip) else {
            return ip;
        };
        let member = self.is_member_address(source);
        let sender = self.peer_addresses(from);
        if let Some(max) = self.paths.inbound_mss(source, member, &sender) {
            waypoint::clamp_mss(&mut ip, max);
        }
        ip
    }

    /// Feeds route information into the route table (spec §15.1, §15.4).
    fn refresh_routes(&mut self) {
        if !self.sync.take_changed() {
            return;
        }
        self.refresh_routes_now();
    }

    fn refresh_routes_now(&mut self) {
        self.invalidate_routes();
        let reachable = self.compute_routes(Metric::Hops);
        let mut known = Vec::new();
        for info in self.sync.infos() {
            if !reachable.contains_key(&info.peer_id) {
                continue;
            }
            let mut addresses: Vec<IpAddr> = info.ipv4.map(IpAddr::V4).into_iter().collect();
            addresses.extend(info.ipv6.map(|(v6, _)| IpAddr::V6(v6)));
            // Unknown forms are skipped (spec §15.1).
            let subnets: Vec<IpNet> = info
                .proxy_cidrs
                .iter()
                .filter_map(|text| IpNet::parse(text))
                .collect();
            known.push((PeerId(info.peer_id), addresses, subnets));
        }
        let current: Vec<PeerId> = known.iter().map(|(peer, _, _)| *peer).collect();
        for (peer, addresses, subnets) in known {
            self.routes.set_peer(peer, &addresses, &subnets);
        }
        let stale: Vec<PeerId> = self
            .routes
            .peers()
            .filter(|peer| !current.contains(peer))
            .collect();
        for peer in stale {
            self.routes.remove_peer(peer);
        }
        self.choose_system_routes();
    }

    /// Timers: keep-alive, handshake timeouts, route synchronisation, the
    /// latency centre and expiry. `unix_now` is the wall-clock time.
    pub fn tick(&mut self, rng: &dyn SecureRandom, now: Instant, unix_now: (i64, i32)) {
        self.clock = unix_now;
        self.handshake_timeouts(now);
        self.keep_alive(now);
        self.expire_calls(rng, now);

        self.standby_round(now);
        self.update_advertising(now);
        self.push_sync(now, unix_now);
        let closed = self.sync.take_graph_timeouts();
        if !closed.is_empty() {
            self.sync_oversize.undelivered = closed;
        }
        // Rule 1 of spec §12.3, or this node's version ran out.
        if self.sync.take_conflict() {
            self.id_conflict(rng, now);
        }
        self.sync.expire(now);
        self.refresh_routes();
        self.refresh_names();
        self.path_round(rng, now);
        self.centre_round(now);
        self.direct_round(now);
        self.nat_round(rng, now);
        self.reassembler.expire(now);
        self.sessions.reclaim(now);
        if self
            .not_native
            .is_some_and(|(_, at)| now.saturating_duration_since(at) >= NOT_NATIVE_HOLD)
        {
            self.not_native = None;
        }
        if self.refusal_expired(now) {
            self.refusal = None;
        }
        self.wake(rng, now);
    }

    /// The next time [`wake`](Self::wake) has something to do, earlier
    /// than the next [`tick`](Self::tick): a relay msg1 to send again.
    pub fn next_wake(&self) -> Option<Instant> {
        self.relays
            .values()
            .filter_map(|relay| relay.due)
            .chain(self.punch_due())
            .min()
    }

    /// Sends the relay handshakes that are due: first attempts for packets
    /// queued since, and retries. The driver calls it after
    /// [`send_ip`](Self::send_ip) and at [`next_wake`](Self::next_wake).
    pub fn wake(&mut self, rng: &dyn SecureRandom, now: Instant) {
        let due: Vec<u32> = self
            .relays
            .iter()
            .filter(|(_, relay)| relay.due.is_some_and(|due| due <= now))
            .map(|(&peer, _)| peer)
            .collect();
        for peer in due {
            self.start_relay(peer, rng, now);
        }
        self.punch_wake(rng, now);
    }

    fn queue_for_relay(&mut self, to: u32, kind: u8, payload: &[u8], now: Instant) -> bool {
        let relay = self.relays.entry(to).or_insert_with(|| Relay {
            initiator: None,
            attempts: 0,
            due: Some(now),
            queue: VecDeque::new(),
        });
        if relay.queue.len() >= RELAY_QUEUE {
            self.counters.unroutable += 1;
            return false;
        }
        relay.queue.push_back((kind, payload.to_vec()));
        true
    }

    /// Gives up on `peer`: its queued packets count as unroutable.
    fn drop_relay(&mut self, peer: u32) {
        if let Some(relay) = self.relays.remove(&peer) {
            self.counters.unroutable += relay.queue.len() as u64;
        }
    }

    fn start_relay(&mut self, peer: u32, rng: &dyn SecureRandom, now: Instant) {
        let attempts = match self.relays.get(&peer) {
            Some(relay) => relay.attempts,
            None => return,
        };
        if attempts > RELAY_RETRIES {
            self.drop_relay(peer);
            return;
        }
        let Some(peer_static) = self.expected_key(peer) else {
            if self.peer_static(peer).is_some() {
                // Announced, but off the native key list (spec §8.3.1).
                self.refused_not_native(peer, now);
            }
            self.drop_relay(peer);
            return;
        };
        let Ok((initiator, msg1)) =
            RelayInitiator::start(&self.local, peer, peer_static, &self.sessions, rng)
        else {
            self.drop_relay(peer);
            return;
        };
        if let Some(relay) = self.relays.get_mut(&peer) {
            // Each attempt is a new handshake (spec §9).
            relay.initiator = Some(initiator);
            relay.attempts = attempts + 1;
            relay.due = Some(now + RELAY_RETRY_START * 2u32.pow(attempts));
        }
        self.originate(peer, packet_type::RELAY_HANDSHAKE, &msg1, now);
    }

    /// The static key `peer` announces in its route information.
    fn peer_static(&self, peer: u32) -> Option<[u8; LEN]> {
        self.sync
            .info(peer)
            .and_then(|info| <[u8; LEN]>::try_from(&info.noise_pubkey[..]).ok())
    }

    /// The static key a relay handshake with `peer` must use (spec §12.3):
    /// the key a handshake bound to the node ID while it has a session,
    /// otherwise the announced one, which a managed network takes only
    /// from its native key list.
    fn expected_key(&self, peer: u32) -> Option<[u8; LEN]> {
        self.bound_key(peer).or_else(|| {
            self.peer_static(peer)
                .filter(|announced| self.settings.admits(announced))
        })
    }

    /// The static key a handshake bound to `peer`'s node ID: while it has
    /// a session, direct or relayed, and shortly after (spec §12.3).
    fn bound_key(&self, peer: u32) -> Option<[u8; LEN]> {
        [Namespace::Direct, Namespace::Relay]
            .into_iter()
            .find_map(|namespace| {
                self.sessions.bound_static(&SessionKey {
                    namespace,
                    network: self.local.network_name.clone(),
                    peer_id: peer,
                })
            })
    }

    /// Members whose route information announces another static key than
    /// the one bound to their node ID: the announcement is not used
    /// (spec §12.3, alert 「节点公钥变更被拒」).
    pub fn refused_key_changes(&self) -> Vec<u32> {
        if self.settings.security != SecurityMode::ForwardSecrecy {
            return Vec::new();
        }
        self.sync
            .infos()
            .filter_map(|info| {
                let announced = <[u8; LEN]>::try_from(&info.noise_pubkey[..]).ok()?;
                let bound = self.bound_key(info.peer_id)?;
                (announced != bound).then_some(info.peer_id)
            })
            .collect()
    }

    /// Sends what waited for the relay session with `peer`.
    fn flush_relay(&mut self, peer: u32, now: Instant) {
        let Some(relay) = self.relays.remove(&peer) else {
            return;
        };
        for (kind, payload) in relay.queue {
            self.originate(peer, kind, &payload, now);
        }
    }

    /// Relay msg1 for this node (spec §9).
    fn relay_msg1(&mut self, from: u32, msg1: &[u8], rng: &dyn SecureRandom, now: Instant) {
        if self.settings.security != SecurityMode::ForwardSecrecy || from == self.local.id {
            self.counters.dropped += 1;
            return;
        }
        let initiating = self
            .relays
            .get(&from)
            .is_some_and(|relay| relay.initiator.is_some());
        if initiating && keeps_initiating(self.local.id, from) {
            // Both started: the smaller ID stays the initiator.
            return;
        }
        let expected = self.expected_key(from);
        let answer = relay_respond(
            &self.local,
            from,
            expected,
            msg1,
            &mut self.sessions,
            rng,
            now,
        );
        let (msg2, joined) = match answer {
            Ok(RelayAnswer::Reply(msg2, established)) => {
                let joined = established.action != SessionAction::Create;
                // A pending session counts once a packet promotes it
                // (`receive_up`).
                if joined {
                    self.admitted_peer(from);
                }
                (msg2, joined)
            }
            Ok(RelayAnswer::Repeat(msg2)) => (msg2, false),
            Err(error) => {
                if error == HandshakeError::NotNative {
                    self.refused_not_native(from, now);
                }
                self.counters.dropped += 1;
                return;
            }
        };
        if let Some(relay) = self.relays.get_mut(&from) {
            // The peer is the initiator now; our packets wait for its
            // session, or for our own attempt if it never comes.
            relay.initiator = None;
            relay.attempts = 0;
            relay.due = Some(now + RELAY_PENDING_WAIT);
        }
        self.originate(from, packet_type::RELAY_HANDSHAKE_ACK, &msg2, now);
        if joined {
            self.flush_relay(from, now);
        }
    }

    /// Relay msg2 for this node (spec §9).
    fn relay_msg2(&mut self, from: u32, msg2: &[u8], now: Instant) {
        if from == self.local.id {
            self.counters.dropped += 1;
            return;
        }
        let Some(initiator) = self
            .relays
            .get_mut(&from)
            .and_then(|relay| relay.initiator.take())
        else {
            self.counters.dropped += 1;
            return;
        };
        match initiator.finish(&self.local, msg2, &mut self.sessions, now) {
            Ok(_) => {
                self.admitted_peer(from);
                self.flush_relay(from, now);
            }
            // Dropped from the native key list since msg1 (spec §8.3.1
            // rule 6): nothing waits for this session any more.
            Err(HandshakeError::NotNative) => {
                self.refused_not_native(from, now);
                self.counters.dropped += 1;
                self.drop_relay(from);
            }
            // The retry is a new handshake.
            Err(_) => self.counters.dropped += 1,
        }
    }

    fn handshake_timeouts(&mut self, now: Instant) {
        let sessions = &mut self.sessions;
        let expired: Vec<(ConnId, Option<Refusal>)> = self
            .conns
            .iter_mut()
            .filter(|(_, conn)| conn.peer.is_none())
            .filter_map(|(&id, conn)| {
                let abandoned = conn.abandoned();
                conn.link
                    .timed_out(sessions, now)
                    .then_some((id, abandoned))
            })
            .collect();
        for (conn, abandoned) in expired {
            if let Some(kind) = abandoned {
                let remote = self.conns.get(&conn).and_then(|state| state.remote);
                self.refuse(remote, kind, now);
            }
            self.close(conn, CloseReason::Timeout, now);
        }
    }

    fn keep_alive(&mut self, now: Instant) {
        let mut dead = Vec::new();
        let mut pings = Vec::new();
        for (&id, conn) in self.conns.iter_mut() {
            if conn.peer.is_none() {
                continue;
            }
            let ping = &mut conn.ping;
            if let Some((_, sent)) = ping.outstanding {
                if now.saturating_duration_since(sent) >= PING_TIMEOUT {
                    ping.outstanding = None;
                    ping.misses += 1;
                    ping.interval = PING_START;
                    if ping.misses >= PING_MISSES {
                        dead.push(id);
                        continue;
                    }
                }
            }
            if ping.outstanding.is_none() && ping.next_at.is_none_or(|at| now >= at) {
                ping.seq = ping.seq.wrapping_add(1);
                ping.outstanding = Some((ping.seq, now));
                ping.next_at = Some(now + ping.interval);
                pings.push((id, conn.peer.unwrap_or_default(), ping.seq));
            }
        }
        for conn in dead {
            self.record_abandoned(conn, now);
            self.close(conn, CloseReason::Timeout, now);
        }
        let from = self.local.id;
        for (conn, peer, seq) in pings {
            let packet = link::packet(from, peer, packet_type::PING, &seq.to_le_bytes());
            self.actions.push_back(Action::Send { conn, packet });
        }
    }

    fn expire_calls(&mut self, rng: &dyn SecureRandom, now: Instant) {
        let expired: Vec<i64> = self
            .calls
            .iter()
            .filter(|(_, call)| now >= call.deadline)
            .map(|(&id, _)| id)
            .collect();
        for transaction in expired {
            if let Some(call) = self.calls.remove(&transaction) {
                match call.kind {
                    CallKind::SyncRoute => {
                        let _ = self.sync.on_response(
                            call.peer,
                            call.batch,
                            Err(Failure::Timeout),
                            rng,
                            now,
                        );
                    }
                    CallKind::PathCaps => self.paths.answered(call.peer, Answer::Failed, now),
                    CallKind::GetIpList if call.batch == 0 => {
                        self.nat.set_neighbour_ports(call.peer, Vec::new());
                    }
                    CallKind::GetIpList => {
                        punch_trace!(
                            "member {}: GetIpList timed out (attempt {})",
                            call.peer,
                            call.batch
                        );
                        self.direct.failed(
                            call.peer,
                            call.batch,
                            direct::Reason::RpcFailed,
                            now,
                            random_u32(rng),
                        );
                    }
                    CallKind::SelectPunch => self.punch_failed(
                        call.peer,
                        call.batch,
                        direct::Reason::PunchSelectFailed,
                        "SelectPunchListener call timed out",
                        rng,
                        now,
                    ),
                    CallKind::PunchCone => self.punch_failed(
                        call.peer,
                        call.batch,
                        direct::Reason::PunchConeFailed,
                        "SendPunchPacketCone call timed out",
                        rng,
                        now,
                    ),
                    CallKind::PunchAssist | CallKind::ReportPeers | CallKind::GetPeerMap => {}
                }
            }
        }
    }

    /// The latency centre (spec §13.3): report this node's neighbours to
    /// the centre and fetch the network's map.
    fn centre_round(&mut self, now: Instant) {
        self.centre.expire(now);
        let reachable = self.compute_routes(Metric::Hops);
        let all_candidates: Vec<u32> = reachable
            .keys()
            .copied()
            .filter(|peer| {
                self.sync
                    .info(*peer)
                    .is_none_or(|info| !info.features.is_public_server)
            })
            .chain(std::iter::once(self.local.id))
            .collect();
        let full_candidates: Vec<u32> = all_candidates
            .iter()
            .copied()
            .filter(|&peer| {
                if peer == self.local.id {
                    self.settings.role != Role::Access
                } else {
                    self.sync
                        .info(peer)
                        .is_some_and(|info| !info.features.avoid_relay_data)
                }
            })
            .collect();
        let Some(centre) = center::centre(if full_candidates.is_empty() {
            all_candidates
        } else {
            full_candidates
        }) else {
            return;
        };
        let mut peers = PeerMap::new();
        for peer in self.neighbours() {
            if let Some(rtt) = self.latency(peer) {
                peers.insert(peer, i32::try_from(rtt.as_millis()).unwrap_or(i32::MAX));
            }
        }
        let report = ReportPeers {
            my_peer_id: self.local.id,
            peers,
        };
        let report_due = self.last_report.as_ref().is_none_or(|(at, to, sent)| {
            *to != centre
                || *sent != report.peers
                || now.saturating_duration_since(*at) >= center::REPORT_INTERVAL
        });
        let fetch_due = self.last_fetch.is_none_or(|(at, from)| {
            from != centre || now.saturating_duration_since(at) >= center::FETCH_INTERVAL
        });
        if self.last_fetch.is_some_and(|(_, from)| from != centre) {
            // Another centre's digest means nothing to this one.
            self.peer_map = GlobalPeerMap::default();
            self.invalidate_routes();
        }
        if report_due {
            self.last_report = Some((now, centre, report.peers.clone()));
        }
        if fetch_due {
            self.last_fetch = Some((now, centre));
        }
        let known = self.peer_map.digest.unwrap_or(0);
        if centre == self.local.id {
            let _ = self.centre.report(report, now);
            if fetch_due {
                let map = self.centre.get(known);
                if map.digest.is_some() {
                    self.peer_map = map;
                    self.invalidate_routes();
                }
            }
            return;
        }
        if report_due {
            self.call(centre, CallKind::ReportPeers, report.encode(), now);
        }
        if fetch_due {
            self.call(
                centre,
                CallKind::GetPeerMap,
                center::encode_get_request(known),
                now,
            );
        }
    }
}

/// Takes at most `limit` distinct subnets from `lists`, one list per
/// member with the nearest first, a round at a time: one subnet from each
/// list per round, so every member gets an equal share of the room and a
/// member with fewer subnets leaves the rest to the others (max-min
/// fairness). A subnet several members route counts once, for the first.
/// Returns the subnets in address order and how many did not fit.
fn fair_share(lists: &[Vec<IpNet>], limit: usize) -> (Vec<IpNet>, usize) {
    let mut chosen = Vec::new();
    let mut taken = HashSet::new();
    let mut cursors = vec![0usize; lists.len()];
    'rounds: loop {
        let mut progressed = false;
        for (list, cursor) in lists.iter().zip(cursors.iter_mut()) {
            if chosen.len() >= limit {
                break 'rounds;
            }
            while let Some(subnet) = list.get(*cursor) {
                *cursor += 1;
                if taken.insert(*subnet) {
                    chosen.push(*subnet);
                    progressed = true;
                    break;
                }
            }
        }
        if !progressed {
            break;
        }
    }
    let candidates: HashSet<IpNet> = lists.iter().flatten().copied().collect();
    let truncated = candidates.len() - chosen.len();
    chosen.sort_by_key(|subnet| (subnet.network(), subnet.prefix()));
    (chosen, truncated)
}

mod advertise;
mod paths;
mod punch;
mod rpc;

#[cfg(test)]
mod tests;
