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
    CustomPath, GatewayRole, HostGroup, MeshSettings, NetworkKind, Role, RoutePolicy, SecurityMode,
    Transport as ListenTransport,
};
use crate::direct::{self, Connector, IpList, MemberFacts};
use crate::dns::intercept::Interceptor;
use crate::dns::{DnsSettings, MemberNames, Names, NetworkView};
use crate::legacy::keys::digest;
use crate::legacy::LegacyCipher;
use crate::link::{self, CloseReason, Crypto, Dropped, Handshaking, Link, Refusal, Step, Up};
use crate::nat::{self, Endpoint, Nat};
use crate::net::IpNet;
use crate::paths::{
    Answer, Facts, Outer, PathCounters, PathRuntime, PathStatus, Route as PathRoute,
};
use crate::proactive;
use crate::route::center::{self, CentreServer, GlobalPeerMap, PeerMap, ReportPeers};
use crate::route::messages::{
    FeatureFlags, RoutePeerInfo, SyncRouteRequest, SyncRouteResponse, Uuid,
};
use crate::route::sync::{Failure, Notice, RouteSync};
use crate::route::topology::{Metric, Route};
use crate::routes::{self, Denied, PeerId, RouteTable};
use crate::rpc::packet::{
    reassembly_timeout_ms, route_sync_timeout_ms, split, Descriptor, RpcError, RpcPacket,
    RpcRequest, RpcResponse, DEFAULT_TIMEOUT_MS,
};
use crate::rpc::reassembly::{Dropped as RpcDropped, Reassembler};
use crate::secure::handshake::{
    keeps_initiating, relay_respond, HandshakeError, Local, RelayAnswer, RelayInitiator,
};
use crate::secure::messages::Action as SessionAction;
use crate::secure::noise::{KeyPair, LEN};
use crate::secure::session::{Namespace, SessionKey, Sessions};
use crate::stun::{NatClass, Sample};
use crate::waypoint::{self, Capabilities, Payload};
use crate::wire::header::{relay_in_place, LATENCY_FIRST_MAX_COUNTER};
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
                .with_p2p(settings.p2p),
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

    /// The intranet name list as of the last [`tick`](Self::tick): what
    /// the engine's split DNS answers from, and what the status shows.
    pub fn names(&self) -> &Arc<Names> {
        &self.names
    }

    /// Replaces the `dns` settings while the node runs: the panel names a
    /// new member, or the resolver address changes. Nothing else restarts.
    pub fn set_dns(&mut self, dns: DnsSettings) {
        self.settings.dns = dns;
        self.refresh_names();
    }

    /// Builds the name list again from the settings and the reachable
    /// members' route information; keeps the old one when nothing changed.
    fn refresh_names(&mut self) {
        let members: Vec<MemberNames> = self
            .paths()
            .into_keys()
            .filter_map(|peer| {
                let view = self.routes.peer(PeerId(peer))?;
                Some(MemberNames {
                    hostname: self.sync.info(peer).and_then(|info| info.hostname.clone()),
                    addresses: view.addresses.to_vec(),
                    subnets: view.subnets.to_vec(),
                })
            })
            .collect();
        let host_groups: Vec<IpNet> = self
            .settings
            .host_groups
            .iter()
            .map(|group| group.cidr)
            .collect();
        let names = Names::build(
            &self.settings.dns,
            &NetworkView {
                virtual_subnets: &self.settings.virtual_subnets(),
                host_groups: &host_groups,
                local_addresses: &self.settings.local_addresses(),
                own_hostname: self.settings.hostname.as_deref(),
                members: &members,
            },
        );
        if *self.names != names {
            self.names = Arc::new(names);
        }
    }

    /// Replaces the native key list of a managed network while it runs
    /// (spec §8.3.1): the panel lists a new member, or drops one. Route
    /// information, direct connections and relay sessions of keys no
    /// longer on the list go; the rest stay up. A list that no longer
    /// holds this node makes [`Node::waits_for_native_keys`] true, and the
    /// caller stops the node.
    pub fn set_native_keys(&mut self, keys: Option<Vec<[u8; LEN]>>, now: Instant) {
        self.settings.native_keys = keys;
        let admitted = admitted_keys(&self.settings);
        self.local.native_keys = admitted.clone();
        self.sync.set_admitted(admitted);
        let refused = self.sessions.refused_by(|key| self.settings.admits(key));
        for key in refused {
            let conns: Vec<ConnId> = match key.namespace {
                Namespace::Direct => self
                    .conns
                    .iter()
                    .filter(|(_, state)| state.peer == Some(key.peer_id))
                    .map(|(&conn, _)| conn)
                    .collect(),
                Namespace::Relay => Vec::new(),
            };
            for conn in conns {
                self.close(conn, CloseReason::NotNative(key.peer_id), now);
            }
            self.sessions.invalidate(&key);
            self.relays.remove(&key.peer_id);
        }
        // Answers not yet confirmed by a packet, and handshakes this node
        // started under the old list, go too.
        let settings = &self.settings;
        self.sessions
            .drop_pending_refused(|key| settings.admits(key));
        let stale: Vec<u32> = self
            .relays
            .iter()
            .filter(|(_, relay)| {
                relay
                    .initiator
                    .as_ref()
                    .is_some_and(|initiator| !settings.admits(&initiator.peer_static()))
            })
            .map(|(&peer, _)| peer)
            .collect();
        for peer in stale {
            self.drop_relay(peer);
        }
        // A new list is a new start for refusals (spec §8.3.1 rule 5).
        self.not_native = None;
        self.refresh_routes();
    }

    /// Replaces the host groups while the node runs (spec §15.7): the
    /// panel adds, changes or removes a group, or moves it with its gateway
    /// to another region. What this node carries and advertises follows at
    /// once; the custom paths were checked against the new groups with the
    /// rest of the config. `withheld` replaces
    /// [`MeshSettings::withheld_groups`]: the ranges this machine cannot
    /// carry, for which it acts as no gateway.
    pub fn set_host_groups(&mut self, groups: Vec<HostGroup>, withheld: Vec<IpNet>, now: Instant) {
        self.settings.host_groups = groups;
        self.settings.withheld_groups = withheld;
        self.routes.set_host_groups(
            self.settings
                .host_groups
                .iter()
                .map(|group| group.cidr)
                .collect(),
        );
        let carried = self.settings.carried_subnets();
        self.refit_migration_subnets(carried);
        let backups: Vec<IpNet> = self.backup_ranges();
        self.standing_in.retain(|cidr| backups.contains(cidr));
        self.update_advertising(now);
        self.refresh_routes_now();
        self.refresh_names();
    }

    /// Replace the prefixes whose migration rules are installed on this
    /// exact live interface. This is a local driver update, not a new
    /// configuration input. An empty update revokes the complete set.
    pub fn set_migration_subnets(
        &mut self,
        mut prefixes: Vec<IpNet>,
        now: Instant,
    ) -> Result<(), &'static str> {
        prefixes.sort_unstable();
        prefixes.dedup();
        let carried = self.settings.carried_subnets();
        if !prefixes.is_empty()
            && (self.withdrawn
                || self.settings.role != crate::config::Role::Full
                || !self.settings.relay
                || !self.migration_subnets_fit(&prefixes, &carried))
        {
            return Err("invalid migration prefixes for this network");
        }
        if self.migration_subnets != prefixes {
            self.migration_subnets = prefixes;
            self.set_carried_routes(carried);
            self.update_advertising(now);
            self.refresh_routes_now();
        }
        Ok(())
    }

    fn migration_subnets_fit(&self, prefixes: &[IpNet], carried: &[IpNet]) -> bool {
        let local = self.settings.virtual_subnets();
        carried.len() + self.routes.border().len() + prefixes.len() <= routes::MAX_SUBNETS_PER_PEER
            && prefixes.iter().enumerate().all(|(index, prefix)| {
                prefix.address() == prefix.network()
                    && crate::scope::is_intranet_network(prefix)
                    && !local
                        .iter()
                        .chain(carried)
                        .chain(self.routes.border())
                        .chain(&prefixes[..index])
                        .any(|other| other.overlaps(prefix))
            })
    }

    #[cfg(feature = "runtime")]
    pub(crate) fn non_migration_advertisement_count(&self) -> usize {
        self.settings.carried_subnets().len() + self.routes.border().len()
    }

    fn refit_migration_subnets(&mut self, ordinary: Vec<IpNet>) {
        // Restore the backbone's full allocation before considering migration.
        self.routes.set_advertised(ordinary.clone());
        if self.migration_subnets.is_empty() {
            return;
        }
        if self.migration_subnets_fit(&self.migration_subnets, &ordinary) {
            self.set_carried_routes(ordinary);
        } else {
            self.migration_subnets.clear();
        }
    }

    fn set_carried_routes(&mut self, mut ordinary: Vec<IpNet>) {
        ordinary.extend(self.migration_subnets.iter().copied());
        self.routes.set_advertised(ordinary);
    }

    /// What this node advertises now (field 5).
    pub fn advertising(&self) -> &[IpNet] {
        &self.advertising
    }

    /// Host group ranges this node advertises as the standby gateway.
    pub fn standing_in(&self) -> &[IpNet] {
        &self.standing_in
    }

    /// Whether the node withdrew its advertisements to stop.
    pub fn is_withdrawn(&self) -> bool {
        self.withdrawn
    }

    /// Starts a graceful stop (spec §15.7 rule 6, §15.8 rule 6): removes
    /// every subnet from field 5, raises the version and pushes the change
    /// to every neighbour at once. The node keeps forwarding; the caller
    /// closes the connections [`WITHDRAW_WAIT`] later. Returns whether
    /// anything was advertised, that is whether there is anything to wait
    /// for.
    pub fn withdraw(&mut self, now: Instant, unix_now: (i64, i32)) -> bool {
        let had = !self.announced().is_empty();
        self.withdrawn = true;
        self.standing_in.clear();
        self.update_advertising(now);
        if had {
            self.push_sync(now, unix_now);
        }
        had
    }

    /// Sends the route synchronisation batches that are due.
    fn push_sync(&mut self, now: Instant, unix_now: (i64, i32)) {
        for batch in self.sync.poll(now, unix_now) {
            let transaction =
                self.call(batch.peer, CallKind::SyncRoute, batch.request.encode(), now);
            if let Some(call) = self.calls.get_mut(&transaction) {
                call.batch = batch.id;
            }
        }
    }

    fn backup_ranges(&self) -> Vec<IpNet> {
        self.settings
            .gateway_groups()
            .into_iter()
            .filter(|(_, role)| *role == GatewayRole::Backup)
            .map(|(group, _)| group.cidr)
            .collect()
    }

    /// Decides which host group ranges the standby gateway advertises
    /// (spec §15.7 rule 5): a range no other reachable member advertises,
    /// once this node has had a neighbour for [`STANDBY_SETTLE`], so that a
    /// standby that has just started learns of an online gateway first.
    /// It stops as soon as another member advertises the range again.
    fn standby_round(&mut self, now: Instant) {
        if self.neighbours().is_empty() {
            self.neighbours_since = None;
        } else if self.neighbours_since.is_none() {
            self.neighbours_since = Some(now);
        }
        let backups = self.backup_ranges();
        if backups.is_empty() || self.withdrawn {
            self.standing_in.clear();
            return;
        }
        let settled = self
            .neighbours_since
            .is_some_and(|since| now.saturating_duration_since(since) >= STANDBY_SETTLE);
        let reachable = self.compute_routes(Metric::Hops);
        let own = self.id();
        let mut next = Vec::new();
        for cidr in backups {
            let advertised_elsewhere = self.sync.infos().any(|info| {
                info.peer_id != own
                    && reachable.contains_key(&info.peer_id)
                    && info
                        .proxy_cidrs
                        .iter()
                        .filter_map(|text| IpNet::parse(text))
                        .any(|subnet| subnet.trunc() == cidr)
            });
            let standing = self.standing_in.contains(&cidr);
            if !advertised_elsewhere && (settled || standing) {
                next.push(cidr);
            }
        }
        self.standing_in = next;
    }

    /// Puts what this node should advertise into its information; the
    /// version goes up when that changes (spec §12.3).
    fn update_advertising(&mut self, now: Instant) {
        self.advertising = advertising(&self.settings, &self.standing_in, self.withdrawn);
        if !self.withdrawn {
            self.advertising
                .extend(self.migration_subnets.iter().copied());
        }
        self.announce(now);
    }

    /// Field 5 of this node's route information: what it advertises from
    /// its settings and, on a border node, the other regions' summary
    /// prefixes it carries; nothing once it withdrew to stop.
    fn announced(&self) -> Vec<IpNet> {
        let mut out = self.announced_all();
        // Members take no more from one peer; what this node advertises
        // from its settings comes first.
        out.truncate(routes::MAX_SUBNETS_PER_PEER);
        out
    }

    /// What this node would advertise without the limit of one peer.
    fn announced_all(&self) -> Vec<IpNet> {
        if self.withdrawn {
            return Vec::new();
        }
        let mut out = self.advertising.clone();
        for net in self.routes.border() {
            if !out.contains(net) {
                out.push(*net);
            }
        }
        out
    }

    /// How many prefixes this node leaves out of its route information:
    /// border prefixes that did not fit, and whatever the limit of one
    /// peer cuts off the end.
    pub fn left_out_subnets(&self) -> usize {
        self.routes.border_left_out()
            + self
                .announced_all()
                .len()
                .saturating_sub(routes::MAX_SUBNETS_PER_PEER)
    }

    /// Puts [`announced`](Self::announced) into this node's information;
    /// the version goes up only when it changes (spec §12.3).
    fn announce(&mut self, now: Instant) {
        let next: Vec<String> = self.announced().iter().map(IpNet::to_string).collect();
        if self.sync.own().proxy_cidrs == next {
            return;
        }
        let mut info = self.sync.own().clone();
        info.proxy_cidrs = next;
        self.sync.set_own(info, now);
    }

    /// The other regions' summary prefixes this border node carries (spec
    /// §15.6 item 3; empty withdraws them): advertised to the members in
    /// this node's route information, packets to them come out as
    /// [`Action::ToBackbone`]. A full node only; on an access node nothing
    /// is carried. Returns how many prefixes did not fit
    /// ([`RouteTable::set_border`]).
    pub fn set_border(&mut self, prefixes: &[IpNet], now: Instant) -> usize {
        let prefixes: &[IpNet] = if self.settings.role == Role::Full {
            prefixes
        } else {
            &[]
        };
        self.routes.set_border(prefixes);
        if !self.migration_subnets.is_empty() {
            self.refit_migration_subnets(self.settings.carried_subnets());
            if self.migration_subnets.is_empty() {
                self.update_advertising(now);
                self.refresh_routes_now();
            }
        }
        self.announce(now);
        self.routes.border_left_out()
    }

    /// An IP packet the backbone delivered for this network
    /// ([`RouteTable::classify_from_backbone`]).
    pub fn send_from_backbone(&mut self, packet: &[u8], now: Instant) -> Result<(), Denied> {
        let peer = match self.routes.classify_from_backbone(packet) {
            Ok(peer) => peer,
            Err(denied) => {
                self.counters.refused_outgoing += 1;
                return Err(denied);
            }
        };
        if self.send_data(peer.0, packet, now) {
            Ok(())
        } else {
            Err(Denied::NoRoute)
        }
    }

    /// The networks of this machine's other interfaces (spec §15.4).
    pub fn set_local_networks(&mut self, interfaces: &[IpNet]) {
        let addresses = |networks: &[IpNet]| -> BTreeSet<IpAddr> {
            networks.iter().map(IpNet::address).collect()
        };
        // A new address may mean a new NAT: measure it again (spec §20.1).
        if addresses(&self.local_networks) != addresses(interfaces) {
            self.nat.mark_dirty();
        }
        self.local_networks = interfaces.to_vec();
        self.apply_local_networks();
    }

    /// Routes that other mesh programs' virtual interfaces carry here, as
    /// the system actually selects them (spec §15.4): treated like the
    /// interface networks, and reported apart ([`Self::foreign_overlaps`]).
    pub fn set_foreign_routes(&mut self, routes: &[IpNet]) {
        self.foreign_routes = routes.iter().map(IpNet::trunc).collect();
        self.apply_local_networks();
    }

    /// Accepted subnets kept local because they overlap a route of another
    /// mesh program (and no interface network of this machine).
    pub fn foreign_overlaps(&self) -> Vec<IpNet> {
        let mut found: Vec<IpNet> = self
            .routes
            .local_conflicts()
            .into_iter()
            .map(|(_, subnet)| subnet)
            .filter(|subnet| {
                self.foreign_routes
                    .iter()
                    .any(|route| route.overlaps(subnet))
                    && !self
                        .local_networks
                        .iter()
                        .any(|network| network.overlaps(subnet))
            })
            .collect();
        found.sort_by_key(ToString::to_string);
        found.dedup();
        found
    }

    fn apply_local_networks(&mut self) {
        let networks: Vec<IpNet> = self
            .local_networks
            .iter()
            .chain(&self.foreign_routes)
            .copied()
            .collect();
        self.routes
            .set_local_networks(&networks, &self.route_overrides);
        self.choose_system_routes();
    }

    /// Subnets the user routes through the mesh although they overlap a
    /// network of this machine (`mesh_set_subnet_route` with
    /// `route = mesh`, spec §15.4): an accepted subnet equal to one of them
    /// is routed and installed again. Replaces the earlier list; a local
    /// override, never sent to other members.
    pub fn set_route_overrides(&mut self, overrides: &[IpNet]) {
        self.route_overrides.clear();
        for subnet in overrides.iter().map(IpNet::trunc) {
            if !self.route_overrides.contains(&subnet) {
                self.route_overrides.push(subnet);
            }
        }
        self.apply_local_networks();
    }

    /// Subnets to route into the virtual interface: accepted and routed,
    /// limited to `routing.system_routes` when it is set, at most
    /// [`MAX_SYSTEM_ROUTES`] in address order. When more are routable,
    /// members share the room fairly, nearer members first (see
    /// [`fair_share`]), so that no member can push out the routes of the
    /// others by advertising many subnets.
    pub fn system_routes(&self) -> Vec<IpNet> {
        self.system_routes.clone()
    }

    /// Routable subnets left out of [`Node::system_routes`] for want of
    /// room; more than zero raises `system_routes_truncated`.
    pub fn system_routes_truncated(&self) -> usize {
        self.system_routes_truncated
    }

    fn choose_system_routes(&mut self) {
        let hops = self.compute_routes(Metric::Hops);
        let mut by_peer: Vec<(PeerId, Vec<IpNet>)> =
            self.routes.system_routes_by_peer().into_iter().collect();
        by_peer.sort_by_key(|(peer, _)| {
            (
                hops.get(&peer.0).map_or(u32::MAX, |route| route.hops),
                peer.0,
            )
        });
        let allowed = self.settings.system_routes.as_deref();
        let lists = by_peer
            .into_iter()
            .map(|(_, subnets)| match allowed {
                None => subnets,
                Some(allowed) => subnets
                    .into_iter()
                    .filter(|subnet| allowed.iter().any(|allowed| allowed.covers(subnet)))
                    .collect(),
            })
            .collect::<Vec<_>>();
        let (chosen, truncated) = fair_share(&lists, MAX_SYSTEM_ROUTES);
        self.system_routes = chosen;
        self.system_routes_truncated = truncated;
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

    /// An IP packet for node `to`, on the custom path it matches if any
    /// (spec §17.2.2, §17.2.5).
    fn send_data(&mut self, to: u32, packet: &[u8], now: Instant) -> bool {
        self.direct.note_traffic(to, now);
        if self.paths.paths().is_empty() {
            return self.originate(to, packet_type::DATA, packet, now);
        }
        let Ok(addresses) = crate::packet::addresses(packet) else {
            return self.originate(to, packet_type::DATA, packet, now);
        };
        let member = self.is_member_address(addresses.destination);
        let owner = self.peer_addresses(to);
        let outbound = {
            let facts = facts!(self);
            self.paths
                .outbound(addresses.destination, member, to, &owner, &facts, now)
        };
        let Some(outbound) = outbound else {
            return self.originate(to, packet_type::DATA, packet, now);
        };
        let clamped;
        let packet = match outbound.mss {
            Some(max) => {
                let mut ip = packet.to_vec();
                waypoint::clamp_mss(&mut ip, max);
                clamped = ip;
                &clamped[..]
            }
            None => packet,
        };
        match outbound.route {
            PathRoute::Default => self.originate(to, packet_type::DATA, packet, now),
            PathRoute::Encapsulate(waypoints) => self.encapsulate(to, &waypoints, packet, now),
            PathRoute::FirstHop(neighbour) => self.first_hop(to, neighbour, packet, now),
        }
    }

    /// Seals `packet` for `to` the way this node would send it directly
    /// (spec §17.2.5, inner packet): with `to`'s direct session when it is
    /// a neighbour, else with the relay session. `via` is the neighbour or
    /// waypoint it leaves through, never `to` itself.
    fn seal_for(&mut self, to: u32, via: u32, packet: &[u8], now: Instant) -> Option<Vec<u8>> {
        let next_hop = if self.is_neighbour(to) { to } else { via };
        let from = self.local.id;
        let latency_first = self.settings.route_policy == RoutePolicy::Latency;
        let mut crypto = self.crypto();
        let mut sealed = link::seal(
            &mut crypto,
            from,
            to,
            next_hop,
            packet_type::DATA,
            packet,
            now,
        )
        .ok()?;
        if latency_first {
            sealed[9] |= flags::LATENCY_FIRST;
        }
        Some(sealed)
    }

    /// Sends `packet` for `to` through `waypoints` (spec §17.2.5, source
    /// rules 1–3). Without a session with `to` yet, or past the size
    /// limit, it takes the default route, which sets the session up.
    fn encapsulate(&mut self, to: u32, waypoints: &[u32], packet: &[u8], now: Instant) -> bool {
        let Some(inner) = self.seal_for(to, waypoints[0], packet, now) else {
            return self.originate(to, packet_type::DATA, packet, now);
        };
        if !waypoint::fits(inner.len(), waypoints.len() - 1) {
            self.paths.count_oversize();
            return self.originate(to, packet_type::DATA, packet, now);
        }
        let payload = waypoint::encode_transit(
            self.local.id,
            to,
            &waypoints[1..],
            waypoint::Body::Data(&inner),
        );
        self.originate(waypoints[0], packet_type::WAYPOINT, &payload, now)
    }

    /// Sends a plain packet for `to` over the connection to `neighbour`
    /// (spec §17.2.3, `first_hop_only` (b)).
    fn first_hop(&mut self, to: u32, neighbour: u32, packet: &[u8], now: Instant) -> bool {
        let conn = self
            .conns
            .iter()
            .filter(|(_, conn)| conn.peer == Some(neighbour))
            .min_by_key(|(_, conn)| conn.rtt.unwrap_or(Duration::MAX))
            .map(|(&id, _)| id);
        let Some(conn) = conn else {
            return self.originate(to, packet_type::DATA, packet, now);
        };
        let Some(sealed) = self.seal_for(to, neighbour, packet, now) else {
            return self.originate(to, packet_type::DATA, packet, now);
        };
        self.actions.push_back(Action::Send {
            conn,
            packet: sealed,
        });
        true
    }

    /// A type-40 packet for this node (spec §17.2.5, §17.2.6), arrived on
    /// `conn` from `neighbour`.
    fn waypoint_packet(
        &mut self,
        conn: ConnId,
        neighbour: u32,
        header: &NodeHeader,
        payload: &[u8],
        rng: &dyn SecureRandom,
        now: Instant,
    ) {
        if !self.paths_on() {
            self.paths.count_dropped();
            return;
        }
        let Some(decoded) = waypoint::decode(payload) else {
            self.paths.count_dropped();
            return;
        };
        let from = header.from;
        match decoded {
            Payload::Transit(transit) => {
                let relays = self.relays_waypoints();
                let outer = Outer {
                    from,
                    forward_counter: header.forward_counter,
                    latency_first: header.has(flags::LATENCY_FIRST),
                };
                let out = {
                    let facts = facts!(self);
                    self.paths.relay(&transit, outer, relays, &facts, now)
                };
                // Errors and echoes start with counter 1 on the default
                // route (spec §17.2.5 rule 6, §17.2.6 rule 2).
                if let Some(echo) = out.echo {
                    let echo_payload = waypoint::encode_echo(&echo);
                    self.originate(echo.origin, packet_type::WAYPOINT, &echo_payload, now);
                }
                if let Some(error) = out.error {
                    let error_payload = waypoint::encode_error(&error);
                    self.originate(error.origin, packet_type::WAYPOINT, &error_payload, now);
                }
                if let Some(next) = out.next {
                    self.send_waypoint(next, now);
                }
                if let Some(inner) = out.release {
                    self.release(conn, neighbour, inner, rng, now);
                }
            }
            Payload::Error(error) => {
                let facts = facts!(self);
                if self.paths.on_error(&error, from, &facts, now) {
                    self.paths.evaluate(&facts, now);
                }
            }
            Payload::Echo(echo) => {
                if self.paths.on_echo(&echo, from, self.local.id) {
                    let facts = facts!(self);
                    self.paths.evaluate(&facts, now);
                }
            }
        }
    }

    /// Wraps a Forward or Probe again for the next waypoint with its own
    /// counter and LATENCY_FIRST (spec §17.2.5 rule 5). The waypoint was
    /// confirmed by a query, which set up the relay session too; without
    /// one the packet is dropped and counted.
    fn send_waypoint(&mut self, next: waypoint::Next, now: Instant) {
        let Some(conn) = self.next_hop_conn(next.to, next.latency_first) else {
            self.counters.unroutable += 1;
            return;
        };
        let Some(next_hop) = self.conns.get(&conn).and_then(|c| c.peer) else {
            return;
        };
        let from = self.local.id;
        let mut crypto = self.crypto();
        let sealed = link::seal(
            &mut crypto,
            from,
            next.to,
            next_hop,
            packet_type::WAYPOINT,
            &next.payload,
            now,
        );
        match sealed {
            Ok(mut packet) => {
                packet[10] = next.forward_counter;
                if next.latency_first {
                    packet[9] |= flags::LATENCY_FIRST;
                }
                self.actions.push_back(Action::Send { conn, packet });
            }
            Err(_) => self.paths.count_dropped(),
        }
    }

    /// The last waypoint's inner packet (counter already raised): relayed
    /// to its destination as in spec §14, or handled here when this node is
    /// the destination (spec §17.2.5 rule 5).
    fn release(
        &mut self,
        conn: ConnId,
        neighbour: u32,
        mut packet: Vec<u8>,
        rng: &dyn SecureRandom,
        now: Instant,
    ) {
        let Some(header) = NodeHeader::decode(&packet) else {
            return;
        };
        if header.to == self.local.id {
            self.receive_up(conn, neighbour, &packet, rng, now);
            return;
        }
        if header.forward_counter > LATENCY_FIRST_MAX_COUNTER {
            packet[9] &= !flags::LATENCY_FIRST;
        }
        let latency_first = packet[9] & flags::LATENCY_FIRST != 0;
        match self.next_hop_conn(header.to, latency_first) {
            Some(conn) => {
                self.counters.relayed += 1;
                self.actions.push_back(Action::Send { conn, packet });
            }
            None => self.counters.unroutable += 1,
        }
    }

    /// Path upkeep once a second: rounds whose wait is over, states,
    /// capability queries and probes (spec §17.2.3, §17.2.4, §17.2.6).
    fn path_round(&mut self, rng: &dyn SecureRandom, now: Instant) {
        let (queries, probes) = {
            let facts = facts!(self);
            self.paths.close_rounds(now);
            self.paths.evaluate(&facts, now);
            let queries = self.paths.take_queries(&facts, now);
            let mut random = || {
                let mut bytes = [0u8; 8];
                // A failed draw leaves a zero token, which only weakens
                // matching echoes to their probe.
                let _ = rng.fill(&mut bytes);
                u64::from_le_bytes(bytes)
            };
            let probes = self.paths.probes(&mut random, now);
            // A probe that closed the oldest open round counts at once.
            self.paths.evaluate(&facts, now);
            (queries, probes)
        };
        for id in queries {
            self.call(id, CallKind::PathCaps, Vec::new(), now);
        }
        let from = self.local.id;
        for probe in probes {
            let payload = waypoint::encode_transit(
                from,
                probe.destination,
                &probe.waypoints[1..],
                waypoint::Body::Probe(probe.token),
            );
            self.originate(probe.waypoints[0], packet_type::WAYPOINT, &payload, now);
        }
    }

    /// Replaces the custom paths of this network (spec §17.2.8; already
    /// validated as in [`crate::config`]). They take effect at once and
    /// their waypoints are asked right away.
    pub fn set_paths(&mut self, paths: Vec<CustomPath>, rng: &dyn SecureRandom, now: Instant) {
        self.settings.paths = paths.clone();
        self.paths.set_paths(paths, now);
        self.path_round(rng, now);
    }

    /// Replaces the route policy (`mesh_set_policy`) without a restart:
    /// the cached routes of both metrics are dropped, so that the next
    /// lookup works them out again, and the custom paths are evaluated
    /// against the routes the new policy gives.
    pub fn set_route_policy(&mut self, policy: RoutePolicy, now: Instant) {
        if self.settings.route_policy == policy {
            return;
        }
        self.settings.route_policy = policy;
        self.invalidate_routes();
        let facts = facts!(self);
        self.paths.evaluate(&facts, now);
    }

    /// The expected route to member `peer` while its `to_peer` path is
    /// `active` or `first_hop_only`, first hop first and `peer` last
    /// (`mesh-status.md`, `members[].path` and `hops`): through each
    /// waypoint it is sure to cross, with the default route of this node's
    /// topology between them and from the last one on. `None` without such
    /// a path, or when a segment has no route in the topology.
    pub fn custom_route(&self, peer: u32) -> Option<Vec<u32>> {
        let waypoints = self.paths.kept_waypoints(peer)?;
        self.expand_custom_route(peer, &waypoints, &mut BTreeMap::new())
    }

    /// [`Node::custom_route`] for every member with such a path at once,
    /// computing the routes from each source node only once.
    pub fn custom_routes(&self) -> BTreeMap<u32, Vec<u32>> {
        let mut cache = BTreeMap::new();
        self.paths
            .kept_routes()
            .into_iter()
            .filter_map(|(peer, waypoints)| {
                let route = self.expand_custom_route(peer, &waypoints, &mut cache)?;
                Some((peer, route))
            })
            .collect()
    }

    /// The route through `waypoints` to `peer`; `cache` holds the routes
    /// computed so far, by source node.
    fn expand_custom_route(
        &self,
        peer: u32,
        waypoints: &[u32],
        cache: &mut BTreeMap<u32, BTreeMap<u32, Route>>,
    ) -> Option<Vec<u32>> {
        let metric = self.policy_metric();
        let mut route = Vec::new();
        let mut from = self.local.id;
        for &next in waypoints.iter().chain(std::iter::once(&peer)) {
            if next == from {
                continue;
            }
            let routes = cache.entry(from).or_insert_with(|| {
                if from == self.local.id {
                    self.compute_routes(metric)
                } else {
                    routes_from(&self.sync, &self.peer_map, from, metric)
                }
            });
            route.extend_from_slice(&routes.get(&next)?.path);
            from = next;
        }
        Some(route)
    }

    /// The custom paths and their states (`mesh-status.md`, `paths[]`).
    pub fn path_status(&self, now: Instant) -> Vec<PathStatus> {
        let facts = facts!(self);
        self.paths.status(&facts, now)
    }

    pub fn path_counters(&self) -> PathCounters {
        self.paths.counters()
    }

    /// The listeners the driver bound, with their actual ports; what
    /// `GetIpList` announces (spec §20.2). A node that does not listen
    /// keeps none.
    pub fn set_listeners(&mut self, listeners: &[(ListenTransport, SocketAddr)]) {
        self.listeners = if self.settings.role == Role::Full {
            listeners.to_vec()
        } else {
            Vec::new()
        };
        let udp: Vec<u16> = self
            .listeners
            .iter()
            .filter(|(transport, _)| *transport == ListenTransport::Udp)
            .map(|(_, address)| address.port())
            .collect();
        self.nat.set_listeners(&udp);
    }

    /// The state of the direct connection to a member, for the status. A
    /// member that does not accept direct connections and announces a
    /// symmetric NAT is shown with that reason (spec §20.3).
    pub fn direct_status(&self, peer: u32) -> Option<direct::Status> {
        self.direct.status(peer).map(|mut status| {
            if status.state == direct::State::Disabled
                && status.reason == Some(direct::Reason::PeerDisableP2p)
                && self.peer_nat_class(peer) == NatClass::Symmetric
            {
                status.reason = Some(direct::Reason::SymmetricNat);
            }
            status
        })
    }

    /// The NAT class a member announced in its route information.
    fn peer_nat_class(&self, peer: u32) -> NatClass {
        self.sync
            .info(peer)
            .map_or(NatClass::Unknown, |info| NatClass::from_wire(info.udp_nat))
    }

    /// This node's own NAT measurement (spec §20.1).
    pub fn nat_info(&self) -> nat::NatInfo {
        self.nat.info()
    }

    /// The attempt to connect to `peer` ended: `connected` when a
    /// connection to it was established (and has ended since), else every
    /// candidate failed, or the hole punching did.
    pub fn direct_finished(
        &mut self,
        peer: u32,
        attempt: u64,
        connected: bool,
        rng: &dyn SecureRandom,
        now: Instant,
    ) {
        if connected {
            self.punches.remove(&peer);
            self.direct.succeeded(peer, attempt, now);
            return;
        }
        match self.direct.phase(peer, attempt) {
            Some(direct::Phase::Punching) => self.punch_failed(
                peer,
                attempt,
                direct::Reason::PunchFailed,
                "no connection came up from the Syn",
                rng,
                now,
            ),
            _ => {
                self.candidates_failed(peer, attempt, direct::Reason::AllCandidatesFailed, rng, now)
            }
        }
    }

    /// No candidate of the attempt worked: punch a hole when it can help
    /// (spec §20.3), else the attempt fails with `fallback`.
    fn candidates_failed(
        &mut self,
        peer: u32,
        attempt: u64,
        fallback: direct::Reason,
        rng: &dyn SecureRandom,
        now: Instant,
    ) {
        let own_raw = self.nat.info().nat_type;
        let own = NatClass::from_wire(own_raw);
        let peer_class = self.peer_nat_class(peer);
        let peer_raw = self.sync.info(peer).map(|info| info.udp_nat);
        let own_info = self.nat.info();
        let own_mapped = own_info.mapped_v4.is_some() || own_info.mapped_v6.is_some();
        let decision = crate::stun::punch_decision_mapped(own, own_mapped, peer_class);
        punch_trace!(
            "member {peer} attempt {attempt}: candidates failed ({}); own NatType {own_raw} ({}, mapped {own_mapped}), \
             member udp_nat {peer_raw:?} ({}), disable_p2p {:?}: {decision:?}",
            fallback.as_str(),
            own.as_str(),
            peer_class.as_str(),
            self.sync.info(peer).map(|info| info.features.disable_p2p),
        );
        let reason = match decision {
            direct::PunchDecision::Go => {
                if self.begin_punch(peer, attempt, now) {
                    return;
                }
                direct::Reason::PunchNoSocket
            }
            direct::PunchDecision::Skip(reason) => reason.unwrap_or(fallback),
        };
        self.direct
            .failed(peer, attempt, reason, now, random_u32(rng));
    }

    /// Starts the hole punching towards `peer` (spec §20.3 step 1): asks it
    /// which socket to send to. `false` when this node has no socket with a
    /// mapped address or the attempt is not the one in progress.
    fn begin_punch(&mut self, peer: u32, attempt: u64, now: Instant) -> bool {
        let any_v4 = SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0));
        let any_v6 = SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0));
        let Some((endpoint, local)) = self
            .nat
            .dial_socket(any_v4)
            .or_else(|| self.nat.dial_socket(any_v6))
        else {
            punch_trace!("member {peer}: no local socket with a mapped address to punch from");
            return false;
        };
        if !self.direct.punching(peer, attempt) {
            punch_trace!("member {peer}: attempt {attempt} is no longer the one in progress");
            return false;
        }
        punch_trace!(
            "member {peer}: SelectPunchListener asked; punching from local socket mapped to {local}"
        );
        self.punches.insert(
            peer,
            direct::PunchSession {
                attempt,
                endpoint,
                local,
                step: direct::PunchStep::Selecting {
                    deadline: now + direct::PUNCH_STEP_TIMEOUT,
                },
            },
        );
        let request = direct::SelectRequest::default().encode();
        let transaction = self.call(peer, CallKind::SelectPunch, request, now);
        if let Some(call) = self.calls.get_mut(&transaction) {
            call.batch = attempt;
        }
        true
    }

    /// The hole punching of `attempt` failed.
    fn punch_failed(
        &mut self,
        peer: u32,
        attempt: u64,
        reason: direct::Reason,
        why: &str,
        rng: &dyn SecureRandom,
        now: Instant,
    ) {
        punch_trace!(
            "member {peer} attempt {attempt}: hole punching failed ({}): {why}",
            reason.as_str()
        );
        if self
            .punches
            .get(&peer)
            .is_some_and(|session| session.attempt == attempt)
        {
            self.punches.remove(&peer);
        }
        self.direct
            .failed(peer, attempt, reason, now, random_u32(rng));
    }

    /// `peer` named its socket (spec §20.3 step 1): ask it to send packets
    /// to this node's.
    fn punch_selected(
        &mut self,
        peer: u32,
        attempt: u64,
        result: Option<Vec<u8>>,
        rng: &dyn SecureRandom,
        now: Instant,
    ) {
        let Some(session) = self
            .punches
            .get(&peer)
            .copied()
            .filter(|session| session.attempt == attempt)
        else {
            return;
        };
        let mesh = self.mesh_space();
        let why = match &result {
            None => "SelectPunchListener got no result (error answer)".to_string(),
            Some(bytes) => match direct::decode_select_response(bytes) {
                Err(error) => format!("undecodable answer ({error:?}), {} bytes", bytes.len()),
                Ok(address) => {
                    let address = nat::canonical(address);
                    if !direct::punch_target_ok(address) {
                        format!("answered address {address} is not a usable target")
                    } else if mesh.iter().any(|net| net.contains(address.ip())) {
                        format!("answered address {address} lies in the mesh address space")
                    } else {
                        format!("answered {address}")
                    }
                }
            },
        };
        punch_trace!("member {peer}: SelectPunchListener: {why}");
        let remote = result
            .and_then(|bytes| direct::decode_select_response(&bytes).ok())
            .map(nat::canonical)
            .filter(|remote| {
                direct::punch_target_ok(*remote)
                    && !mesh.iter().any(|net| net.contains(remote.ip()))
            });
        let Some(remote) = remote else {
            self.punch_failed(
                peer,
                attempt,
                direct::Reason::PunchSelectFailed,
                &why,
                rng,
                now,
            );
            return;
        };
        let request = direct::ConeRequest {
            listener_mapped: remote,
            dest: session.local,
            transaction_id: random_u32(rng),
            schedule: direct::CONE_ASK,
        }
        .encode();
        let transaction = self.call(peer, CallKind::PunchCone, request, now);
        if let Some(call) = self.calls.get_mut(&transaction) {
            call.batch = attempt;
        }
        self.punches.insert(
            peer,
            direct::PunchSession {
                step: direct::PunchStep::Sending {
                    remote,
                    syn_at: now + direct::PUNCH_SYN_DELAY,
                    answered: false,
                    deadline: now + direct::PUNCH_STEP_TIMEOUT,
                },
                ..session
            },
        );
    }

    /// `peer` answered `SendPunchPacketCone` (spec §20.3 step 2): the Syn
    /// goes out when the first delay is over too ([`Node::wake`]).
    fn punch_cone_answered(
        &mut self,
        peer: u32,
        attempt: u64,
        succeeded: bool,
        rng: &dyn SecureRandom,
        now: Instant,
    ) {
        if !succeeded {
            self.punch_failed(
                peer,
                attempt,
                direct::Reason::PunchConeFailed,
                "SendPunchPacketCone got no result (error answer)",
                rng,
                now,
            );
            return;
        }
        punch_trace!("member {peer}: SendPunchPacketCone answered; the Syn follows");
        if let Some(session) = self.punches.get_mut(&peer) {
            if session.attempt == attempt {
                if let direct::PunchStep::Sending { answered, .. } = &mut session.step {
                    *answered = true;
                }
            }
        }
    }

    /// The steps of the hole punching that are due: the Syn, and the
    /// timeouts.
    fn punch_wake(&mut self, rng: &dyn SecureRandom, now: Instant) {
        let peers: Vec<u32> = self.punches.keys().copied().collect();
        for peer in peers {
            let Some(session) = self.punches.get(&peer).copied() else {
                continue;
            };
            match session.step {
                direct::PunchStep::Selecting { deadline } if now >= deadline => {
                    self.punch_failed(
                        peer,
                        session.attempt,
                        direct::Reason::PunchSelectFailed,
                        "SelectPunchListener step timed out",
                        rng,
                        now,
                    );
                }
                direct::PunchStep::Sending {
                    remote,
                    syn_at,
                    answered: true,
                    ..
                } if now >= syn_at => {
                    self.actions.push_back(Action::PunchDial {
                        peer,
                        attempt: session.attempt,
                        endpoint: session.endpoint,
                        remote,
                    });
                    if let Some(entry) = self.punches.get_mut(&peer) {
                        entry.step = direct::PunchStep::Dialing;
                    }
                }
                direct::PunchStep::Sending {
                    answered: false,
                    deadline,
                    ..
                } if now >= deadline => {
                    self.punch_failed(
                        peer,
                        session.attempt,
                        direct::Reason::PunchConeFailed,
                        "SendPunchPacketCone step timed out",
                        rng,
                        now,
                    );
                }
                _ => {}
            }
        }
    }

    /// When the next step of a hole punching is due.
    fn punch_due(&self) -> Option<Instant> {
        self.punches
            .values()
            .filter_map(|session| match session.step {
                direct::PunchStep::Selecting { deadline } => Some(deadline),
                direct::PunchStep::Sending {
                    syn_at,
                    answered: true,
                    ..
                } => Some(syn_at),
                direct::PunchStep::Sending { deadline, .. } => Some(deadline),
                direct::PunchStep::Dialing => None,
            })
            .min()
    }

    /// The addresses of this machine, as far as they were read.
    fn local_ips(&self) -> Vec<IpAddr> {
        self.local_networks.iter().map(IpNet::address).collect()
    }

    /// What a measurement of this node's NAT found (spec §20.1).
    pub fn stun_finished(
        &mut self,
        endpoint: Endpoint,
        round: u64,
        samples: &[Sample],
        rng: &dyn SecureRandom,
        now: Instant,
    ) {
        let local = self.local_ips();
        self.nat.finished(
            endpoint,
            round,
            samples,
            &local,
            now,
            Some(self.clock),
            random_u32(rng),
        );
        self.announce_nat(now);
    }

    /// The punch socket `id` is open on `local_port`.
    pub fn punch_opened(&mut self, id: u32, local_port: u16) {
        self.nat.punch_opened(id, local_port);
    }

    /// The punch socket `id` could not be opened or has been closed.
    pub fn punch_closed(&mut self, id: u32) {
        self.nat.punch_closed(id);
    }

    /// Puts this node's NAT type into its route information, and whether
    /// others may try to reach it: a node that listens always may, one that
    /// does not only when hole punching can work for it (a measured cone or
    /// no NAT; spec §20.3). With `node.p2p` off it always asks not to be
    /// reached (spec §20.3.1). The version goes up when this changes.
    fn announce_nat(&mut self, now: Instant) {
        let nat_type = self.nat.info().nat_type;
        let listens = self.settings.role == Role::Full && !self.settings.listen.is_empty();
        let disable = !self.settings.p2p || !(listens || self.nat.punchable());
        let own = self.sync.own();
        if own.udp_nat == nat_type && own.features.disable_p2p == disable {
            return;
        }
        let mut next = own.clone();
        next.udp_nat = nat_type;
        next.features.disable_p2p = disable;
        self.sync.set_own(next, now);
    }

    /// The neighbours' UDP listening ports as STUN servers: only for
    /// connections this node dialled (the address is where the peer
    /// listens), and only public addresses.
    fn stun_neighbours(&self) -> Vec<SocketAddr> {
        let mut out: Vec<SocketAddr> = Vec::new();
        for conn in self.conns.values() {
            let (Some(peer), Some(remote), true) = (conn.peer, conn.remote, conn.outbound) else {
                continue;
            };
            let Some(ports) = self.nat.neighbour_ports(peer) else {
                continue;
            };
            for port in ports {
                let address = SocketAddr::new(remote.ip().to_canonical(), *port);
                if crate::stun::server_usable(address.ip()) && !out.contains(&address) {
                    out.push(address);
                }
            }
        }
        out
    }

    /// Asks new neighbours for their listening ports and has the driver
    /// measure the NAT when it is due (spec §20.1).
    fn nat_round(&mut self, rng: &dyn SecureRandom, now: Instant) {
        // With `node.p2p` off nothing is measured: no neighbour is asked
        // for its ports, no STUN request goes out, no punch socket opens.
        if !self.settings.p2p || self.withdrawn || self.waits_for_native_keys() {
            return;
        }
        // Only connections whose underlay address the driver told: the
        // address of the server is the one this node dialled.
        let up: BTreeSet<u32> = self
            .conns
            .values()
            .filter(|conn| conn.outbound && conn.remote.is_some())
            .filter_map(|conn| conn.peer)
            .collect();
        self.punched
            .retain(|_, at| now.saturating_duration_since(*at) < PUNCHED_MEMORY);
        self.nat.retain_neighbours(&up);
        self.stun_asked.retain(|peer| up.contains(peer));
        let ask: Vec<u32> = up
            .iter()
            .copied()
            .filter(|peer| !self.stun_asked.contains(peer))
            .collect();
        for peer in ask {
            self.stun_asked.insert(peer);
            self.call(peer, CallKind::GetIpList, Vec::new(), now);
        }
        let servers = self.stun_neighbours();
        let local = self.local_ips();
        let plan = self.nat.plan(&servers, &local, now, random_u32(rng));
        for id in plan.open {
            self.actions.push_back(Action::PunchOpen { id });
        }
        if let Some(probe) = plan.probe {
            self.actions.push_back(Action::StunProbe(probe));
        }
        self.announce_nat(now);
    }

    /// The UDP listening ports a neighbour announced (a STUN server each).
    fn stun_ports_answered(&mut self, peer: u32, result: Option<Vec<u8>>) {
        let mut ports: Vec<u16> = Vec::new();
        if let Some(list) = result.and_then(|bytes| IpList::decode(&bytes).ok()) {
            for url in &list.listeners {
                if let Some((ListenTransport::Udp, _, port)) = direct::parse_url(url) {
                    if !ports.contains(&port) {
                        ports.push(port);
                    }
                }
            }
        }
        self.nat.set_neighbour_ports(peer, ports);
    }

    /// The address space the mesh itself carries: an address inside it is
    /// reached through the tunnel, never underneath it.
    fn mesh_space(&self) -> Vec<IpNet> {
        let mut nets = self.settings.virtual_subnets();
        nets.extend(self.routes.system_routes());
        nets.extend(self.foreign_routes.iter().copied());
        nets.extend(self.migration_subnets.iter().copied());
        nets
    }

    /// This node's `DirectConnectorRpc.GetIpList` answer (spec §20.2): the
    /// listeners as bound, the addresses of this machine's interfaces
    /// outside the mesh's own space, and the public addresses its NAT shows
    /// (spec §20.1; the address of the mapped endpoint without its port,
    /// when outside the mesh's space). A node that does not listen has
    /// nothing to announce.
    fn ip_list(&self) -> IpList {
        let mut list = IpList::default();
        if self.settings.role != Role::Full || self.listeners.is_empty() {
            return list;
        }
        list.listeners = self
            .listeners
            .iter()
            .map(|(transport, address)| direct::listener_url(*transport, *address))
            .collect();
        let mesh = self.mesh_space();
        let filter = direct::Filter {
            local: &[],
            mesh: &mesh,
        };
        for network in &self.local_networks {
            let address = network.address().to_canonical();
            if !direct::candidate_ok(address, &filter) {
                continue;
            }
            match address {
                IpAddr::V4(address) => {
                    if !list.interface_ipv4.contains(&address)
                        && list.interface_ipv4.len() < direct::MAX_LIST_ENTRIES
                    {
                        list.interface_ipv4.push(address);
                    }
                }
                IpAddr::V6(address) => {
                    if !list.interface_ipv6.contains(&address)
                        && list.interface_ipv6.len() < direct::MAX_LIST_ENTRIES
                    {
                        list.interface_ipv6.push(address);
                    }
                }
            }
        }
        let measured = self.nat.info();
        for mapped in [measured.mapped_v4, measured.mapped_v6]
            .into_iter()
            .flatten()
        {
            let address = mapped.ip().to_canonical();
            if !direct::candidate_ok(address, &filter) {
                continue;
            }
            match address {
                IpAddr::V4(address) => list.public_ipv4 = Some(address),
                IpAddr::V6(address) => list.public_ipv6 = Some(address),
            }
        }
        list
    }

    /// `UdpHolePunchRpc.SelectPunchListener` (spec §20.3 step 1): which of
    /// this node's UDP sockets a member punches towards, by its mapped
    /// address. The answer only comes from sockets whose mapped address is
    /// already known; `force_new` asks for one no member has been given.
    fn serve_select_punch(
        &mut self,
        from: u32,
        body: &[u8],
        now: Instant,
    ) -> Result<Vec<u8>, RpcError> {
        let request = direct::SelectRequest::decode(body).map_err(|_| RpcError::Decode)?;
        if !self.cone_limit.allow(from, now) {
            return Err(RpcError::Execution);
        }
        let (_, mapped) = self
            .nat
            .select(request.force_new)
            .map_err(|_| RpcError::Execution)?;
        Ok(direct::encode_select_response(mapped))
    }

    /// `UdpHolePunchRpc.SendPunchPacketCone` (spec §20.3 step 2): hole
    /// punching packets from the socket the caller named to the address it
    /// gave. The call makes this node send to an address a member chose, so
    /// the socket must be one of this node's own (named by its mapped
    /// address), the address a real unicast address outside the mesh's
    /// space, the schedule is cut down to [`direct::ConeSchedule::clamped`]
    /// and each caller and all callers together are limited.
    fn serve_punch_cone(
        &mut self,
        from: u32,
        body: &[u8],
        now: Instant,
    ) -> Result<Vec<u8>, RpcError> {
        let request = direct::ConeRequest::decode(body).map_err(|_| RpcError::Decode)?;
        let schedule = request.schedule.clamped().ok_or(RpcError::Execution)?;
        let target = nat::canonical(request.dest);
        let mesh = self.mesh_space();
        if !direct::punch_target_ok(target) || mesh.iter().any(|net| net.contains(target.ip())) {
            return Err(RpcError::Execution);
        }
        let endpoint = self
            .nat
            .socket_of(request.listener_mapped)
            .ok_or(RpcError::Execution)?;
        if !self.cone_limit.allow(from, now) {
            return Err(RpcError::Execution);
        }
        self.punched.insert(from, now);
        self.actions.push_back(Action::PunchCone {
            endpoint,
            to: request.dest,
            transaction_id: request.transaction_id,
            schedule,
        });
        Ok(Vec::new())
    }

    /// `DirectConnectorRpc.SendUdpHolePunchPacket` (spec §20.2 step 3): one
    /// packet from a UDP listener of this node to an address the caller
    /// names. The call makes this node send to an address a member chose,
    /// so it is refused unless the port is one of this node's UDP
    /// listeners and the address is a real unicast address, and each caller
    /// and all callers together are limited ([`direct::PunchLimiter`]).
    fn serve_hole_punch(
        &mut self,
        from: u32,
        body: &[u8],
        now: Instant,
    ) -> Result<Vec<u8>, RpcError> {
        let request = direct::HolePunchRequest::decode(body).map_err(|_| RpcError::Decode)?;
        let port = u16::try_from(request.listener_port).map_err(|_| RpcError::Execution)?;
        let listening = self.listeners.iter().any(|(transport, address)| {
            *transport == ListenTransport::Udp && address.port() == port
        });
        if !listening || !direct::punch_target_ok(request.connector) {
            return Err(RpcError::Execution);
        }
        if !self.punch.allow(from, now) {
            return Err(RpcError::Execution);
        }
        self.actions.push_back(Action::HolePunch {
            port,
            to: request.connector,
        });
        Ok(Vec::new())
    }

    /// One round of the direct connector (spec §20.2): members this node
    /// should connect to on its own are asked for their addresses.
    fn direct_round(&mut self, now: Instant) {
        if self.withdrawn || self.waits_for_native_keys() {
            return;
        }
        let own = self.local.id;
        let routes = self.compute_routes(Metric::Hops);
        if proactive::applies(self.settings.kind, self.settings.role) {
            // What ranks the members for the budget of an access node
            // (spec §20.2.1 item 8): access points first, then the nearest.
            let ranks = routes
                .iter()
                .filter(|(peer, _)| **peer != own)
                .map(|(peer, route)| {
                    let features = self.sync.info(*peer).map(|info| info.features);
                    let rank = proactive::Rank {
                        relays: features.is_some_and(|f| !f.avoid_relay_data),
                        public: features.is_some_and(|f| f.is_public_server),
                        rtt: self
                            .path_latency(&route.path)
                            .map(|ms| Duration::from_millis(u64::from(ms))),
                    };
                    (*peer, rank)
                })
                .collect();
            self.direct.set_ranks(ranks);
        }
        let members: Vec<MemberFacts> = routes
            .keys()
            .copied()
            .filter(|peer| *peer != own)
            .map(|peer| {
                let info = self.sync.info(peer);
                MemberFacts {
                    peer,
                    neighbour: self.is_neighbour(peer),
                    known: info.is_some(),
                    peer_disables: info.is_some_and(|info| info.features.disable_p2p),
                    peer_needs: info.is_some_and(|info| info.features.need_p2p),
                }
            })
            .collect();
        let plan = self.direct.round(now, &members);
        // A connection with a member that asked this node to punch towards
        // it came up by punching, whichever side's Syn made it. After the
        // round, so that it overrides the stage-derived method.
        let punched: Vec<u32> = self.punched.keys().copied().collect();
        for peer in punched {
            if self.is_neighbour(peer) {
                self.direct.note_method(peer, direct::Method::Punch);
            }
        }
        for peer in plan.cancel {
            self.punches.remove(&peer);
            self.actions.push_back(Action::DirectCancel { peer });
        }
        for (peer, attempt) in plan.ask {
            let transaction = self.call(peer, CallKind::GetIpList, Vec::new(), now);
            if let Some(call) = self.calls.get_mut(&transaction) {
                call.batch = attempt;
            }
        }
    }

    /// The address list of `peer` arrived (or did not decode).
    fn ip_list_answered(
        &mut self,
        peer: u32,
        attempt: u64,
        result: Option<Vec<u8>>,
        rng: &dyn SecureRandom,
        now: Instant,
    ) {
        let Some(list) = result.and_then(|bytes| IpList::decode(&bytes).ok()) else {
            punch_trace!("member {peer} attempt {attempt}: no usable GetIpList answer");
            self.direct.failed(
                peer,
                attempt,
                direct::Reason::RpcFailed,
                now,
                random_u32(rng),
            );
            return;
        };
        let mut local: Vec<IpAddr> = self.local_networks.iter().map(IpNet::address).collect();
        local.extend(self.settings.local_addresses());
        let mesh = self.mesh_space();
        let targets = direct::targets(
            &list,
            &direct::Filter {
                local: &local,
                mesh: &mesh,
            },
            direct::MAX_CANDIDATES,
        );
        punch_trace!(
            "member {peer} attempt {attempt}: GetIpList has {} listener(s), public v4 {:?} v6 {:?}, {} candidate(s) to dial",
            list.listeners.len(),
            list.public_ipv4,
            list.public_ipv6,
            targets.len()
        );
        if targets.is_empty() {
            self.candidates_failed(peer, attempt, direct::Reason::NoCandidates, rng, now);
        } else if self.direct.is_current(peer, attempt) {
            self.direct.dialing(peer, attempt);
            let (endpoint, assisted) = self.assist_udp_candidates(peer, &targets, now);
            self.actions.push_back(Action::DirectDial {
                peer,
                attempt,
                targets,
                endpoint,
                assisted,
            });
        }
    }

    /// Behind a NAT with a measured mapping, the UDP candidates are dialled
    /// from one local socket whose mapped address the member is told first:
    /// it sends a hole punching packet from its listener to that address
    /// (spec §20.2 step 3). The mapped address must belong to the socket
    /// that sends the Syn, so a new socket per candidate would not do.
    /// Returns that socket, and whether the member was asked. Without a
    /// NAT, or without a measured mapping, nothing changes: each candidate
    /// gets a new socket and no packet is asked for.
    fn assist_udp_candidates(
        &mut self,
        peer: u32,
        targets: &[direct::Target],
        now: Instant,
    ) -> (Option<Endpoint>, bool) {
        if NatClass::from_wire(self.nat.info().nat_type) != NatClass::Cone {
            return (None, false);
        }
        let Some(first) = targets
            .iter()
            .find(|target| target.transport == ListenTransport::Udp)
        else {
            return (None, false);
        };
        let Some((endpoint, mapped)) = self.nat.dial_socket(first.address) else {
            return (None, false);
        };
        let mut ports: Vec<u16> = Vec::new();
        for target in targets {
            let same_family = target.address.ip().to_canonical().is_ipv4() == mapped.ip().is_ipv4();
            if target.transport == ListenTransport::Udp
                && same_family
                && !ports.contains(&target.address.port())
                && ports.len() < direct::MAX_ASSIST_PORTS
            {
                ports.push(target.address.port());
            }
        }
        for port in &ports {
            let request = direct::HolePunchRequest {
                connector: mapped,
                listener_port: u32::from(*port),
            }
            .encode();
            self.call(peer, CallKind::PunchAssist, request, now);
        }
        (Some(endpoint), !ports.is_empty())
    }

    fn next_transaction(&mut self) -> i64 {
        self.next_transaction = self.next_transaction.wrapping_add(1).max(1);
        self.next_transaction
    }

    fn descriptor(&self, service: &str, method: u32) -> Descriptor {
        Descriptor {
            domain: self.settings.network_name.clone(),
            service: service.into(),
            method_index: method,
        }
    }

    fn send_rpc(
        &mut self,
        to: u32,
        transaction: i64,
        descriptor: &Descriptor,
        is_request: bool,
        body: &[u8],
        now: Instant,
    ) {
        if body.len() > MAX_RPC_BODY {
            self.counters.oversize_rpc += 1;
            return;
        }
        for piece in split(self.local.id, to, transaction, descriptor, is_request, body) {
            let kind = if is_request {
                packet_type::RPC_REQ
            } else {
                packet_type::RPC_RESP
            };
            if !self.originate(to, kind, &piece.encode(), now) {
                return;
            }
        }
    }

    /// Sends a call; returns its transaction.
    fn call(&mut self, to: u32, kind: CallKind, request: Vec<u8>, now: Instant) -> i64 {
        let (service, method, timeout_ms) = match kind {
            // 3 s plus 2 s per MiB of the request, at most 15 s (spec §11).
            CallKind::SyncRoute => (
                ROUTE_SERVICE,
                METHOD_SYNC_ROUTE_INFO,
                route_sync_timeout_ms(request.len()),
            ),
            CallKind::ReportPeers => (
                center::SERVICE,
                center::METHOD_REPORT_PEERS,
                DEFAULT_TIMEOUT_MS,
            ),
            CallKind::GetPeerMap => (
                center::SERVICE,
                center::METHOD_GET_GLOBAL_PEER_MAP,
                DEFAULT_TIMEOUT_MS,
            ),
            CallKind::PathCaps => (
                waypoint::RPC_SERVICE,
                waypoint::RPC_CAPABILITIES,
                PATH_QUERY_TIMEOUT_MS,
            ),
            CallKind::GetIpList => (
                direct::SERVICE,
                direct::METHOD_GET_IP_LIST,
                DEFAULT_TIMEOUT_MS,
            ),
            CallKind::SelectPunch => (
                direct::PUNCH_SERVICE,
                direct::METHOD_SELECT_PUNCH_LISTENER,
                DEFAULT_TIMEOUT_MS,
            ),
            CallKind::PunchCone => (
                direct::PUNCH_SERVICE,
                direct::METHOD_SEND_PUNCH_PACKET_CONE,
                DEFAULT_TIMEOUT_MS,
            ),
            CallKind::PunchAssist => (
                direct::SERVICE,
                direct::METHOD_SEND_UDP_HOLE_PUNCH_PACKET,
                DEFAULT_TIMEOUT_MS,
            ),
        };
        let transaction = self.next_transaction();
        let body = RpcRequest {
            request,
            timeout_ms: timeout_ms as i32,
        }
        .encode();
        let descriptor = self.descriptor(service, method);
        self.calls.insert(
            transaction,
            Outgoing {
                peer: to,
                kind,
                deadline: now + Duration::from_millis(u64::from(timeout_ms)),
                batch: 0,
            },
        );
        self.send_rpc(to, transaction, &descriptor, true, &body, now);
        transaction
    }

    /// One RPC piece from `from` (the packet header) that arrived over a
    /// connection to `neighbour`.
    fn rpc_piece(
        &mut self,
        from: u32,
        neighbour: u32,
        payload: &[u8],
        rng: &dyn SecureRandom,
        now: Instant,
    ) {
        let Ok(piece) = RpcPacket::decode(payload) else {
            self.counters.dropped += 1;
            return;
        };
        // A request's own timeout is read only once it is whole, so its
        // reassembly is bounded by what a route sync of its size may take,
        // at least the default and at most 15 s (spec §11).
        let timeout_ms = if piece.is_request {
            reassembly_timeout_ms(piece.total_pieces)
        } else {
            DEFAULT_TIMEOUT_MS
        };
        let timeout = Duration::from_millis(u64::from(timeout_ms));
        // The alert counts only route synchronisation from the neighbour
        // the connection authenticated, so that no member can raise it, or
        // skew a size measurement, under another node's ID.
        let route_sync = from == neighbour
            && piece.descriptor.as_ref().is_some_and(|descriptor| {
                descriptor.service == ROUTE_SERVICE
                    && descriptor.method_index == METHOD_SYNC_ROUTE_INFO
            });
        let call = match self.reassembler.push(from, piece, timeout, now) {
            Ok(Some(call)) => call,
            Ok(None) => return,
            Err(RpcDropped::CallTooLarge(bytes)) => {
                self.counters.dropped += 1;
                self.counters.oversize_calls += 1;
                if route_sync {
                    self.sync_oversize.received = Some((from, bytes));
                }
                return;
            }
            Err(_) => {
                self.counters.dropped += 1;
                return;
            }
        };
        if call.is_request {
            // Route synchronisation only with the neighbour the connection
            // authenticated, never with a header `from` (spec §12.2).
            let route_sync = call.descriptor.service == ROUTE_SERVICE
                && call.descriptor.method_index == METHOD_SYNC_ROUTE_INFO;
            if route_sync && from != neighbour {
                self.counters.dropped += 1;
                return;
            }
            let result = self.serve(from, &call.descriptor, &call.body, now);
            let body = RpcResponse {
                result,
                runtime_us: 0,
            }
            .encode();
            self.send_rpc(
                from,
                call.transaction_id,
                &call.descriptor,
                false,
                &body,
                now,
            );
        } else {
            self.answered(from, neighbour, call.transaction_id, &call.body, rng, now);
        }
    }

    fn serve(
        &mut self,
        from: u32,
        descriptor: &Descriptor,
        body: &[u8],
        now: Instant,
    ) -> Result<Vec<u8>, RpcError> {
        let request = RpcRequest::decode(body).map_err(|_| RpcError::Decode)?;
        // With `node.p2p` off the direct connector and hole punching
        // services are not offered: the same answer as for a method this
        // node does not implement (spec §20.2.1, §20.3).
        if !self.settings.p2p
            && matches!(
                descriptor.service.as_str(),
                direct::SERVICE | direct::PUNCH_SERVICE
            )
        {
            return Err(RpcError::InvalidMethod);
        }
        match (descriptor.service.as_str(), descriptor.method_index) {
            (ROUTE_SERVICE, METHOD_SYNC_ROUTE_INFO) => {
                // Only a direct neighbour synchronises with this node.
                let request =
                    SyncRouteRequest::decode(&request.request).map_err(|_| RpcError::Decode)?;
                let response = self.sync.on_request(from, request, now);
                self.refresh_routes();
                Ok(response.encode())
            }
            (ROUTE_SERVICE, _) => Err(RpcError::InvalidMethod),
            (center::SERVICE, center::METHOD_REPORT_PEERS) => {
                let report = ReportPeers::decode(&request.request).map_err(|_| RpcError::Decode)?;
                if report.my_peer_id != from {
                    return Err(RpcError::Decode);
                }
                let _ = self.centre.report(report, now);
                Ok(Vec::new())
            }
            (center::SERVICE, center::METHOD_GET_GLOBAL_PEER_MAP) => {
                let digest =
                    center::decode_get_request(&request.request).map_err(|_| RpcError::Decode)?;
                Ok(self.centre.get(digest).encode())
            }
            (center::SERVICE, _) => Err(RpcError::InvalidMethod),
            (direct::SERVICE, direct::METHOD_GET_IP_LIST) => Ok(self.ip_list().encode()),
            (direct::SERVICE, direct::METHOD_SEND_UDP_HOLE_PUNCH_PACKET) => {
                self.serve_hole_punch(from, &request.request, now)
            }
            (direct::SERVICE, _) => Err(RpcError::InvalidMethod),
            (direct::PUNCH_SERVICE, direct::METHOD_SELECT_PUNCH_LISTENER) => {
                self.serve_select_punch(from, &request.request, now)
            }
            (direct::PUNCH_SERVICE, direct::METHOD_SEND_PUNCH_PACKET_CONE) => {
                self.serve_punch_cone(from, &request.request, now)
            }
            // Symmetric NAT punching (methods 3 to 5) is not offered.
            (direct::PUNCH_SERVICE, _) => Err(RpcError::InvalidMethod),
            (waypoint::RPC_SERVICE, _) if !self.paths_on() => Err(RpcError::InvalidService),
            (waypoint::RPC_SERVICE, waypoint::RPC_CAPABILITIES) => Ok(self.capabilities().encode()),
            (waypoint::RPC_SERVICE, _) => Err(RpcError::InvalidMethod),
            _ => Err(RpcError::InvalidService),
        }
    }

    /// An answer from `from` that arrived over the connection to
    /// `neighbour`. Route synchronisation answers count only from the
    /// neighbour the connection authenticated (spec §12.2), as requests do.
    fn answered(
        &mut self,
        from: u32,
        neighbour: u32,
        transaction: i64,
        body: &[u8],
        rng: &dyn SecureRandom,
        now: Instant,
    ) {
        let Some(outgoing) = self.calls.get(&transaction) else {
            return;
        };
        if outgoing.peer != from {
            return;
        }
        if outgoing.kind == CallKind::SyncRoute && from != neighbour {
            self.counters.dropped += 1;
            return;
        }
        let Some(outgoing) = self.calls.remove(&transaction) else {
            return;
        };
        let result = RpcResponse::decode(body).ok().and_then(|r| r.result.ok());
        if crate::direct::punch_debug()
            && matches!(
                outgoing.kind,
                CallKind::GetIpList | CallKind::SelectPunch | CallKind::PunchCone
            )
            && !(outgoing.kind == CallKind::GetIpList && outgoing.batch == 0)
        {
            let outcome = match RpcResponse::decode(body) {
                Err(error) => format!("undecodable response ({error:?}), {} bytes", body.len()),
                Ok(response) => match response.result {
                    Ok(bytes) => format!(
                        "ok, {} bytes {:02x?}",
                        bytes.len(),
                        &bytes[..bytes.len().min(48)]
                    ),
                    Err(error) => format!("RPC error {error:?}"),
                },
            };
            punch_trace!(
                "member {from}: {:?} (attempt {}) answered: {outcome}",
                outgoing.kind,
                outgoing.batch
            );
        }
        match outgoing.kind {
            CallKind::SyncRoute => {
                let response = result
                    .and_then(|bytes| SyncRouteResponse::decode(&bytes).ok())
                    .ok_or(Failure::Error);
                if let Ok(Some(Notice::DuplicatePeerId)) =
                    self.sync
                        .on_response(from, outgoing.batch, response, rng, now)
                {
                    self.id_conflict(rng, now);
                }
                self.invalidate_routes();
            }
            CallKind::ReportPeers => {}
            CallKind::GetPeerMap => {
                if let Some(map) = result.and_then(|bytes| GlobalPeerMap::decode(&bytes).ok()) {
                    // An empty answer without a digest: nothing changed.
                    if map.digest.is_some() {
                        self.peer_map = map;
                        self.invalidate_routes();
                    }
                }
            }
            CallKind::GetIpList if outgoing.batch == 0 => self.stun_ports_answered(from, result),
            CallKind::GetIpList => self.ip_list_answered(from, outgoing.batch, result, rng, now),
            CallKind::SelectPunch => self.punch_selected(from, outgoing.batch, result, rng, now),
            CallKind::PunchCone => {
                self.punch_cone_answered(from, outgoing.batch, result.is_some(), rng, now);
            }
            CallKind::PunchAssist => {}
            CallKind::PathCaps => {
                let answer = match RpcResponse::decode(body).map(|response| response.result) {
                    Ok(Ok(bytes)) => {
                        Capabilities::decode(&bytes).map_or(Answer::Failed, Answer::Capabilities)
                    }
                    Ok(Err(RpcError::InvalidService)) => Answer::InvalidService,
                    _ => Answer::Failed,
                };
                self.paths.answered(from, answer, now);
                let facts = facts!(self);
                self.paths.evaluate(&facts, now);
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MeshConfig;
    use ring::rand::SystemRandom;

    /// `secure`: a managed network (secure mode); otherwise a legacy
    /// network in the default mode.
    fn settings(address: &str, secure: bool) -> MeshSettings {
        settings_with_secret(address, secure, "s3cr3t")
    }

    fn settings_with_secret(address: &str, secure: bool, secret: &str) -> MeshSettings {
        let mut network = serde_json::json!({"name": "office", "secret": secret});
        if !secure {
            network["kind"] = serde_json::json!("legacy");
        }
        let config = serde_json::json!({
            "config_version": 1,
            "network": network,
            "node": {"address": address, "role": "full", "waypoint_relay": true},
            "peers": [{"server": "peer.example", "port": 40000}],
        });
        let config: MeshConfig = serde_json::from_value(config).expect("config parses");
        config.validate().expect("config is valid")
    }

    #[test]
    fn migration_routes_can_be_revoked_without_withdrawing_the_lan() {
        let lan = IpNet::parse("192.168.30.0/24").unwrap();
        let legacy = IpNet::parse("10.230.0.0/24").unwrap();
        let mut settings = settings("10.144.0.1/24", true);
        settings.advertise_subnets = vec![lan];
        let mut net = Net::with(vec![settings]);
        let node = &mut net.nodes[0];
        assert_eq!(node.own_info().proxy_cidrs, vec![lan.to_string()]);
        node.set_migration_subnets(vec![legacy], net.now).unwrap();
        assert_eq!(
            node.own_info().proxy_cidrs,
            vec![lan.to_string(), legacy.to_string()]
        );
        let overlaps_lan = IpNet::parse("192.168.30.128/25").unwrap();
        assert!(node
            .set_migration_subnets(vec![overlaps_lan], net.now)
            .is_err());
        assert_eq!(
            node.own_info().proxy_cidrs,
            vec![lan.to_string(), legacy.to_string()]
        );
        node.set_migration_subnets(Vec::new(), net.now).unwrap();
        assert_eq!(node.own_info().proxy_cidrs, vec![lan.to_string()]);
    }

    #[test]
    fn migration_never_displaces_backbone_routes() {
        let lan = IpNet::parse("192.168.30.0/24").unwrap();
        let legacy = IpNet::parse("10.230.0.0/24").unwrap();
        let overlapping_summary = IpNet::parse("10.230.0.0/16").unwrap();
        let mut settings = settings("10.144.0.1/24", true);
        settings.advertise_subnets = vec![lan];
        let mut net = Net::with(vec![settings]);
        let node = &mut net.nodes[0];

        node.set_migration_subnets(vec![legacy], net.now).unwrap();
        assert_eq!(node.set_border(&[overlapping_summary], net.now), 0);
        assert!(node.set_migration_subnets(vec![legacy], net.now).is_err());
        assert_eq!(
            node.own_info().proxy_cidrs,
            vec![lan.to_string(), overlapping_summary.to_string()]
        );

        node.set_border(&[], net.now);
        assert_eq!(node.own_info().proxy_cidrs, vec![lan.to_string()]);
        node.set_migration_subnets(vec![legacy], net.now).unwrap();
        let full: Vec<IpNet> = (0..routes::MAX_SUBNETS_PER_PEER - 1)
            .map(|index| IpNet::parse(&format!("10.30.{index}.0/24")).unwrap())
            .collect();
        assert_eq!(node.set_border(&full, net.now), 0);
        let expected: Vec<String> = std::iter::once(&lan)
            .chain(&full)
            .map(IpNet::to_string)
            .collect();
        assert_eq!(node.own_info().proxy_cidrs, expected);
        assert!(node.set_migration_subnets(vec![legacy], net.now).is_err());
    }

    struct Net {
        nodes: Vec<Node>,
        /// (node index, conn) -> (node index, conn)
        wires: BTreeMap<(usize, ConnId), (usize, ConnId)>,
        delivered: Vec<(usize, Vec<u8>)>,
        to_backbone: Vec<(usize, Vec<u8>)>,
        now: Instant,
        /// A node that silently drops type-40 packets addressed to it, as
        /// an implementation without custom paths does.
        drops_type_40: Option<usize>,
        /// Direct connection attempts the nodes asked for: (node index,
        /// member, attempt, candidates).
        dials: Vec<(usize, u32, u64, Vec<direct::Target>)>,
        /// Hole punching packets the nodes asked for: (node index, port,
        /// destination).
        punches: Vec<(usize, u16, SocketAddr)>,
        /// NAT measurements the nodes asked for.
        probes: Vec<(usize, nat::Probe)>,
        /// Punch sockets the nodes asked to open: (node index, id).
        opens: Vec<(usize, u32)>,
        /// `SendPunchPacketCone` packets the nodes asked for: (node index,
        /// socket, destination, transaction ID, schedule).
        cones: Vec<(usize, Endpoint, SocketAddr, u32, direct::ConeSchedule)>,
        /// Syns of hole punching the nodes asked for: (node index, member,
        /// attempt, socket, destination).
        punch_dials: Vec<(usize, u32, u64, Endpoint, SocketAddr)>,
    }

    impl Net {
        fn new(addresses: &[&str], secure: bool) -> Self {
            Self::with(
                addresses
                    .iter()
                    .map(|address| settings(address, secure))
                    .collect(),
            )
        }

        fn with(settings: Vec<MeshSettings>) -> Self {
            let rng = SystemRandom::new();
            let now = Instant::now();
            let keys: Vec<KeyPair> = settings
                .iter()
                .map(|_| KeyPair::generate(&rng).unwrap())
                .collect();
            // A managed network lists every node of the test as ours.
            let native: Vec<[u8; LEN]> = keys.iter().map(KeyPair::public).collect();
            let nodes = settings
                .into_iter()
                .zip(keys)
                .enumerate()
                .map(|(i, (mut settings, key))| {
                    if settings.kind == NetworkKind::Managed {
                        settings.native_keys = Some(native.clone());
                    }
                    let mut identity = Identity::generate(&rng).unwrap();
                    identity.peer_id = 100 + i as u32;
                    Node::with_identity(settings, identity, key, &rng, now).unwrap()
                })
                .collect();
            Self {
                nodes,
                wires: BTreeMap::new(),
                delivered: Vec::new(),
                to_backbone: Vec::new(),
                now,
                drops_type_40: None,
                dials: Vec::new(),
                punches: Vec::new(),
                probes: Vec::new(),
                opens: Vec::new(),
                cones: Vec::new(),
                punch_dials: Vec::new(),
            }
        }

        fn link(&mut self, a: usize, b: usize) {
            let rng = SystemRandom::new();
            let conn = (self.wires.len() as u64 + 1) * 10;
            self.wires.insert((a, conn), (b, conn + 1));
            self.wires.insert((b, conn + 1), (a, conn));
            self.nodes[b].accept(conn + 1, self.now);
            self.nodes[a].connect(conn, None, &rng, self.now).unwrap();
        }

        /// Moves packets until nothing is left to do.
        fn settle(&mut self) {
            let rng = SystemRandom::new();
            for _ in 0..10_000 {
                let mut moved = false;
                for i in 0..self.nodes.len() {
                    while let Some(action) = self.nodes[i].poll_action() {
                        moved = true;
                        match action {
                            Action::Send { conn, packet } => {
                                if let Some(&(j, peer_conn)) = self.wires.get(&(i, conn)) {
                                    let dropped = self.drops_type_40 == Some(j)
                                        && NodeHeader::decode(&packet).is_some_and(|header| {
                                            header.packet_type == packet_type::WAYPOINT
                                                && header.to == self.nodes[j].local.id
                                        });
                                    if !dropped {
                                        self.nodes[j].receive(peer_conn, &packet, &rng, self.now);
                                    }
                                }
                            }
                            Action::Deliver(packet) => self.delivered.push((i, packet)),
                            Action::ToBackbone(packet) => self.to_backbone.push((i, packet)),
                            Action::DirectDial {
                                peer,
                                attempt,
                                targets,
                                ..
                            } => self.dials.push((i, peer, attempt, targets)),
                            Action::HolePunch { port, to } => self.punches.push((i, port, to)),
                            Action::StunProbe(probe) => self.probes.push((i, probe)),
                            Action::PunchOpen { id } => self.opens.push((i, id)),
                            Action::PunchCone {
                                endpoint,
                                to,
                                transaction_id,
                                schedule,
                            } => self.cones.push((i, endpoint, to, transaction_id, schedule)),
                            Action::PunchDial {
                                peer,
                                attempt,
                                endpoint,
                                remote,
                            } => self.punch_dials.push((i, peer, attempt, endpoint, remote)),
                            Action::Close { .. } | Action::DirectCancel { .. } => {}
                        }
                    }
                }
                if !moved {
                    return;
                }
            }
            panic!("the network did not settle");
        }

        fn tick(&mut self, by: Duration) {
            let rng = SystemRandom::new();
            self.now += by;
            for node in &mut self.nodes {
                node.tick(&rng, self.now, (0, 0));
            }
            self.settle();
        }
    }

    /// Cuts the wire between `a` and `b`, as a crash of one of them would.
    fn unlink(net: &mut Net, a: usize, b: usize) {
        let cut: Vec<((usize, ConnId), (usize, ConnId))> = net
            .wires
            .iter()
            .filter(|((i, _), (j, _))| (*i == a && *j == b) || (*i == b && *j == a))
            .map(|(&from, &to)| (from, to))
            .collect();
        for (from, _) in &cut {
            net.wires.remove(from);
            let now = net.now;
            net.nodes[from.0].disconnected(from.1, now);
        }
        net.settle();
    }

    const GROUP: &str = "10.127.1.0/24";

    /// A full node of a secure network with one host group whose gateway
    /// is `gw-a` and standby `gw-b`; `instance` is this device's ID.
    fn group_settings(address: &str, instance: Option<&str>, advertise: &[&str]) -> MeshSettings {
        let config = serde_json::json!({
            "config_version": 1,
            "network": {"name": "office", "secret": "s3cr3t"},
            "node": {"address": address, "role": "full"},
            "peers": [{"server": "peer.example", "port": 40000}],
            "subnets": {"advertise": advertise},
            "host_groups": [{"cidr": GROUP, "gateway": "gw-a", "backup_gateway": "gw-b"}],
        });
        let config: MeshConfig = serde_json::from_value(config).expect("config parses");
        let mut settings = config.validate().expect("config is valid");
        settings.instance_id = instance.map(str::to_owned);
        settings
    }

    fn group() -> IpNet {
        IpNet::parse(GROUP).unwrap()
    }

    fn in_group() -> IpAddr {
        "10.127.1.20".parse().unwrap()
    }

    fn advertised_by(net: &Net, observer: usize, peer: u32) -> Vec<String> {
        net.nodes[observer]
            .route_sync()
            .info(peer)
            .map(|info| info.proxy_cidrs.clone())
            .unwrap_or_default()
    }

    /// Node 0 is a plain member, node 1 the gateway, node 2 the standby
    /// gateway; both gateways connect to node 0 and to each other.
    fn gateway_pair() -> Net {
        let mut net = Net::with(vec![
            group_settings("10.144.0.1/24", Some("member"), &[GROUP]),
            group_settings("10.144.0.2/24", Some("gw-a"), &[]),
            group_settings("10.144.0.3/24", Some("gw-b"), &[]),
        ]);
        net.link(0, 1);
        net.link(0, 2);
        net.link(1, 2);
        net.settle();
        for _ in 0..6 {
            net.tick(Duration::from_secs(1));
        }
        net
    }

    #[test]
    fn the_gateway_advertises_the_group_range_and_others_do_not() {
        let net = gateway_pair();
        // Node 0 lists the range in subnets.advertise but is no gateway:
        // a group's range comes from its gateways only.
        assert!(net.nodes[0].advertising().is_empty());
        assert_eq!(net.nodes[1].advertising(), &[group()]);
        // The standby stays quiet while the gateway is reachable.
        assert!(net.nodes[2].advertising().is_empty());
        assert!(net.nodes[2].standing_in().is_empty());
        assert_eq!(advertised_by(&net, 0, 101), vec![GROUP.to_owned()]);
        assert!(advertised_by(&net, 0, 102).is_empty());
        assert_eq!(
            net.nodes[0].route_table().lookup(in_group()),
            Ok(PeerId(101))
        );
        // Both gateways carry the range: packets from it are taken.
        assert!(net.nodes[1].settings().carried_subnets().contains(&group()));
        assert!(net.nodes[2].settings().carried_subnets().contains(&group()));
        assert!(net.nodes[0].settings().carried_subnets().is_empty());
    }

    #[test]
    fn a_gateway_that_stops_withdraws_and_the_standby_takes_over_in_time() {
        let mut net = gateway_pair();
        let version = net.nodes[1].route_sync().own().version;
        let now = net.now;
        assert!(net.nodes[1].withdraw(now, (0, 0)));
        assert!(net.nodes[1].is_withdrawn());
        assert!(net.nodes[1].advertising().is_empty());
        assert!(net.nodes[1].route_sync().own().version > version);
        // Pushed at once, without waiting for a tick.
        net.settle();
        assert!(advertised_by(&net, 0, 101).is_empty());
        assert!(net.nodes[0].route_table().lookup(in_group()).is_err());
        // The standby advertises the range before the gateway closes its
        // connections (WITHDRAW_WAIT later).
        let mut waited = Duration::ZERO;
        while net.nodes[0].route_table().lookup(in_group()) != Ok(PeerId(102)) {
            assert!(
                waited < WITHDRAW_WAIT,
                "the standby did not take over in time"
            );
            net.tick(Duration::from_secs(1));
            waited += Duration::from_secs(1);
        }
        assert_eq!(net.nodes[2].standing_in(), &[group()]);
        assert_eq!(advertised_by(&net, 0, 102), vec![GROUP.to_owned()]);
        // Ticks keep the withdrawn gateway quiet.
        net.tick(Duration::from_secs(1));
        assert!(net.nodes[1].advertising().is_empty());
        // Withdrawing again has nothing left to wait for.
        let now = net.now;
        assert!(!net.nodes[1].withdraw(now, (0, 0)));
    }

    #[test]
    fn the_standby_steps_back_when_the_gateway_returns() {
        let mut net = gateway_pair();
        let now = net.now;
        net.nodes[1].withdraw(now, (0, 0));
        net.settle();
        net.tick(Duration::from_secs(1));
        net.tick(Duration::from_secs(1));
        assert_eq!(net.nodes[2].standing_in(), &[group()]);
        // The gateway advertises again (as after a restart).
        net.nodes[1].withdrawn = false;
        net.tick(Duration::from_secs(1));
        net.tick(Duration::from_secs(1));
        assert!(net.nodes[2].standing_in().is_empty());
        assert!(advertised_by(&net, 0, 102).is_empty());
        assert_eq!(
            net.nodes[0].route_table().lookup(in_group()),
            Ok(PeerId(101))
        );
    }

    #[test]
    fn the_standby_takes_over_when_the_gateway_fails() {
        let mut net = gateway_pair();
        unlink(&mut net, 0, 1);
        unlink(&mut net, 1, 2);
        for _ in 0..5 {
            net.tick(Duration::from_secs(1));
        }
        assert_eq!(net.nodes[2].standing_in(), &[group()]);
        assert_eq!(
            net.nodes[0].route_table().lookup(in_group()),
            Ok(PeerId(102))
        );
        // Both gone: the range is unreachable.
        unlink(&mut net, 0, 2);
        net.tick(Duration::from_secs(1));
        assert!(net.nodes[0].route_table().lookup(in_group()).is_err());
    }

    #[test]
    fn a_standby_that_just_started_waits_before_advertising() {
        let mut net = Net::with(vec![
            group_settings("10.144.0.1/24", Some("member"), &[]),
            group_settings("10.144.0.3/24", Some("gw-b"), &[]),
        ]);
        net.link(0, 1);
        net.settle();
        net.tick(Duration::from_secs(1));
        net.tick(Duration::from_secs(1));
        assert!(net.nodes[1].standing_in().is_empty());
        net.tick(Duration::from_secs(1));
        net.tick(Duration::from_secs(1));
        assert_eq!(net.nodes[1].standing_in(), &[group()]);
        // Nothing to stand in for without the group.
        let now = net.now;
        net.nodes[1].set_host_groups(Vec::new(), Vec::new(), now);
        assert!(net.nodes[1].standing_in().is_empty());
        assert!(net.nodes[1].advertising().is_empty());
        assert!(!net.nodes[1].settings().carried_subnets().contains(&group()));
    }

    #[test]
    fn host_groups_change_while_running() {
        let mut net = gateway_pair();
        // The group moves away (its gateway changed region): node 1 stops
        // advertising the range at once.
        let now = net.now;
        net.nodes[1].set_host_groups(Vec::new(), Vec::new(), now);
        assert!(net.nodes[1].advertising().is_empty());
        net.tick(Duration::from_secs(1));
        assert!(advertised_by(&net, 0, 101).is_empty());
        // And comes back.
        let now = net.now;
        let groups = net.nodes[0].settings().host_groups.clone();
        net.nodes[1].set_host_groups(groups, Vec::new(), now);
        assert_eq!(net.nodes[1].advertising(), &[group()]);
        net.tick(Duration::from_secs(1));
        assert_eq!(advertised_by(&net, 0, 101), vec![GROUP.to_owned()]);
    }

    #[test]
    fn an_access_node_named_as_gateway_advertises_nothing() {
        let mut settings = group_settings("10.144.0.2/24", Some("gw-a"), &[]);
        settings.role = Role::Access;
        assert!(settings.gateway_groups().is_empty());
        assert!(settings.carried_subnets().is_empty());
        assert!(advertising(&settings, &[], false).is_empty());
        let mut unnamed = group_settings("10.144.0.2/24", None, &[]);
        assert!(advertising(&unnamed, &[], false).is_empty());
        unnamed.instance_id = Some("gw-a".into());
        assert_eq!(advertising(&unnamed, &[], false), vec![group()]);
        assert!(advertising(&unnamed, &[], true).is_empty());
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

    fn three_in_a_row(secure: bool) -> Net {
        let mut net = Net::new(&["10.144.0.1/24", "10.144.0.2/24", "10.144.0.3/24"], secure);
        net.link(0, 1);
        net.link(1, 2);
        net.settle();
        for _ in 0..6 {
            net.tick(Duration::from_secs(1));
        }
        net
    }

    /// A square: 0–1–2 and 0–3–2. Node 0 reaches node 2 through node 1 by
    /// default (the smaller first hop).
    fn square(secure: bool) -> Net {
        let mut net = Net::new(
            &[
                "10.144.0.1/24",
                "10.144.0.2/24",
                "10.144.0.3/24",
                "10.144.0.4/24",
            ],
            secure,
        );
        net.link(0, 1);
        net.link(1, 2);
        net.link(0, 3);
        net.link(3, 2);
        net.settle();
        for _ in 0..6 {
            net.tick(Duration::from_secs(1));
        }
        net
    }

    /// Node 0's path to node 2 through node 3.
    fn path_through_node_3(net: &mut Net) {
        let rng = SystemRandom::new();
        let path = CustomPath {
            target: crate::config::PathTarget::Peer(IpAddr::from([10, 144, 0, 3])),
            via: vec![IpAddr::from([10, 144, 0, 4])],
        };
        net.nodes[0].set_paths(vec![path], &rng, net.now);
        net.settle();
    }

    /// Ticks until node 0's first path leaves `pending`: a few seconds.
    fn warm_up(net: &mut Net) {
        for _ in 0..5 {
            net.tick(Duration::from_secs(1));
            if net.nodes[0].path_status(net.now)[0].state != "pending" {
                return;
            }
        }
    }

    /// A TCP SYN (or SYN-ACK) with one MSS option and a correct checksum.
    fn tcp_syn(source: [u8; 4], destination: [u8; 4], mss: u16, flags: u8) -> Vec<u8> {
        let mut ip = vec![0x45, 0, 0, 44, 0, 1, 0x40, 0, 64, 6, 0, 0];
        ip.extend_from_slice(&source);
        ip.extend_from_slice(&destination);
        let mut tcp = vec![
            0x30, 0x39, 0x00, 0x50, 0, 0, 0, 1, 0, 0, 0, 0, 0x60, flags, 0xff, 0xff, 0, 0, 0, 0, 2,
            4,
        ];
        tcp.extend_from_slice(&mss.to_be_bytes());
        let mut sum = 0u32;
        let mut words = source.to_vec();
        words.extend_from_slice(&destination);
        words.extend_from_slice(&[0, 6]);
        words.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
        words.extend_from_slice(&tcp);
        for pair in words.chunks(2) {
            sum += u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        tcp[16..18].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        ip.extend_from_slice(&tcp);
        ip
    }

    fn mss_of(ip: &[u8]) -> u16 {
        u16::from_be_bytes([ip[42], ip[43]])
    }

    fn custom_path_carries_data(secure: bool) {
        let mut net = square(secure);
        assert_eq!(net.nodes[0].paths()[&102].next_hop, 101);
        path_through_node_3(&mut net);
        // Asked at once; warm-up needs one probe answered in full.
        assert_eq!(net.nodes[0].path_status(net.now)[0].state, "pending");
        assert_eq!(
            net.nodes[0].paths.capability(103),
            crate::waypoint::Capability::Supported
        );
        // The waypoint asks about node 0 when the first probe arrives, so
        // the second or third probe completes warm-up.
        warm_up(&mut net);
        let status = net.nodes[0].path_status(net.now);
        assert_eq!(status[0].state, "active");
        assert_eq!(status[0].id, "peer:10.144.0.3");
        assert_eq!(status[0].reason, None);
        // The status shows the route through the waypoint.
        assert_eq!(net.nodes[0].custom_route(102), Some(vec![103, 102]));
        assert_eq!(net.nodes[0].custom_route(101), None);
        assert_eq!(
            net.nodes[0].custom_routes().get(&102),
            Some(&vec![103, 102])
        );
        assert_eq!(net.nodes[0].custom_routes().len(), 1);

        // The first packet may set up the end-to-end session first.
        let warm = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
        send(&mut net, 0, &warm);
        net.delivered.clear();
        let through_1 = net.nodes[1].counters().relayed;
        let through_3 = net.nodes[3].counters().relayed;
        let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
        send(&mut net, 0, &packet);
        assert_eq!(net.delivered, vec![(2, packet)]);
        assert_eq!(net.nodes[1].counters().relayed, through_1);
        assert_eq!(net.nodes[3].counters().relayed, through_3 + 1);

        // A SYN out lowers its MSS for one encapsulation; a SYN-ACK back
        // from the destination is lowered on the way in.
        net.delivered.clear();
        let syn = tcp_syn([10, 144, 0, 1], [10, 144, 0, 3], 1460, 0x02);
        send(&mut net, 0, &syn);
        assert_eq!(net.delivered.len(), 1);
        assert_eq!(mss_of(&net.delivered[0].1), waypoint::max_mss(0, false));
        net.delivered.clear();
        let syn_ack = tcp_syn([10, 144, 0, 3], [10, 144, 0, 1], 1460, 0x12);
        send(&mut net, 2, &syn_ack);
        assert_eq!(net.delivered.len(), 1);
        assert_eq!(net.delivered[0].0, 0);
        assert_eq!(mss_of(&net.delivered[0].1), waypoint::max_mss(0, false));
        // Untouched without a path.
        net.delivered.clear();
        let other = tcp_syn([10, 144, 0, 1], [10, 144, 0, 2], 1460, 0x02);
        send(&mut net, 0, &other);
        assert_eq!(mss_of(&net.delivered[0].1), 1460);
    }

    #[test]
    fn a_custom_path_carries_data_through_its_waypoint() {
        custom_path_carries_data(false);
    }

    #[test]
    fn a_custom_path_carries_data_in_the_secure_mode() {
        custom_path_carries_data(true);
    }

    /// A node with no paths of its own and `waypoint_relay` off: the
    /// default until custom paths are released (spec §17.2.4).
    fn square_with_node_3_off(secure: bool) -> Net {
        let addresses = [
            "10.144.0.1/24",
            "10.144.0.2/24",
            "10.144.0.3/24",
            "10.144.0.4/24",
        ];
        let mut all: Vec<MeshSettings> = addresses
            .iter()
            .map(|address| settings(address, secure))
            .collect();
        all[3].waypoint_relay = false;
        let mut net = Net::with(all);
        net.link(0, 1);
        net.link(1, 2);
        net.link(0, 3);
        net.link(3, 2);
        net.settle();
        for _ in 0..6 {
            net.tick(Duration::from_secs(1));
        }
        net
    }

    fn paths_off_by_default(secure: bool) {
        let mut net = square_with_node_3_off(secure);
        path_through_node_3(&mut net);
        // Node 3 answers like an implementation without the service.
        net.tick(Duration::from_secs(1));
        assert_eq!(
            net.nodes[0].paths.capability(103),
            crate::waypoint::Capability::Unsupported
        );
        for _ in 0..12 {
            net.tick(Duration::from_secs(1));
        }
        // Never encapsulated: at most the first-hop policy (spec §17.2.3),
        // whose expected route still starts at node 3.
        assert_eq!(net.nodes[0].path_status(net.now)[0].state, "first_hop_only");
        assert_eq!(net.nodes[0].custom_route(102), Some(vec![103, 102]));

        // A type-40 packet for node 3 is dropped and counted, not relayed.
        let dropped = net.nodes[3].path_counters().dropped;
        let relayed = net.nodes[3].counters().relayed;
        let transit = waypoint::encode_transit(
            100,
            102,
            &[],
            waypoint::Body::Data(&ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3])),
        );
        let now = net.now;
        assert!(net.nodes[0].originate(103, packet_type::WAYPOINT, &transit, now));
        net.delivered.clear();
        net.settle();
        assert_eq!(net.nodes[3].path_counters().dropped, dropped + 1);
        assert_eq!(net.nodes[3].counters().relayed, relayed);
        assert!(net.delivered.is_empty());
        // Dropped before it is read: a waypoint would have asked about the
        // packet's origin (spec §17.2.5 rule 6) and learnt its answer.
        net.tick(Duration::from_secs(1));
        net.tick(Duration::from_secs(1));
        assert_eq!(
            net.nodes[3].paths.capability(100),
            crate::waypoint::Capability::Pending
        );
        assert_eq!(net.nodes[3].path_counters().dropped_queries, 0);
    }

    #[test]
    fn a_node_without_paths_or_waypoint_relay_refuses_the_extension() {
        paths_off_by_default(false);
    }

    #[test]
    fn a_secure_node_without_paths_or_waypoint_relay_refuses_the_extension() {
        paths_off_by_default(true);
    }

    #[test]
    fn a_waypoint_that_drops_type_40_is_found_by_probes() {
        let mut net = square(false);
        path_through_node_3(&mut net);
        warm_up(&mut net);
        assert_eq!(net.nodes[0].path_status(net.now)[0].state, "active");
        // Node 3 keeps answering that it relays but drops type 40 without
        // a word: only probes can tell (spec §17.2.6).
        net.drops_type_40 = Some(3);
        let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
        let mut fell_back = None;
        let mut states = Vec::new();
        for second in 0..60 {
            send(&mut net, 0, &packet);
            net.tick(Duration::from_secs(1));
            let state = net.nodes[0].path_status(net.now)[0].state;
            states.push(state);
            if state == "fallback" {
                fell_back = Some(second);
                break;
            }
        }
        // Three probes of ten seconds each, plus their 3 s wait.
        assert!(
            fell_back.is_some_and(|second| second >= 20),
            "fell back at {fell_back:?}; states {states:?}; status {:?}; counters {:?}",
            net.nodes[0].path_status(net.now),
            net.nodes[0].path_counters(),
        );
        let status = net.nodes[0].path_status(net.now);
        assert_eq!(status[0].reason, Some(crate::waypoint::Reason::NoEcho));
        assert_eq!(net.nodes[0].custom_route(102), None);
        assert_eq!(status[0].unreachable, Some(IpAddr::from([10, 144, 0, 4])));
        // Traffic takes the default route again.
        net.delivered.clear();
        let through_1 = net.nodes[1].counters().relayed;
        send(&mut net, 0, &packet);
        assert_eq!(net.delivered, vec![(2, packet)]);
        assert_eq!(net.nodes[1].counters().relayed, through_1 + 1);
    }

    #[test]
    fn every_node_answers_the_capability_query() {
        let mut net = square(false);
        // An access node answers that it does not relay.
        net.nodes[3].settings.role = Role::Access;
        path_through_node_3(&mut net);
        assert_eq!(
            net.nodes[0].paths.capability(103),
            crate::waypoint::Capability::NotRelay
        );
        let status = net.nodes[0].path_status(net.now);
        // A neighbour that does not relay cannot even keep the first hop.
        assert_eq!(status[0].state, "fallback");
        assert_eq!(status[0].reason, Some(crate::waypoint::Reason::NotRelay));
        assert_eq!(status[0].unreachable, Some(IpAddr::from([10, 144, 0, 4])));
    }

    /// First-hop policy (b) end to end (review of #376, L4): node 3
    /// relays but does not encapsulate, so node 0's packets for node 2 are
    /// plain Data forced onto the connection with node 3, which routes them
    /// on by itself (spec §17.2.3).
    fn first_hop_policy_end_to_end(secure: bool) {
        let mut net = square_with_node_3_off(secure);
        assert_eq!(net.nodes[0].paths()[&102].next_hop, 101);
        path_through_node_3(&mut net);
        for _ in 0..3 {
            net.tick(Duration::from_secs(1));
        }
        let status = net.nodes[0].path_status(net.now);
        assert_eq!(status[0].state, "first_hop_only");
        // Node 3 does not encapsulate: the status names it (spec §17.2.7).
        assert_eq!(status[0].reason, Some(crate::waypoint::Reason::Unsupported));
        assert_eq!(status[0].unreachable, Some(IpAddr::from([10, 144, 0, 4])));

        let warm = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
        send(&mut net, 0, &warm);
        net.delivered.clear();
        let through_1 = net.nodes[1].counters().relayed;
        let through_3 = net.nodes[3].counters().relayed;
        let dropped = net.nodes[3].path_counters().dropped;
        let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
        send(&mut net, 0, &packet);
        assert_eq!(net.delivered, vec![(2, packet)]);
        assert_eq!(net.nodes[1].counters().relayed, through_1);
        assert_eq!(net.nodes[3].counters().relayed, through_3 + 1);
        // No type 40 was sent to the node that does not take it.
        assert_eq!(net.nodes[3].path_counters().dropped, dropped);
    }

    /// Review of the R8 audit, M-1: a direct neighbour with `relay: false`
    /// and no paths of its own answers the capability query with Error 3
    /// (recorded as "unsupported"), yet drops what it would pass on. It
    /// must not be the first hop: the path falls back, names it, and the
    /// traffic keeps the default route (spec §17.2.3 (b), R9).
    fn a_non_relaying_neighbour_is_no_first_hop(secure: bool) {
        let addresses = [
            "10.144.0.1/24",
            "10.144.0.2/24",
            "10.144.0.3/24",
            "10.144.0.4/24",
        ];
        let mut all: Vec<MeshSettings> = addresses
            .iter()
            .map(|address| settings(address, secure))
            .collect();
        all[3].relay = false;
        all[3].waypoint_relay = false;
        let mut net = Net::with(all);
        net.link(0, 1);
        net.link(1, 2);
        net.link(0, 3);
        net.link(3, 2);
        net.settle();
        for _ in 0..6 {
            net.tick(Duration::from_secs(1));
        }
        path_through_node_3(&mut net);
        for _ in 0..3 {
            net.tick(Duration::from_secs(1));
        }
        // It answered like an implementation without the service.
        assert_eq!(
            net.nodes[0].paths.capability(103),
            crate::waypoint::Capability::Unsupported
        );
        let status = net.nodes[0].path_status(net.now);
        assert_eq!(status[0].state, "fallback");
        assert_eq!(status[0].reason, Some(crate::waypoint::Reason::NotRelay));
        assert_eq!(status[0].unreachable, Some(IpAddr::from([10, 144, 0, 4])));
        assert_eq!(net.nodes[0].custom_route(102), None);

        // The traffic reaches node 2 by the default route, not through
        // node 3.
        let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
        send(&mut net, 0, &packet);
        net.delivered.clear();
        let through_1 = net.nodes[1].counters().relayed;
        let unroutable = net.nodes[3].counters().unroutable;
        send(&mut net, 0, &packet);
        assert_eq!(net.delivered, vec![(2, packet)]);
        assert_eq!(net.nodes[1].counters().relayed, through_1 + 1);
        assert_eq!(net.nodes[3].counters().unroutable, unroutable);
    }

    #[test]
    fn a_non_relaying_neighbour_is_no_first_hop_in_the_default_mode() {
        a_non_relaying_neighbour_is_no_first_hop(false);
    }

    #[test]
    fn a_non_relaying_neighbour_is_no_first_hop_in_the_secure_mode() {
        a_non_relaying_neighbour_is_no_first_hop(true);
    }

    #[test]
    fn the_first_hop_policy_carries_data_through_a_relaying_neighbour() {
        first_hop_policy_end_to_end(false);
    }

    #[test]
    fn the_first_hop_policy_carries_data_in_the_secure_mode() {
        first_hop_policy_end_to_end(true);
    }

    /// A path error end to end (review of #376, L4): the last waypoint
    /// reports the destination unreachable while node 0 still reaches it,
    /// so node 0 falls back for 30 seconds and names the destination (spec
    /// §17.2.5 rules 6 and 7, §17.2.7). The same error from a node that is
    /// not on the path is refused.
    fn path_error_end_to_end(secure: bool) {
        let mut net = square(secure);
        path_through_node_3(&mut net);
        warm_up(&mut net);
        assert_eq!(net.nodes[0].path_status(net.now)[0].state, "active");
        let error = waypoint::encode_error(&waypoint::PathError {
            code: waypoint::ErrorCode::DestinationUnreachable,
            origin: 100,
            destination: 102,
            failed: 102,
        });

        let refused = net.nodes[0].path_counters().refused_errors;
        let now = net.now;
        assert!(net.nodes[1].originate(100, packet_type::WAYPOINT, &error, now));
        net.settle();
        assert_eq!(net.nodes[0].path_counters().refused_errors, refused + 1);
        assert_eq!(net.nodes[0].path_status(net.now)[0].state, "active");

        assert!(net.nodes[3].originate(100, packet_type::WAYPOINT, &error, now));
        net.settle();
        let status = net.nodes[0].path_status(net.now);
        assert_eq!(status[0].state, "fallback");
        assert_eq!(status[0].reason, Some(crate::waypoint::Reason::Unreachable));
        assert_eq!(status[0].unreachable, Some(IpAddr::from([10, 144, 0, 3])));
        // Default routing meanwhile: through node 1.
        let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
        net.delivered.clear();
        let through_1 = net.nodes[1].counters().relayed;
        send(&mut net, 0, &packet);
        assert_eq!(net.delivered, vec![(2, packet)]);
        assert_eq!(net.nodes[1].counters().relayed, through_1 + 1);
        for second in 1..30 {
            net.tick(Duration::from_secs(1));
            assert_eq!(
                net.nodes[0].path_status(net.now)[0].state,
                "fallback",
                "second {second}"
            );
        }
        // The hold is the wait: back once it ends.
        net.tick(Duration::from_secs(1));
        assert_eq!(net.nodes[0].path_status(net.now)[0].state, "active");
    }

    #[test]
    fn a_path_error_from_the_last_waypoint_holds_the_path_back() {
        path_error_end_to_end(false);
    }

    #[test]
    fn a_path_error_holds_the_path_back_in_the_secure_mode() {
        path_error_end_to_end(true);
    }

    /// In a managed network a peer off the native key list never gets a
    /// connection (no neighbour, `last_not_native` set). The effective
    /// check here is that: the packet injected afterwards is unencrypted
    /// and would be dropped anyway, and it arrives on a connection that
    /// was never authenticated, so it is not processed (review of #376,
    /// L4; spec §8.3.1, §17.2.5).
    #[test]
    fn type_40_from_a_peer_off_the_native_key_list_is_not_read() {
        let mut net = Net::new(&["10.144.0.1/24", "10.144.0.2/24"], true);
        unlist(&mut net, 0, 1);
        net.link(1, 0);
        net.settle();
        assert!(net.nodes[0].neighbours().is_empty());
        assert_eq!(net.nodes[0].last_not_native(), Some(101));
        let (&(_, conn), _) = net
            .wires
            .iter()
            .find(|((i, _), _)| *i == 0)
            .expect("node 0's end of the wire");
        let counters = net.nodes[0].path_counters();
        let transit = waypoint::encode_transit(
            101,
            100,
            &[],
            waypoint::Body::Data(&ipv4_packet([10, 144, 0, 2], [10, 144, 0, 1])),
        );
        let mut packet = NodeHeader::new(101, 100, packet_type::WAYPOINT, transit.len() as u32)
            .encode()
            .to_vec();
        packet.extend_from_slice(&transit);
        let rng = SystemRandom::new();
        net.delivered.clear();
        net.nodes[0].receive(conn, &packet, &rng, net.now);
        net.settle();
        assert!(net.delivered.is_empty());
        assert_eq!(net.nodes[0].path_counters(), counters);
        assert!(net.nodes[0].neighbours().is_empty());
        assert_eq!(
            net.nodes[0].paths.capability(101),
            crate::waypoint::Capability::Pending
        );
    }

    /// The only connection of `node` in the test network.
    fn only_conn(net: &Net, node: usize) -> ConnId {
        let mut ends = net.wires.keys().filter(|(i, _)| *i == node);
        let &(_, conn) = ends.next().expect("the node has a connection");
        assert!(ends.next().is_none(), "one connection only");
        conn
    }

    fn refused_by(kind: Refusal, remote: &str) -> Option<RefusalInfo> {
        Some(RefusalInfo {
            kind,
            remote: Some(remote.parse().unwrap()),
        })
    }

    /// Node 1 dials node 0; the addresses are the underlay ones.
    fn dial_with_addresses(net: &mut Net) -> (ConnId, ConnId) {
        net.link(1, 0);
        let dialer = only_conn(net, 1);
        let server = only_conn(net, 0);
        net.nodes[1].set_remote(dialer, "192.0.2.10:40000".parse().unwrap());
        net.nodes[0].set_remote(server, "192.0.2.11:51000".parse().unwrap());
        (dialer, server)
    }

    #[test]
    fn a_mode_mismatch_is_named_by_the_server_and_only_seen_by_the_client() {
        // Default dials secure, then secure dials default (spec §5.2).
        for (server_secure, dialer_secure) in [(true, false), (false, true)] {
            let mut net = Net::with(vec![
                settings("10.144.0.1/24", server_secure),
                settings("10.144.0.2/24", dialer_secure),
            ]);
            let (dialer, _) = dial_with_addresses(&mut net);
            net.settle();
            assert_eq!(
                net.nodes[0].last_refusal(),
                refused_by(Refusal::SecurityMismatch, "192.0.2.11:51000")
            );
            assert_eq!(net.nodes[0].refusal_count(), 1);
            assert!(net.nodes[0].neighbours().is_empty());
            // The server closed without an answer: the client has nothing
            // to go on until its connection ends.
            assert_eq!(net.nodes[1].last_refusal(), None);
            let now = net.now;
            net.nodes[1].peer_closed(dialer, now);
            assert_eq!(
                net.nodes[1].last_refusal(),
                refused_by(Refusal::HandshakeRefused, "192.0.2.10:40000")
            );
            // Held for ten minutes, then gone.
            net.tick(REFUSAL_HOLD - Duration::from_secs(1));
            assert!(net.nodes[0].last_refusal().is_some());
            net.tick(Duration::from_secs(2));
            assert_eq!(net.nodes[0].last_refusal(), None);
        }
    }

    #[test]
    fn a_wrong_secret_is_named_by_the_server_and_by_the_client_once_it_is_closed() {
        let mut net = Net::with(vec![
            settings("10.144.0.1/24", false),
            settings_with_secret("10.144.0.2/24", false, "another"),
        ]);
        let (dialer, _) = dial_with_addresses(&mut net);
        net.settle();
        assert_eq!(
            net.nodes[0].last_refusal(),
            refused_by(Refusal::SecretMismatch, "192.0.2.11:51000")
        );
        // The answer carries zeros, which a credential node gives too
        // (spec §6.4): the client is up and cannot tell yet.
        assert_eq!(net.nodes[1].neighbours(), vec![100]);
        assert_eq!(net.nodes[1].last_refusal(), None);
        let now = net.now;
        net.nodes[1].peer_closed(dialer, now);
        assert_eq!(
            net.nodes[1].last_refusal(),
            refused_by(Refusal::SecretMismatch, "192.0.2.10:40000")
        );
        assert!(net.nodes[1].neighbours().is_empty());
    }

    #[test]
    fn an_all_zero_answer_that_is_followed_by_traffic_is_no_refusal() {
        let mut net = Net::with(vec![
            settings("10.144.0.1/24", false),
            settings_with_secret("10.144.0.2/24", false, "another"),
        ]);
        let (dialer, _) = dial_with_addresses(&mut net);
        net.settle();
        // The peer talks: it is a node that merely holds no secret.
        let ping = link::packet(100, 101, packet_type::PING, &1u32.to_le_bytes());
        let rng = SystemRandom::new();
        let now = net.now;
        net.nodes[1].receive(dialer, &ping, &rng, now);
        let count = net.nodes[1].refusal_count();
        net.nodes[1].peer_closed(dialer, now);
        assert_eq!(net.nodes[1].last_refusal(), None);
        assert_eq!(net.nodes[1].refusal_count(), count);
    }

    #[test]
    fn a_peer_that_works_ends_an_earlier_refusal() {
        let mut net = Net::with(vec![
            settings("10.144.0.1/24", false),
            settings_with_secret("10.144.0.2/24", false, "another"),
            settings("10.144.0.3/24", false),
        ]);
        dial_with_addresses(&mut net);
        net.settle();
        assert!(net.nodes[0].last_refusal().is_some());
        net.link(2, 0);
        net.settle();
        assert_eq!(net.nodes[0].neighbours(), vec![102]);
        assert_eq!(net.nodes[0].last_refusal(), None);
    }

    #[test]
    fn a_handshake_nobody_answers_is_a_refusal_for_the_client_only() {
        let mut net = Net::with(vec![
            settings("10.144.0.1/24", true),
            settings("10.144.0.2/24", true),
        ]);
        dial_with_addresses(&mut net);
        // Nothing is delivered: the first packet is lost.
        let rng = SystemRandom::new();
        let later = net.now + Duration::from_secs(6);
        net.nodes[1].tick(&rng, later, (0, 0));
        net.nodes[0].tick(&rng, later, (0, 0));
        assert_eq!(
            net.nodes[1].last_refusal(),
            refused_by(Refusal::HandshakeRefused, "192.0.2.10:40000")
        );
        // A connection that never sent anything is no refusal.
        assert_eq!(net.nodes[0].last_refusal(), None);
    }

    #[test]
    fn a_server_whose_client_leaves_after_msg2_records_a_refused_handshake() {
        let mut net = Net::with(vec![
            settings("10.144.0.1/24", true),
            settings("10.144.0.2/24", true),
        ]);
        let (_, server) = dial_with_addresses(&mut net);
        // Only the first packet reaches the server; its answer is lost and
        // the client goes away.
        let first = match net.nodes[1].poll_action() {
            Some(Action::Send { packet, .. }) => packet,
            other => panic!("the first packet was expected, got {other:?}"),
        };
        let rng = SystemRandom::new();
        let now = net.now;
        net.nodes[0].receive(server, &first, &rng, now);
        assert_eq!(net.nodes[0].last_refusal(), None);
        net.nodes[0].peer_closed(server, now);
        assert_eq!(
            net.nodes[0].last_refusal(),
            refused_by(Refusal::HandshakeRefused, "192.0.2.11:51000")
        );
    }

    #[test]
    fn plain_data_is_refused_with_the_peer_named_and_the_record_expires() {
        let mut net = Net::with(vec![
            settings("10.144.0.1/24", false),
            settings("10.144.0.2/24", false),
        ]);
        dial_with_addresses(&mut net);
        net.settle();
        assert_eq!(net.nodes[0].neighbours(), vec![101]);
        assert_eq!(net.nodes[0].last_refusal(), None);
        let server = only_conn(&net, 0);
        let plain = link::packet(
            101,
            100,
            packet_type::DATA,
            &ipv4_packet([10, 144, 0, 2], [10, 144, 0, 1]),
        );
        let rng = SystemRandom::new();
        let now = net.now;
        net.nodes[0].receive(server, &plain, &rng, now);
        assert_eq!(net.nodes[0].counters().unencrypted, 1);
        assert_eq!(
            net.nodes[0].last_refusal(),
            refused_by(Refusal::UnencryptedRefused, "192.0.2.11:51000")
        );
        // Unencrypted traffic is held for a minute after the last packet.
        net.tick(UNENCRYPTED_HOLD + Duration::from_secs(1));
        assert_eq!(net.nodes[0].last_refusal(), None);
    }

    #[test]
    fn a_border_node_carries_other_regions_both_ways() {
        let mut net = three_in_a_row(false);
        let version = net.nodes[2].sync.own().version;
        let left_out = net.nodes[2].set_border(&[IpNet::parse("10.20.0.0/16").unwrap()], net.now);
        assert_eq!(left_out, 0);
        assert!(net.nodes[2].sync.own().version > version);
        for _ in 0..6 {
            net.tick(Duration::from_secs(1));
        }
        // The members learn the summary and route it to the border node.
        assert_eq!(
            net.nodes[0]
                .route_table()
                .lookup("10.20.1.1".parse().unwrap()),
            Ok(PeerId(102))
        );
        let out = ipv4_packet([10, 144, 0, 1], [10, 20, 1, 1]);
        net.nodes[0].send_ip(&out, net.now).unwrap();
        net.settle();
        assert_eq!(net.to_backbone, vec![(2, out)]);
        assert!(net.delivered.is_empty());

        // The reply from the backbone reaches the member.
        let back = ipv4_packet([10, 20, 1, 1], [10, 144, 0, 1]);
        net.nodes[2].send_from_backbone(&back, net.now).unwrap();
        net.settle();
        assert_eq!(net.delivered, vec![(0, back)]);
        // Only sources the border node carries.
        let spoofed = ipv4_packet([10, 30, 1, 1], [10, 144, 0, 1]);
        assert_eq!(
            net.nodes[2].send_from_backbone(&spoofed, net.now),
            Err(Denied::ForeignSource)
        );

        // Withdrawn: the members forget the route.
        net.nodes[2].set_border(&[], net.now);
        for _ in 0..6 {
            net.tick(Duration::from_secs(1));
        }
        assert!(net.nodes[0]
            .route_table()
            .lookup("10.20.1.1".parse().unwrap())
            .is_err());
    }

    /// `mesh_set_policy`: the cached routes are dropped and the next lookup
    /// follows the new policy. Node 0 reaches node 2 through node 1 or
    /// node 3, two hops either way; the measured latencies favour node 3.
    #[test]
    fn set_route_policy_changes_the_routes_in_force() {
        let mut net = square(false);
        let now = net.now;
        let node = &mut net.nodes[0];
        assert_eq!(node.policy_metric(), Metric::Hops);
        assert_eq!(node.paths()[&102].next_hop, 101);
        // Fills the latency cache while no latency is known: still node 1.
        assert_eq!(node.compute_routes(Metric::Latency)[&102].next_hop, 101);
        let edge = |map: &mut GlobalPeerMap, a: u32, b: u32, ms: i32| {
            map.map.entry(a).or_default().insert(b, ms);
            map.map.entry(b).or_default().insert(a, ms);
        };
        let mut map = GlobalPeerMap::default();
        edge(&mut map, 100, 101, 50);
        edge(&mut map, 101, 102, 50);
        edge(&mut map, 100, 103, 5);
        edge(&mut map, 103, 102, 5);
        node.peer_map = map;
        // Same policy: nothing changes.
        node.set_route_policy(RoutePolicy::Hops, now);
        assert_eq!(node.paths()[&102].next_hop, 101);
        node.set_route_policy(RoutePolicy::Latency, now);
        assert_eq!(node.settings().route_policy, RoutePolicy::Latency);
        assert_eq!(node.policy_metric(), Metric::Latency);
        assert_eq!(node.paths()[&102].next_hop, 103);
        node.set_route_policy(RoutePolicy::Hops, now);
        assert_eq!(node.paths()[&102].next_hop, 101);
    }

    #[test]
    fn nodes_learn_the_network_and_relay_data() {
        let mut net = three_in_a_row(false);
        assert_eq!(net.nodes[0].neighbours(), vec![101]);
        let paths = net.nodes[0].paths();
        assert_eq!(paths[&102].next_hop, 101);
        assert_eq!(paths[&102].hops, 2);

        let relayed = net.nodes[1].counters().relayed;
        let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
        net.nodes[0].send_ip(&packet, net.now).unwrap();
        net.settle();
        assert_eq!(net.delivered, vec![(2, packet)]);
        assert_eq!(net.nodes[1].counters().relayed, relayed + 1);
    }

    /// Takes node `j`'s static key off node `i`'s native key list.
    fn unlist(net: &mut Net, i: usize, j: usize) {
        let removed = net.nodes[j].static_public();
        let node = &mut net.nodes[i];
        let keep: Vec<[u8; LEN]> = node
            .settings
            .native_keys
            .clone()
            .unwrap_or_default()
            .into_iter()
            .filter(|key| *key != removed)
            .collect();
        let now = net.now;
        node.set_native_keys(Some(keep), now);
    }

    #[test]
    fn a_member_dropped_from_the_list_while_running_is_disconnected() {
        let mut net = Net::new(&["10.144.0.1/24", "10.144.0.2/24"], true);
        net.link(0, 1);
        net.settle();
        assert_eq!(net.nodes[0].neighbours(), vec![101]);
        unlist(&mut net, 0, 1);
        net.settle();
        assert!(net.nodes[0].neighbours().is_empty());
        assert!(net.nodes[0].route_sync().info(101).is_none());
        let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 2]);
        assert!(net.nodes[0].send_ip(&packet, net.now).is_err());
    }

    #[test]
    fn a_managed_network_refuses_peers_off_the_native_key_list() {
        // As the client: the server is refused after msg2.
        let mut net = Net::new(&["10.144.0.1/24", "10.144.0.2/24"], true);
        unlist(&mut net, 0, 1);
        net.link(0, 1);
        net.settle();
        assert!(net.nodes[0].neighbours().is_empty());
        assert_eq!(net.nodes[0].last_not_native(), Some(101));
        assert!(!net.nodes[0].waits_for_native_keys());

        // As the server: the client is refused after msg3.
        let mut net = Net::new(&["10.144.0.1/24", "10.144.0.2/24"], true);
        unlist(&mut net, 0, 1);
        net.link(1, 0);
        net.settle();
        assert!(net.nodes[0].neighbours().is_empty());
        assert_eq!(net.nodes[0].last_not_native(), Some(101));

        // Listed, the same nodes connect.
        let mut net = Net::new(&["10.144.0.1/24", "10.144.0.2/24"], true);
        net.link(0, 1);
        net.settle();
        assert_eq!(net.nodes[0].neighbours(), vec![101]);
        assert_eq!(net.nodes[0].last_not_native(), None);
    }

    #[test]
    fn a_refusal_is_reported_until_a_handshake_a_new_list_or_ten_minutes() {
        let refused = || {
            let mut net = Net::new(&["10.144.0.1/24", "10.144.0.2/24"], true);
            let full = net.nodes[0].settings.native_keys.clone();
            unlist(&mut net, 0, 1);
            net.link(0, 1);
            net.settle();
            assert_eq!(net.nodes[0].last_not_native(), Some(101));
            (net, full)
        };

        // Still reported just before ten minutes, gone at ten.
        let (mut net, _) = refused();
        net.tick(NOT_NATIVE_HOLD - Duration::from_secs(1));
        assert_eq!(net.nodes[0].last_not_native(), Some(101));
        net.tick(Duration::from_secs(1));
        assert_eq!(net.nodes[0].last_not_native(), None);

        // A new list clears it.
        let (mut net, full) = refused();
        let now = net.now;
        net.nodes[0].set_native_keys(full, now);
        assert_eq!(net.nodes[0].last_not_native(), None);

        // So does a handshake with the refused peer.
        let mut net = Net::new(&["10.144.0.1/24", "10.144.0.2/24"], true);
        net.nodes[0].not_native = Some((101, net.now));
        net.link(0, 1);
        net.settle();
        assert_eq!(net.nodes[0].neighbours(), vec![101]);
        assert_eq!(net.nodes[0].last_not_native(), None);
    }

    #[test]
    fn a_relay_handshake_started_before_the_list_changed_is_dropped() {
        let mut net = three_in_a_row(true);
        let key = SessionKey {
            namespace: Namespace::Relay,
            network: net.nodes[0].local.network_name.clone(),
            peer_id: 102,
        };
        // The latency centre's calls may already have set up a relay
        // session with node 2; start from none, so that the packet waits
        // for a new handshake.
        net.nodes[0].sessions.invalidate(&key);
        net.nodes[0].relays.remove(&102);
        let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
        net.nodes[0].send_ip(&packet, net.now).unwrap();
        // msg1 goes out; the answer is not delivered yet.
        net.nodes[0].wake(&SystemRandom::new(), net.now);
        assert!(net.nodes[0]
            .relays
            .get(&102)
            .is_some_and(|relay| relay.initiator.is_some()));
        // Node 2 is dropped while its msg2 is on the way.
        unlist(&mut net, 0, 2);
        assert!(!net.nodes[0].relays.contains_key(&102));
        net.settle();
        assert!(net.nodes[0].sessions.get(&key).is_none());
        assert!(net.delivered.is_empty());
    }

    #[test]
    fn a_node_off_the_list_is_not_routed_to_or_relayed_to() {
        let mut net = three_in_a_row(true);
        assert!(net.nodes[0].paths().contains_key(&102));
        // Node 0 learns that node 2 is not ours: its information goes, and
        // no relay handshake starts towards it.
        unlist(&mut net, 0, 2);
        net.tick(Duration::from_secs(1));
        assert!(net.nodes[0].route_sync().info(102).is_none());
        let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
        assert!(net.nodes[0].send_ip(&packet, net.now).is_err());
    }

    #[test]
    fn a_managed_network_waits_without_its_own_key_on_the_list() {
        let mut net = Net::new(&["10.144.0.1/24"], true);
        assert!(!net.nodes[0].waits_for_native_keys());
        unlist(&mut net, 0, 0);
        assert!(net.nodes[0].waits_for_native_keys());
        let legacy = Net::new(&["10.144.0.1/24"], false);
        assert!(!legacy.nodes[0].waits_for_native_keys());
    }

    /// Node `i` receives, from its neighbour `from`, information under its
    /// own ID with another route ID and a newer version (spec §12.3 rule 1).
    fn forge_own_info(net: &mut Net, i: usize, from: u32) {
        let forged = RoutePeerInfo {
            peer_id: net.nodes[i].id(),
            route_id: 1,
            version: 50,
            ..RoutePeerInfo::default()
        };
        let request = SyncRouteRequest {
            my_peer_id: from,
            my_session_id: 1,
            peer_infos: vec![forged],
            ..SyncRouteRequest::default()
        };
        let now = net.now;
        net.nodes[i].sync.on_request(from, request, now);
    }

    #[test]
    fn an_announced_key_change_of_a_bound_node_is_refused_and_reported() {
        let mut net = Net::new(&["10.144.0.1/24", "10.144.0.2/24"], true);
        net.link(0, 1);
        net.settle();
        net.tick(Duration::from_secs(1));
        let bound = net.nodes[1].static_public();
        assert_eq!(net.nodes[0].expected_key(101), Some(bound));
        assert!(net.nodes[0].refused_key_changes().is_empty());
        // Node 1's information now announces another key.
        let mut changed = net.nodes[0].route_sync().info(101).unwrap().clone();
        changed.version += 1;
        changed.noise_pubkey = vec![9; LEN];
        let request = SyncRouteRequest {
            my_peer_id: 101,
            my_session_id: 1,
            peer_infos: vec![changed],
            ..SyncRouteRequest::default()
        };
        let now = net.now;
        // Even a listed key does not replace the binding.
        let mut listed = net.nodes[0].settings.native_keys.clone().unwrap();
        listed.push([9; LEN]);
        net.nodes[0].set_native_keys(Some(listed), now);
        net.nodes[0].sync.on_request(101, request, now);
        assert_eq!(
            net.nodes[0].route_sync().info(101).unwrap().noise_pubkey,
            vec![9; LEN]
        );
        assert_eq!(net.nodes[0].expected_key(101), Some(bound));
        assert_eq!(net.nodes[0].refused_key_changes(), vec![101]);
    }

    #[test]
    fn an_rpc_body_over_four_mebibytes_is_not_sent() {
        let mut net = Net::new(&["10.144.0.1/24", "10.144.0.2/24"], true);
        net.link(0, 1);
        net.settle();
        let now = net.now;
        let node = &mut net.nodes[0];
        while node.poll_action().is_some() {}
        let descriptor = node.descriptor(ROUTE_SERVICE, METHOD_SYNC_ROUTE_INFO);
        node.send_rpc(101, 1, &descriptor, true, &vec![0; MAX_RPC_BODY + 1], now);
        assert_eq!(node.counters().oversize_rpc, 1);
        assert!(node.poll_action().is_none());
    }

    #[test]
    fn a_taken_id_is_replaced_at_most_once_in_ten_minutes() {
        let mut net = three_in_a_row(false);
        let old = net.nodes[0].id();
        assert_eq!(net.nodes[0].route_sync().own().version, 1);
        forge_own_info(&mut net, 0, 101);
        net.tick(Duration::from_secs(1));
        let new = net.nodes[0].id();
        assert_ne!(new, old);
        assert_eq!(net.nodes[0].route_sync().own().peer_id, new);
        assert_eq!(net.nodes[0].route_sync().own().version, 1);
        assert_eq!(net.nodes[0].counters().id_renewals, 1);
        assert!(!net.nodes[0].duplicate_id());
        assert!(net.nodes[0].neighbours().is_empty());

        // The other side sees the close; the driver dials again.
        let now = net.now;
        net.nodes[1].disconnected(11, now);
        net.link(0, 1);
        net.settle();
        for _ in 0..6 {
            net.tick(Duration::from_secs(1));
        }
        assert_eq!(net.nodes[0].neighbours(), vec![101]);
        assert_eq!(net.nodes[2].paths()[&new].next_hop, 101);

        // Again within ten minutes: only a warning.
        forge_own_info(&mut net, 0, 101);
        net.tick(Duration::from_secs(1));
        assert_eq!(net.nodes[0].id(), new);
        assert!(net.nodes[0].duplicate_id());
        assert_eq!(net.nodes[0].counters().id_renewals, 1);

        // Later it changes again.
        net.now += ID_RENEW_INTERVAL;
        forge_own_info(&mut net, 0, 101);
        net.tick(Duration::from_secs(1));
        assert_ne!(net.nodes[0].id(), new);
        assert!(!net.nodes[0].duplicate_id());
        assert_eq!(net.nodes[0].counters().id_renewals, 2);
    }

    /// Nodes 0 and 2 already share a relay session once node 2 has
    /// reported to the latency centre, the smallest ID (node 0). Drops it
    /// on both ends so that a test sees a handshake from the start.
    fn without_relay_session(net: &mut Net) {
        let ids = [net.nodes[0].id(), net.nodes[2].id()];
        for (i, peer) in [(0, ids[1]), (2, ids[0])] {
            let node = &mut net.nodes[i];
            let key = SessionKey {
                namespace: Namespace::Relay,
                network: node.settings.network_name.clone(),
                peer_id: peer,
            };
            node.sessions.invalidate(&key);
        }
    }

    /// Sends `packet` from node `i` and lets any relay handshake run.
    fn send(net: &mut Net, i: usize, packet: &[u8]) {
        let rng = SystemRandom::new();
        net.nodes[i].send_ip(packet, net.now).unwrap();
        net.nodes[i].wake(&rng, net.now);
        net.settle();
    }

    #[test]
    fn secure_nodes_behind_a_relay_set_up_a_session_and_exchange_data() {
        let mut net = three_in_a_row(true);
        without_relay_session(&mut net);
        assert_eq!(net.nodes[0].neighbours(), vec![101]);
        assert_eq!(net.nodes[0].paths()[&102].next_hop, 101);

        let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
        send(&mut net, 0, &packet);
        assert_eq!(net.delivered, vec![(2, packet)]);
        assert_eq!(net.nodes[0].next_wake(), None);

        // The answering node's session became current with that packet.
        let reply = ipv4_packet([10, 144, 0, 3], [10, 144, 0, 1]);
        send(&mut net, 2, &reply);
        assert_eq!(net.delivered[1..], [(0, reply)]);
        assert_eq!(net.nodes[2].next_wake(), None);
        // The relay only carried packets.
        assert!(net.delivered.iter().all(|(i, _)| *i != 1));
    }

    /// Packets relayed through node 1 keep using the relay session after
    /// node 0 and node 2 connect directly (review of #376, M2): none fails
    /// under the direct session, so neither session is discarded.
    #[test]
    fn relayed_packets_survive_a_direct_connection_coming_up() {
        let mut net = three_in_a_row(true);
        let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
        send(&mut net, 0, &packet);
        assert_eq!(net.delivered, vec![(2, packet.clone())]);
        // Node 0 and node 2 connect directly; node 0 still has packets in
        // flight through node 1, sealed under the relay session.
        net.link(0, 2);
        net.settle();
        assert!(net.nodes[2].neighbours().contains(&100));
        let (_, to_2) = net
            .wires
            .iter()
            .find(|((i, _), (j, _))| *i == 1 && *j == 2)
            .map(|(_, to)| *to)
            .unwrap();
        let rng = SystemRandom::new();
        net.delivered.clear();
        let dropped = net.nodes[2].counters().dropped;
        for _ in 0..12 {
            let sealed = {
                let mut crypto = net.nodes[0].crypto();
                link::seal(
                    &mut crypto,
                    100,
                    102,
                    101,
                    packet_type::DATA,
                    &packet,
                    net.now,
                )
                .unwrap()
            };
            net.nodes[2].receive(to_2, &sealed, &rng, net.now);
            net.settle();
        }
        assert_eq!(net.nodes[2].counters().dropped, dropped);
        assert_eq!(net.delivered.len(), 12);
        // The direct session is intact too.
        net.delivered.clear();
        send(&mut net, 0, &packet);
        assert_eq!(net.delivered, vec![(2, packet)]);
        assert_eq!(net.nodes[2].counters().dropped, dropped);
    }

    /// The other direction of the case above (review of #376, I11): node 0
    /// drops its direct connection with node 2 and goes back through node
    /// 1 with the relay session, while node 2 still has node 0 as a direct
    /// neighbour. The arrival path's session opens the packets at once, so
    /// nothing fails and no session is discarded.
    #[test]
    fn relayed_packets_survive_a_direct_connection_going_down_on_one_side() {
        let mut net = three_in_a_row(true);
        let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
        send(&mut net, 0, &packet);
        net.link(0, 2);
        net.settle();
        net.tick(Duration::from_secs(1));
        assert!(net.nodes[0].neighbours().contains(&102));
        assert!(net.nodes[2].neighbours().contains(&100));
        net.delivered.clear();
        send(&mut net, 0, &packet);
        assert_eq!(net.delivered, vec![(2, packet.clone())]);

        // Only node 0 notices: its end of the direct wire goes away.
        let (&from, _) = net
            .wires
            .iter()
            .find(|((i, _), (j, _))| *i == 0 && *j == 2)
            .expect("the direct wire");
        net.wires.remove(&from);
        let now = net.now;
        net.nodes[0].disconnected(from.1, now);
        net.settle();
        net.tick(Duration::from_secs(1));
        assert!(!net.nodes[0].neighbours().contains(&102));
        assert!(net.nodes[2].neighbours().contains(&100));
        assert_eq!(net.nodes[0].paths()[&102].next_hop, 101);

        let dropped = net.nodes[2].counters().dropped;
        let through_1 = net.nodes[1].counters().relayed;
        net.delivered.clear();
        for _ in 0..12 {
            send(&mut net, 0, &packet);
        }
        assert_eq!(net.delivered.len(), 12);
        assert!(net.delivered.iter().all(|(i, p)| *i == 2 && *p == packet));
        assert!(net.nodes[1].counters().relayed >= through_1 + 12);
        assert_eq!(net.nodes[2].counters().dropped, dropped);
        // Node 2's direct session with node 0 is still there.
        let direct = SessionKey {
            namespace: Namespace::Direct,
            network: net.nodes[2].settings.network_name.clone(),
            peer_id: 100,
        };
        assert!(net.nodes[2].sessions.get(&direct).is_some());
    }

    #[test]
    fn an_established_relay_session_ends_when_its_peer_leaves_the_list() {
        let mut net = three_in_a_row(true);
        without_relay_session(&mut net);
        let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
        send(&mut net, 0, &packet);
        assert_eq!(net.delivered, vec![(2, packet.clone())]);
        let key = SessionKey {
            namespace: Namespace::Relay,
            network: net.nodes[0].settings.network_name.clone(),
            peer_id: net.nodes[2].id(),
        };
        assert!(net.nodes[0].sessions.get(&key).is_some());
        unlist(&mut net, 0, 2);
        assert!(net.nodes[0].sessions.get(&key).is_none());
        assert!(!net.nodes[0].relays.contains_key(&key.peer_id));
        // Nothing reaches it any more, through a new handshake or not.
        net.tick(Duration::from_secs(1));
        assert!(net.nodes[0].send_ip(&packet, net.now).is_err());
        net.settle();
        assert_eq!(net.delivered.len(), 1);
    }

    #[test]
    fn a_relay_answer_clears_a_refusal_only_once_its_session_takes_effect() {
        let mut net = three_in_a_row(true);
        without_relay_session(&mut net);
        let refused = net.nodes[0].id();
        net.nodes[2].not_native = Some((refused, net.now));
        // The relay loses everything towards node 0: node 2 answers msg1,
        // but its session stays pending, so the refusal stays.
        let wires = net.wires.clone();
        net.wires
            .retain(|&(from, _), &mut (to, _)| !(from == 1 && to == 0));
        let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
        send(&mut net, 0, &packet);
        assert!(net.delivered.is_empty());
        assert_eq!(net.nodes[2].last_not_native(), Some(refused));
        // With the answer through, the first packet makes it current.
        net.wires = wires;
        let answering = net.nodes[2].id();
        net.nodes[0].relays.remove(&answering);
        send(&mut net, 0, &packet);
        assert_eq!(net.delivered, vec![(2, packet)]);
        assert_eq!(net.nodes[2].last_not_native(), None);
    }

    #[test]
    fn both_ends_starting_at_once_end_with_one_session() {
        let mut net = three_in_a_row(true);
        without_relay_session(&mut net);
        let rng = SystemRandom::new();
        let there = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
        let back = ipv4_packet([10, 144, 0, 3], [10, 144, 0, 1]);
        net.nodes[0].send_ip(&there, net.now).unwrap();
        net.nodes[2].send_ip(&back, net.now).unwrap();
        net.nodes[0].wake(&rng, net.now);
        net.nodes[2].wake(&rng, net.now);
        net.settle();
        net.delivered.sort();
        assert_eq!(net.delivered, vec![(0, back), (2, there)]);
        assert_eq!(net.nodes[0].next_wake(), None);
        assert_eq!(net.nodes[2].next_wake(), None);
    }

    #[test]
    fn an_unanswered_relay_handshake_is_retried_then_given_up() {
        let mut net = three_in_a_row(true);
        without_relay_session(&mut net);
        let rng = SystemRandom::new();
        // The relay loses everything towards node 2.
        net.wires
            .retain(|&(from, _), &mut (to, _)| !(from == 1 && to == 2));
        let unroutable = net.nodes[0].counters().unroutable;
        let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
        send(&mut net, 0, &packet);
        let mut waits = Vec::new();
        let mut last = net.now;
        while let Some(at) = net.nodes[0].next_wake() {
            waits.push(at - last);
            last = at;
            net.now = at;
            net.nodes[0].wake(&rng, net.now);
            net.settle();
            assert!(waits.len() <= 5, "never gives up");
        }
        assert_eq!(
            waits,
            [200, 400, 800, 1600].map(Duration::from_millis).to_vec()
        );
        assert!(net.delivered.is_empty());
        assert_eq!(net.nodes[0].counters().unroutable, unroutable + 1);
    }

    #[test]
    fn at_most_a_queue_of_packets_waits_for_a_relay_session() {
        let mut net = three_in_a_row(true);
        without_relay_session(&mut net);
        net.wires
            .retain(|&(from, _), &mut (to, _)| !(from == 1 && to == 2));
        let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
        for _ in 0..RELAY_QUEUE {
            net.nodes[0].send_ip(&packet, net.now).unwrap();
        }
        assert_eq!(net.nodes[0].send_ip(&packet, net.now), Err(Denied::NoRoute));
    }

    #[test]
    fn members_share_the_system_routes_fairly() {
        let net = |i: u32| IpNet::parse(&format!("10.{}.{}.0/24", i / 256, i % 256)).unwrap();
        let near: Vec<IpNet> = (0..10).map(net).collect();
        let few: Vec<IpNet> = (100..102).map(net).collect();
        let one = vec![net(200)];
        let (chosen, truncated) = fair_share(&[near.clone(), few.clone(), one.clone()], 10);
        assert_eq!(chosen.len(), 10);
        assert_eq!(truncated, 3);
        // The members with few subnets keep all of theirs; the rest of the
        // room goes to the one with many.
        assert!(few.iter().chain(&one).all(|subnet| chosen.contains(subnet)));
        assert_eq!(near.iter().filter(|s| chosen.contains(s)).count(), 7);
        // In address order, not text order.
        let mut sorted = chosen.clone();
        sorted.sort_by_key(|subnet| (subnet.network(), subnet.prefix()));
        assert_eq!(chosen, sorted);

        // A flood from one member cannot push out another's routes.
        let flood: Vec<IpNet> = (0..MAX_SYSTEM_ROUTES as u32 * 2).map(net).collect();
        let real = vec![IpNet::parse("192.168.50.0/24").unwrap()];
        let (chosen, truncated) = fair_share(&[flood, real.clone()], MAX_SYSTEM_ROUTES);
        assert!(chosen.contains(&real[0]));
        assert_eq!(chosen.len(), MAX_SYSTEM_ROUTES);
        assert_eq!(truncated, MAX_SYSTEM_ROUTES + 1);

        // A subnet two members route counts once.
        let (chosen, truncated) = fair_share(&[vec![net(1), net(2)], vec![net(1)]], 10);
        assert_eq!(chosen, [net(1), net(2)]);
        assert_eq!(truncated, 0);
        assert_eq!(fair_share(&[], 10), (Vec::new(), 0));
    }

    #[test]
    fn a_subnet_packet_goes_to_the_nearest_advertiser() {
        let member = |address: &str, advertise: &[&str]| {
            let config = serde_json::json!({
                "config_version": 1,
                "network": {"name": "office", "secret": "s3cr3t", "kind": "legacy"},
                "node": {"address": address, "role": "full"},
                "peers": [{"server": "peer.example", "port": 40000}],
                "subnets": {"advertise": advertise},
            });
            serde_json::from_value::<MeshConfig>(config)
                .unwrap()
                .validate()
                .unwrap()
        };
        // 0–1–2 and 0–3: nodes 2 and 3 both advertise 192.168.40.0/24.
        // Node 3 is the nearer one but has the larger ID.
        let mut net = Net::with(vec![
            member("10.144.0.1/24", &[]),
            member("10.144.0.2/24", &[]),
            member("10.144.0.3/24", &["192.168.40.0/24"]),
            member("10.144.0.4/24", &["192.168.40.0/24"]),
        ]);
        net.link(0, 1);
        net.link(1, 2);
        net.link(0, 3);
        net.settle();
        for _ in 0..6 {
            net.tick(Duration::from_secs(1));
        }
        let prefix = IpNet::parse("192.168.40.0/24").unwrap();
        let initial = net.nodes[0].legacy_subnet_paths(&[prefix]).unwrap();
        assert_eq!(initial.len(), 1);
        assert_eq!(initial[0].advertiser, PeerId(103));
        assert_eq!(initial[0].next_hop, PeerId(103));
        assert_eq!(initial[0].connection, 50);
        let legacy = net.nodes[0].legacy.take();
        assert!(net.nodes[0].legacy_subnet_paths(&[prefix]).is_none());
        net.nodes[0].legacy = legacy;
        net.nodes[0].settings.role = Role::Access;
        assert!(net.nodes[0].legacy_subnet_paths(&[prefix]).is_none());
        net.nodes[0].settings.role = Role::Full;
        assert!(net.nodes[0]
            .legacy_subnet_paths(&vec![prefix; routes::MAX_SUBNETS_PER_PEER + 1])
            .is_none());
        let packet = ipv4_packet([10, 144, 0, 1], [192, 168, 40, 9]);
        let now = net.now;
        net.nodes[0].send_ip(&packet, now).unwrap();
        net.settle();
        assert_eq!(net.delivered, [(3, packet.clone())]);
        // With node 3 gone, node 2 takes over.
        unlink(&mut net, 0, 3);
        for _ in 0..6 {
            net.tick(Duration::from_secs(1));
        }
        let replacement = net.nodes[0].legacy_subnet_paths(&[prefix]).unwrap();
        assert_eq!(replacement.len(), 1);
        assert_eq!(replacement[0].advertiser, PeerId(102));
        assert_eq!(replacement[0].next_hop, PeerId(101));
        assert_eq!(replacement[0].connection, 10);
        net.nodes[0].settings.relay = false;
        assert!(net.nodes[0].legacy_subnet_paths(&[prefix]).is_none());
        net.nodes[0].settings.relay = true;
        let rng = SystemRandom::new();
        net.nodes[0].set_paths(
            vec![CustomPath {
                target: crate::config::PathTarget::Subnet(prefix),
                via: vec![IpAddr::from([10, 144, 0, 2])],
            }],
            &rng,
            net.now,
        );
        assert!(net.nodes[0].legacy_subnet_paths(&[prefix]).is_none());
        net.nodes[0].set_paths(Vec::new(), &rng, net.now);
        net.delivered.clear();
        let now = net.now;
        net.nodes[0].send_ip(&packet, now).unwrap();
        net.settle();
        assert_eq!(net.delivered, [(2, packet)]);
    }

    #[test]
    fn managed_subnet_observation_reports_only_live_admitted_link_facts() {
        let prefix = IpNet::parse("192.168.40.0/24").unwrap();
        let first = settings("10.144.0.1/24", true);
        let mut second = settings("10.144.0.2/24", true);
        second.advertise_subnets = vec![prefix];
        let mut net = Net::with(vec![first, second]);
        net.link(0, 1);
        net.settle();
        for _ in 0..6 {
            net.tick(Duration::from_secs(1));
        }
        let paths = net.nodes[0].managed_subnet_paths(&[prefix]).unwrap();
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].path.advertiser, PeerId(101));
        assert_eq!(paths[0].path.next_hop, PeerId(101));
        assert_eq!(paths[0].path.connection, 10);
        assert_eq!(
            paths[0].announced_admitted_key,
            paths[0].next_hop_admitted_key
        );
        let end = paths[0]
            .end_session
            .expect("direct native session is established");
        assert_eq!(end.namespace, Namespace::Direct);
        assert_eq!(end.peer_static, paths[0].announced_admitted_key);
        assert_eq!(
            paths[0].claimed_instance,
            net.nodes[1].own_info().inst_id.to_string()
        );
        unlink(&mut net, 0, 1);
        for _ in 0..6 {
            net.tick(Duration::from_secs(1));
        }
        assert!(net.nodes[0]
            .managed_subnet_paths(&[prefix])
            .unwrap()
            .is_empty());
    }

    #[test]
    fn managed_subnet_observation_distinguishes_relay_session_from_remembered_key() {
        let prefix = IpNet::parse("192.168.40.0/24").unwrap();
        let first = settings("10.144.0.1/24", true);
        let middle = settings("10.144.0.2/24", true);
        let mut last = settings("10.144.0.3/24", true);
        last.advertise_subnets = vec![prefix];
        let mut net = Net::with(vec![first, middle, last]);
        net.link(0, 1);
        net.link(1, 2);
        net.settle();
        for _ in 0..6 {
            net.tick(Duration::from_secs(1));
        }
        without_relay_session(&mut net);
        let before = net.nodes[0].managed_subnet_paths(&[prefix]).unwrap();
        assert_eq!(before.len(), 1);
        assert!(before[0].end_session.is_none());
        let packet = ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]);
        send(&mut net, 0, &packet);
        let after = net.nodes[0].managed_subnet_paths(&[prefix]).unwrap();
        let session = after[0]
            .end_session
            .expect("end-to-end relay session established");
        assert_eq!(session.namespace, Namespace::Relay);
        assert_eq!(session.peer_static, after[0].announced_admitted_key);
        without_relay_session(&mut net);
        assert!(net.nodes[0].managed_subnet_paths(&[prefix]).unwrap()[0]
            .end_session
            .is_none());
    }

    /// A `to_subnet` path ends at a subnet proxy (spec §17.2.5, size, rule
    /// 2): the SYN to a host behind it and the SYN-ACK that host sends back
    /// through the proxy both have their MSS lowered, at the points where
    /// they enter and leave the network.
    fn subnet_path_lowers_the_mss_both_ways(secure: bool) {
        let addresses = [
            "10.144.0.1/24",
            "10.144.0.2/24",
            "10.144.0.3/24",
            "10.144.0.4/24",
        ];
        let mut all: Vec<MeshSettings> = addresses
            .iter()
            .map(|address| settings(address, secure))
            .collect();
        all[2].advertise_subnets = vec![IpNet::parse("192.168.40.0/24").unwrap()];
        let mut net = Net::with(all);
        net.link(0, 1);
        net.link(1, 2);
        net.link(0, 3);
        net.link(3, 2);
        net.settle();
        for _ in 0..6 {
            net.tick(Duration::from_secs(1));
        }
        let rng = SystemRandom::new();
        let path = CustomPath {
            target: crate::config::PathTarget::Subnet(IpNet::parse("192.168.40.0/24").unwrap()),
            via: vec![IpAddr::from([10, 144, 0, 4])],
        };
        net.nodes[0].set_paths(vec![path], &rng, net.now);
        net.settle();
        warm_up(&mut net);
        let status = net.nodes[0].path_status(net.now);
        assert_eq!(status[0].state, "active", "{status:?}");

        let warm = ipv4_packet([10, 144, 0, 1], [192, 168, 40, 9]);
        send(&mut net, 0, &warm);
        net.delivered.clear();
        let through_3 = net.nodes[3].counters().relayed;
        let syn = tcp_syn([10, 144, 0, 1], [192, 168, 40, 9], 1460, 0x02);
        send(&mut net, 0, &syn);
        assert_eq!(net.delivered.len(), 1);
        assert_eq!(net.delivered[0].0, 2);
        assert_eq!(mss_of(&net.delivered[0].1), waypoint::max_mss(0, false));
        assert_eq!(net.nodes[3].counters().relayed, through_3 + 1);
        // The host behind node 2 answers; node 2 forwards it into the
        // network by default routing, and node 0 lowers it on arrival.
        net.delivered.clear();
        let syn_ack = tcp_syn([192, 168, 40, 9], [10, 144, 0, 1], 1460, 0x12);
        send(&mut net, 2, &syn_ack);
        assert_eq!(net.delivered.len(), 1);
        assert_eq!(net.delivered[0].0, 0);
        assert_eq!(mss_of(&net.delivered[0].1), waypoint::max_mss(0, false));
        // A smaller MSS is left alone.
        net.delivered.clear();
        let small = tcp_syn([192, 168, 40, 9], [10, 144, 0, 1], 1200, 0x12);
        send(&mut net, 2, &small);
        assert_eq!(mss_of(&net.delivered[0].1), 1200);
    }

    #[test]
    fn a_subnet_path_lowers_the_mss_both_ways() {
        subnet_path_lowers_the_mss_both_ways(false);
    }

    #[test]
    fn a_subnet_path_lowers_the_mss_both_ways_in_the_secure_mode() {
        subnet_path_lowers_the_mss_both_ways(true);
    }

    #[test]
    fn system_routes_skip_local_networks_and_follow_the_configured_limit() {
        let advertising = |address: &str, extra: serde_json::Value| {
            let mut config = serde_json::json!({
                "config_version": 1,
                "network": {"name": "office", "secret": "s3cr3t", "kind": "legacy"},
                "node": {"address": address, "role": "full"},
                "peers": [{"server": "peer.example", "port": 40000}],
            });
            for (key, value) in extra.as_object().unwrap() {
                config[key] = value.clone();
            }
            serde_json::from_value::<MeshConfig>(config)
                .unwrap()
                .validate()
                .unwrap()
        };
        let mut net = Net::with(vec![
            advertising(
                "10.144.0.1/24",
                serde_json::json!({"routing": {"system_routes": ["192.168.0.0/16"]}}),
            ),
            advertising(
                "10.144.0.2/24",
                serde_json::json!({"subnets": {"advertise": ["192.168.10.0/24", "172.16.5.0/24"]}}),
            ),
        ]);
        net.link(0, 1);
        net.settle();
        for _ in 0..4 {
            net.tick(Duration::from_secs(1));
        }
        let routes = |net: &Net| -> Vec<String> {
            net.nodes[0]
                .system_routes()
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        // 172.16.5.0/24 is outside routing.system_routes.
        assert_eq!(routes(&net), ["192.168.10.0/24"]);
        assert!(net.nodes[0]
            .route_table()
            .lookup("172.16.5.9".parse().unwrap())
            .is_ok());
        // This machine sits on 192.168.10.0/24 itself.
        net.nodes[0].set_local_networks(&[IpNet::parse("192.168.10.7/24").unwrap()]);
        assert!(routes(&net).is_empty());
        // The user routes it through the mesh anyway; the override outlives
        // a rescan of the interfaces and ends when it is withdrawn.
        net.nodes[0].set_route_overrides(&[IpNet::parse("192.168.10.0/24").unwrap()]);
        assert_eq!(routes(&net), ["192.168.10.0/24"]);
        net.nodes[0].set_local_networks(&[IpNet::parse("192.168.10.7/24").unwrap()]);
        assert_eq!(routes(&net), ["192.168.10.0/24"]);
        // Only the very subnet: a wider override does not cover it.
        net.nodes[0].set_route_overrides(&[IpNet::parse("192.168.0.0/16").unwrap()]);
        assert!(routes(&net).is_empty());
        net.nodes[0].set_route_overrides(&[]);
        assert!(routes(&net).is_empty());
        // A local network is not another mesh program's route.
        assert!(net.nodes[0].foreign_overlaps().is_empty());
        net.nodes[0].set_local_networks(&[]);
        assert_eq!(routes(&net), ["192.168.10.0/24"]);
        // Another mesh program carries 192.168.0.0/16: kept local and
        // reported apart.
        net.nodes[0].set_foreign_routes(&[IpNet::parse("192.168.0.0/16").unwrap()]);
        assert!(routes(&net).is_empty());
        assert_eq!(
            net.nodes[0].foreign_overlaps(),
            [IpNet::parse("192.168.10.0/24").unwrap()]
        );
        net.nodes[0].set_foreign_routes(&[]);
        assert_eq!(routes(&net), ["192.168.10.0/24"]);
        assert!(net.nodes[0].foreign_overlaps().is_empty());
    }

    #[test]
    fn route_sync_is_only_served_to_the_connection_neighbour() {
        // Node 0 is not node 2's neighbour: its request arrives over the
        // connection to node 1 and is dropped without an answer.
        let mut net = three_in_a_row(false);
        let dropped = net.nodes[2].counters().dropped;
        let request = SyncRouteRequest {
            my_peer_id: 100,
            ..SyncRouteRequest::default()
        };
        net.nodes[0].call(102, CallKind::SyncRoute, request.encode(), net.now);
        net.settle();
        assert_eq!(net.nodes[2].counters().dropped, dropped + 1);
        assert!(net.nodes[0]
            .calls
            .values()
            .any(|call| call.peer == 102 && call.kind == CallKind::SyncRoute));
    }

    #[test]
    fn route_sync_answers_count_only_from_the_connection_neighbour() {
        // Node 0 has a route sync call out to node 2, which is not its
        // neighbour; an answer from node 2 arrives over the connection to
        // node 1 and is dropped, the call stays open.
        let mut net = three_in_a_row(false);
        net.nodes[0].call(
            102,
            CallKind::SyncRoute,
            SyncRouteRequest::default().encode(),
            net.now,
        );
        let transaction = *net.nodes[0]
            .calls
            .iter()
            .find(|(_, call)| call.peer == 102 && call.kind == CallKind::SyncRoute)
            .unwrap()
            .0;
        let descriptor = net.nodes[2].descriptor(ROUTE_SERVICE, METHOD_SYNC_ROUTE_INFO);
        let body = RpcResponse {
            result: Ok(SyncRouteResponse::default().encode()),
            runtime_us: 0,
        }
        .encode();
        let dropped = net.nodes[0].counters().dropped;
        let now = net.now;
        net.nodes[2].send_rpc(100, transaction, &descriptor, false, &body, now);
        net.settle();
        assert_eq!(net.nodes[0].counters().dropped, dropped + 1);
        assert!(net.nodes[0].calls.contains_key(&transaction));
    }

    #[test]
    fn a_lost_neighbour_takes_its_route_sync_calls_with_it() {
        let mut net = three_in_a_row(false);
        net.nodes[0].call(
            101,
            CallKind::SyncRoute,
            SyncRouteRequest::default().encode(),
            net.now,
        );
        assert!(net.nodes[0].calls.values().any(|call| call.peer == 101));
        let conns: Vec<ConnId> = net.nodes[0].conns.keys().copied().collect();
        for conn in conns {
            net.nodes[0].disconnected(conn, net.now);
        }
        assert!(!net.nodes[0]
            .calls
            .values()
            .any(|call| call.peer == 101 && call.kind == CallKind::SyncRoute));
    }

    #[test]
    fn every_start_gets_new_ids_and_keeps_the_static_key() {
        let rng = SystemRandom::new();
        let now = Instant::now();
        let key = KeyPair::generate(&rng).unwrap();
        let private = key.private();
        let first = Node::new(
            settings("10.144.0.1/24", true),
            KeyPair::from_private(*private),
            &rng,
            now,
        )
        .unwrap();
        let second = Node::new(settings("10.144.0.1/24", true), key, &rng, now).unwrap();
        let (a, b) = (first.sync.own(), second.sync.own());
        assert_ne!(first.id(), second.id());
        assert_ne!(a.route_id, b.route_id);
        assert_ne!(a.inst_id, b.inst_id);
        assert_eq!(a.noise_pubkey, b.noise_pubkey);
    }

    #[test]
    fn broadcasts_reach_direct_neighbours_only() {
        // Node 1 sits between nodes 0 and 2: its broadcast reaches both;
        // node 0's reaches node 1 and is not relayed to node 2.
        let mut net = three_in_a_row(false);
        let packet = ipv4_packet([10, 144, 0, 2], [10, 144, 0, 255]);
        net.nodes[1].send_ip(&packet, net.now).unwrap();
        net.settle();
        net.delivered.sort();
        assert_eq!(net.delivered, vec![(0, packet.clone()), (2, packet)]);

        net.delivered.clear();
        let relayed = net.nodes[1].counters().relayed;
        let packet = ipv4_packet([10, 144, 0, 1], [224, 0, 0, 251]);
        net.nodes[0].send_ip(&packet, net.now).unwrap();
        net.settle();
        assert_eq!(net.delivered, vec![(1, packet)]);
        assert_eq!(net.nodes[1].counters().relayed, relayed);
    }

    #[test]
    fn a_broadcast_without_neighbours_is_not_sent() {
        let mut net = Net::new(&["10.144.0.1/24"], false);
        let packet = ipv4_packet([10, 144, 0, 1], [255, 255, 255, 255]);
        assert_eq!(net.nodes[0].send_ip(&packet, net.now), Err(Denied::NoRoute));
        net.settle();
        assert!(net.delivered.is_empty());
    }

    #[test]
    fn public_destinations_never_leave() {
        let mut net = three_in_a_row(false);
        let packet = ipv4_packet([10, 144, 0, 1], [8, 8, 8, 8]);
        assert_eq!(
            net.nodes[0].send_ip(&packet, net.now),
            Err(Denied::NotIntranet)
        );
        assert_eq!(net.nodes[0].counters().refused_outgoing, 1);
    }

    #[test]
    fn spoofed_sources_are_refused_on_arrival() {
        let mut net = three_in_a_row(false);
        // Node 1 claims node 3's address as its source.
        let packet = ipv4_packet([10, 144, 0, 3], [10, 144, 0, 1]);
        assert!(net.nodes[1].originate(100, packet_type::DATA, &packet, net.now));
        net.settle();
        assert!(net.delivered.is_empty());
        assert_eq!(net.nodes[0].counters().refused_incoming, 1);
    }

    #[test]
    fn neighbours_in_the_secure_mode_exchange_data() {
        let mut net = Net::new(&["10.144.0.1/24", "10.144.0.2/24"], true);
        net.link(0, 1);
        net.settle();
        for _ in 0..4 {
            net.tick(Duration::from_secs(1));
        }
        let packet = ipv4_packet([10, 144, 0, 2], [10, 144, 0, 1]);
        net.nodes[1].send_ip(&packet, net.now).unwrap();
        net.settle();
        assert_eq!(net.delivered, vec![(0, packet)]);
    }

    #[test]
    fn keep_alive_measures_and_closes_silent_connections() {
        let mut net = three_in_a_row(false);
        assert!(net.nodes[0].latency(101).is_some());
        // Cut the wires: pings go unanswered.
        net.wires.clear();
        for _ in 0..(PING_MISSES * 40) {
            net.tick(Duration::from_secs(1));
            if net.nodes[0].neighbours().is_empty() {
                break;
            }
        }
        assert!(net.nodes[0].neighbours().is_empty());
    }

    #[test]
    fn path_latency_sums_the_edges_and_needs_every_one() {
        let mut net = three_in_a_row(false);
        let node = &mut net.nodes[0];
        // The direct edge is the live round-trip time.
        assert_eq!(node.path_latency(&[101]), Some(0));
        assert_eq!(node.path_latency(&[]), None);
        // The edge 101 to 102 is not in the centre's table yet.
        assert_eq!(node.path_latency(&[101, 102]), None);
        // Known in the reverse direction only: still counted.
        node.peer_map.map.entry(102).or_default().insert(101, 9);
        assert_eq!(node.path_latency(&[101, 102]), Some(9));
        // Both directions: the one along the path wins.
        node.peer_map.map.entry(101).or_default().insert(102, 7);
        assert_eq!(node.path_latency(&[101, 102]), Some(7));
        // A path starting at a node that is not a neighbour has no
        // measured first edge.
        assert_eq!(node.path_latency(&[102]), None);
        // The routes are not touched.
        assert_eq!(node.paths()[&102].next_hop, 101);
    }

    #[test]
    fn the_transport_of_a_neighbour_follows_its_connection() {
        let mut net = three_in_a_row(false);
        // `link(0, 1)` makes connection 10 on node 0 and 11 on node 1;
        // `link(1, 2)` makes 30 on node 1 and 31 on node 2.
        assert_eq!(net.nodes[0].transport(101), None);
        net.nodes[0].set_transport(10, link::Transport::Udp);
        assert_eq!(net.nodes[0].transport(101), Some(link::Transport::Udp));
        net.nodes[1].set_transport(11, link::Transport::Udp);
        net.nodes[1].set_transport(30, link::Transport::Tcp);
        assert_eq!(net.nodes[1].transport(100), Some(link::Transport::Udp));
        assert_eq!(net.nodes[1].transport(102), Some(link::Transport::Tcp));
        // Not a neighbour of node 0.
        assert_eq!(net.nodes[0].transport(102), None);
    }

    #[test]
    fn keep_alive_answers_reach_a_node_that_does_not_relay() {
        let mut first = settings("10.144.0.1/24", false);
        let mut second = settings("10.144.0.2/24", false);
        first.relay = false;
        second.relay = false;
        let mut net = Net::with(vec![first, second]);
        net.link(0, 1);
        net.settle();
        // Far beyond the time silent connections are closed after.
        for _ in 0..90 {
            net.tick(Duration::from_secs(1));
        }
        assert_eq!(net.nodes[0].neighbours(), vec![101]);
        assert_eq!(net.nodes[1].neighbours(), vec![100]);
        // The simulated time stands still while packets move.
        assert_eq!(net.nodes[0].latency(101), Some(Duration::ZERO));
        assert_eq!(net.nodes[1].latency(100), Some(Duration::ZERO));
    }

    #[test]
    fn close_action_names_the_peer_of_an_established_connection() {
        let mut net = Net::new(&["10.144.0.1/24", "10.144.0.2/24"], false);
        net.link(0, 1);
        net.settle();
        net.wires.clear();
        let rng = SystemRandom::new();
        let mut closed = None;
        for _ in 0..(PING_MISSES * 40) {
            net.now += Duration::from_secs(1);
            net.nodes[0].tick(&rng, net.now, (0, 0));
            while let Some(action) = net.nodes[0].poll_action() {
                if let Action::Close { peer, .. } = action {
                    closed = Some(peer);
                }
            }
            if closed.is_some() {
                break;
            }
        }
        assert_eq!(closed, Some(Some(101)));
    }

    #[test]
    fn unknown_services_get_an_error() {
        let mut net = three_in_a_row(false);
        let descriptor = net.nodes[0].descriptor("NoSuchRpc", 1);
        let request = RpcRequest {
            request: Vec::new(),
            timeout_ms: 1000,
        }
        .encode();
        assert_eq!(
            net.nodes[1].serve(100, &descriptor, &request, net.now),
            Err(RpcError::InvalidService)
        );
        let descriptor = net.nodes[0].descriptor(ROUTE_SERVICE, 9);
        assert_eq!(
            net.nodes[1].serve(100, &descriptor, &request, net.now),
            Err(RpcError::InvalidMethod)
        );
    }

    /// A UDP DNS query from `source` to `resolver`, port 53.
    fn dns_packet(source: [u8; 4], resolver: [u8; 4], name: &str) -> Vec<u8> {
        let message = crate::dns::message::tests::query(5, name, crate::dns::message::TYPE_A, None);
        let total = 28 + message.len();
        let mut packet = ipv4_packet(source, resolver);
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[20..22].copy_from_slice(&50000u16.to_be_bytes());
        packet[22..24].copy_from_slice(&53u16.to_be_bytes());
        packet[24..26].copy_from_slice(&((8 + message.len()) as u16).to_be_bytes());
        packet.extend_from_slice(&message);
        packet
    }

    /// The A records of the DNS answer in a UDP packet node `i` delivered.
    fn delivered_answer(net: &Net, i: usize) -> Vec<Vec<u8>> {
        let (_, packet) = net
            .delivered
            .iter()
            .rev()
            .find(|(node, _)| *node == i)
            .expect("an answer");
        assert_eq!(&packet[12..16], &[10, 144, 0, 254], "from the resolver");
        let parsed = crate::dns::message::tests::parse_answer(&packet[28..]);
        parsed
            .records
            .into_iter()
            .map(|(_, _, data)| data)
            .collect()
    }

    #[test]
    fn members_names_answer_at_the_resolver_address() {
        let named = |address: &str, hostname: &str, dns: serde_json::Value| {
            let config = serde_json::json!({
                "config_version": 1,
                "network": {"name": "office", "secret": "s3cr3t", "kind": "legacy"},
                "node": {"address": address, "role": "full", "hostname": hostname},
                "peers": [{"server": "peer.example", "port": 40000}],
                "dns": dns,
            });
            let config: MeshConfig = serde_json::from_value(config).unwrap();
            config.validate().unwrap()
        };
        let dns = serde_json::json!({
            "enabled": true,
            "region": "cn",
            "resolver_address": "10.144.0.254",
        });
        let mut net = Net::with(vec![
            named("10.144.0.1/24", "alpha", dns.clone()),
            named("10.144.0.2/24", "beta", dns.clone()),
            named("10.144.0.3/24", "gamma", dns.clone()),
        ]);
        net.link(0, 1);
        net.link(1, 2);
        net.settle();
        for _ in 0..6 {
            net.tick(Duration::from_secs(1));
        }
        let listed: Vec<&str> = net.nodes[0]
            .names()
            .entries()
            .iter()
            .map(|entry| entry.name.as_str())
            .collect();
        assert_eq!(listed, ["alpha.cn", "beta.cn", "gamma.cn"]);

        // Answered on node 0 itself, never sent into the mesh.
        let sent = net.nodes[0].counters();
        let query = dns_packet([10, 144, 0, 1], [10, 144, 0, 254], "gamma.cn.mesh.internal");
        send(&mut net, 0, &query);
        assert_eq!(delivered_answer(&net, 0), [vec![10, 144, 0, 3]]);
        assert_eq!(net.nodes[0].counters(), sent);
        assert!(net.delivered.iter().all(|(node, _)| *node == 0));

        // A new dns section takes effect without a restart.
        net.nodes[0].set_dns(
            named(
                "10.144.0.1/24",
                "alpha",
                serde_json::json!({
                    "enabled": true,
                    "region": "cn",
                    "names": [{"name": "gamma.cn", "address": "10.144.0.9"}],
                    "resolver_address": "10.144.0.254",
                }),
            )
            .dns,
        );
        assert!(net.nodes[0].is_up(10));
        send(&mut net, 0, &query);
        assert_eq!(
            delivered_answer(&net, 0),
            [vec![10, 144, 0, 9], vec![10, 144, 0, 3]]
        );

        // Without a resolver address the packet goes into the mesh as usual
        // and, with no member at that address, is refused.
        net.nodes[0].set_dns(
            named(
                "10.144.0.1/24",
                "alpha",
                serde_json::json!({"enabled": true}),
            )
            .dns,
        );
        assert_eq!(net.nodes[0].send_ip(&query, net.now), Err(Denied::NoRoute));
    }

    #[test]
    fn the_smallest_id_is_the_latency_centre() {
        let mut net = three_in_a_row(false);
        for _ in 0..20 {
            net.tick(Duration::from_secs(1));
        }
        // Node 100 serves the map; node 102 fetched it through node 101.
        assert!(net.nodes[2].peer_map.digest.is_some());
        assert!(net.nodes[2].peer_map.map.contains_key(&101));
    }
    /// `settings`, listening on TCP and UDP.
    fn listening(address: &str, secure: bool) -> MeshSettings {
        let mut settings = settings(address, secure);
        settings.listen = [ListenTransport::Tcp, ListenTransport::Udp]
            .into_iter()
            .map(|transport| crate::config::ListenConfig {
                transport,
                port: 11010,
                address: None,
            })
            .collect();
        settings
    }

    fn bound() -> Vec<(ListenTransport, SocketAddr)> {
        vec![
            (ListenTransport::Tcp, "0.0.0.0:11010".parse().unwrap()),
            (ListenTransport::Udp, "[::]:11010".parse().unwrap()),
        ]
    }

    /// Three listening nodes in a row (0-1-2); node 2 has its listeners and
    /// an interface address set before anything runs.
    fn listening_row(secure: bool) -> Net {
        let mut net = Net::with(vec![
            listening("10.144.0.1/24", secure),
            listening("10.144.0.2/24", secure),
            listening("10.144.0.3/24", secure),
        ]);
        net.nodes[2].set_listeners(&bound());
        net.nodes[2].set_local_networks(&[IpNet::parse("192.168.1.7/24").unwrap()]);
        net.link(0, 1);
        net.link(1, 2);
        net.settle();
        net
    }

    fn tick_for(net: &mut Net, seconds: u32) {
        for _ in 0..seconds {
            net.tick(Duration::from_secs(1));
        }
    }

    fn ask(net: &mut Net, node: usize, method: u32, body: Vec<u8>) -> Result<Vec<u8>, RpcError> {
        let descriptor = net.nodes[node].descriptor(direct::SERVICE, method);
        let request = RpcRequest {
            request: body,
            timeout_ms: 5000,
        }
        .encode();
        let now = net.now;
        net.nodes[node].serve(101, &descriptor, &request, now)
    }

    #[test]
    fn only_a_node_that_listens_lets_others_connect_to_it() {
        let net = Net::with(vec![
            listening("10.144.0.1/24", false),
            settings("10.144.0.2/24", false),
        ]);
        assert!(!net.nodes[0].own_info().features.disable_p2p);
        assert!(net.nodes[1].own_info().features.disable_p2p);
        // An access node never listens.
        let config = serde_json::json!({
            "config_version": 1,
            "network": {"name": "office", "secret": "s3cr3t", "kind": "legacy"},
            "node": {"address": "10.144.0.9/24", "role": "access"},
            "peers": [{"server": "peer.example", "port": 40000}],
        });
        let config: MeshConfig = serde_json::from_value(config).unwrap();
        let access = Net::with(vec![config.validate().unwrap()]);
        assert!(access.nodes[0].own_info().features.disable_p2p);
    }

    #[test]
    fn get_ip_list_names_the_bound_listeners_and_the_interfaces_outside_the_mesh() {
        let mut net = Net::with(vec![listening("10.144.0.1/24", false)]);
        // Nothing is announced before the driver bound the listeners.
        let empty = ask(&mut net, 0, direct::METHOD_GET_IP_LIST, Vec::new()).unwrap();
        assert_eq!(IpList::decode(&empty), Ok(IpList::default()));
        net.nodes[0].set_listeners(&[
            (ListenTransport::Tcp, "0.0.0.0:41234".parse().unwrap()),
            (ListenTransport::Udp, "192.168.1.5:41234".parse().unwrap()),
        ]);
        net.nodes[0].set_local_networks(
            &[
                // Interfaces: a LAN address twice, a public one, the mesh's
                // own subnet, link-local ones and an IPv6 address.
                "192.168.1.5/24",
                "192.168.1.5/24",
                "203.0.113.7/24",
                "10.144.0.1/24",
                "169.254.3.3/16",
                "fe80::1/64",
                "fd00::5/64",
            ]
            .map(|text| IpNet::parse(text).unwrap()),
        );
        let list =
            IpList::decode(&ask(&mut net, 0, direct::METHOD_GET_IP_LIST, Vec::new()).unwrap())
                .unwrap();
        assert_eq!(
            list.listeners,
            vec!["tcp://0.0.0.0:41234", "udp://192.168.1.5:41234"]
        );
        assert_eq!(
            list.interface_ipv4,
            vec![
                "192.168.1.5".parse::<std::net::Ipv4Addr>().unwrap(),
                "203.0.113.7".parse().unwrap(),
            ]
        );
        assert_eq!(
            list.interface_ipv6,
            vec!["fd00::5".parse::<std::net::Ipv6Addr>().unwrap()]
        );
        // The public addresses wait for STUN.
        assert_eq!((list.public_ipv4, list.public_ipv6), (None, None));
    }

    #[test]
    fn an_access_node_answers_get_ip_list_with_nothing() {
        let config = serde_json::json!({
            "config_version": 1,
            "network": {"name": "office", "secret": "s3cr3t", "kind": "legacy"},
            "node": {"address": "10.144.0.9/24", "role": "access"},
            "peers": [{"server": "peer.example", "port": 40000}],
        });
        let config: MeshConfig = serde_json::from_value(config).unwrap();
        let mut net = Net::with(vec![config.validate().unwrap()]);
        // Even if a caller handed it listeners, an access node announces none.
        net.nodes[0].set_listeners(&bound());
        net.nodes[0].set_local_networks(&[IpNet::parse("192.168.1.5/24").unwrap()]);
        let answer = ask(&mut net, 0, direct::METHOD_GET_IP_LIST, Vec::new()).unwrap();
        assert!(answer.is_empty());
        // And it has no listener to punch from.
        let request = direct::HolePunchRequest {
            connector: "198.51.100.7:40000".parse().unwrap(),
            listener_port: 11010,
        };
        assert_eq!(
            ask(
                &mut net,
                0,
                direct::METHOD_SEND_UDP_HOLE_PUNCH_PACKET,
                request.encode()
            ),
            Err(RpcError::Execution)
        );
    }

    #[test]
    fn a_hole_punch_packet_is_sent_only_for_a_real_listener_and_a_real_address() {
        let mut net = Net::with(vec![listening("10.144.0.1/24", false)]);
        net.nodes[0].set_listeners(&bound());
        let call = |net: &mut Net, connector: &str, port: u32| {
            let request = direct::HolePunchRequest {
                connector: connector.parse().unwrap(),
                listener_port: port,
            };
            ask(
                net,
                0,
                direct::METHOD_SEND_UDP_HOLE_PUNCH_PACKET,
                request.encode(),
            )
        };
        // Not a UDP listener of this node: the TCP port is not one, nor is
        // an unused port or one past 16 bits.
        assert_eq!(
            call(&mut net, "198.51.100.7:40000", 80),
            Err(RpcError::Execution)
        );
        assert_eq!(
            call(&mut net, "198.51.100.7:40000", 70_000),
            Err(RpcError::Execution)
        );
        // Addresses no packet is sent to.
        for refused in [
            "127.0.0.1:40000",
            "0.0.0.0:40000",
            "224.0.0.1:40000",
            "255.255.255.255:40000",
            "[::1]:40000",
            "198.51.100.7:0",
        ] {
            assert_eq!(
                call(&mut net, refused, 11010),
                Err(RpcError::Execution),
                "{refused}"
            );
        }
        // A request that does not decode.
        assert_eq!(
            ask(
                &mut net,
                0,
                direct::METHOD_SEND_UDP_HOLE_PUNCH_PACKET,
                vec![0x10, 7]
            ),
            Err(RpcError::Decode)
        );
        net.settle();
        assert!(net.punches.is_empty());
        // The real thing: one packet, from the listener on that port.
        assert_eq!(call(&mut net, "198.51.100.7:40000", 11010), Ok(Vec::new()));
        net.settle();
        assert_eq!(
            net.punches,
            vec![(0, 11010, "198.51.100.7:40000".parse().unwrap())]
        );
        // One caller may ask twice a second, not three times.
        assert_eq!(call(&mut net, "198.51.100.8:40000", 11010), Ok(Vec::new()));
        assert_eq!(
            call(&mut net, "198.51.100.9:40000", 11010),
            Err(RpcError::Execution)
        );
        net.settle();
        assert_eq!(net.punches.len(), 2);
        // The next second it may again.
        net.now += Duration::from_secs(1);
        assert_eq!(call(&mut net, "198.51.100.9:40000", 11010), Ok(Vec::new()));
        // An unknown method of the service is an error of its own.
        assert_eq!(
            ask(&mut net, 0, 3, Vec::new()),
            Err(RpcError::InvalidMethod)
        );
    }

    fn ask_punch(
        net: &mut Net,
        node: usize,
        method: u32,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, RpcError> {
        let descriptor = net.nodes[node].descriptor(direct::PUNCH_SERVICE, method);
        let request = RpcRequest {
            request: body,
            timeout_ms: 5000,
        }
        .encode();
        let now = net.now;
        net.nodes[node].serve(101, &descriptor, &request, now)
    }

    /// A listening node with `node.p2p` set as given.
    fn listening_p2p(address: &str, p2p: bool) -> MeshSettings {
        let mut settings = listening(address, false);
        settings.p2p = p2p;
        settings
    }

    #[test]
    fn with_p2p_off_a_listening_node_announces_disable_p2p() {
        let net = Net::with(vec![
            listening_p2p("10.144.0.1/24", true),
            listening_p2p("10.144.0.2/24", false),
        ]);
        assert!(!net.nodes[0].own_info().features.disable_p2p);
        assert!(net.nodes[1].own_info().features.disable_p2p);
    }

    #[test]
    fn with_p2p_off_the_direct_and_punch_services_are_not_offered() {
        let mut net = Net::with(vec![listening_p2p("10.144.0.1/24", false)]);
        net.nodes[0].set_listeners(&bound());
        net.nodes[0].set_local_networks(&[IpNet::parse("192.168.1.7/24").unwrap()]);
        let hole = direct::HolePunchRequest {
            connector: "198.51.100.7:40000".parse().unwrap(),
            listener_port: 11010,
        };
        for (method, body) in [
            (direct::METHOD_GET_IP_LIST, Vec::new()),
            (direct::METHOD_SEND_UDP_HOLE_PUNCH_PACKET, hole.encode()),
        ] {
            assert_eq!(
                ask(&mut net, 0, method, body),
                Err(RpcError::InvalidMethod),
                "method {method}"
            );
        }
        for method in [
            direct::METHOD_SELECT_PUNCH_LISTENER,
            direct::METHOD_SEND_PUNCH_PACKET_CONE,
        ] {
            assert_eq!(
                ask_punch(&mut net, 0, method, Vec::new()),
                Err(RpcError::InvalidMethod),
                "method {method}"
            );
        }
        // Nothing was sent as a result.
        net.settle();
        assert!(net.punches.is_empty() && net.cones.is_empty());
        // The same node with the switch on answers the first call.
        let mut on = Net::with(vec![listening_p2p("10.144.0.1/24", true)]);
        on.nodes[0].set_listeners(&bound());
        assert!(ask(&mut on, 0, direct::METHOD_GET_IP_LIST, Vec::new()).is_ok());
    }

    #[test]
    fn with_p2p_off_no_nat_is_measured_and_no_punch_socket_opens() {
        for (p2p, measures) in [(true, true), (false, false)] {
            let mut settings = settings("10.144.0.2/24", false);
            settings.stun = vec!["192.0.2.1:3478".into()];
            settings.p2p = p2p;
            let mut net = Net::with(vec![settings]);
            net.nodes[0].set_local_networks(&[IpNet::parse("192.168.1.7/24").unwrap()]);
            for _ in 0..3 {
                net.tick(Duration::from_secs(1));
            }
            assert_eq!(
                !net.opens.is_empty() || !net.probes.is_empty(),
                measures,
                "p2p {p2p}"
            );
            assert!(net.nodes[0].own_info().features.disable_p2p);
        }
    }

    #[test]
    fn with_p2p_off_a_member_is_not_tried_and_shows_the_local_reason() {
        // 0 and 1 are legacy full nodes (they try every member); 2 has the
        // switch off. 0 and 2 are not neighbours: 1 relays between them.
        let mut net = Net::with(vec![
            listening_p2p("10.144.0.1/24", true),
            listening_p2p("10.144.0.2/24", true),
            listening_p2p("10.144.0.3/24", false),
        ]);
        for node in &mut net.nodes {
            node.set_listeners(&bound());
            node.set_local_networks(&[IpNet::parse("192.168.1.7/24").unwrap()]);
        }
        net.link(0, 1);
        net.link(1, 2);
        net.settle();
        for _ in 0..10 {
            net.tick(Duration::from_secs(1));
        }
        let shown = |net: &Net, node: usize, peer: u32| {
            let status = net.nodes[node].direct_status(peer).unwrap();
            (status.state, status.reason)
        };
        // 2 tries nobody and names its own setting; its configured link
        // stays up.
        assert_eq!(
            shown(&net, 2, 100),
            (
                direct::State::Disabled,
                Some(direct::Reason::LocalDisableP2p)
            )
        );
        assert_eq!(shown(&net, 2, 101), (direct::State::Connected, None));
        assert!(net.dials.iter().all(|(node, ..)| *node != 2));
        // 0 sees that 2 asks not to be connected to and does not try it.
        assert_eq!(
            shown(&net, 0, 102),
            (
                direct::State::Disabled,
                Some(direct::Reason::PeerDisableP2p)
            )
        );
        assert!(net.dials.iter().all(|(_, peer, ..)| *peer != 102));
    }

    #[test]
    fn the_punch_service_serves_methods_one_and_two_only() {
        let mut net = Net::with(vec![listening("10.144.0.1/24", false)]);
        net.nodes[0].set_listeners(&bound());
        // Methods 3-5 (symmetric punching) and anything else are not served.
        for method in [0, 3, 4, 5, 6] {
            assert_eq!(
                ask_punch(&mut net, 0, method, Vec::new()),
                Err(RpcError::InvalidMethod),
                "method {method}"
            );
        }
        // No mapped address is known yet: there is no socket to name.
        assert_eq!(
            ask_punch(
                &mut net,
                0,
                direct::METHOD_SELECT_PUNCH_LISTENER,
                direct::SelectRequest::default().encode()
            ),
            Err(RpcError::Execution)
        );
        // A socket that is not one of this node's: nothing is sent.
        let cone = direct::ConeRequest {
            listener_mapped: "203.0.113.7:40001".parse().unwrap(),
            dest: "198.51.100.9:5000".parse().unwrap(),
            transaction_id: 1,
            schedule: direct::CONE_ASK,
        };
        assert_eq!(
            ask_punch(
                &mut net,
                0,
                direct::METHOD_SEND_PUNCH_PACKET_CONE,
                cone.encode()
            ),
            Err(RpcError::Execution)
        );
        // A body that does not decode.
        assert_eq!(
            ask_punch(
                &mut net,
                0,
                direct::METHOD_SEND_PUNCH_PACKET_CONE,
                vec![0x10, 7]
            ),
            Err(RpcError::Decode)
        );
    }

    #[test]
    fn a_node_that_does_not_know_its_nat_does_not_invite_connections() {
        // A node without a listener, whose NAT has not been measured, cannot
        // be punched towards: it announces `disable_p2p` and no NAT type.
        let net = Net::with(vec![settings("10.144.0.2/24", false)]);
        let info = net.nodes[0].own_info();
        assert!(info.features.disable_p2p);
        assert_eq!(info.udp_nat, 0);
    }

    #[test]
    fn a_legacy_full_node_connects_to_every_member_and_waits_longer_after_each_failure() {
        let mut net = listening_row(false);
        tick_for(&mut net, 12);
        // Node 0 asked node 2 (through node 1) and has its candidates.
        let dials: Vec<_> = net.dials.iter().filter(|dial| dial.0 == 0).collect();
        assert_eq!(dials.len(), 1);
        let (_, peer, attempt, targets) = dials[0].clone();
        assert_eq!(peer, 102);
        let at = |transport| direct::Target {
            transport,
            address: "192.168.1.7:11010".parse().unwrap(),
        };
        assert_eq!(
            targets,
            vec![at(ListenTransport::Tcp), at(ListenTransport::Udp)]
        );
        let status = net.nodes[0].direct_status(102).unwrap();
        assert_eq!(status.state, direct::State::Trying);
        // Its neighbour is shown as connected.
        assert_eq!(
            net.nodes[0].direct_status(101).unwrap().state,
            direct::State::Connected
        );
        // Node 0 announces no listener, so node 2 finds nothing to try.
        let status = net.nodes[2].direct_status(100).unwrap();
        assert_eq!(
            (status.state, status.reason),
            (direct::State::Backoff, Some(direct::Reason::NoCandidates))
        );
        // Every candidate failed: the member waits at least 24 s.
        let rng = SystemRandom::new();
        let now = net.now;
        net.nodes[0].direct_finished(102, attempt, false, &rng, now);
        let status = net.nodes[0].direct_status(102).unwrap();
        assert_eq!(
            (status.state, status.reason, status.failures),
            (
                direct::State::Backoff,
                Some(direct::Reason::AllCandidatesFailed),
                1
            )
        );
        tick_for(&mut net, 20);
        assert_eq!(net.dials.iter().filter(|dial| dial.0 == 0).count(), 1);
        // And at most 36 s; the second wait is twice as long.
        tick_for(&mut net, 20);
        let again: Vec<_> = net.dials.iter().filter(|dial| dial.0 == 0).collect();
        assert_eq!(again.len(), 2);
        let attempt = again[1].2;
        let now = net.now;
        net.nodes[0].direct_finished(102, attempt, false, &rng, now);
        assert_eq!(net.nodes[0].direct_status(102).unwrap().failures, 2);
        tick_for(&mut net, 40);
        assert_eq!(net.dials.iter().filter(|dial| dial.0 == 0).count(), 2);
    }

    #[test]
    fn a_member_that_became_a_neighbour_is_connected_and_its_attempt_is_cancelled() {
        let mut net = listening_row(false);
        tick_for(&mut net, 12);
        assert_eq!(
            net.nodes[0].direct_status(102).unwrap().state,
            direct::State::Trying
        );
        // The link comes up some other way (node 2 dials node 0).
        net.link(2, 0);
        net.settle();
        tick_for(&mut net, 2);
        let status = net.nodes[0].direct_status(102).unwrap();
        assert_eq!(
            (status.state, status.reason, status.failures),
            (direct::State::Connected, None, 0)
        );
        assert_eq!(net.nodes[0].direct.trying(), 0);
    }

    #[test]
    fn a_managed_node_connects_only_to_members_it_exchanges_packets_with() {
        let mut net = listening_row(true);
        tick_for(&mut net, 15);
        assert!(net.dials.is_empty());
        let status = net.nodes[0].direct_status(102).unwrap();
        assert_eq!(
            (status.state, status.reason),
            (
                direct::State::NotAttempted,
                Some(direct::Reason::OnDemandIdle)
            )
        );
        // A packet to node 2 makes it worth a direct connection.
        send(&mut net, 0, &ipv4_packet([10, 144, 0, 1], [10, 144, 0, 3]));
        tick_for(&mut net, 5);
        let dials: Vec<_> = net.dials.iter().filter(|dial| dial.0 == 0).collect();
        assert_eq!(dials.len(), 1);
        assert_eq!(dials[0].1, 102);
        assert_eq!(
            net.nodes[0].direct_status(102).unwrap().state,
            direct::State::Trying
        );
        // Node 1 is a neighbour and never needs one.
        assert_eq!(
            net.nodes[0].direct_status(101).unwrap().state,
            direct::State::Connected
        );
    }
}
