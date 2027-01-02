//! Intranet mesh networking: a node joins a virtual network of peers and
//! reaches the peers' virtual addresses and the subnets they advertise.
//!
//! The wire protocol is written only from `docs/protocols/intranet-mesh.md`
//! (cited as "spec §n"). With the feature `outbound` the embedded engine
//! uses it as an outbound. See `docs/architecture/mesh-module.md` for the
//! design and its boundaries.
//!
//! - [`config`]: the `"type": "mesh"` settings and their validation.
//! - [`backbone`]: the inter-region backbone of border nodes (spec §17.3),
//!   without I/O.
//! - [`net`]: IPv4/IPv6 networks.
//! - [`scope`]: what counts as intranet. The module never carries traffic to
//!   the public Internet and never acts as an exit.
//! - [`routes`]: the route table filled from peer advertisements, the
//!   destination check before anything is sent, and the source check on
//!   every packet a peer delivers.
//! - [`packet`]: addresses of a raw IP packet, for those checks.
//! - [`region`]: region auto-assignment: the directory, the authenticated
//!   region probe, the measurement and the region change suggestion
//!   (spec §15.8), without I/O.
//! - [`control_device`]: the standalone device's HTTPS contract with Control,
//!   without transport or credential storage.
//! - [`wire`]: framing, the node header and the protobuf subset.
//! - [`legacy`]: the default handshake mode: digest, static keys, payload
//!   encryption and the handshake message.
//! - [`rpc`]: peer RPC packets, pieces, requests and responses.
//! - [`route`]: route synchronisation messages, topology and path choice.
//! - [`secure`]: the secure mode: Noise handshakes, the secret proof,
//!   traffic keys, rotation and the replay window.
//! - [`link`]: one direct connection: the handshake of the network's mode,
//!   then the receive checks and the encryption of packets.
//! - [`driver`] (feature `runtime`): sockets, dialing, listening and timers
//!   around a [`node::Node`].
//! - [`outbound`] (feature `outbound`): `"type": "mesh"` as an outbound of
//!   the embedded engine, on a private TCP/IP stack per network.
//! - [`node`]: one node of one network without I/O: connections,
//!   keep-alive, RPC, route synchronisation, forwarding and traffic checks.
//! - [`direct`]: direct connections to members learned from the route
//!   table (spec §20.2): the `DirectConnectorRpc` messages, the candidate
//!   filter, the retry schedule and the per-member state, without I/O.
//! - [`dns`]: intranet names (requirement R28): the `dns` section, the name
//!   list and the answers, including the resolver address on the virtual
//!   interface.
//! - [`paths`]: custom paths at run time: capability queries, path states,
//!   probes and the rate limits of a waypoint.
//! - [`waypoint`]: custom paths: path matching, the path state and the
//!   waypoint packet that carries traffic through every waypoint.
//! - [`status`]: what a node agent reads and writes through the kernel's
//!   management API (`/v1/mesh`), and the trait that API drives the mesh
//!   through.

/// Writes one hole punching diagnostic line to stderr when the environment
/// variable `ANIXOPS_MESH_DEBUG` names `punch` (spec §20.3.1 item 7). Only
/// addresses, counts, codes and results are written, never keys.
macro_rules! punch_trace {
    ($($arg:tt)*) => {
        if $crate::direct::punch_debug() {
            eprintln!("mesh: debug: punch: {}", format_args!($($arg)*));
        }
    };
}

pub mod address_allocations;
pub mod backbone;
pub mod bidir_flow;
pub mod bidir_probe;
pub mod bidir_wire;
pub mod bridge;
#[cfg(feature = "runtime")]
pub mod claims;
pub mod config;
pub mod control_device;
pub mod direct;
pub mod dns;
#[cfg(feature = "runtime")]
pub mod driver;
pub mod legacy;
pub mod legacy_forwarding;
pub mod link;
pub mod nat;
#[cfg(feature = "mesh-native")]
pub mod native_control;
pub mod net;
pub mod node;
#[cfg(feature = "outbound")]
pub mod outbound;
pub mod packet;
pub mod paths;
#[path = "outbound/ping.rs"]
mod ping;
pub mod policy;
pub mod proactive;
pub mod profile_address;
pub mod punch_limit;
pub mod region;
pub mod route;
pub mod routes;
pub mod rpc;
pub mod scope;
pub mod secure;
pub mod status;
pub mod stun;
pub mod waypoint;
pub mod wire;

pub use config::{
    Cipher, CustomPath, MeshConfig, MeshSettings, PathTarget, PeerEndpoint, Role, RoutePolicy,
    SecurityMode, Transport, CONFIG_VERSION,
};
pub use net::IpNet;
pub use routes::{Denied, PeerId, RouteTable};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeDestination {
    Member,
    /// A subnet reached through its current advertiser. Remote regional
    /// summaries have the same local cutoff and expose no downstream hops.
    Advertised,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeHopKind {
    Relay {
        /// A default-route Echo to this hop would follow the same prefix.
        prefix_matches: bool,
    },
    Waypoint,
    Gateway,
    Destination,
}

/// A visible hop. A missing same-family address still occupies its slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeHop {
    pub address: Option<std::net::IpAddr>,
    /// Last measured link RTT from the preceding node, if available. This
    /// telemetry does not substitute for an individual probe's timing.
    pub measured_rtt: Option<std::time::Duration>,
    pub kind: ProbeHopKind,
}

/// The local mesh path through the member or the selected advertiser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbePath {
    pub hops: Vec<ProbeHop>,
    /// One-based hop index at which destination handling starts.
    pub destination_hop: usize,
    pub destination_kind: ProbeDestination,
}

#[cfg(feature = "runtime")]
impl ProbePath {
    pub(crate) fn same_route(&self, other: &Self) -> bool {
        self.destination_hop == other.destination_hop
            && self.destination_kind == other.destination_kind
            && self.hops.len() == other.hops.len()
            && self
                .hops
                .iter()
                .zip(&other.hops)
                .all(|(a, b)| a.address == b.address && a.kind == b.kind)
    }
}

/// Internal route resolution used to associate a waypoint sample with its peers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvedProbe {
    pub(crate) path: ProbePath,
    #[cfg(feature = "runtime")]
    pub(crate) peer: u32,
    #[cfg(feature = "runtime")]
    pub(crate) forwarding: Vec<u32>,
}

#[cfg(feature = "runtime")]
impl ResolvedProbe {
    pub(crate) fn same_route(&self, other: &Self) -> bool {
        self.peer == other.peer
            && self.forwarding == other.forwarding
            && self.path.same_route(&other.path)
    }
}

/// Config `type` name of a mesh outbound.
pub const TYPE_NAME: &str = "mesh";
