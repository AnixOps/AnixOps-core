//! Settings of a `"type": "mesh"` outbound.
//!
//! The structure is our own (requirement R13) and versioned by
//! `config_version`, so importers in the Agent or deployment layer can
//! target it. It is layered as network, this node, peers, subnets and
//! routing. Protocol meanings come from `docs/protocols/intranet-mesh.md`
//! (§2.4 defaults, §5.2 secure mode, §7.1 ciphers, §13 route policy, §17
//! custom paths).
//!
//! ```json
//! {
//!   "config_version": 1,
//!   "network": { "name": "office", "secret": "…", "kind": "managed", "secure_mode": true },
//!   "node": {
//!     "address": "10.144.144.5/24", "role": "full", "hostname": "build-01",
//!     "mtu": 1380, "relay": true, "listen": [{ "transport": "tcp" }]
//!   },
//!   "peers": [{ "server": "peer.example.com", "port": 11010, "transport": "tcp" }],
//!   "subnets": { "accept": ["192.168.0.0/16"], "advertise": ["192.168.10.0/24"] },
//!   "routing": {
//!     "policy": "hops",
//!     "system_routes": ["192.168.10.0/24"],
//!     "paths": [{ "to_peer": "10.144.144.7", "via": ["10.144.144.3"] }]
//!   }
//! }
//! ```
//!
//! Nested objects reject unknown fields so an importer mistake fails loudly.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::SystemTime;

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::address_allocations::{AddressAllocations, AddressAllocationsConfig};
use crate::bridge::{ExternalBridge, ExternalBridgeConfig};
use crate::dns::{DnsConfig, DnsSettings};
use crate::net::IpNet;
use crate::scope::is_intranet_network;

mod auto_address;
mod bidirectional;
pub use auto_address::{AutoAddress, AutoFamily};
pub use bidirectional::{BidirectionalWaypoint, WaypointConfig, WaypointGrant};

/// The only `config_version` this build reads.
pub const CONFIG_VERSION: u32 = 1;
/// Longest accepted network name, in bytes.
pub const MAX_NETWORK_NAME_BYTES: usize = 255;
/// Most bootstrap peers one node may list.
pub const MAX_PEERS: usize = 64;
/// Most STUN servers one node may list.
pub const MAX_STUN: usize = 8;
/// Most entries in each subnet list.
pub const MAX_SUBNETS: usize = 256;
/// Most custom paths.
pub const MAX_PATHS: usize = 256;
/// Most waypoints in one path: the hop limit is 7 relays (spec §4.4).
pub const MAX_WAYPOINTS: usize = 6;
/// Default TCP and UDP port (spec §2.4).
pub const DEFAULT_PORT: u16 = 11010;
/// Default virtual interface MTU (spec §2.4).
pub const DEFAULT_MTU: u16 = 1380;
/// Smallest accepted MTU: the IPv6 minimum.
pub const MIN_MTU: u16 = 1280;
/// Largest accepted MTU.
pub const MAX_MTU: u16 = 9000;
/// Longest host name: one DNS label.
pub const MAX_HOSTNAME_BYTES: usize = 63;

/// One mesh node as it appears in the config. The secret is injected from
/// the Keychain like the other protocols' passwords. Has no `Debug`: it
/// holds the secret.
/// The outbound's own fields; the registration layer removes the outbound
/// `type` and `tag` before parsing, so anything else unknown is an error.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshConfig {
    pub config_version: u32,
    pub network: NetworkConfig,
    pub node: NodeConfig,
    pub peers: Vec<PeerConfig>,
    #[serde(default)]
    pub subnets: SubnetsConfig,
    #[serde(default)]
    pub routing: RoutingConfig,
    /// Intranet names (requirement R28, spec §15.9.2); absent: off.
    #[serde(default)]
    pub dns: Option<DnsConfig>,
    /// The external network bridge (spec §15.12): Linux full nodes only.
    #[serde(default)]
    pub external_bridge: Option<ExternalBridgeConfig>,
    /// Host groups of the network (spec §15.7, requirements R21, R25, R26).
    #[serde(default)]
    pub host_groups: Vec<HostGroupConfig>,
    /// Display information for external network addresses (requirement
    /// R36, spec §15.12, `mesh-module.md`): only labels `subnets[]` of the
    /// snapshot, never routes, advertisements or access control.
    #[serde(default)]
    pub external_routes: Vec<ExternalRouteConfig>,
    /// Region display information (spec §15.6 rule 8, `mesh-module.md`):
    /// only labels the snapshot, never routes, advertisements or access
    /// control. `null` and absent both mean none.
    #[serde(default)]
    pub region_info: Option<RegionInfoConfig>,
    /// Expiring regional address allocation evidence (R29); absent or null is unknown.
    #[serde(default)]
    pub address_allocations: Option<AddressAllocationsConfig>,
}

/// Most `region_info.directory` entries.
pub const MAX_REGION_DIRECTORY: usize = 256;
/// Most `region_info.border_addresses`.
pub const MAX_BORDER_ADDRESSES: usize = 64;

/// The `region_info` section as the config lists it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegionInfoConfig {
    /// Region code of this network.
    pub code: String,
    /// Every region of the deployment, this one included.
    pub directory: Vec<RegionEntryConfig>,
    /// Virtual addresses of this region's border nodes.
    pub border_addresses: Vec<String>,
}

/// One `region_info.directory` entry as the config lists it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegionEntryConfig {
    pub code: String,
    /// The region's virtual subnet, in canonical CIDR text.
    pub subnet: String,
}

/// A validated `region_info` section: display only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegionInfo {
    pub code: String,
    pub directory: Vec<RegionEntry>,
    pub border_addresses: Vec<Ipv4Addr>,
}

/// A validated `region_info.directory` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegionEntry {
    pub code: String,
    /// The region's virtual subnet, host bits zero.
    pub subnet: IpNet,
}

/// Most `external_routes` entries one network may list.
pub const MAX_EXTERNAL_ROUTES: usize = 256;
/// Longest display name of an external route, in characters.
pub const MAX_EXTERNAL_ROUTE_NAME_CHARS: usize = 64;

/// One `external_routes` entry as the config lists it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalRouteConfig {
    /// The address range, in canonical CIDR text.
    pub cidr: String,
    /// Instance ID of the bridge node.
    pub bridge: String,
    /// Display name; absent: none.
    #[serde(default)]
    pub name: Option<String>,
}

/// A validated `external_routes` entry: display only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalRoute {
    /// The address range, host bits zero.
    pub cidr: IpNet,
    /// Instance ID of the bridge node, as configured; not a member `id`.
    pub bridge: String,
    pub name: Option<String>,
}

/// Most host groups one network may list.
pub const MAX_HOST_GROUPS: usize = 256;
/// Longest instance ID (`^[0-9A-Za-z][0-9A-Za-z-]{0,63}$`, spec §1).
pub const MAX_INSTANCE_ID_BYTES: usize = 64;

/// One host group as the config lists it: virtual machines on one host
/// behind a gateway node, using a group address range outside every
/// virtual subnet (spec §15.7).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostGroupConfig {
    /// The group address range.
    pub cidr: String,
    /// Instance ID of the gateway: the device's `instance_id`.
    pub gateway: String,
    /// Instance ID of the standby gateway, which advertises the range only
    /// while no other reachable member does.
    #[serde(default)]
    pub backup_gateway: Option<String>,
}

/// A validated host group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostGroup {
    /// The group address range, host bits zero.
    pub cidr: IpNet,
    pub gateway: String,
    pub backup_gateway: Option<String>,
}

/// New host groups for a running node, with the ranges among them this
/// machine cannot carry ([`MeshSettings::withheld_groups`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostGroupUpdate {
    pub groups: Vec<HostGroup>,
    pub withheld: Vec<IpNet>,
}

/// What this node is for a host group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GatewayRole {
    /// The gateway: advertises the range whenever it runs.
    Gateway,
    /// The standby gateway: advertises the range only while no other
    /// reachable member does (spec §15.7 rule 5).
    Backup,
}

/// Format characters that draw nothing: a name made only of them (and
/// whitespace) looks blank in a UI.
fn invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2060}'..='\u{2064}'
            | '\u{FEFF}'
    )
}

/// Whether `id` is an instance ID as the management API gives it:
/// `^[0-9A-Za-z][0-9A-Za-z-]{0,63}$`.
pub fn valid_instance_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_INSTANCE_ID_BYTES
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

/// Refuses a `to_subnet` path inside a host group range with a longer
/// prefix: the members of a group follow the gateway's path and a path can
/// only name the whole range or a wider network (spec §15.7 rule 7,
/// §17.2.2, requirement R25). Used for the config and for every
/// replacement of the path list.
pub fn check_paths_against_host_groups(
    paths: &[CustomPath],
    groups: &[HostGroup],
) -> Result<(), &'static str> {
    for path in paths {
        if let PathTarget::Subnet(subnet) = path.target {
            if groups
                .iter()
                .any(|group| group.cidr.covers(&subnet) && subnet.prefix() > group.cidr.prefix())
            {
                return Err(
                    "mesh path to_subnet is inside a host group range; members of a host group follow the gateway's path",
                );
            }
        }
    }
    Ok(())
}

/// The virtual network; every node of it must agree on all of these.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    /// Used byte for byte in the network digest (spec §6.3).
    pub name: String,
    #[serde(deserialize_with = "secret_text")]
    pub secret: Zeroizing<String>,
    /// `managed`, the default: one of our region networks, which always use
    /// the secure mode (spec §5.2, §15.11, requirement R30). `legacy`: an
    /// existing network joined during migration, typically the old-network
    /// instance of a bridge node; only this kind may use the default mode or
    /// no encryption.
    #[serde(default)]
    pub kind: NetworkKind,
    /// The secure mode (`true`) or the default handshake without forward
    /// secrecy (`false`). All nodes of a network use the same mode and there
    /// is no fallback (spec §5.2). Absent: `true` for managed networks,
    /// `false` for legacy ones.
    #[serde(default)]
    pub secure_mode: Option<bool>,
    /// Cipher of the default handshake mode (spec §7.1). `none` turns
    /// encryption off and must be chosen explicitly.
    #[serde(default)]
    pub cipher: Cipher,
    /// Secure-mode static keys of our nodes in this network, standard
    /// Base64 of 32 bytes each (spec §8.3.1). A managed network admits only
    /// these and waits while the list is absent, empty or lacks this
    /// node's own key. Legacy networks use it only to tell implementations
    /// apart.
    #[serde(default)]
    pub native_keys: Option<Vec<String>>,
}

/// Who runs a network (spec §15.11).
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NetworkKind {
    /// Ours: secure mode only, never unencrypted.
    #[default]
    Managed,
    /// An existing network kept during migration.
    Legacy,
}

/// This node.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    /// IPv4 address with prefix, for example `10.144.144.5/24`; the prefix
    /// is the virtual subnet. Empty or absent: the kernel chooses it
    /// (spec §15.10.3; [`MeshConfig::validate_profile_auto`] only).
    #[serde(default)]
    pub address: String,
    /// IPv6 address with prefix, or `auto` to have it chosen.
    #[serde(default)]
    pub address_v6: Option<String>,
    /// Absent: the platform's role (full on desktop and server, access on
    /// phones). Phones are always access nodes (requirement R10).
    #[serde(default)]
    pub role: Option<Role>,
    /// Listening sockets; full nodes only.
    #[serde(default)]
    pub listen: Vec<ListenConfig>,
    /// STUN servers (`host:port`, `[v6]:port`) this node asks for its NAT
    /// mapping besides its connected neighbours' UDP listening ports (spec
    /// §20.1). None are built in; absent or empty: only the neighbours.
    #[serde(default)]
    pub stun: Vec<String>,
    /// Whether this node takes part in direct connection and hole punching
    /// beyond its configured peers (spec §20, "我方设计"). Absent: `true`.
    /// `false`: it makes no direct attempts, sends and answers no punch
    /// requests, answers no STUN, uses no peer as a STUN server and
    /// announces `disable_p2p`; relayed and configured-peer traffic is
    /// unaffected.
    #[serde(default)]
    pub p2p: Option<bool>,
    /// The name other nodes and the intranet DNS show (requirement R28): one
    /// DNS label. Absent: the system host name, read when the node starts.
    #[serde(default)]
    pub hostname: Option<String>,
    /// Virtual interface MTU, [`MIN_MTU`] to [`MAX_MTU`]. Absent: [`DEFAULT_MTU`].
    #[serde(default)]
    pub mtu: Option<u16>,
    /// Whether this node relays for other nodes. Absent: `true` on full
    /// nodes. Access nodes never relay, so `true` is refused there. A node
    /// that does not relay is still reachable as a destination.
    #[serde(default)]
    pub relay: Option<bool>,
    /// Whether this node serves as a waypoint of other nodes' custom paths
    /// (spec §17.2.4). Absent: `false`. Needs `relay`, so `true` is refused
    /// on access nodes and with `relay: false`.
    #[serde(default)]
    pub waypoint_relay: Option<bool>,
    /// This node's secure-mode static private key for the network, standard
    /// Base64 of 32 bytes, injected from the system key store like the
    /// secret and never written out. Absent: the caller keeps one.
    #[serde(default, deserialize_with = "optional_secret_text")]
    pub private_key: Option<Zeroizing<String>>,
    /// This device's instance ID (spec §1), for the embedded engine, which
    /// has no state directory: the client makes it once and gives the same
    /// value in every network's config (`mesh-module.md`). Node programs
    /// with a state directory replace it with their own.
    #[serde(default)]
    pub instance_id: Option<String>,
    #[serde(default)]
    pub bidirectional_waypoint: WaypointConfig,
    // New fields go last: node configs are also read in positional form
    // (see the instance-ID preflight test), so order is part of the layout.
    /// CIDR of the automatic addresses, by family; see [`auto_address`].
    #[serde(default)]
    pub auto_network: Option<String>,
    #[serde(default)]
    pub auto_network_v6: Option<String>,
}

/// Secret text, wiped from memory when dropped.
fn secret_text<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(deserializer).map(Zeroizing::new)
}

fn optional_secret_text<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Zeroizing<String>>, D::Error> {
    Option::<String>::deserialize(deserializer).map(|text| text.map(Zeroizing::new))
}

/// What a node does for others (spec §1.3, requirement R10).
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Listens, relays for other nodes and may advertise local subnets.
    Full,
    /// Connects out only; never relays and never advertises subnets.
    Access,
}

/// Whether this build runs on a phone, where nodes are access nodes only
/// (requirement R10).
pub const IS_PHONE: bool = cfg!(any(target_os = "ios", target_os = "android"));

impl Role {
    /// The role of this platform when the config names none.
    pub fn platform_default() -> Self {
        Self::default_for(IS_PHONE)
    }

    /// Whether this platform may run as a full node.
    pub fn platform_allows_full() -> bool {
        Self::allowed(Role::Full, IS_PHONE)
    }

    /// The role when the config names none, on a phone or elsewhere.
    pub fn default_for(phone: bool) -> Self {
        if phone {
            Role::Access
        } else {
            Role::Full
        }
    }

    /// Whether `role` may run on a phone or elsewhere.
    pub fn allowed(role: Role, phone: bool) -> bool {
        role == Role::Access || !phone
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ListenConfig {
    #[serde(default)]
    pub transport: Transport,
    /// Absent: [`DEFAULT_PORT`].
    #[serde(default = "default_port")]
    pub port: u16,
    /// Absent: every address.
    #[serde(default)]
    pub address: Option<IpAddr>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    /// IP address or host name.
    pub server: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub transport: Transport,
}

fn default_port() -> u16 {
    DEFAULT_PORT
}

/// Transports of the first version (spec §3.1, §3.2).
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    #[default]
    Tcp,
    Udp,
}

/// Cipher of the default handshake mode (spec §7.1). The unauthenticated
/// XOR mode is not offered: a config naming it fails validation with a
/// message saying it is insecure.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
pub enum Cipher {
    /// No encryption at all (spec §7.1, requirement R14). Only when the
    /// config says so explicitly; such a network is shown as unencrypted and
    /// the plaintext checks of spec §7.6 cannot apply. Without it, this node
    /// drops the plaintext traffic of such a network.
    #[serde(rename = "none")]
    None,
    /// AES-128-GCM.
    #[default]
    #[serde(rename = "aes-gcm")]
    Aes128Gcm,
    /// AES-256-GCM.
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
    /// ChaCha20-Poly1305.
    #[serde(rename = "chacha20", alias = "chacha20-poly1305")]
    ChaCha20Poly1305,
    /// The unauthenticated XOR mode (spec §7.1). Recognised only so that
    /// validation can say why it is refused; never used.
    #[serde(rename = "xor")]
    Xor,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubnetsConfig {
    /// Limits which advertised subnets this node uses. Empty: every
    /// intranet subnet. Never widens the intranet scope of [`crate::scope`].
    #[serde(default)]
    pub accept: Vec<String>,
    /// Local subnets this node offers to the network; full nodes only.
    #[serde(default)]
    pub advertise: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingConfig {
    #[serde(default)]
    pub policy: RoutePolicy,
    /// Limits which routes go into the operating system's routing table.
    /// Absent: every accepted route. Present: only routes inside one of
    /// these networks; the others still work inside the mesh and are shown.
    #[serde(default)]
    pub system_routes: Option<Vec<String>>,
    #[serde(default)]
    pub paths: Vec<PathConfig>,
}

/// Relay choice for this node's own packets (spec §13).
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RoutePolicy {
    /// Fewest hops.
    #[default]
    Hops,
    /// Lowest latency.
    Latency,
}

/// One custom path (spec §17, requirements R8, R9): traffic to a node or a
/// subnet goes through the listed waypoints, identified by their virtual
/// addresses. If a waypoint is unreachable the default route is used and
/// the status names it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathConfig {
    /// A node's virtual address.
    #[serde(default)]
    pub to_peer: Option<IpAddr>,
    /// An advertised subnet.
    #[serde(default)]
    pub to_subnet: Option<String>,
    pub via: Vec<IpAddr>,
    /// 请求双向转发，缺省为 false。
    #[serde(default)]
    pub bidirectional: bool,
}

/// Where a path leads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathTarget {
    Peer(IpAddr),
    Subnet(IpNet),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomPath {
    pub target: PathTarget,
    /// Virtual addresses of the waypoints, first hop first.
    pub via: Vec<IpAddr>,
    /// 是否请求双向转发。
    pub bidirectional: bool,
}

/// Where a bootstrap peer listens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerEndpoint {
    pub server: String,
    pub port: u16,
    pub transport: Transport,
}

/// The handshake mode of a network (spec §5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityMode {
    /// The default handshake, which has no forward secrecy. Sessions in this
    /// mode are reported as such so the interface can mark them.
    Default,
    /// The secure mode, with forward secrecy.
    ForwardSecrecy,
}

impl SecurityMode {
    pub fn has_forward_secrecy(self) -> bool {
        self == SecurityMode::ForwardSecrecy
    }
}

impl MeshSettings {
    /// Copy the settings shown in snapshots and alerts without changing the
    /// running network.
    pub fn copy_display_settings_from(&mut self, source: &Self) {
        self.external_routes.clone_from(&source.external_routes);
        self.region_info.clone_from(&source.region_info);
        self.address_allocations
            .clone_from(&source.address_allocations);
    }

    /// Reapplying the same evidence to the same network and subnet keeps
    /// its original monotonic deadline.
    pub fn retain_address_allocations_from(&mut self, previous: &Self) {
        if self.network_name == previous.network_name
            && self.address.trunc() == previous.address.trunc()
            && self.address_allocations == previous.address_allocations
        {
            self.address_allocations
                .clone_from(&previous.address_allocations);
        }
    }

    /// Whether traffic is encrypted at all; `false` only with an explicit
    /// `cipher: none` (requirement R14).
    pub fn encrypted(&self) -> bool {
        self.security == SecurityMode::ForwardSecrecy || self.cipher != Cipher::None
    }
}

/// Validated settings. Has no `Debug`: it holds the secret. Equality
/// tells the management API whether a network's settings changed; see the
/// `PartialEq` impl for how the node's own addresses are compared.
#[derive(Clone)]
pub struct MeshSettings {
    pub network_name: String,
    pub network_secret: Zeroizing<String>,
    pub kind: NetworkKind,
    pub security: SecurityMode,
    pub cipher: Cipher,
    /// This node's IPv4 address; [`IpNet::trunc`] is the virtual subnet.
    pub address: IpNet,
    pub address_v6: Option<IpNet>,
    /// Families whose address the kernel chooses; `address` and
    /// `address_v6` hold no address for them until it is installed.
    pub auto_address: Option<AutoAddress>,
    pub role: Role,
    /// `None`: the system host name.
    pub hostname: Option<String>,
    pub mtu: u16,
    /// Whether this node relays for others; always `false` on access nodes.
    pub relay: bool,
    pub waypoint_relay: bool,
    pub bidirectional_waypoint: BidirectionalWaypoint,
    pub listen: Vec<ListenConfig>,
    /// The `node.stun` servers, `host:port` each.
    pub stun: Vec<String>,
    /// `node.p2p` (absent: `true`); see [`NodeConfig::p2p`].
    pub p2p: bool,
    pub peers: Vec<PeerEndpoint>,
    /// Masked networks; empty means no extra limit.
    pub accept_subnets: Vec<IpNet>,
    /// Masked networks this node advertises.
    pub advertise_subnets: Vec<IpNet>,
    pub route_policy: RoutePolicy,
    /// `None`: every accepted route goes into the system routing table.
    pub system_routes: Option<Vec<IpNet>>,
    pub paths: Vec<CustomPath>,
    /// Decoded `network.native_keys`; `None` when absent.
    pub native_keys: Option<Vec<[u8; 32]>>,
    /// Decoded `node.private_key`, wiped when dropped. On the heap, so
    /// that moving the settings (into a box, a registry entry, a clone's
    /// slot) moves a pointer and leaves no copy of the key behind.
    pub private_key: Option<Box<Zeroizing<[u8; 32]>>>,
    /// The `dns` section; names are off without one.
    pub dns: DnsSettings,
    /// Host groups of the network (spec §15.7).
    pub host_groups: Vec<HostGroup>,
    /// This device's instance ID, set by the node program that runs the
    /// network (not part of the config); it tells which host groups this
    /// node is a gateway of. `None`: none.
    pub instance_id: Option<String>,
    /// Ranges of host groups this node is a gateway of but cannot carry
    /// (the host does not forward, or no interface of it is on the range),
    /// set by the node program that runs the network (not part of the
    /// config). The node acts as no gateway for them: it neither
    /// advertises nor stands in for them, so their traffic is not drawn
    /// to a host that drops it (requirement R10).
    pub withheld_groups: Vec<IpNet>,
    /// The checked `external_bridge` section; its routes are also in
    /// `advertise_subnets`.
    pub external_bridge: Option<ExternalBridge>,
    /// The `external_routes` section: display only (snapshot
    /// `subnets[].kind = external`).
    pub external_routes: Vec<ExternalRoute>,
    /// The `region_info` section: display only (snapshot `regions[]`,
    /// `role = border`, `subnets[].kind = summary`).
    pub region_info: Option<RegionInfo>,
    /// The `address_allocations` section: display and alert evidence only.
    pub address_allocations: Option<Arc<AddressAllocations>>,
}

/// Field by field, except that the node's own addresses compare as written:
/// [`IpNet`] equality compares masked networks, and a new address inside
/// the same subnet is a changed setting. Every field is named, so a new one
/// cannot be left out of the comparison.
impl PartialEq for MeshSettings {
    fn eq(&self, other: &Self) -> bool {
        let Self {
            network_name,
            network_secret,
            kind,
            security,
            cipher,
            address,
            address_v6,
            auto_address,
            role,
            hostname,
            mtu,
            relay,
            waypoint_relay,
            bidirectional_waypoint,
            listen,
            stun,
            p2p,
            peers,
            accept_subnets,
            advertise_subnets,
            route_policy,
            system_routes,
            paths,
            native_keys,
            private_key,
            dns,
            external_bridge,
            host_groups,
            instance_id,
            withheld_groups,
            external_routes,
            region_info,
            address_allocations,
        } = self;
        let exact = |net: &IpNet| (net.address(), net.prefix());
        *network_name == other.network_name
            && *network_secret == other.network_secret
            && *kind == other.kind
            && *security == other.security
            && *cipher == other.cipher
            && exact(address) == exact(&other.address)
            && address_v6.as_ref().map(exact) == other.address_v6.as_ref().map(exact)
            && *auto_address == other.auto_address
            && *role == other.role
            && *hostname == other.hostname
            && *mtu == other.mtu
            && *relay == other.relay
            && *waypoint_relay == other.waypoint_relay
            && *bidirectional_waypoint == other.bidirectional_waypoint
            && *listen == other.listen
            && *stun == other.stun
            && *p2p == other.p2p
            && *peers == other.peers
            && *accept_subnets == other.accept_subnets
            && *advertise_subnets == other.advertise_subnets
            && *route_policy == other.route_policy
            && *system_routes == other.system_routes
            && *paths == other.paths
            && *native_keys == other.native_keys
            && *private_key == other.private_key
            && *dns == other.dns
            && *external_bridge == other.external_bridge
            && *host_groups == other.host_groups
            && *instance_id == other.instance_id
            && *withheld_groups == other.withheld_groups
            && *external_routes == other.external_routes
            && *region_info == other.region_info
            && *address_allocations == other.address_allocations
    }
}

impl Eq for MeshSettings {}

impl MeshSettings {
    /// A managed network waits, without links, interface or routes, while
    /// its native key list is absent, empty or lacks `own_public`, the
    /// node's static public key (spec §8.3.1 rule 1). Legacy networks never
    /// wait.
    pub fn waits_for_native_keys(&self, own_public: &[u8; 32]) -> bool {
        self.kind == NetworkKind::Managed
            && !self
                .native_keys
                .as_ref()
                .is_some_and(|keys| keys.contains(own_public))
    }

    /// Whether a peer with `key` is admitted (spec §8.3.1): in a managed
    /// network only keys on the list; in a legacy network every key.
    pub fn admits(&self, key: &[u8; 32]) -> bool {
        self.kind != NetworkKind::Managed
            || self
                .native_keys
                .as_ref()
                .is_some_and(|keys| keys.contains(key))
    }

    /// The host groups this node is the gateway or the standby gateway
    /// of, with its role. Empty for access nodes, which never advertise.
    pub fn gateway_groups(&self) -> Vec<(&HostGroup, GatewayRole)> {
        let Some(id) = self.instance_id.as_deref() else {
            return Vec::new();
        };
        if self.role != Role::Full {
            return Vec::new();
        }
        self.host_groups
            .iter()
            .filter(|group| !self.withheld_groups.contains(&group.cidr))
            .filter_map(|group| {
                if group.gateway == id {
                    Some((group, GatewayRole::Gateway))
                } else if group.backup_gateway.as_deref() == Some(id) {
                    Some((group, GatewayRole::Backup))
                } else {
                    None
                }
            })
            .collect()
    }

    /// `subnets.advertise` without the host group ranges: a range is
    /// advertised by its gateways only, whatever a node's own list says.
    pub fn plain_advertised(&self) -> Vec<IpNet> {
        self.advertise_subnets
            .iter()
            .filter(|subnet| !self.host_groups.iter().any(|group| group.cidr == **subnet))
            .copied()
            .collect()
    }

    /// `subnets.advertise` (without group ranges) and the ranges of the
    /// groups this node is a gateway of share route information field 5,
    /// which holds at most [`MAX_SUBNETS`] entries together.
    pub fn check_advertised_total(&self) -> Result<(), &'static str> {
        if self.plain_advertised().len() + self.gateway_groups().len() > MAX_SUBNETS {
            return Err(
                "mesh subnets.advertise (with external_bridge.routes) and the host group ranges this node is a gateway of exceed 256 together",
            );
        }
        Ok(())
    }

    /// The subnets this node carries traffic for: its own advertised
    /// subnets and the ranges of the host groups it is a gateway or standby
    /// gateway of, whether or not it advertises them at the moment. The
    /// host forwards for these and the node accepts packets from them.
    pub fn carried_subnets(&self) -> Vec<IpNet> {
        let mut carried = self.plain_advertised();
        for (group, _) in self.gateway_groups() {
            if !carried.contains(&group.cidr) {
                carried.push(group.cidr);
            }
        }
        carried
    }

    fn in_virtual_subnet(&self, address: IpAddr) -> bool {
        self.virtual_subnets()
            .iter()
            .any(|subnet| subnet.is_host(address))
    }
}

/// Most keys `network.native_keys` may list: one per node of the largest
/// network (spec §12.4).
pub const MAX_NATIVE_KEYS: usize = 4096;

/// Decodes standard Base64 with padding (RFC 4648 §4) of exactly 32 bytes.
fn decode_key(text: &str) -> Option<Zeroizing<[u8; 32]>> {
    use base64::Engine as _;
    let bytes = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(text)
            .ok()?,
    );
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(bytes.get(..32).filter(|_| bytes.len() == 32)?);
    Some(key)
}

/// Decodes a private key straight into its heap slot: no copy of it is
/// made on the way.
fn decode_private_key(text: &str) -> Option<Box<Zeroizing<[u8; 32]>>> {
    use base64::Engine as _;
    let bytes = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(text)
            .ok()?,
    );
    let mut key = Box::new(Zeroizing::new([0u8; 32]));
    key.copy_from_slice(bytes.get(..32).filter(|_| bytes.len() == 32)?);
    Some(key)
}

/// Encodes a static public key the way the status and `native_keys` do.
pub fn encode_key(key: &[u8; 32]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(key)
}

impl MeshConfig {
    pub fn validate(self) -> Result<MeshSettings, &'static str> {
        self.validate_with(false)
    }

    /// Like [`validate`](Self::validate), and accepts automatic addresses
    /// for a user-added network. Release builds keep calling `validate`
    /// until interop case I22 passes (spec §15.10.3 item 4).
    pub fn validate_profile_auto(self) -> Result<MeshSettings, &'static str> {
        self.validate_with(true)
    }

    fn validate_with(self, allow_auto: bool) -> Result<MeshSettings, &'static str> {
        if self.config_version != CONFIG_VERSION {
            return Err("mesh config_version is not supported by this build");
        }

        let network = self.network;
        if network.name.trim().is_empty() {
            return Err("mesh network name is empty");
        }
        if network.name.len() > MAX_NETWORK_NAME_BYTES {
            return Err("mesh network name is too long");
        }
        if network.name.chars().any(char::is_control) {
            return Err("mesh network name contains control characters");
        }
        if network.secret.is_empty() {
            return Err("mesh network secret is empty");
        }
        if network.cipher == Cipher::Xor {
            return Err("mesh cipher xor is insecure (no authentication) and is not supported");
        }
        let secure_mode = network
            .secure_mode
            .unwrap_or(network.kind == NetworkKind::Managed);
        if network.kind == NetworkKind::Managed && !secure_mode {
            return Err("mesh managed networks always use secure_mode");
        }
        if secure_mode && network.cipher == Cipher::None {
            return Err(
                "mesh secure_mode always encrypts; cipher none applies to the default mode only",
            );
        }

        let node = self.node;
        let auto_address::Parsed {
            address,
            address_v6,
            auto,
        } = auto_address::parse(&node, allow_auto, network.kind)?;

        let role = node.role.unwrap_or_else(Role::platform_default);
        if !Role::allowed(role, IS_PHONE) {
            return Err("mesh full nodes are not available on this platform");
        }
        if role == Role::Access && !node.listen.is_empty() {
            return Err("mesh access nodes do not listen");
        }
        let relay = match (role, node.relay) {
            (Role::Access, Some(true)) => return Err("mesh access nodes do not relay"),
            (Role::Access, _) => false,
            (Role::Full, relay) => relay.unwrap_or(true),
        };
        let waypoint_relay = node.waypoint_relay.unwrap_or(false);
        if waypoint_relay && !relay {
            return Err("mesh node waypoint_relay needs relay");
        }
        let mtu = node.mtu.unwrap_or(DEFAULT_MTU);
        if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
            return Err("mesh node mtu is out of range");
        }
        if let Some(hostname) = &node.hostname {
            if !is_dns_label(hostname) {
                return Err("mesh node hostname is not a DNS label");
            }
        }
        let mut seen = HashSet::new();
        for listen in &node.listen {
            if listen.port == 0 {
                return Err("mesh listen port is 0");
            }
            if !seen.insert((listen.transport, listen.port, listen.address)) {
                return Err("mesh listen entries repeat");
            }
        }

        if node.stun.len() > MAX_STUN {
            return Err("mesh node stun lists too many servers");
        }
        let mut stun: Vec<String> = Vec::with_capacity(node.stun.len());
        for server in &node.stun {
            let server = server.trim();
            if !is_stun_server(server) {
                return Err("mesh node stun server is not host:port");
            }
            if !stun.iter().any(|known| known == server) {
                stun.push(server.to_owned());
            }
        }

        // A full node that listens may wait for others to connect (a hub);
        // every other node needs somewhere to connect to.
        if self.peers.is_empty() && (role == Role::Access || node.listen.is_empty()) {
            return Err("mesh needs at least one peer, or a full node that listens");
        }
        if self.peers.len() > MAX_PEERS {
            return Err("mesh lists too many peers");
        }
        let mut peers = Vec::with_capacity(self.peers.len());
        for peer in self.peers {
            let server = peer.server.trim();
            if server.is_empty() {
                return Err("mesh peer server is empty");
            }
            if peer.port == 0 {
                return Err("mesh peer port is 0");
            }
            peers.push(PeerEndpoint {
                server: server.to_owned(),
                port: peer.port,
                transport: peer.transport,
            });
        }

        let accept_subnets = intranet_subnets(&self.subnets.accept, "mesh subnets.accept")?;
        let advertise_subnets =
            intranet_subnets(&self.subnets.advertise, "mesh subnets.advertise")?;
        if role == Role::Access && !advertise_subnets.is_empty() {
            return Err("mesh access nodes do not advertise subnets");
        }
        // Spec §15.12: a Linux full node only. The routes join this node's
        // advertisement (field 5) under the checks below; the single
        // addresses inside the overlay ranges are allowed for the bridge
        // only, `subnets.advertise` itself stays as strict as before.
        let mut advertise_subnets = advertise_subnets;
        let external_bridge = match &self.external_bridge {
            None => None,
            Some(section) => {
                if role != Role::Full || !cfg!(target_os = "linux") {
                    return Err("external_bridge_not_supported");
                }
                let bridge = section.validate().map_err(|error| error.reason())?;
                for route in bridge.routes() {
                    if !advertise_subnets.contains(route) {
                        advertise_subnets.push(*route);
                    }
                }
                Some(bridge)
            }
        };
        let system_routes = match &self.routing.system_routes {
            None => None,
            Some(texts) => Some(intranet_subnets(texts, "mesh routing.system_routes")?),
        };

        let native_keys = match &network.native_keys {
            None => None,
            Some(texts) => {
                if texts.len() > MAX_NATIVE_KEYS {
                    return Err("mesh network native_keys lists too many keys");
                }
                let mut keys = Vec::with_capacity(texts.len());
                let mut seen = HashSet::with_capacity(texts.len());
                for text in texts {
                    let key = decode_key(text)
                        .ok_or("mesh network native_keys entry is not Base64 of 32 bytes")?;
                    if seen.insert(*key) {
                        keys.push(*key);
                    }
                }
                Some(keys)
            }
        };
        if let Some(id) = &node.instance_id {
            if !valid_instance_id(id) {
                return Err("mesh node instance_id is not an instance ID");
            }
        }
        let private_key = match &node.private_key {
            None => None,
            Some(text) => Some(
                decode_private_key(text)
                    .ok_or("mesh node private_key is not Base64 of 32 bytes")?,
            ),
        };

        let virtual_subnets = auto_address::subnets(address, address_v6, auto.as_ref());
        let dns = match self.dns {
            None => DnsSettings::default(),
            Some(dns) => dns.validate(&virtual_subnets)?,
        };
        let address_allocations = self
            .address_allocations
            .map(|section| section.validate(network.kind, address, SystemTime::now()))
            .transpose()?
            .map(Arc::new);

        let mut settings = MeshSettings {
            network_name: network.name,
            network_secret: network.secret,
            kind: network.kind,
            security: if secure_mode {
                SecurityMode::ForwardSecrecy
            } else {
                SecurityMode::Default
            },
            cipher: network.cipher,
            address,
            address_v6,
            auto_address: auto,
            role,
            hostname: node.hostname.or_else(system_hostname),
            mtu,
            relay,
            waypoint_relay,
            bidirectional_waypoint: BidirectionalWaypoint::default(),
            listen: node.listen,
            stun,
            p2p: node.p2p.unwrap_or(true),
            peers,
            accept_subnets,
            advertise_subnets,
            route_policy: self.routing.policy,
            system_routes,
            paths: Vec::new(),
            native_keys,
            private_key,
            dns,
            host_groups: Vec::new(),
            instance_id: node.instance_id,
            withheld_groups: Vec::new(),
            external_bridge,
            external_routes: Vec::new(),
            region_info: None,
            address_allocations,
        };
        settings.region_info = region_info(self.region_info.as_ref(), &settings)?;
        if let Some(bridge) = &settings.external_bridge {
            // The mesh interface is named at start; [`ExternalBridge`] is
            // checked against it again then.
            bridge
                .check_mesh("", &settings.virtual_subnets(), &settings.local_addresses())
                .map_err(|error| error.reason())?;
        }
        if advertise_subnets_overlap_virtual(&settings) {
            return Err("mesh subnets.advertise overlaps the virtual subnet");
        }
        settings.host_groups = host_groups(&self.host_groups, &settings)?;
        settings.external_routes =
            external_routes(&self.external_routes, &settings.virtual_subnets())?;

        settings.check_advertised_total()?;
        auto_address::check_eligible(&settings)?;
        settings.paths = validate_paths(self.routing.paths, &settings)?;
        settings.bidirectional_waypoint = node.bidirectional_waypoint.validate(&settings)?;
        Ok(settings)
    }
}

/// `host:port` or `[v6]:port` with a port from 1 and a host that is an IP
/// address or a plausible name (letters, digits, `-`, `.`; at most 253
/// bytes).
fn is_stun_server(text: &str) -> bool {
    let Some((host, port)) = text.rsplit_once(':') else {
        return false;
    };
    if !port.parse::<u16>().is_ok_and(|port| port != 0) {
        return false;
    }
    if let Some(inner) = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
    {
        return inner.parse::<std::net::Ipv6Addr>().is_ok();
    }
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.')
}

/// Validates a `routing.paths` list against `settings` (spec §17.2.2):
/// the rules of the configuration and of `mesh_set_paths`, with the same
/// error strings. The list is used as given on success.
pub fn validate_paths(
    paths: Vec<PathConfig>,
    settings: &MeshSettings,
) -> Result<Vec<CustomPath>, &'static str> {
    if paths.len() > MAX_PATHS {
        return Err("mesh routing lists too many paths");
    }
    let mut targets = HashSet::new();
    let mut custom = Vec::new();
    for path in paths {
        let target = match (path.to_peer, path.to_subnet.as_deref()) {
            (Some(peer), None) => {
                if !settings.in_virtual_subnet(peer) || settings.local_addresses().contains(&peer) {
                    return Err("mesh path to_peer is not another node's virtual address");
                }
                PathTarget::Peer(peer)
            }
            (None, Some(text)) => {
                let subnet = IpNet::parse(text).ok_or("mesh path to_subnet is not a network")?;
                if !is_intranet_network(&subnet) || subnet.prefix() == 0 {
                    return Err("mesh path to_subnet is outside the intranet ranges");
                }
                if settings
                    .virtual_subnets()
                    .iter()
                    .any(|virtual_subnet| virtual_subnet.overlaps(&subnet))
                {
                    return Err("mesh path to_subnet overlaps the virtual subnet");
                }
                PathTarget::Subnet(subnet.trunc())
            }
            _ => return Err("mesh path needs exactly one of to_peer and to_subnet"),
        };
        if !targets.insert(target) {
            return Err("mesh routing has two paths to the same target");
        }
        if path.via.is_empty() {
            return Err("mesh path via is empty");
        }
        if path.via.len() > MAX_WAYPOINTS {
            return Err("mesh path via has too many waypoints");
        }
        let mut waypoints = HashSet::new();
        for waypoint in &path.via {
            if !settings.in_virtual_subnet(*waypoint)
                || settings.local_addresses().contains(waypoint)
            {
                return Err("mesh path waypoint is not another node's virtual address");
            }
            if !waypoints.insert(*waypoint) || target == PathTarget::Peer(*waypoint) {
                return Err("mesh path repeats a node");
            }
        }
        custom.push(CustomPath {
            target,
            via: path.via,
            bidirectional: path.bidirectional,
        });
    }
    check_paths_against_host_groups(&custom, &settings.host_groups)?;
    Ok(custom)
}

mod path;
pub use path::paths_fit;

/// Validates `host_groups` (spec §15.7 rule 1): at most
/// [`MAX_HOST_GROUPS`]; each range an intranet network with its host bits
/// zero, outside this network's virtual subnets and the summary ranges in
/// this node's own `subnets.advertise` (an entry equal to the range is
/// allowed and only the gateways advertise it; the other regions' prefixes
/// a border node gets from the backbone are fitted at run time, see
/// [`crate::routes::RouteTable::set_border`]), and not overlapping another group;
/// gateways are instance IDs and the standby differs from the gateway.
fn host_groups(
    groups: &[HostGroupConfig],
    settings: &MeshSettings,
) -> Result<Vec<HostGroup>, &'static str> {
    if groups.len() > MAX_HOST_GROUPS {
        return Err("mesh host_groups lists too many groups");
    }
    let virtual_subnets = settings.virtual_subnets();
    let mut out: Vec<HostGroup> = Vec::with_capacity(groups.len());
    for group in groups {
        let cidr = IpNet::parse(&group.cidr).ok_or("mesh host_groups cidr is not a network")?;
        if cidr.trunc().address() != cidr.address() {
            return Err("mesh host_groups cidr has host bits set");
        }
        let cidr = cidr.trunc();
        if cidr.prefix() == 0 || !is_intranet_network(&cidr) {
            return Err("mesh host_groups cidr is outside the intranet ranges");
        }
        if virtual_subnets.iter().any(|own| own.overlaps(&cidr)) {
            return Err("mesh host_groups cidr overlaps the virtual subnet");
        }
        if settings
            .advertise_subnets
            .iter()
            .any(|subnet| subnet.overlaps(&cidr) && *subnet != cidr)
        {
            return Err("mesh host_groups cidr overlaps a subnet in subnets.advertise");
        }
        if out.iter().any(|other| other.cidr.overlaps(&cidr)) {
            return Err("mesh host_groups ranges overlap");
        }
        if !valid_instance_id(&group.gateway) {
            return Err("mesh host_groups gateway is not an instance ID");
        }
        if let Some(backup) = &group.backup_gateway {
            if !valid_instance_id(backup) {
                return Err("mesh host_groups backup_gateway is not an instance ID");
            }
            if *backup == group.gateway {
                return Err("mesh host_groups backup_gateway is the gateway");
            }
        }
        out.push(HostGroup {
            cidr,
            gateway: group.gateway.clone(),
            backup_gateway: group.backup_gateway.clone(),
        });
    }
    Ok(out)
}

/// Validates `external_routes` (`mesh-module.md`): at most
/// [`MAX_EXTERNAL_ROUTES`] entries; each `cidr` written in canonical form
/// (host bits zero, a single address as /32 or /128, exactly as the
/// snapshot writes it back) and listed once; `bridge` an instance ID;
/// `name`, when given, 1 to [`MAX_EXTERNAL_ROUTE_NAME_CHARS`] characters,
/// not blank and free of control and bidi control characters (the UI shows
/// it as is). Range rules follow spec §15.12 item 1: no default route and
/// no overlap with this network's `virtual_subnets`. The entries still only
/// label the snapshot.
fn external_routes(
    routes: &[ExternalRouteConfig],
    virtual_subnets: &[IpNet],
) -> Result<Vec<ExternalRoute>, &'static str> {
    if routes.len() > MAX_EXTERNAL_ROUTES {
        return Err("mesh external_routes lists too many routes");
    }
    let mut out: Vec<ExternalRoute> = Vec::with_capacity(routes.len());
    for route in routes {
        let cidr = IpNet::parse(&route.cidr)
            .filter(|cidr| cidr.to_string() == route.cidr)
            .ok_or("mesh external_routes cidr is not a canonical network")?;
        if cidr.prefix() == 0 {
            return Err("mesh external_routes cidr is a default route");
        }
        if virtual_subnets.iter().any(|own| own.overlaps(&cidr)) {
            return Err("mesh external_routes cidr overlaps the virtual subnet");
        }
        if out.iter().any(|other| other.cidr == cidr) {
            return Err("mesh external_routes lists a cidr twice");
        }
        if !valid_instance_id(&route.bridge) {
            return Err("mesh external_routes bridge is not an instance ID");
        }
        if let Some(name) = &route.name {
            let chars = name.chars().count();
            if chars == 0 || chars > MAX_EXTERNAL_ROUTE_NAME_CHARS {
                return Err("mesh external_routes name is not 1 to 64 characters");
            }
            // Bidi controls can reorder the text around a label in a UI.
            if name.chars().all(|c| c.is_whitespace() || invisible(c))
                || name.chars().any(|c| {
                    c.is_control() || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
                })
            {
                return Err("mesh external_routes name is blank or has control characters");
            }
        }
        out.push(ExternalRoute {
            cidr,
            bridge: route.bridge.clone(),
            name: route.name.clone(),
        });
    }
    Ok(out)
}

/// Validates `region_info` (`mesh-module.md`): region codes follow the
/// region ID rule; `directory` lists at most [`MAX_REGION_DIRECTORY`]
/// regions once each, subnets in canonical CIDR form, and the entry of
/// this region, when present, names this network's virtual subnet;
/// `border_addresses` are at most [`MAX_BORDER_ADDRESSES`] distinct IPv4
/// addresses inside the virtual subnet. Legacy networks take none.
fn region_info(
    info: Option<&RegionInfoConfig>,
    settings: &MeshSettings,
) -> Result<Option<RegionInfo>, &'static str> {
    use crate::backbone::region::RegionId;
    let Some(info) = info else {
        return Ok(None);
    };
    if settings.kind == NetworkKind::Legacy {
        return Err("mesh region_info needs a managed network");
    }
    if RegionId::parse(&info.code).is_none() {
        return Err("mesh region_info code is not a region ID");
    }
    if info.directory.len() > MAX_REGION_DIRECTORY {
        return Err("mesh region_info directory lists too many regions");
    }
    let mut directory: Vec<RegionEntry> = Vec::with_capacity(info.directory.len());
    for entry in &info.directory {
        if RegionId::parse(&entry.code).is_none() {
            return Err("mesh region_info directory code is not a region ID");
        }
        if directory.iter().any(|other| other.code == entry.code) {
            return Err("mesh region_info directory lists a code twice");
        }
        let subnet = IpNet::parse(&entry.subnet)
            .filter(|subnet| subnet.to_string() == entry.subnet)
            .ok_or("mesh region_info directory subnet is not a canonical network")?;
        if entry.code == info.code {
            let own = settings.address.trunc();
            if (subnet.address(), subnet.prefix()) != (own.address(), own.prefix()) {
                return Err(
                    "mesh region_info directory subnet of this region is not the virtual subnet",
                );
            }
        }
        directory.push(RegionEntry {
            code: entry.code.clone(),
            subnet,
        });
    }
    if info.border_addresses.len() > MAX_BORDER_ADDRESSES {
        return Err("mesh region_info lists too many border addresses");
    }
    let mut border_addresses: Vec<Ipv4Addr> = Vec::with_capacity(info.border_addresses.len());
    for text in &info.border_addresses {
        let address: Ipv4Addr = text
            .parse()
            .map_err(|_| "mesh region_info border address is not an IPv4 address")?;
        if border_addresses.contains(&address) {
            return Err("mesh region_info lists a border address twice");
        }
        if !settings.address.trunc().contains(IpAddr::V4(address)) {
            return Err("mesh region_info border address is outside the virtual subnet");
        }
        border_addresses.push(address);
    }
    Ok(Some(RegionInfo {
        code: info.code.clone(),
        directory,
        border_addresses,
    }))
}

impl std::hash::Hash for PathTarget {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        match self {
            PathTarget::Peer(address) => (0u8, address).hash(state),
            PathTarget::Subnet(subnet) => (1u8, subnet).hash(state),
        }
    }
}

fn intranet_subnets(texts: &[String], what: &'static str) -> Result<Vec<IpNet>, &'static str> {
    if texts.len() > MAX_SUBNETS {
        return Err(what);
    }
    texts
        .iter()
        .map(|text| {
            let subnet = IpNet::parse(text).ok_or(what)?;
            if !is_intranet_network(&subnet) {
                return Err(what);
            }
            Ok(subnet.trunc())
        })
        .collect()
}

/// One DNS label (RFC 1123): letters, digits and hyphens, not starting or
/// ending with a hyphen.
fn is_dns_label(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_HOSTNAME_BYTES
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !text.starts_with('-')
        && !text.ends_with('-')
}

/// The system host name as a DNS label, read once per process so that
/// settings built twice compare equal (a changing host name never restarts a
/// network). `None` when it cannot be read or nothing usable remains.
pub(crate) fn system_hostname() -> Option<String> {
    static NAME: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    NAME.get_or_init(|| read_system_hostname().and_then(|raw| normalize_hostname(&raw)))
        .clone()
}

/// Turns a raw host name into a DNS label: drops any domain part, keeps a
/// name that is already a label unchanged (case included), replaces other
/// bytes with `-`, trims `-` at both ends and cuts to
/// [`MAX_HOSTNAME_BYTES`]. `None` when nothing is left, or for `localhost`
/// (what Android and some phones report instead of a name).
pub(crate) fn normalize_hostname(raw: &str) -> Option<String> {
    let first = raw.trim().split('.').next().unwrap_or("");
    let mut name: String = first
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    name.truncate(MAX_HOSTNAME_BYTES); // ASCII only, so any cut is on a boundary
    let name = name.trim_matches('-');
    if name.is_empty() || name.eq_ignore_ascii_case("localhost") || !is_dns_label(name) {
        return None;
    }
    Some(name.to_owned())
}

#[cfg(unix)]
fn read_system_hostname() -> Option<String> {
    let mut buf = [0u8; 256];
    // SAFETY: the buffer is valid for `buf.len()` bytes; one is kept back so
    // a truncated name is still NUL-terminated.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len() - 1) };
    if rc != 0 {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    Some(String::from_utf8_lossy(&buf[..end]).into_owned())
}

#[cfg(windows)]
fn read_system_hostname() -> Option<String> {
    use windows_sys::Win32::System::SystemInformation::{
        ComputerNameDnsHostname, GetComputerNameExW,
    };
    let mut buf = [0u16; 256];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` holds `len` UTF-16 units; the call writes at most that.
    let ok = unsafe { GetComputerNameExW(ComputerNameDnsHostname, buf.as_mut_ptr(), &mut len) };
    if ok == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(
        &buf[..(len as usize).min(buf.len())],
    ))
}

#[cfg(not(any(unix, windows)))]
fn read_system_hostname() -> Option<String> {
    None
}

fn advertise_subnets_overlap_virtual(settings: &MeshSettings) -> bool {
    let virtual_subnets = settings.virtual_subnets();
    settings
        .advertise_subnets
        .iter()
        .any(|subnet| virtual_subnets.iter().any(|own| own.overlaps(subnet)))
}

/// The virtual subnet must be intranet and the address a usable host in it.
fn check_interface_address(address: &IpNet, min: u8, max: u8) -> Result<(), &'static str> {
    if address.prefix() < min || address.prefix() > max {
        return Err("mesh node address prefix is out of range");
    }
    if !is_intranet_network(&address.trunc()) {
        return Err("mesh node address is outside the intranet ranges");
    }
    if address.address() == address.network() {
        return Err("mesh node address is the subnet's network address");
    }
    if let IpAddr::V4(v4) = address.address() {
        let host_bits = 32 - u32::from(address.prefix());
        let host_mask = (1u32 << host_bits) - 1;
        if u32::from(v4) & host_mask == host_mask {
            return Err("mesh node address is the subnet's broadcast address");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    pub(super) fn base() -> Value {
        json!({
            "config_version": 1,
            "network": {"name": "office", "secret": "s3cret", "kind": "legacy"},
            "node": {"address": "10.144.144.5/24", "role": "access"},
            "peers": [{"server": "peer.example", "port": 40000}],
        })
    }

    fn parse(value: Value) -> Result<MeshConfig, serde_json::Error> {
        serde_json::from_value(value)
    }

    fn validate(value: Value) -> Result<MeshSettings, &'static str> {
        parse(value).unwrap().validate()
    }

    /// Sets `path` (dot-separated) in the base config.
    fn with(path: &str, value: Value) -> Value {
        let mut config = base();
        let mut target = &mut config;
        let keys: Vec<&str> = path.split('.').collect();
        for key in &keys[..keys.len() - 1] {
            target = target
                .as_object_mut()
                .unwrap()
                .entry(*key)
                .or_insert(json!({}));
        }
        target[keys[keys.len() - 1]] = value;
        config
    }

    #[test]
    fn minimal_config_has_spec_defaults() {
        let settings = validate(base()).unwrap();
        assert_eq!(settings.network_name, "office");
        assert_eq!(settings.address.to_string(), "10.144.144.0/24");
        assert_eq!(settings.security, SecurityMode::Default);
        assert!(!settings.security.has_forward_secrecy());
        assert_eq!(settings.cipher, Cipher::Aes128Gcm);
        assert!(settings.encrypted());
        assert_eq!(settings.route_policy, RoutePolicy::Hops);
        assert_eq!(settings.role, Role::Access);
        assert_eq!(settings.hostname, system_hostname());
        assert_eq!(settings.mtu, DEFAULT_MTU);
        assert!(!settings.relay);
        assert_eq!(settings.system_routes, None);
        assert!(settings.paths.is_empty());
        assert_eq!(
            settings.peers,
            vec![PeerEndpoint {
                server: "peer.example".into(),
                port: 40000,
                transport: Transport::Tcp,
            }]
        );
    }

    #[test]
    fn config_version_is_checked() {
        assert!(validate(with("config_version", json!(2))).is_err());
        let mut missing = base();
        missing.as_object_mut().unwrap().remove("config_version");
        assert!(parse(missing).is_err());
    }

    #[test]
    fn nested_unknown_fields_are_rejected() {
        for path in ["network.mode", "node.tun", "subnets.extra", "routing.exit"] {
            assert!(parse(with(path, json!(1))).is_err(), "{path}");
        }
        assert!(parse(with("peers", json!([{"server": "a", "uri": "x"}]))).is_err());
    }

    #[test]
    fn secure_mode_is_an_explicit_network_switch() {
        let settings = validate(with("network.secure_mode", json!(true))).unwrap();
        assert_eq!(settings.security, SecurityMode::ForwardSecrecy);
        assert!(parse(with("network.secure_mode", json!("yes"))).is_err());
    }

    #[test]
    fn managed_networks_always_use_the_secure_mode() {
        let mut managed = base();
        managed["network"].as_object_mut().unwrap().remove("kind");
        let settings = validate(managed.clone()).unwrap();
        assert_eq!(settings.kind, NetworkKind::Managed);
        assert_eq!(settings.security, SecurityMode::ForwardSecrecy);
        managed["network"]["secure_mode"] = json!(false);
        assert_eq!(
            validate(managed.clone()).err(),
            Some("mesh managed networks always use secure_mode")
        );
        managed["network"]["secure_mode"] = json!(true);
        managed["network"]["cipher"] = json!("none");
        assert!(validate(managed).is_err());
        // Legacy networks default to the default mode.
        let settings = validate(base()).unwrap();
        assert_eq!(settings.kind, NetworkKind::Legacy);
        assert_eq!(settings.security, SecurityMode::Default);
        assert!(parse(with("network.kind", json!("other"))).is_err());
    }

    #[test]
    fn roles_by_platform() {
        assert_eq!(Role::default_for(true), Role::Access);
        assert_eq!(Role::default_for(false), Role::Full);
        assert!(!Role::allowed(Role::Full, true));
        assert!(Role::allowed(Role::Access, true));
        assert!(Role::allowed(Role::Full, false));
        assert!(Role::allowed(Role::Access, false));
        assert_eq!(Role::platform_default(), Role::default_for(IS_PHONE));
    }

    #[test]
    fn top_level_unknown_fields_are_rejected() {
        assert!(parse(with("exit", json!(true))).is_err());
    }

    #[test]
    fn ciphers_take_only_the_names_of_the_table() {
        // Spec §7.1: other spellings are mapped by the importer, not here.
        for (name, cipher) in [
            ("aes-gcm", Cipher::Aes128Gcm),
            ("aes-256-gcm", Cipher::Aes256Gcm),
            ("chacha20", Cipher::ChaCha20Poly1305),
            ("chacha20-poly1305", Cipher::ChaCha20Poly1305),
        ] {
            let settings = validate(with("network.cipher", json!(name))).unwrap();
            assert_eq!(settings.cipher, cipher, "{name}");
        }
        // No encryption only when chosen, and never with the secure mode.
        let settings = validate(with("network.cipher", json!("none"))).unwrap();
        assert_eq!(settings.cipher, Cipher::None);
        assert!(!settings.encrypted());
        let mut secure_plain = with("network.cipher", json!("none"));
        secure_plain["network"]["secure_mode"] = json!(true);
        assert!(validate(secure_plain).is_err());
        // XOR has no authentication and is refused with that reason
        // (spec §7.1).
        assert_eq!(
            validate(with("network.cipher", json!("xor"))).err(),
            Some("mesh cipher xor is insecure (no authentication) and is not supported")
        );
        for name in [
            "AES-GCM",
            "",
            "None",
            "plain",
            "openssl-aes-gcm",
            "openssl-xor",
        ] {
            assert!(
                parse(with("network.cipher", json!(name))).is_err(),
                "{name}"
            );
        }
    }

    #[test]
    fn network_name_is_kept_byte_for_byte() {
        let settings = validate(with("network.name", json!(" office "))).unwrap();
        assert_eq!(settings.network_name, " office ");
        assert!(validate(with("network.name", json!("  "))).is_err());
        assert!(validate(with("network.name", json!("a\nb"))).is_err());
        assert!(validate(with("network.name", json!("x".repeat(256)))).is_err());
        assert!(validate(with("network.secret", json!(""))).is_err());
    }

    #[test]
    fn refuses_public_or_unusable_addresses() {
        for address in [
            "8.8.8.8/24",
            "10.0.0.1",
            "10.0.0.1/31",
            "10.0.0.1/7",
            "10.144.144.0/24",
            "10.144.144.255/24",
            "fd00::5/64",
            "not an address",
        ] {
            assert!(
                validate(with("node.address", json!(address))).is_err(),
                "{address}"
            );
        }
        for address in ["2001:db8::5/64", "10.0.0.5/24", "fd00::/64"] {
            assert!(
                validate(with("node.address_v6", json!(address))).is_err(),
                "{address}"
            );
        }
        let settings = validate(with("node.address_v6", json!("fd00:aa::5/64"))).unwrap();
        assert_eq!(settings.virtual_subnets().len(), 2);
        assert_eq!(settings.local_addresses().len(), 2);
    }

    #[test]
    fn access_nodes_neither_listen_nor_advertise() {
        assert_eq!(
            validate(with("node.listen", json!([{"transport": "tcp"}]))).err(),
            Some("mesh access nodes do not listen")
        );
        assert_eq!(
            validate(with("subnets.advertise", json!(["192.168.10.0/24"]))).err(),
            Some("mesh access nodes do not advertise subnets")
        );
    }

    fn bridged(section: Value) -> Value {
        let mut config = with("node.role", json!("full"));
        config["external_bridge"] = section;
        config
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_bridge_joins_its_routes_to_the_advertisement() {
        let mut config = bridged(json!({
            "interface": "ext0",
            "routes": ["100.100.0.5", "192.168.10.0/24"],
            "allow": ["10.144.144.7/32"],
        }));
        config["subnets"] = json!({"advertise": ["192.168.10.0/24"]});
        let settings = validate(config).unwrap();
        let bridge = settings.external_bridge.as_ref().unwrap();
        assert_eq!(bridge.interface(), "ext0");
        assert_eq!(
            settings.advertise_subnets,
            [
                IpNet::parse("192.168.10.0/24").unwrap(),
                IpNet::parse("100.100.0.5/32").unwrap(),
            ]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_bad_bridge_refuses_the_whole_config() {
        let section = |routes: Value| json!({"interface": "ext0", "routes": routes});
        assert_eq!(
            validate(bridged(section(json!([])))).err(),
            Some("external_bridge_no_routes")
        );
        assert_eq!(
            validate(bridged(section(json!(["100.64.0.0/10"])))).err(),
            Some("external_bridge_overlay_range")
        );
        assert_eq!(
            validate(bridged(section(json!(["10.144.144.0/25"])))).err(),
            Some("external_bridge_route_overlaps_mesh")
        );
        let mut unknown = section(json!(["100.100.0.5"]));
        unknown["extra"] = json!(1);
        assert!(parse(bridged(unknown)).is_err());
        // Access nodes do not bridge.
        let mut access = base();
        access["external_bridge"] = section(json!(["100.100.0.5"]));
        assert_eq!(
            validate(access).err(),
            Some("external_bridge_not_supported")
        );
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn only_linux_bridges() {
        let config = bridged(json!({"interface": "ext0", "routes": ["100.100.0.5"]}));
        assert!(validate(config).is_err());
    }

    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    #[test]
    fn full_nodes_listen_and_advertise_intranet_subnets() {
        let mut config = with("node.role", json!("full"));
        config["node"]["listen"] =
            json!([{"transport": "tcp"}, {"transport": "udp", "port": 11011}]);
        config["subnets"] = json!({"advertise": ["192.168.10.0/24"], "accept": ["192.168.0.0/16"]});
        let settings = validate(config).unwrap();
        assert_eq!(settings.role, Role::Full);
        assert_eq!(settings.listen[0].port, DEFAULT_PORT);
        assert_eq!(settings.listen[1].transport, Transport::Udp);
        assert_eq!(
            settings.advertise_subnets,
            vec![IpNet::parse("192.168.10.0/24").unwrap()]
        );

        let mut repeated = with("node.role", json!("full"));
        repeated["node"]["listen"] = json!([{"transport": "tcp"}, {"transport": "tcp"}]);
        assert!(validate(repeated).is_err());

        for subnet in ["0.0.0.0/0", "1.1.1.0/24", "10.144.0.0/16"] {
            let mut config = with("node.role", json!("full"));
            config["subnets"] = json!({"advertise": [subnet]});
            assert!(validate(config).is_err(), "{subnet}");
        }
    }

    #[cfg(any(target_os = "ios", target_os = "android"))]
    #[test]
    fn phones_cannot_be_full_nodes() {
        assert!(validate(with("node.role", json!("full"))).is_err());
    }

    #[test]
    fn normalizes_system_hostname() {
        assert_eq!(normalize_hostname("Build-01").as_deref(), Some("Build-01"));
        assert_eq!(
            normalize_hostname("host.example.com").as_deref(),
            Some("host")
        );
        assert_eq!(normalize_hostname(" My_PC \n").as_deref(), Some("My-PC"));
        assert_eq!(normalize_hostname("-a-").as_deref(), Some("a"));
        assert_eq!(
            normalize_hostname("\u{5f20}\u{4e09}-pc").as_deref(),
            Some("pc")
        );
        assert_eq!(normalize_hostname("localhost"), None);
        assert_eq!(normalize_hostname(""), None);
        assert_eq!(normalize_hostname("___"), None);
        let long = "a".repeat(100);
        assert_eq!(
            normalize_hostname(&long).map(|n| n.len()),
            Some(MAX_HOSTNAME_BYTES)
        );
        let cut = format!("{}-b", "a".repeat(62));
        assert_eq!(normalize_hostname(&cut), Some("a".repeat(62)));
    }

    #[test]
    fn hostname_and_mtu() {
        let mut config = with("node.hostname", json!("build-01"));
        config["node"]["mtu"] = json!(1420);
        let settings = validate(config).unwrap();
        assert_eq!(settings.hostname.as_deref(), Some("build-01"));
        assert_eq!(settings.mtu, 1420);
        let long = "a".repeat(64);
        for bad in ["", "-a", "a-", "a.b", "a b", "例子", long.as_str()] {
            assert!(
                validate(with("node.hostname", json!(bad))).is_err(),
                "{bad}"
            );
        }
        assert!(validate(with("node.hostname", json!("A1-b"))).is_ok());
        for mtu in [MIN_MTU, MAX_MTU] {
            assert!(validate(with("node.mtu", json!(mtu))).is_ok(), "{mtu}");
        }
        for mtu in [0, 1279, 9001] {
            assert!(validate(with("node.mtu", json!(mtu))).is_err(), "{mtu}");
        }
        assert!(parse(with("node.mtu", json!(70000))).is_err());
    }

    #[test]
    fn access_nodes_never_relay() {
        assert!(!validate(with("node.relay", json!(false))).unwrap().relay);
        assert_eq!(
            validate(with("node.relay", json!(true))).err(),
            Some("mesh access nodes do not relay")
        );
    }

    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    #[test]
    fn full_nodes_relay_unless_told_not_to() {
        assert!(validate(with("node.role", json!("full"))).unwrap().relay);
        let mut config = with("node.role", json!("full"));
        config["node"]["relay"] = json!(false);
        assert!(!validate(config).unwrap().relay);
    }

    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    #[test]
    fn waypoint_relay_is_off_unless_asked_and_needs_relay() {
        // Off by default (spec §17.2.4).
        assert!(
            !validate(with("node.role", json!("full")))
                .unwrap()
                .waypoint_relay
        );
        let mut config = with("node.role", json!("full"));
        config["node"]["waypoint_relay"] = json!(true);
        assert!(validate(config.clone()).unwrap().waypoint_relay);
        config["node"]["relay"] = json!(false);
        assert_eq!(
            validate(config).err(),
            Some("mesh node waypoint_relay needs relay")
        );
        assert_eq!(
            validate(with("node.waypoint_relay", json!(true))).err(),
            Some("mesh node waypoint_relay needs relay")
        );
    }

    #[test]
    fn p2p_is_on_unless_turned_off() {
        // On by default, and `true` is the same as absent (spec §20).
        assert!(validate(base()).unwrap().p2p);
        assert!(validate(with("node.p2p", json!(true))).unwrap().p2p);
        assert!(!validate(with("node.p2p", json!(false))).unwrap().p2p);
        // Only a bool is accepted.
        assert!(parse(with("node.p2p", json!("off"))).is_err());
        // A changed switch is a changed setting.
        assert!(validate(with("node.p2p", json!(false))).unwrap() != validate(base()).unwrap());
    }

    #[test]
    fn system_routes_are_intranet_networks() {
        let settings = validate(with(
            "routing.system_routes",
            json!(["192.168.10.9/24", "10.20.0.0/16"]),
        ))
        .unwrap();
        assert_eq!(
            settings.system_routes,
            Some(vec![
                IpNet::parse("192.168.10.0/24").unwrap(),
                IpNet::parse("10.20.0.0/16").unwrap(),
            ])
        );
        // Present but empty: nothing goes into the system routing table.
        let settings = validate(with("routing.system_routes", json!([]))).unwrap();
        assert_eq!(settings.system_routes, Some(Vec::new()));
        for bad in ["0.0.0.0/0", "8.8.8.0/24", "bogus"] {
            assert!(
                validate(with("routing.system_routes", json!([bad]))).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn accept_subnets_cannot_widen_the_intranet() {
        for subnet in ["0.0.0.0/0", "1.1.1.0/24", "::/0", "bogus"] {
            assert!(
                validate(with("subnets.accept", json!([subnet]))).is_err(),
                "{subnet}"
            );
        }
    }

    #[test]
    fn a_listening_full_node_may_have_no_peers() {
        // An access node always needs a peer.
        assert!(validate(with("peers", json!([]))).is_err());
        let mut hub = with("peers", json!([]));
        hub["node"]["role"] = json!("full");
        // A full node that does not listen cannot be reached either.
        assert!(validate(hub.clone()).is_err());
        hub["node"]["listen"] = json!([{"transport": "tcp"}]);
        if Role::platform_allows_full() {
            assert!(validate(hub).unwrap().peers.is_empty());
        }
    }

    #[test]
    fn broadcast_addresses_are_not_nodes() {
        let path = with(
            "routing",
            json!({"paths": [{"to_peer": "10.144.144.255", "via": ["10.144.144.3"]}]}),
        );
        assert!(validate(path).is_err());
        let via = with(
            "routing",
            json!({"paths": [{"to_peer": "10.144.144.7", "via": ["10.144.144.255"]}]}),
        );
        assert!(validate(via).is_err());
    }

    #[test]
    fn refuses_bad_peers() {
        assert!(validate(with("peers", json!([]))).is_err());
        assert!(validate(with("peers", json!([{"server": " ", "port": 1}]))).is_err());
        assert!(validate(with("peers", json!([{"server": "a", "port": 0}]))).is_err());
        assert!(parse(with("peers", json!([{"server": "a", "transport": "quic"}]))).is_err());
        let settings = validate(with(
            "peers",
            json!([{"server": "a"}, {"server": "b", "transport": "udp"}]),
        ))
        .unwrap();
        assert_eq!(settings.peers[0].port, DEFAULT_PORT);
        assert_eq!(settings.peers[1].transport, Transport::Udp);
        let many: Vec<Value> = (0..=MAX_PEERS)
            .map(|i| json!({"server": format!("p{i}")}))
            .collect();
        assert!(validate(with("peers", Value::Array(many))).is_err());
    }

    #[test]
    fn custom_paths_by_peer_and_by_subnet() {
        let mut config = with(
            "routing",
            json!({
                "policy": "latency",
                "paths": [
                    {"to_peer": "10.144.144.7", "via": ["10.144.144.3"]},
                    {"to_subnet": "192.168.10.9/24", "via": ["10.144.144.3", "10.144.144.4"]},
                ]
            }),
        );
        config["routing"]["paths"][1]["bidirectional"] = json!(true);
        let settings = validate(config).unwrap();
        assert_eq!(settings.route_policy, RoutePolicy::Latency);
        assert!(paths_fit(&settings.paths, &settings));
        assert_eq!(
            settings.paths,
            vec![
                CustomPath {
                    target: PathTarget::Peer("10.144.144.7".parse().unwrap()),
                    via: vec!["10.144.144.3".parse().unwrap()],
                    bidirectional: false,
                },
                CustomPath {
                    target: PathTarget::Subnet(IpNet::parse("192.168.10.0/24").unwrap()),
                    via: vec![
                        "10.144.144.3".parse().unwrap(),
                        "10.144.144.4".parse().unwrap()
                    ],
                    bidirectional: true,
                },
            ]
        );
    }

    #[test]
    fn refuses_bad_custom_paths() {
        let path = |value: Value| with("routing", json!({"paths": [value]}));
        for bad in [
            json!({"via": ["10.144.144.3"]}),
            json!({"to_peer": "10.144.144.7", "to_subnet": "192.168.1.0/24", "via": ["10.144.144.3"]}),
            json!({"to_peer": "10.144.144.7", "via": []}),
            json!({"to_peer": "10.144.144.5", "via": ["10.144.144.3"]}),
            json!({"to_peer": "10.9.9.9", "via": ["10.144.144.3"]}),
            json!({"to_peer": "10.144.144.7", "via": ["10.144.144.5"]}),
            json!({"to_peer": "10.144.144.7", "via": ["10.144.144.7"]}),
            json!({"to_peer": "10.144.144.7", "via": ["10.144.144.3", "10.144.144.3"]}),
            json!({"to_peer": "10.144.144.7", "via": ["192.168.1.1"]}),
            json!({"to_subnet": "0.0.0.0/0", "via": ["10.144.144.3"]}),
            json!({"to_subnet": "8.8.8.0/24", "via": ["10.144.144.3"]}),
            json!({"to_peer": "10.144.144.7", "via": ["10.144.144.1", "10.144.144.2", "10.144.144.3", "10.144.144.4", "10.144.144.6", "10.144.144.8", "10.144.144.9"]}),
        ] {
            assert!(validate(path(bad.clone())).is_err(), "{bad}");
        }
        let twice = with(
            "routing",
            json!({"paths": [
                {"to_peer": "10.144.144.7", "via": ["10.144.144.3"]},
                {"to_peer": "10.144.144.7", "via": ["10.144.144.4"]},
            ]}),
        );
        assert!(validate(twice).is_err());
    }

    #[test]
    fn custom_path_subnets_must_not_overlap_the_virtual_subnet() {
        for subnet in ["10.144.144.0/25", "10.144.0.0/16", "10.0.0.0/8"] {
            let config = with(
                "routing",
                json!({"paths": [{"to_subnet": subnet, "via": ["10.144.144.3"]}]}),
            );
            assert_eq!(
                validate(config).err(),
                Some("mesh path to_subnet overlaps the virtual subnet"),
                "{subnet}"
            );
        }
    }

    #[test]
    fn validate_paths_serves_mesh_set_paths_with_the_same_rules() {
        let settings = validate(with("routing", json!({}))).unwrap();
        let parse = |value: Value| serde_json::from_value::<Vec<PathConfig>>(value).unwrap();
        let ok = validate_paths(
            parse(json!([{"to_peer": "10.144.144.7", "via": ["10.144.144.3"]}])),
            &settings,
        )
        .unwrap();
        assert_eq!(ok.len(), 1);
        assert_eq!(validate_paths(Vec::new(), &settings).unwrap(), Vec::new());
        for (bad, error) in [
            (
                json!([{"to_peer": "10.144.144.7", "via": []}]),
                "mesh path via is empty",
            ),
            (
                json!([{"to_peer": "10.144.144.5", "via": ["10.144.144.3"]}]),
                "mesh path to_peer is not another node's virtual address",
            ),
            (
                json!([{"to_subnet": "10.144.144.0/24", "via": ["10.144.144.3"]}]),
                "mesh path to_subnet overlaps the virtual subnet",
            ),
            (
                json!([
                    {"to_peer": "10.144.144.7", "via": ["10.144.144.3"]},
                    {"to_peer": "10.144.144.7", "via": ["10.144.144.4"]},
                ]),
                "mesh routing has two paths to the same target",
            ),
        ] {
            assert_eq!(validate_paths(parse(bad), &settings).err(), Some(error));
        }
        let many: Vec<Value> = (0..=MAX_PATHS)
            .map(|i| json!({"to_subnet": format!("192.168.{}.0/24", i % 250), "via": ["10.144.144.3"]}))
            .collect();
        assert_eq!(
            validate_paths(parse(Value::Array(many)), &settings).err(),
            Some("mesh routing lists too many paths")
        );
    }

    #[test]
    fn the_device_instance_id_follows_the_contract() {
        assert_eq!(validate(base()).unwrap().instance_id, None);
        let settings = validate(with("node.instance_id", json!("device-1"))).unwrap();
        assert_eq!(settings.instance_id.as_deref(), Some("device-1"));
        let long = "a".repeat(65);
        for bad in ["", "-device", "device 1", long.as_str()] {
            assert_eq!(
                validate(with("node.instance_id", json!(bad))).err(),
                Some("mesh node instance_id is not an instance ID"),
                "{bad}"
            );
        }
    }

    #[test]
    fn native_keys_and_the_private_key_are_base64_of_32_bytes() {
        let key = encode_key(&[7; 32]);
        assert_eq!(key.len(), 44);
        let settings = validate(with("network.native_keys", json!([key, key]))).unwrap();
        assert_eq!(settings.native_keys, Some(vec![[7; 32]]));
        let settings = validate(with("node.private_key", json!(encode_key(&[9; 32])))).unwrap();
        assert_eq!(
            settings.private_key.as_deref().map(|key| &**key),
            Some(&[9; 32])
        );
        for bad in [
            json!(["not base64!"]),
            json!([&encode_key(&[1; 32])[..40]]),
            json!(["AAAA"]),
        ] {
            assert!(validate(with("network.native_keys", bad)).is_err());
        }
        assert!(validate(with("node.private_key", json!("AAAA"))).is_err());
        // Without padding is not the standard form.
        let unpadded = key.trim_end_matches('=').to_owned();
        assert!(validate(with("network.native_keys", json!([unpadded]))).is_err());
        // Non-zero bits after the last byte are not the canonical form:
        // one key has exactly one text.
        let zero = encode_key(&[0; 32]);
        assert!(zero.ends_with("A="));
        assert!(validate(with("network.native_keys", json!([zero.clone()]))).is_ok());
        let noncanonical = format!("{}B=", &zero[..42]);
        assert!(validate(with("network.native_keys", json!([noncanonical]))).is_err());
    }

    #[test]
    fn a_managed_network_waits_until_its_list_holds_this_node() {
        let mut config = with("network.kind", json!("managed"));
        config["node"]["role"] = json!("full");
        let own = [5; 32];
        let settings = validate(config.clone()).unwrap();
        assert!(settings.waits_for_native_keys(&own));
        config["network"]["native_keys"] = json!([]);
        assert!(validate(config.clone())
            .unwrap()
            .waits_for_native_keys(&own));
        config["network"]["native_keys"] = json!([encode_key(&[6; 32])]);
        let settings = validate(config.clone()).unwrap();
        assert!(settings.waits_for_native_keys(&own));
        assert!(settings.admits(&[6; 32]));
        assert!(!settings.admits(&own));
        config["network"]["native_keys"] = json!([encode_key(&[6; 32]), encode_key(&own)]);
        assert!(!validate(config).unwrap().waits_for_native_keys(&own));
        // A legacy network never waits and admits every key.
        let legacy = validate(base()).unwrap();
        assert!(!legacy.waits_for_native_keys(&own));
        assert!(legacy.admits(&own));
    }

    #[test]
    fn a_new_address_in_the_same_subnet_is_a_changed_setting() {
        let first = validate(base()).unwrap();
        assert!(first == validate(base()).unwrap());
        let moved = validate(with("node.address", json!("10.144.144.6/24"))).unwrap();
        assert_eq!(first.virtual_subnets(), moved.virtual_subnets());
        assert!(first != moved);

        let v6 = |address: &str| validate(with("node.address_v6", json!(address))).unwrap();
        assert!(v6("fd00:aa::5/64") == v6("fd00:aa::5/64"));
        assert!(v6("fd00:aa::5/64") != v6("fd00:aa::6/64"));
        assert!(v6("fd00:aa::5/64") != first);
    }

    fn group(cidr: &str) -> Value {
        json!({"cidr": cidr, "gateway": "gw-a", "backup_gateway": "gw-b"})
    }

    /// A full node with `host_groups` and optional extra sections.
    fn grouped(groups: Value) -> Value {
        let mut config = with("host_groups", groups);
        config["node"]["role"] = json!("full");
        config
    }

    #[test]
    fn host_groups_are_validated() {
        let settings = validate(grouped(json!([group("10.127.1.0/24")]))).unwrap();
        assert_eq!(
            settings.host_groups,
            vec![HostGroup {
                cidr: IpNet::parse("10.127.1.0/24").unwrap(),
                gateway: "gw-a".into(),
                backup_gateway: Some("gw-b".into()),
            }]
        );
        // The standby gateway may be left out.
        let single = json!([{"cidr": "10.127.2.0/24", "gateway": "gw-a"}]);
        assert_eq!(
            validate(grouped(single)).unwrap().host_groups[0].backup_gateway,
            None
        );
        // Absent and empty both mean none.
        assert!(validate(base()).unwrap().host_groups.is_empty());
        assert!(validate(grouped(json!([]))).unwrap().host_groups.is_empty());

        let refused = |groups: Value| validate(grouped(groups)).err().unwrap();
        assert_eq!(
            refused(json!([group("10.127.1.5/24")])),
            "mesh host_groups cidr has host bits set"
        );
        assert_eq!(
            refused(json!([group("8.8.8.0/24")])),
            "mesh host_groups cidr is outside the intranet ranges"
        );
        assert_eq!(
            refused(json!([group("0.0.0.0/0")])),
            "mesh host_groups cidr is outside the intranet ranges"
        );
        assert_eq!(
            refused(json!([group("not a network")])),
            "mesh host_groups cidr is not a network"
        );
        // Inside, or around, the virtual subnet 10.144.144.0/24.
        assert_eq!(
            refused(json!([group("10.144.144.128/25")])),
            "mesh host_groups cidr overlaps the virtual subnet"
        );
        assert_eq!(
            refused(json!([group("10.144.0.0/16")])),
            "mesh host_groups cidr overlaps the virtual subnet"
        );
        assert_eq!(
            refused(json!([group("10.127.1.0/24"), group("10.127.0.0/16")])),
            "mesh host_groups ranges overlap"
        );
        assert_eq!(
            refused(json!([group("10.127.1.0/24"), group("10.127.1.0/24")])),
            "mesh host_groups ranges overlap"
        );
        assert_eq!(
            refused(json!([{"cidr": "10.127.1.0/24", "gateway": "-bad"}])),
            "mesh host_groups gateway is not an instance ID"
        );
        assert_eq!(
            refused(json!([{"cidr": "10.127.1.0/24", "gateway": "a".repeat(65)}])),
            "mesh host_groups gateway is not an instance ID"
        );
        assert_eq!(
            refused(json!([{"cidr": "10.127.1.0/24", "gateway": "gw-a", "backup_gateway": "x y"}])),
            "mesh host_groups backup_gateway is not an instance ID"
        );
        assert_eq!(
            refused(
                json!([{"cidr": "10.127.1.0/24", "gateway": "gw-a", "backup_gateway": "gw-a"}])
            ),
            "mesh host_groups backup_gateway is the gateway"
        );
        let too_many: Vec<Value> = (0..=MAX_HOST_GROUPS)
            .map(|n| group(&format!("10.{}.{}.0/24", 100 + n / 256, n % 256)))
            .collect();
        assert_eq!(
            refused(json!(too_many)),
            "mesh host_groups lists too many groups"
        );
        let most: Vec<Value> = (0..MAX_HOST_GROUPS)
            .map(|n| group(&format!("10.127.{n}.0/24")))
            .collect();
        assert_eq!(
            validate(grouped(json!(most))).unwrap().host_groups.len(),
            MAX_HOST_GROUPS
        );
        // Unknown fields are refused like everywhere else.
        assert!(parse(grouped(
            json!([{"cidr": "10.127.1.0/24", "gateway": "gw-a", "vms": []}])
        ))
        .is_err());
    }

    #[test]
    fn external_routes_are_display_entries_checked_as_documented() {
        let route = |cidr: &str| json!({"cidr": cidr, "bridge": "bridge-1"});
        let routed = |routes: Value| with("external_routes", routes);
        assert!(validate(base()).unwrap().external_routes.is_empty());
        let settings = validate(routed(json!([
            {"cidr": "100.100.0.0/16", "bridge": "bridge-1", "name": "外部网络"},
            route("100.100.0.5/32"),
            route("fd7a:115c:a1e0::/48"),
            route("203.0.113.0/24"),
        ])))
        .unwrap();
        assert_eq!(
            settings.external_routes[0],
            ExternalRoute {
                cidr: IpNet::parse("100.100.0.0/16").unwrap(),
                bridge: "bridge-1".into(),
                name: Some("外部网络".into()),
            }
        );
        assert_eq!(settings.external_routes[1].name, None);
        assert_eq!(
            validate(routed(json!([route("fd00::1/128")])))
                .unwrap()
                .external_routes
                .len(),
            1
        );
        let null_name = validate(routed(
            json!([{"cidr": "100.100.0.0/16", "bridge": "b", "name": null}]),
        ))
        .unwrap();
        assert_eq!(null_name.external_routes[0].name, None);
        // Display only: nothing joins the advertisement or the routes.
        assert!(settings.advertise_subnets.is_empty());
        assert!(settings.external_bridge.is_none());
        // Any role takes the section: every member may receive it.
        let mut full = routed(json!([route("100.100.0.0/16")]));
        full["node"]["role"] = json!("full");
        assert_eq!(validate(full).unwrap().external_routes.len(), 1);

        for text in [
            "100.100.0.5",
            "100.100.0.1/16",
            " 100.100.0.0/16",
            "[fd00::1]/128",
            "FD00::/8",
            "fd00:0::/8",
            "100.100.0.0/33",
            "not a network",
            "::ffff:10.0.0.1/128",
            "100.100.0.0/16 ",
        ] {
            assert_eq!(
                validate(routed(json!([route(text)]))).err(),
                Some("mesh external_routes cidr is not a canonical network"),
                "{text}"
            );
        }
        for text in ["0.0.0.0/0", "::/0"] {
            assert_eq!(
                validate(routed(json!([route(text)]))).err(),
                Some("mesh external_routes cidr is a default route"),
                "{text}"
            );
        }
        for text in ["10.144.144.0/24", "10.144.0.0/16"] {
            assert_eq!(
                validate(routed(json!([route(text)]))).err(),
                Some("mesh external_routes cidr overlaps the virtual subnet"),
                "{text}"
            );
        }
        assert_eq!(
            validate(routed(json!([
                route("100.100.0.0/16"),
                route("100.100.0.0/16")
            ])))
            .err(),
            Some("mesh external_routes lists a cidr twice")
        );
        let long = "b".repeat(65);
        for bridge in ["", "-bridge", "bridge_1", long.as_str()] {
            assert_eq!(
                validate(routed(
                    json!([{"cidr": "100.100.0.0/16", "bridge": bridge}])
                ))
                .err(),
                Some("mesh external_routes bridge is not an instance ID"),
                "{bridge}"
            );
        }
        let named =
            |name: &str| routed(json!([{"cidr": "100.100.0.0/16", "bridge": "b", "name": name}]));
        assert_eq!(
            validate(named(&"名".repeat(64)))
                .unwrap()
                .external_routes
                .len(),
            1
        );
        assert_eq!(
            validate(named(&"a".repeat(64)))
                .unwrap()
                .external_routes
                .len(),
            1
        );
        let longest = "b".repeat(64);
        assert_eq!(
            validate(routed(
                json!([{"cidr": "100.100.0.0/16", "bridge": longest}])
            ))
            .unwrap()
            .external_routes[0]
                .bridge,
            longest
        );
        for name in [
            "   ",
            "\n",
            "a\u{0}b",
            "\u{202E}abc",
            "x\u{2066}y",
            "\u{200E}",
            "\u{200F}\u{061C}",
            "\u{200B} \u{FEFF}",
            "\u{00AD}",
        ] {
            assert_eq!(
                validate(named(name)).err(),
                Some("mesh external_routes name is blank or has control characters"),
                "{name:?}"
            );
        }
        // A joiner inside visible text is fine.
        assert!(validate(named("a\u{200D}b")).is_ok());
        for name in [String::new(), "名".repeat(65)] {
            assert_eq!(
                validate(named(&name)).err(),
                Some("mesh external_routes name is not 1 to 64 characters")
            );
        }
        assert!(parse(routed(
            json!([{"cidr": "100.100.0.0/16", "bridge": "b", "via": "x"}])
        ))
        .is_err());
        let most: Vec<Value> = (0..MAX_EXTERNAL_ROUTES)
            .map(|index| route(&format!("100.100.{}.{}/32", index / 256, index % 256)))
            .collect();
        assert_eq!(
            validate(routed(json!(most))).unwrap().external_routes.len(),
            MAX_EXTERNAL_ROUTES
        );
        let mut too_many = most;
        too_many.push(route("100.101.0.0/16"));
        assert_eq!(
            validate(routed(json!(too_many))).err(),
            Some("mesh external_routes lists too many routes")
        );
    }

    #[test]
    fn region_info_is_a_display_section_checked_as_documented() {
        let managed = |info: Value| {
            let mut config = with("network.kind", json!("managed"));
            config["node"]["role"] = json!("full");
            config["region_info"] = info;
            config
        };
        let info = |code: &str, directory: Value, borders: Value| json!({"code": code, "directory": directory, "border_addresses": borders});
        let own = json!({"code": "eu", "subnet": "10.144.144.0/24"});
        let other = json!({"code": "ap", "subnet": "10.150.0.0/16"});
        // Absent and null both mean none.
        assert!(validate(base()).unwrap().region_info.is_none());
        assert!(validate(managed(Value::Null))
            .unwrap()
            .region_info
            .is_none());
        let settings = validate(managed(info(
            "eu",
            json!([own, other]),
            json!(["10.144.144.1", "10.144.144.2"]),
        )))
        .unwrap();
        assert_eq!(
            settings.region_info,
            Some(RegionInfo {
                code: "eu".into(),
                directory: vec![
                    RegionEntry {
                        code: "eu".into(),
                        subnet: IpNet::parse("10.144.144.0/24").unwrap()
                    },
                    RegionEntry {
                        code: "ap".into(),
                        subnet: IpNet::parse("10.150.0.0/16").unwrap()
                    },
                ],
                border_addresses: vec![
                    "10.144.144.1".parse().unwrap(),
                    "10.144.144.2".parse().unwrap()
                ],
            })
        );
        // Empty lists and an absent own entry are accepted.
        assert!(validate(managed(info("eu", json!([]), json!([]))))
            .unwrap()
            .region_info
            .is_some());
        assert!(validate(managed(info("eu", json!([other]), json!([]))))
            .unwrap()
            .region_info
            .is_some());

        let rejected = |value: Value, error: &str| {
            assert_eq!(validate(value).err(), Some(error), "{error}");
        };
        for code in ["", "e", "EU", "1a", "eu-", "a".repeat(17).as_str()] {
            rejected(
                managed(info(code, json!([]), json!([]))),
                "mesh region_info code is not a region ID",
            );
        }
        rejected(
            managed(info(
                "eu",
                json!([{"code": "A", "subnet": "10.150.0.0/16"}]),
                json!([]),
            )),
            "mesh region_info directory code is not a region ID",
        );
        rejected(
            managed(info("eu", json!([other, other]), json!([]))),
            "mesh region_info directory lists a code twice",
        );
        let most: Vec<Value> = (0..MAX_REGION_DIRECTORY)
            .map(|n| json!({"code": format!("r{n}"), "subnet": format!("10.{}.0.0/16", n % 256)}))
            .collect();
        assert!(validate(managed(info("eu", json!(most), json!([])))).is_ok());
        let mut too_many = most;
        too_many.push(json!({"code": "zz", "subnet": "10.1.0.0/16"}));
        rejected(
            managed(info("eu", json!(too_many), json!([]))),
            "mesh region_info directory lists too many regions",
        );
        for subnet in ["10.150.0.1/16", "10.150.0.0", "nope", " 10.150.0.0/16"] {
            rejected(
                managed(info(
                    "eu",
                    json!([{"code": "ap", "subnet": subnet}]),
                    json!([]),
                )),
                "mesh region_info directory subnet is not a canonical network",
            );
        }
        rejected(
            managed(info(
                "eu",
                json!([{"code": "eu", "subnet": "10.144.0.0/16"}]),
                json!([]),
            )),
            "mesh region_info directory subnet of this region is not the virtual subnet",
        );
        let borders =
            |n: usize| -> Vec<String> { (1..=n).map(|i| format!("10.144.144.{i}")).collect() };
        assert!(validate(managed(info(
            "eu",
            json!([]),
            json!(borders(MAX_BORDER_ADDRESSES))
        )))
        .is_ok());
        rejected(
            managed(info(
                "eu",
                json!([]),
                json!(borders(MAX_BORDER_ADDRESSES + 1)),
            )),
            "mesh region_info lists too many border addresses",
        );
        rejected(
            managed(info(
                "eu",
                json!([]),
                json!(["10.144.144.1", "10.144.144.1"]),
            )),
            "mesh region_info lists a border address twice",
        );
        rejected(
            managed(info("eu", json!([]), json!(["10.144.145.1"]))),
            "mesh region_info border address is outside the virtual subnet",
        );
        rejected(
            managed(info("eu", json!([]), json!(["fd00::1"]))),
            "mesh region_info border address is not an IPv4 address",
        );
        // A legacy network takes none.
        let mut legacy = base();
        legacy["region_info"] = info("eu", json!([]), json!([]));
        rejected(legacy, "mesh region_info needs a managed network");
        // Unknown fields and missing fields are refused like everywhere else.
        assert!(parse(managed(
            json!({"code": "eu", "directory": [], "border_addresses": [], "x": 1})
        ))
        .is_err());
        assert!(parse(managed(json!({"code": "eu", "directory": []}))).is_err());
    }

    #[test]
    fn advertised_total_with_gateway_groups_is_capped() {
        let build = |advertised: usize| {
            let groups: Vec<Value> = (0..7)
                .map(|n| json!({"cidr": format!("10.127.{n}.0/24"), "gateway": "gw-a"}))
                .collect();
            let mut config = grouped(json!(groups));
            config["node"]["instance_id"] = json!("gw-a");
            let advertise: Vec<String> = (0..advertised)
                .map(|n| format!("192.168.{n}.0/24"))
                .collect();
            config["subnets"] = json!({ "advertise": advertise });
            config
        };
        assert_eq!(
            validate(build(250)).err(),
            Some("mesh subnets.advertise (with external_bridge.routes) and the host group ranges this node is a gateway of exceed 256 together")
        );
        assert!(validate(build(249)).is_ok());
    }

    #[test]
    fn host_groups_stay_clear_of_known_summary_ranges() {
        // A border node advertises the other regions' subnets; a group
        // range inside one of them is refused.
        let mut config = grouped(json!([group("10.127.1.0/24")]));
        config["subnets"] = json!({"advertise": ["10.127.0.0/16"]});
        assert_eq!(
            validate(config).err().unwrap(),
            "mesh host_groups cidr overlaps a subnet in subnets.advertise"
        );
        // The range itself in subnets.advertise is allowed, and only the
        // group's gateways advertise it.
        let mut config = grouped(json!([group("10.127.1.0/24")]));
        config["subnets"] = json!({"advertise": ["10.127.1.0/24", "192.168.10.0/24"]});
        let mut settings = validate(config).unwrap();
        let lan = IpNet::parse("192.168.10.0/24").unwrap();
        let range = IpNet::parse("10.127.1.0/24").unwrap();
        assert_eq!(settings.plain_advertised(), vec![lan]);
        assert_eq!(settings.carried_subnets(), vec![lan]);
        settings.instance_id = Some("gw-b".into());
        assert_eq!(settings.gateway_groups()[0].1, GatewayRole::Backup);
        assert_eq!(settings.carried_subnets(), vec![lan, range]);
        settings.instance_id = Some("gw-a".into());
        assert_eq!(settings.gateway_groups()[0].1, GatewayRole::Gateway);
        // A range the host cannot carry: no gateway role for it.
        settings.withheld_groups = vec![range];
        assert!(settings.gateway_groups().is_empty());
        assert_eq!(settings.carried_subnets(), vec![lan]);
    }

    #[test]
    fn a_path_cannot_single_out_a_member_of_a_host_group() {
        // Audit F-01, requirement R25, spec §15.7 rule 7.
        let path = |to: &str| json!([{"to_subnet": to, "via": ["10.144.144.9"]}]);
        let mut config = grouped(json!([group("10.127.1.0/24")]));
        for inside in [
            "10.127.1.20/32",
            "10.127.1.20",
            "10.127.1.0/25",
            "10.127.1.128/26",
        ] {
            config["routing"] = json!({"paths": path(inside)});
            assert_eq!(
                validate(config.clone()).err().unwrap(),
                "mesh path to_subnet is inside a host group range; members of a host group follow the gateway's path",
                "{inside}"
            );
        }
        // The whole range, a wider network and other networks are fine.
        for allowed in [
            "10.127.1.0/24",
            "10.127.0.0/16",
            "10.120.0.0/13",
            "192.168.1.0/24",
        ] {
            config["routing"] = json!({"paths": path(allowed)});
            assert!(validate(config.clone()).is_ok(), "{allowed}");
        }
        // A network covering the virtual subnet is refused for that reason
        // (spec §17.2.2), not for the host group.
        config["routing"] = json!({"paths": path("10.0.0.0/8")});
        assert_eq!(
            validate(config.clone()).err().unwrap(),
            "mesh path to_subnet overlaps the virtual subnet"
        );
        // A path to a member of the network is not affected.
        config["routing"] =
            json!({"paths": [{"to_peer": "10.144.144.7", "via": ["10.144.144.9"]}]});
        assert!(validate(config).is_ok());

        // The shared check, as every replacement of the path list uses it.
        let groups = vec![HostGroup {
            cidr: IpNet::parse("10.127.1.0/24").unwrap(),
            gateway: "gw-a".into(),
            backup_gateway: None,
        }];
        let to = |text: &str| CustomPath {
            target: PathTarget::Subnet(IpNet::parse(text).unwrap()),
            via: vec!["10.144.144.9".parse().unwrap()],
            bidirectional: false,
        };
        assert!(check_paths_against_host_groups(&[to("10.127.1.7/32")], &groups).is_err());
        assert!(check_paths_against_host_groups(&[to("10.127.1.0/24")], &groups).is_ok());
        assert!(check_paths_against_host_groups(&[to("10.127.1.0/24")], &[]).is_ok());
    }

    #[test]
    fn instance_ids_follow_the_contract() {
        for id in ["a", "0", "gw-a", "A-b-9", &"x".repeat(64)] {
            assert!(valid_instance_id(id), "{id}");
        }
        for id in ["", "-a", "a b", "a_b", "é", &"x".repeat(65)] {
            assert!(!valid_instance_id(id), "{id}");
        }
    }
}
