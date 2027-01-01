//! What the host owns and exchanges with the session manager.

use std::net::SocketAddr;
use std::num::NonZeroU32;

use mesh_native_core::admission::replay::ResponderSnapshot;
use mesh_native_core::admission::AdmissionConfig;
use mesh_native_core::asymmetric::X25519Secret;
use mesh_native_core::session::DEFAULT_PERSISTENT_KEEPALIVE_SECS;
use mesh_native_core::{MonoMs, WallTime};

use crate::{FlowLimits, PacketDrop};

/// The smallest datagram budget that can carry a handshake (§3.2): 691 bytes of
/// fragment data and 48 bytes of envelope.
const MIN_DATAGRAM: usize = 739;

/// One static key with the certificate that names it.
pub struct LocalKey {
    pub secret: X25519Secret,
    pub certificate: Vec<u8>,
}

/// This node in one network.
pub struct LocalIdentity {
    pub node_id: NonZeroU32,
    pub network_id: [u8; 16],
    /// Used for outgoing handshakes.
    pub current: LocalKey,
    /// Still accepted while a static key rotation is in transition (§2.6).
    pub previous: Option<LocalKey>,
}

impl LocalIdentity {
    /// The keys in the order admission indexes them.
    pub(crate) fn keys(&self) -> impl Iterator<Item = &LocalKey> {
        std::iter::once(&self.current).chain(&self.previous)
    }
}

/// Platform budgets and timers.
#[derive(Clone, Copy)]
pub struct NodeConfig {
    pub admission: AdmissionConfig,
    /// The largest protocol datagram the carrier sends, `M` in §7.1.
    pub datagram_mtu: usize,
    /// Seconds between persistent keepalives, 0 to 120; 0 turns them off.
    pub persistent_keepalive_secs: u8,
    /// Peers that hold state at the same time.
    pub max_peers: usize,
    /// The flow table budget (§12.3).
    pub flows: FlowLimits,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            admission: AdmissionConfig::DESKTOP,
            // UDP over IPv6 on a 1500-byte path (§4.6). Lower values carry no
            // inner IPv6 traffic below 1315.
            datagram_mtu: 1452,
            persistent_keepalive_secs: DEFAULT_PERSISTENT_KEEPALIVE_SECS,
            max_peers: 4096,
            flows: FlowLimits::DESKTOP,
        }
    }
}

impl NodeConfig {
    pub(crate) fn valid(&self) -> bool {
        self.datagram_mtu >= MIN_DATAGRAM && self.persistent_keepalive_secs <= 120
    }
}

/// Replay state a previous process stored (§3.7).
#[derive(Default)]
pub struct Restored {
    pub responder: Option<ResponderSnapshot>,
    /// Per destination node and static key.
    pub initiators: Vec<(u32, [u8; 32], WallTime)>,
}

/// The inputs of one call.
pub struct Env<'a> {
    /// A monotonic clock, from any fixed origin.
    pub now: MonoMs,
    /// The local wall clock.
    pub wall: WallTime,
    /// Fills the buffer with fresh bytes from a CSPRNG.
    pub entropy: &'a mut dyn FnMut(&mut [u8]),
}

/// What happened, for the host.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Event {
    /// A new session with `peer` became current.
    SessionUp { peer: u32 },
    /// A handshake window closed without a session; queued packets were dropped.
    AttemptFailed { peer: u32 },
    /// An IP packet from `peer` that passed §4.5 points 1 to 5 and the access
    /// rules of §12. A destination other than this node's own address is for the
    /// host to forward, which includes lowering its TTL (§4.5 point 6).
    Packet { peer: u32, packet: Vec<u8> },
}

/// What the host must do after a call, in order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Output {
    Transmit { to: SocketAddr, datagram: Vec<u8> },
    Event(Event),
}

impl From<PacketDrop> for SendError {
    fn from(reason: PacketDrop) -> Self {
        match reason {
            PacketDrop::NotPrivate => Self::Address,
            PacketDrop::Route => Self::Route,
            PacketDrop::FlowFull | PacketDrop::FlowRate => Self::Flow,
            _ => Self::Packet,
        }
    }
}

/// Why a packet was not taken.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SendError {
    /// Not one whole, readable IPv4 or IPv6 packet.
    Packet,
    /// An address outside the private ranges (§4.5 point 7).
    Address,
    /// The destination does not belong to this peer (§4.5 point 7).
    Route,
    /// No room for the connection this packet opens (§12.3).
    Flow,
    /// Not a peer of this network, or the peer table is full.
    UnknownPeer,
    /// The peer did not answer and is cooling down (§3.10).
    Unreachable,
    /// The packet does not fit; `available` is the inner MTU.
    Mtu { available: usize },
}
