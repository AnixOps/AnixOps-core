//! What the host owns and exchanges with the session manager.

use std::net::SocketAddr;
use std::num::NonZeroU32;

use mesh_native_core::admission::replay::ResponderSnapshot;
use mesh_native_core::admission::AdmissionConfig;
use mesh_native_core::asymmetric::X25519Secret;
use mesh_native_core::session::DEFAULT_PERSISTENT_KEEPALIVE_SECS;
use mesh_native_core::{MonoMs, WallTime};

use crate::nat::ProbeProfile;
#[cfg(feature = "tcp")]
use crate::ConnectionId;
use crate::{FlowLimits, PacketDrop};

/// The smallest datagram budget that can carry a handshake (§3.2): 691 bytes of
/// fragment data and 48 bytes of envelope.
pub(crate) const MIN_DATAGRAM: usize = 739;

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
    /// The accepted keys in the order admission indexes them. `incoming` is the
    /// key of a certificate that is not in use yet.
    pub(crate) fn keys<'a>(
        &'a self,
        incoming: Option<&'a LocalKey>,
    ) -> impl Iterator<Item = &'a LocalKey> {
        std::iter::once(&self.current)
            .chain(&self.previous)
            .chain(incoming)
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
    /// Hand frames meant for another node, or for this node as a waypoint, to
    /// the host as [`Event::Transit`]. Off, they are dropped (§9.1).
    pub relay_handoff: bool,
    /// The probing budgets of this platform (§8.8).
    pub probe: ProbeProfile,
    /// Report direct AddrPing and AddrPong as [`Event::DirectPing`] and
    /// [`Event::DirectPong`]. [`crate::nat::Nat`] needs it.
    pub probe_events: bool,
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
            relay_handoff: false,
            probe: ProbeProfile::Full,
            probe_events: false,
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

/// What carries the packets for a peer, for the host to show (§7.6 point 5).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PathKind {
    #[default]
    Udp,
    Tcp,
    /// Forwarding frames through another node.
    Relay,
}

/// What happened, for the host.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Event {
    /// A new session with `peer` became current.
    SessionUp { peer: u32 },
    /// A handshake window closed without a session; queued packets were dropped.
    AttemptFailed { peer: u32 },
    /// The packets for `peer` now travel another way (§7.6 point 5). A peer
    /// starts out as [`PathKind::Udp`], so a session over UDP alone reports
    /// nothing.
    PathChanged { peer: u32, path: PathKind },
    /// A TCP connection of `peer` failed to open or was lost, as the host
    /// reported it to [`crate::Manager::tcp_closed`].
    #[cfg(feature = "tcp")]
    StreamClosed { peer: u32 },
    /// An IP packet from `peer` that passed §4.5 points 1 to 5 and the access
    /// rules of §12. A destination other than this node's own address is for the
    /// host to forward, which includes lowering its TTL (§4.5 point 6).
    Packet { peer: u32, packet: Vec<u8> },
    /// A control message of §5.4 for a later layer, within the sender's budget
    /// and on a session that may carry its type. `relayed` means it came
    /// through a forwarding frame, end to end.
    Control {
        peer: u32,
        relayed: bool,
        body: Vec<u8>,
    },
    /// A forwarding frame for another node or waypoint, received from the link
    /// peer `from`. Nothing has checked that this node may or should forward
    /// it. Only with [`NodeConfig::relay_handoff`].
    Transit { from: u32, frame: Vec<u8> },
    /// A PathError packet for this node that the link session with `link`
    /// carried. Nothing has checked it:
    /// [`crate::source_route::SourceRouter::on_path_error`] does.
    #[cfg(feature = "source-route")]
    PathError { link: u32, packet: Vec<u8> },
    /// An authenticated AddrPing that came straight from `from`; it has been
    /// answered already. Only with [`NodeConfig::probe_events`].
    DirectPing {
        peer: u32,
        from: SocketAddr,
        supplement: bool,
    },
    /// An AddrPong that came straight from `from`, saying where this node was
    /// seen. Only with [`NodeConfig::probe_events`].
    DirectPong {
        peer: u32,
        from: SocketAddr,
        tx_id: u64,
        observed: SocketAddr,
    },
}

/// Why something from a link or end-to-end session was dropped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkDrop {
    /// A forwarding frame that breaks §5.2, or one inside another.
    Frame,
    /// A frame of this node's own that came back.
    Loop,
    /// A frame for another node while hand-off is off.
    Transit,
    /// The authenticated peer is not the `src_node` of the frame.
    Source,
    /// A PathError without the feature `source-route`.
    Payload,
    /// Over the control message budget of §5.4.
    ControlRate,
    /// A reserved or malformed control message, or one on the wrong session.
    ControlType,
}

pub(crate) const LINK_DROPS: usize = 7;

/// What the host must do after a call, in order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Output {
    Transmit {
        to: SocketAddr,
        datagram: Vec<u8>,
    },
    Event(Event),
    /// Open a TCP connection, then call `tcp_opened` or `tcp_closed`.
    #[cfg(feature = "tcp")]
    Connect {
        connection: ConnectionId,
        to: SocketAddr,
    },
    /// Write these bytes, already framed, to the connection. A host that cannot
    /// keep up drops the whole item, never part of it.
    #[cfg(feature = "tcp")]
    Stream {
        connection: ConnectionId,
        bytes: Vec<u8>,
    },
    /// Close the connection and forget it.
    #[cfg(feature = "tcp")]
    Disconnect {
        connection: ConnectionId,
    },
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
    /// The peer did not answer and is cooling down (§3.10), or the first link
    /// of a strict source route is down.
    Unreachable,
    /// A strict source route is not active (§6.5 point 5).
    Blocked,
    /// No current session to carry a control message.
    NoSession,
    /// The packet does not fit; `available` is the inner MTU.
    Mtu { available: usize },
}
