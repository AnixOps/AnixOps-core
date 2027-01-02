//! The ways a protocol datagram can travel, and the few places that depend on
//! which one it is (§§5.1 and 7).

use std::net::SocketAddr;

use mesh_native_core::admission::limits::InitiatorTransport;
use mesh_native_core::fragment::Carrier;
use mesh_native_core::session::Carrier as SessionCarrier;

use crate::frame;

/// Handshake datagrams never exceed this, whatever the carrier allows (§3.2).
pub(crate) const HANDSHAKE_MTU: usize = 1200;
/// The same inside a forwarding frame: 960 bytes of data and 48 of envelope
/// (§5.3).
const FORWARDED_HANDSHAKE_MTU: usize = 1008;
/// Envelope and body header of a data packet (§4.6).
pub(crate) const DATA_OVERHEAD: usize = 35;
/// What the link session and the frame take of a datagram that is forwarded.
pub(crate) const FORWARD_OVERHEAD: usize = DATA_OVERHEAD + frame::OVERHEAD;

/// One connection of a connected carrier, unique for the life of a manager.
#[cfg(feature = "tcp")]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ConnectionId(pub(crate) u64);

/// Where one protocol datagram goes, or which way it came. QUIC DATAGRAM (§7.3)
/// will be a further variant, with the connection limits of TCP and
/// datagram-sized handshake fragments.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Path {
    /// Straight to the UDP carrier.
    Udp(SocketAddr),
    /// In a forwarding frame, through the link session with this node (§5.1).
    Via(u32),
    /// On a TCP connection with this remote address.
    #[cfg(feature = "tcp")]
    Stream(ConnectionId, SocketAddr),
}

impl Path {
    /// The TCP connection the path is bound to, if it is one.
    pub fn stream(self) -> Option<u64> {
        match self {
            Self::Udp(_) | Self::Via(_) => None,
            #[cfg(feature = "tcp")]
            Self::Stream(connection, _) => Some(connection.0),
        }
    }

    /// The datagram budget on this path: a stream frame takes no more than
    /// its limit, whatever the configured budget is (§7.2 point 1).
    pub fn datagram_mtu(self, configured: usize) -> usize {
        match self {
            Self::Udp(_) | Self::Via(_) => configured,
            #[cfg(feature = "tcp")]
            Self::Stream(..) => configured.min(crate::stream_frame::MAX_FRAME),
        }
    }

    /// How handshake messages are cut on this path.
    pub fn carrier(self, datagram_mtu: usize) -> Carrier {
        match self {
            Self::Udp(_) => Carrier::Datagram {
                mtu: datagram_mtu.min(HANDSHAKE_MTU),
            },
            // At most 960 bytes of data each (§5.3), and less where the link
            // session could not carry the frame.
            Self::Via(_) => Carrier::Datagram {
                mtu: datagram_mtu
                    .saturating_sub(FORWARD_OVERHEAD)
                    .min(FORWARDED_HANDSHAKE_MTU),
            },
            #[cfg(feature = "tcp")]
            Self::Stream(..) => Carrier::Tcp,
        }
    }

    pub fn session(self) -> SessionCarrier {
        match self {
            Self::Udp(_) => SessionCarrier::Udp,
            Self::Via(_) => SessionCarrier::Relay,
            #[cfg(feature = "tcp")]
            Self::Stream(..) => SessionCarrier::Tcp,
        }
    }

    /// The initiator quota an attempt on this path draws from.
    pub fn transport(self) -> InitiatorTransport {
        match self {
            Self::Udp(_) | Self::Via(_) => InitiatorTransport::Udp,
            #[cfg(feature = "tcp")]
            Self::Stream(..) => InitiatorTransport::Connected(
                mesh_native_core::admission::limits::ConnectedTransport::Tcp,
            ),
        }
    }
}
