//! Networking layer of the native mesh protocol (§0.7).
//!
//! [`Manager`] is a caller-driven state machine: it performs no I/O, starts no
//! threads and reads no clock. The host supplies datagrams, packets, time and
//! randomness, and drains [`Output`]s. The `udp` feature adds a thin UDP
//! carrier around it (§7.2). The `tcp` feature adds length-prefixed TCP
//! framing and connection limits, and with `udp` the sockets too. The `routing`
//! feature adds the routing of §10 in [`routing`], on top of the manager.
//!
//! A pair of nodes has one session (§5.1). It serves as a link session when its
//! packets go straight to the carrier, and as an end-to-end session when they
//! travel in forwarding frames (§5.2) through a next hop the host names with
//! [`Manager::set_next_hop`].
//!
//! With a TCP endpoint from [`PeerDirectory::tcp_endpoint`] the manager races
//! TCP against UDP, falls back to it when UDP falls silent and switches to a
//! better standby session (§7.6). [`Event::PathChanged`] tells the host.
//!
//! [`Spread`] runs beside the manager and carries the graph version hints,
//! revocation notices and page transfer of §§11.6 and 11.7.
//!
//! The `relay` feature adds the relay service and reservations of §9. The
//! `source-route` feature adds the source routes of §6 in [`source_route`]:
//! the originator's paths, and with `relay` the waypoint.
#![forbid(unsafe_code)]

mod control;
mod directory;
mod filter;
mod flow;
mod fragments;
mod frame;
mod inner;
mod link;
mod local;
mod manager;
pub mod nat;
mod peer;
#[cfg(feature = "relay")]
mod relay;
#[cfg(feature = "routing")]
pub mod routing;
mod source;
#[cfg(feature = "source-route")]
pub mod source_route;
mod spread;
#[cfg(feature = "tcp")]
mod stream_frame;
#[cfg(feature = "tcp")]
mod streams;
#[cfg(all(feature = "tcp", feature = "udp"))]
mod tcp_io;
#[cfg(all(feature = "tcp", feature = "udp"))]
pub use tcp_io::{Sockets, StreamEvent};
#[cfg(feature = "udp")]
pub mod udp;

pub use directory::{GraphDirectory, LocalPolicy, PeerDirectory, PeerGrant, PeerRecord};
pub use filter::{AccessFilter, Outbound, PacketDrop};
pub use flow::FlowLimits;
pub use frame::Frame;
#[cfg(feature = "tcp")]
pub use link::ConnectionId;
pub use local::{
    Env, Event, LinkDrop, LocalIdentity, LocalKey, NodeConfig, Output, PathKind, Restored,
    SendError,
};
pub use manager::Manager;
#[cfg(feature = "relay")]
pub use relay::{RelayConfig, RelayDrop, RelayService, ReservationClient};
pub use source::{SourceIndex, VERIFIED_PER_MEMBER};
pub use spread::{Discard, Spread, SpreadConfig, SpreadEnv, SpreadOutput, SpreadReport};
