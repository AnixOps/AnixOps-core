//! Networking layer of the native mesh protocol (§0.7).
//!
//! [`Manager`] is a caller-driven state machine: it performs no I/O, starts no
//! threads and reads no clock. The host supplies datagrams, packets, time and
//! randomness, and drains [`Output`]s. The `udp` feature adds a thin UDP
//! carrier around it (§7.2).
#![forbid(unsafe_code)]

mod directory;
mod filter;
mod flow;
mod fragments;
mod inner;
mod local;
mod manager;
mod peer;
mod source;
#[cfg(feature = "udp")]
pub mod udp;

pub use directory::{GraphDirectory, LocalPolicy, PeerDirectory, PeerGrant, PeerRecord};
pub use filter::{AccessFilter, Outbound, PacketDrop};
pub use flow::FlowLimits;
pub use local::{Env, Event, LocalIdentity, LocalKey, NodeConfig, Output, Restored, SendError};
pub use manager::Manager;
pub use source::{SourceIndex, VERIFIED_PER_MEMBER};
