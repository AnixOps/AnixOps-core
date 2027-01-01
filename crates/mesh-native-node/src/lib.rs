//! Networking layer of the native mesh protocol (§0.7).
//!
//! [`Manager`] is a caller-driven state machine: it performs no I/O, starts no
//! threads and reads no clock. The host supplies datagrams, packets, time and
//! randomness, and drains [`Output`]s.
#![forbid(unsafe_code)]

mod directory;
mod local;
mod manager;
mod peer;
mod source;

pub use directory::{GraphDirectory, PeerDirectory, PeerGrant, PeerRecord};
pub use local::{Env, Event, LocalIdentity, LocalKey, NodeConfig, Output, Restored, SendError};
pub use manager::Manager;
pub use source::{SourceIndex, VERIFIED_PER_MEMBER};
