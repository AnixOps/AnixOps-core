//! The host layer of the native mesh protocol that every integration shares.
//!
//! [`Host`] joins the session manager, NAT traversal, routing, the spreading of
//! the control plane and the relay of `mesh-native-node`, and owns the adopted
//! network graph. It is caller driven like its parts: it opens no socket,
//! starts no thread and reads no clock. The integration feeds it datagrams,
//! packets, graphs and time, drains [`Host::poll_output`] after every call and
//! calls [`Host::tick`] at [`Host::next_deadline`]. Storage goes through
//! [`Store`], keys and the routing table through [`Platform`].
//!
//! Source routes (§6), reservations at a relay (§9.2) and plane selection
//! (§13) are not wired in yet.
#![forbid(unsafe_code)]

mod drive;
mod graph;
mod host;
mod platform;
mod rotation;
mod store;

pub use graph::first_graph;
pub use host::{Host, HostConfig, HostError, HostOutput};
pub use platform::Platform;
pub use store::{Kept, Store, StoreError, Stored};
