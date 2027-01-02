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
//! [`Host::tick`] also keeps link sessions with the border nodes and relays of
//! the graph, so that members which cannot reach each other directly learn a
//! route through one of them before any traffic.
//!
//! Towards a virtual interface, [`Host::send_packet`] picks the member,
//! [`Host::tunnel_routes`] lists what belongs in it, and arriving packets that
//! this node forwards have their TTL lowered. [`enroll_request`] builds the
//! signed request for a certificate.
//!
//! [`PlaneSelection`] decides which plane a network runs on (§13.9) and what
//! the compatibility handshake must refuse (§13.3). Source routes (§6) and
//! reservations at a relay (§9.2) are not wired in yet.
#![forbid(unsafe_code)]

mod drive;
mod enroll;
mod forward;
mod graph;
mod host;
mod peering;
mod plane;
mod platform;
mod rotation;
mod store;
mod tunnel;

pub use enroll::{enroll_request, EnrollParameters, EnrollRequest, Signer};
pub use graph::first_graph;
pub use host::{Host, HostConfig, HostError, HostOutput};
pub use plane::{NativeState, Plane, PlaneChange, PlaneSelection};
pub use platform::Platform;
pub use store::{Kept, Store, StoreError, Stored};
