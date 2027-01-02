//! Relay service and reservations (§9).
//!
//! [`RelayService`] decides whether this node forwards a frame the manager
//! reported as [`crate::Event::Transit`], holds it in a bounded per-egress queue
//! and hands it back to [`Manager::relay`](crate::Manager::relay).
//! [`ReservationClient`] is the other side: a node that wants to stay reachable
//! through a relay. Both are caller driven and read no clock.
//!
//! A relay sees the forwarding header and the length of an end-to-end packet,
//! never its content: it holds no end-to-end key. The service keeps aggregate
//! counters only, no addresses and no history of who talked to whom (§9.4).

mod client;
mod messages;
mod queue;
mod quota;
mod service;
mod source;

pub use client::ReservationClient;
pub use service::{RelayConfig, RelayDrop, RelayService};
