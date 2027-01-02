//! Source routing (§6): path configuration and state on the originator, the
//! PathError packet, waypoint reports and path probes.
//!
//! [`SourceRouter`] is a caller-driven state machine like [`crate::Manager`]:
//! it performs no I/O and reads no clock. It tells the manager which route the
//! inner packets of each configured path take ([`PathOutput::Install`]) and
//! which probes to send, and it reads PathError packets and probe answers.
//! [`SourceRouter::on_event`] and [`SourceRouter::pump`] do that with a
//! manager. The host supplies what the route table and the graph know through
//! [`PathTopology`] and [`PathDirectory`].
//!
//! A waypoint is the relay service with [`crate::RelayService::set_waypoint`]
//! (feature `relay`); it signs its reports with a [`Reporter`].

mod compare;
mod directory;
mod drive;
mod origin;
mod probe;
#[cfg(feature = "relay")]
mod report;
#[cfg(feature = "routing")]
mod routed;
mod table;
mod wire;

use mesh_native_graph::Prefix;

pub use directory::{PathDirectory, Standing};
pub use origin::{PathEnv, SourceRouter};
#[cfg(feature = "relay")]
pub(crate) use report::Failure;
#[cfg(feature = "relay")]
pub use report::Reporter;
#[cfg(feature = "routing")]
pub use routed::RouterTopology;
pub use table::SourceRoute;
pub(crate) use table::SourceTable;
pub use wire::{ErrorReason, PathError, ReportSigner, PATH_ERROR_LEN};

/// Waypoints a path can name (§6.2 point 4).
pub const MAX_WAYPOINTS: usize = 6;

/// What a configured path applies to (§6.1 and `intranet-mesh.md` §17.2.2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathTarget {
    /// Inner packets for this node: `to_peer`.
    Node(u32),
    /// Inner packets for addresses of this prefix: `to_subnet`. The host
    /// checks that it does not overlap the virtual subnet.
    Subnet(Prefix),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PathConfig {
    /// Names the path in probes and reports; 0 is reserved (§6.6).
    pub route_id: u32,
    pub target: PathTarget,
    /// The waypoints, in order.
    pub via: Vec<u32>,
    /// Drop the traffic instead of falling back (§6.5 point 5).
    pub strict: bool,
}

/// Why a set of paths was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigError {
    /// A `route_id` of 0 or one used twice.
    RouteId,
    /// No waypoint, too many, a repeated one, this node or the target.
    Via,
    /// Two paths for one target, or this node as the target.
    Target,
}

/// The state of a path (§6.4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathState {
    Pending,
    Active,
    Fallback,
    /// A strict path whose condition for falling back holds.
    Blocked,
}

/// The reasons of §6.4.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FallbackReason {
    Unreachable,
    NotAuthorized,
    PathError,
    ProbeTimeout,
    HopLimit,
    Revoked,
}

/// What the host shows for one path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PathStatus {
    pub state: PathState,
    /// The reason and the node it concerns; `None` unless fallen back.
    pub cause: Option<(FallbackReason, u32)>,
}

/// What the route table and the directory know about a node right now.
pub trait PathTopology {
    /// The node the packets of `target` go to (`intranet-mesh.md` §15.2).
    fn destination(&self, target: &PathTarget) -> Option<u32>;
    /// Hops of the selected route to `node`; `None` without one.
    fn hops(&self, node: u32) -> Option<u8>;
    /// The link peer a frame for `node` goes to by the route table.
    fn next_hop(&self, node: u32) -> Option<u32>;
}

/// What the host must do after a call, in order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PathOutput {
    /// Route the inner packets of a path like this, or forget the path.
    Install {
        route_id: u32,
        entry: Option<(PathTarget, SourceRoute)>,
    },
    /// Send a PathProbe end to end to `node`: through `via`, and to
    /// `first_hop` if one is named. Report a probe that could not leave with
    /// [`SourceRouter::probe_unsent`].
    Probe {
        route_id: u32,
        nonce: u64,
        node: u32,
        first_hop: Option<u32>,
        via: Vec<u32>,
        body: Vec<u8>,
    },
    /// A path changed.
    Status { route_id: u32, status: PathStatus },
    /// A comparison probe came back through the alternative next hop only
    /// (§10.8 mitigation 3): judge the next hop towards `node`.
    Suspect { node: u32 },
}
