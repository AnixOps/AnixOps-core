//! Route synchronisation and path choice (spec §12, §13).

pub mod arbitration;
pub mod center;
pub mod messages;
pub mod profile;
pub mod sync;
#[path = "sync/debug.rs"]
pub(crate) mod sync_debug;
pub mod topology;

pub use messages::{
    ConnGraph, FeatureFlags, ProfileAutoAddrs, RoutePeerInfo, SyncRouteRequest, SyncRouteResponse,
    Uuid,
};
pub use sync::RouteSync;
pub use topology::{Metric, Route, Topology};
