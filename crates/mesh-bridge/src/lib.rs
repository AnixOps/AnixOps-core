//! External network bridge of the intranet mesh (spec §15.12, requirement
//! R36; kernel 0.4, capability `mesh_external_bridge`).
//!
//! A Linux full node that sits in both an external network (another overlay
//! program's network) and one of our region networks advertises chosen
//! external addresses into the region, and forwards traffic from allowed
//! members to them with its own external address as the source. The import
//! is one way: nothing of ours is announced to the external network, and
//! new connections from it into the mesh are dropped.
//!
//! - [`config`]: the `external_bridge` section and its checks.
//! - [`ruleset`]: the nftables table of one bridge.
//! - [`apply`]: installing, replacing and removing it, the IPv4 forwarding
//!   switch, alerts and drop counters.
//! - [`conntrack`]: deleting the tracked connections a narrowed or
//!   removed bridge no longer allows.
//! - [`status`]: `externalBridge` of the status API and its digests.
//! - [`lock`]: the host-wide lock that keeps a second node program from
//!   cleaning up the first one's tables.
//! - [`mark`]: the active mark's content (tracked connections still to be
//!   deleted, the original IPv4 forwarding value) and the cleanup that
//!   reads it.
//! - [`router`]: the nftables table of a full node that advertises subnets
//!   (requirement R10), under the same lock and cleanup.
//!
//! The section's type and checks live in `outbound-mesh` (re-exported here
//! as [`config`]) so that the network config can carry it; the node
//! program (`apps/mesh-node`, `managed`) installs and removes the bridges.
//! See `docs/architecture/mesh-bridge.md`.

pub mod apply;
/// The `external_bridge` section and its checks; lives in `outbound-mesh`
/// so that the network config can carry it.
pub use outbound_mesh::bridge as config;
pub mod conntrack;
pub mod hostdir;
pub mod legacy_apply;
pub mod legacy_ownership;
pub mod legacy_rules;
pub mod lock;
pub mod mark;
pub mod router;
pub mod ruleset;
pub mod status;

pub use apply::{
    cleanup_all, cleanup_marked, probe, ApplyError, Bridge, BridgeAlert, CleanupError, Counters,
    FlowLists, Forwarding, Host, SystemHost,
};
pub use config::{BridgeError, ExternalBridge, ExternalBridgeConfig};
pub use hostdir::HostDir;
pub use lock::HostLock;
pub use router::Router;
pub use status::BridgeStatus;

/// The capability name a kernel lists once the node program applies
/// `external_bridge` (`docs/architecture/mesh-status.md`). Linux only.
pub const FEATURE: &str = "mesh_external_bridge";
