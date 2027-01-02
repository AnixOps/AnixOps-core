//! The native plane of one managed network (`docs/protocols/mesh-native.md`),
//! shared by `anixops-mesh`, anixcore and the embedded engine:
//!
//! - [`state`]: the keys, pinned CA, certificate, plane and graph on disk.
//! - [`engine`]: the listen port, the virtual interface behind
//!   [`engine::Tunnel`], routes, names and status of one active network.
//! - [`runner`]: the thread an engine runs on.
//! - [`exchange`]: certificates, requests and graphs from the control plane,
//!   with or without a running engine.
//!
//! What only a platform can do, the interface itself and the socket options of
//! a VPN, stays with the integration.

pub mod engine;
pub mod exchange;
pub mod runner;
pub mod state;

pub use mesh_native_host::{NativeState, PlaneChange};

/// One warning line for the service log.
fn warn(kind: &str, detail: &str) {
    eprintln!(
        "{}",
        serde_json::json!({ "warning": kind, "detail": detail })
    );
}
