//! What only the platform can do, and the graph's signing keys as the parts of
//! the node layer ask for them.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use mesh_native_node::nat::NatHost;
use mesh_native_node::routing::RouteSigner;

/// The integration's side of one network.
pub trait Platform: Send + Sync {
    /// An Ed25519 signature with the private key of `sign_pub`, the signing key
    /// of the certificate in use. It changes with the certificate (§2.6).
    fn sign(&self, sign_pub: &[u8; 32], message: &[u8]) -> [u8; 64];

    /// Whether the routing table sends `address` into a virtual interface
    /// (§8.2 point 5).
    fn via_tunnel(&self, address: IpAddr) -> bool;
}

/// Signing keys shared between the host and the parts that own a [`Bridge`].
#[derive(Default)]
pub(crate) struct Keys {
    own: Mutex<[u8; 32]>,
    members: Mutex<BTreeMap<u32, Vec<[u8; 32]>>>,
}

impl Keys {
    pub(crate) fn set_own(&self, sign_pub: [u8; 32]) {
        *lock(&self.own) = sign_pub;
    }

    pub(crate) fn set_members(&self, members: BTreeMap<u32, Vec<[u8; 32]>>) {
        *lock(&self.members) = members;
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// [`Platform`] as NAT traversal and routing see it.
#[derive(Clone)]
pub(crate) struct Bridge {
    pub(crate) platform: Arc<dyn Platform>,
    pub(crate) keys: Arc<Keys>,
}

impl Bridge {
    fn signature(&self, message: &[u8]) -> [u8; 64] {
        let own = *lock(&self.keys.own);
        self.platform.sign(&own, message)
    }
}

impl RouteSigner for Bridge {
    fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signature(message)
    }
}

impl NatHost for Bridge {
    fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signature(message)
    }

    fn sign_keys(&self, node: u32) -> Vec<[u8; 32]> {
        lock(&self.keys.members)
            .get(&node)
            .cloned()
            .unwrap_or_default()
    }

    fn via_tunnel(&self, address: IpAddr) -> bool {
        self.platform.via_tunnel(address)
    }
}
