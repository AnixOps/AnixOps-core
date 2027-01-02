//! What source routing needs to know about the network's members.

use mesh_native_graph::{Capabilities, Lookup, PageAuthority, Role, TransitionKind, VerifiedGraph};

use crate::{GraphDirectory, PeerDirectory};

/// Whether the graph lets a node serve as a waypoint (§6.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Standing {
    Allowed,
    /// No `waypoint` capability, an access node, suspended or not listed.
    NotAuthorized,
    Revoked,
}

/// [`GraphDirectory`] is the production one.
pub trait PathDirectory {
    fn path_network(&self) -> [u8; 16];
    fn standing(&self, node_id: u32) -> Standing;
    /// The signing keys a report of the member may carry: the record's, and the
    /// previous one during a rotation (§2.6 point 3).
    fn report_keys(&self, node_id: u32) -> Vec<[u8; 32]>;
}

impl PathDirectory for GraphDirectory {
    fn path_network(&self) -> [u8; 16] {
        PeerDirectory::network_id(self)
    }

    fn standing(&self, node_id: u32) -> Standing {
        let Lookup::Present(record) = self.snapshot().lookup(node_id) else {
            return Standing::NotAuthorized;
        };
        let Some(native) = record.native.as_ref() else {
            return Standing::NotAuthorized;
        };
        if PeerDirectory::peer(self, node_id).is_none() {
            return if record.suspended {
                Standing::NotAuthorized
            } else {
                Standing::Revoked
            };
        }
        if native.role != Role::Access && native.caps.contains(Capabilities::WAYPOINT) {
            Standing::Allowed
        } else {
            Standing::NotAuthorized
        }
    }

    fn report_keys(&self, node_id: u32) -> Vec<[u8; 32]> {
        if PeerDirectory::peer(self, node_id).is_none() {
            return Vec::new();
        }
        let snapshot = self.snapshot();
        let Lookup::Present(record) = snapshot.lookup(node_id) else {
            return Vec::new();
        };
        let current = record.native.as_ref().map(|native| native.sign_pub);
        let previous =
            snapshot
                .transitions(node_id)
                .iter()
                .filter_map(|transition| match transition.kind {
                    TransitionKind::Rotation {
                        prev_sign_pub,
                        authority,
                        ..
                    } if !snapshot.requires_root()
                        || matches!(authority, PageAuthority::RootSigned) =>
                    {
                        Some(prev_sign_pub)
                    }
                    _ => None,
                });
        current.into_iter().chain(previous).collect()
    }
}
