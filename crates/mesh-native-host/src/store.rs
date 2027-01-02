//! What must outlive the process (§§3.7, 11.4 and 11.7).

use mesh_native_core::admission::replay::ResponderSnapshot;
use mesh_native_core::WallTime;
use mesh_native_graph::{PendingSet, TrustState};
use mesh_native_node::Restored;

/// A record could not be made durable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoreError;

/// The integration's persistent storage of one network. Every call returns only
/// after the record is durable.
pub trait Store {
    /// The trust state and the bytes of the graph it describes, together
    /// (§11.4). On an error the graph is not used. Keep the trust state
    /// readable when the graph's bytes are lost: [`Kept`] needs it.
    fn save_graph(
        &mut self,
        state: &TrustState,
        manifest: &[u8],
        pages: &[&[u8]],
    ) -> Result<(), StoreError>;

    /// The pending restrictions of §11.7, replacing the stored set.
    fn save_pending(&mut self, pending: &PendingSet) -> Result<(), StoreError>;

    /// The responder's replay snapshot (§3.7), replacing the stored one.
    fn save_replay(&mut self, snapshot: ResponderSnapshot) -> Result<(), StoreError>;

    /// Initiator timestamps (§3.7), per node and static key. Each replaces the
    /// stored one of its key, also when it is lower; the others stay.
    fn save_initiators(
        &mut self,
        timestamps: &[(u32, [u8; 32], WallTime)],
    ) -> Result<(), StoreError>;
}

/// What outlives a lost graph cache, for [`crate::first_graph`]. The default is
/// a node that has just enrolled. Only a new enrollment may discard any of it.
#[derive(Default)]
pub struct Kept {
    pub state: TrustState,
    pub pending: PendingSet,
    pub replay: Restored,
}

/// What an earlier process stored, for [`crate::Host::open`]. If the graph's
/// bytes are missing or damaged, use [`crate::first_graph`] with the rest.
pub struct Stored {
    pub state: TrustState,
    pub manifest: Vec<u8>,
    pub pages: Vec<Vec<u8>>,
    pub pending: PendingSet,
    pub replay: Restored,
}
