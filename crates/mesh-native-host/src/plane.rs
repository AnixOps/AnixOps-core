//! Which plane carries a network, and what the other plane must refuse
//! (§§13.2, 13.3 and 13.9). The integrations of the kernel and of the
//! embedded engine admit traffic through this type only.
//!
//! One network runs on one plane at a time. The choice follows the state the
//! control plane sends and nothing else: no failed handshake, expired
//! certificate, lost path or missing graph moves a network back to the
//! compatibility plane. Such a network, or peer, is unreachable.

use std::collections::BTreeSet;

use mesh_native_graph::Snapshot;

/// The state of a network's native protocol as the control plane sends it.
/// The control plane's `disabling` is sent as `Off`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum NativeState {
    #[default]
    Off,
    Preparing,
    Active,
}

/// The plane that carries a network's traffic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Plane {
    Compat,
    Native,
}

/// What the integration does after [`PlaneSelection::request`], in the order
/// given. The two planes never carry traffic at the same time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlaneChange {
    Unchanged,
    /// Start enrolling, and keep certificate and graph
    /// ([`crate::first_graph`]) without opening a [`crate::Host`]: no native
    /// message is sent or answered. A fixed port is bound now. The
    /// compatibility plane goes on.
    Prepare,
    /// Drop what [`PlaneChange::Prepare`] started, except the keys and the
    /// trust state.
    Cancel,
    /// Store [`PlaneSelection::is_active`], stop the compatibility network,
    /// then start the native one. Without a certificate or graph the network
    /// stays stopped and reports why.
    Activate,
    /// Stop taking sessions, close them all with SessionClose, release the
    /// port, store [`PlaneSelection::is_active`], then start the
    /// compatibility network. This never waits for a certificate, a graph or
    /// a peer.
    Deactivate,
}

/// The plane selection of one network of this device.
#[derive(Clone, Copy, Debug, Default)]
pub struct PlaneSelection {
    state: NativeState,
}

impl PlaneSelection {
    /// `active` is what [`Self::is_active`] said when it was last stored;
    /// `false` for a network that never stored it.
    pub fn restore(active: bool) -> Self {
        let state = if active {
            NativeState::Active
        } else {
            NativeState::Off
        };
        Self { state }
    }

    /// Takes the state of the current configuration, `None` when it has no
    /// native section or could not be fetched. Only an explicit
    /// [`NativeState::Off`] leaves the active state (§13.9).
    pub fn request(&mut self, requested: Option<NativeState>) -> PlaneChange {
        use NativeState::{Active, Off, Preparing};
        let Some(next) = requested else {
            return PlaneChange::Unchanged;
        };
        let change = match (self.state, next) {
            (Off, Preparing) => PlaneChange::Prepare,
            (Off | Preparing, Active) => PlaneChange::Activate,
            (Preparing, Off) => PlaneChange::Cancel,
            (Active, Off) => PlaneChange::Deactivate,
            (Off, Off) | (Preparing, Preparing) | (Active, Preparing | Active) => {
                return PlaneChange::Unchanged
            }
        };
        self.state = next;
        change
    }

    pub fn state(&self) -> NativeState {
        self.state
    }

    /// What must outlive the process.
    pub fn is_active(&self) -> bool {
        self.state == NativeState::Active
    }

    /// The only plane that may carry this network's traffic, whether or not
    /// it currently can.
    pub fn plane(&self) -> Plane {
        if self.is_active() {
            Plane::Native
        } else {
            Plane::Compat
        }
    }

    /// The compatibility static keys the compatibility handshake of `own`
    /// must refuse, whether or not a native path to their owners works
    /// (§13.3): those of the members whose records, like the record of
    /// `own`, have the native protocol. Certificate validity does not count.
    /// Empty unless the state is active: a preparing graph describes the
    /// network after the switch and is not acted on.
    pub fn refused_compat_keys(&self, graph: &Snapshot, own: u32) -> BTreeSet<[u8; 32]> {
        if !self.is_active() {
            return BTreeSet::new();
        }
        // A node whose own record is not loaded or not native knows of no
        // pair that is.
        let own_native = graph
            .listed_members()
            .any(|record| record.node_id == own && record.native.is_some());
        let members = graph
            .listed_members()
            .filter(|record| record.node_id != own)
            .map(|record| (record.native.is_some(), record.compat_static_key));
        both_native(own_native, members)
    }
}

/// The compatibility keys of the members `(native, compat key)` that, with a
/// native node on this side, form a pair with the native protocol.
fn both_native(
    own_native: bool,
    members: impl Iterator<Item = (bool, Option<[u8; 32]>)>,
) -> BTreeSet<[u8; 32]> {
    members
        .filter(|&(native, _)| own_native && native)
        .filter_map(|(_, key)| key)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use NativeState::{Active, Off, Preparing};

    #[test]
    fn one_plane_per_network_and_only_off_leaves_native() {
        let mut selection = PlaneSelection::default();
        assert_eq!(selection.request(None), PlaneChange::Unchanged);
        assert_eq!(selection.request(Some(Off)), PlaneChange::Unchanged);
        assert_eq!(selection.request(Some(Preparing)), PlaneChange::Prepare);
        assert_eq!(selection.plane(), Plane::Compat);
        assert_eq!(selection.request(Some(Active)), PlaneChange::Activate);
        assert_eq!(selection.plane(), Plane::Native);
        for requested in [None, Some(Preparing), Some(Active)] {
            assert_eq!(selection.request(requested), PlaneChange::Unchanged);
            assert_eq!(selection.plane(), Plane::Native);
        }
        let mut restarted = PlaneSelection::restore(selection.is_active());
        assert_eq!(restarted.plane(), Plane::Native);
        assert_eq!(restarted.request(Some(Off)), PlaneChange::Deactivate);
        assert_eq!(restarted.plane(), Plane::Compat);
    }

    #[test]
    fn preparing_is_cancelled_and_a_new_member_joins_active() {
        let mut selection = PlaneSelection::restore(false);
        selection.request(Some(Preparing));
        assert_eq!(selection.request(Some(Off)), PlaneChange::Cancel);
        assert_eq!(selection.request(Some(Active)), PlaneChange::Activate);
    }

    #[test]
    fn only_pairs_with_the_native_protocol_are_refused() {
        let members = [(true, Some([1; 32])), (false, Some([2; 32])), (true, None)];
        let refused = both_native(true, members.into_iter());
        assert_eq!(refused, BTreeSet::from([[1; 32]]));
        assert!(both_native(false, members.into_iter()).is_empty());
    }
}
