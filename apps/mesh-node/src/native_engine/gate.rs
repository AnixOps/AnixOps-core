//! The order of §13.9 between the stored plane and what runs.

use mesh_native_host::{NativeState, PlaneChange, PlaneSelection};

use crate::native_state::{NetworkState, StateError};

/// Which plane one network may run. The native plane is stored before it first
/// runs, and given up in storage only after it stopped; while it is stored the
/// compatibility network does not start. A state that cannot be read is an
/// error, on which neither plane starts.
pub struct PlaneGate<'a> {
    state: &'a NetworkState,
    selection: PlaneSelection,
}

impl<'a> PlaneGate<'a> {
    pub fn open(state: &'a NetworkState) -> Result<Self, StateError> {
        let selection = state.plane()?;
        Ok(Self { state, selection })
    }

    /// False while the native plane is wanted or still stored.
    pub fn compat_allowed(&self) -> Result<bool, StateError> {
        Ok(!self.selection.is_active() && !self.state.plane()?.is_active())
    }

    /// Takes the state of the current configuration. On
    /// [`PlaneChange::Activate`] the plane is already stored: stop the
    /// compatibility network, then start the engine. On
    /// [`PlaneChange::Deactivate`] stop the engine, then call
    /// [`Self::stopped`].
    pub fn request(&mut self, requested: Option<NativeState>) -> Result<PlaneChange, StateError> {
        let mut next = self.selection;
        let change = next.request(requested);
        if change == PlaneChange::Activate {
            self.state.save_plane(&next)?;
        }
        self.selection = next;
        Ok(change)
    }

    /// The engine has ended and released the port: gives the plane up.
    pub fn stopped(&mut self) -> Result<(), StateError> {
        if self.selection.is_active() {
            return Ok(());
        }
        self.state.save_plane(&self.selection)
    }
}
