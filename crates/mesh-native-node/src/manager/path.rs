//! The few places of the manager that depend on a session's carrier.

use mesh_native_core::session::Slot;
use mesh_native_core::MonoMs;

use super::Manager;
use crate::link::Path;
#[cfg(not(feature = "tcp"))]
use crate::Env;
use crate::PeerDirectory;

impl<D: PeerDirectory> Manager<'_, D> {
    /// The path of the current session with `node`.
    pub(super) fn current_path(&mut self, now: MonoMs, node: u32) -> Option<Path> {
        let peer = self.peers.get_mut(node)?;
        let sessions = &mut peer.sessions;
        peer.meta
            .iter()
            .find(|&(&index, _)| sessions.slot(now, index) == Some(Slot::Current))
            .map(|(_, meta)| meta.link.path())
    }
}

/// Without TCP there are no connections to keep.
#[cfg(not(feature = "tcp"))]
impl<D: PeerDirectory> Manager<'_, D> {
    /// `None`: a datagram attempt.
    pub(super) fn attempt_stream(&mut self, _now: MonoMs, _node: u32) -> Option<Path> {
        None
    }

    pub(super) fn take_stream_send(&mut self, _path: Path) -> bool {
        true
    }

    pub(super) fn note_session(&mut self, _path: Path, _node: u32) {}

    pub(super) fn drop_streams(&mut self, _now: MonoMs, _node: u32) {}

    pub(super) fn drop_dial(&mut self, _now: MonoMs, _node: u32) {}

    pub(super) fn drop_spent(&mut self, _now: MonoMs, _node: u32) {}

    pub(super) fn tick_streams(&mut self, _env: &mut Env<'_>) {}

    pub(super) fn stream_deadline(&self) -> Option<MonoMs> {
        None
    }
}
