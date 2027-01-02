//! Without the feature `mesh-native` every managed network runs on the
//! compatibility plane; the calls of `managed` do nothing here.

use outbound_mesh::status::{ManagedNetwork, ManagedNetworkStatus};
use outbound_mesh::{IpNet, MeshSettings};

use super::{Inner, Instance, State};

/// No configuration has a native section.
pub(super) struct Sections;

/// No engine exists.
pub(super) enum Running {}

impl Running {
    pub(super) async fn stop(self) {
        match self {}
    }

    pub(super) fn describe(&self, _: &mut ManagedNetworkStatus, _: &MeshSettings) {
        match *self {}
    }

    pub(super) fn interface(&self) -> &str {
        match *self {}
    }
}

pub(super) fn take_sections(_: &Inner) -> Sections {
    Sections
}

pub(super) fn use_sections(_: &Inner, _: Sections) {}

pub(super) fn plan(_: &Inner, _: &[ManagedNetwork]) {}

pub(super) fn keep_plane(
    _: &Inner,
    _: &str,
    instance: &mut Instance,
    settings: &MeshSettings,
) -> bool {
    super::keep(instance, settings)
}

pub(super) async fn start(
    _: &Inner,
    _: &str,
    _: &MeshSettings,
    _: &mut Vec<String>,
    _: &[IpNet],
) -> Option<State> {
    None
}
