//! `mesh_set_relay`: the local relaying switch of a running network.

use super::{editable_network, Network, Registry, RegistryError};
use crate::config::Role;

const ACCESS: &str = "mesh access nodes do not relay";
const WAYPOINT: &str = "mesh node waypoint_relay needs relay; turn waypoint_relay off first";

impl Network {
    /// Whether the node relays for others: the local override, else the
    /// settings'.
    pub(super) fn relay(&self) -> bool {
        self.relay_override.unwrap_or(self.settings.relay)
    }
}

impl Registry {
    /// `mesh_set_relay` (spec §14.2): full nodes only. Switching on never
    /// touches `waypoint_relay`; switching off while it is on is refused,
    /// because the waypoint service needs relaying (spec §17.2.4) and the
    /// command never turns `waypoint_relay` off. A running network takes
    /// the value without a restart; it is not kept beyond the engine.
    pub fn set_relay(&self, name: &str, enabled: bool) -> Result<(), RegistryError> {
        let _write = self.publication.write();
        let mut inner = self.lock();
        let network = editable_network(&mut inner, name)?;
        if network.settings.role != Role::Full {
            return Err(RegistryError::RelayRefused(ACCESS));
        }
        if !enabled && network.settings.waypoint_relay {
            return Err(RegistryError::RelayRefused(WAYPOINT));
        }
        if let Some(instance) = &network.instance {
            instance.set_relay(enabled);
        }
        network.relay_override = Some(enabled);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Registry, RegistryError};

    #[test]
    fn an_unknown_network_is_not_found() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let registry = Registry::new(runtime.handle().clone());
        assert!(matches!(
            registry.set_relay("nowhere", false),
            Err(RegistryError::NotFound)
        ));
    }
}
