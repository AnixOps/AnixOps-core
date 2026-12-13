//! Address lookups for the joined networks.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use super::{network_of, Failure, Instance, Registry};
use crate::outbound::MeshOutbound;
use crate::ProbePath;

impl Registry {
    /// The joined network that routes `address`: the most specific of
    /// every joined network's virtual subnets, running or not, and the
    /// advertised subnets each running network holds (spec §15.4: a
    /// subnet goes to one network only). An address of a network whose
    /// driver does not run thus still goes to that network, and fails
    /// there, rather than on to the rules. The embedded engine sends such
    /// flows to that network ahead of the profile's rules
    /// (`mesh-status.md`).
    pub fn network_for(&self, address: IpAddr) -> Option<String> {
        let _read = self.publication.read();
        self.network_for_locked(address)
    }

    fn network_for_locked(&self, address: IpAddr) -> Option<String> {
        let owner = self.claims.lookup(address)?;
        Some(network_of(&owner).to_owned())
    }

    /// Resolves a route and captures its managed outbound in one publication.
    /// Profile routes have a name and use the profile's outbound table.
    pub fn route_for(&self, address: IpAddr) -> Option<(String, Option<MeshOutbound>)> {
        let _read = self.publication.read();
        let name = self.network_for_locked(address)?;
        let inner = self.lock();
        let row = inner.networks.get(&name)?;
        let outbound = row.managed_id.as_ref().map(|_| MeshOutbound {
            instance: row
                .instance
                .as_ref()
                .expect("managed route has an instance")
                .clone(),
            names: Some(self.names.clone()),
        });
        Some((name, outbound))
    }

    /// Queries the live mesh path using the network selected for this address.
    /// Applies to adopted profile and managed routes alike. The packet length
    /// includes its IP header. A change of owner or instance invalidates the
    /// result.
    pub async fn probe_path(
        &self,
        destination: IpAddr,
        packet_len: usize,
    ) -> io::Result<Option<ProbePath>> {
        let Some(instance) = self.path_query_instance(destination)? else {
            return Ok(None);
        };
        let path = instance.probe_path(destination, packet_len).await?;
        if !self
            .path_query_instance(destination)?
            .is_some_and(|current| Arc::ptr_eq(&instance, &current))
        {
            return Err(Failure::Replaced.error());
        }
        Ok(path)
    }

    fn path_query_instance(&self, destination: IpAddr) -> io::Result<Option<Arc<Instance>>> {
        let _read = self.publication.read();
        let Some(name) = self.network_for_locked(destination) else {
            return Ok(None);
        };
        let inner = self.lock();
        let row = inner
            .networks
            .get(&name)
            .ok_or_else(|| Failure::Stopped.error())?;
        row.instance
            .clone()
            .map(Some)
            .ok_or_else(|| row.failure.unwrap_or(Failure::Stopped).error())
    }
}
