//! `subnets.accept` and `routing` on the native plane, with the meaning they
//! have on the compatibility plane. The members' own virtual addresses are
//! never limited: only advertised and carried subnets are.

use std::net::IpAddr;

use mesh_native_node::routing::MetricMode;
use outbound_mesh::config::{MeshSettings, RoutePolicy};
use outbound_mesh::packet::{addresses, Addresses};
use outbound_mesh::routes::{accepts, installs};
use outbound_mesh::IpNet;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Policy {
    virtual_subnets: Vec<IpNet>,
    accept: Vec<IpNet>,
    system_routes: Option<Vec<IpNet>>,
    route_policy: RoutePolicy,
}

impl Policy {
    pub fn of(settings: &MeshSettings) -> Self {
        Self {
            virtual_subnets: settings.virtual_subnets(),
            accept: settings.accept_subnets.clone(),
            system_routes: settings.system_routes.clone(),
            route_policy: settings.route_policy,
        }
    }

    pub(super) fn metric_mode(&self) -> MetricMode {
        match self.route_policy {
            RoutePolicy::Hops => MetricMode::Hops,
            RoutePolicy::Latency => MetricMode::Latency,
        }
    }

    fn is_virtual(&self, net: &IpNet) -> bool {
        self.virtual_subnets.iter().any(|own| own.covers(net))
    }

    fn admits(&self, address: IpAddr) -> bool {
        let host = IpNet::host(address);
        self.is_virtual(&host) || accepts(&self.accept, &host)
    }

    /// Those of the graph's routes that go into the system routing table.
    pub(super) fn system_routes(&self, mut wanted: Vec<(IpAddr, u8)>) -> Vec<(IpAddr, u8)> {
        wanted.retain(|&(network, prefix)| {
            IpNet::new(network, prefix).is_some_and(|net| {
                self.is_virtual(&net)
                    || (accepts(&self.accept, &net)
                        && installs(self.system_routes.as_deref(), &net))
            })
        });
        wanted
    }

    /// Whether a packet of this machine may go to its destination.
    pub(super) fn accepts_to(&self, packet: &[u8]) -> bool {
        self.accepts_end(packet, |ends| ends.destination)
    }

    /// Whether a packet a member delivered may come from its source.
    pub(super) fn accepts_from(&self, packet: &[u8]) -> bool {
        self.accepts_end(packet, |ends| ends.source)
    }

    fn accepts_end(&self, packet: &[u8], end: fn(Addresses) -> IpAddr) -> bool {
        // Without a limit nothing is looked at.
        self.accept.is_empty() || addresses(packet).is_ok_and(|ends| self.admits(end(ends)))
    }
}
