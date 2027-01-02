//! The virtual interface and the routes into it.

use std::collections::BTreeSet;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use mesh_native_host::Platform;
use outbound_mesh::IpNet;

use crate::state::NetworkState;
use crate::warn;

/// A virtual interface as the engine uses it.
#[allow(async_fn_in_trait)] // The engine runs on the thread that made it.
pub trait Tunnel {
    fn name(&self) -> &str;
    /// Marks the interface as this program's own for as long as the result is
    /// held, where the integration tells its own interfaces apart.
    fn claim(&self) -> Option<Box<dyn std::any::Any>> {
        None
    }
    /// Reads one IP packet; cancel safe.
    async fn recv(&self, buffer: &mut [u8]) -> io::Result<usize>;
    async fn send(&self, packet: &[u8]) -> io::Result<usize>;
    fn add_route(&self, network: IpAddr, prefix: u8) -> io::Result<()>;
    fn remove_route(&self, network: IpAddr, prefix: u8) -> io::Result<()>;
    /// The address networks of this machine's other interfaces.
    fn local_networks(&self) -> io::Result<Vec<(IpAddr, u8)>>;
    /// The routes of other programs' virtual interfaces.
    fn foreign_routes(&self) -> io::Result<Vec<IpNet>>;
}

/// The routes installed into the interface, shared with the probing layer.
#[derive(Clone, Default)]
pub(super) struct Routes(Arc<Mutex<BTreeSet<(IpAddr, u8)>>>);

impl Routes {
    fn installed(&self) -> MutexGuard<'_, BTreeSet<(IpAddr, u8)>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Installs `wanted` and removes the rest. A prefix that overlaps one of
    /// the machine's own networks stays out: its route would take that network
    /// into the tunnel. So does a subnet that overlaps a `foreign` route; the
    /// address of a single member goes before such a route.
    pub fn sync(
        &self,
        tunnel: &impl Tunnel,
        wanted: &[(IpAddr, u8)],
        local: &[(IpAddr, u8)],
        foreign: &[IpNet],
    ) {
        let wanted = usable(wanted, local, foreign);
        let mut installed = self.installed();
        let gone: Vec<_> = installed.difference(&wanted).copied().collect();
        for (network, prefix) in gone {
            if let Err(error) = tunnel.remove_route(network, prefix) {
                warn("route", &format!("{network}/{prefix}: {error}"));
            }
            installed.remove(&(network, prefix));
        }
        let new: Vec<_> = wanted.difference(&installed).copied().collect();
        for (network, prefix) in new {
            match tunnel.add_route(network, prefix) {
                Ok(()) => {
                    installed.insert((network, prefix));
                }
                Err(error) => warn("route", &format!("{network}/{prefix}: {error}")),
            }
        }
    }

    pub fn clear(&self, tunnel: &impl Tunnel) {
        self.sync(tunnel, &[], &[], &[]);
    }

    pub fn covers(&self, address: IpAddr) -> bool {
        self.installed()
            .iter()
            .filter_map(|&(network, prefix)| IpNet::new(network, prefix))
            .any(|net| net.contains(address))
    }
}

fn usable(
    wanted: &[(IpAddr, u8)],
    local: &[(IpAddr, u8)],
    foreign: &[IpNet],
) -> BTreeSet<(IpAddr, u8)> {
    let local: Vec<IpNet> = local
        .iter()
        .filter_map(|&(address, prefix)| IpNet::new(address, prefix))
        .collect();
    wanted
        .iter()
        .copied()
        .filter(|&(network, prefix)| {
            let single = prefix == if network.is_ipv4() { 32 } else { 128 };
            IpNet::new(network, prefix).is_some_and(|net| {
                !local.iter().any(|own| own.overlaps(&net))
                    && (single || !foreign.iter().any(|other| other.overlaps(&net)))
            })
        })
        .collect()
}

/// [`Platform`] over the state directory's keys and the installed routes.
pub(super) struct SystemPlatform {
    state: Arc<NetworkState>,
    routes: Routes,
}

impl SystemPlatform {
    pub fn new(state: Arc<NetworkState>, routes: Routes) -> Self {
        Self { state, routes }
    }
}

impl Platform for SystemPlatform {
    fn sign(&self, _sign_pub: &[u8; 32], message: &[u8]) -> [u8; 64] {
        // One signing key per network until rotation is supported.
        self.state.sign(message)
    }

    fn via_tunnel(&self, address: IpAddr) -> bool {
        self.routes.covers(address)
    }
}
