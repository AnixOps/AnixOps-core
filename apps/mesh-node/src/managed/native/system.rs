//! What the engine of [`mesh_native_engine`] takes from this machine: the
//! system's virtual interface and the state of its clock.

use std::io;
use std::net::IpAddr;

use mesh_native_engine::engine::{Tunnel, INTERFACE_MTU};
use outbound_mesh::IpNet;

use crate::host_routes::{claim_own_interface, is_own_interface};
use crate::tun::{InterfaceAddresses, Tun};

/// The system's interface as the engine uses it.
pub(super) struct SystemTunnel(Tun);

impl SystemTunnel {
    #[cfg(target_os = "linux")]
    pub fn create(interface: &str, address: InterfaceAddresses) -> io::Result<Self> {
        let (address, address_v6) = address;
        Tun::create_managed(interface, address, address_v6, INTERFACE_MTU).map(Self)
    }

    #[cfg(not(target_os = "linux"))]
    pub fn create(interface: &str, address: InterfaceAddresses) -> io::Result<Self> {
        let (address, address_v6) = address;
        Tun::create(interface, address, address_v6, INTERFACE_MTU).map(Self)
    }
}

impl Tunnel for SystemTunnel {
    fn name(&self) -> &str {
        self.0.name()
    }

    fn claim(&self) -> Option<Box<dyn std::any::Any>> {
        Some(Box::new(claim_own_interface(self.0.name())))
    }

    async fn recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.recv(buffer).await
    }

    async fn send(&self, packet: &[u8]) -> io::Result<usize> {
        self.0.send(packet).await
    }

    fn add_route(&self, network: IpAddr, prefix: u8) -> io::Result<()> {
        self.0.add_route(network, prefix)
    }

    fn remove_route(&self, network: IpAddr, prefix: u8) -> io::Result<()> {
        self.0.remove_route(network, prefix)
    }

    fn local_networks(&self) -> io::Result<Vec<(IpAddr, u8)>> {
        let own = self.0.name();
        let skip = |name: &str| is_own_interface(name, &[own]);
        #[cfg(windows)]
        {
            crate::host_routes::local_networks(skip)
        }
        #[cfg(unix)]
        {
            crate::tun::local_networks(skip)
        }
    }

    fn foreign_routes(&self) -> io::Result<Vec<IpNet>> {
        Ok(crate::host_routes::foreign_routes(self.0.name())?.routes)
    }
}

/// The wall clock was synchronized lately (§11.4).
#[cfg(target_os = "linux")]
pub(super) fn clock_reliable() -> bool {
    /// `TIME_ERROR`: the kernel's clock is not synchronized.
    const UNSYNCHRONIZED: i32 = 5;
    // SAFETY: an all-zero `timex` asks for nothing to be changed.
    let mut time: libc::timex = unsafe { std::mem::zeroed() };
    // SAFETY: `time` is valid for the call.
    let state = unsafe { libc::adjtimex(&mut time) };
    (0..UNSYNCHRONIZED).contains(&state)
}

#[cfg(not(target_os = "linux"))]
pub(super) fn clock_reliable() -> bool {
    false
}
