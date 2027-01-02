//! The engine's interface as packet channels to the host.

use std::collections::BTreeSet;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use mesh_native_engine::engine::Tunnel;
use outbound_mesh::IpNet;
use tokio::sync::mpsc;

/// Packets queued each way; one more is dropped, as on a full interface.
const QUEUE: usize = 256;

/// The host's end of a running network's interface. Dropping `to_mesh` ends
/// the engine.
pub struct PacketPort {
    /// IP packets of this device into the mesh, at most 1280 bytes each.
    pub to_mesh: mpsc::Sender<Vec<u8>>,
    /// IP packets for this device.
    pub from_mesh: mpsc::Receiver<Vec<u8>>,
}

type Networks = Vec<(IpAddr, u8)>;

/// What the host and the engine share across engine restarts.
#[derive(Clone, Default)]
pub(super) struct Device {
    routes: Arc<Mutex<BTreeSet<(IpAddr, u8)>>>,
    /// `None` until they could be read.
    local: Arc<Mutex<Option<Networks>>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Device {
    pub fn routes(&self) -> Vec<(IpAddr, u8)> {
        lock(&self.routes).iter().copied().collect()
    }

    pub fn set_local(&self, local: Networks) {
        *lock(&self.local) = Some(local);
    }

    pub fn knows_local(&self) -> bool {
        lock(&self.local).is_some()
    }

    /// A new port, and what makes the engine's side of it at every start.
    pub fn connect(
        &self,
    ) -> (
        PacketPort,
        impl FnMut() -> io::Result<PacketTunnel> + Send + 'static,
    ) {
        eprintln!("DBG new port");
        let (to_mesh, incoming) = mpsc::channel(QUEUE);
        let (outgoing, from_mesh) = mpsc::channel(QUEUE);
        let incoming = Arc::new(tokio::sync::Mutex::new(incoming));
        let device = self.clone();
        let factory = move || {
            eprintln!("DBG new tunnel");
            Ok(PacketTunnel {
                incoming: Arc::clone(&incoming),
                outgoing: outgoing.clone(),
                device: device.clone(),
            })
        };
        (PacketPort { to_mesh, from_mesh }, factory)
    }
}

pub(super) struct PacketTunnel {
    incoming: Arc<tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>>,
    outgoing: mpsc::Sender<Vec<u8>>,
    device: Device,
}

impl Tunnel for PacketTunnel {
    fn name(&self) -> &str {
        "anixmesh-embedded"
    }

    /// Cancel safe. A packet longer than `buffer` is cut to fill it, which the
    /// engine drops as too large.
    async fn recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let Some(packet) = self.incoming.lock().await.recv().await else {
            return Err(io::ErrorKind::BrokenPipe.into());
        };
        eprintln!("DBG tunnel recv {} v{}", packet.len(), packet.first().map_or(0, |b| b >> 4));
        let length = packet.len().min(buffer.len());
        buffer[..length].copy_from_slice(&packet[..length]);
        Ok(length)
    }

    async fn send(&self, packet: &[u8]) -> io::Result<usize> {
        // A host that does not keep up loses packets.
        let _ = self.outgoing.try_send(packet.to_vec());
        Ok(packet.len())
    }

    fn add_route(&self, network: IpAddr, prefix: u8) -> io::Result<()> {
        lock(&self.device.routes).insert((network, prefix));
        Ok(())
    }

    fn remove_route(&self, network: IpAddr, prefix: u8) -> io::Result<()> {
        lock(&self.device.routes).remove(&(network, prefix));
        Ok(())
    }

    fn local_networks(&self) -> io::Result<Vec<(IpAddr, u8)>> {
        // Without them no route may be installed.
        let local = lock(&self.device.local).clone();
        local.ok_or_else(|| io::Error::other("the device's networks are not known yet"))
    }

    fn foreign_routes(&self) -> io::Result<Vec<IpNet>> {
        Ok(Vec::new())
    }
}
