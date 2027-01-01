//! The socket of the port mapping client, on the tokio runtime.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use mesh_native_core::MonoMs;
use tokio::net::UdpSocket;
use tokio::time::{Duration, Instant};

use super::portmap::{Mapping, MappingClient, PORTMAP_CLIENT_PORT, PORTMAP_PORT};

/// A mapping of one port on one gateway. The host must keep the socket off the
/// virtual interface (§8.2 point 6).
pub struct PortMapper {
    socket: UdpSocket,
    client: MappingClient,
    epoch: Instant,
    reported: Option<Mapping>,
}

impl PortMapper {
    /// `gateway` is the default gateway, `port` the protocol's IPv4 listening
    /// port and `nonce` fresh random bytes.
    pub async fn open(gateway: Ipv4Addr, port: u16, nonce: [u8; 12]) -> io::Result<Self> {
        let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let socket = match UdpSocket::bind(SocketAddr::new(any, PORTMAP_CLIENT_PORT)).await {
            Ok(socket) => socket,
            // Another client of this host holds it.
            Err(_) => UdpSocket::bind(SocketAddr::new(any, 0)).await?,
        };
        socket.connect((gateway, PORTMAP_PORT)).await?;
        let IpAddr::V4(local) = socket.local_addr()?.ip() else {
            return Err(io::Error::from(io::ErrorKind::AddrNotAvailable));
        };
        Ok(Self {
            socket,
            client: MappingClient::new(local, port, nonce),
            epoch: Instant::now(),
            reported: None,
        })
    }

    fn now(&self) -> MonoMs {
        MonoMs(u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX))
    }

    /// Runs the client until the external address changes, also to none.
    pub async fn changed(&mut self) -> Option<Mapping> {
        let mut buffer = [0; 1100];
        loop {
            if let Some(request) = self.client.poll(self.now()) {
                // A lost request is retried by the schedule.
                let _ = self.socket.send(&request).await;
            }
            let current = self.client.mapping();
            if current.map(|m| m.external) != self.reported.map(|m| m.external) {
                self.reported = current;
                return current;
            }
            let wait = self.client.next_deadline().0.saturating_sub(self.now().0);
            let sleep = tokio::time::sleep(Duration::from_millis(wait.max(1)));
            tokio::select! {
                received = self.socket.recv(&mut buffer) => match received {
                    Ok(length) => {
                        let now = self.now();
                        self.client.receive(now, &buffer[..length]);
                    }
                    // An ICMP error of an earlier send; the schedule goes on.
                    Err(_) => tokio::time::sleep(Duration::from_millis(wait.max(1))).await,
                },
                () = sleep => {}
            }
        }
    }

    /// Removes the mapping when leaving.
    pub async fn release(mut self) {
        if let Some(request) = self.client.release() {
            let _ = self.socket.send(&request).await;
        }
    }
}
