//! The listen port: UDP and TCP on the same number, over both families (§7.2).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use mesh_native_host::Host;
use mesh_native_node::{Sockets, StreamEvent};
use tokio::net::UdpSocket;

use super::Clock;
use crate::state::NetworkState;

const BUFFER: usize = 65_535;
/// An IPv6 wildcard socket takes IPv4 too. Windows keeps it to IPv6.
const DUAL_STACK: bool = cfg!(not(windows));
/// Pause after a failed receive, so that a broken socket does not spin.
const RECEIVE_PAUSE: Duration = Duration::from_millis(100);

pub(super) enum Received {
    Datagram(SocketAddr, Vec<u8>),
    Stream(StreamEvent),
}

pub(super) struct Carriers {
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
    pub streams: Sockets,
    buffer4: Vec<u8>,
    buffer6: Vec<u8>,
}

impl Carriers {
    /// The IPv6 socket first: where it takes IPv4 too, the IPv4 one cannot be
    /// bound and is not needed; elsewhere that is an error, not a node deaf to
    /// IPv4. A fixed port listens on TCP as well.
    pub async fn bind(port: u16) -> io::Result<Self> {
        let any6 = SocketAddr::from((Ipv6Addr::UNSPECIFIED, port));
        let v6 = UdpSocket::bind(any6).await;
        let chosen = match &v6 {
            Ok(socket) => socket.local_addr()?.port(),
            Err(_) => port,
        };
        let any4 = SocketAddr::from((Ipv4Addr::UNSPECIFIED, chosen));
        let v4 = UdpSocket::bind(any4).await;
        let (v4, v6) = match (v4, v6) {
            (Ok(v4), v6) => (Some(v4), v6.ok()),
            (Err(_), Ok(v6)) if DUAL_STACK => (None, Some(v6)),
            // Any port does, and the two need not be the same.
            (Err(_), Ok(v6)) if port == 0 => {
                let any4 = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
                (Some(UdpSocket::bind(any4).await?), Some(v6))
            }
            (Err(error), _) => return Err(error),
        };
        // Outside the host's own VPN, as the sockets of the proxy engine are.
        for socket in v4.iter().chain(v6.iter()) {
            protect(socket)?;
        }
        let mut streams = Sockets::default();
        streams.dial_with(|to| Box::pin(engine_outbound::protect::connect_tcp(to)));
        if port != 0 {
            let six = streams.listen(any6).await;
            let four = streams.listen(any4).await;
            if let Err(error) = four {
                if six.is_err() || !DUAL_STACK {
                    return Err(error);
                }
            }
        }
        Ok(Self {
            v4,
            v6,
            streams,
            buffer4: vec![0; BUFFER],
            buffer6: vec![0; BUFFER],
        })
    }

    pub fn port4(&self) -> Option<u16> {
        // A dual-stack socket takes IPv4 on its own port.
        let socket = self.v4.as_ref().or(self.v6.as_ref())?;
        Some(socket.local_addr().ok()?.port())
    }

    pub fn port6(&self) -> Option<u16> {
        Some(self.v6.as_ref()?.local_addr().ok()?.port())
    }

    /// A failed send is a lost datagram, which the protocol tolerates.
    pub async fn transmit(&self, to: SocketAddr, datagram: &[u8]) {
        let (socket, to) = match (to.ip(), &self.v4, &self.v6) {
            (IpAddr::V4(_), Some(socket), _) => (socket, to),
            (IpAddr::V4(ip), None, Some(socket)) => (
                socket,
                SocketAddr::new(IpAddr::V6(ip.to_ipv6_mapped()), to.port()),
            ),
            (IpAddr::V6(_), _, Some(socket)) => (socket, to),
            _ => return,
        };
        let _ = socket.send_to(datagram, to).await;
    }

    /// Cancel safe. A failed receive never ends the network: a host on the
    /// path can cause one with an ICMP error, which Windows reports here.
    pub async fn receive(&mut self) -> Received {
        loop {
            let (received, six) = tokio::select! {
                received = receive(self.v4.as_ref(), &mut self.buffer4) => (received, false),
                received = receive(self.v6.as_ref(), &mut self.buffer6) => (received, true),
                event = self.streams.receive() => return Received::Stream(event),
            };
            match received {
                Ok((length, from)) => {
                    let buffer = if six { &self.buffer6 } else { &self.buffer4 };
                    let from = SocketAddr::new(from.ip().to_canonical(), from.port());
                    return Received::Datagram(from, buffer[..length].to_vec());
                }
                // No pause: whoever sends such errors could stall the socket.
                Err(error) if from_icmp(&error) => {}
                Err(_) => tokio::time::sleep(RECEIVE_PAUSE).await,
            }
        }
    }

    /// Hands what arrived to the node.
    pub fn deliver(
        &mut self,
        received: Received,
        host: &mut Host<'_, NetworkState>,
        clock: &Clock,
    ) {
        let streams = &mut self.streams;
        clock.run(|env| match received {
            Received::Datagram(from, datagram) => host.handle_datagram(env, from, &datagram),
            Received::Stream(StreamEvent::Accepted(stream, from)) => {
                // A refused connection is dropped, which closes it.
                if let Some(id) = host.with_manager(env, |m, env| m.tcp_accept(env, from)) {
                    streams.attach(id, stream);
                }
            }
            Received::Stream(StreamEvent::Connected(id, stream)) => {
                if !streams.take_dial(id) {
                    return;
                }
                match stream {
                    Some(stream) => {
                        streams.attach(id, stream);
                        host.with_manager(env, |m, env| m.tcp_opened(env, id));
                    }
                    None => host.with_manager(env, |m, env| m.tcp_closed(env, id)),
                }
            }
            Received::Stream(StreamEvent::Data(id, bytes)) => {
                host.with_manager(env, |m, env| m.handle_stream(env, id, &bytes));
            }
            Received::Stream(StreamEvent::Closed(id)) => {
                streams.close(id);
                host.with_manager(env, |m, env| m.tcp_closed(env, id));
            }
        });
    }
}

/// Hands `socket` to the host's socket protector, if one is installed.
#[cfg(any(unix, windows))]
fn protect(socket: &UdpSocket) -> io::Result<()> {
    #[cfg(unix)]
    let raw = std::os::fd::AsRawFd::as_raw_fd(socket);
    #[cfg(windows)]
    let raw = std::os::windows::io::AsRawSocket::as_raw_socket(socket);
    let target = engine_outbound::protect::unspecified_for(socket.local_addr()?);
    engine_outbound::protect::protect_socket(raw, target)
}

#[cfg(not(any(unix, windows)))]
fn protect(_socket: &UdpSocket) -> io::Result<()> {
    Ok(())
}

/// Whether a receive reports an ICMP error of an earlier send.
fn from_icmp(error: &io::Error) -> bool {
    /// `WSAENETRESET`: the time to live of a datagram ran out.
    const NET_RESET: i32 = 10052;
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
    ) || (cfg!(windows) && error.raw_os_error() == Some(NET_RESET))
}

async fn receive(socket: Option<&UdpSocket>, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
    match socket {
        Some(socket) => socket.recv_from(buffer).await,
        None => std::future::pending().await,
    }
}
