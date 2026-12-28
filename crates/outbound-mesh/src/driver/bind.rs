//! The sockets a node listens on and punches from.
//!
//! A socket on the IPv6 wildcard address has to take IPv4 too. Linux and
//! Apple systems do that unless told otherwise; Windows does not unless
//! `IPV6_V6ONLY` is cleared before the bind. Left alone there, a node hears
//! nothing over IPv4: no member reaches its listener, and its STUN requests
//! never leave, so its NAT type stays unknown and it never punches a hole.
//! Only Windows needs its own socket calls, so only its build carries them.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use tokio::net::{TcpListener, UdpSocket};

#[cfg(any(windows, test))]
use crate::config::ListenConfig;
use crate::config::{MeshSettings, Role, Transport};

/// Connections waiting to be accepted, as tokio's own bind asks for.
#[cfg(windows)]
const BACKLOG: i32 = 1024;

/// Sockets bound before the driver starts, so a caller can learn the ports
/// (a configured port 0) and fail early on a port in use.
pub struct Listeners {
    pub(super) tcp: Vec<TcpListener>,
    /// Shared with the direct connector, which sends hole punching packets
    /// from them (spec §20.2 step 3).
    pub(super) udp: Vec<Arc<UdpSocket>>,
}

impl Listeners {
    /// Binds every `listen` entry of a full node; access nodes listen on
    /// nothing (spec §1.3). The system's own sockets are already dual-stack.
    #[cfg(not(windows))]
    pub async fn bind(settings: &MeshSettings) -> io::Result<Self> {
        let mut listeners = Self {
            tcp: Vec::new(),
            udp: Vec::new(),
        };
        if settings.role != Role::Full {
            return Ok(listeners);
        }
        for listen in &settings.listen {
            let address = SocketAddr::new(
                listen.address.unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
                listen.port,
            );
            match listen.transport {
                Transport::Tcp => listeners.tcp.push(TcpListener::bind(address).await?),
                Transport::Udp => listeners
                    .udp
                    .push(Arc::new(UdpSocket::bind(address).await?)),
            }
        }
        Ok(listeners)
    }

    /// Binds every `listen` entry of a full node; access nodes listen on
    /// nothing (spec §1.3). Entries with an IPv4 address come first: the
    /// direct connector takes the first UDP socket of a port, and that one
    /// has to reach IPv4.
    #[cfg(windows)]
    pub async fn bind(settings: &MeshSettings) -> io::Result<Self> {
        let mut listeners = Self {
            tcp: Vec::new(),
            udp: Vec::new(),
        };
        if settings.role != Role::Full {
            return Ok(listeners);
        }
        let mut entries: Vec<&ListenConfig> = settings.listen.iter().collect();
        entries.sort_by_key(|entry| !entry.address.is_some_and(|ip| ip.is_ipv4()));
        for entry in entries {
            let address = SocketAddr::new(
                entry.address.unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
                entry.port,
            );
            let dual = takes_ipv4(&settings.listen, entry);
            match entry.transport {
                Transport::Tcp => listeners.tcp.push(tcp_listener(address, dual)?),
                Transport::Udp => listeners.udp.push(Arc::new(udp_socket(address, dual)?)),
            }
        }
        Ok(listeners)
    }

    /// The bound addresses, TCP first.
    pub fn local_addrs(&self) -> io::Result<Vec<(Transport, SocketAddr)>> {
        let mut out = Vec::new();
        for listener in &self.tcp {
            out.push((Transport::Tcp, listener.local_addr()?));
        }
        for socket in &self.udp {
            out.push((Transport::Udp, socket.local_addr()?));
        }
        Ok(out)
    }
}

/// Whether the socket of `entry` takes IPv4 as well, should it be on the
/// IPv6 wildcard address: not when another entry of the same transport and
/// port already names an IPv4 address, which the two would fight over.
#[cfg(any(windows, test))]
fn takes_ipv4(entries: &[ListenConfig], entry: &ListenConfig) -> bool {
    !entries.iter().any(|other| {
        other.transport == entry.transport
            && other.port == entry.port
            && other.address.is_some_and(|ip| ip.is_ipv4())
    })
}

/// An unbound socket for `address`; on the IPv6 wildcard it is told whether
/// to take IPv4 too, whatever the system's default. A system that cannot
/// say keeps its default.
#[cfg(windows)]
fn socket_for(
    address: SocketAddr,
    kind: socket2::Type,
    protocol: socket2::Protocol,
    dual: bool,
) -> io::Result<socket2::Socket> {
    let domain = socket2::Domain::for_address(address);
    let socket = socket2::Socket::new(domain, kind, Some(protocol))?;
    if address.ip() == IpAddr::V6(Ipv6Addr::UNSPECIFIED) {
        let _ = socket.set_only_v6(!dual);
    }
    Ok(socket)
}

#[cfg(windows)]
fn udp_socket(address: SocketAddr, dual: bool) -> io::Result<UdpSocket> {
    let socket = socket_for(address, socket2::Type::DGRAM, socket2::Protocol::UDP, dual)?;
    socket.bind(&address.into())?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

/// No `SO_REUSEADDR`: on Windows it lets two programs take one port.
#[cfg(windows)]
fn tcp_listener(address: SocketAddr, dual: bool) -> io::Result<TcpListener> {
    let socket = socket_for(address, socket2::Type::STREAM, socket2::Protocol::TCP, dual)?;
    socket.bind(&address.into())?;
    socket.listen(BACKLOG)?;
    socket.set_nonblocking(true)?;
    TcpListener::from_std(socket.into())
}

/// A UDP socket on a system-chosen port for hole punching (spec §20.3), for
/// both address families where the system has IPv6.
#[cfg(windows)]
pub(super) fn punch_socket() -> Option<UdpSocket> {
    udp_socket((Ipv6Addr::UNSPECIFIED, 0).into(), true)
        .or_else(|_| udp_socket((Ipv4Addr::UNSPECIFIED, 0).into(), true))
        .ok()
}

/// A UDP socket on a system-chosen port for hole punching (spec §20.3), for
/// both address families where the system has IPv6.
#[cfg(not(windows))]
pub(super) fn punch_socket() -> Option<UdpSocket> {
    let socket = std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))
        .or_else(|_| std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)))
        .ok()?;
    socket.set_nonblocking(true).ok()?;
    UdpSocket::from_std(socket).ok()
}

/// The address a member is known by. On Windows a listener that takes IPv4
/// reports it in mapped form; the handshake limits, the known members and the
/// status take it as IPv4 (mapped, every IPv4 source would share one `/64`).
#[cfg(windows)]
pub(super) fn member_address(address: SocketAddr) -> SocketAddr {
    crate::nat::canonical(address)
}

/// As the socket reports it: Linux and Apple builds keep the mapped form of
/// their dual-stack listeners, as they did before this module.
// TODO(kalijerry, remove once the x86_64 package budget has room): take the
// IPv4 form on every system.
#[cfg(not(windows))]
pub(super) fn member_address(address: SocketAddr) -> SocketAddr {
    address
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MeshConfig;
    #[cfg(windows)]
    use crate::driver::accept_tcp;
    use crate::driver::dialing::{serve_udp, stun_probe};
    use crate::driver::{Event, Shared, StunWaiters};
    use crate::nat::{self, Endpoint};
    use crate::stun;
    #[cfg(windows)]
    use crate::wire::udp;
    use std::sync::atomic::AtomicU64;
    use std::time::Duration;
    use tokio::net::TcpStream;
    use tokio::sync::mpsc;
    use tokio::time::timeout;

    const WAIT: Duration = Duration::from_secs(5);

    fn full_node(listen: serde_json::Value) -> MeshSettings {
        let config = serde_json::json!({
            "config_version": 1,
            "network": {"name": "office", "secret": "s3cr3t", "kind": "legacy"},
            "node": {"address": "10.144.0.1/24", "role": "full", "listen": listen},
            "peers": [],
        });
        let config: MeshConfig = serde_json::from_value(config).unwrap();
        config.validate().unwrap()
    }

    /// Port 0 is refused in a configuration; a test lets the system choose.
    fn any_port(mut settings: MeshSettings) -> MeshSettings {
        for entry in &mut settings.listen {
            entry.port = 0;
        }
        settings
    }

    async fn arrives(socket: &UdpSocket, from: &UdpSocket, to: SocketAddr) {
        from.send_to(b"ping", to).await.unwrap();
        let mut buffer = [0u8; 8];
        let (n, _) = timeout(WAIT, socket.recv_from(&mut buffer))
            .await
            .expect("no datagram")
            .unwrap();
        assert_eq!(&buffer[..n], b"ping");
    }

    /// The default listening entries are reached over IPv4 and send to it,
    /// on every system (Windows would keep them to IPv6).
    #[tokio::test]
    async fn the_default_listeners_carry_ipv4() {
        let settings = any_port(full_node(serde_json::json!([
            {"transport": "tcp"},
            {"transport": "udp"},
        ])));
        let listeners = Listeners::bind(&settings).await.unwrap();

        let port = listeners.tcp[0].local_addr().unwrap().port();
        timeout(WAIT, TcpStream::connect((Ipv4Addr::LOCALHOST, port)))
            .await
            .expect("no connection")
            .unwrap();

        let socket = &listeners.udp[0];
        let port = socket.local_addr().unwrap().port();
        let member = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        arrives(socket, &member, (Ipv4Addr::LOCALHOST, port).into()).await;
        // And the other way, as a STUN request goes out.
        let to = member.local_addr().unwrap();
        let mapped = SocketAddr::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(), to.port());
        arrives(&member, socket, mapped).await;
    }

    fn shared() -> (Shared, mpsc::Receiver<Event>) {
        let (events, event_rx) = mpsc::channel(64);
        let shared = Shared {
            events,
            next_conn: Arc::new(AtomicU64::new(1)),
            stun: StunWaiters::default(),
            p2p: true,
        };
        (shared, event_rx)
    }

    #[cfg(windows)]
    async fn inbound_of(events: &mut mpsc::Receiver<Event>) -> [SocketAddr; 2] {
        let opened = timeout(WAIT, events.recv()).await.unwrap();
        let Some(Event::Opened {
            inbound: Some((address, _)),
            remote: Some(remote),
            ..
        }) = opened
        else {
            panic!("no connection opened");
        };
        [address, remote]
    }

    /// An IPv4 member reaching a dual-stack listener is reported by its
    /// IPv4 address, not the mapped form: mapped, every IPv4 source would
    /// share one `/64` of the handshake limits.
    #[cfg(windows)]
    #[tokio::test]
    async fn an_ipv4_member_is_reported_by_its_ipv4_address() {
        let settings = any_port(full_node(serde_json::json!([
            {"transport": "tcp"},
            {"transport": "udp"},
        ])));
        let mut listeners = Listeners::bind(&settings).await.unwrap();

        let listener = listeners.tcp.remove(0);
        let port = listener.local_addr().unwrap().port();
        let (state, mut events) = shared();
        tokio::spawn(accept_tcp(listener, state));
        let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        let own = stream.local_addr().unwrap();
        assert_eq!(inbound_of(&mut events).await, [own, own]);

        let socket = listeners.udp.remove(0);
        let port = socket.local_addr().unwrap().port();
        let (state, mut events) = shared();
        tokio::spawn(serve_udp(socket, state));
        let member = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        member
            .send_to(&udp::syn(1, 2), (Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        let own = member.local_addr().unwrap();
        assert_eq!(inbound_of(&mut events).await, [own, own]);
    }

    /// From the default listener to an IPv4 STUN server and back: the
    /// answer arrives and gives a NAT type.
    #[tokio::test]
    async fn the_default_listener_measures_its_nat_over_ipv4() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = server.local_addr().unwrap();
        tokio::spawn(serve_udp(Arc::new(server), shared().0));
        let settings = any_port(full_node(serde_json::json!([{"transport": "udp"}])));
        let socket = Listeners::bind(&settings).await.unwrap().udp.remove(0);
        let port = socket.local_addr().unwrap().port();
        let (shared, mut events) = shared();
        tokio::spawn(serve_udp(socket.clone(), shared.clone()));
        let probe = nat::Probe {
            endpoint: Endpoint::Listener(port),
            round: 1,
            servers: vec![address],
            names: Vec::new(),
        };
        tokio::spawn(stun_probe(socket, probe, shared));
        let done = timeout(WAIT * 2, events.recv()).await.unwrap();
        let Some(Event::StunDone { samples, .. }) = done else {
            panic!("no STUN report");
        };
        assert_eq!(samples.len(), 1, "no answer over IPv4");
        assert_eq!(samples[0].mapped, (Ipv4Addr::LOCALHOST, port).into());
        assert_eq!(
            stun::classify(port, &[Ipv4Addr::LOCALHOST.into()], &samples),
            stun::nat_type::OPEN_INTERNET
        );
    }

    /// What the tests above guard against, shown on the system that does it:
    /// a socket bound to `[::]` without saying otherwise, as this crate
    /// bound it before, cannot send to IPv4 on Windows.
    #[cfg(windows)]
    #[test]
    fn windows_keeps_an_untold_socket_to_ipv6() {
        let socket = std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).unwrap();
        let to = SocketAddr::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(), 9);
        assert!(socket2::SockRef::from(&socket).only_v6().unwrap());
        assert!(socket.send_to(b"ping", to).is_err());
    }

    #[tokio::test]
    async fn a_punch_socket_reaches_ipv4() {
        let socket = punch_socket().unwrap();
        let member = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = member.local_addr().unwrap().port();
        let mapped = SocketAddr::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(), port);
        arrives(&member, &socket, mapped).await;
    }

    #[test]
    fn an_ipv4_entry_keeps_the_ipv6_one_of_its_port_to_ipv6() {
        let settings = full_node(serde_json::json!([
            {"transport": "udp", "address": "::"},
            {"transport": "udp", "address": "0.0.0.0"},
            {"transport": "tcp"},
        ]));
        let listen = &settings.listen;
        assert!(!takes_ipv4(listen, &listen[0]));
        assert!(takes_ipv4(listen, &listen[2]));
    }
}
