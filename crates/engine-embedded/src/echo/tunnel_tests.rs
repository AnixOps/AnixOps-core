//! End to end: ICMP echo requests entering the tunnel for mesh addresses.

use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::sync::mpsc::channel;
use std::sync::Arc;
use std::time::Duration;

use config_core::routing::RoutingSpec;
use engine_outbound::{
    BoxFuture, BoxStream, DatagramRecv, DatagramSend, PingHopReply, PortUnreachable, TargetAddr,
    TcpDialer, TcpOutbound, UdpEvent, UdpFlow,
};
use etherparse::PacketBuilder;

use super::{tests::request_packet, EchoProxy, MAX_OUTSTANDING};
use crate::connections::Dispatcher;
use crate::icmp::checksum;
use crate::routing::{MeshRoute, RoutedOutbound};
use crate::tunnel::{PacketWriter, Tunnel, TunnelStats};

/// A mesh peer that answers echo for 10.0.0.9 only.
struct EchoPeer;

impl TcpOutbound for EchoPeer {
    fn protocol(&self) -> &'static str {
        "test-echo-peer"
    }

    fn connect<'a>(&'a self, _target: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxStream>> {
        Box::pin(async { Err(io::Error::other("test peer only answers echo")) })
    }

    fn ping<'a>(
        &'a self,
        dst: IpAddr,
        _ident: u16,
        _seq: u16,
        _payload: &'a [u8],
        _timeout: Duration,
    ) -> BoxFuture<'a, io::Result<Duration>> {
        Box::pin(async move {
            if dst == IpAddr::from([10, 0, 0, 9]) {
                Ok(Duration::from_millis(1))
            } else {
                Err(io::Error::new(io::ErrorKind::TimedOut, "no reply"))
            }
        })
    }
}

/// A routed outbound that rejects everything but whatever the mesh takes;
/// `profile_nodes` are the nodes of the profile, by name.
pub(super) fn routed(profile_nodes: BTreeMap<String, Arc<dyn TcpOutbound>>) -> Arc<RoutedOutbound> {
    let direct = Arc::new(crate::direct::DirectOutbound::new(Arc::new(TcpDialer)));
    Arc::new(
        RoutedOutbound::new(
            &RoutingSpec {
                rules: vec!["FINAL,REJECT".to_owned()],
                groups: Vec::new(),
            },
            direct,
            profile_nodes,
        )
        .unwrap(),
    )
}

/// Sends echo requests for 10.0.0.8 (the peer stays silent), 10.0.0.9 (the
/// peer answers) and 192.0.2.1 (off the mesh) through a tunnel over
/// `routed`: only the reply for 10.0.0.9 may come back.
fn only_the_peers_address_is_answered(routed: Arc<RoutedOutbound>) {
    let dispatcher = Arc::new(Dispatcher::routed(routed));
    let config = crate::config::RuntimeConfig::from_json(
        br#"{"schema_version":1,"profile_id":"test-echo","outbound":{"type":"direct"}}"#,
    )
    .unwrap();
    let (output, packets) = channel();
    let mut tunnel = Tunnel::start_with_dispatcher(
        crate::tunnel_settings(&config).unwrap(),
        dispatcher,
        None,
        None,
        move |packet: &[u8]| {
            let _ = output.send(packet.to_vec());
        },
    )
    .unwrap();

    let send = |dst: [u8; 4], seq: u16| {
        let mut packet = Vec::new();
        PacketBuilder::ipv4([10, 0, 0, 2], dst, 64)
            .icmpv4_echo_request(0x4242, seq)
            .write(&mut packet, b"ping")
            .unwrap();
        assert!(tunnel.input_packet(&packet));
    };
    // No reply from 10.0.0.8: nothing comes back for it.
    send([10, 0, 0, 8], 1);
    send([10, 0, 0, 9], 2);
    // Off the mesh: the stack drops it.
    send([192, 0, 2, 1], 3);
    let reply = packets.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(reply[9], 1, "ICMP");
    assert_eq!(&reply[12..16], &[10, 0, 0, 9]);
    assert_eq!(&reply[16..20], &[10, 0, 0, 2]);
    assert_eq!(reply[20], 0, "echo reply");
    assert_eq!(&reply[24..28], &[0x42, 0x42, 0, 2]);
    assert_eq!(&reply[28..], b"ping");
    assert!(packets.recv_timeout(Duration::from_millis(300)).is_err());
    tunnel.stop();
}

#[test]
fn tun_echo_to_a_mesh_address_is_answered_by_the_mesh_and_others_are_dropped() {
    let outbound = Arc::new(EchoPeer);
    let routed = routed(BTreeMap::new());
    routed.set_resolved_mesh_routes(Arc::new(move |address: IpAddr| {
        (address.to_string().starts_with("10.0.0."))
            .then(|| MeshRoute::Managed("managed-peer".to_owned(), outbound.clone()))
    }));
    only_the_peers_address_is_answered(routed);
}

#[test]
fn tun_echo_to_a_saved_network_member_is_answered_by_its_profile_node_and_others_are_dropped() {
    let routed = routed(BTreeMap::from([(
        "saved-net".to_owned(),
        Arc::new(EchoPeer) as Arc<dyn TcpOutbound>,
    )]));
    routed.set_mesh_routes(Arc::new(|address: IpAddr| {
        address
            .to_string()
            .starts_with("10.0.0.")
            .then(|| "saved-net".to_owned())
    }));
    only_the_peers_address_is_answered(routed);
}

struct HopPeer;

impl TcpOutbound for HopPeer {
    fn protocol(&self) -> &'static str {
        "sample-hop"
    }

    fn connect<'a>(&'a self, _target: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxStream>> {
        Box::pin(async { Err(io::Error::other("sample peer only answers echo")) })
    }

    fn ping_hop<'a>(
        &'a self,
        dst: IpAddr,
        _ident: u16,
        seq: u16,
        _payload: &'a [u8],
        _timeout: Duration,
        probe: (u8, usize, bool),
    ) -> BoxFuture<'a, io::Result<PingHopReply>> {
        assert_eq!(probe, (if seq == 3 { 3 } else { 1 }, 32, seq != 2));
        Box::pin(async move {
            Ok(if seq == 3 {
                PingHopReply::Error {
                    source: dst,
                    kind: 3,
                    code: 1,
                    mtu: 0,
                }
            } else {
                PingHopReply::Error {
                    source: IpAddr::from([192, 0, 2, 7]),
                    kind: 11,
                    code: 0,
                    mtu: 0,
                }
            })
        })
    }
}

#[tokio::test]
async fn both_mesh_routes_only_report_hops_for_verified_local_sources() {
    let src = IpAddr::from([192, 0, 2, 2]);
    let dst = IpAddr::from([192, 0, 2, 9]);
    let peer = Arc::new(HopPeer) as Arc<dyn TcpOutbound>;
    for managed in [false, true] {
        let routed = routed(BTreeMap::from([("sample-net".to_owned(), peer.clone())]));
        let peer = peer.clone();
        routed.set_resolved_mesh_routes(Arc::new(move |address| {
            (address == dst).then(|| {
                if managed {
                    MeshRoute::Managed("sample-net".to_owned(), peer.clone())
                } else {
                    MeshRoute::Profile("sample-net".to_owned())
                }
            })
        }));
        let dispatcher = Dispatcher::routed(routed);
        let mut proxy = EchoProxy::new();
        proxy.is_own_address = |address| address == IpAddr::from([192, 0, 2, 2]);
        let stats = Arc::new(TunnelStats::default());
        let (send, mut receive) = tokio::sync::mpsc::unbounded_channel();
        let sink: Arc<dyn PacketWriter> = Arc::new(move |packet: &[u8]| {
            let _ = send.send(packet.to_vec());
        });
        let packet = |source, target, seq| {
            let mut packet = request_packet(source, target, 2, seq, b"echo");
            packet[8] = if seq == 3 { 3 } else { 1 };
            packet[10..12].fill(0);
            let sum = checksum(&[&packet[..20]]);
            packet[10..12].copy_from_slice(&sum.to_be_bytes());
            packet
        };
        let request = packet(src, dst, 1);
        assert!(proxy.intercept(&request, &dispatcher, &sink, &stats));
        let reply = tokio::time::timeout(Duration::from_secs(1), receive.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply[12..16], &[192, 0, 2, 7]);
        assert_eq!(&reply[20..22], &[11, 0]);
        assert_eq!(&reply[28..], request.as_slice());
        let downstream = packet(src, dst, 3);
        assert!(proxy.intercept(&downstream, &dispatcher, &sink, &stats));
        let reply = tokio::time::timeout(Duration::from_secs(1), receive.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply[12..16], &[192, 0, 2, 9]);
        assert_eq!(&reply[20..22], &[3, 1]);
        assert_eq!(checksum(&[&reply[..20]]), 0);
        assert_eq!(checksum(&[&reply[20..]]), 0);
        assert_eq!(&reply[28..], downstream.as_slice());
        let foreign = packet(IpAddr::from([192, 0, 2, 3]), dst, 2);
        assert!(proxy.intercept(&foreign, &dispatcher, &sink, &stats));
        let _finished = proxy
            .permits
            .acquire_many(MAX_OUTSTANDING as u32)
            .await
            .unwrap();
        assert!(receive.try_recv().is_err());

        let non_mesh = packet(src, IpAddr::from([198, 51, 100, 9]), 4);
        assert!(!proxy.intercept(&non_mesh, &dispatcher, &sink, &stats));
    }
}

const APP4: [u8; 4] = [192, 0, 2, 10];
const APP6: [u8; 16] = [
    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];
const DESTINATION4: [u8; 4] = [192, 0, 2, 9];
const DESTINATION6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];

#[derive(Clone, Copy)]
enum Answer {
    /// The destination refuses every datagram with port unreachable.
    Refuse,
    /// The destination sends every datagram back.
    Echo,
}

/// A mesh peer whose UDP flows answer each datagram as `Answer` says.
struct UdpPeer(Answer);

impl TcpOutbound for UdpPeer {
    fn protocol(&self) -> &'static str {
        "sample-udp-peer"
    }

    fn connect<'a>(&'a self, _target: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxStream>> {
        Box::pin(async { Err(io::Error::other("sample peer only carries UDP")) })
    }

    fn open_udp<'a>(&'a self, _target: &'a TargetAddr) -> BoxFuture<'a, io::Result<UdpFlow>> {
        let (send, receive) = tokio::sync::mpsc::unbounded_channel();
        let answer = self.0;
        Box::pin(async move {
            Ok(UdpFlow::new(
                Box::new(Forward(send)),
                Box::new(Answering(receive, answer)),
            ))
        })
    }
}

struct Forward(tokio::sync::mpsc::UnboundedSender<Vec<u8>>);

impl DatagramSend for Forward {
    fn send<'a>(&'a mut self, payload: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        let _ = self.0.send(payload.to_vec());
        Box::pin(async { Ok(()) })
    }
}

struct Answering(tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>, Answer);

impl DatagramRecv for Answering {
    fn recv(&mut self) -> BoxFuture<'_, io::Result<Vec<u8>>> {
        Box::pin(async move {
            match self.1 {
                Answer::Echo => self
                    .0
                    .recv()
                    .await
                    .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe)),
                Answer::Refuse => std::future::pending().await,
            }
        })
    }

    fn recv_event(&mut self) -> BoxFuture<'_, io::Result<UdpEvent>> {
        Box::pin(async move {
            let payload = self
                .0
                .recv()
                .await
                .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
            Ok(match self.1 {
                Answer::Echo => UdpEvent::Datagram(payload),
                Answer::Refuse => UdpEvent::PortUnreachable(PortUnreachable {
                    payload_len: payload.len(),
                    quoted_payload: payload,
                }),
            })
        })
    }
}

fn udp_tunnel(managed: bool, answer: Answer) -> (Tunnel, std::sync::mpsc::Receiver<Vec<u8>>) {
    let peer: Arc<dyn TcpOutbound> = Arc::new(UdpPeer(answer));
    let routed = routed(BTreeMap::from([("sample-net".to_owned(), peer.clone())]));
    routed.set_resolved_mesh_routes(Arc::new(move |address: IpAddr| {
        (address == IpAddr::from(DESTINATION4) || address == IpAddr::from(DESTINATION6)).then(
            || {
                if managed {
                    MeshRoute::Managed("sample-net".to_owned(), peer.clone())
                } else {
                    MeshRoute::Profile("sample-net".to_owned())
                }
            },
        )
    }));
    let config = crate::config::RuntimeConfig::from_json(
        br#"{"schema_version":1,"profile_id":"test-udp-refusal","outbound":{"type":"direct"}}"#,
    )
    .unwrap();
    let (output, packets) = channel();
    let tunnel = Tunnel::start_with_dispatcher(
        crate::tunnel_settings(&config).unwrap(),
        Arc::new(Dispatcher::routed(routed)),
        None,
        None,
        move |packet: &[u8]| {
            let _ = output.send(packet.to_vec());
        },
    )
    .unwrap();
    (tunnel, packets)
}

/// A datagram of the app; with `local` false its source is not an address
/// of this computer.
fn datagram(ipv6: bool, local: bool, payload: &[u8]) -> Vec<u8> {
    let mut packet = Vec::new();
    if ipv6 {
        let mut source = APP6;
        if !local {
            source[15] = 0x63;
        }
        PacketBuilder::ipv6(source, DESTINATION6, 64)
            .udp(40000, 5300)
            .write(&mut packet, payload)
            .unwrap();
    } else {
        let mut source = APP4;
        if !local {
            source[3] = 0x63;
        }
        PacketBuilder::ipv4(source, DESTINATION4, 64)
            .udp(40000, 5300)
            .write(&mut packet, payload)
            .unwrap();
    }
    packet
}

/// Checks `reply` is the port unreachable the destination sends to the app
/// for a datagram carrying `payload`.
fn assert_refusal(reply: &[u8], ipv6: bool, payload: &[u8]) {
    let ports = [40000u16.to_be_bytes(), 5300u16.to_be_bytes()].concat();
    if ipv6 {
        assert_eq!((reply[0] >> 4, reply[6]), (6, 58));
        assert_eq!(&reply[8..24], &DESTINATION6);
        assert_eq!(&reply[24..40], &APP6);
        let icmp = &reply[40..];
        assert_eq!(&icmp[..2], &[1, 4]);
        let length = (icmp.len() as u32).to_be_bytes();
        assert_eq!(
            checksum(&[&DESTINATION6, &APP6, &length, &[0, 0, 0, 58], icmp]),
            0
        );
        let quote = &icmp[8..];
        assert_eq!((quote[0] >> 4, quote[6]), (6, 17));
        assert_eq!(&quote[8..24], &APP6);
        assert_eq!(&quote[24..40], &DESTINATION6);
        assert_eq!(&quote[40..44], ports.as_slice());
        assert_eq!(&quote[44..46], &(8 + payload.len() as u16).to_be_bytes());
        assert_eq!(&quote[48..], payload);
    } else {
        assert_eq!(reply[9], 1, "ICMP");
        assert_eq!(&reply[12..16], &DESTINATION4);
        assert_eq!(&reply[16..20], &APP4);
        assert_eq!(checksum(&[&reply[..20]]), 0);
        let icmp = &reply[20..];
        assert_eq!(&icmp[..2], &[3, 3]);
        assert_eq!(checksum(&[icmp]), 0);
        let quote = &icmp[8..];
        assert_eq!(quote[9], 17);
        assert_eq!(&quote[12..16], &APP4);
        assert_eq!(&quote[16..20], &DESTINATION4);
        assert_eq!(&quote[20..24], ports.as_slice());
        assert_eq!(&quote[24..26], &(8 + payload.len() as u16).to_be_bytes());
        assert_eq!(&quote[28..], payload);
    }
}

#[test]
fn a_mesh_destinations_port_unreachable_reaches_the_app_for_both_routes_and_families() {
    for managed in [true, false] {
        for ipv6 in [false, true] {
            let (mut tunnel, packets) = udp_tunnel(managed, Answer::Refuse);
            for payload in [&b"first"[..], &b"second probe"[..]] {
                assert!(tunnel.input_packet(&datagram(ipv6, true, payload)));
                let reply = packets.recv_timeout(Duration::from_secs(5)).unwrap();
                assert_refusal(&reply, ipv6, payload);
            }
            // One error per datagram: nothing else follows.
            assert!(packets.recv_timeout(Duration::from_millis(300)).is_err());
            tunnel.stop();
        }
    }
}

#[test]
fn a_port_unreachable_is_not_sent_to_a_source_that_is_not_local() {
    for managed in [true, false] {
        for ipv6 in [false, true] {
            let (mut tunnel, packets) = udp_tunnel(managed, Answer::Refuse);
            assert!(tunnel.input_packet(&datagram(ipv6, false, b"sample")));
            assert!(packets.recv_timeout(Duration::from_millis(500)).is_err());
            tunnel.stop();
        }
    }
}

#[test]
fn ordinary_replies_of_a_mesh_udp_flow_are_unchanged() {
    for managed in [true, false] {
        for ipv6 in [false, true] {
            let (mut tunnel, packets) = udp_tunnel(managed, Answer::Echo);
            assert!(tunnel.input_packet(&datagram(ipv6, true, b"sample")));
            let reply = packets.recv_timeout(Duration::from_secs(5)).unwrap();
            let sliced = etherparse::SlicedPacket::from_ip(&reply).unwrap();
            let Some(etherparse::TransportSlice::Udp(udp)) = sliced.transport else {
                panic!("expected a UDP reply");
            };
            assert_eq!(
                (udp.source_port(), udp.destination_port(), udp.payload()),
                (5300, 40000, &b"sample"[..])
            );
            tunnel.stop();
        }
    }
}
