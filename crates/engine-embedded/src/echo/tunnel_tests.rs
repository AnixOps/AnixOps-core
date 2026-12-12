//! End to end: ICMP echo requests entering the tunnel for mesh addresses.

use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::sync::mpsc::channel;
use std::sync::Arc;
use std::time::Duration;

use config_core::routing::RoutingSpec;
use engine_outbound::{BoxFuture, BoxStream, PingHopReply, TargetAddr, TcpDialer, TcpOutbound};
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
