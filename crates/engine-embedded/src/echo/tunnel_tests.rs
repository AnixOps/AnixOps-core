//! End to end: ICMP echo requests entering the tunnel for mesh addresses.

use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::sync::mpsc::channel;
use std::sync::Arc;
use std::time::Duration;

use config_core::routing::RoutingSpec;
use engine_outbound::{BoxFuture, BoxStream, TargetAddr, TcpDialer, TcpOutbound};
use etherparse::PacketBuilder;

use crate::connections::Dispatcher;
use crate::routing::{MeshRoute, RoutedOutbound};
use crate::tunnel::Tunnel;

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
fn routed(profile_nodes: BTreeMap<String, Arc<dyn TcpOutbound>>) -> Arc<RoutedOutbound> {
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
