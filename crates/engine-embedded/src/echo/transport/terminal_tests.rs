//! Replies at the end of the path: the held TCP handshake and what a
//! failed one answers, for both route kinds and both address families.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use engine_outbound::{BoxFuture, BoxStream, HopMeasurement, TargetAddr, TcpOutbound};
use etherparse::PacketBuilder;
use futures::channel::mpsc::Receiver as StackReceiver;
use futures::StreamExt;
use tokio::sync::{mpsc, Notify};
use tokio::time::{sleep, timeout};

use super::{Deferred, Ingress};
use crate::connections::Dispatcher;
use crate::echo::enqueue_input_packet;
use crate::echo::tunnel_tests::routed;
use crate::icmp::checksum;
use crate::routing::MeshRoute;
use crate::tunnel::{PacketWriter, TunnelStats};

const SRC4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const DST4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);
const OTHER4: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 20);
const SRC6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 10);
const DST6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 20);
const OTHER6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 3, 0, 0, 0, 0, 20);
const WAIT: Duration = Duration::from_secs(2);
const QUIET: Duration = Duration::from_millis(150);

#[derive(Clone, Copy)]
enum Dial {
    /// Connects once the gate opens.
    Gated,
    Refused,
    Unreachable,
    /// Never answers.
    Hang,
}

struct Peer {
    dial: Dial,
    dials: AtomicUsize,
    gate: Notify,
}

impl TcpOutbound for Peer {
    fn protocol(&self) -> &'static str {
        "sample-peer"
    }

    fn connect<'a>(&'a self, _: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxStream>> {
        self.dials.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            match self.dial {
                Dial::Gated => {
                    self.gate.notified().await;
                    Ok(Box::new(tokio::io::duplex(64).0) as BoxStream)
                }
                Dial::Refused => Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
                Dial::Unreachable => Err(io::Error::from(io::ErrorKind::InvalidInput)),
                Dial::Hang => std::future::pending().await,
            }
        })
    }

    fn transport_hop(
        &self,
        _: IpAddr,
        _: u8,
        _: usize,
        _: IpAddr,
        _: fn(IpAddr) -> bool,
    ) -> BoxFuture<'_, io::Result<Option<HopMeasurement>>> {
        Box::pin(async { Ok(None) })
    }
}

struct Rig {
    peer: Arc<Peer>,
    input: mpsc::Sender<Vec<u8>>,
    candidates: (mpsc::Sender<Vec<u8>>, Arc<Dispatcher>),
    forwarded: StackReceiver<Vec<u8>>,
    replies: mpsc::UnboundedReceiver<Vec<u8>>,
    stats: Arc<TunnelStats>,
}

impl Rig {
    fn new(dial: Dial, managed: bool, connect_timeout: Duration) -> Self {
        let peer = Arc::new(Peer {
            dial,
            dials: AtomicUsize::new(0),
            gate: Notify::new(),
        });
        let node: Arc<dyn TcpOutbound> = peer.clone();
        let routed = routed(BTreeMap::from([("sample-net".to_owned(), node.clone())]));
        routed.set_resolved_mesh_routes(Arc::new(move |address| {
            (address == IpAddr::from(DST4) || address == IpAddr::from(DST6)).then(|| {
                if managed {
                    MeshRoute::Managed("sample-net".to_owned(), node.clone())
                } else {
                    MeshRoute::Profile("sample-net".to_owned())
                }
            })
        }));
        let dispatcher = Arc::new(Dispatcher::routed(routed));
        let stats = Arc::new(TunnelStats::default());
        let (report, replies) = mpsc::unbounded_channel();
        let sink: Arc<dyn PacketWriter> = Arc::new(move |packet: &[u8]| {
            let _ = report.send(packet.to_vec());
        });
        let ingress = Ingress::new(dispatcher.clone(), sink, stats.clone())
            .deferring(Arc::new(Deferred::default()), connect_timeout);
        let (input, receiver) = mpsc::channel(8);
        let (candidates, candidates_receiver) = mpsc::channel(8);
        let (stack, forwarded) = futures::channel::mpsc::channel(8);
        tokio::spawn(ingress.run(receiver, candidates_receiver, stack));
        Self {
            peer,
            input,
            candidates: (candidates, dispatcher),
            forwarded,
            replies,
            stats,
        }
    }

    fn send(&self, packet: &[u8]) {
        assert!(enqueue_input_packet(
            &self.input,
            Some(&self.candidates),
            packet,
            &self.stats
        ));
    }

    fn dials(&self) -> usize {
        self.peer.dials.load(Ordering::SeqCst)
    }

    async fn assert_quiet(&mut self) {
        sleep(QUIET).await;
        assert!(
            self.forwarded.try_recv().is_err(),
            "nothing reaches the stack"
        );
        assert!(self.replies.try_recv().is_err(), "nothing is answered");
    }
}

fn syn(v6: bool, hop_limit: u8, seq: u32, to_mesh: bool) -> Vec<u8> {
    let mut packet = Vec::new();
    if v6 {
        let dst = if to_mesh { DST6 } else { OTHER6 };
        PacketBuilder::ipv6(SRC6.octets(), dst.octets(), hop_limit)
            .tcp(51000, 55002, seq, 256)
            .syn()
            .write(&mut packet, &[])
            .unwrap();
    } else {
        let dst = if to_mesh { DST4 } else { OTHER4 };
        PacketBuilder::ipv4(SRC4.octets(), dst.octets(), hop_limit)
            .tcp(51000, 55002, seq, 256)
            .syn()
            .write(&mut packet, &[])
            .unwrap();
    }
    packet
}

fn udp(v6: bool, hop_limit: u8) -> Vec<u8> {
    let mut packet = Vec::new();
    if v6 {
        PacketBuilder::ipv6(SRC6.octets(), DST6.octets(), hop_limit)
            .udp(51000, 33434)
            .write(&mut packet, &[7; 32])
            .unwrap();
    } else {
        PacketBuilder::ipv4(SRC4.octets(), DST4.octets(), hop_limit)
            .udp(51000, 33434)
            .write(&mut packet, &[7; 32])
            .unwrap();
    }
    packet
}

/// Every route kind, family, and both ingress paths (a hop count that
/// is a probe candidate, and an ordinary one).
fn cases() -> impl Iterator<Item = (bool, bool, u8)> {
    [false, true].into_iter().flat_map(|managed| {
        [false, true]
            .into_iter()
            .flat_map(move |v6| [2, 64].into_iter().map(move |ttl| (managed, v6, ttl)))
    })
}

fn ip_header_len(v6: bool) -> usize {
    if v6 {
        40
    } else {
        20
    }
}

/// Whether the TCP checksum of the reply `packet` verifies.
fn tcp_checksum_holds(packet: &[u8], v6: bool) -> bool {
    let offset = ip_header_len(v6);
    let segment = &packet[offset..];
    let length = u32::try_from(segment.len()).unwrap().to_be_bytes();
    let pseudo = if v6 {
        [&packet[8..40], &length[..], &[0u8, 0, 0, 6][..]].concat()
    } else {
        [&packet[12..20], &[0u8, 6][..], &length[2..]].concat()
    };
    checksum(&[&pseudo[..], segment]) == 0
}

#[tokio::test]
async fn a_syn_to_a_mesh_route_waits_for_the_outbound_handshake() {
    for (managed, v6, ttl) in cases() {
        let mut rig = Rig::new(Dial::Gated, managed, WAIT);
        let packet = syn(v6, ttl, 1000, true);
        rig.send(&packet);
        // A retransmission while the handshake runs is absorbed.
        rig.send(&packet);
        rig.assert_quiet().await;
        assert_eq!(rig.dials(), 1, "{managed} {v6} {ttl}");

        rig.peer.gate.notify_one();
        let released = timeout(WAIT, rig.forwarded.next()).await.unwrap();
        assert_eq!(released, Some(packet.clone()), "{managed} {v6} {ttl}");
        // After that the stack answers retransmissions itself.
        rig.send(&packet);
        let late = timeout(WAIT, rig.forwarded.next()).await.unwrap();
        assert_eq!(late, Some(packet), "{managed} {v6} {ttl}");
        rig.assert_quiet().await;
        assert_eq!(rig.dials(), 1, "{managed} {v6} {ttl}");
    }
}

#[tokio::test]
async fn a_refused_connection_is_answered_with_a_matching_reset() {
    for (managed, v6, ttl) in cases() {
        let mut rig = Rig::new(Dial::Refused, managed, WAIT);
        let packet = syn(v6, ttl, 1000, true);
        rig.send(&packet);
        let reply = timeout(WAIT, rig.replies.recv()).await.unwrap().unwrap();
        let tcp = ip_header_len(v6);
        let (from, to) = if v6 {
            (8..24, 24..40)
        } else {
            (12..16, 16..20)
        };
        assert_eq!(reply[from.clone()], packet[to.clone()]);
        assert_eq!(reply[to], packet[from]);
        assert_eq!(reply[tcp..tcp + 2], 55002u16.to_be_bytes());
        assert_eq!(reply[tcp + 2..tcp + 4], 51000u16.to_be_bytes());
        assert_eq!(reply[tcp + 4..tcp + 8], [0; 4], "sequence");
        assert_eq!(reply[tcp + 8..tcp + 12], 1001u32.to_be_bytes(), "ack");
        assert_eq!(reply[tcp + 13], 0x14, "RST, ACK");
        assert!(tcp_checksum_holds(&reply, v6));
        if !v6 {
            assert_eq!(checksum(&[&reply[..20]]), 0);
        }
        rig.assert_quiet().await;

        // The failed attempt leaves no state: the next SYN dials again.
        rig.send(&syn(v6, ttl, 2000, true));
        timeout(WAIT, rig.replies.recv()).await.unwrap().unwrap();
        assert_eq!(rig.dials(), 2);
    }
}

#[tokio::test]
async fn an_unreachable_destination_is_answered_with_an_icmp_error_quoting_the_syn() {
    for (managed, v6, ttl) in cases() {
        let mut rig = Rig::new(Dial::Unreachable, managed, WAIT);
        let packet = syn(v6, ttl, 1000, true);
        rig.send(&packet);
        let reply = timeout(WAIT, rig.replies.recv()).await.unwrap().unwrap();
        let (header, kind, source) = if v6 {
            (40, [1, 3], &reply[8..24])
        } else {
            (20, [3, 1], &reply[12..16])
        };
        assert_eq!(reply[header..header + 2], kind);
        assert_eq!(&reply[header + 8..], packet.as_slice());
        let destination = if v6 { &packet[24..40] } else { &packet[16..20] };
        assert_eq!(source, destination, "as if from the destination");
        if !v6 {
            assert_eq!(checksum(&[&reply[header..]]), 0);
        }
        rig.assert_quiet().await;
    }
}

#[tokio::test]
async fn a_handshake_that_never_finishes_is_released_at_the_connect_timeout() {
    for (managed, v6, ttl) in cases() {
        let mut rig = Rig::new(Dial::Hang, managed, Duration::from_millis(120));
        let packet = syn(v6, ttl, 1000, true);
        rig.send(&packet);
        sleep(Duration::from_millis(60)).await;
        // A retransmission does not extend the first request's deadline.
        rig.send(&packet);
        rig.assert_quiet().await;
        assert_eq!(rig.dials(), 1);
        // The deadline has passed: silence, and the state is gone.
        rig.send(&syn(v6, ttl, 2000, true));
        rig.assert_quiet().await;
        assert_eq!(rig.dials(), 2, "{managed} {v6} {ttl}");
    }
}

#[tokio::test]
async fn syns_to_other_destinations_and_non_syn_traffic_are_not_held() {
    for (managed, v6, ttl) in cases() {
        let mut rig = Rig::new(Dial::Gated, managed, WAIT);
        // Not a mesh destination, TTL-expired or not: straight to the stack.
        let other = syn(v6, ttl, 1000, false);
        rig.send(&other);
        assert_eq!(
            timeout(WAIT, rig.forwarded.next()).await.unwrap(),
            Some(other)
        );
        // A UDP datagram that reached its destination goes on unchanged.
        let datagram = udp(v6, ttl.max(2));
        rig.send(&datagram);
        assert_eq!(
            timeout(WAIT, rig.forwarded.next()).await.unwrap(),
            Some(datagram)
        );
        rig.assert_quiet().await;
        assert_eq!(rig.dials(), 0);
    }
}

/// A peer whose echo is answered for every address.
struct EchoPeer;

impl TcpOutbound for EchoPeer {
    fn protocol(&self) -> &'static str {
        "sample-echo"
    }

    fn connect<'a>(&'a self, _: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxStream>> {
        Box::pin(async { Err(io::Error::other("unexpected dial")) })
    }

    fn ping<'a>(
        &'a self,
        _: IpAddr,
        _: u16,
        _: u16,
        _: &'a [u8],
        _: Duration,
    ) -> BoxFuture<'a, io::Result<Duration>> {
        Box::pin(async { Ok(Duration::from_millis(1)) })
    }
}

#[tokio::test]
async fn an_echo_that_reaches_the_destination_gets_the_real_reply_for_both_routes() {
    use crate::echo::tests::request_packet;
    use crate::echo::EchoProxy;

    for managed in [false, true] {
        for v6 in [false, true] {
            let node: Arc<dyn TcpOutbound> = Arc::new(EchoPeer);
            let routed = routed(BTreeMap::from([("sample-net".to_owned(), node.clone())]));
            routed.set_resolved_mesh_routes(Arc::new(move |address| {
                (address == IpAddr::from(DST4) || address == IpAddr::from(DST6)).then(|| {
                    if managed {
                        MeshRoute::Managed("sample-net".to_owned(), node.clone())
                    } else {
                        MeshRoute::Profile("sample-net".to_owned())
                    }
                })
            }));
            let dispatcher = Dispatcher::routed(routed);
            let (src, dst): (IpAddr, IpAddr) = if v6 {
                (SRC6.into(), DST6.into())
            } else {
                (SRC4.into(), DST4.into())
            };
            let (report, mut replies) = mpsc::unbounded_channel();
            let sink: Arc<dyn PacketWriter> = Arc::new(move |packet: &[u8]| {
                let _ = report.send(packet.to_vec());
            });
            let request = request_packet(src, dst, 7, 9, b"probe");
            let stats = Arc::new(TunnelStats::default());
            assert!(EchoProxy::new().intercept(&request, &dispatcher, &sink, &stats));
            let reply = timeout(WAIT, replies.recv()).await.unwrap().unwrap();
            let header = ip_header_len(v6);
            assert_eq!(reply[header], if v6 { 129 } else { 0 });
            assert_eq!(reply[header + 1], 0);
            assert_eq!(reply[header + 4..header + 8], [0, 7, 0, 9]);
            assert_eq!(&reply[header + 8..], b"probe");
            let (from, to) = if v6 {
                (8..24, 24..40)
            } else {
                (12..16, 16..20)
            };
            assert_eq!(reply[from], request[to.clone()]);
            assert_eq!(reply[to], request[if v6 { 8..24 } else { 12..16 }]);
        }
    }
}
