use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use engine_outbound::{BoxFuture, BoxStream, HopMeasurement, TargetAddr, TcpOutbound};
use futures::channel::mpsc::Receiver as StackReceiver;
use futures::StreamExt;
use tokio::sync::{mpsc, Notify};
use tokio::time::timeout;

use super::tests::frame;
use super::{Ingress, HOP_TIMEOUT, MAX_CLASSIFY};
use crate::connections::Dispatcher;
use crate::echo::enqueue_input_packet;
use crate::echo::tunnel_tests::routed;
use crate::routing::MeshRoute;
use crate::tunnel::TunnelStats;

const SRC4: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
const DST4: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20));
const BROADCAST4: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 255));
const NON_MESH4: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
const SRC6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 10));
const DST6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 20));
const STALLED_HOP: u8 = 1;
// The maximum wire forwarding count permits a gateway at hop 8.
const LAST_GATEWAY_HOP: u8 = 8;

struct StalledClassifier {
    queries: mpsc::UnboundedSender<u8>,
    release: Arc<Notify>,
}

impl TcpOutbound for StalledClassifier {
    fn protocol(&self) -> &'static str {
        "sample-peer"
    }

    // A normal SYN is held for this handshake, then released.
    fn connect<'a>(&'a self, _: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxStream>> {
        Box::pin(async { Ok(Box::new(tokio::io::duplex(64).0) as BoxStream) })
    }

    fn is_mesh_broadcast(&self, dst: IpAddr) -> bool {
        dst == BROADCAST4
    }

    fn transport_hop(
        &self,
        _: IpAddr,
        hop_limit: u8,
        _: usize,
        _: IpAddr,
        _: fn(IpAddr) -> bool,
    ) -> BoxFuture<'_, io::Result<Option<HopMeasurement>>> {
        Box::pin(async move {
            self.queries.send(hop_limit).unwrap();
            if hop_limit == STALLED_HOP {
                self.release.notified().await;
                return Err(io::Error::other("no verified route"));
            }
            Ok(None)
        })
    }
}

struct Harness {
    input: mpsc::Sender<Vec<u8>>,
    candidates: (mpsc::Sender<Vec<u8>>, Arc<Dispatcher>),
    forwarded: StackReceiver<Vec<u8>>,
    queries: mpsc::UnboundedReceiver<u8>,
    release: Arc<Notify>,
    stats: Arc<TunnelStats>,
}

impl Harness {
    fn enqueue(&self, packet: &[u8]) -> bool {
        enqueue_input_packet(&self.input, Some(&self.candidates), packet, &self.stats)
    }
}

fn harness() -> Harness {
    let (record, queries) = mpsc::unbounded_channel();
    let release = Arc::new(Notify::new());
    let node: Arc<dyn TcpOutbound> = Arc::new(StalledClassifier {
        queries: record,
        release: release.clone(),
    });
    let routed = routed(BTreeMap::from([("sample-net".to_owned(), node.clone())]));
    routed.set_resolved_mesh_routes(Arc::new(move |address| {
        if address == DST4 || address == BROADCAST4 {
            Some(MeshRoute::Managed("sample-net".to_owned(), node.clone()))
        } else if address == DST6 {
            Some(MeshRoute::Profile("sample-net".to_owned()))
        } else {
            None
        }
    }));
    let dispatcher = Arc::new(Dispatcher::routed(routed));
    let stats = Arc::new(TunnelStats::default());
    let ingress = Ingress::new(dispatcher.clone(), Arc::new(|_: &[u8]| {}), stats.clone());
    let (input, receiver) = mpsc::channel(4);
    let (candidates, candidates_receiver) = mpsc::channel(1);
    let (stack, forwarded) = futures::channel::mpsc::channel(4);
    tokio::spawn(ingress.run(receiver, candidates_receiver, stack));
    Harness {
        input,
        candidates: (candidates, dispatcher),
        forwarded,
        queries,
        release,
        stats,
    }
}

#[tokio::test]
async fn normal_udp_and_tcp_bypass_saturated_classifiers_and_queue() {
    timeout(HOP_TIMEOUT / 2, async {
        let mut test = harness();
        let stalled = frame(SRC4, DST4, STALLED_HOP);
        for _ in 0..MAX_CLASSIFY {
            assert!(test.enqueue(&stalled));
            assert_eq!(test.queries.recv().await, Some(STALLED_HOP));
        }
        let queued = frame(SRC4, DST4, LAST_GATEWAY_HOP);
        assert!(test.enqueue(&queued));
        assert!(!test.enqueue(&stalled));

        for packet in [
            frame(SRC4, DST4, 64),
            frame(SRC6, DST6, 64),
            frame(SRC4, NON_MESH4, STALLED_HOP),
            frame(SRC4, BROADCAST4, STALLED_HOP),
        ] {
            assert!(test.enqueue(&packet));
            assert_eq!(test.forwarded.next().await, Some(packet));
        }
        assert_eq!(test.stats.snapshot().packets_in_dropped, 1);
        assert_eq!(test.candidates.0.capacity(), 0);
        assert!(test.queries.try_recv().is_err());

        test.release.notify_one();
        assert_eq!(test.queries.recv().await, Some(LAST_GATEWAY_HOP));
        assert_eq!(test.forwarded.next().await, Some(queued));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_stalled_query_does_not_block_a_terminal_packet() {
    timeout(HOP_TIMEOUT / 2, async {
        let mut test = harness();
        assert!(test.enqueue(&frame(SRC4, DST4, STALLED_HOP)));
        assert_eq!(test.queries.recv().await, Some(STALLED_HOP));

        // Hop 8 could still identify a gateway. The mock instead sees a
        // shorter route and forwards the packet while the first lookup waits.
        let classified = frame(SRC4, DST4, LAST_GATEWAY_HOP);
        assert!(test.enqueue(&classified));
        assert_eq!(test.queries.recv().await, Some(LAST_GATEWAY_HOP));
        assert_eq!(test.forwarded.next().await, Some(classified));

        let bypassed = frame(SRC4, DST4, LAST_GATEWAY_HOP + 1);
        assert!(test.enqueue(&bypassed));
        assert_eq!(test.forwarded.next().await, Some(bypassed));
        assert!(test.queries.try_recv().is_err());
    })
    .await
    .unwrap();
}
