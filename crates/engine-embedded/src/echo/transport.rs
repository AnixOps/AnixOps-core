//! Raw ingress for mesh hop measurements before the TCP and UDP flow stack.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use engine_outbound::TargetAddr;
use futures::stream::FuturesUnordered;
use futures::{Sink, SinkExt, StreamExt};
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::{is_unicast, EchoProxy};
use crate::connections::{Dispatcher, ManagedMeshFlow};
use crate::icmp::{echo_error, error_quote_len};
use crate::routing::RouteInfo;
use crate::tunnel::{bump, PacketWriter, TunnelStats};

mod packet;
#[cfg(all(test, feature = "mesh"))]
mod saturation;

const MAX_CLASSIFY: usize = 128;
const HOP_TIMEOUT: Duration = Duration::from_secs(3);

// The originating counter starts at one. Each permitted relay adds one
// hop, followed by the destination node and possibly the first subnet hop.
#[cfg(feature = "mesh")]
const MAX_MESH_DESTINATION_HOP: Option<u8> =
    Some(outbound_mesh::wire::header::MAX_FORWARD_COUNTER + 2);
#[cfg(not(feature = "mesh"))]
const MAX_MESH_DESTINATION_HOP: Option<u8> = None;

fn probe_request(packet: &[u8]) -> Option<packet::Request> {
    let max_hop = MAX_MESH_DESTINATION_HOP?;
    let hop_offset = match packet.first()? >> 4 {
        4 => 8,
        6 => 7,
        _ => return None,
    };
    if *packet.get(hop_offset)? >= max_hop {
        return None;
    }
    packet::parse(packet)
}

fn mesh_flow(dispatcher: &Dispatcher, target: &TargetAddr) -> Option<ManagedMeshFlow> {
    dispatcher
        .routed_outbound()
        .and_then(|routed| routed.mesh_flow(target))
        .or_else(|| dispatcher.managed_mesh_flow(target))
}

fn candidate(
    dispatcher: &Dispatcher,
    packet: &[u8],
) -> Option<(packet::Request, TargetAddr, ManagedMeshFlow)> {
    let request = probe_request(packet)?;
    let target = TargetAddr::Ip(SocketAddr::new(request.dst, 0));
    let flow = mesh_flow(dispatcher, &target)?;
    if flow.1.is_mesh_broadcast(request.dst) {
        return None;
    }
    Some((request, target, flow))
}

pub(crate) fn enqueue_input_packet(
    input: &mpsc::Sender<Vec<u8>>,
    candidates: Option<&(mpsc::Sender<Vec<u8>>, Arc<Dispatcher>)>,
    packet: &[u8],
    stats: &TunnelStats,
) -> bool {
    if packet.is_empty() {
        return false;
    }
    bump(&stats.packets_in);
    let sender = match candidates {
        Some((sender, dispatcher)) if candidate(dispatcher, packet).is_some() => sender,
        _ => input,
    };
    if sender.try_send(packet.to_vec()).is_ok() {
        true
    } else {
        bump(&stats.packets_in_dropped);
        false
    }
}

pub(crate) struct Ingress {
    dispatcher: Arc<Dispatcher>,
    sink: Arc<dyn PacketWriter>,
    stats: Arc<TunnelStats>,
    echo: EchoProxy,
}

impl Ingress {
    pub(crate) fn new(
        dispatcher: Arc<Dispatcher>,
        sink: Arc<dyn PacketWriter>,
        stats: Arc<TunnelStats>,
    ) -> Self {
        Self {
            dispatcher,
            sink,
            stats,
            echo: EchoProxy::new(),
        }
    }

    pub(crate) async fn run(
        self,
        mut input: mpsc::Receiver<Vec<u8>>,
        mut candidates: mpsc::Receiver<Vec<u8>>,
        mut stack: impl Sink<Vec<u8>> + Unpin,
    ) {
        let ingress = Arc::new(self);
        let mut pending = FuturesUnordered::new();
        let mut input_open = true;
        let mut candidates_open = true;
        loop {
            let ready = tokio::select! {
                ready = pending.next(), if !pending.is_empty() => ready,
                packet = input.recv(), if input_open => {
                    let Some(packet) = packet else {
                        input_open = false;
                        continue;
                    };
                    if !ingress.echo.intercept(
                        &packet, &ingress.dispatcher, &ingress.sink, &ingress.stats,
                    ) {
                        let _ = stack.send(packet).await;
                    }
                    continue;
                }
                // A full classifier set applies backpressure to candidates only.
                packet = candidates.recv(), if candidates_open && pending.len() < MAX_CLASSIFY => {
                    let Some(packet) = packet else {
                        candidates_open = false;
                        continue;
                    };
                    let selected = candidate(&ingress.dispatcher, &packet);
                    let Some((request, target, flow)) = selected else {
                        let _ = stack.send(packet).await;
                        continue;
                    };
                    let deadline = Instant::now() + HOP_TIMEOUT;
                    pending.push(ingress.classify(packet, request, target, flow, deadline));
                    continue;
                }
                else => break,
            };
            let Some(Some((packet, target, route))) = ready else {
                continue;
            };
            if ingress.is_current(&target, &route) {
                let _ = stack.send(packet).await;
            }
        }
    }

    fn is_current(&self, target: &TargetAddr, route: &RouteInfo) -> bool {
        mesh_flow(&self.dispatcher, target)
            .is_some_and(|(current, _)| current == *route)
    }

    async fn classify(
        self: &Arc<Self>,
        original: Vec<u8>,
        request: packet::Request,
        target: TargetAddr,
        (route, outbound): ManagedMeshFlow,
        deadline: Instant,
    ) -> Option<(Vec<u8>, TargetAddr, RouteInfo)> {
        if Instant::now() >= deadline {
            return None;
        }
        let is_local = if is_unicast(request.src) {
            self.echo.is_own_address
        } else {
            |_| false
        };
        let measurement = tokio::time::timeout_at(
            deadline,
            outbound.transport_hop(
                request.dst,
                request.hop_limit,
                request.packet_len,
                request.src,
                is_local,
            ),
        )
        .await
        .ok()?
        .ok()?;
        let Some(measurement) = measurement else {
            return Some((original, target, route));
        };
        if Instant::now() >= deadline || !self.is_current(&target, &route) {
            return None;
        }
        let permit = self.echo.permits.clone().try_acquire_owned().ok()?;
        let quote_len = request.packet_len.min(error_quote_len(request.src));
        let quote = original[..quote_len].to_vec();
        let ingress = self.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if Instant::now() >= deadline {
                return;
            }
            let Ok(Ok(source)) = tokio::time::timeout_at(deadline, measurement).await else {
                return;
            };
            if !is_unicast(source)
                || !is_local(request.src)
                || !ingress.is_current(&target, &route)
                || Instant::now() >= deadline
            {
                return;
            }
            let kind = if source.is_ipv6() { 3 } else { 11 };
            if let Some(reply) = echo_error(request.src, source, kind, 0, 0, &quote) {
                ingress.stats.packets_out.fetch_add(1, Ordering::Relaxed);
                ingress.sink.write(&reply);
            }
        });
        None
    }
}

#[cfg(all(test, feature = "mesh"))]
mod tests {
    use std::collections::BTreeMap;
    use std::io;
    use std::net::IpAddr;

    use engine_outbound::{BoxFuture, BoxStream, HopMeasurement, TcpOutbound};
    use etherparse::PacketBuilder;
    use tokio::sync::Notify;
    use tokio::time::timeout;

    use super::*;
    use crate::echo::tunnel_tests::routed;
    use crate::routing::MeshRoute;

    struct Peer(Arc<Notify>, IpAddr);

    impl TcpOutbound for Peer {
        fn protocol(&self) -> &'static str {
            "sample-peer"
        }

        fn connect<'a>(&'a self, _: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxStream>> {
            Box::pin(async { Err(io::Error::other("unexpected dial")) })
        }

        fn transport_hop(
            &self,
            _: IpAddr,
            hop_limit: u8,
            _: usize,
            source: IpAddr,
            is_local: fn(IpAddr) -> bool,
        ) -> BoxFuture<'_, io::Result<Option<HopMeasurement>>> {
            Box::pin(async move {
                if hop_limit >= 2 {
                    return Ok(None);
                }
                if !is_local(source) {
                    return Err(io::Error::other("source unavailable"));
                }
                let (answer, relay) = (self.0.clone(), self.1);
                let measurement: HopMeasurement = Box::pin(async move {
                    answer.notified().await;
                    Ok(relay)
                });
                Ok(Some(measurement))
            })
        }
    }

    pub(super) fn frame(src: IpAddr, dst: IpAddr, hop_limit: u8) -> Vec<u8> {
        let mut packet = Vec::new();
        match (src, dst) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                PacketBuilder::ipv4(src.octets(), dst.octets(), hop_limit)
                    .udp(51000, 33434)
                    .write(&mut packet, &[7; 530])
                    .unwrap();
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                PacketBuilder::ipv6(src.octets(), dst.octets(), hop_limit)
                    .tcp(51000, 55002, 123, 256)
                    .syn()
                    .write(&mut packet, &[])
                    .unwrap();
            }
            _ => unreachable!(),
        }
        packet
    }

    #[tokio::test]
    async fn transport_probes_respect_mesh_routes_and_keep_terminal_packets_moving() {
        for managed in [false, true] {
            for (src, dst, other) in [
                ("192.0.2.10", "192.0.2.20", "192.0.2.30"),
                ("2001:db8::10", "2001:db8::20", "2001:db8::30"),
            ] {
                let scenario = check_route(managed, src, dst, other);
                timeout(Duration::from_secs(2), scenario).await.unwrap();
            }
        }
    }

    async fn check_route(managed: bool, src: &str, dst: &str, foreign: &str) {
        let src = src.parse().unwrap();
        let dst = dst.parse().unwrap();
        let foreign = foreign.parse().unwrap();
        let answer = Arc::new(Notify::new());
        let node: Arc<dyn TcpOutbound> = Arc::new(Peer(answer.clone(), foreign));
        let routed = routed(BTreeMap::from([("sample-net".to_owned(), node.clone())]));
        routed.set_resolved_mesh_routes(Arc::new(move |address| {
            (address == dst).then(|| {
                if managed {
                    MeshRoute::Managed("sample-net".to_owned(), node.clone())
                } else {
                    MeshRoute::Profile("sample-net".to_owned())
                }
            })
        }));
        let dispatcher = Arc::new(Dispatcher::routed(routed));
        let (report, mut replies) = mpsc::unbounded_channel();
        let sink = Arc::new(move |packet: &[u8]| {
            let _ = report.send(packet.to_vec());
        });
        let mut ingress = Ingress::new(dispatcher, sink, Arc::new(TunnelStats::default()));
        ingress.echo.is_own_address =
            |src| matches!(src.to_string().as_str(), "192.0.2.10" | "2001:db8::10");
        let (input, receiver) = mpsc::channel(8);
        let (candidates, candidate_receiver) = mpsc::channel(8);
        let (stack, mut forwarded) = futures::channel::mpsc::channel(8);
        let task = tokio::spawn(ingress.run(receiver, candidate_receiver, stack));
        let probe = frame(src, dst, 1);
        let terminal = frame(src, dst, 2);
        let ordinary = frame(src, foreign, 1);
        candidates.send(probe.clone()).await.unwrap();
        candidates.send(frame(foreign, dst, 1)).await.unwrap();
        candidates.send(ordinary.clone()).await.unwrap();
        assert_eq!(forwarded.next().await, Some(ordinary));
        candidates.send(terminal.clone()).await.unwrap();
        assert_eq!(forwarded.next().await, Some(terminal));
        assert!(replies.try_recv().is_err());
        answer.notify_one();
        let reply = replies.recv().await.unwrap();
        let (header, kind) = if src.is_ipv6() { (40, 3) } else { (20, 11) };
        assert_eq!(&reply[header..header + 2], &[kind, 0]);
        match foreign {
            IpAddr::V4(addr) => assert_eq!(reply[12..16], addr.octets()),
            IpAddr::V6(addr) => assert_eq!(reply[8..24], addr.octets()),
        }
        assert_eq!(
            &reply[header + 8..],
            &probe[..probe.len().min(error_quote_len(src))]
        );
        drop(input);
        drop(candidates);
        task.await.unwrap();
        assert!(forwarded.next().await.is_none());
        assert!(replies.try_recv().is_err());
    }
}
