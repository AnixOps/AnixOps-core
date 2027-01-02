//! Echo requests, including hop-limited requests to advertised subnets.

use std::borrow::Cow;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ring::rand::{SecureRandom, SystemRandom};
use tokio::sync::oneshot;

use super::{closed, unreachable_address, Core, Failure, Instance, PathQuery, DRIVER_START_POLL};
use crate::outbound::ping::{self, ReplyKey};
use crate::ResolvedProbe;

/// Echo requests of one network waiting for their reply at once.
const MAX_PINGS: usize = 64;
type DeliveryError = (IpAddr, u8, u8, u32);
type EchoResult = Option<DeliveryError>;
/// The original destination, its packet length and the measured path an
/// Echo must keep (spec §14.1).
type Along<'a> = (IpAddr, usize, &'a ResolvedProbe);
type RouteReply = oneshot::Receiver<Option<ResolvedProbe>>;

pub(super) struct PingWaiter {
    payload: Box<[u8]>,
    request_checksum: Option<u16>,
    deadline: Instant,
    reply: Option<oneshot::Sender<EchoResult>>,
}

impl PingWaiter {
    fn complete(&mut self, error: EchoResult) {
        if Instant::now() < self.deadline {
            if let Some(reply) = self.reply.take() {
                let _ = reply.send(error);
            }
        }
    }
}

struct PendingPing<'a> {
    instance: &'a Instance,
    key: ReplyKey,
    run: u64,
}

impl Drop for PendingPing<'_> {
    fn drop(&mut self) {
        let mut core = self.instance.lock();
        // Stopping a driver clears its reservations. A later driver can
        // reuse the same key before this future wakes.
        if core.run == self.run {
            core.pings.remove(&self.key);
        }
    }
}

impl Core {
    /// Matches a live Echo reply or a quoted hop-limited Echo request.
    pub(super) fn finish_echo(&mut self, packet: &[u8]) -> bool {
        if let Some((key, payload)) = ping::parse_reply(packet) {
            let Some(waiter) = self.pings.get_mut(&key) else {
                return false;
            };
            if waiter.payload.as_ref() == payload {
                waiter.complete(None);
            }
            return true;
        }
        let Some(error) = ping::parse_error(packet) else {
            return false;
        };
        let Some(waiter) = self.pings.get_mut(&error.key) else {
            return false;
        };
        let Some(checksum) = waiter.request_checksum else {
            return false;
        };
        if error.matches(checksum, &waiter.payload) {
            waiter.complete(Some((error.source, error.kind, error.code, error.mtu)));
        }
        true
    }
}

impl Instance {
    /// Sends one ICMP echo request to `dst` from this node's virtual
    /// address of the same family and waits up to `timeout` for the reply,
    /// returning the round trip. `dst` being this node's own address
    /// answers at once. Requests outside the network's routes are refused;
    /// `payload` must fit the MTU. At most [`MAX_PINGS`] wait at a time,
    /// and a request already waiting under the same `(dst, ident, seq)`
    /// is refused. Replies must match the local address and exact payload.
    pub async fn ping(
        self: &Arc<Self>,
        dst: IpAddr,
        ident: u16,
        seq: u16,
        payload: &[u8],
        timeout: Duration,
    ) -> io::Result<Duration> {
        if self.local_addresses().contains(&dst) {
            return Ok(Duration::ZERO);
        }
        eprintln!("DBG ping {dst} state={:?} instance={:p}", self.state().0, Arc::as_ptr(self));
        self.ping_request(dst, (ident, seq), payload, timeout, (None, None))
            .await
            .inspect_err(|error| eprintln!("DBG ping failed {error}"))
            .map(|(elapsed, _)| elapsed)
    }

    /// Sends an Echo through the selected subnet gateway. The limit includes
    /// the gateway's IP forwarding decrement. The original packet length
    /// determines whether this request fits a custom path's encapsulation.
    pub(in crate::outbound) async fn ping_advertised(
        self: &Arc<Self>,
        dst: IpAddr,
        payload: &[u8],
        timeout: Duration,
        limit: u8,
        packet_len: usize,
    ) -> io::Result<EchoResult> {
        let payload_len = packet_len
            .checked_sub(ping::header_len(dst) + ping::ECHO_HEADER)
            .filter(|&len| len >= payload.len() && packet_len <= usize::from(self.settings.mtu))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid advertised echo packet length",
                )
            })?;
        // Use a base IP header and replace the space occupied by any options
        // or extension headers with padding in the private Echo payload.
        let payload = if payload_len == payload.len() {
            Cow::Borrowed(payload)
        } else {
            let mut padded = Vec::with_capacity(payload_len);
            padded.extend_from_slice(payload);
            padded.resize(payload_len, 0);
            Cow::Owned(padded)
        };
        // The private request has a fresh wire identity. Even a minimal
        // ICMP quote then distinguishes it from earlier requests.
        let mut identity = [0; 4];
        SystemRandom::new()
            .fill(&mut identity)
            .map_err(|_| io::Error::other("mesh echo identity could not be made"))?;
        let ident = u16::from_be_bytes([identity[0], identity[1]]);
        let seq = u16::from_be_bytes([identity[2], identity[3]]);
        self.ping_request(dst, (ident, seq), &payload, timeout, (Some(limit), None))
            .await
            .map(|(_, error)| error)
    }

    /// Sends an Echo to the subnet gateway `dst` on the route selected for
    /// `along.0`, keeping a custom path's waypoints, and waits for the
    /// reply (spec §14.1). `along` is the original destination, its packet
    /// length and the measured path; the request is dropped if the route
    /// has changed.
    pub(in crate::outbound) async fn ping_along(
        self: &Arc<Self>,
        dst: IpAddr,
        along: (IpAddr, usize, &ResolvedProbe),
        payload: &[u8],
        timeout: Duration,
    ) -> io::Result<()> {
        let mut identity = [0; 4];
        SystemRandom::new()
            .fill(&mut identity)
            .map_err(|_| io::Error::other("mesh echo identity could not be made"))?;
        let ident = u16::from_be_bytes([identity[0], identity[1]]);
        let seq = u16::from_be_bytes([identity[2], identity[3]]);
        self.ping_request(dst, (ident, seq), payload, timeout, (None, Some(along)))
            .await
            .map(|_| ())
    }

    async fn ping_request(
        self: &Arc<Self>,
        dst: IpAddr,
        (ident, seq): (u16, u16),
        payload: &[u8],
        timeout: Duration,
        (limit, along): (Option<u8>, Option<Along<'_>>),
    ) -> io::Result<(Duration, EchoResult)> {
        if !self.reaches(dst) {
            return Err(unreachable_address());
        }
        let room = usize::from(self.settings.mtu)
            .saturating_sub(ping::header_len(dst) + ping::ECHO_HEADER);
        if payload.len() > room {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "echo payload does not fit the mesh MTU",
            ));
        }
        let own = self.local_addresses();
        let src = own.into_iter().find(|a| a.is_ipv4() == dst.is_ipv4());
        let src = src.ok_or_else(unreachable_address)?;
        let packet = match limit {
            Some(limit) => ping::echo_request_with_hop_limit(src, dst, ident, seq, payload, limit),
            None => ping::echo_request(src, dst, ident, seq, payload),
        }
        .ok_or_else(unreachable_address)?;
        let request_checksum = limit.map(|_| {
            let offset = ping::header_len(src) + 2;
            u16::from_be_bytes([packet[offset], packet[offset + 1]])
        });
        self.ensure_running()?;
        let key = ReplyKey {
            from: dst,
            to: src,
            ident,
            seq,
        };
        let began = Instant::now();
        let deadline = began + timeout;
        // The route query's reply is unused, but the driver skips a query
        // whose receiver is gone, so it lives as long as this request.
        let (run, reply_rx, _route_reply) = self
            .send_ping(key, packet, payload, request_checksum, (deadline, along))
            .await?;
        let _pending = PendingPing {
            instance: self,
            key,
            run,
        };
        match tokio::time::timeout_at(deadline.into(), reply_rx).await {
            Ok(Ok(error)) => Ok((began.elapsed(), error)),
            Ok(Err(_)) => Err(closed()),
            Err(_) => Err(echo_timed_out()),
        }
    }

    async fn send_ping(
        &self,
        key: ReplyKey,
        packet: Vec<u8>,
        payload: &[u8],
        request_checksum: Option<u16>,
        (deadline, along): (Instant, Option<Along<'_>>),
    ) -> io::Result<(u64, oneshot::Receiver<EchoResult>, Option<RouteReply>)> {
        // Send and register under the same lock so the first reply can
        // never reach delivery before the waiter is present.
        loop {
            {
                let mut core = self.lock();
                if !core.running {
                    return Err(core.failure.unwrap_or(Failure::Stopped).error());
                }
                if core.pings.len() >= MAX_PINGS || core.pings.contains_key(&key) {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "mesh has too many echo requests waiting",
                    ));
                }
                let route_reply = match along {
                    None => match &core.to_driver.as_ref().inspect(|to| {
                        eprintln!("DBG to_driver closed={} room={}", to.is_closed(), to.capacity())
                    }) {
                        Some(to_driver) => {
                            to_driver.try_send(packet.clone()).map_err(|_| {
                                io::Error::new(io::ErrorKind::WouldBlock, "mesh link is congested")
                            })?;
                            Some(None)
                        }
                        None => None,
                    },
                    Some((destination, packet_len, expected)) => match &core.path_queries {
                        Some(queries) => {
                            let (reply, keep) = oneshot::channel();
                            queries
                                .try_send(PathQuery {
                                    destination,
                                    packet_len,
                                    sample: None,
                                    echo: Some((packet.clone(), expected.clone())),
                                    reply,
                                })
                                .map_err(|_| {
                                    io::Error::new(
                                        io::ErrorKind::WouldBlock,
                                        "mesh path query queue is full",
                                    )
                                })?;
                            Some(Some(keep))
                        }
                        None => None,
                    },
                };
                if let Some(route_reply) = route_reply {
                    let (reply_tx, reply_rx) = oneshot::channel();
                    core.pings.insert(
                        key,
                        PingWaiter {
                            payload: payload.into(),
                            request_checksum,
                            deadline,
                            reply: Some(reply_tx),
                        },
                    );
                    return Ok((core.run, reply_rx, route_reply));
                }
            }
            if Instant::now() >= deadline {
                return Err(echo_timed_out());
            }
            tokio::time::sleep(
                DRIVER_START_POLL.min(deadline.saturating_duration_since(Instant::now())),
            )
            .await;
        }
    }
}

fn echo_timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "mesh echo request timed out")
}

#[cfg(test)]
pub(super) mod tests {
    use engine_outbound::PingHopReply;
    use tokio::sync::mpsc;

    use super::*;
    use crate::legacy::cipher::TAIL_LEN;
    use crate::outbound::ping::tests::{error_for, error_for_with_mtu, reply_to};
    use crate::outbound::probe::ping_hop;
    use crate::wire::header::HEADER_LEN;
    use crate::{
        waypoint, IpNet, ProbeDestination, ProbeHop, ProbeHopKind, ProbePath, ResolvedProbe,
    };

    fn mock_stack() -> (Arc<Instance>, mpsc::Receiver<Vec<u8>>) {
        let mut fixture = super::super::tests::settings();
        fixture.address = IpNet::parse("192.0.2.2/24").unwrap();
        fixture.address_v6 = IpNet::parse("2001:db8::2/64");
        fixture.peers.clear();
        let instance = Instance::new(fixture).unwrap();
        let (tx, packets) = mpsc::channel(1);
        {
            let mut core = instance.lock();
            core.to_driver = Some(tx);
            core.running = true;
        }
        instance.snapshot.send_modify(|snapshot| {
            snapshot.system_routes = ["198.51.100.0/24", "2001:db8:1::/64"]
                .map(|net| IpNet::parse(net).unwrap())
                .into();
        });
        (instance, packets)
    }

    async fn next_packet(packets: &mut mpsc::Receiver<Vec<u8>>) -> Vec<u8> {
        tokio::time::timeout(Duration::from_secs(3), packets.recv())
            .await
            .expect("echo did not reach the driver")
            .unwrap()
    }

    #[tokio::test]
    async fn mismatched_echoes_leave_the_waiter_pending_until_cancellation() {
        let (instance, packets) = mock_stack();
        assert_mismatched_echoes(instance, packets).await;
    }

    pub(in crate::outbound::stack) async fn assert_mismatched_echoes(
        instance: Arc<Instance>,
        mut packets: mpsc::Receiver<Vec<u8>>,
    ) {
        for (dst, other) in [("192.0.2.7", "192.0.2.3"), ("2001:db8::7", "2001:db8::3")] {
            let dst = dst.parse().unwrap();
            let timeout = Duration::from_secs(3);
            let mut waiting = Box::pin(instance.ping(dst, 1, 2, b"sample", timeout));
            let request = tokio::select! {
                _ = &mut waiting => panic!("echo finished before receiving a reply"),
                packet = packets.recv() => packet.unwrap(),
            };
            let reply = reply_to(&request);
            let (key, _) = ping::parse_reply(&reply).unwrap();
            let wrong_to =
                ping::echo_request(other.parse().unwrap(), dst, 1, 2, b"sample").unwrap();
            let wrong_payload = ping::echo_request(key.to, dst, 1, 2, b"butter").unwrap();
            instance.deliver(0, [reply_to(&wrong_to), reply_to(&wrong_payload)]);
            assert!(instance.lock().pings[&key].reply.is_some());
            instance.lock().pings.get_mut(&key).unwrap().deadline = Instant::now();
            instance.deliver(0, [reply]);
            assert!(instance.lock().pings[&key].reply.is_some());
            drop(waiting);
            assert!(instance.lock().pings.is_empty());
        }
    }

    #[tokio::test]
    async fn advertised_echoes_match_quoted_errors_with_the_gateway_budget() {
        let (instance, mut packets) = mock_stack();
        let timeout = Duration::from_secs(3);
        let cases = [
            ("198.51.100.7", "198.51.100.1", 8, 11, 0, 0),
            ("198.51.100.7", "198.51.100.1", 8, 3, 4, 1400),
            ("2001:db8:1::7", "2001:db8:1::1", 7, 3, 0, 0),
            ("2001:db8:1::7", "2001:db8:1::1", 7, 2, 0, 1320),
        ];
        for (dst, router, limit_offset, kind, code, mtu) in cases {
            let dst = dst.parse().unwrap();
            let router = router.parse().unwrap();
            let limit = 2;
            let (result, ()) = tokio::join!(
                instance.ping_advertised(
                    dst,
                    b"sample",
                    timeout,
                    limit,
                    ping::header_len(dst) + ping::ECHO_HEADER + b"sample".len(),
                ),
                async {
                    let request = next_packet(&mut packets).await;
                    assert_eq!(request[limit_offset], limit);
                    let reply = reply_to(&request);
                    let (key, _) = ping::parse_reply(&reply).unwrap();
                    let different = ping::echo_request_with_hop_limit(
                        key.to, dst, key.ident, key.seq, b"butter", limit,
                    )
                    .unwrap();
                    let quote_len = ping::header_len(dst) + ping::ECHO_HEADER;
                    instance.deliver(0, [error_for(&different, router, 3, 0, quote_len)]);
                    assert!(instance.lock().pings[&key].reply.is_some());
                    let error = error_for_with_mtu(&request, router, kind, code, mtu, quote_len);
                    instance.deliver(0, [error.clone(), error]);
                },
            );
            assert_eq!(result.unwrap(), Some((router, kind, code, mtu)));
            assert!(instance.lock().pings.is_empty());

            let (result, ()) = tokio::join!(instance.ping(dst, 1, 2, b"sample", timeout), async {
                let request = next_packet(&mut packets).await;
                let reply = reply_to(&request);
                let (key, _) = ping::parse_reply(&reply).unwrap();
                let valid = error_for_with_mtu(&request, router, kind, code, mtu, request.len());
                instance.deliver(0, [valid]);
                assert!(instance.lock().pings[&key].reply.is_some());
                instance.deliver(0, [reply]);
            });
            assert!(result.is_ok());
        }
    }

    #[tokio::test]
    async fn advertised_echo_keeps_the_size_used_to_select_the_gateway_path() {
        let (instance, mut packets) = mock_stack();
        let (path_queries, mut queries) = mpsc::channel(1);
        instance.lock().path_queries = Some(path_queries);
        let timeout = Duration::from_secs(3);
        let fits = |len| waypoint::fits(HEADER_LEN + TAIL_LEN + len, 0);
        let cases = [
            ("198.51.100.7", "192.0.2.3", "192.0.2.4", 4, 8),
            ("2001:db8:1::7", "2001:db8::3", "2001:db8::4", 8, 7),
        ];
        for (dst, gateway, waypoint, extra_header, limit_offset) in cases {
            let dst: IpAddr = dst.parse().unwrap();
            for (packet_len, ingress_limit) in [(1324, 2), (1325, 3)] {
                let headers = ping::header_len(dst) + ping::ECHO_HEADER + extra_header;
                let payload = vec![0x42; packet_len - headers];
                assert!(fits(packet_len - extra_header));
                let hop = |address: &str, kind| ProbeHop {
                    address: Some(address.parse().unwrap()),
                    measured_rtt: None,
                    kind,
                };
                let mut hops = vec![hop(gateway, ProbeHopKind::Gateway)];
                let mut forwarding = vec![3];
                if fits(packet_len) {
                    hops.insert(0, hop(waypoint, ProbeHopKind::Waypoint));
                    forwarding.insert(0, 4);
                }
                let path = ResolvedProbe {
                    path: ProbePath {
                        destination_hop: hops.len() + 1,
                        hops,
                        destination_kind: ProbeDestination::Advertised,
                    },
                    peer: 3,
                    forwarding,
                };
                let (result, ()) = tokio::time::timeout(timeout, async {
                    tokio::join!(
                        ping_hop(
                            &instance,
                            dst,
                            1,
                            2,
                            &payload,
                            timeout,
                            (3, packet_len, true)
                        ),
                        async {
                            let query = queries.recv().await.unwrap();
                            assert_eq!((query.destination, query.packet_len), (dst, packet_len));
                            query.reply.send(Some(path.clone())).unwrap();

                            let request = next_packet(&mut packets).await;
                            assert_eq!(request.len(), packet_len);
                            assert_eq!(request[limit_offset], ingress_limit);
                            let reply = reply_to(&request);
                            let (_, echoed) = ping::parse_reply(&reply).unwrap();
                            assert_eq!(&echoed[..payload.len()], payload.as_slice());
                            assert!(echoed[payload.len()..].iter().all(|&byte| byte == 0));
                            instance.deliver(0, [reply]);

                            let query = queries.recv().await.unwrap();
                            assert_eq!((query.destination, query.packet_len), (dst, request.len()));
                            query.reply.send(Some(path)).unwrap();
                        },
                    )
                })
                .await
                .unwrap();
                assert!(matches!(result.unwrap(), PingHopReply::Echo));
            }
        }
    }

    #[tokio::test]
    async fn advertised_echo_refuses_invalid_packet_lengths() {
        let (instance, mut packets) = mock_stack();
        for dst in ["198.51.100.7", "2001:db8:1::7"] {
            let dst = dst.parse().unwrap();
            let headers = ping::header_len(dst) + ping::ECHO_HEADER;
            for packet_len in [headers - 1, headers, usize::from(instance.settings.mtu) + 1] {
                let error = instance
                    .ping_advertised(dst, b"x", Duration::from_secs(3), 2, packet_len)
                    .await
                    .unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
                assert!(packets.try_recv().is_err());
            }
        }
    }
}
