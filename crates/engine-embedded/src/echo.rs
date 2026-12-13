//! ICMP echo (`ping`) to mesh addresses, answered from the mesh stack.
//!
//! The TUN carries IP packets, but the tunnel's userspace stack only keeps
//! TCP and UDP flows and drops ICMP. A user's `ping` to a mesh member (or
//! to the node's own virtual address) would therefore always time out.
//! Echo requests whose destination a mesh network routes are taken out of
//! the packet stream instead: the mesh stack sends its own echo request
//! (`TcpOutbound::ping_hop`) and the tunnel translates a verified reply
//! into an Echo Reply or an ICMP error. Other ICMP packets go to the stack.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use engine_outbound::{PingHopReply, TargetAddr};
use tokio::sync::Semaphore;

use crate::connections::{Dispatcher, ManagedMeshFlow};
use crate::icmp::{checksum, echo_error, error_quote_len, ipv4_header, ipv6_header};
use crate::tunnel::{PacketWriter, TunnelStats};

mod transport;
pub(crate) use transport::{enqueue_input_packet, Deferred, Flow, Ingress};

/// Echo requests waiting for a mesh reply at once, over all networks.
const MAX_OUTSTANDING: usize = 64;
/// The longest a request waits (the default of `ping` on Windows is 4 s).
const ECHO_TIMEOUT: Duration = Duration::from_secs(4);
/// The largest echo payload proxied; larger requests are dropped.
const MAX_PAYLOAD: usize = 1400;
const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const ECHO_HEADER: usize = 8;

/// One echo request read from the TUN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EchoRequest {
    pub(crate) src: IpAddr,
    pub(crate) dst: IpAddr,
    pub(crate) ident: u16,
    pub(crate) seq: u16,
    pub(crate) payload: Vec<u8>,
    packet_len: usize,
}

/// Finds ICMPv6 after options or an exhausted Routing header. A Fragment
/// header, even an atomic one, and unsupported headers leave the packet alone.
fn icmpv6_offset(packet: &[u8]) -> Option<usize> {
    let mut next = packet[6];
    let mut offset = IPV6_HEADER;
    loop {
        match next {
            58 => return Some(offset),
            0 | 60 => {}
            43 if packet.get(offset + 3) == Some(&0) => {}
            _ => return None,
        }
        next = *packet.get(offset)?;
        offset += (usize::from(*packet.get(offset + 1)?) + 1) * 8;
    }
}

/// Reads `packet` as an intact, unfragmented ICMPv4 (type 8) or ICMPv6
/// (type 128) echo request with a valid ICMP checksum, to a unicast
/// destination; anything else is `None`.
pub(crate) fn parse_request(packet: &[u8]) -> Option<EchoRequest> {
    match packet.first()? >> 4 {
        4 => {
            let header = usize::from(packet[0] & 0x0F) * 4;
            if header < IPV4_HEADER || packet.len() < header + ECHO_HEADER || packet[9] != 1 {
                return None;
            }
            let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if total < header + ECHO_HEADER || total > packet.len() {
                return None;
            }
            if u16::from_be_bytes([packet[6], packet[7]]) & 0x3FFF != 0 {
                return None;
            }
            let icmp = &packet[header..total];
            if icmp[0] != 8 || icmp[1] != 0 || checksum(&[icmp]) != 0 {
                return None;
            }
            let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            if dst.is_multicast() || dst.is_broadcast() || dst.is_unspecified() {
                return None;
            }
            Some(EchoRequest {
                src: IpAddr::V4(Ipv4Addr::new(
                    packet[12], packet[13], packet[14], packet[15],
                )),
                dst: IpAddr::V4(dst),
                ident: u16::from_be_bytes([icmp[4], icmp[5]]),
                seq: u16::from_be_bytes([icmp[6], icmp[7]]),
                payload: icmp[ECHO_HEADER..].to_vec(),
                packet_len: total,
            })
        }
        6 => {
            let length = usize::from(u16::from_be_bytes(packet.get(4..6)?.try_into().ok()?));
            let total = IPV6_HEADER + length;
            let packet = packet.get(..total)?;
            let icmp = packet.get(icmpv6_offset(packet)?..)?;
            if icmp.len() < ECHO_HEADER {
                return None;
            }
            let src = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?);
            let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?);
            if dst.is_multicast() || dst.is_unspecified() {
                return None;
            }
            let length = (icmp.len() as u32).to_be_bytes();
            let sum = checksum(&[&src.octets(), &dst.octets(), &length, &[0, 0, 0, 58], icmp]);
            if icmp[0] != 128 || icmp[1] != 0 || sum != 0 {
                return None;
            }
            Some(EchoRequest {
                src: IpAddr::V6(src),
                dst: IpAddr::V6(dst),
                ident: u16::from_be_bytes([icmp[4], icmp[5]]),
                seq: u16::from_be_bytes([icmp[6], icmp[7]]),
                payload: icmp[ECHO_HEADER..].to_vec(),
                packet_len: total,
            })
        }
        _ => None,
    }
}

/// The echo reply to `request`: from its destination to its source, with the
/// same identifier, sequence number and payload, TTL 64 and valid checksums.
pub(crate) fn build_reply(request: &EchoRequest) -> Option<Vec<u8>> {
    let mut icmp = vec![0, 0, 0, 0];
    icmp.extend_from_slice(&request.ident.to_be_bytes());
    icmp.extend_from_slice(&request.seq.to_be_bytes());
    icmp.extend_from_slice(&request.payload);
    match (request.src, request.dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let total = u16::try_from(IPV4_HEADER + icmp.len()).ok()?;
            let sum = checksum(&[&icmp]);
            icmp[2..4].copy_from_slice(&sum.to_be_bytes());
            let mut packet = ipv4_header(dst.octets(), src.octets(), 1, total);
            packet.extend_from_slice(&icmp);
            Some(packet)
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let length = u16::try_from(icmp.len()).ok()?;
            icmp[0] = 129;
            let pseudo_length = u32::from(length).to_be_bytes();
            let sum = checksum(&[
                &dst.octets(),
                &src.octets(),
                &pseudo_length,
                &[0, 0, 0, 58],
                &icmp,
            ]);
            icmp[2..4].copy_from_slice(&sum.to_be_bytes());
            let mut packet = ipv6_header(dst.octets(), src.octets(), 58, length);
            packet.extend_from_slice(&icmp);
            Some(packet)
        }
        _ => None,
    }
}

/// Answers the echo requests of the TUN that a mesh network can carry.
pub(crate) struct EchoProxy {
    permits: Arc<Semaphore>,
    is_own_address: fn(IpAddr) -> bool,
}

pub(crate) fn is_unicast(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(addr) => !addr.is_multicast() && !addr.is_broadcast() && !addr.is_unspecified(),
        IpAddr::V6(addr) => !addr.is_multicast() && !addr.is_unspecified(),
    }
}

/// The mesh outbound that answers an ICMP echo to `target`: a managed
/// flow (including routes withdrawn since the snapshot), else the node
/// of a user-saved mesh network. The profile nodes apply in every mode:
/// Direct and Global take them through `route`, the rule mode through
/// the routed outbound's own mesh step, so echo is answered exactly
/// when a TCP flow to the address would go to the mesh.
fn echo_flow(dispatcher: &Dispatcher, target: &TargetAddr) -> Option<ManagedMeshFlow> {
    dispatcher
        .managed_mesh_flow(target)
        .or_else(|| dispatcher.routed_outbound()?.mesh_flow(target))
}

impl EchoProxy {
    pub(crate) fn new() -> Self {
        Self {
            permits: Arc::new(Semaphore::new(MAX_OUTSTANDING)),
            is_own_address: crate::lan_guard::is_own_address,
        }
    }

    /// Takes `packet` when it is an echo request to a mesh destination
    /// (including this node's own virtual address): returns `true`, and the
    /// reply is written to `sink` later if the mesh answers. Any other
    /// packet is left alone (`false`). Must run inside the tunnel's runtime.
    pub(crate) fn intercept(
        &self,
        packet: &[u8],
        dispatcher: &Dispatcher,
        sink: &Arc<dyn PacketWriter>,
        stats: &Arc<TunnelStats>,
    ) -> bool {
        let Some(request) = parse_request(packet) else {
            return false;
        };
        let target = TargetAddr::Ip(SocketAddr::new(request.dst, 0));
        let Some((_, outbound)) = echo_flow(dispatcher, &target) else {
            return false;
        };
        let hop_limit = if request.src.is_ipv6() {
            packet[7]
        } else {
            packet[8]
        };
        // Taken, but dropped: too large, or too many already waiting.
        if hop_limit == 0 || request.payload.len() > MAX_PAYLOAD {
            return true;
        }
        let Ok(permit) = self.permits.clone().try_acquire_owned() else {
            return true;
        };
        let is_own_address = self.is_own_address;
        let valid_header =
            request.src.is_ipv6() || checksum(&[&packet[..usize::from(packet[0] & 15) * 4]]) == 0;
        let verified = valid_header && is_unicast(request.src) && is_own_address(request.src);
        let quote = verified.then(|| {
            let length = request.packet_len.min(error_quote_len(request.src));
            packet[..length].to_vec()
        });
        let sink = sink.clone();
        let stats = stats.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let waiting = outbound.ping_hop(
                request.dst,
                request.ident,
                request.seq,
                &request.payload,
                ECHO_TIMEOUT,
                (hop_limit, request.packet_len, verified),
            );
            let Ok(Ok(reply)) = tokio::time::timeout(ECHO_TIMEOUT, waiting).await else {
                return;
            };
            let reply = match reply {
                PingHopReply::Echo => build_reply(&request),
                PingHopReply::Error {
                    source,
                    kind,
                    code,
                    mtu,
                } => quote
                    .as_deref()
                    .filter(|_| is_unicast(source) && is_own_address(request.src))
                    .and_then(|original| {
                        echo_error(request.src, source, kind, code, mtu, original)
                    }),
            };
            if let Some(reply) = reply {
                stats.packets_out.fetch_add(1, Ordering::Relaxed);
                sink.write(&reply);
            }
        });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A request as an app would send it.
    pub(super) fn request_packet(
        src: IpAddr,
        dst: IpAddr,
        ident: u16,
        seq: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut icmp = vec![0, 0, 0, 0];
        icmp.extend_from_slice(&ident.to_be_bytes());
        icmp.extend_from_slice(&seq.to_be_bytes());
        icmp.extend_from_slice(payload);
        match (src, dst) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                icmp[0] = 8;
                let sum = checksum(&[&icmp]);
                icmp[2..4].copy_from_slice(&sum.to_be_bytes());
                let mut packet =
                    ipv4_header(src.octets(), dst.octets(), 1, (20 + icmp.len()) as u16);
                packet.extend_from_slice(&icmp);
                packet
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                icmp[0] = 128;
                let length = (icmp.len() as u32).to_be_bytes();
                let sum = checksum(&[&src.octets(), &dst.octets(), &length, &[0, 0, 0, 58], &icmp]);
                icmp[2..4].copy_from_slice(&sum.to_be_bytes());
                let mut packet = ipv6_header(src.octets(), dst.octets(), 58, icmp.len() as u16);
                packet.extend_from_slice(&icmp);
                packet
            }
            _ => unreachable!(),
        }
    }

    #[test]
    fn ipv4_request_is_recognised_and_answered_with_valid_checksums() {
        let src: IpAddr = "10.100.0.2".parse().unwrap();
        let dst: IpAddr = "10.100.0.7".parse().unwrap();
        let packet = request_packet(src, dst, 0xBEEF, 3, b"windows ping data");
        let request = parse_request(&packet).unwrap();
        assert_eq!(
            request,
            EchoRequest {
                src,
                dst,
                ident: 0xBEEF,
                seq: 3,
                packet_len: packet.len(),
                payload: b"windows ping data".to_vec()
            }
        );
        let reply = build_reply(&request).unwrap();
        assert_eq!(reply[0], 0x45);
        assert_eq!(reply[8], 64, "TTL");
        assert_eq!(reply[9], 1);
        assert_eq!(&reply[12..16], &[10, 100, 0, 7]);
        assert_eq!(&reply[16..20], &[10, 100, 0, 2]);
        assert_eq!(
            usize::from(u16::from_be_bytes([reply[2], reply[3]])),
            reply.len()
        );
        assert_eq!(checksum(&[&reply[..20]]), 0);
        assert_eq!(checksum(&[&reply[20..]]), 0);
        assert_eq!(reply[20], 0, "echo reply");
        assert_eq!(&reply[24..28], &[0xBE, 0xEF, 0, 3]);
        assert_eq!(&reply[28..], b"windows ping data");
    }

    #[test]
    fn ipv6_request_is_recognised_and_answered_with_valid_checksums() {
        let src: IpAddr = "fd00::2".parse().unwrap();
        let dst: IpAddr = "fd00::7".parse().unwrap();
        let packet = request_packet(src, dst, 5, 65000, b"abc");
        let request = parse_request(&packet).unwrap();
        assert_eq!((request.ident, request.seq), (5, 65000));
        let reply = build_reply(&request).unwrap();
        assert_eq!(reply[6], 58);
        assert_eq!(reply[7], 64, "hop limit");
        assert_eq!(
            &reply[8..24],
            &Ipv6Addr::from([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7]).octets()
        );
        assert_eq!(reply[40], 129);
        let (IpAddr::V6(s), IpAddr::V6(d)) = (src, dst) else {
            unreachable!()
        };
        let length = ((reply.len() - 40) as u32).to_be_bytes();
        let sum = checksum(&[
            &d.octets(),
            &s.octets(),
            &length,
            &[0, 0, 0, 58],
            &reply[40..],
        ]);
        assert_eq!(sum, 0);
        assert_eq!(&reply[48..], b"abc");
    }

    #[test]
    fn only_intact_unicast_echo_requests_are_intercepted() {
        let src: IpAddr = "10.100.0.2".parse().unwrap();
        let dst: IpAddr = "10.100.0.7".parse().unwrap();
        let good = request_packet(src, dst, 1, 1, b"x");
        assert!(parse_request(&good).is_some());
        // An echo reply is not a request.
        let reply = build_reply(&parse_request(&good).unwrap()).unwrap();
        assert!(parse_request(&reply).is_none());
        // A damaged checksum, a truncated packet, an empty one.
        let mut damaged = good.clone();
        damaged[28] ^= 1;
        assert!(parse_request(&damaged).is_none());
        assert!(parse_request(&good[..24]).is_none());
        assert!(parse_request(&[]).is_none());
        // A fragment.
        let mut fragment = good.clone();
        fragment[6] = 0x20;
        assert!(parse_request(&fragment).is_none());
        // Broadcast and multicast destinations.
        for target in ["255.255.255.255", "224.0.0.1"] {
            let packet = request_packet(src, target.parse().unwrap(), 1, 1, b"");
            assert!(parse_request(&packet).is_none(), "{target}");
        }
        // UDP is not ICMP.
        let mut udp = good;
        udp[9] = 17;
        assert!(parse_request(&udp).is_none());
    }

    #[test]
    fn icmp_errors_preserve_original_headers_and_available_payload() {
        for (src, dst, hop, limit, outer, options) in [
            ("192.0.2.2", "192.0.2.9", "192.0.2.7", 576, 20, 4),
            ("2001:db8::2", "2001:db8::9", "2001:db8::7", 1280, 40, 8),
        ] {
            let src = src.parse().unwrap();
            let dst = dst.parse().unwrap();
            let hop = hop.parse().unwrap();
            let max_quote = limit - outer - ECHO_HEADER;
            for length in [max_quote - 1, max_quote, max_quote + 1] {
                let payload = vec![0x5a; length - outer - ECHO_HEADER - options];
                let mut packet = request_packet(src, dst, 3, 4, &payload);
                if outer == 20 {
                    drop(packet.splice(20..20, [1, 1, 0, 0]));
                    packet[0] = 0x46;
                    packet[2..4].copy_from_slice(&(length as u16).to_be_bytes());
                    packet[10..12].fill(0);
                    let sum = checksum(&[&packet[..24]]);
                    packet[10..12].copy_from_slice(&sum.to_be_bytes());
                } else {
                    drop(packet.splice(40..40, [58, 0, 0, 0, 0, 0, 0, 0]));
                    packet[6] = 60;
                    packet[4..6].copy_from_slice(&((length - 40) as u16).to_be_bytes());
                    let mut fragment = packet.clone();
                    fragment[6] = 44;
                    assert!(parse_request(&fragment).is_none());
                }
                assert_eq!(parse_request(&packet).unwrap().packet_len, length);
                let variants = if outer == 20 {
                    [(11, 0, 0), (3, 1, 0), (3, 4, 1280)]
                } else {
                    [(3, 0, 0), (1, 3, 0), (2, 0, 70_000)]
                };
                for (kind, code, mtu) in variants {
                    let reply = echo_error(src, hop, kind, code, mtu, &packet).unwrap();
                    let icmp = &reply[outer..];
                    assert_eq!(&icmp[..2], &[kind, code]);
                    assert_eq!(&icmp[4..8], &mtu.to_be_bytes());
                    assert_eq!(&icmp[ECHO_HEADER..], &packet[..length.min(max_quote)]);
                    if outer == 20 {
                        assert_eq!(&reply[12..16], &[192, 0, 2, 7]);
                        assert_eq!(checksum(&[&reply[..20]]), 0);
                        assert_eq!(checksum(&[icmp]), 0);
                    } else {
                        let length = (icmp.len() as u32).to_be_bytes();
                        let sum = checksum(&[&reply[8..40], &length, &[0, 0, 0, 58], icmp]);
                        assert_eq!(sum, 0);
                    }
                }
            }
        }
    }
}

#[cfg(all(test, feature = "mesh"))]
mod tunnel_tests;
