//! The destination's ICMP port unreachable for a datagram of a UDP flow
//! (spec §14.1, UDP 高端口).
//!
//! A flow remembers its recent datagrams. An error is handed to the flow
//! only when it is the destination's own (not a router's), is addressed to
//! this node, quotes a datagram the flow sent and has not been answered
//! yet. Each datagram is answered at most once, and what is remembered is
//! bounded in number and age.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::task::Waker;
use std::time::{Duration, Instant};

use engine_outbound::PortUnreachable;

use super::Core;
use crate::MeshSettings;
use crate::ping::{checksum, v6_checksum, IPV4_HEADER, IPV6_HEADER};

/// Datagrams of one flow that may still be answered.
const MAX_SENT: usize = 8;
/// Refusals of one flow waiting to be taken.
const MAX_NOTICES: usize = 8;
/// How long a datagram can still be answered.
const SENT_LIFETIME: Duration = Duration::from_secs(4);
const UDP_HEADER: usize = 8;
const ICMP_HEADER: usize = 8;
const PROTO_ICMP: u8 = 1;
const PROTO_ICMPV6: u8 = 58;
const PROTO_UDP: u8 = 17;

/// What the stack keeps for one UDP flow that wants refusals.
pub(super) struct UdpWatch {
    remote: SocketAddr,
    /// UDP lengths (header included) of datagrams sent, with their time.
    sent: VecDeque<(usize, Instant)>,
    notices: VecDeque<PortUnreachable>,
    waker: Option<Waker>,
}

/// The fields of a port unreachable that name the datagram it refuses.
struct Refusal<'a> {
    source: IpAddr,
    target: IpAddr,
    quoted_src: SocketAddr,
    quoted_dst: SocketAddr,
    udp_len: usize,
    payload: &'a [u8],
}

fn read_u16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn v4(bytes: &[u8], at: usize) -> Option<IpAddr> {
    Some(IpAddr::from(<[u8; 4]>::try_from(bytes.get(at..at + 4)?).ok()?))
}

fn v6(bytes: &[u8], at: usize) -> Option<IpAddr> {
    Some(IpAddr::from(
        <[u8; 16]>::try_from(bytes.get(at..at + 16)?).ok()?,
    ))
}

/// A complete, unfragmented port unreachable (IPv4 3/3, IPv6 1/4) whose
/// quote starts with a plain IP header and a whole UDP header.
fn parse(packet: &[u8]) -> Option<Refusal<'_>> {
    let (source, target, quote) = match packet.first()? >> 4 {
        4 => {
            let header = usize::from(packet[0] & 0x0f) * 4;
            if header < IPV4_HEADER
                || packet.get(9) != Some(&PROTO_ICMP)
                || usize::from(read_u16(packet, 2)?) != packet.len()
                || read_u16(packet, 6)? & 0xbfff != 0
                || checksum(&[packet.get(..header)?]) != 0
            {
                return None;
            }
            let icmp = &packet[header..];
            if icmp.len() < ICMP_HEADER || icmp[..2] != [3, 3] || checksum(&[icmp]) != 0 {
                return None;
            }
            (v4(packet, 12)?, v4(packet, 16)?, &icmp[ICMP_HEADER..])
        }
        6 => {
            if packet.get(6) != Some(&PROTO_ICMPV6)
                || IPV6_HEADER + usize::from(read_u16(packet, 4)?) != packet.len()
            {
                return None;
            }
            let (source, target) = (v6(packet, 8)?, v6(packet, 24)?);
            let icmp = &packet[IPV6_HEADER..];
            let (IpAddr::V6(src), IpAddr::V6(dst)) = (source, target) else {
                return None;
            };
            if icmp.len() < ICMP_HEADER || icmp[..2] != [1, 4] || v6_checksum(&src, &dst, icmp) != 0
            {
                return None;
            }
            (source, target, &icmp[ICMP_HEADER..])
        }
        _ => return None,
    };
    let (header, quoted_src, quoted_dst, udp_len) = match quote.first()? >> 4 {
        4 => {
            let header = usize::from(quote[0] & 0x0f) * 4;
            if header < IPV4_HEADER
                || quote.get(9) != Some(&PROTO_UDP)
                || read_u16(quote, 6)? & 0xbfff != 0
                || checksum(&[quote.get(..header)?]) != 0
            {
                return None;
            }
            let udp_len = usize::from(read_u16(quote, header + 4)?);
            if usize::from(read_u16(quote, 2)?) != header + udp_len {
                return None;
            }
            (header, v4(quote, 12)?, v4(quote, 16)?, udp_len)
        }
        6 => {
            if quote.get(6) != Some(&PROTO_UDP) {
                return None;
            }
            let udp_len = usize::from(read_u16(quote, IPV6_HEADER + 4)?);
            if usize::from(read_u16(quote, 4)?) != udp_len {
                return None;
            }
            (IPV6_HEADER, v6(quote, 8)?, v6(quote, 24)?, udp_len)
        }
        _ => return None,
    };
    if udp_len < UDP_HEADER || source.is_ipv4() != quoted_src.is_ipv4() {
        return None;
    }
    let ports = quote.get(header..header + 4)?;
    let payload = quote.get(header + UDP_HEADER..)?;
    Some(Refusal {
        source,
        target,
        quoted_src: SocketAddr::new(quoted_src, u16::from_be_bytes([ports[0], ports[1]])),
        quoted_dst: SocketAddr::new(quoted_dst, u16::from_be_bytes([ports[2], ports[3]])),
        udp_len,
        payload: &payload[..payload.len().min(udp_len - UDP_HEADER)],
    })
}

impl Core {
    /// Starts listening for refusals of the datagrams `port` sends to
    /// `remote`.
    pub(super) fn watch_udp(&mut self, port: u16, remote: SocketAddr) {
        self.udp_watches.insert(
            port,
            UdpWatch {
                remote,
                sent: VecDeque::new(),
                notices: VecDeque::new(),
                waker: None,
            },
        );
    }

    /// Records a datagram of `payload_len` bytes sent from `port`.
    pub(super) fn note_udp_sent(&mut self, port: u16, payload_len: usize, now: Instant) {
        let Some(watch) = self.udp_watches.get_mut(&port) else {
            return;
        };
        watch
            .sent
            .retain(|(_, sent)| now.saturating_duration_since(*sent) < SENT_LIFETIME);
        if watch.sent.len() >= MAX_SENT {
            watch.sent.pop_front();
        }
        watch.sent.push_back((UDP_HEADER + payload_len, now));
    }

    /// The oldest refusal of `port`, or the waker to call when one comes.
    pub(super) fn take_udp_notice(
        &mut self,
        port: u16,
        waker: &Waker,
    ) -> Option<PortUnreachable> {
        let watch = self.udp_watches.get_mut(&port)?;
        let notice = watch.notices.pop_front();
        if notice.is_none() {
            watch.waker = Some(waker.clone());
        }
        notice
    }

    /// Takes `packet` when it is a port unreachable for a watched flow.
    /// Whether it also names a datagram still waiting for one decides if
    /// the flow is told; a packet that fails any check is left for the
    /// stack, which drops it.
    pub(super) fn finish_udp_error(
        &mut self,
        packet: &[u8],
        settings: &MeshSettings,
        now: Instant,
    ) -> bool {
        let Some(refusal) = parse(packet) else {
            return false;
        };
        let Some(watch) = self.udp_watches.get_mut(&refusal.quoted_src.port()) else {
            return false;
        };
        // The destination itself answers, to the address the datagram left
        // from; a router's error or another member's is not its refusal.
        if refusal.source != watch.remote.ip()
            || refusal.quoted_dst != watch.remote
            || refusal.quoted_src.ip() != refusal.target
            || !settings.local_addresses().contains(&refusal.target)
        {
            return false;
        }
        watch
            .sent
            .retain(|(_, sent)| now.saturating_duration_since(*sent) < SENT_LIFETIME);
        let Some(index) = watch
            .sent
            .iter()
            .position(|(len, _)| *len == refusal.udp_len)
        else {
            return true;
        };
        watch.sent.remove(index);
        if watch.notices.len() >= MAX_NOTICES {
            watch.notices.pop_front();
        }
        watch.notices.push_back(PortUnreachable {
            payload_len: refusal.udp_len - UDP_HEADER,
            quoted_payload: refusal.payload.to_vec(),
        });
        if let Some(waker) = watch.waker.take() {
            waker.wake();
        }
        true
    }
}

pub(super) type UdpWatches = HashMap<u16, UdpWatch>;
