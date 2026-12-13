//! ICMP echo through the private stack (desktop `ping` to mesh members).
//!
//! The stack's own ICMP handling only answers requests (smoltcp's
//! `auto-icmp-echo-reply`). A client that proxies a user's `ping` needs to
//! send a request from the node's virtual address and to see the reply, so
//! the requests are built here as whole IP packets, handed to the driver
//! like any packet of the stack, and the replies are taken out of the
//! inbound stream before the stack sees them.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[path = "ping/error.rs"]
mod error;
pub(crate) use error::{parse_error, parse_request, ProbeError};

pub(crate) const IPV4_HEADER: usize = 20;
pub(crate) const IPV6_HEADER: usize = 40;
pub(crate) const ECHO_HEADER: usize = 8;
#[cfg(any(feature = "outbound", test))]
const TTL: u8 = 64;
const PROTO_ICMP: u8 = 1;
const PROTO_ICMPV6: u8 = 58;

/// The Internet checksum over `parts` taken as one byte string.
pub(crate) fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    let mut odd: Option<u8> = None;
    for part in parts {
        for &byte in *part {
            match odd.take() {
                Some(high) => sum += u32::from(u16::from_be_bytes([high, byte])),
                None => odd = Some(byte),
            }
        }
    }
    if let Some(high) = odd {
        sum += u32::from(u16::from_be_bytes([high, 0]));
    }
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// The IP header bytes an echo packet of `ip_len` bytes after the header
/// needs, per family.
#[cfg(any(feature = "outbound", test))]
pub(crate) fn header_len(address: IpAddr) -> usize {
    match address {
        IpAddr::V4(_) => IPV4_HEADER,
        IpAddr::V6(_) => IPV6_HEADER,
    }
}

/// An echo request from `src` to `dst` as an IP packet; `None` when the two
/// addresses are of different families or the packet would not fit a
/// length field.
#[cfg(any(feature = "outbound", test))]
pub(crate) fn echo_request(
    src: IpAddr,
    dst: IpAddr,
    ident: u16,
    seq: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    echo_request_with_hop_limit(src, dst, ident, seq, payload, TTL)
}

/// Builds an Echo request carrying the specified TTL or Hop Limit. Only
/// routed probes supply their own budget. Ordinary Echo uses `TTL`.
#[cfg(any(feature = "outbound", test))]
pub(crate) fn echo_request_with_hop_limit(
    src: IpAddr,
    dst: IpAddr,
    ident: u16,
    seq: u16,
    payload: &[u8],
    hop_limit: u8,
) -> Option<Vec<u8>> {
    if hop_limit == 0 {
        return None;
    }
    let icmp_len = ECHO_HEADER + payload.len();
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let total = u16::try_from(IPV4_HEADER + icmp_len).ok()?;
            let mut icmp = vec![8, 0, 0, 0];
            icmp.extend_from_slice(&ident.to_be_bytes());
            icmp.extend_from_slice(&seq.to_be_bytes());
            icmp.extend_from_slice(payload);
            let sum = checksum(&[&icmp]);
            icmp[2..4].copy_from_slice(&sum.to_be_bytes());
            let mut packet = vec![0x45, 0];
            packet.extend_from_slice(&total.to_be_bytes());
            packet.extend_from_slice(&[0, 0, 0x40, 0, hop_limit, PROTO_ICMP, 0, 0]);
            packet.extend_from_slice(&src.octets());
            packet.extend_from_slice(&dst.octets());
            let sum = checksum(&[&packet]);
            packet[10..12].copy_from_slice(&sum.to_be_bytes());
            packet.extend_from_slice(&icmp);
            Some(packet)
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let length = u16::try_from(icmp_len).ok()?;
            let mut icmp = vec![128, 0, 0, 0];
            icmp.extend_from_slice(&ident.to_be_bytes());
            icmp.extend_from_slice(&seq.to_be_bytes());
            icmp.extend_from_slice(payload);
            let sum = v6_checksum(&src, &dst, &icmp);
            icmp[2..4].copy_from_slice(&sum.to_be_bytes());
            let mut packet = vec![0x60, 0, 0, 0];
            packet.extend_from_slice(&length.to_be_bytes());
            packet.extend_from_slice(&[PROTO_ICMPV6, hop_limit]);
            packet.extend_from_slice(&src.octets());
            packet.extend_from_slice(&dst.octets());
            packet.extend_from_slice(&icmp);
            Some(packet)
        }
        _ => None,
    }
}

pub(crate) fn v6_checksum(src: &Ipv6Addr, dst: &Ipv6Addr, icmp: &[u8]) -> u16 {
    let length = (icmp.len() as u32).to_be_bytes();
    checksum(&[
        &src.octets(),
        &dst.octets(),
        &length,
        &[0, 0, 0, PROTO_ICMPV6],
        icmp,
    ])
}

/// Address pair and request identifier of an echo reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct ReplyKey {
    pub(crate) from: IpAddr,
    pub(crate) to: IpAddr,
    pub(crate) ident: u16,
    pub(crate) seq: u16,
}

/// Key and payload of a complete, unfragmented ICMP echo reply.
pub(crate) fn parse_reply(packet: &[u8]) -> Option<(ReplyKey, &[u8])> {
    let (from, to, icmp) = match packet.first()? >> 4 {
        4 => {
            let header = usize::from(packet[0] & 0x0F) * 4;
            if header < IPV4_HEADER
                || packet.len() < header + ECHO_HEADER
                || packet[9] != PROTO_ICMP
            {
                return None;
            }
            let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if total != packet.len() || checksum(&[&packet[..header]]) != 0 {
                return None;
            }
            // A fragment is not a whole reply.
            if u16::from_be_bytes([packet[6], packet[7]]) & 0xBFFF != 0 {
                return None;
            }
            let icmp = &packet[header..total];
            if icmp[0] != 0 || icmp[1] != 0 || checksum(&[icmp]) != 0 {
                return None;
            }
            let address = |i: usize| {
                IpAddr::V4(Ipv4Addr::new(
                    packet[i],
                    packet[i + 1],
                    packet[i + 2],
                    packet[i + 3],
                ))
            };
            (address(12), address(16), icmp)
        }
        6 => {
            if packet.len() < IPV6_HEADER + ECHO_HEADER || packet[6] != PROTO_ICMPV6 {
                return None;
            }
            let length = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if length < ECHO_HEADER || IPV6_HEADER + length != packet.len() {
                return None;
            }
            let icmp = &packet[IPV6_HEADER..IPV6_HEADER + length];
            let src: [u8; 16] = packet[8..24].try_into().ok()?;
            let dst: [u8; 16] = packet[24..40].try_into().ok()?;
            let (src, dst) = (Ipv6Addr::from(src), Ipv6Addr::from(dst));
            if icmp[0] != 129 || icmp[1] != 0 || v6_checksum(&src, &dst, icmp) != 0 {
                return None;
            }
            (src.into(), dst.into(), icmp)
        }
        _ => return None,
    };
    Some((
        ReplyKey {
            from,
            to,
            ident: u16::from_be_bytes([icmp[4], icmp[5]]),
            seq: u16::from_be_bytes([icmp[6], icmp[7]]),
        },
        &icmp[ECHO_HEADER..],
    ))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn error_for(
        request: &[u8],
        responder: IpAddr,
        kind: u8,
        code: u8,
        quote_len: usize,
    ) -> Vec<u8> {
        error_for_with_mtu(request, responder, kind, code, 0, quote_len)
    }

    pub(crate) fn error_for_with_mtu(
        request: &[u8],
        responder: IpAddr,
        kind: u8,
        code: u8,
        mtu: u32,
        quote_len: usize,
    ) -> Vec<u8> {
        let app = if responder.is_ipv4() {
            IpAddr::from(<[u8; 4]>::try_from(&request[12..16]).unwrap())
        } else {
            IpAddr::from(<[u8; 16]>::try_from(&request[8..24]).unwrap())
        };
        let mut error = echo_request(responder, app, 0, 0, &request[..quote_len]).unwrap();
        let header = header_len(responder);
        error[header] = kind;
        error[header + 1] = code;
        error[header + 2..header + 4].fill(0);
        error[header + 4..header + 8].copy_from_slice(&mtu.to_be_bytes());
        let sum = match (responder, app) {
            (IpAddr::V6(src), IpAddr::V6(dst)) => v6_checksum(&src, &dst, &error[header..]),
            _ => checksum(&[&error[header..]]),
        };
        error[header + 2..header + 4].copy_from_slice(&sum.to_be_bytes());
        error
    }

    /// Turns a request into the reply a peer would send.
    pub(crate) fn reply_to(request: &[u8]) -> Vec<u8> {
        let mut reply = request.to_vec();
        match request[0] >> 4 {
            4 => {
                let (src, dst) = (request[12..16].to_vec(), request[16..20].to_vec());
                reply[12..16].copy_from_slice(&dst);
                reply[16..20].copy_from_slice(&src);
                reply[20] = 0;
                reply[22] = 0;
                reply[23] = 0;
                let sum = checksum(&[&reply[20..]]);
                reply[22..24].copy_from_slice(&sum.to_be_bytes());
            }
            _ => {
                let (src, dst) = (request[8..24].to_vec(), request[24..40].to_vec());
                reply[8..24].copy_from_slice(&dst);
                reply[24..40].copy_from_slice(&src);
                reply[40] = 129;
                reply[42] = 0;
                reply[43] = 0;
                let s = Ipv6Addr::from(<[u8; 16]>::try_from(&reply[8..24]).unwrap());
                let d = Ipv6Addr::from(<[u8; 16]>::try_from(&reply[24..40]).unwrap());
                let sum = v6_checksum(&s, &d, &reply[40..]);
                reply[42..44].copy_from_slice(&sum.to_be_bytes());
            }
        }
        reply
    }

    #[test]
    fn ipv4_request_is_well_formed_and_its_reply_parses() {
        let src: IpAddr = "10.100.0.2".parse().unwrap();
        let dst: IpAddr = "10.100.0.7".parse().unwrap();
        let request = echo_request(src, dst, 0x1234, 9, b"abcdef").unwrap();
        assert_eq!(request.len(), 20 + 8 + 6);
        // Both checksums verify to zero.
        assert_eq!(checksum(&[&request[..20]]), 0);
        assert_eq!(checksum(&[&request[20..]]), 0);
        assert_eq!(request[20], 8);
        assert_eq!(parse_reply(&request), None, "a request is not a reply");
        let mut reply = reply_to(&request);
        let (key, payload) = parse_reply(&reply).unwrap();
        assert_eq!(payload, b"abcdef");
        assert_eq!(
            key,
            ReplyKey {
                from: dst,
                to: src,
                ident: 0x1234,
                seq: 9
            }
        );
        reply.push(0);
        assert!(parse_reply(&reply).is_none());
    }

    #[test]
    fn ipv6_request_is_well_formed_and_its_reply_parses() {
        let src: IpAddr = "fd00::2".parse().unwrap();
        let dst: IpAddr = "fd00::7".parse().unwrap();
        let request = echo_request(src, dst, 7, 65535, b"xyz").unwrap();
        assert_eq!(request.len(), 40 + 8 + 3);
        assert_eq!(request[40], 128);
        let (IpAddr::V6(s), IpAddr::V6(d)) = (src, dst) else {
            unreachable!()
        };
        assert_eq!(v6_checksum(&s, &d, &request[40..]), 0);
        let mut reply = reply_to(&request);
        let (key, payload) = parse_reply(&reply).unwrap();
        assert_eq!((key.from, key.to, key.ident, key.seq), (dst, src, 7, 65535));
        assert_eq!(payload, b"xyz");
        reply.push(0);
        assert!(parse_reply(&reply).is_none());
    }

    #[test]
    fn damaged_or_foreign_packets_are_not_replies() {
        let src: IpAddr = "10.100.0.2".parse().unwrap();
        let dst: IpAddr = "10.100.0.7".parse().unwrap();
        let request = echo_request(src, dst, 1, 1, b"hi").unwrap();
        let mut reply = reply_to(&request);
        assert!(parse_reply(&reply).is_some());
        reply[29] ^= 0xFF;
        assert_eq!(parse_reply(&reply), None, "payload changed, checksum fails");
        let mut fragment = reply_to(&request);
        fragment[6] = 0x20;
        assert_eq!(parse_reply(&fragment), None);
        assert_eq!(parse_reply(&[]), None);
        assert_eq!(parse_reply(&[0x45, 0, 0]), None);
        let mixed = echo_request(src, "fd00::7".parse().unwrap(), 1, 1, b"");
        assert!(mixed.is_none());
    }
}
