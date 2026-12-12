//! Delivery errors for a single Echo request sent beyond a subnet gateway.

use super::*;

pub(crate) struct ProbeError<'a> {
    pub(crate) source: IpAddr,
    #[cfg(any(feature = "outbound", test))]
    pub(crate) kind: u8,
    #[cfg(any(feature = "outbound", test))]
    pub(crate) code: u8,
    #[cfg(any(feature = "outbound", test))]
    pub(crate) mtu: u32,
    pub(crate) key: ReplyKey,
    quote_checksum: u16,
    requested_payload_len: usize,
    quoted_payload: &'a [u8],
}

impl ProbeError<'_> {
    /// Matches an outstanding request after lookup by `key`. A short
    /// quote may hold only the original ICMP header, including its checksum.
    pub(crate) fn matches(&self, request_checksum: u16, payload: &[u8]) -> bool {
        self.quote_checksum == request_checksum
            && self.requested_payload_len == payload.len()
            && payload.starts_with(self.quoted_payload)
    }
}

/// Validates the delivery error and original address pair. The caller still
/// has to match the quote against a request on the live route.
pub(crate) fn parse_error(packet: &[u8]) -> Option<ProbeError<'_>> {
    let outer = IcmpPacket::read(packet, false)?;
    let (kind, code) = (outer.message[0], outer.message[1]);
    if outer.hop_limit == 0
        || outer.src == outer.dst
        || !unicast(outer.src)
        || !outer.checksum_valid()
        || !error_type(outer.src, kind, code)
    {
        return None;
    }
    let quote = IcmpPacket::read(outer.original_datagram()?, true)?;
    if quote.src != outer.dst
        || (quote.message.len() == quote.declared_len && !quote.checksum_valid())
    {
        return None;
    }
    Some(ProbeError {
        source: outer.src,
        #[cfg(any(feature = "outbound", test))]
        kind,
        #[cfg(any(feature = "outbound", test))]
        code,
        #[cfg(any(feature = "outbound", test))]
        mtu: match (outer.src, kind, code) {
            (IpAddr::V4(_), 3, 4) => u32::from(read_u16(outer.message, 6)?),
            (IpAddr::V6(_), 2, 0) => u32::from_be_bytes(outer.message[4..8].try_into().ok()?),
            _ => 0,
        },
        key: quote.request_key()?,
        quote_checksum: read_u16(quote.message, 2)?,
        requested_payload_len: quote.declared_len - ECHO_HEADER,
        quoted_payload: &quote.message[ECHO_HEADER..],
    })
}

/// Parses a complete Echo request with the same header constraints as an
/// error quote. The key names the expected return direction.
pub(crate) fn parse_request(packet: &[u8]) -> Option<(ReplyKey, u16, &[u8])> {
    let request = IcmpPacket::read(packet, true)?;
    if request.hop_limit == 0
        || request.src == request.dst
        || request.message.len() != request.declared_len
        || !request.checksum_valid()
    {
        return None;
    }
    Some((
        request.request_key()?,
        read_u16(request.message, 2)?,
        &request.message[ECHO_HEADER..],
    ))
}

fn error_type(src: IpAddr, kind: u8, code: u8) -> bool {
    matches!(
        (src, kind, code),
        (IpAddr::V4(_), 11, 0..=1)
            | (IpAddr::V4(_), 3, 0..=15)
            | (IpAddr::V6(_), 3, 0..=1)
            | (IpAddr::V6(_), 1, 0..=8)
            | (IpAddr::V6(_), 2, 0)
    )
}

fn unicast(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(addr) => (1..224).contains(&addr.octets()[0]) && !addr.is_loopback(),
        IpAddr::V6(addr) => {
            !addr.is_multicast()
                && !addr.is_unspecified()
                && !addr.is_loopback()
                && addr.to_ipv4_mapped().is_none()
        }
    }
}

fn read_u16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn datagram_len(packet: &[u8]) -> Option<usize> {
    match packet.first()? >> 4 {
        4 => Some(usize::from(read_u16(packet, 2)?)),
        6 => Some(IPV6_HEADER + usize::from(read_u16(packet, 4)?)),
        _ => None,
    }
}

fn verify_extensions(structure: &[u8]) -> Option<()> {
    if structure.len() < 8
        || !structure.starts_with(&[0x20, 0])
        || (read_u16(structure, 2)? != 0 && checksum(&[structure]) != 0)
    {
        return None;
    }
    let mut objects = &structure[4..];
    while !objects.is_empty() {
        let len = usize::from(read_u16(objects, 0)?);
        if len < 4 || len & 3 != 0 {
            return None;
        }
        objects = objects.get(len..)?;
    }
    Some(())
}

struct IcmpPacket<'a> {
    src: IpAddr,
    dst: IpAddr,
    message: &'a [u8],
    declared_len: usize,
    hop_limit: u8,
}

impl<'a> IcmpPacket<'a> {
    /// The quoted request is generated with a base IP header, and its
    /// trailing payload can be omitted by the reporting router.
    fn read(packet: &'a [u8], quote: bool) -> Option<Self> {
        let (src, dst, hop_limit, header_len) = match packet.first()? >> 4 {
            4 => {
                let header_len = usize::from(packet[0] & 0x0f) * 4;
                if header_len < IPV4_HEADER
                    || packet.get(9) != Some(&PROTO_ICMP)
                    || read_u16(packet, 6)? & 0xbfff != 0
                    || checksum(&[packet.get(..header_len)?]) != 0
                    || (quote && header_len != IPV4_HEADER)
                {
                    return None;
                }
                (
                    IpAddr::from(<[u8; 4]>::try_from(packet.get(12..16)?).ok()?),
                    IpAddr::from(<[u8; 4]>::try_from(packet.get(16..20)?).ok()?),
                    packet[8],
                    header_len,
                )
            }
            6 => {
                if quote && packet.get(6) != Some(&PROTO_ICMPV6) {
                    return None;
                }
                let header_len = icmpv6_offset(packet)?;
                (
                    IpAddr::from(<[u8; 16]>::try_from(packet.get(8..24)?).ok()?),
                    IpAddr::from(<[u8; 16]>::try_from(packet.get(24..40)?).ok()?),
                    packet[7],
                    header_len,
                )
            }
            _ => return None,
        };
        let total_len = datagram_len(packet)?;
        if total_len < header_len + ECHO_HEADER
            || packet.len() > total_len
            || (!quote && packet.len() != total_len)
        {
            return None;
        }
        let message = packet.get(header_len..)?;
        if message.len() < ECHO_HEADER {
            return None;
        }
        Some(Self {
            src,
            dst,
            message,
            declared_len: total_len - header_len,
            hop_limit,
        })
    }

    fn request_key(&self) -> Option<ReplyKey> {
        let request_type = if self.src.is_ipv4() { 8 } else { 128 };
        if self.message[0] != request_type
            || self.message[1] != 0
            || !unicast(self.src)
            || !unicast(self.dst)
        {
            return None;
        }
        Some(ReplyKey {
            from: self.dst,
            to: self.src,
            ident: read_u16(self.message, 4)?,
            seq: read_u16(self.message, 6)?,
        })
    }

    fn original_datagram(&self) -> Option<&'a [u8]> {
        // RFC 4884 §4 assigns different octets and units for the two
        // families. Packet Too Big uses the entire word for its MTU.
        let padded_len = match (self.src, self.message[0]) {
            (IpAddr::V4(_), 3 | 11) => usize::from(self.message[5]) * 4,
            (IpAddr::V6(_), 1 | 3) => usize::from(self.message[4]) * 8,
            _ => 0,
        };
        let body = &self.message[ECHO_HEADER..];
        if padded_len == 0 {
            return Some(body);
        }
        if padded_len < 128 {
            return None;
        }
        let quote = body.get(..padded_len)?;
        verify_extensions(body.get(padded_len..)?)?;
        // A short complete datagram can be followed by zero padding. For a
        // truncated datagram the length attribute alone bounds the quote.
        let quote_len = datagram_len(quote)?.min(padded_len);
        if quote[quote_len..].iter().any(|&byte| byte != 0) {
            return None;
        }
        Some(&quote[..quote_len])
    }

    fn checksum_valid(&self) -> bool {
        match (self.src, self.dst) {
            (IpAddr::V4(_), IpAddr::V4(_)) => checksum(&[self.message]) == 0,
            (IpAddr::V6(src), IpAddr::V6(dst)) => v6_checksum(&src, &dst, self.message) == 0,
            _ => false,
        }
    }
}

fn icmpv6_offset(packet: &[u8]) -> Option<usize> {
    let mut next = *packet.get(6)?;
    let mut offset = IPV6_HEADER;
    while next != PROTO_ICMPV6 {
        // Hop-by-Hop and Destination Options, plus exhausted Routing
        // headers. Every Fragment header, including atomic, is refused.
        match next {
            0 if offset == IPV6_HEADER => {}
            60 => {}
            43 if packet.get(offset + 3) == Some(&0) => {}
            _ => return None,
        }
        next = *packet.get(offset)?;
        offset += (usize::from(*packet.get(offset + 1)?) + 1) * 8;
    }
    Some(offset)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ping::tests::{error_for, error_for_with_mtu};

    const PAYLOAD: &[u8] = b"sample-echo";

    fn cases() -> [(IpAddr, IpAddr, IpAddr, u8, u8); 2] {
        [
            (
                "192.0.2.2".parse().unwrap(),
                "203.0.113.9".parse().unwrap(),
                "198.51.100.7".parse().unwrap(),
                11,
                3,
            ),
            (
                "2001:db8::2".parse().unwrap(),
                "2001:db8:1::9".parse().unwrap(),
                "2001:db8:2::7".parse().unwrap(),
                3,
                1,
            ),
        ]
    }

    fn fix_ipv4_header(packet: &mut [u8]) {
        packet[10..12].fill(0);
        let sum = checksum(&[&packet[..IPV4_HEADER]]);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
    }

    fn extension() -> [u8; 12] {
        // Version 2, with one eight-byte extension object.
        let mut data = [0x20, 0, 0, 0, 0, 8, 1, 1, 0, 0x10, 1, 64];
        let sum = checksum(&[&data]);
        data[2..4].copy_from_slice(&sum.to_be_bytes());
        data
    }

    fn multipart(
        body: &[u8],
        router: IpAddr,
        (kind, code, mtu): (u8, u8, u16),
        padded_len: usize,
    ) -> Vec<u8> {
        let word = if router.is_ipv4() {
            ((padded_len as u32 / 4) << 16) | u32::from(mtu)
        } else {
            (padded_len as u32 / 8) << 24
        };
        error_for_with_mtu(body, router, kind, code, word, body.len())
    }

    #[test]
    fn ignores_multipart_padding_and_extensions_after_a_complete_quote() {
        for (src, dst, router, exceeded, unreachable) in cases() {
            let request = echo_request(src, dst, 7, 42, PAYLOAD).unwrap();
            let (key, sum, _) = parse_request(&request).unwrap();
            let mut body = request;
            body.resize(128, 0);
            body.extend_from_slice(&extension());
            let unreachable_fields = if router.is_ipv4() {
                (unreachable, 4, 1400)
            } else {
                (unreachable, 1, 0)
            };
            for (kind, code, mtu) in [(exceeded, 0, 0), unreachable_fields] {
                let packet = multipart(&body, router, (kind, code, mtu), 128);
                let error = parse_error(&packet).unwrap();
                assert_eq!(error.key, key);
                assert_eq!(error.source, router);
                assert_eq!(
                    (error.kind, error.code, error.mtu),
                    (kind, code, u32::from(mtu))
                );
                assert!(error.matches(sum, PAYLOAD));
            }
        }
    }

    #[test]
    fn bounds_a_truncated_multipart_quote_by_its_length_field() {
        for (src, dst, router, exceeded, _) in cases() {
            let payload = [0xa5; 320];
            let request = echo_request(src, dst, 7, 42, &payload).unwrap();
            let (_, sum, _) = parse_request(&request).unwrap();
            let quote_len = 152;
            let mut body = request[..quote_len].to_vec();
            body.extend_from_slice(&extension());
            let packet = multipart(&body, router, (exceeded, 0, 0), quote_len);
            let error = parse_error(&packet).unwrap();
            assert_eq!(
                error.quoted_payload,
                &request[header_len(src) + ECHO_HEADER..quote_len]
            );
            assert!(error.matches(sum, &payload));
            assert!(!error.matches(sum ^ 1, &payload));
            let mut wrong = payload;
            wrong[1] ^= 1;
            assert!(!error.matches(sum, &wrong));
        }
    }

    #[test]
    fn rejects_malformed_multipart_boundaries_and_padding() {
        for (src, dst, router, exceeded, _) in cases() {
            let mut body = echo_request(src, dst, 7, 42, PAYLOAD).unwrap();
            let first_pad = body.len();
            body.resize(128, 0);
            let fields = (exceeded, 0, 0);
            // The nonzero length requires an extension, including an object.
            assert!(parse_error(&multipart(&body, router, fields, 128)).is_none());
            body.extend_from_slice(&extension());
            for wrong in [0, 120, 144, 248] {
                assert!(parse_error(&multipart(&body, router, fields, wrong)).is_none());
            }
            body[first_pad] = 1;
            assert!(parse_error(&multipart(&body, router, fields, 128)).is_none());
            body[first_pad] = 0;
            // The outer checksum is recomputed. The extension checksum fails.
            body[139] ^= 1;
            assert!(parse_error(&multipart(&body, router, fields, 128)).is_none());
        }
    }

    #[test]
    fn first_downstream_router_can_quote_the_forwarded_echo() {
        for (src, dst, router, exceeded, unreachable) in cases() {
            let header = header_len(src);
            let limit_at = if src.is_ipv4() { 8 } else { 7 };
            // At N = G + 1 the request carries 2 into the gateway. Host
            // forwarding decrements once and emits a packet with limit 1.
            let mut request = echo_request_with_hop_limit(src, dst, 7, 42, PAYLOAD, 2).unwrap();
            let ordinary = echo_request(src, dst, 7, 42, PAYLOAD).unwrap();
            assert_eq!(ordinary[limit_at], TTL);
            assert_eq!(request[limit_at], 2);
            if src.is_ipv4() {
                assert_eq!(checksum(&[&request[..header]]), 0);
            }
            request[limit_at] -= 1;
            if src.is_ipv4() {
                fix_ipv4_header(&mut request);
            }
            let request_checksum = read_u16(&request, header + 2).unwrap();
            let minimum = header + ECHO_HEADER;
            for quote_len in [minimum, minimum + 1, request.len()] {
                for (kind, code) in [(exceeded, 0), (unreachable, 1)] {
                    let packet = error_for(&request, router, kind, code, quote_len);
                    let error = parse_error(&packet).unwrap();
                    assert_eq!((error.source, error.kind, error.code), (router, kind, code));
                    assert_eq!(error.mtu, 0);
                    assert_eq!(
                        error.key,
                        ReplyKey {
                            from: dst,
                            to: src,
                            ident: 7,
                            seq: 42,
                        }
                    );
                    assert!(error.matches(request_checksum, PAYLOAD));
                    assert!(!error.matches(request_checksum ^ 1, PAYLOAD));
                    assert!(!error.matches(request_checksum, &PAYLOAD[1..]));
                }
            }
        }
    }

    #[test]
    fn preserves_both_wire_mtu_fields_in_downstream_errors() {
        for (src, dst, router, _, _) in cases() {
            let header = header_len(src);
            let request = echo_request_with_hop_limit(src, dst, 7, 42, PAYLOAD, 2).unwrap();
            let (kind, code, mtu) = if src.is_ipv4() {
                (3, 4, 1400)
            } else {
                // Distinguish the IPv6 32-bit field from the IPv4 MTU.
                (2, 0, 0x0101_1170)
            };
            let packet =
                error_for_with_mtu(&request, router, kind, code, mtu, header + ECHO_HEADER);
            let error = parse_error(&packet).unwrap();
            assert_eq!(
                (error.source, error.kind, error.code, error.mtu),
                (router, kind, code, mtu)
            );
            assert!(error.matches(read_u16(&request, header + 2).unwrap(), PAYLOAD));
        }
    }

    #[test]
    fn rejects_incomplete_invalid_and_unrelated_quoted_echoes() {
        for (src, dst, router, exceeded, _) in cases() {
            let header = header_len(src);
            let minimum = header + ECHO_HEADER;
            let mut request = echo_request_with_hop_limit(src, dst, 7, 42, PAYLOAD, 2).unwrap();
            assert!(echo_request_with_hop_limit(src, dst, 7, 42, PAYLOAD, 0).is_none());
            let request_checksum = read_u16(&request, header + 2).unwrap();
            let mut packet = error_for(&request, router, exceeded, 0, minimum);
            assert!(parse_error(&packet[..packet.len() - 1]).is_none());
            packet[header + 2] ^= 1;
            assert!(parse_error(&packet).is_none());
            for (code, quote) in [(0, minimum - 1), (2, minimum)] {
                let packet = error_for(&request, router, exceeded, code, quote);
                assert!(parse_error(&packet).is_none());
            }
            request[minimum] ^= 1;
            let full = error_for(&request, router, exceeded, 0, request.len());
            assert!(parse_error(&full).is_none());
            let partial = error_for(&request, router, exceeded, 0, minimum + 1);
            assert!(!parse_error(&partial)
                .unwrap()
                .matches(request_checksum, PAYLOAD));
        }
    }

    #[test]
    fn rejects_outer_or_quoted_fragments_and_self_reported_errors() {
        for (src, dst, router, exceeded, _) in cases() {
            let header = header_len(src);
            let mut request = echo_request(src, dst, 7, 42, PAYLOAD).unwrap();
            let minimum = header + ECHO_HEADER;
            let self_reported = error_for(&request, src, exceeded, 0, minimum);
            assert!(parse_error(&self_reported).is_none());
            let mut error = error_for(&request, router, exceeded, 0, minimum);
            if src.is_ipv4() {
                // Both have valid IPv4 checksums despite the fragment flags.
                request[6] = 0x20;
                error[6] = 0x20;
                fix_ipv4_header(&mut request);
                fix_ipv4_header(&mut error);
            } else {
                for packet in [&mut request, &mut error] {
                    // An atomic fragment still has a Fragment header.
                    packet[6] = 44;
                    drop(packet.splice(IPV6_HEADER..IPV6_HEADER, [58, 0, 0, 0, 0, 0, 0, 1]));
                    let len = (packet.len() - IPV6_HEADER) as u16;
                    packet[4..6].copy_from_slice(&len.to_be_bytes());
                }
            }
            assert!(parse_error(&error).is_none());
            let quoted = error_for(&request, router, exceeded, 0, request.len());
            assert!(parse_error(&quoted).is_none());
        }
    }
}
