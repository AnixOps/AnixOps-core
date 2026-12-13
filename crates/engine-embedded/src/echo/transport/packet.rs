//! Raw IP classification for mesh UDP and TCP path probes.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::icmp::checksum;

use super::super::is_unicast;

const TCP: u8 = 6;
const UDP: u8 = 17;
const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;

#[derive(Clone, Copy)]
pub(super) struct Request {
    pub(super) src: IpAddr,
    pub(super) dst: IpAddr,
    pub(super) hop_limit: u8,
    pub(super) packet_len: usize,
    /// Ports and initial sequence number, for an initial TCP SYN.
    pub(super) syn: Option<Syn>,
}

#[derive(Clone, Copy)]
pub(super) struct Syn {
    pub(super) src_port: u16,
    pub(super) dst_port: u16,
    pub(super) seq: u32,
}

pub(super) fn parse(packet: &[u8]) -> Option<Request> {
    let (mut request, protocol, offset) = match packet.first()? >> 4 {
        4 => ipv4(packet)?,
        6 => ipv6(packet)?,
        _ => return None,
    };
    let segment = packet.get(offset..request.packet_len)?;
    let eligible = match protocol {
        UDP if segment.len() >= 8 => {
            u16::from_be_bytes([segment[2], segment[3]]) >= 1024
                && usize::from(u16::from_be_bytes([segment[4], segment[5]])) == segment.len()
        }
        TCP if segment.len() >= 20 => {
            let header = usize::from(segment[12] >> 4) * 4;
            const SYN: u8 = 0x02;
            const FIN_RST_ACK: u8 = 0x15;
            (20..=segment.len()).contains(&header) && segment[13] & (SYN | FIN_RST_ACK) == SYN
        }
        _ => false,
    };
    if protocol == TCP && eligible {
        request.syn = Some(Syn {
            src_port: u16::from_be_bytes([segment[0], segment[1]]),
            dst_port: u16::from_be_bytes([segment[2], segment[3]]),
            seq: u32::from_be_bytes([segment[4], segment[5], segment[6], segment[7]]),
        });
    }
    (eligible && is_unicast(request.dst)).then_some(request)
}

fn ipv4(packet: &[u8]) -> Option<(Request, u8, usize)> {
    let base = packet.get(..IPV4_HEADER)?;
    let offset = usize::from(base[0] & 15) * 4;
    let packet_len = usize::from(u16::from_be_bytes([base[2], base[3]]));
    if offset < IPV4_HEADER
        || offset > packet_len
        || packet_len > packet.len()
        || u16::from_be_bytes([base[6], base[7]]) & 0x3fff != 0
        || !matches!(base[9], TCP | UDP)
        || checksum(&[&packet[..offset]]) != 0
    {
        return None;
    }
    Some((
        Request {
            src: Ipv4Addr::from(<[u8; 4]>::try_from(&base[12..16]).ok()?).into(),
            dst: Ipv4Addr::from(<[u8; 4]>::try_from(&base[16..20]).ok()?).into(),
            hop_limit: base[8],
            packet_len,
            syn: None,
        },
        base[9],
        offset,
    ))
}

fn ipv6(packet: &[u8]) -> Option<(Request, u8, usize)> {
    let base = packet.get(..IPV6_HEADER)?;
    let packet_len = IPV6_HEADER + usize::from(u16::from_be_bytes([base[4], base[5]]));
    let packet = packet.get(..packet_len)?;
    let mut next = base[6];
    let mut offset = IPV6_HEADER;
    loop {
        match next {
            TCP | UDP => break,
            0 | 60 => {}
            43 if packet.get(offset + 3) == Some(&0) => {}
            // Fragment headers, including atomic fragments, use ordinary ingress.
            _ => return None,
        }
        next = *packet.get(offset)?;
        offset += (usize::from(*packet.get(offset + 1)?) + 1) * 8;
    }
    Some((
        Request {
            src: Ipv6Addr::from(<[u8; 16]>::try_from(&base[8..24]).ok()?).into(),
            dst: Ipv6Addr::from(<[u8; 16]>::try_from(&base[24..40]).ok()?).into(),
            hop_limit: base[7],
            packet_len,
            syn: None,
        },
        next,
        offset,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::icmp::{ipv4_header, ipv6_header};

    const SRC4: [u8; 4] = [192, 0, 2, 10];
    const DST4: [u8; 4] = [192, 0, 2, 20];
    const SRC6: u128 = 0x2001_0db8_0000_0000_0000_0000_0000_0010;
    const DST6: u128 = 0x2001_0db8_0000_0000_0000_0000_0000_0020;
    const UDP_SEGMENT: [u8; 8] = [0xc7, 0x3a, 4, 0, 0, 8, 0, 0];

    fn packet(v6: bool, protocol: u8, segment: &[u8]) -> Vec<u8> {
        let len = segment.len() as u16;
        let mut packet = if v6 {
            ipv6_header(SRC6.to_be_bytes(), DST6.to_be_bytes(), protocol, len)
        } else {
            ipv4_header(SRC4, DST4, protocol, IPV4_HEADER as u16 + len)
        };
        packet.extend_from_slice(segment);
        packet
    }

    #[test]
    fn udp_checks_port_and_datagram_length() {
        for v6 in [false, true] {
            let mut frame = packet(v6, UDP, &UDP_SEGMENT);
            let offset = frame.len() - UDP_SEGMENT.len();
            let packet_len = frame.len();
            frame.push(0); // Padding beyond the IP packet is never quoted.
            let request = parse(&frame).unwrap();
            assert_eq!(request.packet_len, packet_len);
            assert_eq!(request.hop_limit, 64);
            assert_eq!(request.dst.is_ipv6(), v6);
            frame[offset + 2..offset + 4].copy_from_slice(&1023u16.to_be_bytes());
            assert!(parse(&frame).is_none());
            frame[offset + 2..offset + 4].copy_from_slice(&u16::MAX.to_be_bytes());
            assert!(parse(&frame).is_some());
            frame[offset + 5] += 1;
            assert!(parse(&frame).is_none());
            assert!(parse(&frame[..packet_len - 1]).is_none());
        }
    }

    #[test]
    fn tcp_accepts_initial_syn_only_with_a_complete_header() {
        for v6 in [false, true] {
            let mut segment = [0; 24];
            segment[12] = 6 << 4;
            segment[13] = 0xc2; // SYN with ECN flags.
            assert!(parse(&packet(v6, TCP, &segment)).is_some());
            assert!(parse(&packet(v6, TCP, &segment[..20])).is_none());
            for flags in [0, 0x03, 0x06, 0x12] {
                segment[13] = flags;
                assert!(parse(&packet(v6, TCP, &segment)).is_none());
            }
        }
    }

    #[test]
    fn ipv4_options_are_retained_and_fragments_bypass_classification() {
        let mut payload = vec![1, 1, 0, 0];
        payload.extend_from_slice(&UDP_SEGMENT);
        let mut frame = packet(false, UDP, &payload);
        frame[0] = 0x46;
        for fragment in [0x4000u16, 0x2000, 1, 0x2001] {
            frame[6..8].copy_from_slice(&fragment.to_be_bytes());
            frame[10..12].fill(0);
            let sum = checksum(&[&frame[..24]]);
            frame[10..12].copy_from_slice(&sum.to_be_bytes());
            assert_eq!(parse(&frame).is_some(), fragment == 0x4000);
        }
    }

    #[test]
    fn ipv6_walks_options_and_bypasses_every_fragment() {
        let mut payload = [UDP, 0, 0, 0, 0, 0, 0, 0].to_vec();
        payload.extend_from_slice(&UDP_SEGMENT);
        assert!(parse(&packet(true, 60, &payload)).is_some());
        let mut after_options = vec![44, 0, 0, 0, 0, 0, 0, 0];
        for fragment in [0u16, 1, 8, 9] {
            payload[2..4].copy_from_slice(&fragment.to_be_bytes());
            assert!(parse(&packet(true, 44, &payload)).is_none());
            after_options.truncate(8);
            after_options.extend_from_slice(&payload);
            assert!(parse(&packet(true, 60, &after_options)).is_none());
        }
        payload[1] = 1;
        assert!(parse(&packet(true, 60, &payload)).is_none());
    }
}
