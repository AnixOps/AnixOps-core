//! ICMP "port unreachable" for UDP datagrams the tunnel cannot carry.
//!
//! An outbound without UDP (ANX-A, Trojan, plain HTTP proxies, …) used to
//! drop QUIC silently, so a browser or the YouTube app waited for its QUIC
//! handshake to time out before falling back to TCP, which delays page loads
//! and video start. A port unreachable for the dropped datagram makes the
//! app's connected UDP socket fail at once (`ECONNREFUSED`), and QUIC
//! clients then go straight to TCP.

use std::net::{IpAddr, SocketAddr};

use engine_outbound::PortUnreachable;

const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const ERROR_HEADER: usize = 8;
const UDP_HEADER: usize = 8;
const TTL: u8 = 64;

pub(crate) fn error_quote_len(address: IpAddr) -> usize {
    match address {
        IpAddr::V4(_) => 576 - IPV4_HEADER - ERROR_HEADER,
        IpAddr::V6(_) => 1280 - IPV6_HEADER - ERROR_HEADER,
    }
}

/// Reports unreachability or hop exhaustion to `app`, quoting its original IP packet.
pub(crate) fn echo_error(
    app: IpAddr,
    source: IpAddr,
    kind: u8,
    code: u8,
    mtu: u32,
    original: &[u8],
) -> Option<Vec<u8>> {
    let quote = &original[..original.len().min(error_quote_len(app))];
    let length = (ERROR_HEADER + quote.len()) as u16;
    let mut packet = match (app, source) {
        (IpAddr::V4(dst), IpAddr::V4(src)) if matches!(kind, 3 | 11) => {
            ipv4_header(src.octets(), dst.octets(), 1, IPV4_HEADER as u16 + length)
        }
        (IpAddr::V6(dst), IpAddr::V6(src)) if matches!(kind, 1 | 3) || (kind, code) == (2, 0) => {
            ipv6_header(src.octets(), dst.octets(), 58, length)
        }
        _ => return None,
    };
    let start = packet.len();
    let mtu = match (app, kind, code) {
        (IpAddr::V4(_), 3, 4) => u32::from(u16::try_from(mtu).ok()?),
        (IpAddr::V6(_), 2, 0) => mtu,
        _ => 0,
    };
    packet.extend_from_slice(&[kind, code, 0, 0]);
    packet.extend_from_slice(&mtu.to_be_bytes());
    packet.extend_from_slice(quote);
    let sum = if app.is_ipv6() {
        let length = u32::from(length).to_be_bytes();
        checksum(&[&packet[8..40], &length, &[0, 0, 0, 58], &packet[start..]])
    } else {
        checksum(&[&packet[start..]])
    };
    packet[start + 2..start + 4].copy_from_slice(&sum.to_be_bytes());
    Some(packet)
}

/// The IP packet that tells `app` its datagram of `payload_len` bytes to
/// `destination` was refused, as if sent by `destination`; `None` when the
/// two addresses are of different families.
pub fn port_unreachable(
    app: SocketAddr,
    destination: SocketAddr,
    payload_len: usize,
) -> Option<Vec<u8>> {
    let udp_len = u16::try_from(UDP_HEADER + payload_len).unwrap_or(u16::MAX);
    match (app.ip(), destination.ip()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            // The quoted datagram: its IPv4 header and UDP header.
            let mut quoted = ipv4_header(
                src.octets(),
                dst.octets(),
                17,
                udp_len.saturating_add(IPV4_HEADER as u16),
            );
            quoted.extend_from_slice(&udp_header(app.port(), destination.port(), udp_len));
            let mut icmp = vec![3, 3, 0, 0, 0, 0, 0, 0];
            icmp.extend_from_slice(&quoted);
            let sum = checksum(&[&icmp]);
            icmp[2..4].copy_from_slice(&sum.to_be_bytes());
            let mut packet = ipv4_header(
                dst.octets(),
                src.octets(),
                1,
                (IPV4_HEADER + icmp.len()) as u16,
            );
            packet.extend_from_slice(&icmp);
            Some(packet)
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let mut quoted = ipv6_header(src.octets(), dst.octets(), 17, udp_len);
            quoted.extend_from_slice(&udp_header(app.port(), destination.port(), udp_len));
            let mut icmp = vec![1, 4, 0, 0, 0, 0, 0, 0];
            icmp.extend_from_slice(&quoted);
            let length = (icmp.len() as u32).to_be_bytes();
            let pseudo_tail = [0, 0, 0, 58];
            let sum = checksum(&[&dst.octets(), &src.octets(), &length, &pseudo_tail, &icmp]);
            icmp[2..4].copy_from_slice(&sum.to_be_bytes());
            let mut packet = ipv6_header(dst.octets(), src.octets(), 58, icmp.len() as u16);
            packet.extend_from_slice(&icmp);
            Some(packet)
        }
        _ => None,
    }
}

/// Whether `address` is a unicast address of this computer: the only kind
/// of source an error made here may be sent to.
pub(crate) fn is_local_source(address: IpAddr) -> bool {
    // Documentation addresses stand for the app in tests.
    #[cfg(test)]
    {
        if address == IpAddr::from([192, 0, 2, 10])
            || address == IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10])
        {
            return true;
        }
    }
    crate::echo::is_unicast(address) && crate::lan_guard::is_own_address(address)
}

/// The ICMP port unreachable (IPv4 3/3, IPv6 1/4) a mesh destination sent
/// for a datagram of `app`, as the destination would send it to `app`.
/// The quoted datagram is rebuilt from the flow (addresses, ports, length)
/// and the payload bytes the destination quoted. `None` when `app` is not a
/// unicast address of this computer or the addresses differ in family.
pub(crate) fn udp_refusal(
    app: SocketAddr,
    destination: SocketAddr,
    refused: &PortUnreachable,
) -> Option<Vec<u8>> {
    if !is_local_source(app.ip()) || !crate::echo::is_unicast(destination.ip()) {
        return None;
    }
    let udp_len = u16::try_from(UDP_HEADER + refused.payload_len).ok()?;
    let quoted = &refused.quoted_payload[..refused.quoted_payload.len().min(refused.payload_len)];
    let length = udp_len.to_be_bytes();
    // The addresses of the pseudo-header, then what follows them.
    let (mut original, addresses, tail, kind, code) = match (app.ip(), destination.ip()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => (
            ipv4_header(src.octets(), dst.octets(), 17, udp_len.checked_add(20)?),
            [src.octets().to_vec(), dst.octets().to_vec()].concat(),
            [0, 17, length[0], length[1]].to_vec(),
            3,
            3,
        ),
        (IpAddr::V6(src), IpAddr::V6(dst)) => (
            ipv6_header(src.octets(), dst.octets(), 17, udp_len),
            [src.octets().to_vec(), dst.octets().to_vec()].concat(),
            [0, 0, length[0], length[1], 0, 0, 0, 17].to_vec(),
            1,
            4,
        ),
        _ => return None,
    };
    let mut header = udp_header(app.port(), destination.port(), udp_len);
    // A quote that lacks part of the payload cannot be summed.
    if quoted.len() == refused.payload_len {
        let sum = checksum(&[&addresses, &tail, &header, quoted]);
        header[6..8].copy_from_slice(&(if sum == 0 { 0xffff } else { sum }).to_be_bytes());
    }
    original.extend_from_slice(&header);
    original.extend_from_slice(quoted);
    echo_error(app.ip(), destination.ip(), kind, code, 0, &original)
}

pub(crate) fn ipv4_header(src: [u8; 4], dst: [u8; 4], protocol: u8, total_len: u16) -> Vec<u8> {
    let mut header = vec![0x45, 0];
    header.extend_from_slice(&total_len.to_be_bytes());
    header.extend_from_slice(&[0, 0, 0x40, 0, TTL, protocol, 0, 0]);
    header.extend_from_slice(&src);
    header.extend_from_slice(&dst);
    let sum = checksum(&[&header]);
    header[10..12].copy_from_slice(&sum.to_be_bytes());
    header
}

pub(crate) fn ipv6_header(src: [u8; 16], dst: [u8; 16], next: u8, payload_len: u16) -> Vec<u8> {
    let mut header = vec![0x60, 0, 0, 0];
    header.extend_from_slice(&payload_len.to_be_bytes());
    header.extend_from_slice(&[next, TTL]);
    header.extend_from_slice(&src);
    header.extend_from_slice(&dst);
    header
}

/// A UDP header without checksum (the quoted copy only has to name the flow).
fn udp_header(src_port: u16, dst_port: u16, len: u16) -> [u8; 8] {
    let [a, b] = src_port.to_be_bytes();
    let [c, d] = dst_port.to_be_bytes();
    let [e, f] = len.to_be_bytes();
    [a, b, c, d, e, f, 0, 0]
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_port_unreachable_quotes_the_datagram() {
        let app: SocketAddr = "10.0.0.2:51000".parse().unwrap();
        let dst: SocketAddr = "142.250.1.1:443".parse().unwrap();
        let packet = port_unreachable(app, dst, 1200).unwrap();
        assert_eq!(packet.len(), 20 + 8 + 20 + 8);
        assert_eq!(&packet[12..16], &[142, 250, 1, 1], "from the destination");
        assert_eq!(&packet[16..20], &[10, 0, 0, 2], "to the app");
        assert_eq!(packet[9], 1, "ICMP");
        assert_eq!(checksum(&[&packet[..20]]), 0, "IP header checksum");
        let icmp = &packet[20..];
        assert_eq!(&icmp[..2], &[3, 3], "port unreachable");
        assert_eq!(checksum(&[icmp]), 0, "ICMP checksum");
        let quoted = &icmp[8..];
        assert_eq!(&quoted[12..16], &[10, 0, 0, 2]);
        assert_eq!(&quoted[16..20], &[142, 250, 1, 1]);
        assert_eq!(&quoted[20..22], &51000u16.to_be_bytes());
        assert_eq!(&quoted[22..24], &443u16.to_be_bytes());
        assert_eq!(&quoted[24..26], &1208u16.to_be_bytes());
    }

    #[test]
    fn ipv6_port_unreachable_has_a_valid_checksum() {
        let app: SocketAddr = "[fd00::2]:51000".parse().unwrap();
        let dst: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let packet = port_unreachable(app, dst, 1200).unwrap();
        assert_eq!(packet.len(), 40 + 8 + 40 + 8);
        assert_eq!(packet[6], 58, "ICMPv6");
        let icmp = &packet[40..];
        assert_eq!(&icmp[..2], &[1, 4], "port unreachable");
        let length = (icmp.len() as u32).to_be_bytes();
        assert_eq!(
            checksum(&[
                &packet[8..24],
                &packet[24..40],
                &length,
                &[0, 0, 0, 58],
                icmp
            ]),
            0
        );
        assert_eq!(&icmp[8 + 40 + 2..8 + 40 + 4], &443u16.to_be_bytes());
        assert!(port_unreachable(app, "1.1.1.1:443".parse().unwrap(), 10).is_none());
    }

    fn refused(payload_len: usize, quoted: usize) -> PortUnreachable {
        PortUnreachable {
            payload_len,
            quoted_payload: (0..quoted).map(|byte| byte as u8).collect(),
        }
    }

    #[test]
    fn a_refusal_quotes_the_datagram_within_the_error_limits() {
        // The documentation address that stands for a local app in tests.
        let app: SocketAddr = "192.0.2.10:40000".parse().unwrap();
        let destination: SocketAddr = "192.0.2.9:5300".parse().unwrap();
        // A whole small datagram is quoted, its UDP checksum filled in.
        let packet = udp_refusal(app, destination, &refused(4, 4)).unwrap();
        assert_eq!(packet.len(), 20 + 8 + 20 + 8 + 4);
        assert_eq!(checksum(&[&packet[..20]]), 0);
        assert_eq!(checksum(&[&packet[20..]]), 0);
        assert_eq!(&packet[20..22], &[3, 3]);
        let quote = &packet[28..];
        assert_eq!(checksum(&[&quote[..20]]), 0);
        assert_eq!(&quote[20..22], &40000u16.to_be_bytes());
        let pseudo = [192, 0, 2, 10, 192, 0, 2, 9, 0, 17, 0, 12];
        assert_eq!(checksum(&[&pseudo, &quote[20..]]), 0);
        // A large datagram is cut to what an IPv4 error can carry.
        let packet = udp_refusal(app, destination, &refused(1200, 1200)).unwrap();
        assert_eq!(packet.len(), 576);
        assert_eq!(&packet[28 + 2..28 + 4], &(20u16 + 8 + 1200).to_be_bytes());
        // A short quote gives no checksum to a datagram it does not cover.
        let packet = udp_refusal(app, destination, &refused(100, 3)).unwrap();
        assert_eq!(packet.len(), 20 + 8 + 20 + 8 + 3);
        assert_eq!(&packet[28 + 26..28 + 28], &[0, 0]);

        let app6: SocketAddr = "[2001:db8::10]:40000".parse().unwrap();
        let destination6: SocketAddr = "[2001:db8::9]:5300".parse().unwrap();
        let packet = udp_refusal(app6, destination6, &refused(2000, 2000)).unwrap();
        assert_eq!(packet.len(), 1280);
        assert_eq!(&packet[40..42], &[1, 4]);
    }

    #[test]
    fn a_refusal_is_only_made_for_a_local_unicast_app_of_the_same_family() {
        let destination: SocketAddr = "192.0.2.9:5300".parse().unwrap();
        let refused = refused(4, 4);
        let foreign: SocketAddr = "192.0.2.99:40000".parse().unwrap();
        assert!(udp_refusal(foreign, destination, &refused).is_none());
        let multicast: SocketAddr = "224.0.0.1:40000".parse().unwrap();
        assert!(udp_refusal(multicast, destination, &refused).is_none());
        let app: SocketAddr = "192.0.2.10:40000".parse().unwrap();
        assert!(udp_refusal(app, "[2001:db8::9]:5300".parse().unwrap(), &refused).is_none());
        let broadcast: SocketAddr = "255.255.255.255:5300".parse().unwrap();
        assert!(udp_refusal(app, broadcast, &refused).is_none());
    }
}
