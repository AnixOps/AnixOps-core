//! 回程 ICMP 错误的引用还原，见协议 §17.2.9「地址转换与回程」。
//!
//! 只接受引用 W 发往远端的原方向包（TCP、UDP 或 Echo Request）的错误：
//! IPv4 的目的不可达、超时、参数错误，IPv6 的 1–4 类。还原外层目的、引用的源地址
//! 与端口或标识符，修正引用的 IPv4 首部、可由引用字节计算的传输层校验和，并重算
//! 外层校验和；报错路由器的地址与通告的 MTU 不动。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::packet::{adjust, be16, header_checksum, octets, Proto};

const ICMP_V4: u8 = 1;
const ICMP_V6: u8 = 58;
/// 引用至少含传输层前 8 字节，足以取得端口或 Echo 标识符。
const MIN_QUOTE_L4: usize = 8;

/// 一份 ICMP 错误引用的原方向元组及各字段的位置。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Quoted {
    pub proto: Proto,
    /// 引用包的源，即 W 的转换地址；也必须是外层的目的。
    pub local: IpAddr,
    pub port: u16,
    pub remote: IpAddr,
    /// Echo 恒为 0。
    pub remote_port: u16,
    icmp: usize,
    inner: usize,
    l4: usize,
}

fn v4(bytes: &[u8], at: usize) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(
        bytes[at],
        bytes[at + 1],
        bytes[at + 2],
        bytes[at + 3],
    ))
}

fn v6(bytes: &[u8], at: usize) -> IpAddr {
    let mut octets = [0; 16];
    octets.copy_from_slice(&bytes[at..at + 16]);
    IpAddr::V6(Ipv6Addr::from(octets))
}

/// 解出 ICMP 错误及其引用。不是错误、外层或引用无法安全解析、引用不是
/// 以外层目的为源的首片原方向包时返回 `None`。
pub fn parse(packet: &[u8]) -> Option<Quoted> {
    let ipv6 = match packet.first()? >> 4 {
        4 => false,
        6 => true,
        _ => return None,
    };
    let (icmp, outer_dst) = if ipv6 {
        if packet.len() < 48 || 40 + usize::from(be16(packet, 4)) != packet.len() {
            return None;
        }
        if packet[6] != ICMP_V6 {
            return None;
        }
        (40, v6(packet, 24))
    } else {
        let header = usize::from(packet[0] & 15) * 4;
        if header < 20 || packet.len() < header + 8 {
            return None;
        }
        if usize::from(be16(packet, 2)) != packet.len() || be16(packet, 6) & 0x3fff != 0 {
            return None;
        }
        if packet[9] != ICMP_V4 {
            return None;
        }
        (header, v4(packet, 16))
    };
    let error = if ipv6 {
        (1..=4).contains(&packet[icmp])
    } else {
        matches!(packet[icmp], 3 | 11 | 12)
    };
    if !error {
        return None;
    }
    let inner = icmp + 8;
    let quote = &packet[inner..];
    let (src, dst, protocol, l4) = if ipv6 {
        if quote.len() < 40 + MIN_QUOTE_L4 || quote[0] >> 4 != 6 {
            return None;
        }
        (v6(quote, 8), v6(quote, 24), quote[6], 40)
    } else {
        if quote.len() < 20 || quote[0] >> 4 != 4 {
            return None;
        }
        let header = usize::from(quote[0] & 15) * 4;
        // 引用须含完整首部和传输层前 8 字节，且是首片。
        if header < 20 || quote.len() < header + MIN_QUOTE_L4 || be16(quote, 6) & 0x1fff != 0 {
            return None;
        }
        (v4(quote, 12), v4(quote, 16), quote[9], header)
    };
    if src != outer_dst {
        return None;
    }
    let body = &quote[l4..];
    let (proto, port, remote_port) = match (protocol, ipv6) {
        (6, _) => (Proto::Tcp, be16(body, 0), be16(body, 2)),
        (17, _) => (Proto::Udp, be16(body, 0), be16(body, 2)),
        (ICMP_V4, false) if body[0] == 8 => (Proto::Echo, be16(body, 4), 0),
        (ICMP_V6, true) if body[0] == 128 => (Proto::Echo, be16(body, 4), 0),
        _ => return None,
    };
    if proto != Proto::Echo && (port == 0 || remote_port == 0) {
        return None;
    }
    Some(Quoted {
        proto,
        local: src,
        port,
        remote: dst,
        remote_port,
        icmp,
        inner,
        l4: inner + l4,
    })
}

fn checksum(packet: &[u8], icmp: usize, ipv6: bool) -> u16 {
    let mut acc: u32 = 0;
    let mut add = |bytes: &[u8]| {
        for pair in bytes.chunks(2) {
            acc += u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
        }
    };
    if ipv6 {
        let length = (packet.len() - icmp) as u32;
        add(&packet[8..40]);
        add(&length.to_be_bytes());
        add(&[0, 0, 0, ICMP_V6]);
    }
    add(&packet[icmp..]);
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

/// 把引用的源还原为 `original`（发起方的原地址与端口或标识符），外层目的同步改回。
/// 地址族不符时返回 `false` 且不改动包。
pub fn restore(packet: &mut [u8], quoted: &Quoted, original: (IpAddr, u16)) -> bool {
    let ipv6 = quoted.local.is_ipv6();
    if original.0.is_ipv6() != ipv6 {
        return false;
    }
    let (address, port) = original;
    let new = octets(address);
    let inner_address = quoted.inner + if ipv6 { 8 } else { 12 };
    // 引用的传输层：校验和与端口的位置，Echo 在 IPv4 没有伪首部。
    let (check_at, port_at, pseudo) = match quoted.proto {
        Proto::Tcp => (quoted.l4 + 16, quoted.l4, true),
        Proto::Udp => (quoted.l4 + 6, quoted.l4, true),
        Proto::Echo => (quoted.l4 + 2, quoted.l4 + 4, ipv6),
    };
    // 引用在包尾截断，校验和字段不在其中时无法修正，保持原样。
    if check_at + 2 <= packet.len() {
        let mut sum = be16(packet, check_at);
        // IPv4 UDP 的零校验和表示未计算。
        if !(quoted.proto == Proto::Udp && !ipv6 && sum == 0) {
            if pseudo {
                sum = adjust(sum, &packet[inner_address..inner_address + new.len()], &new);
            }
            sum = adjust(sum, &packet[port_at..port_at + 2], &port.to_be_bytes());
            if sum == 0 && quoted.proto == Proto::Udp {
                sum = 0xffff;
            }
            packet[check_at..check_at + 2].copy_from_slice(&sum.to_be_bytes());
        }
    }
    packet[port_at..port_at + 2].copy_from_slice(&port.to_be_bytes());
    packet[inner_address..inner_address + new.len()].copy_from_slice(&new);
    if ipv6 {
        packet[24..40].copy_from_slice(&new);
    } else {
        let header = usize::from(packet[quoted.inner] & 15) * 4;
        let inner_sum = header_checksum(&packet[quoted.inner..quoted.inner + header]);
        packet[quoted.inner + 10..quoted.inner + 12].copy_from_slice(&inner_sum.to_be_bytes());
        packet[16..20].copy_from_slice(&new);
        let outer = usize::from(packet[0] & 15) * 4;
        let outer_sum = header_checksum(&packet[..outer]);
        packet[10..12].copy_from_slice(&outer_sum.to_be_bytes());
    }
    packet[quoted.icmp + 2..quoted.icmp + 4].fill(0);
    let sum = checksum(packet, quoted.icmp, ipv6);
    packet[quoted.icmp + 2..quoted.icmp + 4].copy_from_slice(&sum.to_be_bytes());
    true
}
