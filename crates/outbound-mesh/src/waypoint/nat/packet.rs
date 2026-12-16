//! 地址转换用的 IP 包解析与改写，见协议 §17.2.9「地址转换与回程」。
//!
//! 只处理无分片的 TCP、UDP 和 ICMP Echo。IPv6 不允许任何扩展首部。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_ACK: u8 = 0x10;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Proto {
    Tcp,
    Udp,
    Echo,
}

/// 一个报文的五元组。Echo 的标识符放在 `src_port`，`dst_port` 恒为 0。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Flow {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: Proto,
    pub src_port: u16,
    pub dst_port: u16,
}

/// 报文无法转换的原因，调用方只按原因聚合计数。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unsupported {
    Malformed,
    Fragment,
    /// 其他协议、IPv6 扩展首部、ICMP 错误及其他 ICMP 类型。
    Protocol,
}

pub struct Parsed {
    pub flow: Flow,
    pub tcp_flags: u8,
    /// Echo Reply（而不是 Request）。
    pub echo_reply: bool,
    l4: usize,
}

const UDP_PROTO: u8 = 17;
const TCP_PROTO: u8 = 6;
const ICMP_V4: u8 = 1;
const ICMP_V6: u8 = 58;

pub(super) fn be16(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}

pub fn parse(packet: &[u8]) -> Result<Parsed, Unsupported> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => parse_v4(packet),
        Some(6) => parse_v6(packet),
        _ => Err(Unsupported::Malformed),
    }
}

fn parse_v4(packet: &[u8]) -> Result<Parsed, Unsupported> {
    if packet.len() < 20 {
        return Err(Unsupported::Malformed);
    }
    let header = usize::from(packet[0] & 15) * 4;
    if header < 20 || packet.len() < header || usize::from(be16(packet, 2)) != packet.len() {
        return Err(Unsupported::Malformed);
    }
    // 更多分片标志或分片偏移非零，包括首片。
    if be16(packet, 6) & 0x3fff != 0 {
        return Err(Unsupported::Fragment);
    }
    let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]).into();
    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]).into();
    transport(packet, header, packet[9], src, dst)
}

fn parse_v6(packet: &[u8]) -> Result<Parsed, Unsupported> {
    if packet.len() < 40 || 40 + usize::from(be16(packet, 4)) != packet.len() {
        return Err(Unsupported::Malformed);
    }
    if packet[6] == 44 {
        return Err(Unsupported::Fragment);
    }
    let address = |at: usize| {
        let mut octets = [0; 16];
        octets.copy_from_slice(&packet[at..at + 16]);
        IpAddr::from(Ipv6Addr::from(octets))
    };
    transport(packet, 40, packet[6], address(8), address(24))
}

fn transport(
    packet: &[u8],
    l4: usize,
    protocol: u8,
    src: IpAddr,
    dst: IpAddr,
) -> Result<Parsed, Unsupported> {
    let body = &packet[l4..];
    let v6 = src.is_ipv6();
    let (proto, min, tcp_flags) = match protocol {
        TCP_PROTO => (Proto::Tcp, 20, 0),
        UDP_PROTO => (Proto::Udp, 8, 0),
        ICMP_V4 if !v6 => (Proto::Echo, 8, 0),
        ICMP_V6 if v6 => (Proto::Echo, 8, 0),
        _ => return Err(Unsupported::Protocol),
    };
    if body.len() < min {
        return Err(Unsupported::Malformed);
    }
    let mut parsed = Parsed {
        flow: Flow {
            src,
            dst,
            proto,
            src_port: be16(body, 0),
            dst_port: be16(body, 2),
        },
        tcp_flags,
        echo_reply: false,
        l4,
    };
    match proto {
        Proto::Tcp => {
            let offset = usize::from(body[12] >> 4) * 4;
            if offset < 20 || offset > body.len() {
                return Err(Unsupported::Malformed);
            }
            parsed.tcp_flags = body[13];
        }
        Proto::Udp => {
            // 长度须与 IP 载荷一致；IPv6 不允许零校验和。
            if usize::from(be16(body, 4)) != body.len() || (v6 && be16(body, 6) == 0) {
                return Err(Unsupported::Malformed);
            }
        }
        Proto::Echo => {
            let (request, reply) = if v6 { (128, 129) } else { (8, 0) };
            if body[1] != 0 || (body[0] != request && body[0] != reply) {
                return Err(Unsupported::Protocol);
            }
            parsed.echo_reply = body[0] == reply;
            parsed.flow.src_port = be16(body, 4);
            parsed.flow.dst_port = 0;
        }
    }
    if matches!(proto, Proto::Tcp | Proto::Udp)
        && (parsed.flow.src_port == 0 || parsed.flow.dst_port == 0)
    {
        return Err(Unsupported::Malformed);
    }
    Ok(parsed)
}

/// Echo 的序号与载荷（ICMP 头之后的全部字节）。
pub fn echo_fields<'a>(packet: &'a [u8], parsed: &Parsed) -> Option<(u16, &'a [u8])> {
    if parsed.flow.proto != Proto::Echo {
        return None;
    }
    let body = packet.get(parsed.l4..)?;
    Some((be16(body, 6), body.get(8..)?))
}

/// RFC 1624 的增量校验和更新，`old` 与 `new` 等长且为偶数字节。
pub(super) fn adjust(sum: u16, old: &[u8], new: &[u8]) -> u16 {
    let mut acc = u32::from(!sum);
    for (old, new) in old.as_chunks::<2>().0.iter().zip(new.as_chunks::<2>().0) {
        acc += u32::from(!u16::from_be_bytes(*old));
        acc += u32::from(u16::from_be_bytes(*new));
    }
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

pub(super) fn header_checksum(header: &[u8]) -> u16 {
    let mut acc: u32 = 0;
    for (index, pair) in header.as_chunks::<2>().0.iter().enumerate() {
        if index != 5 {
            acc += u32::from(u16::from_be_bytes(*pair));
        }
    }
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

pub(super) fn octets(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets().to_vec(),
    }
}

/// 改写源和/或目的地址与端口（Echo 为标识符），并修正全部校验和。
/// 新地址须与包同族，否则返回 `false` 且不修改包。
pub fn rewrite(
    packet: &mut [u8],
    parsed: &Parsed,
    src: Option<(IpAddr, u16)>,
    dst: Option<(IpAddr, u16)>,
) -> bool {
    let v6 = parsed.flow.src.is_ipv6();
    let same_family = |value: Option<(IpAddr, u16)>| value.is_none_or(|(a, _)| a.is_ipv6() == v6);
    if !same_family(src) || !same_family(dst) {
        return false;
    }
    let l4 = parsed.l4;
    let (checksum_at, port_at) = match parsed.flow.proto {
        Proto::Tcp => (l4 + 16, [l4, l4 + 2]),
        Proto::Udp => (l4 + 6, [l4, l4 + 2]),
        Proto::Echo => (l4 + 2, [l4 + 4, l4 + 4]),
    };
    let mut sum = be16(packet, checksum_at);
    // IPv4 UDP 的零校验和表示未计算，保持不变。
    let keep_zero = parsed.flow.proto == Proto::Udp && !v6 && sum == 0;
    let pseudo = v6 || parsed.flow.proto != Proto::Echo;
    let address_at = if v6 { [8, 24] } else { [12, 16] };
    let fields = [
        (src, address_at[0], port_at[0]),
        (dst, address_at[1], port_at[1]),
    ];
    for (value, address_at, port_at) in fields {
        let Some((address, port)) = value else {
            continue;
        };
        let new = octets(address);
        let end = address_at + new.len();
        if pseudo {
            sum = adjust(sum, &packet[address_at..end], &new);
        }
        packet[address_at..end].copy_from_slice(&new);
        let new_port = port.to_be_bytes();
        sum = adjust(sum, &packet[port_at..port_at + 2], &new_port);
        packet[port_at..port_at + 2].copy_from_slice(&new_port);
    }
    if !keep_zero {
        if sum == 0 && parsed.flow.proto == Proto::Udp {
            sum = 0xffff;
        }
        packet[checksum_at..checksum_at + 2].copy_from_slice(&sum.to_be_bytes());
    }
    if !v6 {
        let header = usize::from(packet[0] & 15) * 4;
        let checksum = header_checksum(&packet[..header]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    }
    true
}

#[cfg(test)]
mod tests;
