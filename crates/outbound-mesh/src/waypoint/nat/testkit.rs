//! 转换测试共用的报文构造与校验和核对。

use std::net::IpAddr;

use super::packet::{self, Proto};

pub(crate) fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

pub(crate) fn local4() -> IpAddr {
    ip("203.0.113.1")
}

pub(crate) fn local6() -> IpAddr {
    ip("2001:db8::1")
}

pub(crate) fn host4() -> IpAddr {
    ip("198.51.100.10")
}

pub(crate) fn remote4() -> IpAddr {
    ip("192.0.2.50")
}

pub(crate) fn host6() -> IpAddr {
    ip("2001:db8::a")
}

pub(crate) fn remote6() -> IpAddr {
    ip("2001:db8::b")
}

pub(crate) fn add(acc: &mut u32, bytes: &[u8]) {
    for pair in bytes.chunks(2) {
        *acc += u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
    }
}

pub(crate) fn fold(mut acc: u32) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc as u16
}

fn l4_sum(src: IpAddr, dst: IpAddr, proto: u8, segment: &[u8]) -> u16 {
    let mut acc = 0;
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) if proto != 1 => {
            add(&mut acc, &src.octets());
            add(&mut acc, &dst.octets());
            add(&mut acc, &[0, proto]);
            add(&mut acc, &(segment.len() as u16).to_be_bytes());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            add(&mut acc, &src.octets());
            add(&mut acc, &dst.octets());
            add(&mut acc, &(segment.len() as u32).to_be_bytes());
            add(&mut acc, &[0, 0, 0, proto]);
        }
        _ => {}
    }
    add(&mut acc, segment);
    fold(acc)
}

fn build(src: IpAddr, dst: IpAddr, proto: u8, mut segment: Vec<u8>, at: usize) -> Vec<u8> {
    segment[at..at + 2].fill(0);
    let proto = if src.is_ipv6() && proto == 1 {
        58
    } else {
        proto
    };
    let sum = !l4_sum(src, dst, proto, &segment);
    segment[at..at + 2].copy_from_slice(&sum.to_be_bytes());
    let mut packet = Vec::new();
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            packet.extend([0x45, 0]);
            packet.extend(((20 + segment.len()) as u16).to_be_bytes());
            packet.extend([0, 0, 0, 0, 64, proto, 0, 0]);
            packet.extend(src.octets());
            packet.extend(dst.octets());
            let mut acc = 0;
            add(&mut acc, &packet);
            packet[10..12].copy_from_slice(&(!fold(acc)).to_be_bytes());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            packet.extend([0x60, 0, 0, 0]);
            packet.extend((segment.len() as u16).to_be_bytes());
            packet.extend([proto, 64]);
            packet.extend(src.octets());
            packet.extend(dst.octets());
        }
        _ => unreachable!(),
    }
    packet.extend(segment);
    packet
}

pub(crate) fn tcp(src: IpAddr, dst: IpAddr, ports: (u16, u16), flags: u8) -> Vec<u8> {
    let mut segment = vec![0; 24];
    segment[0..2].copy_from_slice(&ports.0.to_be_bytes());
    segment[2..4].copy_from_slice(&ports.1.to_be_bytes());
    segment[12] = 0x50;
    segment[13] = flags;
    build(src, dst, 6, segment, 16)
}

pub(crate) fn udp(src: IpAddr, dst: IpAddr, ports: (u16, u16)) -> Vec<u8> {
    let mut segment = vec![0; 12];
    segment[0..2].copy_from_slice(&ports.0.to_be_bytes());
    segment[2..4].copy_from_slice(&ports.1.to_be_bytes());
    segment[4..6].copy_from_slice(&12u16.to_be_bytes());
    build(src, dst, 17, segment, 6)
}

pub(crate) fn echo(src: IpAddr, dst: IpAddr, reply: bool, id: u16) -> Vec<u8> {
    let mut segment = vec![0; 12];
    segment[0] = match (src.is_ipv6(), reply) {
        (false, false) => 8,
        (false, true) => 0,
        (true, false) => 128,
        (true, true) => 129,
    };
    segment[4..6].copy_from_slice(&id.to_be_bytes());
    segment[6..8].copy_from_slice(&9u16.to_be_bytes());
    build(src, dst, 1, segment, 2)
}

/// 校验 IPv4 首部与传输层校验和，并返回（源，目的，端口或标识符）。
pub(crate) fn check(packet: &[u8]) -> (IpAddr, IpAddr, (u16, u16)) {
    let parsed = packet::parse(packet).unwrap();
    let flow = parsed.flow;
    if packet[0] >> 4 == 4 {
        let mut acc = 0;
        add(&mut acc, &packet[..20]);
        assert_eq!(fold(acc), 0xffff, "IPv4 首部校验和");
    }
    let (l4, proto) = match (flow.src.is_ipv6(), flow.proto) {
        (false, Proto::Tcp) => (20, 6),
        (false, Proto::Udp) => (20, 17),
        (false, Proto::Echo) => (20, 1),
        (true, Proto::Tcp) => (40, 6),
        (true, Proto::Udp) => (40, 17),
        (true, Proto::Echo) => (40, 58),
    };
    let sum = l4_sum(flow.src, flow.dst, proto, &packet[l4..]);
    assert_eq!(sum, 0xffff, "传输层校验和");
    (flow.src, flow.dst, (flow.src_port, flow.dst_port))
}
