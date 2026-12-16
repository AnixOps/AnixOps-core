//! 回程 ICMP 错误的引用还原。

use super::*;
use crate::waypoint::nat::packet::octets;
use crate::waypoint::nat::testkit::{add, fold};

fn router4() -> IpAddr {
    ip("192.0.2.99")
}

fn router6() -> IpAddr {
    ip("2001:db8::99")
}

/// 路由器 `router` 发给 `to` 的目的不可达（IPv4 需要分片 3/4，IPv6 Packet Too Big）。
fn error_packet(router: IpAddr, to: IpAddr, quote: &[u8], mtu: u32) -> Vec<u8> {
    let v6 = to.is_ipv6();
    let mut icmp = vec![if v6 { 2 } else { 3 }, if v6 { 0 } else { 4 }, 0, 0];
    icmp.extend(mtu.to_be_bytes());
    icmp.extend_from_slice(quote);
    let mut packet = Vec::new();
    match (router, to) {
        (IpAddr::V4(router), IpAddr::V4(to)) => {
            packet.extend([0x45, 0]);
            packet.extend(((20 + icmp.len()) as u16).to_be_bytes());
            packet.extend([0, 0, 0, 0, 64, 1, 0, 0]);
            packet.extend(router.octets());
            packet.extend(to.octets());
        }
        (IpAddr::V6(router), IpAddr::V6(to)) => {
            packet.extend([0x60, 0, 0, 0]);
            packet.extend((icmp.len() as u16).to_be_bytes());
            packet.extend([58, 64]);
            packet.extend(router.octets());
            packet.extend(to.octets());
        }
        _ => unreachable!(),
    }
    let at = packet.len();
    packet.extend(icmp);
    seal(&mut packet, at);
    packet
}

fn icmp_sum(packet: &[u8], at: usize) -> u16 {
    let mut acc = 0;
    if packet[0] >> 4 == 6 {
        add(&mut acc, &packet[8..40]);
        add(&mut acc, &((packet.len() - at) as u32).to_be_bytes());
        add(&mut acc, &[0, 0, 0, 58]);
    }
    add(&mut acc, &packet[at..]);
    fold(acc)
}

/// 写入外层校验和（及 IPv4 首部校验和）。
fn seal(packet: &mut [u8], at: usize) {
    packet[at + 2..at + 4].fill(0);
    let sum = !icmp_sum(packet, at);
    packet[at + 2..at + 4].copy_from_slice(&sum.to_be_bytes());
    if at == 20 {
        let mut acc = 0;
        add(&mut acc, &packet[..20]);
        packet[10..12].copy_from_slice(&(!fold(acc)).to_be_bytes());
    }
}

fn valid(packet: &[u8]) -> bool {
    let at = if packet[0] >> 4 == 6 { 40 } else { 20 };
    let mut header = 0;
    add(&mut header, &packet[..at]);
    (at == 40 || fold(header) == 0xffff) && icmp_sum(packet, at) == 0xffff
}

/// 转换一个去程包，返回（原包，转换后的包）。
fn translated(
    table: &mut NatTable,
    packet: Vec<u8>,
    local: IpAddr,
    now: Instant,
) -> (Vec<u8>, Vec<u8>) {
    let mut sent = packet.clone();
    fwd(table, &mut sent, local, now).unwrap();
    (packet, sent)
}

#[test]
fn quoted_requests_are_restored_exactly_for_each_family_and_protocol() {
    let t0 = Instant::now();
    for (local, router, host, remote) in [
        (local4(), router4(), host4(), remote4()),
        (local6(), router6(), host6(), remote6()),
    ] {
        let l3 = if local.is_ipv6() { 40 } else { 20 };
        let mut table = table();
        let (udp_original, udp_sent) =
            translated(&mut table, udp(host, remote, (5000, 53)), local, t0);
        let (tcp_original, tcp_sent) = translated(
            &mut table,
            tcp(host, remote, (40000, 443), TCP_SYN),
            local,
            t0,
        );
        // 引用 IP 首部加传输层前 8 字节：UDP 的校验和在其中，TCP 的不在。
        for (original, sent, port) in [
            (udp_original, udp_sent, 5000),
            (tcp_original, tcp_sent, 40000),
        ] {
            let quote = &sent[..l3 + 8];
            let mut error = error_packet(router, local, quote, 1400);
            let returned = back(&mut table, &mut error, local, t0 + secs(1)).unwrap();
            assert_eq!((returned.registration, returned.member), (1, A));
            assert!(valid(&error), "外层校验和与首部");
            let (outer, rest) = error.split_at(l3);
            assert_eq!(&rest[8..], &original[..l3 + 8], "引用还原为原包 {port}");
            // 路由器地址与通告的 MTU 保持。
            let source = if local.is_ipv6() { 8..24 } else { 12..16 };
            assert_eq!(&outer[source], &octets(router)[..]);
            assert_eq!(&rest[4..8], &1400u32.to_be_bytes());
            let destination = if local.is_ipv6() { 24..40 } else { 16..20 };
            assert_eq!(&outer[destination], &octets(host)[..]);
        }
    }
}

#[test]
fn errors_neither_refresh_nor_create_mappings() {
    let (mut table, t0) = (table(), Instant::now());
    let (_, sent) = translated(
        &mut table,
        udp(host4(), remote4(), (5000, 53)),
        local4(),
        t0,
    );
    let quote = sent[..28].to_vec();
    // 空闲 59 秒时收到错误，不延长寿命：60 秒后映射照常超时。
    let mut error = error_packet(router4(), local4(), &quote, 1400);
    back(&mut table, &mut error, local4(), t0 + secs(59)).unwrap();
    table.expire(t0 + secs(60));
    assert_eq!(table.len(), 0);
    // 没有映射的引用不创建映射。
    let mut other = error_packet(router4(), local4(), &quote, 1400);
    assert_eq!(
        back(&mut table, &mut other, local4(), t0 + secs(61)),
        Err(Reject::Retired)
    );
    assert_eq!(table.len(), 0);
}

/// W 自己的连接：临时端口 ≥ 49152 与转换端口范围重叠，且 W 同时持有双向映射。
/// 这些连接的 ICMP 错误（PTB、端口不可达）仍须交给本机协议栈。
#[test]
fn errors_for_the_waypoints_own_flows_on_ephemeral_ports_are_not_swallowed() {
    let (mut table, t0) = (table(), Instant::now());
    // W 持有一个到 192.0.2.x 的双向映射。
    let _ = translated(
        &mut table,
        udp(host4(), remote4(), (5000, 53)),
        local4(),
        t0,
    );
    // W 自己到另一个远端（203.0.113.77）的 UDP 与 TCP 连接，源端口 50000、60000。
    let other = ip("203.0.113.77");
    let own_udp = udp(local4(), other, (50000, 443));
    let own_tcp = tcp(local4(), other, (60000, 443), TCP_SYN);
    for (own, l4) in [(own_udp, 28), (own_tcp, 28)] {
        let mut error = error_packet(router4(), local4(), &own[..l4], 1400);
        let before = error.clone();
        assert_eq!(
            back(&mut table, &mut error, local4(), t0),
            Err(Reject::NoMapping),
            "交给本机协议栈"
        );
        assert_eq!(error, before, "不改写");
    }
}

#[test]
fn only_references_of_the_forward_direction_from_the_registered_sender_match() {
    let (mut table, t0) = (table(), Instant::now());
    let (_, sent) = translated(
        &mut table,
        udp(host4(), remote4(), (5000, 53)),
        local4(),
        t0,
    );
    let quote = sent[..28].to_vec();
    let error = error_packet(router4(), local4(), &quote, 1400);
    let mut wrong_sender = error.clone();
    assert_eq!(
        table.reverse(
            &mut wrong_sender,
            local4(),
            OTHER,
            |_, _, _| true,
            usize::MAX,
            t0
        ),
        Err(Reject::WrongSender)
    );
    assert_eq!(wrong_sender, error, "拒绝时不改写");
    // 引用的是反方向的包（源不是 W 的转换地址）。
    let inbound = udp(remote4(), local4(), (53, 5000));
    let mut reversed = error_packet(router4(), local4(), &inbound[..28], 1400);
    assert_eq!(
        back(&mut table, &mut reversed, local4(), t0),
        Err(Reject::Unsupported(Unsupported::Protocol))
    );
    // 元组不属于任何映射。
    let stranger = udp(local4(), remote4(), (6000, 53));
    let mut unknown = error_packet(router4(), local4(), &stranger[..28], 1400);
    assert_eq!(
        back(&mut table, &mut unknown, local4(), t0),
        Err(Reject::NoMapping)
    );
    // 引用的端口在转换端口范围内却没有映射：转换流的错误，丢弃而不交给本机协议栈。
    let expired = udp(local4(), remote4(), (50000, 53));
    let mut gone = error_packet(router4(), local4(), &expired[..28], 1400);
    assert_eq!(
        back(&mut table, &mut gone, local4(), t0),
        Err(Reject::Retired)
    );
    // 引用被截得太短（缺传输层前 8 字节）。
    let mut short = error_packet(router4(), local4(), &quote[..24], 1400);
    assert_eq!(
        back(&mut table, &mut short, local4(), t0),
        Err(Reject::Unsupported(Unsupported::Protocol))
    );
    // 超过长度上限。
    let mut large = error.clone();
    assert_eq!(
        table.reverse(&mut large, local4(), B, |_, _, _| true, 10, t0),
        Err(Reject::TooBig(100))
    );
    assert_eq!(large, error);
}
