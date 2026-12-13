use std::net::IpAddr;

use super::*;
use crate::waypoint::nat::testkit::{
    add, check, echo, fold, host4, host6, local4, local6, remote4, remote6, tcp, udp,
};

fn samples() -> Vec<(Vec<u8>, Flow)> {
    let flow = |src, dst, proto, src_port, dst_port| Flow {
        src,
        dst,
        proto,
        src_port,
        dst_port,
    };
    let mut samples = Vec::new();
    for (host, remote) in [(host4(), remote4()), (host6(), remote6())] {
        samples.push((
            tcp(host, remote, (40000, 443), TCP_SYN),
            flow(host, remote, Proto::Tcp, 40000, 443),
        ));
        let flow_udp = flow(host, remote, Proto::Udp, 5000, 53);
        samples.push((udp(host, remote, (5000, 53)), flow_udp));
        let flow_echo = flow(host, remote, Proto::Echo, 77, 0);
        samples.push((echo(host, remote, false, 77), flow_echo));
    }
    samples
}

#[test]
fn parse_reads_the_flow_of_every_supported_protocol() {
    for (packet, flow) in samples() {
        let parsed = parse(&packet).unwrap();
        assert_eq!(parsed.flow, flow);
        assert!(!parsed.echo_reply);
    }
    let reply = echo(remote4(), host4(), true, 9);
    assert!(parse(&reply).unwrap().echo_reply);
    let syn_ack = tcp(remote6(), host6(), (443, 40000), TCP_SYN | TCP_ACK);
    assert_eq!(parse(&syn_ack).unwrap().tcp_flags, TCP_SYN | TCP_ACK);
}

#[test]
fn rewrite_keeps_every_checksum_valid_in_both_directions() {
    for (mut packet, flow) in samples() {
        let v6 = flow.src.is_ipv6();
        let translated: IpAddr = if v6 { local6() } else { local4() };
        let parsed = parse(&packet).unwrap();
        assert!(rewrite(
            &mut packet,
            &parsed,
            Some((translated, 50001)),
            None
        ));
        let (src, dst, (src_port, dst_port)) = check(&packet);
        assert_eq!((src, dst), (translated, flow.dst));
        assert_eq!((src_port, dst_port), (50001, flow.dst_port));
        // 回包把目的改回原始地址与端口。
        let parsed = parse(&packet).unwrap();
        assert!(rewrite(
            &mut packet,
            &parsed,
            None,
            Some((flow.src, flow.src_port))
        ));
        let (_, dst, ports) = check(&packet);
        assert_eq!(dst, flow.src);
        // Echo 的标识符在同一字段，回包还原的是它。
        if flow.proto == Proto::Echo {
            assert_eq!(ports, (flow.src_port, 0));
        } else {
            assert_eq!(ports, (50001, flow.src_port));
        }
    }
}

#[test]
fn ipv4_udp_zero_checksum_stays_zero() {
    let mut packet = udp(host4(), remote4(), (5000, 53));
    packet[26..28].fill(0);
    let parsed = parse(&packet).unwrap();
    assert!(rewrite(&mut packet, &parsed, Some((local4(), 50001)), None));
    assert_eq!(packet[26..28], [0, 0]);
    assert_eq!(parse(&packet).unwrap().flow.src, local4());
}

#[test]
fn rewrite_refuses_a_foreign_family_without_touching_the_packet() {
    let mut packet = udp(host4(), remote4(), (5000, 53));
    let before = packet.clone();
    let parsed = parse(&packet).unwrap();
    assert!(!rewrite(
        &mut packet,
        &parsed,
        Some((local6(), 50001)),
        None
    ));
    assert!(!rewrite(&mut packet, &parsed, None, Some((local6(), 1))));
    assert_eq!(packet, before);
}

#[test]
fn unsupported_and_malformed_packets_are_rejected() {
    let reject = |packet: &[u8]| parse(packet).err();
    let mut fragment = udp(host4(), remote4(), (5000, 53));
    fragment[6] = 0x20;
    assert_eq!(reject(&fragment), Some(Unsupported::Fragment));
    let mut offset = udp(host4(), remote4(), (5000, 53));
    offset[7] = 1;
    assert_eq!(reject(&offset), Some(Unsupported::Fragment));
    let mut atomic = udp(host6(), remote6(), (5000, 53));
    atomic[6] = 44;
    assert_eq!(reject(&atomic), Some(Unsupported::Fragment));
    let mut extension = udp(host6(), remote6(), (5000, 53));
    extension[6] = 0;
    assert_eq!(reject(&extension), Some(Unsupported::Protocol));
    let mut zero = udp(host6(), remote6(), (5000, 53));
    zero[46..48].fill(0);
    assert_eq!(reject(&zero), Some(Unsupported::Malformed));
    let mut unreachable = echo(host4(), remote4(), false, 1);
    unreachable[20] = 3;
    assert_eq!(reject(&unreachable), Some(Unsupported::Protocol));
    let mut code = echo(host6(), remote6(), false, 1);
    code[41] = 1;
    assert_eq!(reject(&code), Some(Unsupported::Protocol));
    let mut sctp = udp(host4(), remote4(), (5000, 53));
    sctp[9] = 132;
    assert_eq!(reject(&sctp), Some(Unsupported::Protocol));
    // ICMPv4 协议号不能承载 IPv6。
    let mut mixed = echo(host6(), remote6(), false, 1);
    mixed[6] = 1;
    assert_eq!(reject(&mixed), Some(Unsupported::Protocol));
    let zero_port = tcp(host4(), remote4(), (0, 80), TCP_SYN);
    assert_eq!(reject(&zero_port), Some(Unsupported::Malformed));
    let short = udp(host4(), remote4(), (5000, 53));
    assert_eq!(
        reject(&short[..short.len() - 1]),
        Some(Unsupported::Malformed)
    );
    assert_eq!(reject(&short[..19]), Some(Unsupported::Malformed));
    assert_eq!(reject(&[]), Some(Unsupported::Malformed));
    let mut options = tcp(host4(), remote4(), (1, 2), TCP_SYN);
    options[20 + 12] = 0x40;
    assert_eq!(reject(&options), Some(Unsupported::Malformed));
}

#[test]
fn ipv4_options_are_skipped_and_checksum_is_recomputed() {
    let packet = udp(host4(), remote4(), (5000, 53));
    // 插入 4 字节选项：首部长度 24。
    let mut with_options = packet[..20].to_vec();
    with_options.extend([1, 1, 1, 0]);
    with_options.extend(&packet[20..]);
    let mut packet = with_options;
    packet[0] = 0x46;
    let total = (packet.len() as u16).to_be_bytes();
    packet[2..4].copy_from_slice(&total);
    let parsed = parse(&packet).unwrap();
    assert!(rewrite(&mut packet, &parsed, Some((local4(), 50001)), None));
    let mut acc = 0;
    add(&mut acc, &packet[..24]);
    assert_eq!(fold(acc), 0xffff);
    assert_eq!(parse(&packet).unwrap().flow.src_port, 50001);
}
