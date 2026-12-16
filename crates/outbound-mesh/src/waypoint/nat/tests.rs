use std::net::IpAddr;

use super::testkit::{check, echo, host4, host6, ip, local4, local6, remote4, remote6, tcp, udp};
use super::*;
use crate::bidir_wire::{self, EchoRequest};

mod icmp;
mod leases;

const A: [u8; 32] = [1; 32];
const B: [u8; 32] = [2; 32];
const OTHER: [u8; 32] = [3; 32];

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn origin(registration: u64) -> Origin {
    Origin {
        registration,
        member: A,
        peer: B,
        initiator: 100,
    }
}

fn table() -> NatTable {
    NatTable::with_budget(Budget::default())
}

fn fwd(table: &mut NatTable, packet: &mut [u8], local: IpAddr, now: Instant) -> Result<(), Reject> {
    table.forward(packet, origin(1), local, now)
}

fn back(
    table: &mut NatTable,
    packet: &mut [u8],
    local: IpAddr,
    now: Instant,
) -> Result<Returned, Reject> {
    table.reverse(packet, local, B, |_, _, _| true, usize::MAX, now)
}

/// 发往 B 的 UDP 去程，返回转换后的源端口。
fn send_udp(table: &mut NatTable, port: u16, now: Instant) -> Result<u16, Reject> {
    let mut packet = udp(host4(), remote4(), (port, 53));
    fwd(table, &mut packet, local4(), now)?;
    Ok(check(&packet).2 .0)
}

#[test]
fn tcp_is_translated_forward_and_back_with_valid_checksums() {
    let (mut table, t0) = (table(), Instant::now());
    let mut syn = tcp(host4(), remote4(), (40000, 443), TCP_SYN);
    fwd(&mut table, &mut syn, local4(), t0).unwrap();
    let (src, dst, (port, dport)) = check(&syn);
    assert_eq!((src, dst, port, dport), (local4(), remote4(), 40000, 443));
    let mut synack = tcp(remote4(), local4(), (443, port), TCP_SYN | TCP_ACK);
    let returned = back(&mut table, &mut synack, local4(), t0 + secs(1)).unwrap();
    assert_eq!((returned.registration, returned.member), (1, A));
    assert_eq!(check(&synack), (remote4(), host4(), (443, 40000)));
}

#[test]
fn udp_and_echo_round_trip_over_ipv4_and_ipv6() {
    let t0 = Instant::now();
    for (host, remote, local) in [
        (host4(), remote4(), local4()),
        (host6(), remote6(), local6()),
    ] {
        let mut table = table();
        let mut request = udp(host, remote, (5000, 53));
        fwd(&mut table, &mut request, local, t0).unwrap();
        let (src, _, (port, _)) = check(&request);
        assert_eq!(src, local);
        let mut response = udp(remote, local, (53, port));
        back(&mut table, &mut response, local, t0).unwrap();
        assert_eq!(check(&response), (remote, host, (53, 5000)));

        let mut ping = echo(host, remote, false, 77);
        fwd(&mut table, &mut ping, local, t0).unwrap();
        let (src, _, (id, _)) = check(&ping);
        assert_eq!((src, id), (local, 77));
        let mut pong = echo(remote, local, true, id);
        back(&mut table, &mut pong, local, t0).unwrap();
        assert_eq!(check(&pong), (remote, host, (77, 0)));
        // 单独的 Echo Reply 不能创建映射，也不能当作请求回程。
        let mut stray = echo(host, remote, true, 78);
        assert_eq!(
            fwd(&mut table, &mut stray, local, t0),
            Err(Reject::NoMapping)
        );
    }
}

#[test]
fn source_port_is_preserved_unless_taken_then_allocated_from_the_dynamic_range() {
    let (mut table, t0) = (table(), Instant::now());
    assert_eq!(send_udp(&mut table, 5000, t0), Ok(5000));
    let mut other = udp(ip("198.51.100.11"), remote4(), (5000, 53));
    fwd(&mut table, &mut other, local4(), t0).unwrap();
    assert_eq!(check(&other).2 .0, 49152);
    table.set_reserved([(Proto::Udp, 49153)].into());
    let mut third = udp(ip("198.51.100.12"), remote4(), (5000, 53));
    fwd(&mut table, &mut third, local4(), t0).unwrap();
    assert_eq!(check(&third).2 .0, 49154);
}

#[test]
fn per_protocol_timeouts() {
    let t0 = Instant::now();
    let alive = |table: &mut NatTable, at: Duration| {
        table.expire(t0 + at);
        table.len()
    };
    let mut table = table();
    send_udp(&mut table, 5000, t0).unwrap();
    // 有效流量刷新空闲计时。
    send_udp(&mut table, 5000, t0 + secs(59)).unwrap();
    assert_eq!(alive(&mut table, secs(118)), 1);
    assert_eq!(alive(&mut table, secs(119)), 0);

    let mut ping = echo(host4(), remote4(), false, 5);
    fwd(&mut table, &mut ping, local4(), t0 + secs(200)).unwrap();
    assert_eq!(alive(&mut table, secs(229)), 1);
    assert_eq!(alive(&mut table, secs(230)), 0);

    let mut syn = tcp(host4(), remote4(), (4000, 80), TCP_SYN);
    fwd(&mut table, &mut syn, local4(), t0 + secs(300)).unwrap();
    assert_eq!(alive(&mut table, secs(359)), 1);
    assert_eq!(alive(&mut table, secs(360)), 0);
}

#[test]
fn tcp_established_and_closing_timeouts() {
    let t0 = Instant::now();
    let mut table = table();
    let mut syn = tcp(host4(), remote4(), (4000, 80), TCP_SYN);
    fwd(&mut table, &mut syn, local4(), t0).unwrap();
    let mut synack = tcp(remote4(), local4(), (80, 4000), TCP_SYN | TCP_ACK);
    back(&mut table, &mut synack, local4(), t0 + secs(1)).unwrap();
    let mut ack = tcp(host4(), remote4(), (4000, 80), TCP_ACK);
    fwd(&mut table, &mut ack, local4(), t0 + secs(2)).unwrap();
    table.expire(t0 + secs(2 + 7199));
    assert_eq!(table.len(), 1);
    // 关闭后最多保留 120 秒，之后的包不会延长也不会回到建立态。
    let fin_at = t0 + secs(100);
    let mut fin = tcp(host4(), remote4(), (4000, 80), TCP_FIN | TCP_ACK);
    fwd(&mut table, &mut fin, local4(), fin_at).unwrap();
    let mut late = tcp(host4(), remote4(), (4000, 80), TCP_ACK);
    fwd(&mut table, &mut late, local4(), fin_at + secs(100)).unwrap();
    table.expire(fin_at + secs(119));
    assert_eq!(table.len(), 1);
    table.expire(fin_at + secs(120));
    assert_eq!(table.len(), 0);
}

#[test]
fn tcp_needs_a_handshake_to_become_established() {
    let t0 = Instant::now();
    let mut table = table();
    let mut syn = tcp(host4(), remote4(), (4000, 80), TCP_SYN);
    fwd(&mut table, &mut syn, local4(), t0).unwrap();
    // 没有对端 SYN-ACK 的 ACK 不进入建立态，也不刷新建连计时。
    let mut ack = tcp(host4(), remote4(), (4000, 80), TCP_ACK);
    fwd(&mut table, &mut ack, local4(), t0 + secs(30)).unwrap();
    table.expire(t0 + secs(60));
    assert_eq!(table.len(), 0);
    // 非 SYN 首包没有映射。
    let mut data = tcp(host4(), remote4(), (4001, 80), TCP_ACK);
    assert_eq!(
        fwd(&mut table, &mut data, local4(), t0),
        Err(Reject::NoMapping)
    );
    let mut syn_ack = tcp(host4(), remote4(), (4001, 80), TCP_SYN | TCP_ACK);
    assert_eq!(
        fwd(&mut table, &mut syn_ack, local4(), t0),
        Err(Reject::NoMapping)
    );
}

#[test]
fn member_quota_rate_limit_and_global_limit_reject_new_flows_only() {
    let t0 = Instant::now();
    let mut table = table();
    // 新连接每秒 16 次、突发 32 次；已有连接的包不消耗额度。
    for port in 1000..1032 {
        send_udp(&mut table, port, t0).unwrap();
    }
    assert_eq!(send_udp(&mut table, 2000, t0), Err(Reject::RateLimited));
    assert_eq!(send_udp(&mut table, 1000, t0), Ok(1000));
    // 单个成员最多 256 项：每 2 秒补满 32 个额度。
    let mut now = t0;
    for round in 1..8 {
        now = t0 + secs(2 * round);
        for port in 0..32 {
            send_udp(&mut table, 1100 + 32 * round as u16 + port, now).unwrap();
        }
    }
    assert_eq!(table.len(), MAX_PER_MEMBER);
    assert_eq!(
        send_udp(&mut table, 3000, now + secs(2)),
        Err(Reject::Capacity)
    );
    // 已有项没有被驱逐。
    assert_eq!(send_udp(&mut table, 1000, now + secs(2)), Ok(1000));
}

#[test]
fn full_table_refuses_new_flows_across_networks_without_evicting() {
    let t0 = Instant::now();
    let budget = Budget::default();
    let mut first = NatTable::with_budget(budget.clone());
    let mut second = NatTable::with_budget(budget.clone());
    for member in 0..128u64 {
        for port in 0..32u16 {
            let mut packet = udp(host4(), remote4(), (1000 + port, 53));
            let origin = Origin {
                registration: member + 1,
                member: [member as u8 + 10; 32],
                peer: B,
                initiator: 100,
            };
            first.forward(&mut packet, origin, local4(), t0).unwrap();
        }
    }
    assert_eq!(first.len(), MAX_ENTRIES);
    let mut packet = udp(host4(), remote4(), (9000, 53));
    assert_eq!(
        second.forward(&mut packet, origin(1), local4(), t0),
        Err(Reject::Capacity)
    );
    let mut again = udp(host4(), remote4(), (1000, 53));
    let first_member = Origin {
        registration: 1,
        member: [10; 32],
        peer: B,
        initiator: 100,
    };
    first
        .forward(&mut again, first_member, local4(), t0)
        .unwrap();
    // 超时后份额归还，丢弃表时全部释放。
    first.expire(t0 + secs(60));
    assert_eq!(first.len(), 0);
    assert_eq!(budget.0.load(Ordering::Relaxed), first.retired_len());
    drop(first);
    assert_eq!(budget.0.load(Ordering::Relaxed), 0);
}

#[test]
fn retired_tuples_drop_old_replies_and_block_reuse_for_120_seconds() {
    let t0 = Instant::now();
    let mut table = table();
    assert_eq!(send_udp(&mut table, 5000, t0), Ok(5000));
    table.remove_registration(1, t0 + secs(10));
    assert_eq!((table.len(), table.retired_len()), (0, 1));
    let mut late = udp(remote4(), local4(), (53, 5000));
    assert_eq!(
        back(&mut table, &mut late, local4(), t0 + secs(11)),
        Err(Reject::Retired)
    );
    // 相同远端的新流不得复用该端口，另一远端可以。
    let mut same = udp(host4(), remote4(), (5000, 53));
    table
        .forward(&mut same, origin(2), local4(), t0 + secs(20))
        .unwrap();
    assert_ne!(check(&same).2 .0, 5000);
    let mut other = udp(host4(), ip("192.0.2.51"), (5000, 53));
    table
        .forward(&mut other, origin(2), local4(), t0 + secs(20))
        .unwrap();
    assert_eq!(check(&other).2 .0, 5000);
    let key = (Proto::Udp, local4(), 5000, remote4(), 53);
    table.expire(t0 + secs(129));
    assert!(table.retired.contains_key(&key));
    table.expire(t0 + secs(130));
    assert!(!table.retired.contains_key(&key));
}

#[test]
fn replies_must_come_from_the_registered_destination() {
    let (mut table, t0) = (table(), Instant::now());
    send_udp(&mut table, 5000, t0).unwrap();
    let mut spoofed = udp(remote4(), local4(), (53, 5000));
    assert_eq!(
        table.reverse(
            &mut spoofed,
            local4(),
            OTHER,
            |_, _, _| true,
            usize::MAX,
            t0
        ),
        Err(Reject::WrongSender)
    );
    // 另一远端或另一端口的回包不会串到该映射。
    let mut wrong_remote = udp(ip("192.0.2.51"), local4(), (53, 5000));
    assert_eq!(
        back(&mut table, &mut wrong_remote, local4(), t0),
        Err(Reject::NoMapping)
    );
    let mut wrong_port = udp(remote4(), local4(), (54, 5000));
    assert_eq!(
        back(&mut table, &mut wrong_port, local4(), t0),
        Err(Reject::NoMapping)
    );
    // 登记失效后拒绝并清除映射。
    let mut reply = udp(remote4(), local4(), (53, 5000));
    assert_eq!(
        table.reverse(&mut reply, local4(), B, |_, _, _| false, usize::MAX, t0),
        Err(Reject::NotAuthorized)
    );
    assert_eq!(table.len(), 0);
}

#[test]
fn churn_leaves_no_residue() {
    let budget = Budget::default();
    let mut table = NatTable::with_budget(budget.clone());
    let mut now = Instant::now();
    for round in 0..40u16 {
        for port in 0..30u16 {
            send_udp(&mut table, 1000 + port + round, now).unwrap();
        }
        now += secs(500);
        table.expire(now);
    }
    now += secs(200);
    table.expire(now);
    assert_eq!((table.len(), table.retired_len()), (0, 0));
    assert_eq!(budget.0.load(Ordering::Relaxed), 0);
    assert!(table.forward.is_empty() && table.reverse.is_empty() && table.deadlines.is_empty());
    assert!(table.used_ports.is_empty() && table.per_member.is_empty());
    assert!(table.retired_deadlines.is_empty());
}

#[test]
fn unsupported_packets_and_foreign_families_create_no_state() {
    let (mut table, t0) = (table(), Instant::now());
    let mut fragment = udp(host4(), remote4(), (5000, 53));
    fragment[6] = 0x20;
    assert_eq!(
        fwd(&mut table, &mut fragment, local4(), t0),
        Err(Reject::Unsupported(Unsupported::Fragment))
    );
    let mut unreachable = echo(host4(), remote4(), false, 1);
    unreachable[20] = 3;
    assert_eq!(
        fwd(&mut table, &mut unreachable, local4(), t0),
        Err(Reject::Unsupported(Unsupported::Protocol))
    );
    let mut mixed = udp(host4(), remote4(), (5000, 53));
    assert_eq!(
        fwd(&mut table, &mut mixed, local6(), t0),
        Err(Reject::Family)
    );
    let mut v6 = udp(host6(), remote6(), (5000, 53));
    assert_eq!(fwd(&mut table, &mut v6, local4(), t0), Err(Reject::Family));
    // 不是发往转换地址的回包没有映射可查。
    let mut stray = udp(remote4(), ip("203.0.113.9"), (53, 5000));
    assert_eq!(
        back(&mut table, &mut stray, local4(), t0),
        Err(Reject::NoMapping)
    );
    assert_eq!((table.len(), table.retired_len()), (0, 0));
}

fn sample_request() -> EchoRequest {
    EchoRequest {
        source: host4(),
        destination: remote4(),
        ident: 0x1111,
        seq: 3,
        payload: [7; 8],
    }
}

/// B 的回显：目的是 W 的转换地址 `local4()`。
fn sample_reply(request: &EchoRequest) -> Vec<u8> {
    let on_wire = EchoRequest {
        source: local4(),
        ..*request
    };
    bidir_wire::build_echo_reply(&on_wire).unwrap()
}

#[test]
fn a_sample_mapping_is_consumed_by_the_first_exact_reply() {
    let (mut table, t0) = (table(), Instant::now());
    let request = sample_request();
    let mut packet = bidir_wire::build_echo_request(&request).unwrap();
    table
        .forward_sample(&mut packet, &request, origin(1), local4(), t0)
        .unwrap();
    assert_eq!(check(&packet).0, local4());
    // 同一个流在映射存活期间不能再发。
    let mut again = bidir_wire::build_echo_request(&request).unwrap();
    assert_eq!(
        table.forward_sample(&mut again, &request, origin(1), local4(), t0),
        Err(Reject::Sample)
    );
    // 序号或载荷不符的回显被拒绝，映射仍在。
    for wrong in [
        EchoRequest { seq: 4, ..request },
        EchoRequest {
            payload: [0; 8],
            ..request
        },
    ] {
        let mut reply = sample_reply(&wrong);
        assert_eq!(
            back(&mut table, &mut reply, local4(), t0 + secs(1)).unwrap_err(),
            Reject::Sample
        );
    }
    assert_eq!(table.len(), 1);
    let mut reply = sample_reply(&request);
    let returned = back(&mut table, &mut reply, local4(), t0 + secs(1)).unwrap();
    assert_eq!((returned.registration, returned.initiator), (1, 100));
    assert_eq!(check(&reply), (remote4(), host4(), (0x1111, 0)));
    // 首次有效回复后消费：映射退役，迟到的重复回显按旧应答丢弃。
    assert_eq!((table.len(), table.retired_len()), (0, 1));
    let mut late = sample_reply(&request);
    assert_eq!(
        back(&mut table, &mut late, local4(), t0 + secs(2)).unwrap_err(),
        Reject::Retired
    );
}

#[test]
fn a_sample_mapping_expires_after_three_seconds_and_counts_against_the_quota() {
    let (mut table, t0) = (table(), Instant::now());
    let request = sample_request();
    let mut packet = bidir_wire::build_echo_request(&request).unwrap();
    table
        .forward_sample(&mut packet, &request, origin(1), local4(), t0)
        .unwrap();
    assert_eq!(table.len(), 1);
    table.expire(t0 + secs(2));
    assert_eq!(table.len(), 1);
    table.expire(t0 + secs(3));
    assert_eq!(table.len(), 0);
    let mut late = sample_reply(&request);
    assert_eq!(
        back(&mut table, &mut late, local4(), t0 + secs(4)).unwrap_err(),
        Reject::Retired
    );
}
