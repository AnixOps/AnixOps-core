use super::*;
use crate::waypoint::nat::packet::parse;
use crate::waypoint::nat::testkit::{echo, ip, tcp, udp};

const W: u32 = 7;

fn binding(scope: u64) -> Binding {
    Binding {
        waypoint: W,
        scope,
        registration: 99,
        remaining: 1,
    }
}

fn table() -> FlowTable {
    FlowTable::with_pool(Arc::default())
}

fn a() -> IpAddr {
    ip("198.51.100.10")
}

fn b() -> IpAddr {
    ip("192.0.2.50")
}

fn forward(table: &mut FlowTable, packet: &[u8], scope: u64, now: Instant) -> Forward {
    table.forward(&parse(packet).unwrap(), binding(scope), true, now)
}

fn returned(table: &mut FlowTable, packet: &[u8], scope: u64, now: Instant) -> Option<usize> {
    table.returned(&parse(packet).unwrap(), &binding(scope), now)
}

#[test]
fn only_flow_starts_create_entries() {
    let now = Instant::now();
    let mut table = table();
    for packet in [
        tcp(a(), b(), (40000, 443), TCP_ACK),
        tcp(a(), b(), (40000, 443), TCP_SYN | TCP_ACK),
        tcp(a(), b(), (40000, 443), TCP_RST),
        echo(a(), b(), true, 7),
    ] {
        assert_eq!(forward(&mut table, &packet, 1, now), Forward::Unknown);
    }
    assert!(table.is_empty());
    for packet in [
        tcp(a(), b(), (40000, 443), TCP_SYN),
        udp(a(), b(), (40001, 53)),
        echo(a(), b(), false, 7),
    ] {
        assert_eq!(forward(&mut table, &packet, 1, now), Forward::Allowed);
    }
    assert_eq!(table.len(), 3);
    assert_eq!(table.count(W), 3);
}

#[test]
fn replies_need_a_matching_flow_waypoint_registration_and_scope() {
    let now = Instant::now();
    let mut table = table();
    let request = udp(a(), b(), (40001, 53));
    assert_eq!(forward(&mut table, &request, 1, now), Forward::Allowed);
    let reply = udp(b(), a(), (53, 40001));
    assert_eq!(returned(&mut table, &reply, 1, now), Some(1));
    // 其他目的端口、其他登记范围、其他登记或其他途经点都不关联。
    assert_eq!(
        returned(&mut table, &udp(b(), a(), (53, 40002)), 1, now),
        None
    );
    assert_eq!(
        returned(&mut table, &udp(ip("192.0.2.51"), a(), (53, 40001)), 1, now),
        None
    );
    assert_eq!(returned(&mut table, &reply, 2, now), None);
    let parsed = parse(&reply).unwrap();
    let mut other = binding(1);
    other.registration = 100;
    assert_eq!(table.returned(&parsed, &other, now), None);
    other = binding(1);
    other.waypoint = 8;
    assert_eq!(table.returned(&parsed, &other, now), None);
    // 反向元组不能当作正向包来关联。
    assert_eq!(returned(&mut table, &request, 1, now), None);
}

#[test]
fn echo_replies_match_by_identifier_and_requests_never_return() {
    let now = Instant::now();
    let mut table = table();
    assert_eq!(
        forward(&mut table, &echo(a(), b(), false, 7), 1, now),
        Forward::Allowed
    );
    assert_eq!(returned(&mut table, &echo(b(), a(), true, 8), 1, now), None);
    assert_eq!(
        returned(&mut table, &echo(b(), a(), false, 7), 1, now),
        None
    );
    assert_eq!(
        returned(&mut table, &echo(b(), a(), true, 7), 1, now),
        Some(1)
    );
}

#[test]
fn tcp_follows_the_handshake_and_times_out_per_phase() {
    let now = Instant::now();
    let mut table = table();
    let syn = tcp(a(), b(), (40000, 443), TCP_SYN);
    let synack = tcp(b(), a(), (443, 40000), TCP_SYN | TCP_ACK);
    let ack = tcp(a(), b(), (40000, 443), TCP_ACK);
    let data = tcp(b(), a(), (443, 40000), TCP_ACK);
    assert_eq!(forward(&mut table, &syn, 1, now), Forward::Allowed);
    // 握手完成前 B 不会发普通数据段。
    assert_eq!(returned(&mut table, &data, 1, now), None);
    assert_eq!(returned(&mut table, &synack, 1, now), Some(1));
    table.expire(now + TCP_SETUP - Duration::from_secs(1));
    assert_eq!(table.len(), 1);
    assert_eq!(forward(&mut table, &ack, 1, now), Forward::Allowed);
    table.expire(now + TCP_SETUP + Duration::from_secs(1));
    assert_eq!(table.len(), 1, "已建立，空闲 2 小时");
    table.expire(now + TCP_ESTABLISHED + Duration::from_secs(1));
    assert!(table.is_empty());
}

#[test]
fn unanswered_handshake_expires_after_sixty_seconds() {
    let now = Instant::now();
    let mut table = table();
    let syn = tcp(a(), b(), (40000, 443), TCP_SYN);
    assert_eq!(forward(&mut table, &syn, 1, now), Forward::Allowed);
    table.expire(now + TCP_SETUP);
    assert!(table.is_empty());
}

#[test]
fn closing_never_returns_to_established_and_is_capped() {
    let now = Instant::now();
    let mut table = table();
    let syn = tcp(a(), b(), (40000, 443), TCP_SYN);
    let synack = tcp(b(), a(), (443, 40000), TCP_SYN | TCP_ACK);
    let ack = tcp(a(), b(), (40000, 443), TCP_ACK);
    for packet in [&syn, &ack] {
        forward(&mut table, packet, 1, now);
        returned(&mut table, &synack, 1, now);
    }
    let fin = tcp(a(), b(), (40000, 443), TCP_FIN | TCP_ACK);
    assert_eq!(forward(&mut table, &fin, 1, now), Forward::Allowed);
    // 之后的包不延长保留，也不回到建立态。
    forward(&mut table, &ack, 1, now + Duration::from_secs(100));
    table.expire(now + TCP_CLOSING);
    assert!(table.is_empty());
}

#[test]
fn reset_from_the_remote_closes_during_setup() {
    let now = Instant::now();
    let mut table = table();
    forward(&mut table, &tcp(a(), b(), (40000, 443), TCP_SYN), 1, now);
    let rst = tcp(b(), a(), (443, 40000), TCP_RST | TCP_ACK);
    assert_eq!(returned(&mut table, &rst, 1, now), Some(1));
}

#[test]
fn udp_and_echo_timeouts() {
    let now = Instant::now();
    let mut table = table();
    forward(&mut table, &udp(a(), b(), (40001, 53)), 1, now);
    forward(&mut table, &echo(a(), b(), false, 7), 1, now);
    table.expire(now + ECHO_IDLE);
    assert_eq!(table.len(), 1);
    table.expire(now + UDP_IDLE);
    assert!(table.is_empty());
}

#[test]
fn per_waypoint_and_process_limits_refuse_new_flows_without_evicting() {
    let now = Instant::now();
    let mut table = table();
    for port in 0..MAX_PER_WAYPOINT as u16 {
        let packet = udp(a(), b(), (40000 + port, 53));
        assert_eq!(forward(&mut table, &packet, 1, now), Forward::Allowed);
    }
    let extra = udp(a(), b(), (50000, 53));
    assert_eq!(forward(&mut table, &extra, 1, now), Forward::Capacity);
    assert_eq!(table.len(), MAX_PER_WAYPOINT);
    // 已有流继续。
    let existing = udp(a(), b(), (40000, 53));
    assert_eq!(forward(&mut table, &existing, 1, now), Forward::Allowed);
    // 另一个途经点有自己的份额。
    let parsed = parse(&extra).unwrap();
    let mut elsewhere = binding(2);
    elsewhere.waypoint = 8;
    assert_eq!(
        table.forward(&parsed, elsewhere, true, now),
        Forward::Allowed
    );
    // 超时项在新建时先回收。
    let later = now + UDP_IDLE;
    assert_eq!(forward(&mut table, &extra, 1, later), Forward::Allowed);

    let mut small = FlowTable::with_pool(Arc::new(AtomicUsize::new(MAX_FLOWS)));
    assert_eq!(forward(&mut small, &extra, 1, now), Forward::Capacity);
    small.pool.store(0, Ordering::Relaxed);
}

#[test]
fn process_pool_is_released_on_drop_and_retirement() {
    let now = Instant::now();
    let pool = Arc::new(AtomicUsize::new(0));
    let mut table = FlowTable::with_pool(Arc::clone(&pool));
    forward(&mut table, &udp(a(), b(), (40001, 53)), 1, now);
    forward(&mut table, &udp(a(), b(), (40002, 53)), 2, now);
    assert_eq!(pool.load(Ordering::Relaxed), 2);
    assert_eq!(table.live_scopes(now), BTreeSet::from([1, 2]));
    table.retire_scope(1);
    assert_eq!(pool.load(Ordering::Relaxed), 1);
    assert_eq!(
        returned(&mut table, &udp(b(), a(), (53, 40001)), 1, now),
        None
    );
    drop(table);
    assert_eq!(pool.load(Ordering::Relaxed), 0);
}

#[test]
fn capacity_refusal_marks_only_unconfirmed_flows() {
    let now = Instant::now();
    let mut table = table();
    let pending = udp(a(), b(), (40001, 53));
    let confirmed = udp(a(), b(), (40002, 53));
    forward(&mut table, &pending, 1, now);
    forward(&mut table, &confirmed, 1, now);
    returned(&mut table, &udp(b(), a(), (53, 40002)), 1, now);
    let wire = |packet: &[u8]| parse(packet).unwrap().flow;
    assert!(table.refuse(&wire(&pending), &binding(1), now));
    assert!(!table.refuse(&wire(&confirmed), &binding(1), now));
    assert!(!table.refuse(&wire(&udp(a(), b(), (40009, 53))), &binding(1), now));
    assert_eq!(forward(&mut table, &pending, 1, now), Forward::Refused);
    assert_eq!(forward(&mut table, &confirmed, 1, now), Forward::Allowed);
    assert_eq!(
        returned(&mut table, &udp(b(), a(), (53, 40001)), 1, now),
        None
    );
}

#[test]
fn new_flows_can_be_held_while_existing_ones_continue() {
    let now = Instant::now();
    let mut table = table();
    let first = udp(a(), b(), (40001, 53));
    forward(&mut table, &first, 1, now);
    let parsed = parse(&udp(a(), b(), (40002, 53))).unwrap();
    assert_eq!(
        table.forward(&parsed, binding(1), false, now),
        Forward::Capacity
    );
    let parsed = parse(&first).unwrap();
    assert_eq!(
        table.forward(&parsed, binding(1), false, now),
        Forward::Allowed
    );
}

#[test]
fn a_changed_scope_does_not_inherit_old_flows() {
    let now = Instant::now();
    let mut table = table();
    let packet = udp(a(), b(), (40001, 53));
    forward(&mut table, &packet, 1, now);
    let reply = udp(b(), a(), (53, 40001));
    assert_eq!(returned(&mut table, &reply, 2, now), None);
    assert_eq!(forward(&mut table, &packet, 2, now), Forward::Allowed);
    assert_eq!(table.len(), 1);
    assert_eq!(returned(&mut table, &reply, 2, now), Some(1));
}

fn icmp_error_v4(inner: &[u8], to: IpAddr) -> Vec<u8> {
    let IpAddr::V4(to) = to else { unreachable!() };
    let quote = &inner[..28.min(inner.len())];
    let total = 20 + 8 + quote.len();
    let mut out = vec![0x45, 0];
    out.extend((total as u16).to_be_bytes());
    out.extend([0, 0, 0, 0, 64, 1, 0, 0, 203, 0, 113, 9]);
    out.extend(to.octets());
    out.extend([3, 1, 0, 0, 0, 0, 0, 0]);
    out.extend(quote);
    out
}

#[test]
fn icmp_errors_correlate_through_their_quote() {
    let now = Instant::now();
    let mut table = table();
    let request = udp(a(), b(), (40001, 53));
    forward(&mut table, &request, 1, now);
    let error = icmp_error_v4(&request, a());
    let (to, flow) = quoted_flow(&error).unwrap();
    assert_eq!(to, a());
    assert_eq!(table.quoted(&flow, &binding(1), now), Some(1));
    assert_eq!(table.quoted(&flow, &binding(2), now), None);
    // 引用不足、非错误类型与分片都不关联。
    assert!(quoted_flow(&error[..40]).is_none());
    let mut echo_reply = error.clone();
    echo_reply[20] = 0;
    assert!(quoted_flow(&echo_reply).is_none());
    let mut redirect = error.clone();
    redirect[20] = 5;
    assert!(quoted_flow(&redirect).is_none());
    let mut fragment = error.clone();
    fragment[6] = 0x20;
    assert!(quoted_flow(&fragment).is_none());
    let other = icmp_error_v4(&udp(a(), b(), (40009, 53)), a());
    let (_, flow) = quoted_flow(&other).unwrap();
    assert_eq!(table.quoted(&flow, &binding(1), now), None);
    // 引用不创建也不刷新流。
    table.expire(now + UDP_IDLE);
    assert!(table.is_empty());
}

#[test]
fn reverse_keeps_the_echo_identifier() {
    let flow = parse(&echo(a(), b(), false, 7)).unwrap().flow;
    let back = reverse(&flow);
    assert_eq!(
        (back.src, back.dst, back.src_port, back.dst_port),
        (b(), a(), 7, 0)
    );
    let flow = parse(&udp(a(), b(), (1, 2))).unwrap().flow;
    let back = reverse(&flow);
    assert_eq!((back.src_port, back.dst_port), (2, 1));
}

#[test]
fn default_route_pins_follow_the_flow_timers_and_are_bounded() {
    let now = Instant::now();
    let mut pins = DefaultPins::default();
    let datagram = |port: u16| parse(&udp(a(), b(), (port, 53))).unwrap();
    assert!(!pins.touch(&datagram(40000), now));
    assert!(pins.pin(&datagram(40000), now));
    // 空闲计时随每个包刷新，超时后不再固定。
    let second = Duration::from_secs(1);
    let almost = now + UDP_IDLE - second;
    assert!(pins.touch(&datagram(40000), almost));
    let again = almost + UDP_IDLE - second;
    assert!(pins.touch(&datagram(40000), again));
    let idle = almost + UDP_IDLE * 2;
    assert!(!pins.touch(&datagram(40000), idle));
    assert!(pins.is_empty());
    // TCP 建连 60 秒，之后的包转为已建立；FIN 后最多再保留 120 秒。
    let syn = parse(&tcp(a(), b(), (41000, 443), TCP_SYN)).unwrap();
    let ack = parse(&tcp(a(), b(), (41000, 443), TCP_ACK)).unwrap();
    let fin = parse(&tcp(a(), b(), (41000, 443), TCP_FIN | TCP_ACK)).unwrap();
    assert!(pins.pin(&syn, now));
    assert!(pins.touch(&ack, now + Duration::from_secs(30)));
    assert!(pins.touch(&ack, now + TCP_SETUP + Duration::from_secs(1)));
    assert!(pins.touch(&fin, now + Duration::from_secs(100)));
    assert!(pins.touch(&ack, now + Duration::from_secs(150)));
    let closed = now + Duration::from_secs(100) + TCP_CLOSING;
    assert!(!pins.touch(&ack, closed));
    // 到期项由 expire 回收。
    assert!(pins.pin(&datagram(40001), now));
    pins.expire(now + UDP_IDLE);
    assert!(pins.is_empty());
    // 表满时不固定新流，已有项不受影响。
    for port in 0..MAX_PINNED as u16 {
        assert!(pins.pin(&datagram(1000 + port), now));
    }
    assert!(!pins.pin(&datagram(60000), now));
    assert!(pins.pin(&datagram(1000), now));
    assert_eq!(pins.len(), MAX_PINNED);
    pins.clear();
    assert!(pins.is_empty());
}

#[test]
fn frozen_flows_drop_both_directions_and_keep_their_timers() {
    let now = Instant::now();
    let mut table = table();
    let request = udp(a(), b(), (40000, 53));
    let answer = udp(b(), a(), (53, 40000));
    assert_eq!(forward(&mut table, &request, 1, now), Forward::Allowed);
    assert_eq!(returned(&mut table, &answer, 1, now), Some(1));
    table.freeze_scope(1);
    let later = now + Duration::from_secs(30);
    assert_eq!(forward(&mut table, &request, 1, later), Forward::Frozen);
    assert_eq!(returned(&mut table, &answer, 1, later), None);
    let original = parse(&request).unwrap().flow;
    assert!(table.quoted(&original, &binding(1), later).is_none());
    table.thaw_scope(1, later);
    assert!(table.quoted(&original, &binding(1), later).is_some());
    table.freeze_scope(1);
    // 冻结不刷新计时：从最后一个有效包起 60 秒后回收。
    assert_eq!(table.len(), 1);
    table.expire(now + UDP_IDLE);
    assert!(table.is_empty());
}

#[test]
fn thawing_resumes_live_flows_and_leaves_other_scopes_alone() {
    let now = Instant::now();
    let mut table = table();
    let first = udp(a(), b(), (40000, 53));
    let other = udp(a(), b(), (40002, 53));
    assert_eq!(forward(&mut table, &first, 1, now), Forward::Allowed);
    assert_eq!(forward(&mut table, &other, 2, now), Forward::Allowed);
    table.freeze_scope(1);
    let later = now + Duration::from_secs(30);
    assert_eq!(forward(&mut table, &other, 2, later), Forward::Allowed);
    table.thaw_scope(1, later);
    assert_eq!(forward(&mut table, &first, 1, later), Forward::Allowed);
    assert_eq!(table.len(), 2, "恢复的是原来的流，不是新建");
}

#[test]
fn flows_that_time_out_while_frozen_are_not_resumed() {
    let now = Instant::now();
    let mut table = table();
    let request = udp(a(), b(), (40000, 53));
    assert_eq!(forward(&mut table, &request, 1, now), Forward::Allowed);
    table.freeze_scope(1);
    table.thaw_scope(1, now + UDP_IDLE + Duration::from_secs(1));
    assert!(table.is_empty());
}

#[test]
fn a_changed_registration_scope_clears_frozen_flows_instead_of_resuming_them() {
    let now = Instant::now();
    let mut table = table();
    let request = udp(a(), b(), (40000, 53));
    assert_eq!(forward(&mut table, &request, 1, now), Forward::Allowed);
    table.freeze_scope(1);
    table.retire_scope(1);
    assert!(table.is_empty());
    table.thaw_scope(1, now);
    // 同一五元组在新范围上只能作为新流建立。
    assert_eq!(forward(&mut table, &request, 2, now), Forward::Allowed);
    assert_eq!(table.len(), 1);
}
