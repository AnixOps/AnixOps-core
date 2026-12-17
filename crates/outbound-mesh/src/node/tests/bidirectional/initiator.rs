//! 双向路径发起端：登记客户端、去程封装、回程与路径错误的接收（协议 §17.2.9）。
//! 节点 0 是发起方 A（ID 100），节点 1 是末端 W（101），节点 2 是目的 B（102）。

use super::*;
use crate::bidir_wire::{self, ErrorCode, Plain};
use crate::node::bidir::{BidirRoute, BidirSend};
use crate::secure::aad;
use crate::waypoint::nat::packet::{parse, Flow, TCP_SYN};
use crate::waypoint::nat::testkit::{ip, tcp, udp};
use crate::waypoint::registration::{Reply, Target};

const A: u32 = 100;
const W: u32 = 101;
const B: u32 = 102;
const ID: u64 = 77;

fn route() -> BidirRoute {
    BidirRoute {
        waypoints: vec![W],
        destination: B,
        revision: 1,
    }
}

fn a_addr() -> IpAddr {
    ip("10.144.0.1")
}

fn b_addr() -> IpAddr {
    ip("10.144.0.3")
}

fn request(port: u16) -> Vec<u8> {
    udp(a_addr(), b_addr(), (port, 53))
}

fn reply(port: u16) -> Vec<u8> {
    udp(b_addr(), a_addr(), (53, port))
}

fn drain(net: &mut Net, node: usize) -> Vec<Action> {
    std::iter::from_fn(|| net.nodes[node].poll_action()).collect()
}

fn send(net: &mut Net, packet: &[u8]) -> BidirSend {
    let now = net.now;
    net.nodes[0].send_bidirectional(&route(), packet, now)
}

/// 发出首包并以 W 的名义授予登记 `ID`，之后 A 视登记为生效。
fn registered() -> Net {
    let mut net = three_in_a_row(true);
    assert_eq!(send(&mut net, &request(40000)), BidirSend::Waiting);
    drain(&mut net, 0);
    grant(&mut net, Reply::Granted(ID));
    net
}

fn grant(net: &mut Net, reply: Reply) {
    let now = net.now;
    let node = &mut net.nodes[0];
    let token = *node.bidir.inflight.keys().next().expect("登记请求在途");
    let (_, session) = node.bidir_session(W).expect("与 W 有会话");
    node.bidir_finish(token, Some(session), Some(reply), now);
}

/// W 解开 A 发来的种类 5：返回明文头与原始 IP 包。
fn open_at_waypoint(net: &mut Net, packet: &[u8]) -> (Plain, Vec<u8>) {
    let now = net.now;
    let inbound = link::open(&mut net.nodes[1].crypto(), A, packet, now).unwrap();
    assert_eq!(inbound.header.packet_type, packet_type::WAYPOINT);
    let forward = bidir_wire::decode_forward(&inbound.payload).unwrap();
    assert_eq!((forward.origin, forward.destination), (A, B));
    let mut sealed = forward.sealed.to_vec();
    let key = net.nodes[1].direct_key(A);
    aad::open(
        &mut net.nodes[1].sessions,
        &key,
        &mut sealed,
        bidir_wire::PLAIN_PURPOSE,
    )
    .unwrap();
    let (plain, ip) = Plain::decode(&sealed).unwrap();
    (plain, ip.to_vec())
}

fn only_send(actions: Vec<Action>) -> Vec<u8> {
    let mut sends = actions.into_iter().filter_map(|action| match action {
        Action::Send { packet, .. } => Some(packet),
        _ => None,
    });
    let packet = sends.next().expect("一个发出的包");
    assert!(sends.next().is_none());
    packet
}

/// 节点 `from` 把一个类型 40 载荷发给 A。
fn to_initiator(net: &mut Net, from: usize, payload: &[u8]) {
    let now = net.now;
    net.nodes[from].originate(A, packet_type::WAYPOINT, payload, now);
    net.settle();
}

fn rejected(net: &Net) -> u64 {
    net.nodes[0].bidirectional_counters().rejected
}

/// 种类 7 载荷，不经编码端校验：用来构造登记或包长非法的回程。
fn ret(origin: u32, destination: u32, registration: u64, ip: &[u8]) -> Vec<u8> {
    let mut out = vec![1, bidir_wire::KIND_RETURN, 0, 0];
    out.extend_from_slice(&origin.to_le_bytes());
    out.extend_from_slice(&destination.to_le_bytes());
    out.extend_from_slice(&registration.to_le_bytes());
    out.extend_from_slice(ip);
    out
}

#[test]
fn registration_runs_over_the_authenticated_session_and_failure_refuses_without_fallback() {
    let mut net = three_in_a_row(true);
    assert_eq!(send(&mut net, &request(40000)), BidirSend::Waiting);
    net.settle();
    // 末端未开启双向能力：登记响应为不可用，原包不改走默认路径。
    assert!(net.nodes[0].bidir.inflight.is_empty());
    assert_eq!(
        send(&mut net, &request(40000)),
        BidirSend::Refused(waypoint::Reason::BidirectionalUnavailable)
    );
    assert!(drain(&mut net, 0).is_empty());
    assert_eq!(net.nodes[0].bidirectional_flows(), 0);
}

#[test]
fn forward_data_is_sealed_for_the_last_waypoint_with_the_purpose_label() {
    let mut net = registered();
    let packet = request(40000);
    assert_eq!(send(&mut net, &packet), BidirSend::Sent);
    let wire = only_send(drain(&mut net, 0));
    // 第一段总长：IP 包长 + 108 + 4n，n = 0。
    assert_eq!(wire.len(), packet.len() + 108);
    let (plain, inner) = open_at_waypoint(&mut net, &wire);
    assert_eq!(inner, packet);
    assert_eq!(
        (
            plain.kind,
            plain.origin,
            plain.waypoint,
            plain.destination,
            plain.registration
        ),
        (bidir_wire::PLAIN_DATA, A, W, B, ID)
    );
    assert_eq!(net.nodes[0].bidirectional_flows(), 1);
}

#[test]
fn syn_mss_is_clamped_to_the_bidirectional_limit() {
    let mut net = registered();
    let mut syn = tcp(a_addr(), b_addr(), (41000, 443), TCP_SYN);
    syn[32] = 0x60;
    syn[40..44].copy_from_slice(&[2, 4, 0x05, 0xb4]);
    assert_eq!(send(&mut net, &syn), BidirSend::Sent);
    let wire = only_send(drain(&mut net, 0));
    let (_, inner) = open_at_waypoint(&mut net, &wire);
    assert_eq!(&inner[40..42], &[2, 4]);
    assert_eq!(
        u16::from_be_bytes([inner[42], inner[43]]),
        bidir_wire::max_mss(0, false).unwrap()
    );
}

#[test]
fn oversize_packets_are_dropped_with_a_rate_limited_icmp_and_no_default_route() {
    let mut net = registered();
    let sized = |len: usize| {
        let mut packet = request(40000);
        packet.resize(len, 0);
        packet[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        packet[24..26].copy_from_slice(&((len - 20) as u16).to_be_bytes());
        packet
    };
    let max = bidir_wire::max_forward_ip(0).unwrap();
    assert_eq!(max, 1316);
    assert_eq!(send(&mut net, &sized(max)), BidirSend::Sent);
    drain(&mut net, 0);
    assert_eq!(send(&mut net, &sized(max + 1)), BidirSend::Dropped);
    let actions = drain(&mut net, 0);
    assert_eq!(actions.len(), 1, "只有一个本地 ICMP 反馈，没有发往网络的包");
    let Some(Action::Deliver(icmp)) = actions.into_iter().next() else {
        panic!("须本地交付需要分片的错误");
    };
    assert_eq!((icmp[20], icmp[21]), (3, 4));
    assert_eq!(u16::from_be_bytes([icmp[26], icmp[27]]), 1316);
    assert_eq!(&icmp[12..16], &[10, 144, 0, 1]);
    // 同一 W 每秒最多一个反馈，超额只计数。
    assert_eq!(send(&mut net, &sized(max + 1)), BidirSend::Dropped);
    assert!(drain(&mut net, 0).is_empty());
    assert_eq!(net.nodes[0].bidirectional_counters().mtu, 2);
    let now = net.now + Duration::from_secs(1);
    let sent = net.nodes[0].send_bidirectional(&route(), &sized(max + 1), now);
    assert_eq!(sent, BidirSend::Dropped);
    assert_eq!(drain(&mut net, 0).len(), 1);
}

#[test]
fn icmp_feedback_draws_on_the_process_wide_error_budget() {
    let mut net = registered();
    let sized = |len: usize| {
        let mut packet = request(40000);
        packet.resize(len, 0);
        packet[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        packet[24..26].copy_from_slice(&((len - 20) as u16).to_be_bytes());
        packet
    };
    let oversize = sized(bidir_wire::max_forward_ip(0).unwrap() + 1);
    // 路径错误已用完本秒的 64 个额度，ICMP 反馈不再有额度，只计数。
    let budget = net.nodes[0].paths.error_budget();
    let now = net.now;
    assert!((0..64).all(|_| budget.take(now)));
    assert_eq!(send(&mut net, &oversize), BidirSend::Dropped);
    assert!(drain(&mut net, 0).is_empty());
    assert_eq!(net.nodes[0].bidirectional_counters().mtu, 1);
    // 另一个节点共用同一预算时同样受限；预算一秒后回满。
    assert!(net.nodes[1].paths.error_budget().take(now));
    net.nodes[1].paths.share_error_budget(budget);
    assert!(!net.nodes[1].paths.error_budget().take(now));
    let later = now + Duration::from_secs(1);
    let sent = net.nodes[0].send_bidirectional(&route(), &oversize, later);
    assert_eq!(sent, BidirSend::Dropped);
    assert_eq!(drain(&mut net, 0).len(), 1);
}

#[test]
fn only_flow_starts_are_sent_and_the_table_is_bounded_per_waypoint() {
    let mut net = registered();
    let orphan = tcp(a_addr(), b_addr(), (42000, 443), 0x10);
    assert_eq!(send(&mut net, &orphan), BidirSend::Dropped);
    assert!(drain(&mut net, 0).is_empty());
    for port in 0..crate::bidir_flow::MAX_PER_WAYPOINT as u16 {
        assert_eq!(send(&mut net, &request(1000 + port)), BidirSend::Sent);
        drain(&mut net, 0);
    }
    // 表满：新流被拒绝且不改走默认路径，已有流照常。
    assert_eq!(
        send(&mut net, &request(9000)),
        BidirSend::Refused(waypoint::Reason::BidirectionalCapacity)
    );
    assert!(drain(&mut net, 0).is_empty());
    assert_eq!(send(&mut net, &request(1000)), BidirSend::Sent);
}

#[test]
fn a_return_from_the_registered_waypoint_is_delivered_after_validation() {
    let mut net = registered();
    assert_eq!(send(&mut net, &request(40000)), BidirSend::Sent);
    drain(&mut net, 0);
    let answer = reply(40000);
    to_initiator(&mut net, 1, &ret(A, B, ID, &answer));
    assert_eq!(net.delivered.last(), Some(&(0, answer)));
    assert_eq!(net.nodes[0].bidirectional_counters().returned, 1);
}

#[test]
fn spoofed_or_unrelated_returns_are_dropped_silently() {
    let mut net = registered();
    send(&mut net, &request(40000));
    drain(&mut net, 0);
    net.link(0, 2);
    net.settle();
    let good = reply(40000);
    // 登记有效的编号，但来自不是末端的节点。
    let before = rejected(&net);
    to_initiator(&mut net, 2, &ret(A, B, ID, &good));
    // 10.144.0.x 是本测试网络的虚拟网段夹具；.9 是网络内没有成员的地址。
    let wrong_remote = udp(ip("10.144.0.9"), a_addr(), (53, 40000));
    let wrong_port = reply(40001);
    let echo_request = udp(b_addr(), a_addr(), (40000, 53));
    let cases = [
        ret(A, B, ID + 1, &good),
        ret(A, B + 1, ID, &good),
        ret(W, B, ID, &good),
        ret(A, B, ID, &wrong_remote),
        ret(A, B, ID, &wrong_port),
        ret(A, B, ID, &echo_request),
        ret(A, B, ID, &good[..10]),
    ];
    for payload in &cases {
        to_initiator(&mut net, 1, payload);
    }
    assert_eq!(rejected(&net), before + 1 + cases.len() as u64);
    assert!(net.delivered.is_empty());
    assert!(net.nodes[0].poll_action().is_none(), "不回错误");
    // 回程超出 1360 字节上限。
    let mut big = good.clone();
    big.resize(1361, 0);
    big[2..4].copy_from_slice(&1361u16.to_be_bytes());
    big[24..26].copy_from_slice(&1341u16.to_be_bytes());
    to_initiator(&mut net, 1, &ret(A, B, ID, &big));
    assert!(net.delivered.is_empty());
    // 同一个合法回包仍可交付。
    to_initiator(&mut net, 1, &ret(A, B, ID, &good));
    assert_eq!(net.delivered.len(), 1);
}

#[test]
fn capacity_error_refuses_new_flows_but_not_confirmed_ones() {
    let mut net = registered();
    send(&mut net, &request(40000));
    send(&mut net, &request(40001));
    drain(&mut net, 0);
    to_initiator(&mut net, 1, &ret(A, B, ID, &reply(40001)));
    let flow = |port: u16| -> Flow { parse(&request(port)).unwrap().flow };
    let error = |port: u16| {
        bidir_wire::encode_error(A, B, ID, ErrorCode::Capacity, Some(&flow(port))).unwrap()
    };
    // 已确认的流不受影响，也不触发保持。
    let before = rejected(&net);
    to_initiator(&mut net, 1, &error(40001));
    assert_eq!(rejected(&net), before + 1);
    assert_eq!(send(&mut net, &request(40002)), BidirSend::Sent);
    drain(&mut net, 0);
    // 尚未确认的流被标记失败，之后拒绝新的双向建流，不回落默认路径。
    to_initiator(&mut net, 1, &error(40000));
    assert_eq!(rejected(&net), before + 1);
    assert_eq!(send(&mut net, &request(40000)), BidirSend::Dropped);
    assert_eq!(
        send(&mut net, &request(40003)),
        BidirSend::Refused(waypoint::Reason::BidirectionalCapacity)
    );
    assert!(drain(&mut net, 0).is_empty());
    assert_eq!(send(&mut net, &request(40001)), BidirSend::Sent);
    // 回落至少 30 秒：临近 30 秒仍拒绝新流，过后可以重新建流。
    let almost = net.now + Duration::from_secs(29);
    let sent = net.nodes[0].send_bidirectional(&route(), &request(40003), almost);
    assert_eq!(
        sent,
        BidirSend::Refused(waypoint::Reason::BidirectionalCapacity)
    );
    let later = net.now + Duration::from_secs(31);
    let sent = net.nodes[0].send_bidirectional(&route(), &request(40003), later);
    assert_eq!(sent, BidirSend::Sent);
}

#[test]
fn path_errors_from_other_nodes_or_for_other_registrations_are_ignored() {
    let mut net = registered();
    send(&mut net, &request(40000));
    drain(&mut net, 0);
    net.link(0, 2);
    net.settle();
    let flow = parse(&request(40000)).unwrap().flow;
    let capacity =
        |id: u64| bidir_wire::encode_error(A, B, id, ErrorCode::Capacity, Some(&flow)).unwrap();
    let denied = bidir_wire::encode_error(A, B, ID, ErrorCode::Denied, None).unwrap();
    to_initiator(&mut net, 2, &capacity(ID));
    to_initiator(&mut net, 2, &denied);
    to_initiator(&mut net, 1, &capacity(ID + 1));
    assert_eq!(rejected(&net), 3);
    assert_eq!(send(&mut net, &request(40003)), BidirSend::Sent);
}

#[test]
fn denied_error_withdraws_the_registration_and_registers_again_later() {
    let mut net = registered();
    send(&mut net, &request(40000));
    drain(&mut net, 0);
    let denied = bidir_wire::encode_error(A, B, ID, ErrorCode::Denied, None).unwrap();
    to_initiator(&mut net, 1, &denied);
    assert_eq!(net.nodes[0].bidirectional_flows(), 0);
    assert_eq!(
        send(&mut net, &request(40000)),
        BidirSend::Refused(waypoint::Reason::BidirectionalDenied)
    );
    // 拒绝后至少 30 秒才重新登记：临近 30 秒仍被拒绝，过后重新登记。
    let almost = net.now + Duration::from_secs(29);
    let sent = net.nodes[0].send_bidirectional(&route(), &request(40000), almost);
    assert_eq!(
        sent,
        BidirSend::Refused(waypoint::Reason::BidirectionalDenied)
    );
    let later = net.now + Duration::from_secs(31);
    let sent = net.nodes[0].send_bidirectional(&route(), &request(40000), later);
    assert_eq!(sent, BidirSend::Waiting);
}

fn no_revoke_calls(net: &Net) -> bool {
    net.nodes[0]
        .calls
        .values()
        .all(|call| !matches!(call.kind, CallKind::BidirRevoke))
}

#[test]
fn an_unavailable_error_freezes_flows_and_resumes_after_the_hold() {
    let mut net = registered();
    assert_eq!(send(&mut net, &request(40000)), BidirSend::Sent);
    drain(&mut net, 0);
    to_initiator(&mut net, 1, &ret(A, B, ID, &reply(40000)));
    assert_eq!(net.delivered.len(), 1);
    net.delivered.clear();
    let unavailable = bidir_wire::encode_error(A, B, ID, ErrorCode::Unavailable, None).unwrap();
    to_initiator(&mut net, 1, &unavailable);
    // 登记与流都保留，也没有撤销请求。
    assert_eq!(net.nodes[0].bidirectional_flows(), 1);
    assert_eq!(net.nodes[0].bidir.tracked.len(), 1);
    assert!(no_revoke_calls(&net));
    drain(&mut net, 0);
    // 冻结流的包被丢弃而不转发，回包同样丢弃；新流被拒绝并交调用方按默认选路。
    assert_eq!(send(&mut net, &request(40000)), BidirSend::Dropped);
    assert_eq!(net.nodes[0].bidirectional_counters().frozen, 1);
    assert_eq!(
        send(&mut net, &request(40001)),
        BidirSend::Refused(waypoint::Reason::BidirectionalUnavailable)
    );
    assert!(drain(&mut net, 0).is_empty());
    let before = rejected(&net);
    to_initiator(&mut net, 1, &ret(A, B, ID, &reply(40000)));
    assert_eq!(rejected(&net), before + 1);
    assert!(net.delivered.is_empty());
    // 保持期内仍冻结；至少 30 秒后登记与范围仍有效即恢复，原流继续，新流可以建立。
    let almost = net.now + Duration::from_secs(29);
    let sent = net.nodes[0].send_bidirectional(&route(), &request(40000), almost);
    assert_eq!(sent, BidirSend::Dropped);
    let later = net.now + Duration::from_secs(31);
    let sent = net.nodes[0].send_bidirectional(&route(), &request(40000), later);
    assert_eq!(sent, BidirSend::Sent);
    let sent = net.nodes[0].send_bidirectional(&route(), &request(40001), later);
    assert_eq!(sent, BidirSend::Sent);
    assert_eq!(net.nodes[0].bidirectional_flows(), 2);
}

#[test]
fn a_frozen_destination_is_reported_as_unavailable_until_it_resumes() {
    use crate::paths::Registration;
    let mut net = registered();
    assert_eq!(send(&mut net, &request(40000)), BidirSend::Sent);
    drain(&mut net, 0);
    let peer = Target::Peer(b_addr());
    let now = net.now;
    assert_eq!(
        net.nodes[0].bidir.registration(peer, now),
        Registration::Registered
    );
    let unavailable = bidir_wire::encode_error(A, B, ID, ErrorCode::Unavailable, None).unwrap();
    to_initiator(&mut net, 1, &unavailable);
    // 冻结期间登记仍保留，但状态汇总不得显示为已登记。
    assert_eq!(net.nodes[0].bidir.tracked.len(), 1);
    assert_eq!(
        net.nodes[0].bidir.registration(peer, now),
        Registration::Refused(waypoint::Reason::BidirectionalUnavailable)
    );
    let almost = now + Duration::from_secs(29);
    assert_eq!(
        net.nodes[0].bidir.registration(peer, almost),
        Registration::Refused(waypoint::Reason::BidirectionalUnavailable)
    );
    // 保持期过后恢复，登记与范围仍有效。
    let later = now + Duration::from_secs(31);
    let sent = net.nodes[0].send_bidirectional(&route(), &request(40000), later);
    assert_eq!(sent, BidirSend::Sent);
    assert_eq!(
        net.nodes[0].bidir.registration(peer, later),
        Registration::Registered
    );
}

#[test]
fn a_flow_frozen_by_an_unavailable_error_is_not_sent_as_data_by_the_fallback_route() {
    let mut net = registered();
    assert_eq!(send(&mut net, &request(40000)), BidirSend::Sent);
    drain(&mut net, 0);
    let unavailable = bidir_wire::encode_error(A, B, ID, ErrorCode::Unavailable, None).unwrap();
    to_initiator(&mut net, 1, &unavailable);
    drain(&mut net, 0);
    let now = net.now;
    let before = default_routed(&net);
    // 路径回落与目的不可用叠加：已转换的流仍冻结丢弃，不改为普通数据包。
    assert!(!net.nodes[0].route_bidirectional_fallback(B, false, &request(40000), now));
    assert!(drain(&mut net, 0).is_empty());
    assert_eq!(default_routed(&net), before);
    assert_eq!(net.nodes[0].bidirectional_counters().frozen, 1);
    assert_eq!(net.nodes[0].bidirectional_flows(), 1);
    // 新流不受影响：按默认选路并固定。
    net.nodes[0].route_bidirectional_fallback(B, false, &request(40001), now);
    assert_eq!(default_routed(&net), before + 1);
}

#[test]
fn denied_during_a_freeze_still_withdraws_without_a_revoke_request() {
    let mut net = registered();
    send(&mut net, &request(40000));
    drain(&mut net, 0);
    let unavailable = bidir_wire::encode_error(A, B, ID, ErrorCode::Unavailable, None).unwrap();
    to_initiator(&mut net, 1, &unavailable);
    assert_eq!(net.nodes[0].bidir.by_registration.len(), 1);
    // 冻结期间收到授权错误：登记与流立即清除，且不再向末端发撤销请求。
    let denied = bidir_wire::encode_error(A, B, ID, ErrorCode::Denied, None).unwrap();
    to_initiator(&mut net, 1, &denied);
    assert_eq!(net.nodes[0].bidirectional_flows(), 0);
    assert!(net.nodes[0].bidir.tracked.is_empty());
    assert!(net.nodes[0].bidir.by_registration.is_empty());
    assert!(net.nodes[0].bidir.frozen.is_empty());
    assert!(no_revoke_calls(&net));
    assert_eq!(
        send(&mut net, &request(40000)),
        BidirSend::Refused(waypoint::Reason::BidirectionalDenied)
    );
}

#[test]
fn the_registration_index_follows_the_tracked_registrations() {
    let mut net = registered();
    assert_eq!(net.nodes[0].bidir.by_registration.len(), 1);
    assert!(net.nodes[0].bidir.by_registration.contains_key(&(W, ID)));
    // 登记编号相同但来自别的节点或目的不符的错误不命中索引。
    let wrong = bidir_wire::encode_error(A, B + 1, ID, ErrorCode::Denied, None).unwrap();
    to_initiator(&mut net, 1, &wrong);
    assert_eq!(rejected(&net), 1);
    let (rng, now) = (SystemRandom::new(), net.now);
    net.nodes[0].set_paths(Vec::new(), &rng, now);
    assert!(net.nodes[0].bidir.by_registration.is_empty());
}

#[test]
fn replacing_the_paths_revokes_registrations_and_clears_flows() {
    let mut net = registered();
    send(&mut net, &request(40000));
    drain(&mut net, 0);
    let (rng, now) = (SystemRandom::new(), net.now);
    net.nodes[0].set_paths(Vec::new(), &rng, now);
    assert_eq!(net.nodes[0].bidirectional_flows(), 0);
    net.settle();
    assert!(net.nodes[0]
        .calls
        .values()
        .all(|call| !matches!(call.kind, CallKind::BidirRevoke)));
    assert!(net.nodes[0].bidir.tracked.is_empty());
}

#[test]
fn targets_follow_the_actual_destination_kind() {
    let mut net = three_in_a_row(true);
    let subnet = udp(a_addr(), ip("198.51.100.8"), (40000, 53));
    assert_eq!(send(&mut net, &subnet), BidirSend::Waiting);
    assert!(net.nodes[0]
        .bidir
        .tracked
        .contains_key(&Target::Subnet(ip("198.51.100.8"))));
    send(&mut net, &request(40000));
    assert!(net.nodes[0]
        .bidir
        .tracked
        .contains_key(&Target::Peer(b_addr())));
}

#[test]
fn unusable_routes_are_rejected_before_any_state_is_created() {
    let mut net = three_in_a_row(true);
    let now = net.now;
    let node = &mut net.nodes[0];
    for waypoints in [vec![], vec![A], vec![W, B], vec![W, W]] {
        let route = BidirRoute {
            waypoints,
            ..route()
        };
        assert_eq!(
            node.send_bidirectional(&route, &request(40000), now),
            BidirSend::Dropped
        );
    }
    let fragment = {
        let mut packet = request(40000);
        packet[6] = 0x20;
        packet
    };
    assert_eq!(
        node.send_bidirectional(&route(), &fragment, now),
        BidirSend::Dropped
    );
    assert!(node.bidir.tracked.is_empty());
}

/// 节点 0 的双向路径 `to_peer` B，经 W（10.144.0.2，本测试网络的夹具地址），
/// 能力确认后离开回落（需 10 秒，§17.2.3）。
fn active_path_net() -> Net {
    let mut net = three_in_a_row(true);
    let rng = SystemRandom::new();
    let path = CustomPath {
        bidirectional: true,
        target: crate::config::PathTarget::Peer(b_addr()),
        via: vec![ip("10.144.0.2")],
    };
    let now = net.now;
    net.nodes[0].set_paths(vec![path], &rng, now);
    // 能力未确认：包走默认路径，不登记。
    net.nodes[0].send_data(B, &request(40000), now);
    assert!(net.nodes[0].bidir.inflight.is_empty());
    // W 声明参与双向路径。
    let caps = Capabilities {
        version: 1,
        max_waypoints: 6,
        relay: true,
        bidirectional: true,
        external_bridge: false,
    };
    net.nodes[0]
        .paths
        .answered(W, Answer::Capabilities(caps), now);
    for _ in 0..12 {
        net.tick(Duration::from_secs(1));
    }
    assert_eq!(net.nodes[0].path_status(net.now)[0].state, "active");
    net
}

fn routed(net: &mut Net, packet: &[u8]) -> bool {
    let now = net.now;
    net.nodes[0].route_bidirectional(B, &route(), packet, now)
}

fn default_routed(net: &Net) -> u64 {
    net.nodes[0].bidirectional_counters().default_route
}

fn sent(net: &Net) -> u64 {
    net.nodes[0].bidirectional_counters().sent
}

#[test]
fn a_bidirectional_path_sends_through_the_initiator_once_its_waypoint_is_confirmed() {
    let mut net = active_path_net();
    // 路径生效前开始的流（夹具里的 40000）已固定为默认选路；新流（40002）在登记
    // 未生效时按默认选路发出（§17.2.9），不丢弃，并发出登记请求。
    let now = net.now;
    net.nodes[0].send_data(B, &request(40002), now);
    assert_eq!(net.nodes[0].bidir.inflight.len(), 1);
    assert_eq!(default_routed(&net), 2);
    assert_eq!(sent(&net), 0);
    // 登记未完成时路径状态显示回落，而不是生效。
    let status = net.nodes[0].path_status(net.now);
    assert_eq!(
        (status[0].state, status[0].reason),
        ("fallback", Some(waypoint::Reason::BidirectionalUnavailable))
    );
    // 登记生效后，新流经 W 转换发送，原流保持默认选路。
    grant(&mut net, Reply::Granted(ID));
    let status = net.nodes[0].path_status(net.now);
    assert_eq!((status[0].state, status[0].reason), ("active", None));
    let now = net.now;
    net.nodes[0].send_data(B, &request(40000), now);
    net.nodes[0].send_data(B, &request(40001), now);
    assert_eq!((default_routed(&net), sent(&net)), (3, 1));
}

#[test]
fn every_non_capacity_refusal_uses_the_default_route() {
    // 登记在途。
    let mut net = three_in_a_row(true);
    routed(&mut net, &request(40000));
    assert_eq!((default_routed(&net), sent(&net)), (1, 0));
    assert_eq!(net.nodes[0].bidir.inflight.len(), 1);

    // 末端拒绝、不可用的登记应答，随后的新流按默认选路。
    for reply in [Reply::Denied, Reply::Unavailable] {
        let mut net = three_in_a_row(true);
        assert_eq!(send(&mut net, &request(40000)), BidirSend::Waiting);
        grant(&mut net, reply);
        let refused = send(&mut net, &request(40001));
        assert!(matches!(refused, BidirSend::Refused(_)), "{refused:?}");
        let before = default_routed(&net);
        routed(&mut net, &request(40002));
        assert_eq!((default_routed(&net), sent(&net)), (before + 1, 0));
    }

    // 已生效的登记被种类 8 的拒绝撤销；不可用只冻结范围（此处尚无流，所以仍按默认选路）。
    for code in [ErrorCode::Denied, ErrorCode::Unavailable] {
        let mut net = registered();
        let error = bidir_wire::encode_error(A, B, ID, code, None).unwrap();
        to_initiator(&mut net, 1, &error);
        let before = default_routed(&net);
        routed(&mut net, &request(40005));
        assert_eq!((default_routed(&net), sent(&net)), (before + 1, 0));
        assert_eq!(net.nodes[0].bidirectional_flows(), 0);
    }

    // 子网目的的登记被拒绝：同样按默认选路。
    let mut net = three_in_a_row(true);
    let subnet = udp(a_addr(), ip("198.51.100.8"), (40000, 53));
    assert_eq!(send(&mut net, &subnet), BidirSend::Waiting);
    grant(&mut net, Reply::Denied);
    routed(&mut net, &subnet);
    assert_eq!((default_routed(&net), sent(&net)), (1, 0));
}

#[test]
fn a_capacity_refusal_still_rejects_new_flows_without_the_default_route() {
    let mut net = registered();
    send(&mut net, &request(40000));
    drain(&mut net, 0);
    let flow = parse(&request(40000)).unwrap().flow;
    let error = bidir_wire::encode_error(A, B, ID, ErrorCode::Capacity, Some(&flow)).unwrap();
    to_initiator(&mut net, 1, &error);
    assert!(!routed(&mut net, &request(40003)));
    assert_eq!(default_routed(&net), 0);
    // 登记本身以容量拒绝时同样不改走默认选路。
    let mut net = three_in_a_row(true);
    assert_eq!(send(&mut net, &request(40000)), BidirSend::Waiting);
    grant(&mut net, Reply::Capacity);
    assert!(!routed(&mut net, &request(40001)));
    assert_eq!(default_routed(&net), 0);
}

#[test]
fn a_flow_started_on_the_default_route_stays_there_after_registration_completes() {
    let mut net = three_in_a_row(true);
    let tcp_syn = tcp(a_addr(), b_addr(), (41000, 443), TCP_SYN);
    let tcp_ack = tcp(a_addr(), b_addr(), (41000, 443), 0x10);
    routed(&mut net, &request(40000));
    routed(&mut net, &tcp_syn);
    assert_eq!((default_routed(&net), sent(&net)), (2, 0));
    assert_eq!(net.nodes[0].bidir.pins.len(), 2);
    grant(&mut net, Reply::Granted(ID));
    // 登记完成后，两条已固定的流仍按默认选路，不使用转换，也不因不是首包而丢弃。
    routed(&mut net, &request(40000));
    routed(&mut net, &tcp_ack);
    assert_eq!((default_routed(&net), sent(&net)), (4, 0));
    assert_eq!(net.nodes[0].bidirectional_flows(), 0);
    // 登记之后开始的流经转换发送。
    assert!(routed(&mut net, &request(40001)));
    assert_eq!((default_routed(&net), sent(&net)), (4, 1));
    assert_eq!(net.nodes[0].bidirectional_flows(), 1);
    // 固定项按流的空闲计时回收，之后同一个五元组按新流处理。
    let idle = net.now + crate::bidir_flow::UDP_IDLE + Duration::from_secs(1);
    net.nodes[0].bidir_round(idle);
    assert_eq!(net.nodes[0].bidir.pins.len(), 1);
    let long = idle + crate::bidir_flow::TCP_ESTABLISHED;
    net.nodes[0].bidir_round(long);
    assert_eq!(net.nodes[0].bidir.pins.len(), 0);
}

#[test]
fn status_shows_denied_and_capacity_held_destinations_as_refused() {
    use crate::paths::Registration;
    use waypoint::Reason;
    let mut net = registered();
    let peer = Target::Peer(b_addr());
    let now = net.now;
    assert_eq!(
        net.nodes[0].bidir.registration(peer, now),
        Registration::Registered
    );
    // 种类 8 的拒绝撤销登记并移除跟踪：仍须显示为被拒绝，而不是未知。
    let denied = bidir_wire::encode_error(A, B, ID, ErrorCode::Denied, None).unwrap();
    to_initiator(&mut net, 1, &denied);
    assert_eq!(
        net.nodes[0].bidir.registration(peer, now),
        Registration::Refused(Reason::BidirectionalDenied)
    );
    // 保持期过后不再显示被拒绝。
    let later = now + Duration::from_secs(31);
    assert_eq!(
        net.nodes[0].bidir.registration(peer, later),
        Registration::Unknown
    );
    // 容量保持期内，已登记的目的不得显示为已登记。
    let mut net = registered();
    send(&mut net, &request(40000));
    let flow = parse(&request(40000)).unwrap().flow;
    let error = bidir_wire::encode_error(A, B, ID, ErrorCode::Capacity, Some(&flow)).unwrap();
    to_initiator(&mut net, 1, &error);
    let now = net.now;
    assert_eq!(
        net.nodes[0].bidir.registration(peer, now),
        Registration::Refused(Reason::BidirectionalCapacity)
    );
    let later = now + Duration::from_secs(31);
    assert_eq!(
        net.nodes[0].bidir.registration(peer, later),
        Registration::Registered
    );
}

#[test]
fn a_flow_started_while_the_path_was_pending_stays_on_the_default_route_after_recovery() {
    // 夹具在路径等待与回落期间发出了 40000 的首包，该流已固定为默认选路。
    let mut net = active_path_net();
    assert_eq!(net.nodes[0].bidir.pins.len(), 1);
    let now = net.now;
    net.nodes[0].send_data(B, &request(40001), now);
    grant(&mut net, Reply::Granted(ID));
    let before = default_routed(&net);
    // 路径回切且登记生效后，两条流仍按默认选路：不改用转换，也没有流表项。
    net.nodes[0].send_data(B, &request(40000), now);
    net.nodes[0].send_data(B, &request(40001), now);
    assert_eq!((default_routed(&net), sent(&net)), (before + 2, 0));
    assert_eq!(net.nodes[0].bidirectional_flows(), 0);
    // 回切之后开始的流经转换发送。
    net.nodes[0].send_data(B, &request(40002), now);
    assert_eq!((default_routed(&net), sent(&net)), (before + 2, 1));
}

#[test]
fn a_translated_flow_is_frozen_not_sent_as_data_while_the_path_is_down() {
    let mut net = registered();
    assert_eq!(send(&mut net, &request(40000)), BidirSend::Sent);
    drain(&mut net, 0);
    assert_eq!(net.nodes[0].bidirectional_flows(), 1);
    let now = net.now;
    // 路径层面回落（W 不可达、无回显等）：已转换的流冻结，包被丢弃。
    let before = default_routed(&net);
    assert!(!net.nodes[0].route_bidirectional_fallback(B, false, &request(40000), now));
    assert!(drain(&mut net, 0).is_empty());
    assert_eq!(net.nodes[0].bidirectional_counters().frozen, 1);
    assert_eq!(default_routed(&net), before);
    assert_eq!(net.nodes[0].bidirectional_flows(), 1);
    assert_eq!(net.nodes[0].bidir.pins.len(), 0);
    // 另一条新流按默认选路并固定。
    net.nodes[0].route_bidirectional_fallback(B, false, &request(40001), now);
    assert_eq!(default_routed(&net), before + 1);
    assert_eq!(net.nodes[0].bidir.pins.len(), 1);
    // 路径恢复后，冻结的流继续经转换发送。
    assert_eq!(send(&mut net, &request(40000)), BidirSend::Sent);
}

#[test]
fn returns_are_not_delivered_while_the_path_is_frozen_and_resume_with_the_path() {
    let mut net = registered();
    assert_eq!(send(&mut net, &request(40000)), BidirSend::Sent);
    drain(&mut net, 0);
    let now = net.now;
    // 路径层面回落：去程丢弃，W 仍在线送来的回包同样不交付（§17.2.9 回落段）。
    assert!(!net.nodes[0].route_bidirectional_fallback(B, false, &request(40000), now));
    let rejected_before = rejected(&net);
    to_initiator(&mut net, 1, &ret(A, B, ID, &reply(40000)));
    assert_eq!(net.nodes[0].bidirectional_counters().returned, 0);
    assert_eq!(rejected(&net), rejected_before + 1);
    assert_eq!(net.nodes[0].bidirectional_flows(), 1);
    // 路径恢复生效：同一登记范围的流解冻，去程与回包都恢复。
    assert_eq!(send(&mut net, &request(40000)), BidirSend::Sent);
    drain(&mut net, 0);
    let answer = reply(40000);
    to_initiator(&mut net, 1, &ret(A, B, ID, &answer));
    assert_eq!(net.delivered.last(), Some(&(0, answer)));
    assert_eq!(net.nodes[0].bidirectional_counters().returned, 1);
}

#[test]
fn a_path_freeze_does_not_thaw_flows_held_by_an_unavailable_error() {
    let mut net = registered();
    assert_eq!(send(&mut net, &request(40000)), BidirSend::Sent);
    drain(&mut net, 0);
    let now = net.now;
    to_initiator(
        &mut net,
        1,
        &bidir_wire::encode_error(A, B, ID, ErrorCode::Unavailable, None).unwrap(),
    );
    assert!(!net.nodes[0].route_bidirectional_fallback(B, false, &request(40000), now));
    // 路径恢复，但末端的保持期未过：流仍冻结，去程丢弃。
    assert_eq!(send(&mut net, &request(40000)), BidirSend::Dropped);
    to_initiator(&mut net, 1, &ret(A, B, ID, &reply(40000)));
    assert_eq!(net.nodes[0].bidirectional_counters().returned, 0);
}

#[test]
fn a_lost_capability_retires_the_translated_flows_before_the_default_route() {
    let mut net = registered();
    assert_eq!(send(&mut net, &request(40000)), BidirSend::Sent);
    drain(&mut net, 0);
    let now = net.now;
    let before = default_routed(&net);
    // 授权撤销或缺少能力：先清除该目的的登记与流，再按默认选路并固定。
    net.nodes[0].route_bidirectional_fallback(B, true, &request(40000), now);
    assert_eq!(net.nodes[0].bidirectional_counters().frozen, 0);
    assert_eq!(default_routed(&net), before + 1);
    assert_eq!(net.nodes[0].bidirectional_flows(), 0);
    assert_eq!(net.nodes[0].bidir.pins.len(), 1);
    assert!(net.nodes[0].bidir.tracked.is_empty());
}

#[test]
fn an_expired_flow_entry_no_longer_counts_as_present() {
    let mut net = registered();
    assert_eq!(send(&mut net, &request(40000)), BidirSend::Sent);
    let flow = parse(&request(40000)).unwrap().flow;
    let now = net.now;
    assert!(net.nodes[0].bidir.flows.has(&flow, now));
    let later = now + crate::bidir_flow::UDP_IDLE;
    assert!(!net.nodes[0].bidir.flows.has(&flow, later));
}

#[test]
fn local_quota_exhaustion_is_reported_as_capacity_and_held() {
    use crate::paths::Registration;
    use waypoint::Reason;
    let mut net = registered();
    for port in 0..crate::bidir_flow::MAX_PER_WAYPOINT as u16 {
        assert_eq!(send(&mut net, &request(1000 + port)), BidirSend::Sent);
    }
    let peer = Target::Peer(b_addr());
    let now = net.now;
    assert_eq!(
        net.nodes[0].bidir.registration(peer, now),
        Registration::Registered
    );
    assert_eq!(
        send(&mut net, &request(9000)),
        BidirSend::Refused(Reason::BidirectionalCapacity)
    );
    // 本地额度耗尽也报告容量回落，并保持 30 秒。
    assert_eq!(
        net.nodes[0].bidir.registration(peer, now),
        Registration::Refused(Reason::BidirectionalCapacity)
    );
    let later = now + Duration::from_secs(31);
    assert_eq!(
        net.nodes[0].bidir.registration(peer, later),
        Registration::Registered
    );
}

#[test]
fn a_refused_send_during_the_capacity_hold_does_not_extend_the_hold() {
    use crate::paths::Registration;
    use waypoint::Reason;
    let mut net = registered();
    for port in 0..crate::bidir_flow::MAX_PER_WAYPOINT as u16 {
        assert_eq!(send(&mut net, &request(1000 + port)), BidirSend::Sent);
    }
    let start = net.now;
    let capacity = BidirSend::Refused(Reason::BidirectionalCapacity);
    let route = route();
    let packet = request(9000);
    assert_eq!(
        net.nodes[0].send_bidirectional(&route, &packet, start),
        capacity
    );
    // A new flow refused at +29 s inside the hold must not push the end past +30 s.
    let almost = start + Duration::from_secs(29);
    assert_eq!(
        net.nodes[0].send_bidirectional(&route, &packet, almost),
        capacity
    );
    let peer = Target::Peer(b_addr());
    assert_eq!(
        net.nodes[0].bidir.registration(peer, almost),
        Registration::Refused(Reason::BidirectionalCapacity)
    );
    let later = start + Duration::from_secs(31);
    assert_eq!(
        net.nodes[0].bidir.registration(peer, later),
        Registration::Registered
    );
}
