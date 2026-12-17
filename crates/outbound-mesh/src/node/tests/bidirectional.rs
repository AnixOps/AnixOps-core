//! 末端途经点数据面：种类 5 去程、回程种类 7、容量错误、撤销与中间途经点转发。

use super::*;
use crate::bidir_wire::{self, ErrorCode, Plain};
use crate::paths::Answer;
use crate::secure::aad;
use crate::waypoint::dataplane::Reason;
use crate::waypoint::leases::{Leases, RequestSession};
use crate::waypoint::nat::testkit::{check, udp};
use crate::waypoint::registration::{Registration, Reply, Revoke, Target, RPC_REVOKE};
use crate::waypoint::Capabilities;

mod initiator;
mod probe;

fn id(index: usize) -> u32 {
    100 + index as u32
}

fn addr(index: usize) -> IpAddr {
    IpAddr::from([10, 144, 0, index as u8 + 1])
}

struct Flow {
    a: usize,
    w: usize,
    b: usize,
    /// 去程依次经过的途经点，最后一个是 W。
    via: Vec<usize>,
    registration: u64,
}

fn confirm(node: &mut Node, peer: u32, now: Instant) {
    let facts = facts!(node);
    node.paths.want_capability(peer, peer, &facts);
    let ids = node.paths.take_queries(&facts, now);
    assert!(ids.contains(&peer), "能力查询未发出");
    let caps = Capabilities {
        version: 1,
        max_waypoints: 6,
        relay: true,
        bidirectional: true,
        external_bridge: false,
    };
    node.paths.answered(peer, Answer::Capabilities(caps), now);
}

/// A 经 `via` 到 W，再到 B；W 上登记 A 到 B 的主机目标。
fn setup(net: Net, a: usize, via: &[usize], b: usize) -> (Net, Flow) {
    setup_with(net, a, via, b, true)
}

/// `confirmed`：末端途经点是否已缓存中间途经点的双向能力。
fn setup_with(mut net: Net, a: usize, via: &[usize], b: usize, confirmed: bool) -> (Net, Flow) {
    let w = *via.last().unwrap();
    let now = net.now;
    if !net.nodes[a].is_neighbour(id(w)) {
        net.nodes[a].call(id(w), CallKind::PathCaps, Vec::new(), now);
        net.nodes[a].wake(&SystemRandom::new(), now);
        net.settle();
    }
    let owner = net.nodes[a].static_public();
    let destination = net.nodes[b].static_public();
    for &hop in via {
        net.nodes[hop].waypoint_authority().config.enabled = true;
    }
    let request = Registration {
        final_peer_id: id(b),
        target: Target::Peer(addr(b)),
        registration_id: 0,
    };
    let reply = {
        let mut authority = net.nodes[w].waypoint_authority();
        authority.leases = Leases::isolated();
        authority
            .leases
            .register_bound(owner, destination, request, now, &SystemRandom::new())
    };
    let Some(Reply::Granted(registration)) = reply else {
        panic!("测试登记未成功");
    };
    if via.len() > 1 {
        confirm(&mut net.nodes[via[0]], id(w), now);
        if confirmed {
            confirm(&mut net.nodes[w], id(via[0]), now);
        }
    }
    let flow = Flow {
        a,
        w,
        b,
        via: via.to_vec(),
        registration,
    };
    (net, flow)
}

fn plain(flow: &Flow) -> Plain {
    Plain {
        kind: bidir_wire::PLAIN_DATA,
        origin: id(flow.a),
        waypoint: id(flow.w),
        destination: id(flow.b),
        registration: flow.registration,
    }
}

/// A 封装一份种类 5 的载荷：内层按与 W 的会话以 `label` 为关联数据加密。
fn seal_forward(net: &mut Net, flow: &Flow, plain: Plain, ip: &[u8], label: &[u8]) -> Vec<u8> {
    let now = net.now;
    let node = &mut net.nodes[flow.a];
    let namespace = if node.is_neighbour(id(flow.w)) {
        Namespace::Direct
    } else {
        Namespace::Relay
    };
    let key = SessionKey {
        namespace,
        network: node.settings.network_name.clone(),
        peer_id: id(flow.w),
    };
    let mut body = plain.encode(ip);
    aad::seal(&mut node.sessions, &key, &mut body, label, now).unwrap();
    let remaining: Vec<u32> = flow.via[1..].iter().map(|hop| id(*hop)).collect();
    bidir_wire::encode_forward(id(flow.a), id(flow.b), &remaining, &body)
}

fn send_forward(net: &mut Net, flow: &Flow, plain: Plain, ip: &[u8], label: &[u8]) {
    let payload = seal_forward(net, flow, plain, ip, label);
    let now = net.now;
    let first = id(flow.via[0]);
    assert!(net.nodes[flow.a].originate(first, packet_type::WAYPOINT, &payload, now));
}

fn drain(net: &mut Net, index: usize) -> Vec<(ConnId, Vec<u8>)> {
    let mut sends = Vec::new();
    while let Some(action) = net.nodes[index].poll_action() {
        if let Action::Send { conn, packet } = action {
            sends.push((conn, packet));
        }
    }
    sends
}

fn feed(net: &mut Net, from: usize, conn: ConnId, packet: &[u8]) -> usize {
    let (to, peer_conn) = net.wires[&(from, conn)];
    net.nodes[to].receive(peer_conn, packet, &SystemRandom::new(), net.now);
    to
}

fn header(packet: &[u8]) -> NodeHeader {
    NodeHeader::decode(packet).unwrap()
}

/// 去程交到 W（跳过中间途经点则由 `settle` 处理），返回 W 发出的包。
fn at_waypoint(net: &mut Net, flow: &Flow) -> Vec<(ConnId, Vec<u8>)> {
    for (conn, packet) in drain(net, flow.a) {
        feed(net, flow.a, conn, &packet);
    }
    drain(net, flow.w)
}

fn delivered(net: &mut Net, index: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(action) = net.nodes[index].poll_action() {
        if let Action::Deliver(packet) = action {
            out.push(packet);
        }
    }
    out
}

fn drops(net: &Net, flow: &Flow, reason: Reason) -> u64 {
    net.nodes[flow.w].bidirectional_drops(reason)
}

fn request(flow: &Flow, port: u16) -> Vec<u8> {
    udp(addr(flow.a), addr(flow.b), (port, 53))
}

/// W 的输出里发往 B 的普通 Data 交给 B，返回 B 本机收到的包。
fn to_destination(net: &mut Net, flow: &Flow, sends: Vec<(ConnId, Vec<u8>)>) -> Vec<Vec<u8>> {
    for (conn, packet) in sends {
        if header(&packet).to == id(flow.b) {
            feed(net, flow.w, conn, &packet);
        }
    }
    delivered(net, flow.b)
}

#[test]
fn forward_is_translated_and_sent_as_plain_data() {
    let (mut net, flow) = setup(three_in_a_row(true), 0, &[1], 2);
    let ip = request(&flow, 5000);
    send_forward(
        &mut net,
        &flow,
        plain(&flow),
        &ip,
        aad::BIDIRECTIONAL_PURPOSE,
    );
    let sends = at_waypoint(&mut net, &flow);
    let received = to_destination(&mut net, &flow, sends);
    assert_eq!(received.len(), 1);
    // 源改为 W 的虚拟地址，目的与端口保持，校验和有效。
    assert_eq!(
        check(&received[0]),
        (addr(1), addr(2), (5000, 53)),
        "转换后的包"
    );
}

#[test]
fn return_data_is_restored_and_sent_to_the_initiator_as_kind_7() {
    let (mut net, flow) = setup(three_in_a_row(true), 0, &[1], 2);
    send_forward(
        &mut net,
        &flow,
        plain(&flow),
        &request(&flow, 5000),
        aad::BIDIRECTIONAL_PURPOSE,
    );
    let sends = at_waypoint(&mut net, &flow);
    let received = to_destination(&mut net, &flow, sends);
    let (_, _, (port, _)) = check(&received[0]);
    let reply = udp(addr(2), addr(1), (53, port));
    let now = net.now;
    net.nodes[2].send_ip(&reply, now).unwrap();
    for (conn, packet) in drain(&mut net, 2) {
        feed(&mut net, 2, conn, &packet);
    }
    let out = drain(&mut net, 1);
    let (_, packet) = out
        .iter()
        .find(|(_, packet)| header(packet).to == id(0))
        .expect("回程应发给 A");
    let inbound = link::open(&mut net.nodes[0].crypto(), id(1), packet, now).unwrap();
    assert_eq!(inbound.header.packet_type, packet_type::WAYPOINT);
    let returned = bidir_wire::decode_return(&inbound.payload).unwrap();
    assert_eq!(
        (returned.origin, returned.destination, returned.registration),
        (id(0), id(2), flow.registration)
    );
    assert_eq!(check(returned.ip), (addr(2), addr(0), (53, 5000)));
    // 回程不再经 W 的自定义路径匹配，也不产生发往 B 的普通包。
    assert!(out.iter().all(|(_, packet)| header(packet).to != id(2)));
}

#[test]
fn invalid_forwards_are_dropped_counted_and_never_translated() {
    let cases: [(&str, Reason); 7] = [
        ("wrong waypoint", Reason::Malformed),
        ("unknown registration", Reason::Registration),
        ("wrong destination", Reason::Malformed),
        ("source of another member", Reason::Scope),
        ("target outside the registration", Reason::Scope),
        ("wrong purpose label", Reason::Session),
        ("gateway sample", Reason::Sample),
    ];
    for (name, reason) in cases {
        let (mut net, flow) = setup(three_in_a_row(true), 0, &[1], 2);
        let mut head = plain(&flow);
        let mut ip = request(&flow, 5000);
        let mut label = aad::BIDIRECTIONAL_PURPOSE;
        match name {
            "wrong waypoint" => head.waypoint = id(2),
            "unknown registration" => head.registration ^= 0xff,
            "wrong destination" => head.destination = id(1) + 5,
            "source of another member" => ip = udp(addr(2), addr(2), (5000, 53)),
            "target outside the registration" => ip = udp(addr(0), addr(1), (5000, 53)),
            "wrong purpose label" => label = b"other",
            _ => head.kind = bidir_wire::PLAIN_SAMPLE,
        }
        // 外层的目的字段随明文头一致，仅改变被检查的一项。
        send_forward(&mut net, &flow, head, &ip, label);
        let sends = at_waypoint(&mut net, &flow);
        let received = to_destination(&mut net, &flow, sends);
        assert!(received.is_empty(), "{name}");
        assert_eq!(drops(&net, &flow, reason), 1, "{name}");
        assert!(net.nodes[1].waypoint_authority().nat.is_empty(), "{name}");
    }
}

#[test]
fn forged_inner_ciphertext_never_ends_the_session() {
    let (mut net, flow) = setup(three_in_a_row(true), 0, &[1], 2);
    // 内层失败只计入丢弃，远超 10 次也不拆除 A–W 会话（裁定 W4）。
    for port in 5000..5012 {
        send_forward(
            &mut net,
            &flow,
            plain(&flow),
            &request(&flow, port),
            b"other",
        );
        let sends = at_waypoint(&mut net, &flow);
        assert!(to_destination(&mut net, &flow, sends).is_empty());
    }
    assert_eq!(drops(&net, &flow, Reason::Session), 12);
    send_forward(
        &mut net,
        &flow,
        plain(&flow),
        &request(&flow, 5100),
        aad::BIDIRECTIONAL_PURPOSE,
    );
    let sends = at_waypoint(&mut net, &flow);
    assert_eq!(to_destination(&mut net, &flow, sends).len(), 1);
}

#[test]
fn a_waypoint_without_the_feature_drops_everything() {
    let (mut net, flow) = setup(three_in_a_row(true), 0, &[1], 2);
    net.nodes[1].waypoint_authority().config.enabled = false;
    send_forward(
        &mut net,
        &flow,
        plain(&flow),
        &request(&flow, 5000),
        aad::BIDIRECTIONAL_PURPOSE,
    );
    let sends = at_waypoint(&mut net, &flow);
    assert!(to_destination(&mut net, &flow, sends).is_empty());
    assert_eq!(drops(&net, &flow, Reason::Disabled), 1);
}

#[test]
fn a_replayed_inner_packet_is_dropped() {
    let (mut net, flow) = setup(three_in_a_row(true), 0, &[1], 2);
    let payload = seal_forward(
        &mut net,
        &flow,
        plain(&flow),
        &request(&flow, 5000),
        aad::BIDIRECTIONAL_PURPOSE,
    );
    let now = net.now;
    // 同一份内层密文装进两个外层包：外层序号各自有效，内层第二次被重放窗口拒绝。
    for _ in 0..2 {
        assert!(net.nodes[0].originate(id(1), packet_type::WAYPOINT, &payload, now));
    }
    for (conn, packet) in drain(&mut net, 0) {
        feed(&mut net, 0, conn, &packet);
    }
    let sends = drain(&mut net, 1);
    assert_eq!(to_destination(&mut net, &flow, sends).len(), 1);
    assert_eq!(drops(&net, &flow, Reason::Session), 1);
    assert_eq!(net.nodes[1].waypoint_authority().nat.len(), 1);
}

#[test]
fn a_full_table_reports_capacity_for_new_flows_only() {
    let (mut net, flow) = setup(three_in_a_row(true), 0, &[1], 2);
    // 新建映射的令牌桶容量为 32：同一时刻第 33 个新流被拒绝。
    for port in 0..33u16 {
        send_forward(
            &mut net,
            &flow,
            plain(&flow),
            &request(&flow, 5000 + port),
            aad::BIDIRECTIONAL_PURPOSE,
        );
    }
    for (conn, packet) in drain(&mut net, 0) {
        feed(&mut net, 0, conn, &packet);
    }
    let sends = drain(&mut net, 1);
    let to_a: Vec<_> = sends
        .iter()
        .filter(|(_, p)| header(p).to == id(0))
        .collect();
    assert_eq!(to_a.len(), 1, "只发一份容量错误");
    let now = net.now;
    let inbound = link::open(&mut net.nodes[0].crypto(), id(1), &to_a[0].1, now).unwrap();
    let error = bidir_wire::decode_error(&inbound.payload).unwrap();
    assert_eq!(error.code, ErrorCode::Capacity);
    assert_eq!(error.registration, flow.registration);
    let original = error.flow.unwrap();
    assert_eq!(
        (original.src, original.dst, original.src_port),
        (addr(0), addr(2), 5032)
    );
    assert_eq!(drops(&net, &flow, Reason::Capacity), 1);
    assert_eq!(to_destination(&mut net, &flow, sends).len(), 32);
    // 已有映射继续转发。
    send_forward(
        &mut net,
        &flow,
        plain(&flow),
        &request(&flow, 5000),
        aad::BIDIRECTIONAL_PURPOSE,
    );
    let sends = at_waypoint(&mut net, &flow);
    assert_eq!(to_destination(&mut net, &flow, sends).len(), 1);
}

#[cfg(feature = "runtime")]
#[test]
fn revocation_stops_both_directions_at_once() {
    let (mut net, flow) = setup(three_in_a_row(true), 0, &[1], 2);
    send_forward(
        &mut net,
        &flow,
        plain(&flow),
        &request(&flow, 5000),
        aad::BIDIRECTIONAL_PURPOSE,
    );
    let sends = at_waypoint(&mut net, &flow);
    let received = to_destination(&mut net, &flow, sends);
    let (_, _, (port, _)) = check(&received[0]);
    let now = net.now;
    net.nodes[1]
        .waypoint_authority()
        .replace(Default::default(), now);
    // 去程：登记已清除。
    send_forward(
        &mut net,
        &flow,
        plain(&flow),
        &request(&flow, 5000),
        aad::BIDIRECTIONAL_PURPOSE,
    );
    let sends = at_waypoint(&mut net, &flow);
    assert!(to_destination(&mut net, &flow, sends).is_empty());
    assert_eq!(drops(&net, &flow, Reason::Disabled), 1);
    // 回程：旧应答命中退役记录，既不交给 A，也不交给本机。
    net.nodes[2]
        .send_ip(&udp(addr(2), addr(1), (53, port)), now)
        .unwrap();
    for (conn, packet) in drain(&mut net, 2) {
        feed(&mut net, 2, conn, &packet);
    }
    assert!(drain(&mut net, 1)
        .iter()
        .all(|(_, p)| header(p).to != id(0)));
    assert!(delivered(&mut net, 1).is_empty());
    assert_eq!(drops(&net, &flow, Reason::Retired), 1);
}

#[test]
fn an_oversize_return_gets_packet_too_big_with_mtu_1360() {
    for (len, fits) in [(1360usize, true), (1361, false)] {
        let (mut net, flow) = setup(three_in_a_row(true), 0, &[1], 2);
        send_forward(
            &mut net,
            &flow,
            plain(&flow),
            &request(&flow, 5000),
            aad::BIDIRECTIONAL_PURPOSE,
        );
        let sends = at_waypoint(&mut net, &flow);
        let received = to_destination(&mut net, &flow, sends);
        let (_, _, (port, _)) = check(&received[0]);
        let mut reply = udp(addr(2), addr(1), (53, port));
        reply.resize(len, 0);
        reply[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        reply[24..26].copy_from_slice(&((len - 20) as u16).to_be_bytes());
        let now = net.now;
        net.nodes[2].send_ip(&reply, now).unwrap();
        for (conn, packet) in drain(&mut net, 2) {
            feed(&mut net, 2, conn, &packet);
        }
        let out = drain(&mut net, 1);
        let to_a = out.iter().filter(|(_, p)| header(p).to == id(0)).count();
        let to_b = out.iter().filter(|(_, p)| header(p).to == id(2)).count();
        assert_eq!((to_a, to_b), if fits { (1, 0) } else { (0, 1) }, "{len}");
        if !fits {
            let (conn, packet) = out.iter().find(|(_, p)| header(p).to == id(2)).unwrap();
            feed(&mut net, 1, *conn, packet);
            let error = delivered(&mut net, 2).remove(0);
            // 需要分片（3/4），源为 W，MTU 1360，引用收到的回包。
            assert_eq!(&error[12..16], &[10, 144, 0, 2]);
            assert_eq!(&error[20..22], &[3, 4]);
            assert_eq!(&error[26..28], &1360u16.to_be_bytes());
            assert_eq!(drops(&net, &flow, Reason::Mtu), 1);
        }
    }
}

#[test]
fn an_intermediate_hop_forwards_the_ciphertext_untouched() {
    // A(0) 经 3 到 W(2)，再到 B(1)。
    let (mut net, flow) = setup(square(true), 0, &[3, 2], 1);
    send_forward(
        &mut net,
        &flow,
        plain(&flow),
        &request(&flow, 5000),
        aad::BIDIRECTIONAL_PURPOSE,
    );
    for (conn, packet) in drain(&mut net, 0) {
        feed(&mut net, 0, conn, &packet);
    }
    // 中间途经点只转发：转发后的外层载荷里仍是 A 封装的同一份密文。
    let relayed: Vec<_> = drain(&mut net, 3)
        .into_iter()
        .filter(|(_, packet)| header(packet).packet_type == packet_type::WAYPOINT)
        .collect();
    assert_eq!(relayed.len(), 1);
    assert_eq!(drops(&net, &flow, Reason::Origin), 0);
    for (conn, packet) in relayed {
        feed(&mut net, 3, conn, &packet);
    }
    let sends = drain(&mut net, 2);
    let received = to_destination(&mut net, &flow, sends);
    assert_eq!(check(&received[0]), (addr(2), addr(1), (5000, 53)));
    // 中间途经点本身不翻译，也没有映射。
    assert!(net.nodes[3].waypoint_authority().nat.is_empty());
}

#[test]
fn an_unconfirmed_previous_hop_or_a_dead_next_hop_is_only_counted() {
    // W 不认识中间途经点的双向能力：丢弃并计数，不回任何错误。
    let (mut net, flow) = setup_with(square(true), 0, &[3, 2], 1, false);
    send_forward(
        &mut net,
        &flow,
        plain(&flow),
        &request(&flow, 5000),
        aad::BIDIRECTIONAL_PURPOSE,
    );
    for (conn, packet) in drain(&mut net, 0) {
        feed(&mut net, 0, conn, &packet);
    }
    for (conn, packet) in drain(&mut net, 3) {
        feed(&mut net, 3, conn, &packet);
    }
    assert_eq!(drops(&net, &flow, Reason::Origin), 1);
    assert!(drain(&mut net, 2)
        .iter()
        .all(|(_, p)| header(p).to != id(0)));
}

fn revoke(net: &mut Net, flow: &Flow, identity: [u8; 32]) {
    let session = RequestSession {
        peer: id(flow.a),
        namespace: Namespace::Direct,
        generation: 1,
        identity,
    };
    let body = Revoke(flow.registration).encode();
    let now = net.now;
    let reply =
        net.nodes[flow.w].serve_registration(session, RPC_REVOKE, &body, &SystemRandom::new(), now);
    assert_eq!(reply, Ok(Vec::new()));
}

fn lease_alive(net: &Net, flow: &Flow) -> bool {
    net.nodes[flow.w]
        .waypoint_authority()
        .leases
        .lookup(flow.registration, net.now)
        .is_some()
}

#[test]
fn revoking_tells_the_initiator_with_a_denied_error_before_the_lease_ends() {
    let (mut net, flow) = setup(three_in_a_row(true), 0, &[1], 2);
    let owner = net.nodes[0].static_public();
    revoke(&mut net, &flow, owner);
    assert!(!lease_alive(&net, &flow));
    let sends = drain(&mut net, flow.w);
    let to_a: Vec<_> = sends
        .iter()
        .filter(|(_, p)| header(p).to == id(0))
        .collect();
    assert_eq!(to_a.len(), 1, "只发一份撤销通知");
    let now = net.now;
    let inbound = link::open(&mut net.nodes[0].crypto(), id(1), &to_a[0].1, now).unwrap();
    let error = bidir_wire::decode_error(&inbound.payload).unwrap();
    assert_eq!(error.code, ErrorCode::Denied);
    assert_eq!(
        (error.origin, error.registration),
        (id(0), flow.registration)
    );
    assert!(error.flow.is_none());
    assert_eq!(drops(&net, &flow, Reason::Revoked), 0);
}

#[test]
fn a_revocation_by_another_identity_neither_clears_nor_notifies() {
    let (mut net, flow) = setup(three_in_a_row(true), 0, &[1], 2);
    revoke(&mut net, &flow, [9; 32]);
    assert!(lease_alive(&net, &flow));
    assert!(drain(&mut net, flow.w)
        .iter()
        .all(|(_, p)| header(p).to != id(0)));
    assert_eq!(drops(&net, &flow, Reason::Revoked), 0);
}

#[test]
fn a_failed_revocation_notice_is_only_counted_and_the_lease_still_ends() {
    let (mut net, flow) = setup(three_in_a_row(true), 0, &[1], 2);
    let owner = net.nodes[0].static_public();
    unlink(&mut net, 0, 1);
    revoke(&mut net, &flow, owner);
    assert!(!lease_alive(&net, &flow));
    assert!(drain(&mut net, flow.w)
        .iter()
        .all(|(_, p)| header(p).to != id(0)));
    assert_eq!(drops(&net, &flow, Reason::Revoked), 1);
}

#[cfg(feature = "runtime")]
#[test]
fn notices_beyond_the_pending_cap_are_counted_as_revoked() {
    use crate::node::registration::MAX_LOST;
    use crate::waypoint::leases::Lost;
    let (net, flow) = setup(three_in_a_row(true), 0, &[1], 2);
    let item = |id| Lost {
        owner: [9; 32],
        destination: 2,
        id,
    };
    let mut authority = net.nodes[1].waypoint_authority();
    authority.record_lost((0..MAX_LOST as u64 + 3).map(item));
    assert_eq!(authority.lost.len(), MAX_LOST);
    drop(authority);
    assert_eq!(drops(&net, &flow, Reason::Revoked), 3);
}

#[cfg(feature = "runtime")]
#[test]
fn replacing_the_grants_tells_the_initiator_with_a_denied_error() {
    let (mut net, flow) = setup(three_in_a_row(true), 0, &[1], 2);
    let now = net.now;
    net.nodes[1]
        .waypoint_authority()
        .replace(Default::default(), now);
    assert!(!lease_alive(&net, &flow));
    net.nodes[1].notify_lost_registrations(now);
    let sends = drain(&mut net, flow.w);
    let to_a: Vec<_> = sends
        .iter()
        .filter(|(_, p)| header(p).to == id(0))
        .collect();
    assert_eq!(to_a.len(), 1);
    let inbound = link::open(&mut net.nodes[0].crypto(), id(1), &to_a[0].1, now).unwrap();
    let error = bidir_wire::decode_error(&inbound.payload).unwrap();
    assert_eq!(
        (error.code, error.registration),
        (ErrorCode::Denied, flow.registration)
    );
    assert!(net.nodes[1].waypoint_authority().lost.is_empty());
}

/// 变更时重验加每包核对等价于发包时重新检查：每次路由、准入、归属变化都在
/// 处理下一包之前同步重验，所以变更之后的第一个包就被拒绝。
#[test]
fn after_an_ownership_change_the_next_packet_is_refused() {
    let (mut net, flow) = setup(three_in_a_row(true), 0, &[1], 2);
    send_forward(
        &mut net,
        &flow,
        plain(&flow),
        &request(&flow, 5000),
        aad::BIDIRECTIONAL_PURPOSE,
    );
    let sends = at_waypoint(&mut net, &flow);
    assert_eq!(to_destination(&mut net, &flow, sends).len(), 1);

    // B 撤下目标地址的通告，W 在处理该同步请求时即重验登记，不等定时器。
    let b = id(flow.b);
    let now = net.now;
    let node = &mut net.nodes[flow.w];
    let mut info = node.sync.info(b).unwrap().clone();
    info.version += 1;
    info.ipv4 = None;
    // 编码沿用接收时的原始字节；清空后才会按修改后的字段编码。
    info.raw.clear();
    let sync = SyncRouteRequest {
        my_peer_id: b,
        my_session_id: 1,
        peer_infos: vec![info],
        ..SyncRouteRequest::default()
    };
    let descriptor = node.descriptor(ROUTE_SERVICE, METHOD_SYNC_ROUTE_INFO);
    let body = RpcRequest {
        request: sync.encode(),
        timeout_ms: 5000,
    }
    .encode();
    node.serve(b, &descriptor, &body, now).unwrap();
    assert!(node.sync.info(b).unwrap().ipv4.is_none());
    assert!(!lease_alive(&net, &flow));

    send_forward(
        &mut net,
        &flow,
        plain(&flow),
        &request(&flow, 5001),
        aad::BIDIRECTIONAL_PURPOSE,
    );
    let sends = at_waypoint(&mut net, &flow);
    assert!(to_destination(&mut net, &flow, sends).is_empty());
    assert_eq!(drops(&net, &flow, Reason::Registration), 1);
}
