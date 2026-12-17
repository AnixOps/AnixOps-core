//! 双向探测（种类 6 与带标志的 Echo）与网关取样（明文种类 9）。
//! 节点 0 是发起方 A，节点 1 是途经点 W，节点 2 是目的 B；方阵里节点 3 是另一条路。

use super::*;
use crate::bidir_probe::SampleState;
use crate::bidir_wire::{EchoRequest, KIND_PROBE};
use crate::node::bidir::{BidirRoute, BidirSend};
use crate::waypoint::{Echo, EchoStatus, Verdict};

fn answer(node: &mut Node, peer: u32, bidirectional: bool, now: Instant) {
    let facts = facts!(node);
    node.paths.want_capability(peer, peer, &facts);
    let ids = node.paths.take_queries(&facts, now);
    assert!(ids.contains(&peer), "能力查询未发出");
    let caps = Capabilities {
        version: 1,
        max_waypoints: 6,
        relay: true,
        bidirectional,
        external_bridge: false,
    };
    node.paths.answered(peer, Answer::Capabilities(caps), now);
}

/// 发起方 A 与途经点 W1（节点 1）互相确认，W1 开启双向途经点。
fn pair(net: &mut Net) {
    let now = net.now;
    net.nodes[1].waypoint_authority().config.enabled = true;
    answer(&mut net.nodes[0], id(1), true, now);
    answer(&mut net.nodes[1], id(0), true, now);
}

/// A 向节点 `first` 发一个种类 6，返回该节点随后发出的包。
fn probe(net: &mut Net, first: usize, remaining: &[u32], token: u64) -> Vec<(ConnId, Vec<u8>)> {
    let now = net.now;
    let payload = bidir_wire::encode_probe(id(0), id(3), remaining, token);
    assert_eq!(payload[1], KIND_PROBE);
    assert!(net.nodes[0].originate(id(first), packet_type::WAYPOINT, &payload, now));
    for (conn, packet) in drain(net, 0) {
        feed(net, 0, conn, &packet);
    }
    drain(net, first)
}

/// `sends` 里发给 A 的带标志 Echo，在 A 处解开。
fn echoes(net: &mut Net, from: usize, sends: &[(ConnId, Vec<u8>)]) -> Vec<Echo> {
    let now = net.now;
    sends
        .iter()
        .filter(|(_, packet)| header(packet).to == id(0))
        .map(|(_, packet)| {
            let inbound = link::open(&mut net.nodes[0].crypto(), id(from), packet, now).unwrap();
            assert_eq!(inbound.header.packet_type, packet_type::WAYPOINT);
            bidir_wire::decode_echo(&inbound.payload).expect("带双向标志的 Echo")
        })
        .collect()
}

fn forwarded_to(sends: &[(ConnId, Vec<u8>)], to: u32) -> usize {
    sends.iter().filter(|(_, p)| header(p).to == to).count()
}

#[test]
fn a_probe_to_the_last_waypoint_is_echoed_with_status_zero_and_the_flag() {
    let mut net = square(true);
    pair(&mut net);
    let sends = probe(&mut net, 1, &[], 42);
    let echoes = echoes(&mut net, 1, &sends);
    assert_eq!(echoes.len(), 1);
    assert_eq!(
        echoes[0],
        Echo {
            origin: id(0),
            destination: id(3),
            waypoint: id(1),
            token: 42,
            status: EchoStatus::Forwarded,
        }
    );
}

#[test]
fn the_echo_status_tells_why_a_probe_was_not_forwarded() {
    let cases = [
        // 下一途经点的查询没有结果：状态 1。
        ("pending", id(2), None, EchoStatus::Pending, 0),
        // 已知不支持双向：状态 2。
        (
            "unsupported",
            id(2),
            Some(false),
            EchoStatus::NotEncapsulable,
            0,
        ),
        // 不在拓扑中：状态 3。
        ("unreachable", 999, None, EchoStatus::Unreachable, 0),
        // 已确认：状态 0，Probe 转给它。
        ("confirmed", id(2), Some(true), EchoStatus::Forwarded, 1),
    ];
    for (name, next, known, status, onward) in cases {
        let mut net = square(true);
        pair(&mut net);
        let now = net.now;
        if let Some(bidirectional) = known {
            answer(&mut net.nodes[1], next, bidirectional, now);
        }
        let sends = probe(&mut net, 1, &[next], 7);
        let echoes = echoes(&mut net, 1, &sends);
        assert_eq!(echoes.len(), 1, "{name}");
        assert_eq!(echoes[0].status, status, "{name}");
        assert_eq!(forwarded_to(&sends, next), onward, "{name}");
    }
}

#[test]
fn probes_that_fail_the_checks_are_dropped_and_counted_without_an_echo() {
    // 本机没有开启双向途经点。
    let mut net = square(true);
    pair(&mut net);
    net.nodes[1].waypoint_authority().config.enabled = false;
    let sends = probe(&mut net, 1, &[], 1);
    assert!(sends.is_empty());
    assert_eq!(net.nodes[1].bidirectional_drops(Reason::Disabled), 1);

    // 外层来源既不是 A，也不是已确认支持双向的途经点。
    let mut net = square(true);
    pair(&mut net);
    let now = net.now;
    let payload = bidir_wire::encode_probe(id(0), id(3), &[], 1);
    assert!(net.nodes[2].originate(id(1), packet_type::WAYPOINT, &payload, now));
    net.settle();
    assert_eq!(net.nodes[1].bidirectional_drops(Reason::Origin), 1);
    assert_eq!(net.nodes[0].paths.counters().refused_echoes, 0);

    // 列表含本机或 A 本身的 Probe 不合法。
    let mut net = square(true);
    pair(&mut net);
    for remaining in [vec![id(1)], vec![id(0)]] {
        let now = net.now;
        let payload = bidir_wire::encode_probe(id(0), id(3), &remaining, 1);
        assert!(net.nodes[0].originate(id(1), packet_type::WAYPOINT, &payload, now));
        net.settle();
    }
    assert_eq!(net.nodes[1].bidirectional_drops(Reason::Malformed), 2);
}

#[test]
fn a_waypoint_that_cannot_reach_the_source_with_type_40_does_not_echo_yet_forwards() {
    let mut net = square(true);
    let now = net.now;
    net.nodes[1].waypoint_authority().config.enabled = true;
    answer(&mut net.nodes[0], id(1), true, now);
    // W 的缓存里没有 A：先发起查询，本次不回显。
    let sends = probe(&mut net, 1, &[], 1);
    assert!(echoes(&mut net, 1, &sends).is_empty());
}

#[test]
fn warm_up_through_two_waypoints_ends_in_ready_and_one_way_state_is_untouched() {
    let mut net = square(true);
    let now = net.now;
    for index in [1, 2] {
        net.nodes[index].waypoint_authority().config.enabled = true;
    }
    for (node, peer) in [(0, 1), (0, 2), (1, 0), (1, 2), (2, 0), (2, 1)] {
        answer(&mut net.nodes[node], id(peer), true, now);
    }
    let waypoints = [id(1), id(2)];
    net.nodes[0].want_bidirectional_probe(id(3), &waypoints, now);
    assert_eq!(
        net.nodes[0].bidirectional_verdict(id(3), &waypoints),
        Some(Verdict::Warming)
    );
    for _ in 0..10 {
        if net.nodes[0].bidirectional_verdict(id(3), &waypoints) == Some(Verdict::Ready) {
            break;
        }
        net.tick(Duration::from_secs(1));
        let now = net.now;
        net.nodes[0].want_bidirectional_probe(id(3), &waypoints, now);
    }
    assert_eq!(
        net.nodes[0].bidirectional_verdict(id(3), &waypoints),
        Some(Verdict::Ready)
    );
    // 单向的探测状态与计数没有被双向 Echo 干扰。
    assert!(net.nodes[0].path_status(net.now).is_empty());
}

#[test]
fn a_waypoint_that_stops_answering_holds_the_sequence() {
    let mut net = square(true);
    pair(&mut net);
    let now = net.now;
    let waypoints = [id(1)];
    net.nodes[0].want_bidirectional_probe(id(3), &waypoints, now);
    for _ in 0..4 {
        net.tick(Duration::from_secs(1));
        let now = net.now;
        net.nodes[0].want_bidirectional_probe(id(3), &waypoints, now);
    }
    assert_eq!(
        net.nodes[0].bidirectional_verdict(id(3), &waypoints),
        Some(Verdict::Ready)
    );
    // W 不再开启双向途经点：Probe 被丢弃，三个 Probe 没有回显后回落。
    net.nodes[1].waypoint_authority().config.enabled = false;
    for _ in 0..60 {
        net.tick(Duration::from_secs(1));
        let now = net.now;
        net.nodes[0].want_bidirectional_probe(id(3), &waypoints, now);
        if matches!(
            net.nodes[0].bidirectional_verdict(id(3), &waypoints),
            Some(Verdict::Held { .. })
        ) {
            break;
        }
    }
    assert!(matches!(
        net.nodes[0].bidirectional_verdict(id(3), &waypoints),
        Some(Verdict::Held { waypoint: 0, .. })
    ));
}

fn route() -> BidirRoute {
    BidirRoute {
        waypoints: vec![id(1)],
        destination: id(2),
        revision: 1,
    }
}

/// A 发出首包以触发登记，再以 W 的名义授予 W 租约里的登记编号。
fn registered(flow: &Flow, net: &mut Net) {
    let now = net.now;
    let packet = udp(addr(0), addr(2), (40000, 53));
    assert_eq!(
        net.nodes[0].send_bidirectional(&route(), &packet, now),
        BidirSend::Waiting
    );
    drain(net, 0);
    let node = &mut net.nodes[0];
    let token = *node.bidir.inflight.keys().next().expect("登记请求在途");
    let (_, session) = node.bidir_session(id(1)).expect("与 W 有会话");
    node.bidir_finish(
        token,
        Some(session),
        Some(Reply::Granted(flow.registration)),
        now,
    );
}

fn sample_request(flow: &Flow) -> EchoRequest {
    EchoRequest {
        source: addr(flow.a),
        destination: addr(flow.b),
        ident: 0x4242,
        seq: 5,
        payload: [1, 2, 3, 4, 5, 6, 7, 8],
    }
}

fn sample_head(flow: &Flow) -> Plain {
    Plain {
        kind: bidir_wire::PLAIN_SAMPLE,
        ..plain(flow)
    }
}

/// A 手工封装一份取样：`probe_destination` 后接 Echo 请求字节。
fn send_sample(net: &mut Net, flow: &Flow, probe_destination: IpAddr, echo: &[u8]) {
    let body = bidir_wire::encode_sample_body(probe_destination, echo);
    send_forward(
        net,
        flow,
        sample_head(flow),
        &body,
        aad::BIDIRECTIONAL_PURPOSE,
    );
}

#[test]
fn a_valid_sample_reaches_only_the_gateway_as_one_translated_echo() {
    let (mut net, flow) = setup(three_in_a_row(true), 0, &[1], 2);
    let echo = bidir_wire::build_echo_request(&sample_request(&flow)).unwrap();
    send_sample(&mut net, &flow, addr(flow.b), &echo);
    let sends = at_waypoint(&mut net, &flow);
    let received = to_destination(&mut net, &flow, sends);
    assert_eq!(received.len(), 1);
    // 源改为 W 的虚拟地址，目的仍是 B，标识符保留，校验和有效。
    assert_eq!(check(&received[0]), (addr(1), addr(2), (0x4242, 0)));
    let seen = bidir_wire::parse_echo_request(&received[0]).unwrap();
    assert_eq!((seen.seq, seen.payload), (5, [1, 2, 3, 4, 5, 6, 7, 8]));
    // 诊断映射与业务映射共用配额，3 秒内等回显。
    assert_eq!(net.nodes[1].waypoint_authority().nat.len(), 1);
    net.nodes[1]
        .waypoint_authority()
        .nat
        .expire(net.now + Duration::from_secs(3));
    assert_eq!(net.nodes[1].waypoint_authority().nat.len(), 0);
}

#[test]
fn samples_failing_any_check_are_dropped_without_a_path_error() {
    let good = |flow: &Flow| sample_request(flow);
    type Mutate = fn(&mut EchoRequest, &Flow);
    let cases: [(&str, IpAddr, Reason, Mutate); 4] = [
        ("原探测目的不是登记目标", addr(1), Reason::Scope, |_, _| {}),
        ("Echo 目的不是 B", addr(2), Reason::Scope, |r, _| {
            r.destination = IpAddr::from([10, 144, 0, 77]);
        }),
        ("源不属于 A", addr(2), Reason::Scope, |r, _| {
            r.source = IpAddr::from([10, 144, 0, 2]);
        }),
        ("地址族不符", addr(2), Reason::Scope, |r, _| {
            r.source = "2001:db8::1".parse().unwrap();
            r.destination = "2001:db8::2".parse().unwrap();
        }),
    ];
    for (name, probe_destination, reason, mutate) in cases {
        let (mut net, flow) = setup(three_in_a_row(true), 0, &[1], 2);
        let mut request = good(&flow);
        mutate(&mut request, &flow);
        let echo = bidir_wire::build_echo_request(&request).unwrap();
        send_sample(&mut net, &flow, probe_destination, &echo);
        let sends = at_waypoint(&mut net, &flow);
        assert!(
            sends.iter().all(|(_, p)| header(p).to != id(flow.a)),
            "{name}"
        );
        assert!(to_destination(&mut net, &flow, sends).is_empty(), "{name}");
        assert_eq!(drops(&net, &flow, reason), 1, "{name}");
        assert!(net.nodes[1].waypoint_authority().nat.is_empty(), "{name}");
    }
    // 不是严格的 Echo 请求：多一个字节、改动校验和、不是 Echo。
    let (mut net, flow) = setup(three_in_a_row(true), 0, &[1], 2);
    let echo = bidir_wire::build_echo_request(&sample_request(&flow)).unwrap();
    let mut longer = echo.clone();
    longer.push(0);
    let mut broken = echo.clone();
    broken[22] ^= 1;
    let udp_packet = udp(addr(0), addr(2), (1000, 53));
    for bytes in [longer, broken, udp_packet] {
        send_sample(&mut net, &flow, addr(flow.b), &bytes);
        let sends = at_waypoint(&mut net, &flow);
        assert!(to_destination(&mut net, &flow, sends).is_empty());
    }
    assert_eq!(drops(&net, &flow, Reason::Sample), 3);
    // 同一个 Echo 在映射存活期间不能重复发送。
    send_sample(&mut net, &flow, addr(flow.b), &echo);
    let sends = at_waypoint(&mut net, &flow);
    assert_eq!(to_destination(&mut net, &flow, sends).len(), 1);
    send_sample(&mut net, &flow, addr(flow.b), &echo);
    let sends = at_waypoint(&mut net, &flow);
    assert!(to_destination(&mut net, &flow, sends).is_empty());
    assert_eq!(drops(&net, &flow, Reason::Sample), 4);
}

#[test]
fn the_initiator_samples_the_gateway_and_matches_only_the_exact_echo_reply() {
    let (mut net, flow) = setup(three_in_a_row(true), 0, &[1], 2);
    registered(&flow, &mut net);
    let now = net.now;
    // 没有生效的登记、或途经点不符时不发取样。
    let other = BidirRoute {
        waypoints: vec![id(2)],
        ..route()
    };
    assert!(net.nodes[0]
        .start_gateway_sample(&other, addr(2), now)
        .is_none());
    let sample = net.nodes[0]
        .start_gateway_sample(&route(), addr(2), now)
        .expect("取样已发出");
    assert_eq!(
        net.nodes[0].gateway_sample_state(sample, now),
        SampleState::Waiting
    );
    net.settle();
    let request = net
        .delivered
        .iter()
        .find(|(index, _)| *index == 2)
        .map(|(_, packet)| bidir_wire::parse_echo_request(packet).expect("Echo 请求"))
        .expect("B 收到取样");
    assert_eq!((request.source, request.destination), (addr(1), addr(2)));
    net.delivered.clear();

    // 载荷被改动的回显：W 的诊断映射不接受，A 也不会匹配。
    let wrong = EchoRequest {
        payload: [0; 8],
        ..request
    };
    net.nodes[2]
        .send_ip(&bidir_wire::build_echo_reply(&wrong).unwrap(), now)
        .unwrap();
    net.settle();
    assert_eq!(drops(&net, &flow, Reason::Sample), 1);
    assert_eq!(
        net.nodes[0].gateway_sample_state(sample, now),
        SampleState::Waiting
    );

    // 精确的回显：经种类 7 返还，A 匹配，不交给本机，诊断映射被消费。
    net.nodes[2]
        .send_ip(&bidir_wire::build_echo_reply(&request).unwrap(), now)
        .unwrap();
    net.settle();
    assert_eq!(
        net.nodes[0].gateway_sample_state(sample, now),
        SampleState::Matched
    );
    assert!(net.delivered.iter().all(|(index, _)| *index != 0));
    assert_eq!(net.nodes[1].waypoint_authority().nat.len(), 0);

    // 重复的回显被丢弃（命中退役记录），也不会再次匹配。
    net.nodes[2]
        .send_ip(&bidir_wire::build_echo_reply(&request).unwrap(), now)
        .unwrap();
    net.settle();
    assert_eq!(drops(&net, &flow, Reason::Retired), 1);
}

#[test]
fn an_unanswered_sample_is_missed_after_three_seconds_and_sends_no_path_error() {
    let (mut net, flow) = setup(three_in_a_row(true), 0, &[1], 2);
    registered(&flow, &mut net);
    let now = net.now;
    let sample = net.nodes[0]
        .start_gateway_sample(&route(), addr(2), now)
        .expect("取样已发出");
    net.settle();
    let later = now + Duration::from_secs(3);
    assert_eq!(
        net.nodes[0].gateway_sample_state(sample, later),
        SampleState::Missed
    );
    assert_eq!(net.nodes[0].bidirectional_counters().rejected, 0);
    net.nodes[0].cancel_gateway_sample(sample);
    assert_eq!(
        net.nodes[0].gateway_sample_state(sample, now),
        SampleState::Missed
    );
}
