use super::*;
use crate::rpc::packet::{split, RpcPacket};
use crate::rpc::reassembly::Call;
use crate::waypoint::leases::RequestSession;
use crate::waypoint::registration::{
    Registration, Reply, Revoke, Target, RPC_REGISTER, RPC_REVOKE,
};

#[path = "registration_routes.rs"]
mod registration_routes;

#[path = "registration_subnet.rs"]
mod registration_subnet;

fn with_direct_and_relay_sessions() -> Net {
    let mut net = three_in_a_row(true);
    net.nodes[0].call(102, CallKind::PathCaps, Vec::new(), net.now);
    net.nodes[0].wake(&SystemRandom::new(), net.now);
    net.settle();
    net.link(0, 2);
    net.settle();
    net
}

fn relayed_request(net: &mut Net, method: u32, request: Vec<u8>) -> Result<Vec<u8>, RpcError> {
    let now = net.now;
    let descriptor = net.nodes[0].descriptor(waypoint::RPC_SERVICE, method);
    let body = RpcRequest {
        request,
        timeout_ms: 5000,
    }
    .encode();
    let piece = split(100, 102, 1, &descriptor, true, &body).remove(0);
    let packet = link::seal(
        &mut net.nodes[0].crypto(),
        100,
        102,
        101,
        packet_type::RPC_REQ,
        &piece.encode(),
        now,
    )
    .unwrap();
    let node = &mut net.nodes[2];
    let arrival = node.next_hop_conn(101, false).unwrap();
    let default = node.next_hop_conn(100, false).unwrap();
    assert_eq!(node.conns[&default].peer, Some(100));
    assert_ne!(arrival, default);
    node.receive(arrival, &packet, &SystemRandom::new(), now);
    let Some(Action::Send { conn, packet }) = node.poll_action() else {
        panic!("应答须沿请求到达的连接发送");
    };
    assert_eq!(conn, arrival);
    let inbound = link::open(&mut net.nodes[0].crypto(), 101, &packet, now).unwrap();
    assert!(inbound.relay_session);
    assert_eq!(inbound.header.packet_type, packet_type::RPC_RESP);
    let reply = RpcPacket::decode(&inbound.payload).unwrap();
    assert_eq!(reply.transaction_id, piece.transaction_id);
    RpcResponse::decode(&reply.body).unwrap().result
}

#[test]
fn registration_and_revoke_reply_follow_the_authenticated_relay() {
    let mut net = with_direct_and_relay_sessions();
    let valid = Registration {
        final_peer_id: 101,
        target: Target::Subnet("198.51.100.8".parse().unwrap()),
        registration_id: 0,
    }
    .encode();
    let mut non_host = valid.clone();
    *non_host.last_mut().unwrap() = 24;
    for (request, expected) in [
        (vec![0x08], Err(RpcError::Decode)),
        (non_host, Ok(Reply::Denied.encode())),
        (valid, Ok(Reply::Unavailable.encode())),
    ] {
        assert_eq!(relayed_request(&mut net, RPC_REGISTER, request), expected);
    }
    assert_eq!(
        relayed_request(&mut net, RPC_REVOKE, Revoke(1).encode()),
        Ok(Vec::new())
    );
    for _ in 0..4 {
        assert_eq!(
            relayed_request(&mut net, RPC_REGISTER, vec![0x08]),
            Err(RpcError::Decode)
        );
    }
    assert_eq!(
        relayed_request(&mut net, RPC_REVOKE, Revoke(1).encode()),
        Err(RpcError::Other("登记请求过于频繁".into()))
    );
    net.nodes[2].settings.waypoint_relay = false;
    for method in [RPC_REGISTER, RPC_REVOKE] {
        assert_eq!(
            relayed_request(&mut net, method, Vec::new()),
            Err(RpcError::InvalidService)
        );
    }
}

#[test]
fn registration_budget_is_shared_across_methods_and_sessions_per_network_member() {
    let mut net = three_in_a_row(true);
    let mut other_settings = net.nodes[2].settings.clone();
    other_settings.network_name = "other".into();
    let mut other = Net::with(vec![other_settings]);
    let rng = SystemRandom::new();
    let registered_at = net.now;
    let now = registered_at + Duration::from_secs(1);
    let session = RequestSession {
        peer: 101,
        namespace: Namespace::Direct,
        generation: 1,
        identity: [1; LEN],
    };
    let relayed = RequestSession {
        peer: 100,
        namespace: Namespace::Relay,
        ..session
    };
    let rekeyed = RequestSession {
        generation: 2,
        ..relayed
    };
    let call = |node: &mut Node, session, method, body: &[u8]| {
        node.serve_registration(session, method, body, &rng, now)
    };
    let node = &mut net.nodes[2];
    node.waypoint_authority().leases = waypoint::leases::Leases::isolated();
    let mut request = Registration {
        final_peer_id: 101,
        target: Target::Subnet("198.51.100.8".parse().unwrap()),
        registration_id: 0,
    };
    let reply =
        node.waypoint_authority()
            .leases
            .register(session.identity, request, registered_at, &rng);
    let Some(Reply::Granted(id)) = reply else {
        panic!("测试登记未成功");
    };
    let fresh = Registration {
        target: Target::Subnet("198.51.100.9".parse().unwrap()),
        ..request
    };
    let duplicate = request.encode();
    request.registration_id = id;
    let renew = request.encode();
    for (incoming, body) in [
        (session, fresh.encode()),
        (relayed, duplicate),
        (rekeyed, renew.clone()),
    ] {
        assert_eq!(
            call(node, incoming, RPC_REGISTER, &body),
            Ok(Reply::Unavailable.encode())
        );
    }
    assert_eq!(
        call(node, session, RPC_REGISTER, &[0x08]),
        Err(RpcError::Decode)
    );
    let unrelated_revoke = Revoke(if id == 1 { 2 } else { 1 }).encode();
    for _ in 0..4 {
        assert_eq!(
            call(node, session, RPC_REVOKE, &unrelated_revoke),
            Ok(Vec::new())
        );
    }
    let limited = Err(RpcError::Other("登记请求过于频繁".into()));
    assert_eq!(call(node, rekeyed, RPC_REGISTER, &renew), limited);
    assert_eq!(
        call(node, relayed, RPC_REVOKE, &Revoke(id).encode()),
        limited
    );
    assert!(node
        .waypoint_authority()
        .leases
        .has_registration(session.identity, request, now));
    let expires = registered_at + Duration::from_secs(60);
    assert!(!node
        .waypoint_authority()
        .leases
        .has_registration(session.identity, request, expires));

    let other_identity = RequestSession {
        identity: [2; LEN],
        ..session
    };
    assert_eq!(
        call(node, other_identity, RPC_REVOKE, &unrelated_revoke),
        Ok(Vec::new())
    );
    assert_eq!(
        call(&mut other.nodes[0], session, RPC_REVOKE, &unrelated_revoke),
        Ok(Vec::new())
    );
}

#[cfg(feature = "runtime")]
#[test]
fn narrowed_grants_apply_before_driver_projection_and_restore_without_revived_leases() {
    use crate::config::{encode_key, WaypointConfig};
    use serde_json::json;

    let mut net = square(true);
    let targets = [1usize, 2].map(|index| {
        let node = &net.nodes[index];
        (node.local.id, node.settings.address.address())
    });
    let owner = net.nodes[0].static_public();
    let peer = net.nodes[0].local.id;
    let node = &mut net.nodes[3];
    let now = net.now;
    let rng = SystemRandom::new();
    let grants = |targets: &[(u32, IpAddr)]| {
        let grants: Vec<_> = targets
            .iter()
            .map(|(_, target)| json!({"member_key": encode_key(&owner), "to_peer": target}))
            .collect();
        serde_json::from_value::<WaypointConfig>(json!({"enabled": true, "grants": grants}))
            .unwrap()
            .validate(&node.settings)
            .unwrap()
    };
    let full = grants(&targets);
    let narrowed = grants(&targets[1..]);
    let [removed, kept] = {
        let mut authority = node.waypoint_authority();
        authority.leases = waypoint::leases::Leases::isolated();
        authority.replace(full.clone(), now);
        targets.map(|(final_peer_id, address)| {
            let mut request = Registration {
                final_peer_id,
                target: Target::Peer(address),
                registration_id: 0,
            };
            let reply = authority.leases.register(owner, request, now, &rng);
            let Some(Reply::Granted(id)) = reply else {
                panic!("测试登记未成功");
            };
            request.registration_id = id;
            request
        })
    };
    node.set_bidirectional_waypoint(full.clone(), true, now);
    // 不作为途经点转发：本机不声明双向能力，授权内的登记经能力检查返回不可用。
    node.settings.waypoint_relay = false;
    node.waypoint_authority().replace(narrowed, now);
    assert_eq!(node.settings.bidirectional_waypoint.grants().len(), 2);
    let session = RequestSession {
        peer,
        namespace: Namespace::Direct,
        generation: 1,
        identity: owner,
    };
    for (request, reply) in [(removed, Reply::Denied), (kept, Reply::Unavailable)] {
        assert_eq!(
            node.serve_registration(session, RPC_REGISTER, &request.encode(), &rng, now),
            Ok(reply.encode()),
        );
    }
    node.set_bidirectional_waypoint(full.clone(), false, now);
    let mut authority = node.waypoint_authority();
    assert_eq!(authority.config.grants().len(), 1);
    authority.replace(full, now);
    assert!(!authority.leases.has_registration(owner, removed, now));
    assert!(authority.leases.has_registration(owner, kept, now));
    authority.replace(Default::default(), now);
    assert!(!authority.leases.has_registration(owner, kept, now));
}

#[test]
fn the_bidirectional_capability_follows_security_relaying_and_the_switch() {
    use crate::config::WaypointConfig;
    use serde_json::json;

    let mut net = three_in_a_row(true);
    let node = &mut net.nodes[2];
    let advertised = |node: &Node| Capabilities::decode(&node.capabilities().encode()).unwrap();
    let enabled = serde_json::from_value::<WaypointConfig>(json!({"enabled": true, "grants": []}))
        .unwrap()
        .validate(&node.settings)
        .unwrap();
    // 开关关闭（缺省）：不声明。
    assert!(!advertised(node).bidirectional);
    // 安全模式、完整节点、两个中转开关都开启时声明；开关随设置立即生效。
    node.settings.bidirectional_waypoint = enabled.clone();
    assert!(node.relays_waypoints());
    assert!(advertised(node).bidirectional);
    assert_eq!(
        node.capabilities().encode().last_chunk::<2>(),
        Some(&[0x20, 1])
    );
    node.settings.bidirectional_waypoint = Default::default();
    assert!(!advertised(node).bidirectional);
    // 不转发途经点（字段 3 为假）：开关打开也不声明。
    node.settings.bidirectional_waypoint = enabled.clone();
    node.settings.waypoint_relay = false;
    assert!(!advertised(node).bidirectional);
    node.settings.waypoint_relay = true;
    // 非安全模式：不声明。
    node.settings.security = SecurityMode::Default;
    assert!(!advertised(node).bidirectional);
}

#[test]
fn a_reply_with_a_stale_or_missing_session_is_discarded() {
    let mut net = with_direct_and_relay_sessions();
    let node = &mut net.nodes[2];
    let now = net.now;
    let key = SessionKey {
        namespace: Namespace::Relay,
        ..node.direct_key(100)
    };
    let current = node.sessions.get(&key).unwrap();
    let session = RequestSession {
        peer: 100,
        namespace: Namespace::Relay,
        generation: current.generation(),
        identity: current.peer_static(),
    };
    let call = Call {
        from_peer: 100,
        transaction_id: 1,
        is_request: true,
        descriptor: node.descriptor(waypoint::RPC_SERVICE, RPC_REVOKE),
        body: Vec::new(),
    };
    let arrival = node.next_hop_conn(101, false).unwrap();
    let stale = RequestSession {
        generation: session.generation.wrapping_add(1),
        ..session
    };
    let queued = node.relays.len();
    let dropped = node.counters.unroutable;
    node.send_registration_reply(&call, arrival, stale, Ok(Vec::new()), now);
    node.sessions.invalidate(&key);
    node.send_registration_reply(&call, arrival, session, Ok(Vec::new()), now);
    assert!(node.poll_action().is_none());
    assert_eq!(node.relays.len(), queued);
    assert_eq!(node.counters.unroutable, dropped + 2);
}

/// 为 `owner` 登记并转换一个包，返回登记编号。
fn translated_registration(node: &Node, owner: [u8; 32], now: Instant) -> u64 {
    use crate::waypoint::nat::testkit::{host4, local4, remote4, udp};
    use crate::waypoint::nat::{translate_forward, Ingress};

    let request = Registration {
        final_peer_id: 7,
        target: Target::Peer(remote4()),
        registration_id: 0,
    };
    let mut guard = node.waypoint_authority();
    let authority = &mut *guard;
    authority.leases = waypoint::leases::Leases::isolated();
    let reply = authority
        .leases
        .register_bound(owner, [9; 32], request, now, &SystemRandom::new());
    let Some(Reply::Granted(id)) = reply else {
        panic!("测试登记未成功");
    };
    let ingress = Ingress {
        sender: owner,
        registration: id,
        initiator: 100,
        local: local4(),
    };
    let mut packet = udp(host4(), remote4(), (5000, 53));
    let owns = |address: IpAddr| address == host4();
    translate_forward(
        &mut authority.nat,
        &authority.leases,
        ingress,
        owns,
        &mut packet,
        now,
    )
    .unwrap();
    assert_eq!(authority.nat.len(), 1);
    id
}

#[test]
fn revoking_a_registration_clears_its_translation_state_before_replying() {
    let mut net = square(true);
    let owner = net.nodes[0].static_public();
    let peer = net.nodes[0].local.id;
    let now = net.now;
    let node = &mut net.nodes[3];
    let id = translated_registration(node, owner, now);
    let session = RequestSession {
        peer,
        namespace: Namespace::Direct,
        generation: 1,
        identity: owner,
    };
    let request = Revoke(id).encode();
    assert_eq!(
        node.serve_registration(session, RPC_REVOKE, &request, &SystemRandom::new(), now),
        Ok(Vec::new())
    );
    let authority = node.waypoint_authority();
    assert_eq!((authority.nat.len(), authority.nat.retired_len()), (0, 1));
}

#[cfg(feature = "runtime")]
#[test]
fn replacing_the_authorization_clears_translation_state_before_returning() {
    let mut net = square(true);
    let owner = net.nodes[0].static_public();
    let now = net.now;
    let node = &mut net.nodes[3];
    translated_registration(node, owner, now);
    let mut authority = node.waypoint_authority();
    authority.replace(Default::default(), now);
    assert_eq!((authority.nat.len(), authority.nat.retired_len()), (0, 1));
}
