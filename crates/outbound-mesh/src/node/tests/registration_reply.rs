use super::*;
use crate::rpc::packet::{split, RpcPacket};
use crate::rpc::reassembly::Call;
use crate::waypoint::leases::RequestSession;
use crate::waypoint::registration::{
    Registration, Reply, Revoke, Target, RPC_REGISTER, RPC_REVOKE,
};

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
    node.leases = waypoint::leases::Leases::isolated();
    let mut request = Registration {
        final_peer_id: 101,
        target: Target::Subnet("198.51.100.8".parse().unwrap()),
        registration_id: 0,
    };
    let Some(Reply::Granted(id)) =
        node.leases
            .register(session.identity, request, registered_at, &rng)
    else {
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
    assert!(node.leases.has_registration(session.identity, request, now));
    let expires = registered_at + Duration::from_secs(60);
    assert!(!node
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
