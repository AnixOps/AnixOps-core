//! 子网登记按最终节点的 `external_bridge` 声明放行或拒绝（协议 §17.2.4、§17.2.9）。

use super::*;
use crate::bridge::ExternalBridgeConfig;
use crate::config::{encode_key, WaypointConfig};
use crate::paths::{Answer, REFRESH};
use crate::waypoint::leases::RequestSession;
use crate::waypoint::registration::{Registration, Reply, Target, RPC_REGISTER};
use crate::waypoint::Capabilities;
use serde_json::json;

use crate::node::registration::RegistrationRouteError as Refusal;

const B: u32 = 102;
const SOURCE: u32 = 101;

fn lan() -> IpNet {
    IpNet::parse("192.168.40.0/24").unwrap()
}

/// 0 是 W，2 是通告 `lan()` 的最终节点 B。
fn row() -> Net {
    let mut advertiser = settings("10.144.0.3/24", true);
    advertiser.advertise_subnets = vec![lan()];
    let mut net = Net::with(vec![
        settings("10.144.0.1/24", true),
        settings("10.144.0.2/24", true),
        advertiser,
    ]);
    net.link(0, 1);
    net.link(1, 2);
    net.settle();
    for _ in 0..6 {
        net.tick(Duration::from_secs(1));
    }
    net
}

fn request(destination: &str) -> Registration {
    Registration {
        final_peer_id: B,
        target: Target::Subnet(destination.parse().unwrap()),
        registration_id: 0,
    }
}

fn caps(external_bridge: bool) -> Answer {
    Answer::Capabilities(Capabilities {
        external_bridge,
        bidirectional: false,
        ..Capabilities::local(true)
    })
}

/// 让 W 向 B 发出能力查询并以 `answer` 结束；`at` 晚于上次应答加刷新间隔时可重复使用。
fn ask(node: &mut Node, answer: Answer, at: Instant) {
    let facts = facts!(node);
    node.paths.want_capability(B, SOURCE, &facts);
    let queries = node.paths.take_queries(&facts, at);
    assert!(queries.contains(&B), "能力查询未发出");
    node.paths.answered(B, answer, at);
}

fn route(net: &Net, destination: &str) -> Result<[u8; LEN], Refusal> {
    net.nodes[0].registration_route(SOURCE, request(destination))
}

#[test]
fn a_subnet_registration_follows_the_final_peers_declaration() {
    let mut net = row();
    let key = net.nodes[2].static_public();
    // 声明未知：暂时性，不是拒绝。
    assert_eq!(route(&net, "192.168.40.9"), Err(Refusal::Unavailable));
    let mut at = net.now;
    for (answer, expected) in [
        (Answer::Failed, Err(Refusal::Unavailable)),
        (caps(false), Ok(key)),
        // 没有该服务（错误码 3）：原版节点不可能是桥接节点。
        (Answer::InvalidService, Ok(key)),
        (caps(true), Err(Refusal::Denied)),
        (Answer::Failed, Err(Refusal::Unavailable)),
    ] {
        ask(&mut net.nodes[0], answer, at);
        assert_eq!(route(&net, "192.168.40.9"), expected, "{answer:?}");
        at += REFRESH + Duration::from_secs(60);
    }
}

#[test]
fn the_bridge_check_keeps_every_other_subnet_check() {
    let mut net = row();
    ask(&mut net.nodes[0], caps(false), net.now);
    assert!(route(&net, "192.168.40.9").is_ok());
    // 定向广播、非通告前缀、非最终节点通告的前缀照旧拒绝。
    assert_eq!(route(&net, "192.168.40.255"), Err(Refusal::Denied));
    assert!(route(&net, "192.168.41.9").is_err());
    let other = Registration {
        final_peer_id: SOURCE,
        ..request("192.168.40.9")
    };
    assert_eq!(
        net.nodes[0].registration_route(SOURCE, other),
        Err(Refusal::Denied)
    );
    // 桥接声明不影响主机目标的检查。
    ask(
        &mut net.nodes[0],
        caps(true),
        net.now + REFRESH + Duration::from_secs(1),
    );
    let node = &net.nodes[2];
    let host = Registration {
        final_peer_id: B,
        target: Target::Peer(node.settings.address.address()),
        registration_id: 0,
    };
    assert!(net.nodes[0].registration_route(SOURCE, host).is_ok());
}

#[test]
fn a_registration_asks_for_the_capability_and_is_accepted_after_the_answer() {
    let mut net = row();
    let now = net.now;
    let rng = SystemRandom::new();
    let owner = net.nodes[1].static_public();
    let node = &mut net.nodes[0];
    let grants = serde_json::from_value::<WaypointConfig>(json!({
        "enabled": true,
        "grants": [{"member_key": encode_key(&owner), "to_subnet": lan().to_string()}],
    }))
    .unwrap()
    .validate(&node.settings)
    .unwrap();
    node.set_bidirectional_waypoint(grants.clone(), true, now);
    node.waypoint_authority().replace(grants, now);
    node.waypoint_authority().leases = waypoint::leases::Leases::isolated();
    let session = RequestSession {
        peer: SOURCE,
        namespace: Namespace::Direct,
        generation: 1,
        identity: owner,
    };
    let body = request("192.168.40.9").encode();
    let serve = |node: &mut Node| node.serve_registration(session, RPC_REGISTER, &body, &rng, now);
    // 声明未知：答 RpcError，发起端重试；同时 W 向 B 发起能力查询。
    assert!(matches!(serve(node), Err(RpcError::Other(_))));
    let queries = {
        let facts = facts!(node);
        node.paths.take_queries(&facts, now)
    };
    assert_eq!(queries, vec![B]);
    node.paths.answered(B, caps(false), now);
    let granted = serve(node).unwrap();
    assert!(matches!(Reply::decode(&granted), Some(Reply::Granted(_))));
    // 该登记之后遇到桥接声明：新登记被拒绝。
    ask(node, caps(true), now + REFRESH + Duration::from_secs(1));
    let denied = serve(node).unwrap();
    assert_eq!(Reply::decode(&denied), Some(Reply::Denied));
}

#[test]
fn revalidation_drops_subnet_registrations_once_the_peer_becomes_a_bridge() {
    let mut net = row();
    let now = net.now;
    let owner = net.nodes[1].static_public();
    let destination = net.nodes[2].static_public();
    let mut request = request("192.168.40.9");
    ask(&mut net.nodes[0], caps(false), now);
    let id = {
        let mut authority = net.nodes[0].waypoint_authority();
        authority.leases = waypoint::leases::Leases::isolated();
        match authority.leases.register_bound(
            owner,
            destination,
            request,
            now,
            &SystemRandom::new(),
        ) {
            Some(Reply::Granted(id)) => id,
            _ => panic!("测试登记未成功"),
        }
    };
    request.registration_id = id;
    let held = |net: &Net| {
        net.nodes[0]
            .waypoint_authority()
            .leases
            .has_registration(owner, request, now)
    };
    net.nodes[0].revalidate_registrations(now);
    assert!(held(&net));
    ask(
        &mut net.nodes[0],
        caps(true),
        now + REFRESH + Duration::from_secs(1),
    );
    net.nodes[0].revalidate_registrations(now);
    assert!(!held(&net));
}

#[test]
fn only_a_node_with_an_external_bridge_declares_it() {
    let mut net = row();
    let node = &mut net.nodes[2];
    let declared = |node: &Node| Capabilities::decode(&node.capabilities().encode()).unwrap();
    assert!(!declared(node).external_bridge);
    let section = serde_json::from_value::<ExternalBridgeConfig>(
        json!({"interface": "ext0", "routes": ["192.168.40.0/24"]}),
    )
    .unwrap();
    node.settings.external_bridge = Some(section.validate().unwrap());
    assert!(declared(node).external_bridge);
    // 不转发途经点或没有任何路径时也如实声明，且仍应答能力查询。
    node.settings.waypoint_relay = false;
    assert!(!node.paths_on());
    assert!(declared(node).external_bridge);
    node.settings.external_bridge = None;
    assert!(!declared(node).external_bridge);
}
