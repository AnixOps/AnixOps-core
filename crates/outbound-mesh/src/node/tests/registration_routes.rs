use std::net::Ipv4Addr;

use super::*;

fn register(net: &Net, source: usize, target: usize) -> Registration {
    let node = &net.nodes[target];
    let mut request = Registration {
        final_peer_id: node.local.id,
        target: Target::Peer(node.settings.address.address()),
        registration_id: 0,
    };
    let owner = net.nodes[source].static_public();
    let destination = net.nodes[0].peer_static(request.final_peer_id).unwrap();
    let rng = SystemRandom::new();
    let leases = &mut net.nodes[0].waypoint_authority().leases;
    let reply = leases.register_bound(owner, destination, request, net.now, &rng);
    let Some(Reply::Granted(id)) = reply else {
        panic!("测试登记未成功");
    };
    request.registration_id = id;
    request
}

fn has_registration(net: &Net, source: usize, request: Registration) -> bool {
    net.nodes[0].waypoint_authority().leases.has_registration(
        net.nodes[source].static_public(),
        request,
        net.now,
    )
}

fn publish_address(net: &mut Net, node: usize, ipv4: Option<Ipv4Addr>) {
    let peer = net.nodes[node].local.id;
    let mut info = net.nodes[node].own_info().clone();
    info.ipv4 = ipv4;
    net.nodes[node].sync.set_own(info, net.now);
    for _ in 0..6 {
        net.tick(Duration::from_secs(1));
    }
    assert_eq!(net.nodes[0].sync.info(peer).unwrap().ipv4, ipv4);
}

#[test]
fn conflicting_member_address_revokes_only_its_registration() {
    let mut net = square(true);
    net.nodes[0].waypoint_authority().leases = waypoint::leases::Leases::isolated();
    let changed = register(&net, 3, 2);
    let stable = register(&net, 3, 1);
    net.tick(Duration::from_secs(1));
    assert!(has_registration(&net, 3, changed));
    assert!(has_registration(&net, 3, stable));

    let duplicate = net.nodes[2].own_info().ipv4;
    assert!(duplicate.is_some());
    publish_address(&mut net, 3, duplicate);
    assert!(!has_registration(&net, 3, changed));
    assert!(has_registration(&net, 3, stable));

    publish_address(&mut net, 2, None);
    assert!(!has_registration(&net, 3, changed));
    assert!(has_registration(&net, 3, stable));
}

fn admit_replacement_key(net: &mut Net) -> [u8; LEN] {
    let replacement = KeyPair::generate(&SystemRandom::new()).unwrap().public();
    let mut admitted = net.nodes[0].settings.native_keys.clone().unwrap();
    admitted.push(replacement);
    net.nodes[0].set_native_keys(Some(admitted), net.now);
    replacement
}

fn publish_key(node: &mut Node, sender: u32, peer: u32, key: [u8; LEN], now: Instant) {
    let mut info = node.sync.info(peer).unwrap().clone();
    let address = info.ipv4;
    info.version += 1;
    info.noise_pubkey = key.to_vec();
    let result = node.sync.on_request(
        sender,
        SyncRouteRequest {
            my_peer_id: sender,
            my_session_id: 1,
            peer_infos: vec![info],
            ..SyncRouteRequest::default()
        },
        now,
    );
    assert!(result.error.is_none());
    assert_eq!(node.peer_static(peer), Some(key));
    assert_eq!(node.sync.info(peer).unwrap().ipv4, address);
}

#[test]
fn changed_destination_key_revokes_the_lease_at_the_same_peer_and_address() {
    let mut net = square(true);
    let now = net.now;
    let original = net.nodes[2].static_public();
    let replacement = admit_replacement_key(&mut net);
    net.nodes[0].waypoint_authority().leases = waypoint::leases::Leases::isolated();
    // 延迟上报可能已建立中继会话。此处只复查基于路由通告的目的身份。
    net.nodes[0].sessions = Sessions::new();
    let changed = register(&net, 3, 2);
    let stable = register(&net, 3, 1);
    let peer = changed.final_peer_id;
    let sender = net.nodes[1].id();
    assert!(net.nodes[0].bound_key(peer).is_none());

    for (key, retained) in [(original, true), (replacement, false), (original, false)] {
        let node = &mut net.nodes[0];
        publish_key(node, sender, peer, key, now);
        node.refresh_routes(now);
        assert_eq!(has_registration(&net, 3, changed), retained);
        assert!(has_registration(&net, 3, stable));
    }
}

#[test]
fn a_destination_key_conflicting_with_the_session_invalidates_the_registration() {
    let mut net = square(true);
    let now = net.now;
    let peer = net.nodes[1].id();
    let original = net.nodes[1].static_public();
    let replacement = admit_replacement_key(&mut net);
    let node = &mut net.nodes[0];
    node.waypoint_authority().leases = waypoint::leases::Leases::isolated();
    publish_key(node, peer, peer, replacement, now);
    assert_eq!(node.bound_key(peer), Some(original));

    // 模拟尚待复查、已经绑定新通告公钥的租约。
    let request = register(&net, 3, 1);
    net.nodes[0].refresh_routes(now);
    assert!(!has_registration(&net, 3, request));
}

#[test]
fn removing_admission_and_withdrawing_revoke_before_returning() {
    let mut net = square(true);
    net.nodes[0].waypoint_authority().leases = waypoint::leases::Leases::isolated();
    let refused = register(&net, 1, 2);
    let admitted = register(&net, 3, 2);
    let full = net.nodes[0].settings.native_keys.clone();

    unlist(&mut net, 0, 1);
    assert!(!has_registration(&net, 1, refused));
    assert!(has_registration(&net, 3, admitted));
    net.nodes[0].set_native_keys(full, net.now);
    assert!(!has_registration(&net, 1, refused));
    assert!(has_registration(&net, 3, admitted));

    net.nodes[0].withdraw(net.now, (0, 0));
    assert!(!has_registration(&net, 3, admitted));
}

#[cfg(feature = "mesh-native")]
/// `mesh-native.md` §13.3: once both ends have the native protocol the
/// compatibility connection closes and does not come back.
#[test]
fn a_member_that_got_the_native_protocol_is_refused_from_then_on() {
    let mut net = Net::new(&["10.144.0.1/24", "10.144.0.2/24"], true);
    net.link(0, 1);
    net.settle();
    assert!(net.nodes[0].authenticated_static_key(101).is_some());
    let native = BTreeSet::from([net.nodes[1].static_public()]);
    net.nodes[0].set_native_peers(native, net.now);
    net.settle();
    assert_eq!(net.nodes[0].authenticated_static_key(101), None);
    assert_eq!(net.nodes[0].refused_downgrades(), (1, Some(101)));

    // A new connection, with no native path anywhere, is refused as well.
    net.link(1, 0);
    net.settle();
    assert_eq!(net.nodes[0].authenticated_static_key(101), None);
    assert_eq!(net.nodes[0].refused_downgrades(), (2, Some(101)));

    net.nodes[0].set_native_peers(BTreeSet::new(), net.now);
    net.link(1, 0);
    net.settle();
    assert!(net.nodes[0].authenticated_static_key(101).is_some());
}
