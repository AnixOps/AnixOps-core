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
    let mut authority = net.nodes[0].waypoint_authority();
    let reply = authority
        .leases
        .register(owner, request, net.now, &SystemRandom::new());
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
