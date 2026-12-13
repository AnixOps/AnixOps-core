use super::*;
use std::net::Ipv4Addr;

#[path = "relay_switch.rs"]
mod relay_switch;

fn lan() -> IpNet {
    IpNet::parse("203.0.113.1/24").unwrap()
}

fn virtual_ipv4(node: &Node) -> Ipv4Addr {
    let IpAddr::V4(address) = node.settings.address.address() else {
        panic!("测试节点须配置 IPv4 虚拟地址");
    };
    address
}

fn expect_data(net: &mut Net, destination: Ipv4Addr, delivered: bool) {
    let target = net.nodes[2].local.id;
    let before = net.nodes[2].counters().refused_incoming;
    let source = virtual_ipv4(&net.nodes[0]);
    let packet = ipv4_packet(source.octets(), destination.octets());
    // 文档用网段不进入成员间的路由通告，直接经既有会话送达普通 Data。
    assert!(net.nodes[0].send_data(target, &packet, net.now));
    net.settle();
    let expected = delivered.then_some((2, packet));
    let actual = std::mem::take(&mut net.delivered);
    assert_eq!(actual.as_slice(), expected.as_slice(), "{destination}");
    assert_eq!(
        net.nodes[2].counters().refused_incoming,
        before + u64::from(!delivered),
        "{destination}"
    );
}

#[test]
fn subnet_delivery_waits_for_a_successful_interface_read() {
    let mut net = three_in_a_row(false);
    let own = virtual_ipv4(&net.nodes[2]);
    let host_bits = u32::MAX >> net.nodes[2].settings.address.prefix();
    let flood = Ipv4Addr::from(u32::from(own) | host_bits);
    net.nodes[2].routes.set_advertised(vec![lan().trunc()]);
    let host = "203.0.113.9".parse().unwrap();
    let broadcast = "203.0.113.255".parse().unwrap();

    expect_data(&mut net, host, false);
    expect_data(&mut net, broadcast, false);
    expect_data(&mut net, own, true);
    expect_data(&mut net, flood, true);

    net.nodes[2].set_local_networks(&[]);
    expect_data(&mut net, host, true);
}

#[test]
fn other_instances_claims_do_not_define_lan_broadcasts() {
    let mut net = three_in_a_row(false);
    net.nodes[2].routes.set_advertised(vec![lan().trunc()]);
    let claim = IpNet::parse("203.0.113.0/25").unwrap();
    let host = "203.0.113.127".parse().unwrap();
    let broadcast = "203.0.113.255".parse().unwrap();

    net.nodes[2].set_local_networks_with_claims(&[lan()], &[claim]);
    expect_data(&mut net, host, true);
    expect_data(&mut net, broadcast, false);

    net.nodes[2].set_local_networks(&[lan()]);
    expect_data(&mut net, host, true);
    expect_data(&mut net, broadcast, false);
}

#[test]
fn other_instances_claims_preserve_local_route_conflicts() {
    let mut net = three_in_a_row(false);
    let peer = PeerId(net.nodes[0].local.id);
    let node = &mut net.nodes[2];
    let prefix = group();
    node.routes.set_peer(peer, &[], &[prefix]);
    assert_eq!(node.routes.system_routes(), [prefix]);

    node.set_local_networks_with_claims(&[], &[prefix]);
    assert_eq!(node.routes.local_conflicts(), [(peer, prefix)]);
    assert!(node.routes.system_routes().is_empty());

    node.set_foreign_routes(&[prefix]);
    assert!(node.foreign_overlaps().is_empty());
    node.set_route_overrides(&[prefix]);
    assert_eq!(node.routes.system_routes(), [prefix]);

    node.set_route_overrides(&[]);
    node.set_local_networks(&[]);
    assert_eq!(node.foreign_overlaps(), [prefix]);
}
