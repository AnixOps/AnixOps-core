use super::*;

pub(super) fn is_directed_broadcast(subnet: &IpNet, destination: IpAddr) -> bool {
    destination.is_ipv4()
        && subnet.prefix() < 31
        && subnet.contains(destination)
        && destination != subnet.network()
        && !subnet.is_host(destination)
}

/// 通告子网登记被拒绝的两种情形（§17.2.9）。
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SubnetRefusal {
    /// 永久拒绝，答 `bidirectional_denied`。
    Denied,
    /// 最终节点的外部桥接声明尚未可知，暂时性，发起端重试。
    Unavailable,
}

impl RouteTable {
    pub(super) fn lookup_subnet_by(
        &self,
        destination: IpAddr,
        hops: impl Fn(PeerId) -> Option<u32>,
    ) -> Result<(PeerId, IpNet), Denied> {
        self.peers
            .iter()
            .flat_map(|(&peer, routes)| routes.subnets.iter().map(move |subnet| (peer, subnet)))
            .filter(|(_, subnet)| subnet.contains(destination) && self.routable(subnet))
            .filter_map(|(peer, subnet)| Some((peer, subnet, hops(peer)?)))
            // 依次按最长前缀、最少跳数和最小节点编号排序。
            .min_by_key(|(peer, subnet, hops)| (std::cmp::Reverse(subnet.prefix()), *hops, *peer))
            .map(|(peer, subnet, _)| (peer, *subnet))
            .ok_or(Denied::NoRoute)
    }

    /// 通告子网登记的目的检查（§17.2.9）。`bridge` 是最终节点能力应答的字段 5
    /// （§17.2.4）：`None` 为尚未可知。
    ///
    /// 桥接节点按成员名单做访问控制，经 W 转换后它只看到 W，所以桥接节点通告的
    /// 目的不能凭普通通告放行；`bridge == Some(true)` 一律拒绝。核实桥接名单留到后续版本。
    pub(crate) fn check_advertised_subnet(
        subnet: &IpNet,
        destination: IpAddr,
        bridge: Option<bool>,
    ) -> Result<(), SubnetRefusal> {
        if is_directed_broadcast(subnet, destination) {
            return Err(SubnetRefusal::Denied);
        }
        match bridge {
            Some(false) => Ok(()),
            Some(true) => Err(SubnetRefusal::Denied),
            None => Err(SubnetRefusal::Unavailable),
        }
    }

    pub(crate) fn carries_subnets(&self) -> bool {
        !self.advertised.is_empty()
    }

    pub(crate) fn check_lan_delivery(
        &self,
        destination: IpAddr,
        interfaces: Option<&[IpNet]>,
    ) -> Result<(), Denied> {
        let destination = unmap(destination);
        if self.local.contains(&destination)
            || self.is_flood(destination)
            || !self
                .advertised
                .iter()
                .any(|subnet| subnet.contains(destination))
        {
            return Ok(());
        }
        let interfaces = interfaces.ok_or(Denied::NotForUs)?;
        // 以包含目的地址的最具体接口前缀判定局域网广播。
        let lan = interfaces
            .iter()
            .filter(|subnet| subnet.contains(destination))
            .max_by_key(|subnet| subnet.prefix());
        if lan.is_some_and(|subnet| is_directed_broadcast(subnet, destination)) {
            return Err(Denied::NotForUs);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advertised_subnet_follows_the_final_peers_bridge_declaration_and_rejects_broadcast() {
        let target = "198.51.100.255".parse().unwrap();
        let broad = IpNet::parse("198.51.100.0/24").unwrap();
        let pair = IpNet::parse("198.51.100.254/31").unwrap();
        let host = IpNet::host(target);
        let nearer = PeerId(1);
        let gateway = PeerId(2);
        let mut table = RouteTable::new(&crate::routes::tests::settings(serde_json::Value::Null));
        table.peers.entry(nearer).or_default().subnets = vec![broad, host];
        table.peers.entry(gateway).or_default().subnets = vec![pair];
        let hops = |peer| (peer == gateway).then_some(3);
        assert_eq!(table.lookup_subnet_by(target, hops), Ok((gateway, pair)));
        // 定向广播无论桥接声明如何都被拒绝，且先于「不可用」。
        for bridge in [Some(false), Some(true), None] {
            assert_eq!(
                RouteTable::check_advertised_subnet(&broad, target, bridge),
                Err(SubnetRefusal::Denied)
            );
        }
        // 非广播目的：最终节点不是桥接节点才放行。
        for (subnet, target) in [
            (pair, "198.51.100.254".parse().unwrap()),
            (pair, target),
            (host, target),
            (broad, "198.51.100.0".parse().unwrap()),
            (broad, "198.51.100.8".parse().unwrap()),
        ] {
            let check = |bridge| RouteTable::check_advertised_subnet(&subnet, target, bridge);
            if is_directed_broadcast(&subnet, target) {
                assert_eq!(check(Some(false)), Err(SubnetRefusal::Denied));
                continue;
            }
            assert_eq!(check(Some(false)), Ok(()));
            assert_eq!(
                check(Some(true)),
                Err(SubnetRefusal::Denied)
            );
            assert_eq!(check(None), Err(SubnetRefusal::Unavailable));
        }
    }

    #[test]
    fn lan_guard_uses_interface_boundary_even_for_an_aggregate_or_host_advertisement() {
        let mut table = RouteTable::new(&crate::routes::tests::settings(serde_json::Value::Null));
        table.virtual_subnets = vec![IpNet::parse("192.0.2.0/24").unwrap()];
        let broad = IpNet::parse("198.51.100.0/24").unwrap();
        let interface = IpNet::parse("198.51.100.1/25").unwrap();
        let target = "198.51.100.127".parse().unwrap();
        let host = IpNet::host(target);
        assert_eq!(table.check_lan_delivery(target, Some(&[interface])), Ok(()));
        for advertised in [broad, host] {
            table.advertised = vec![advertised];
            assert_eq!(
                table.check_lan_delivery(target, Some(&[interface])),
                Err(Denied::NotForUs)
            );
        }
        for prefix in [31, 32] {
            let lan = IpNet::new(target, prefix).unwrap();
            assert_eq!(table.check_lan_delivery(target, Some(&[lan])), Ok(()));
            assert_eq!(
                table.check_lan_delivery(target, Some(&[interface, lan])),
                Ok(())
            );
        }
        let virtual_broadcast = "192.0.2.255".parse().unwrap();
        let virtual_subnet = table.virtual_subnets[0];
        table.advertised = vec![virtual_subnet];
        assert_eq!(
            table.check_lan_delivery(virtual_broadcast, Some(&[virtual_subnet])),
            Ok(())
        );
    }
}
