use core::num::NonZeroU32;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use mesh_native_core::admission::limits::{
    ConnectedTransport, InboundConnections, InitiatorTransport, PendingInitiations,
};
use mesh_native_core::admission::AdmissionConfig;

#[path = "support/source_classification.rs"]
mod source_classification;

use source_classification::EndpointEvidence;

fn peer(value: u32) -> NonZeroU32 {
    NonZeroU32::new(value).unwrap()
}

fn address(value: u16) -> SocketAddr {
    let [high, low] = value.to_be_bytes();
    (Ipv4Addr::new(10, high, low, 1), 1234).into()
}

#[test]
fn initiator_quotas_cover_carrier_peer_and_platform_with_raii_release() {
    let udp = InitiatorTransport::Udp;
    let quic = InitiatorTransport::Connected(ConnectedTransport::Quic);
    let tcp = InitiatorTransport::Connected(ConnectedTransport::Tcp);
    let relay = InitiatorTransport::Relay;
    for (config, capacity) in [
        (AdmissionConfig::DESKTOP, 8),
        (AdmissionConfig::OPENWRT, 8),
        (AdmissionConfig::ANDROID, 4),
        (AdmissionConfig::IOS, 4),
    ] {
        let mut pending = PendingInitiations::new(config);
        let mut permits = vec![pending.try_start(peer(1), udp).unwrap()];
        assert!(pending.try_start(peer(1), udp).is_none());
        permits.push(pending.try_start(peer(1), quic).unwrap());
        permits.push(pending.try_start(peer(1), tcp).unwrap());
        assert!(pending.try_start(peer(1), relay).is_none());
        drop(permits.pop());
        permits.push(pending.try_start(peer(1), relay).unwrap());
        for i in 2..=capacity - 2 {
            permits.push(pending.try_start(peer(i), udp).unwrap());
        }
        assert_eq!(permits.len(), capacity as usize);
        assert!(pending.try_start(peer(capacity), udp).is_none());
        drop(permits.pop());
        assert!(pending.try_start(peer(capacity), udp).is_some());
    }
}

#[test]
fn new_peers_leave_a_quarter_of_the_initiator_pool_for_rekeys() {
    let udp = InitiatorTransport::Udp;
    for (config, capacity) in [(AdmissionConfig::DESKTOP, 8), (AdmissionConfig::IOS, 4)] {
        let mut pending = PendingInitiations::new(config);
        let new = capacity - capacity / 4;
        let mut permits: Vec<_> = (1..=new)
            .map(|i| pending.try_start_new(peer(i), udp).unwrap())
            .collect();
        assert!(pending.try_start_new(peer(new + 1), udp).is_none());
        for i in new + 1..=capacity {
            permits.push(pending.try_start(peer(i), udp).unwrap());
        }
        assert!(pending.try_start(peer(capacity + 1), udp).is_none());
        drop(permits.remove(0));
        assert!(pending.try_start_new(peer(capacity + 1), udp).is_some());
    }
}

#[test]
fn tcp_and_quic_reserve_a_quarter_of_the_openwrt_and_desktop_connection_pools() {
    for (config, capacity) in [
        (AdmissionConfig::DESKTOP, 256),
        (AdmissionConfig::OPENWRT, 64),
    ] {
        for transport in [ConnectedTransport::Tcp, ConnectedTransport::Quic] {
            let mut pool = InboundConnections::new(config, transport).unwrap();
            let reserve = capacity / 4;
            let registrations: Vec<_> = (1..=reserve + 1)
                .map(|n| (address(300 + n).ip(), u32::from(n), true))
                .collect();
            let evidence = EndpointEvidence {
                registered: &registrations,
                ..Default::default()
            };
            let mut permits = Vec::new();
            for n in 1..=capacity - reserve {
                let permit = pool.try_acquire(address(n), &evidence).unwrap();
                assert!(!permit.is_reserved());
                permits.push(permit);
            }
            assert!(pool.try_acquire(address(299), &evidence).is_none());
            for n in 1..=reserve {
                let permit = pool.try_acquire(address(300 + n), &evidence).unwrap();
                assert!(permit.is_reserved());
                permits.push(permit);
            }
            let candidate = address(301 + reserve);
            assert!(pool.try_acquire(candidate, &evidence).is_none());
            drop(permits.pop());
            assert!(pool
                .try_acquire(candidate, &evidence)
                .unwrap()
                .is_reserved());
        }
    }
    assert!(InboundConnections::new(AdmissionConfig::ANDROID, ConnectedTransport::Tcp).is_none());
    assert!(InboundConnections::new(AdmissionConfig::IOS, ConnectedTransport::Quic).is_none());
}

#[test]
fn connection_quota_groups_ipv4_ports_and_ipv6_prefixes() {
    let mut pool =
        InboundConnections::new(AdmissionConfig::OPENWRT, ConnectedTransport::Tcp).unwrap();
    let evidence = EndpointEvidence::default();
    let v4 = |port| SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let v6 = |host| SocketAddr::from((Ipv6Addr::new(0xfd00, 0, 0, 1, 0, 0, 0, host), 44));
    let mut held = Vec::new();
    for n in 1..=4 {
        held.push(pool.try_acquire(v4(n), &evidence).unwrap());
        held.push(pool.try_acquire(v6(n), &evidence).unwrap());
    }
    assert!(pool.try_acquire(v4(5), &evidence).is_none());
    assert!(pool.try_acquire(v6(5), &evidence).is_none());
    let other = SocketAddr::from((Ipv6Addr::new(0xfd00, 0, 0, 2, 0, 0, 0, 1), 44));
    assert!(pool.try_acquire(other, &evidence).is_some());
    drop(held.pop());
    assert!(pool.try_acquire(v6(5), &evidence).is_some());
}

#[test]
fn known_members_and_shared_origins_use_only_their_reserved_shares() {
    let mut pool =
        InboundConnections::new(AdmissionConfig::OPENWRT, ConnectedTransport::Quic).unwrap();
    let mut registrations: Vec<_> = (1..=3).map(|n| (address(n).ip(), 5, true)).collect();
    for number in 10..=14 {
        registrations.push((address(number).ip(), 10, false));
        registrations.push((address(number).ip(), 11, false));
    }
    let evidence = EndpointEvidence {
        registered: &registrations,
        ..Default::default()
    };
    let mut held = Vec::new();
    for n in 1..=3 {
        let permit = pool.try_acquire(address(n), &evidence).unwrap();
        assert_eq!(permit.is_reserved(), n <= 2);
        held.push(permit);
    }
    for n in 10..=14 {
        let permit = pool.try_acquire(address(n), &evidence).unwrap();
        assert_eq!(permit.is_reserved(), n <= 13);
        held.push(permit);
    }
    assert!(!pool
        .try_acquire(address(10), &evidence)
        .unwrap()
        .is_reserved());
}
