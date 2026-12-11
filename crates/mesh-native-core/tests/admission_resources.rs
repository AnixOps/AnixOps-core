//! §17 V25 platform limits, quota attribution and token borrowing.
use mesh_native_core::admission::resources::{AdmissionConfig, Resources};
use mesh_native_core::admission::{Known, Source};
use mesh_native_core::MonoMs;
use std::net::{Ipv4Addr, SocketAddr};

fn address(subnet: u8, host: u8) -> SocketAddr {
    (Ipv4Addr::new(192, 0, subnet, host), 2090).into()
}

fn udp(subnet: u8, host: u8) -> Source {
    Source::Udp(address(subnet, host))
}

fn relay(peer: u32, session: u32, src_node: u32) -> Source {
    Source::Forwarded {
        peer,
        session,
        src_node,
    }
}

#[test]
fn reservations_follow_member_across_addresses_and_transports() {
    for (platform, pool, per_peer) in [
        (AdmissionConfig::DESKTOP, 64, 2),
        (AdmissionConfig::OPENWRT, 32, 2),
        (AdmissionConfig::ANDROID, 16, 1),
        (AdmissionConfig::IOS, 8, 1),
    ] {
        let mut r = Resources::new(platform);
        assert_eq!(r.pool_limit(), pool);
        let peer = Known::Member(7);
        let mut slots = Vec::new();
        for (i, source) in [udp(0, 1), Source::Tcp(address(1, 2)), relay(7, 4, 1)]
            .into_iter()
            .enumerate()
        {
            let permit = r.admit_slot(MonoMs(0), source, peer, true).unwrap();
            assert_eq!(permit.is_reserved(), i < per_peer);
            slots.push(permit);
        }
        slots.clear();
        assert_eq!(r.occupied(), 0);
        for i in 0..pool - pool / 4 {
            slots.push(
                r.admit_slot(MonoMs(0), udp(i as u8, 1), Known::Unknown, true)
                    .unwrap(),
            );
        }
        assert!(r
            .admit_slot(MonoMs(0), udp(200, 1), Known::Unknown, true)
            .is_none());
        assert!(r
            .admit_slot(MonoMs(0), udp(201, 1), peer, true)
            .unwrap()
            .is_reserved());
    }
}

#[test]
fn unverified_sources_and_ambiguous_nat_have_separate_caps() {
    let mut r = Resources::new(AdmissionConfig::IOS);
    let mut slots = Vec::new();
    for i in 0..2 {
        let slot = r
            .admit_slot(MonoMs(0), udp(i, 1), Known::Member(42), false)
            .unwrap();
        assert!(!slot.is_reserved());
        slots.push(slot);
    }
    assert_eq!(r.unverified(), 2);
    assert!(r
        .admit_slot(MonoMs(0), udp(2, 1), Known::Unknown, false)
        .is_none());
    let shared = Known::Shared(address(3, 1).ip());
    slots.push(r.admit_slot(MonoMs(0), udp(3, 1), shared, true).unwrap());
    assert!(slots.last().unwrap().is_reserved());
    assert!(!r
        .admit_slot(MonoMs(0), udp(3, 1), shared, true)
        .unwrap()
        .is_reserved());
    let second = Known::Shared(address(4, 1).ip());
    assert!(!r
        .admit_slot(MonoMs(0), udp(4, 1), second, true)
        .unwrap()
        .is_reserved());
}

#[test]
fn source_and_secondary_limits_aggregate_across_ports_and_link_sessions() {
    let mut r = Resources::new(AdmissionConfig::DESKTOP);
    let mut slots = Vec::new();
    for host in 1..=4 {
        for _ in 0..2 {
            slots.push(
                r.admit_slot(MonoMs(0), udp(0, host), Known::Unknown, true)
                    .unwrap(),
            );
        }
        assert!(r
            .admit_slot(
                MonoMs(0),
                Source::Tcp(address(0, host)),
                Known::Unknown,
                true
            )
            .is_none());
    }
    assert!(r
        .admit_slot(MonoMs(0), udp(0, 100), Known::Unknown, true)
        .is_none());
    for i in 0..8 {
        slots.push(
            r.admit_slot(MonoMs(0), relay(1, i, i / 2), Known::Member(1), true)
                .unwrap(),
        );
        if i == 1 {
            assert!(r
                .admit_slot(MonoMs(0), relay(1, 9, 0), Known::Member(1), true)
                .is_none());
        }
    }
    assert!(r
        .admit_slot(MonoMs(0), relay(1, 10, 9), Known::Member(1), true)
        .is_none());
    assert!(r
        .admit_slot(MonoMs(0), relay(2, 11, 9), Known::Member(2), true)
        .is_some());
}

#[test]
fn stage_a_limits_ipv6_prefixes_and_scales_with_relay_profile() {
    let mut r = Resources::new(AdmissionConfig::IOS);
    for subnet in 0..4 {
        for host in 0..4 {
            let addr = format!("[2001:db8:1:{subnet}::{host}]:9").parse().unwrap();
            assert!(r.stage_a(MonoMs(0), Source::Udp(addr), Known::Unknown));
        }
        let addr = format!("[2001:db8:1:{subnet}::99]:9").parse().unwrap();
        assert!(!r.stage_a(MonoMs(0), Source::Udp(addr), Known::Unknown));
    }
    let addr = "[2001:db8:1:9::1]:9".parse().unwrap();
    assert!(!r.stage_a(MonoMs(0), Source::Udp(addr), Known::Unknown));
    assert!(r.stage_a(MonoMs(125), Source::Udp(addr), Known::Unknown));
    for (platform, burst) in [
        (AdmissionConfig::DESKTOP, 80),
        (AdmissionConfig::OPENWRT, 16),
        (AdmissionConfig::ANDROID, 16),
        (AdmissionConfig::IOS, 8),
    ] {
        let mut r = Resources::new(platform);
        for i in 0..burst {
            assert!(r.stage_a(MonoMs(0), relay(7, i, i), Known::Member(7)));
        }
        assert!(!r.stage_a(MonoMs(0), relay(7, 99, 99), Known::Member(7)));
    }
}

#[test]
fn subnet_rejections_leave_the_source_burst_available() {
    let mut resources = Resources::new(AdmissionConfig::IOS);
    for host in 1..=4 {
        for _ in 0..4 {
            assert!(resources.stage_a(MonoMs(0), udp(1, host), Known::Unknown));
        }
    }
    let new_source = udp(1, 5);
    for _ in 0..4 {
        assert!(!resources.stage_a(MonoMs(1), new_source, Known::Unknown));
    }
    // At eight tokens per second, the subnet has recovered four tokens.
    for _ in 0..4 {
        assert!(resources.stage_a(MonoMs(500), new_source, Known::Unknown));
    }
}

#[test]
fn only_known_peers_borrow_and_stage_c_is_per_node() {
    let mut r = Resources::new(AdmissionConfig::IOS);
    for _ in 0..40 {
        assert!(r.stage_b(MonoMs(0), Known::Unknown));
    }
    assert!(!r.stage_b(MonoMs(0), Known::Unknown));
    for _ in 0..40 {
        assert!(r.stage_b(MonoMs(0), Known::Member(1)));
    }
    assert!(!r.stage_b(MonoMs(0), Known::Member(2)));
    assert!(r.stage_b(MonoMs(50), Known::Member(2)));
    for _ in 0..40 {
        assert!(r.stage_d(MonoMs(0), Known::Member(1)));
    }
    assert!(!r.stage_d(MonoMs(0), Known::Unknown));
    assert!(!r.stage_d(MonoMs(0), Known::Member(2)));
    assert!(r.stage_c(MonoMs(0), 1, Known::Unknown));
    assert!(r.stage_c(MonoMs(0), 1, Known::Unknown));
    assert!(!r.stage_c(MonoMs(999), 1, Known::Unknown));
    assert!(r.stage_c(MonoMs(999), 2, Known::Unknown));
    assert!(r.stage_c(MonoMs(1000), 1, Known::Unknown));
}

#[test]
fn cookie_uses_independent_halves_and_one_reply_per_prefix_or_link_session() {
    let mut r = Resources::new(AdmissionConfig::IOS);
    for i in 0..10 {
        assert!(r.cookie(MonoMs(0), udp(i, 1), false));
    }
    assert!(!r.cookie(MonoMs(0), udp(20, 1), false));
    assert!(r.cookie(MonoMs(0), relay(5, 7, 1), true));
    assert!(!r.cookie(MonoMs(999), relay(5, 7, 2), true));
    let a = Source::Udp("[2001:db8::1]:1".parse().unwrap());
    let b = Source::Udp("[2001:db8::2]:2".parse().unwrap());
    assert!(r.cookie(MonoMs(0), a, true));
    assert!(!r.cookie(MonoMs(999), b, false));
    assert!(r.cookie(MonoMs(1000), b, false));
}

#[test]
fn new_known_origins_still_get_a_bucket_when_unknown_meters_are_full() {
    let mut resources = Resources::new(AdmissionConfig::DESKTOP);
    for prefix in 0_u32..4096 {
        assert!(resources.stage_c(MonoMs(0), prefix + 1, Known::Unknown));
        let address = Ipv4Addr::from(0x0a00_0001 | (prefix << 8));
        assert!(resources.stage_a(MonoMs(0), Source::Udp((address, 9).into()), Known::Unknown,));
    }
    assert!(!resources.stage_c(MonoMs(0), 4097, Known::Unknown));
    for _ in 0..4 {
        assert!(resources.stage_c(MonoMs(0), 4097, Known::Member(4097)));
    }
    assert!(!resources.stage_c(MonoMs(0), 4097, Known::Member(4097)));
    let new_source = udp(99, 1);
    assert!(!resources.stage_a(MonoMs(0), new_source, Known::Unknown));
    for _ in 0..8 {
        assert!(resources.stage_a(MonoMs(0), new_source, Known::Member(1)));
    }
    assert!(!resources.stage_a(MonoMs(0), new_source, Known::Member(1)));
    assert!(resources.stage_a(MonoMs(0), relay(7, 0, 0), Known::Member(7)));
}
