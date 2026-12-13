use super::*;

#[test]
fn identity_renewal_preserves_a_candidate_and_requires_fresh_sync() {
    let mut net = profile_pair();
    let now = net.now;
    let local = &mut net.nodes[0];
    assert!(local.enable_profile_sync());
    let mut info = local.own_info().clone();
    let candidate = Some(("2001:db8::3".parse().unwrap(), 124));
    let fixed = info.ipv4;
    assert!(fixed.is_some());
    // Seed a candidate from the documentation range in the test advertisement.
    info.profile_auto_addrs.ipv6 = candidate;
    local.sync.set_own(info, now);
    enable_profile(&mut net.nodes[1], now);
    net.link(0, 1);
    net.settle();
    exchange(&mut net);

    let local = &mut net.nodes[0];
    assert!(local.profile_initial_sync_ready());
    let original_id = local.own_info().peer_id;
    let rng = SystemRandom::new();
    local.id_conflict(&rng, net.now);
    let renewed_id = local.own_info().peer_id;
    assert_ne!(renewed_id, original_id);
    assert!(local.neighbours().is_empty());
    assert!(!local.profile_initial_sync_ready());
    let activate = AddressUpdate::Active(IpNet::parse("2001:db8::3/124").unwrap());
    let updates = [AddressUpdate::Keep, activate];
    assert_eq!(local.update_profile_addresses(updates, net.now), Ok(false));
    assert_eq!(local.own_info().ipv4, fixed);
    assert_eq!(local.own_info().network_length, 24);
    assert_eq!(local.own_info().profile_auto_addrs.ipv6, candidate);
    assert!(local.own_info().ipv6.is_none());

    unlink(&mut net, 0, 1);
    net.link(0, 1);
    net.settle();
    assert!(!net.nodes[0].profile_initial_sync_ready());
    unlink(&mut net, 0, 1);
    assert!(net.nodes[0].neighbours().is_empty());
    assert!(!net.nodes[0].profile_initial_sync_ready());
    net.link(0, 1);
    net.settle();
    assert!(!net.nodes[0].profile_initial_sync_ready());
    exchange(&mut net);
    assert!(net.nodes[0].profile_initial_sync_ready());
    let advertised = net.nodes[1].sync.info(renewed_id).unwrap();
    assert_eq!(advertised.profile_auto_addrs.ipv6, candidate);
    assert!(advertised.ipv6.is_none());
    assert_eq!(advertised.ipv4, fixed);
}

#[test]
fn identity_renewal_demotes_both_active_families_to_candidates() {
    let mut net = profile_pair();
    let local = &mut net.nodes[0];
    assert!(local.enable_profile_sync());
    let mut info = local.own_info().clone();
    // Seed both active claims with documentation addresses.
    info.ipv6 = Some(("2001:db8::3".parse().unwrap(), 124));
    info.profile_auto_addrs.ipv4 = info.ipv4.map(|ip| (ip, info.network_length));
    info.profile_auto_addrs.ipv6 = info.ipv6;
    let claims = info.profile_auto_addrs;
    assert!(claims.ipv4.is_some());
    local.sync.set_own(info, net.now);

    let rng = SystemRandom::new();
    local.renew_identity(&rng, net.now).unwrap();
    let renewed = local.own_info();
    assert_eq!(renewed.profile_auto_addrs, claims);
    assert!(renewed.ipv4.is_none());
    assert_eq!(renewed.network_length, 0);
    assert!(renewed.ipv6.is_none());
}
