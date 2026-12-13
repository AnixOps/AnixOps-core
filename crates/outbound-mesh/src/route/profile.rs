//! Address claims in a Profile route advertisement (spec §12.3, §15.10.3).

use std::net::IpAddr;
use std::time::Instant;

use crate::net::IpNet;
use crate::scope::is_intranet_network;

use super::messages::MAX_INFO_LEN;
use super::{RoutePeerInfo, RouteSync};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Fixed,
    Candidate,
    Active,
}

#[derive(Clone, Copy, Debug)]
pub struct Claim {
    pub host: IpNet,
    pub kind: Kind,
}

/// Interpret prevalidated peer information on a Profile network. IPv4 first.
/// Only fixed and active claims can supply addresses to routing and DNS.
pub fn claims(info: &RoutePeerInfo) -> [Option<Claim>; 2] {
    claims_in_scope(info, is_intranet_network)
}

fn claims_in_scope(info: &RoutePeerInfo, admitted: impl Fn(&IpNet) -> bool) -> [Option<Claim>; 2] {
    let v4 = (info.ipv4.map(IpAddr::V4), info.network_length);
    let v6 = info
        .ipv6
        .map_or((None, 0), |(ip, prefix)| (Some(IpAddr::V6(ip)), prefix));
    let auto_v4 = info.profile_auto_addrs.ipv4.map(|(ip, p)| (ip.into(), p));
    let auto_v6 = info.profile_auto_addrs.ipv6.map(|(ip, p)| (ip.into(), p));
    [
        family_claim(v4, auto_v4, &admitted),
        family_claim(v6, auto_v6, &admitted),
    ]
}

fn family_claim(
    legacy: (Option<IpAddr>, u32),
    marker: Option<(IpAddr, u32)>,
    admitted: &impl Fn(&IpNet) -> bool,
) -> Option<Claim> {
    let Some((ip, prefix)) = marker else {
        let address = legacy.0?;
        let host_route = IpNet::host(address);
        if !admitted(&host_route) {
            return None;
        }
        // A missing or unusable prefix still allows the host to occupy its
        // address. A host route cannot contribute a range to selection.
        let host = u8::try_from(legacy.1)
            .ok()
            .filter(|prefix| *prefix != 0)
            .and_then(|prefix| IpNet::new(address, prefix))
            .unwrap_or(host_route);
        return Some(Claim {
            host,
            kind: Kind::Fixed,
        });
    };
    let host = IpNet::new(ip, u8::try_from(prefix).ok()?)?;
    let kind = match legacy {
        (None, 0) => Kind::Candidate,
        fields if fields == (Some(ip), prefix) => Kind::Active,
        _ => return None,
    };
    valid_automatic(host, admitted).then_some(Claim { host, kind })
}

fn valid_automatic(host: IpNet, admitted: &impl Fn(&IpNet) -> bool) -> bool {
    let max_prefix = if host.is_ipv4() { 30 } else { 126 };
    (8..=max_prefix).contains(&host.prefix()) && host.is_host(host.address()) && admitted(&host)
}

#[derive(Clone, Copy, Debug)]
pub enum AddressUpdate {
    Keep,
    Withdraw,
    Candidate(IpNet),
    Active(IpNet),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateError {
    FixedAddress,
    InvalidAddress,
    AdvertisementTooLarge,
}

/// Update this Profile's automatic claims, IPv4 then IPv6. Both changes are
/// committed through one `RouteSync::set_own` call. The caller must complete
/// the initial sync, address installation and Data enablement before `Active`.
pub fn update_own(
    sync: &mut RouteSync,
    updates: [AddressUpdate; 2],
    now: Instant,
) -> Result<(), UpdateError> {
    update_own_in_scope(sync, updates, now, is_intranet_network)
}

fn update_own_in_scope(
    sync: &mut RouteSync,
    [v4, v6]: [AddressUpdate; 2],
    now: Instant,
    admitted: impl Fn(&IpNet) -> bool,
) -> Result<(), UpdateError> {
    let mut info = sync.own().clone();
    apply_update(&mut info, v4, true, &admitted)?;
    apply_update(&mut info, v6, false, &admitted)?;
    if &info == sync.own() {
        return Ok(());
    }
    // Outgoing sync refreshes the timestamp and periodically bumps the version.
    let largest = RoutePeerInfo {
        last_update: (i64::MIN, i32::MIN),
        version: u32::MAX,
        ..info.clone()
    };
    if largest.encode().len() > MAX_INFO_LEN {
        return Err(UpdateError::AdvertisementTooLarge);
    }
    sync.set_own(info, now);
    Ok(())
}

fn apply_update(
    info: &mut RoutePeerInfo,
    update: AddressUpdate,
    v4: bool,
    admitted: &impl Fn(&IpNet) -> bool,
) -> Result<(), UpdateError> {
    let (host, active) = match update {
        AddressUpdate::Keep => return Ok(()),
        AddressUpdate::Withdraw => (None, false),
        AddressUpdate::Candidate(host) => (Some(host), false),
        AddressUpdate::Active(host) => (Some(host), true),
    };
    let fixed = if v4 {
        info.profile_auto_addrs.ipv4.is_none() && info.ipv4.is_some()
    } else {
        info.profile_auto_addrs.ipv6.is_none() && info.ipv6.is_some()
    };
    if fixed {
        return Err(UpdateError::FixedAddress);
    }
    if host.is_some_and(|net| net.is_ipv4() != v4 || !valid_automatic(net, admitted)) {
        return Err(UpdateError::InvalidAddress);
    }
    let fields = host.map(|net| (net.address(), u32::from(net.prefix())));
    if v4 {
        info.profile_auto_addrs.ipv4 = fields.and_then(|(ip, prefix)| match ip {
            IpAddr::V4(ip) => Some((ip, prefix)),
            IpAddr::V6(_) => None,
        });
        let published = info.profile_auto_addrs.ipv4.filter(|_| active);
        info.ipv4 = published.map(|(ip, _)| ip);
        info.network_length = published.map_or(0, |(_, prefix)| prefix);
    } else {
        info.profile_auto_addrs.ipv6 = fields.and_then(|(ip, prefix)| match ip {
            IpAddr::V6(ip) => Some((ip, prefix)),
            IpAddr::V4(_) => None,
        });
        info.ipv6 = info.profile_auto_addrs.ipv6.filter(|_| active);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route::ProfileAutoAddrs;

    fn net(text: &str) -> IpNet {
        IpNet::parse(text).unwrap()
    }

    #[test]
    fn classify_each_family_using_exact_address_and_prefix() {
        let v4 = "192.0.2.2".parse().unwrap();
        let v6 = "2001:db8::3".parse().unwrap();
        let mut info = RoutePeerInfo {
            ipv6: Some((v6, 0)),
            profile_auto_addrs: ProfileAutoAddrs {
                ipv4: Some((v4, 29)),
                ipv6: None,
            },
            ..RoutePeerInfo::default()
        };
        let kinds = |info: &RoutePeerInfo| {
            claims_in_scope(info, |_| true).map(|claim| claim.map(|c| c.kind))
        };
        assert_eq!(kinds(&info), [Some(Kind::Candidate), Some(Kind::Fixed)]);
        assert!(claims(&info).iter().all(Option::is_none));
        info.ipv4 = Some(v4);
        info.network_length = 29;
        assert_eq!(kinds(&info)[0], Some(Kind::Active));
        info.network_length = 28;
        assert_eq!(kinds(&info)[0], None);
        info.network_length = 29;
        info.ipv4 = Some("192.0.2.3".parse().unwrap());
        assert_eq!(kinds(&info)[0], None);
        info.ipv4 = None;
        assert_eq!(kinds(&info)[0], None);
        info.network_length = 0;
        info.profile_auto_addrs.ipv4 = Some(("192.0.2.7".parse().unwrap(), 29));
        assert_eq!(kinds(&info), [None, Some(Kind::Fixed)]);
        info.profile_auto_addrs.ipv6 = Some((v6, 124));
        assert_eq!(kinds(&info), [None, None]);
        info.ipv6 = Some((v6, 124));
        assert_eq!(kinds(&info), [None, Some(Kind::Active)]);
        info.ipv6 = None;
        assert_eq!(kinds(&info), [None, Some(Kind::Candidate)]);
    }

    #[test]
    fn versioned_updates_preserve_the_fixed_family() {
        use AddressUpdate::{Active, Candidate, Keep, Withdraw};

        let now = Instant::now();
        let fixed = Some(("2001:db8::3".parse().unwrap(), 124));
        let mut sync = RouteSync::new(
            RoutePeerInfo {
                ipv6: fixed,
                version_string: "2.6.4-compat".into(),
                ..RoutePeerInfo::default()
            },
            now,
        );
        let v4 = net("192.0.2.2/29");
        assert_eq!(
            update_own_in_scope(&mut sync, [Candidate(v4), Withdraw], now, |_| true),
            Err(UpdateError::FixedAddress),
        );
        assert!(sync.own().profile_auto_addrs.ipv4.is_none());
        for (version, update, expected) in [
            (2, Candidate(v4), Some(Kind::Candidate)),
            (2, Candidate(v4), Some(Kind::Candidate)),
            (3, Active(v4), Some(Kind::Active)),
            (4, Candidate(v4), Some(Kind::Candidate)),
            (5, Withdraw, None),
        ] {
            update_own_in_scope(&mut sync, [update, Keep], now, |_| true).unwrap();
            let info = sync.own();
            assert_eq!(info.version, version);
            assert_eq!(info.ipv6, fixed);
            assert_eq!(info.version_string, "2.6.4-compat");
            assert_eq!(claims_in_scope(info, |_| true)[0].map(|c| c.kind), expected);
        }
    }

    #[test]
    fn oversized_update_preserves_the_previous_advertisement() {
        let now = Instant::now();
        let initial = RoutePeerInfo {
            hostname: Some("a".repeat(MAX_INFO_LEN)),
            ..RoutePeerInfo::default()
        };
        let mut sync = RouteSync::new(initial, now);
        let old = sync.own().clone();
        let updates = [
            AddressUpdate::Candidate(net("192.0.2.2/29")),
            AddressUpdate::Candidate(net("2001:db8::3/124")),
        ];
        assert_eq!(
            update_own_in_scope(&mut sync, updates, now, |_| true),
            Err(UpdateError::AdvertisementTooLarge),
        );
        assert_eq!(sync.own(), &old);
    }

    #[test]
    fn dual_stack_update_round_trips_through_wire_fields() {
        use AddressUpdate::{Active, Candidate, Withdraw};

        let now = Instant::now();
        let mut sync = RouteSync::new(RoutePeerInfo::default(), now);
        let hosts = [net("192.0.2.2/29"), net("2001:db8::3/124")];
        assert_eq!(
            update_own(&mut sync, hosts.map(Candidate), now),
            Err(UpdateError::InvalidAddress),
        );
        for (updates, kind) in [
            (hosts.map(Candidate), Kind::Candidate),
            (hosts.map(Active), Kind::Active),
        ] {
            update_own_in_scope(&mut sync, updates, now, |_| true).unwrap();
            let info = RoutePeerInfo::decode(&sync.own().encode()).unwrap();
            let decoded = claims_in_scope(&info, |_| true).map(Option::unwrap);
            assert_eq!(
                decoded.map(|c| (c.host.address(), c.host.prefix(), c.kind)),
                hosts.map(|host| (host.address(), host.prefix(), kind)),
            );
            let legacy_v4 = info.ipv4.map(|ip| (IpAddr::V4(ip), info.network_length));
            let legacy_v6 = info.ipv6.map(|(ip, prefix)| (IpAddr::V6(ip), prefix));
            if kind == Kind::Candidate {
                assert_eq!([legacy_v4, legacy_v6], [None; 2]);
                assert_eq!(info.network_length, 0);
            } else {
                assert_eq!(
                    [legacy_v4, legacy_v6],
                    hosts.map(|host| Some((host.address(), u32::from(host.prefix())))),
                );
            }
        }
        update_own_in_scope(&mut sync, [Withdraw; 2], now, |_| true).unwrap();
        let info = RoutePeerInfo::decode(&sync.own().encode()).unwrap();
        assert!(claims_in_scope(&info, |_| true).iter().all(Option::is_none));
        assert_eq!(info.profile_auto_addrs, ProfileAutoAddrs::default());
    }
}
