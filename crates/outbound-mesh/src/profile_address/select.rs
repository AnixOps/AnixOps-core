use std::collections::BTreeSet;
use std::net::IpAddr;

use ring::digest::{digest, SHA256};

use super::Reason;
use crate::net::IpNet;
use crate::scope::is_intranet_network;

/// Address selection from accepted, reachable members (spec §15.10.3).
/// Only member interface addresses contribute a subnet. Additional claims
/// and local route exclusions block addresses without influencing inference.
pub(super) fn select(
    v4: bool,
    configured: Option<IpNet>,
    members: &[IpNet],
    occupied: &[IpAddr],
    excluded: &[IpNet],
    preferred: Option<IpNet>,
    instance_id: &str,
) -> Result<IpNet, Reason> {
    let configured = configured.filter(|net| valid_range(v4, net));
    let advertised = members
        .iter()
        .filter(|net| valid_range(v4, net) && net.is_host(net.address()))
        .map(IpNet::trunc);
    let subnet = infer_range(configured, advertised)?;
    let claims = members
        .iter()
        .map(IpNet::address)
        .chain(occupied.iter().copied());
    choose_host(subnet, claims, excluded, preferred, instance_id).ok_or(Reason::Exhausted)
}

fn valid_range(v4: bool, net: &IpNet) -> bool {
    let max_prefix = if v4 { 30 } else { 126 };
    net.is_ipv4() == v4 && (8..=max_prefix).contains(&net.prefix()) && is_intranet_network(net)
}

fn infer_range(
    configured: Option<IpNet>,
    advertised: impl Iterator<Item = IpNet>,
) -> Result<IpNet, Reason> {
    let ranges = advertised.collect::<BTreeSet<_>>();
    match ranges.len() {
        0 => configured.map(|net| net.trunc()).ok_or(Reason::NeedRange),
        1 => Ok(*ranges.first().expect("one advertised range")),
        _ => configured
            .filter(|net| ranges.contains(net))
            .map(|net| net.trunc())
            .ok_or(Reason::AmbiguousRange),
    }
}

fn choose_host(
    subnet: IpNet,
    occupied: impl Iterator<Item = IpAddr>,
    excluded: &[IpNet],
    preferred: Option<IpNet>,
    instance_id: &str,
) -> Option<IpNet> {
    let v4 = subnet.is_ipv4();
    let (network, end) = bounds(subnet);
    let first = network + 1;
    let last = end - u128::from(v4);

    let mut blocked = excluded
        .iter()
        .filter(|net| net.overlaps(&subnet))
        .copied()
        .map(bounds)
        .collect::<Vec<_>>();
    blocked.extend(occupied.filter(|ip| subnet.is_host(*ip)).map(|ip| {
        let ip = number(ip);
        (ip, ip)
    }));
    blocked.sort_unstable();

    if let Some(preferred) = preferred {
        let address = preferred.address();
        let value = number(address);
        if subnet.is_host(address) && free_host(value, value, &blocked).is_some() {
            return IpNet::new(address, subnet.prefix());
        }
    }

    let start = first + digest_offset(instance_id, last - first + 1);
    let selected =
        free_host(start, last, &blocked).or_else(|| free_host(first, start - 1, &blocked))?;
    let address = if v4 {
        IpAddr::V4(u32::try_from(selected).ok()?.into())
    } else {
        IpAddr::V6(selected.into())
    };
    IpNet::new(address, subnet.prefix())
}

fn number(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(ip) => u32::from(ip).into(),
        IpAddr::V6(ip) => u128::from(ip),
    }
}

fn bounds(net: IpNet) -> (u128, u128) {
    let start = number(net.network());
    let shift = u32::from(net.prefix()) + if net.is_ipv4() { 96 } else { 0 };
    (start, start | u128::MAX.checked_shr(shift).unwrap_or(0))
}

fn digest_offset(instance_id: &str, count: u128) -> u128 {
    digest(&SHA256, instance_id.as_bytes())
        .as_ref()
        .iter()
        // Minimum prefix /8 leaves at most 120 host bits, so even the
        // largest remainder fits in 128 bits after appending one byte.
        .fold(0, |offset, byte| (offset * 256 + u128::from(*byte)) % count)
}

/// Skip sorted blocked intervals, even when they cover most of an IPv6 subnet.
fn free_host(mut start: u128, last: u128, blocked: &[(u128, u128)]) -> Option<u128> {
    for &(low, high) in blocked {
        if start < low {
            break;
        }
        if start <= high {
            start = high.checked_add(1)?;
        }
    }
    (start <= last).then_some(start)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(text: &str) -> IpNet {
        IpNet::parse(text).unwrap()
    }

    #[test]
    fn no_default_range_and_documentation_addresses_fail_admission() {
        for (v4, host) in [(true, "192.0.2.1/29"), (false, "2001:db8::1/124")] {
            let host = net(host);
            let result = select(v4, Some(host.trunc()), &[host], &[], &[], None, "abc");
            assert!(matches!(result, Err(Reason::NeedRange)));
        }
    }

    #[test]
    fn inference_prefers_unique_member_range_and_requires_exact_tiebreak() {
        let first = net("192.0.2.0/29");
        let second = net("198.51.100.0/29");
        let third = net("203.0.113.0/29");
        assert_eq!(
            infer_range(Some(second), [first, first].into_iter()).ok(),
            Some(first)
        );
        assert_eq!(
            infer_range(Some(second), [first, second].into_iter()).ok(),
            Some(second)
        );
        for configured in [None, Some(third), Some(net("192.0.2.0/28"))] {
            assert!(matches!(
                infer_range(configured, [first, second].into_iter()),
                Err(Reason::AmbiguousRange)
            ));
        }
        assert_eq!(
            infer_range(Some(first), std::iter::empty()).ok(),
            Some(first)
        );
    }

    #[test]
    fn first_candidate_uses_all_digest_bytes() {
        for (subnet, expected) in [
            ("192.0.2.0/29", "192.0.2.2"),
            ("2001:db8::/124", "2001:db8::b"),
        ] {
            let selected = choose_host(net(subnet), std::iter::empty(), &[], None, "abc").unwrap();
            assert_eq!(selected.address(), expected.parse::<IpAddr>().unwrap());
        }
    }

    #[test]
    fn occupied_first_host_is_skipped_and_saved_host_is_reused() {
        let subnet = net("192.0.2.0/29");
        let original = net("192.0.2.2/29");
        let selected =
            choose_host(subnet, [original.address()].into_iter(), &[], None, "abc").unwrap();
        assert_eq!(selected.address(), "192.0.2.3".parse::<IpAddr>().unwrap());

        // Reuse a saved host even if its previous prefix differs and the
        // first choice has become free.
        let saved = IpNet::new(selected.address(), 28).unwrap();
        let selected = choose_host(subnet, std::iter::empty(), &[], Some(saved), "abc").unwrap();
        assert_eq!(selected.address(), saved.address());
        assert_eq!(selected.prefix(), 29);

        let selected = choose_host(
            subnet,
            [saved.address()].into_iter(),
            &[],
            Some(saved),
            "abc",
        )
        .unwrap();
        assert_eq!(selected.address(), original.address());
    }

    #[test]
    fn scanning_wraps_once_and_reports_exhaustion() {
        let subnet = net("192.0.2.0/29");
        let local = [net("192.0.2.4/31")];
        let mut claims = vec![
            net("192.0.2.2/29").address(),
            net("192.0.2.3/29").address(),
            net("192.0.2.6/29").address(),
        ];
        let selected = choose_host(subnet, claims.iter().copied(), &local, None, "abc").unwrap();
        assert_eq!(selected.address(), "192.0.2.1".parse::<IpAddr>().unwrap());
        claims.push(selected.address());
        assert!(choose_host(subnet, claims.into_iter(), &local, None, "abc").is_none());
    }

    #[test]
    fn ipv6_exclusions_do_not_require_probing_each_host() {
        let subnet = net("2001:db8::/32");
        let blocked = net("2001:db8::/33");
        let preferred = net("2001:db8::1/32");
        let selected = choose_host(
            subnet,
            std::iter::empty(),
            &[blocked],
            Some(preferred),
            "abc",
        )
        .unwrap();
        assert!(subnet.is_host(selected.address()));
        assert!(!blocked.contains(selected.address()));
        assert!(choose_host(subnet, std::iter::empty(), &[subnet], None, "abc").is_none());
    }
}
