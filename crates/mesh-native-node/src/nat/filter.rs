//! Which candidates may be probed (§8.2 point 5 and §8.4 point 3).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use mesh_native_graph::{private_address, Prefix};

use super::candidate_set::{Candidate, CandidateKind};

/// UDP ports of services that reflect.
const BLOCKED_PORTS: [u16; 11] = [0, 7, 9, 19, 53, 123, 161, 389, 1900, 5353, 11211];

/// IPv4 special purpose ranges, as (address, prefix length).
const IPV4_SPECIAL: [([u8; 4], u8); 15] = [
    ([0, 0, 0, 0], 8),
    ([10, 0, 0, 0], 8),
    ([100, 64, 0, 0], 10),
    ([127, 0, 0, 0], 8),
    ([169, 254, 0, 0], 16),
    ([172, 16, 0, 0], 12),
    ([192, 0, 0, 0], 24),
    ([192, 0, 2, 0], 24),
    ([192, 88, 99, 0], 24),
    ([192, 168, 0, 0], 16),
    ([198, 18, 0, 0], 15),
    ([198, 51, 100, 0], 24),
    ([203, 0, 113, 0], 24),
    ([224, 0, 0, 0], 4),
    ([240, 0, 0, 0], 4),
];

/// Ranges cut out of 2000::/3, as (first two groups, prefix length).
const IPV6_SPECIAL: [([u16; 2], u8); 4] = [
    ([0x2001, 0x0000], 23),
    ([0x2001, 0x0db8], 32),
    ([0x2002, 0x0000], 16),
    ([0x3fff, 0x0000], 20),
];

/// An address range of any scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Net {
    pub address: IpAddr,
    pub prefix_len: u8,
}

fn covers_bits(base: &[u8], address: &[u8], prefix_len: u8) -> bool {
    base.iter().zip(address).enumerate().all(|(index, (a, b))| {
        let bits = usize::from(prefix_len).saturating_sub(index * 8).min(8);
        let mask = if bits == 0 { 0 } else { 0xff_u8 << (8 - bits) };
        a & mask == b & mask
    })
}

impl Net {
    pub fn new(address: IpAddr, prefix_len: u8) -> Self {
        Self {
            address,
            prefix_len,
        }
    }

    pub fn covers(&self, address: IpAddr) -> bool {
        match (self.address, address.to_canonical()) {
            (IpAddr::V4(base), IpAddr::V4(ip)) => {
                covers_bits(&base.octets(), &ip.octets(), self.prefix_len)
            }
            (IpAddr::V6(base), IpAddr::V6(ip)) => {
                covers_bits(&base.octets(), &ip.octets(), self.prefix_len)
            }
            _ => false,
        }
    }
}

impl From<&Prefix> for Net {
    fn from(prefix: &Prefix) -> Self {
        let bytes = prefix.address();
        let address = if prefix.family() == 4 {
            IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
        } else {
            IpAddr::V6(Ipv6Addr::from(*bytes))
        };
        Self::new(address, prefix.prefix_len())
    }
}

/// The positive definition of §8.4 point 3.
pub fn global_unicast(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(_) => !IPV4_SPECIAL
            .iter()
            .any(|&(base, len)| Net::new(Ipv4Addr::from(base).into(), len).covers(address)),
        IpAddr::V6(ip) => {
            let first = ip.segments()[0];
            (first & 0xe000) == 0x2000
                && !IPV6_SPECIAL.iter().any(|&([a, b], len)| {
                    let base = Ipv6Addr::new(a, b, 0, 0, 0, 0, 0, 0);
                    covers_bits(&base.octets(), &ip.octets(), len)
                })
        }
    }
}

/// Every virtual subnet, advertised prefix and interface route of this machine,
/// which no candidate may fall into.
#[derive(Clone, Debug, Default)]
pub struct Exclusions(pub Vec<Net>);

impl Exclusions {
    pub fn covers(&self, address: IpAddr) -> bool {
        self.0.iter().any(|net| net.covers(address))
    }
}

/// Why a candidate was dropped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    Port,
    Scope,
    OffLink,
    /// Inside a tunnel: the `candidate_via_tunnel` counter.
    Tunnel,
}

/// The receiving side of §8.4 point 3.
#[derive(Clone, Debug, Default)]
pub struct CandidateFilter {
    pub excluded: Exclusions,
    /// On-link prefixes of the physical interfaces.
    pub on_link: Vec<Net>,
}

impl CandidateFilter {
    pub fn check(&self, candidate: &Candidate) -> Result<(), Rejection> {
        let address: SocketAddr = candidate.address;
        let ip = address.ip();
        if BLOCKED_PORTS.contains(&address.port()) {
            return Err(Rejection::Port);
        }
        if self.excluded.covers(ip) {
            return Err(Rejection::Tunnel);
        }
        if candidate.kind == CandidateKind::Lan {
            // Only private addresses of the same layer-two segment.
            if !private_address(ip) {
                return Err(Rejection::Scope);
            }
            if !self.on_link.iter().any(|net| net.covers(ip)) {
                return Err(Rejection::OffLink);
            }
            return Ok(());
        }
        if !global_unicast(ip) {
            return Err(Rejection::Scope);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn global(text: &str) -> bool {
        global_unicast(text.parse().unwrap())
    }

    #[test]
    fn special_ranges_are_not_global() {
        for address in [
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.19.0.1",
            "198.51.100.7",
            "203.0.113.9",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:11.0.0.1",
            "64:ff9b::1",
            "100::1",
            "2001::1",
            "2001:db8::1",
            "2002::1",
            "3fff::1",
            "fc00::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!global(address), "{address}");
        }
        for address in [
            "11.0.0.1",
            "100.128.0.1",
            "192.0.1.1",
            "2001:200::1",
            "2a00::1",
        ] {
            assert!(global(address), "{address}");
        }
    }

    #[test]
    fn each_kind_has_its_scope() {
        let filter = CandidateFilter {
            excluded: Exclusions(vec![Net::new("10.9.0.0".parse().unwrap(), 16)]),
            on_link: vec![Net::new("192.168.1.0".parse().unwrap(), 24)],
        };
        let check = |kind, address: &str| {
            filter.check(&Candidate {
                kind,
                address: address.parse().unwrap(),
            })
        };
        use CandidateKind::{Lan, Mapped, Reflexive};
        assert_eq!(check(Reflexive, "11.0.0.1:4000"), Ok(()));
        assert_eq!(check(Reflexive, "11.0.0.1:53"), Err(Rejection::Port));
        assert_eq!(check(Mapped, "192.168.1.2:4000"), Err(Rejection::Scope));
        assert_eq!(check(Lan, "192.168.1.2:4000"), Ok(()));
        assert_eq!(check(Lan, "192.168.2.2:4000"), Err(Rejection::OffLink));
        assert_eq!(check(Lan, "11.0.0.1:4000"), Err(Rejection::Scope));
        assert_eq!(check(Lan, "10.9.1.1:4000"), Err(Rejection::Tunnel));
    }
}
