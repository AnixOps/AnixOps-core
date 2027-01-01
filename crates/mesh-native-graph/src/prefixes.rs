//! Canonical certificate prefixes (§§2.2 and 2.4).

use std::net::IpAddr;

/// Rejected prefix field or encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrefixError {
    Family,
    Length,
    HostBits,
    UnusedBytes,
    NotPrivate,
}

/// Whether `address` lies in the private allowlist of §2.4. IPv4-mapped IPv6
/// addresses do not.
pub fn private_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => matches!(
            ip.octets(),
            [10, ..] | [172, 16..=31, ..] | [192, 168, ..] | [100, 64..=127, ..]
        ),
        IpAddr::V6(ip) => ip.octets()[0] & 0xfe == 0xfc,
    }
}

/// A network prefix in the protocol's private allowlist.
///
/// Ordering follows the certificate's `(family, address, prefix length)` tuple.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Prefix {
    family: u8,
    address: [u8; 16],
    prefix_len: u8,
}

impl Prefix {
    /// Wire length of a prefix entry.
    pub const ENCODED_LEN: usize = 18;

    /// Validates a prefix in either certificate list. IPv4 occupies the first four bytes.
    pub fn new(family: u8, prefix_len: u8, address: [u8; 16]) -> Result<Self, PrefixError> {
        let max_len = match family {
            4 => 32,
            6 => 128,
            _ => return Err(PrefixError::Family),
        };
        if prefix_len == 0 || prefix_len > max_len {
            return Err(PrefixError::Length);
        }
        if family == 4 && address[4..].iter().any(|&byte| byte != 0) {
            return Err(PrefixError::UnusedBytes);
        }
        if !address.iter().enumerate().all(|(index, &byte)| {
            let bits = usize::from(prefix_len).saturating_sub(index * 8);
            byte & !prefix_mask(bits) == 0
        }) {
            return Err(PrefixError::HostBits);
        }
        let private_min_len = match (family, address[0], address[1]) {
            (4, 10, _) => 8,
            (4, 172, 16..=31) => 12,
            (4, 192, 168) => 16,
            // A certificate cannot carry the entire shared-address block.
            (4, 100, 64..=127) => 11,
            (6, 0xfc..=0xfd, _) => 7,
            _ => return Err(PrefixError::NotPrivate),
        };
        if prefix_len < private_min_len {
            return Err(PrefixError::NotPrivate);
        }
        Ok(Self {
            family,
            address,
            prefix_len,
        })
    }

    pub fn decode(bytes: &[u8; Self::ENCODED_LEN]) -> Result<Self, PrefixError> {
        let mut address = [0; 16];
        address.copy_from_slice(&bytes[2..]);
        Self::new(bytes[0], bytes[1], address)
    }

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut bytes = [0; Self::ENCODED_LEN];
        bytes[0] = self.family;
        bytes[1] = self.prefix_len;
        bytes[2..].copy_from_slice(&self.address);
        bytes
    }

    pub fn family(&self) -> u8 {
        self.family
    }

    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    pub fn address(&self) -> &[u8; 16] {
        &self.address
    }

    /// Whether a single prefix covers the entire other prefix.
    pub fn contains(&self, other: &Self) -> bool {
        self.family == other.family
            && self.prefix_len <= other.prefix_len
            && self.covers_address(&other.address)
    }

    /// Whether the prefix covers a host address of its own family.
    pub fn covers(&self, address: IpAddr) -> bool {
        match address {
            IpAddr::V4(ip) => self.covers_ipv4(&ip.octets()),
            IpAddr::V6(ip) => self.covers_ipv6(&ip.octets()),
        }
    }

    pub fn covers_ipv4(&self, address: &[u8; 4]) -> bool {
        self.family == 4 && self.covers_address(address)
    }

    pub fn covers_ipv6(&self, address: &[u8; 16]) -> bool {
        self.family == 6 && self.covers_address(address)
    }

    pub(crate) fn is_shared_ipv4(&self) -> bool {
        self.family == 4 && self.address[0] == 100 && (64..=127).contains(&self.address[1])
    }

    fn covers_address(&self, address: &[u8]) -> bool {
        self.address
            .iter()
            .zip(address)
            .enumerate()
            .all(|(index, (&network, &host))| {
                let bits = usize::from(self.prefix_len).saturating_sub(index * 8);
                (host ^ network) & prefix_mask(bits) == 0
            })
    }
}

fn prefix_mask(bits: usize) -> u8 {
    if bits == 0 {
        0
    } else {
        u8::MAX << (8 - bits.min(8))
    }
}
