//! Address fields and the HKDF that §8 shares.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use mesh_native_core::symmetric::hmac_blake2s;
use mesh_native_core::SecretBytes;

/// `family` (1), `addr` (16), `port` (u16 little endian).
pub(crate) const ADDRESS_LEN: usize = 19;

/// IPv4-mapped addresses are folded to IPv4.
pub(crate) fn put_address(out: &mut Vec<u8>, address: SocketAddr) {
    let mut bytes = [0; 16];
    match address.ip().to_canonical() {
        IpAddr::V4(ip) => {
            out.push(4);
            bytes[..4].copy_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(6);
            bytes = ip.octets();
        }
    }
    out.extend_from_slice(&bytes);
    out.extend_from_slice(&address.port().to_le_bytes());
}

/// `None` for an unknown family or IPv4 with bytes after the address.
pub(crate) fn address(bytes: &[u8]) -> Option<SocketAddr> {
    let bytes: &[u8; ADDRESS_LEN] = bytes.try_into().ok()?;
    let mut ip = [0; 16];
    ip.copy_from_slice(&bytes[1..17]);
    let ip = match bytes[0] {
        4 if ip[4..].iter().all(|&byte| byte == 0) => {
            IpAddr::V4(Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]))
        }
        6 => IpAddr::V6(Ipv6Addr::from(ip)),
        _ => return None,
    };
    Some(SocketAddr::new(
        ip,
        u16::from_le_bytes([bytes[17], bytes[18]]),
    ))
}

/// The `family`, `addr` and `port` of an AddrPong after its transaction ID.
pub(crate) fn observed_address(bytes: &[u8]) -> Option<SocketAddr> {
    address(bytes)
}

pub(crate) fn array<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..at.checked_add(N)?)?.try_into().ok()
}

/// RFC 5869 with HMAC-BLAKE2s-256 and 32 bytes of output.
pub(crate) fn hkdf(salt: &[u8], ikm: &[u8], info: &[&[u8]]) -> SecretBytes {
    let prk = hmac_blake2s(salt, &[ikm]);
    let mut parts = info.to_vec();
    parts.push(&[0x01]);
    hmac_blake2s(prk.as_ref(), &parts)
}
