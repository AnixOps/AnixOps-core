//! What a node does to an inner packet it forwards, as a subnet router, border
//! node, host group gateway or transit node (§4.5 point 6): lower the TTL or
//! Hop Limit, and answer an expired packet with ICMP time exceeded.

use std::collections::BTreeMap;
use std::net::IpAddr;

use mesh_native_core::MonoMs;

/// ICMP time exceeded messages per session peer and second.
const ERRORS_PER_SECOND: u8 = 10;
/// The largest ICMPv6 error, the minimum IPv6 MTU.
const MAX_V6_ERROR: usize = 1280;
const ICMP: u8 = 1;
const ICMPV6: u8 = 58;

/// The source and destination of an IPv4 or IPv6 packet.
pub(crate) fn addresses(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    let at = |from: usize, len: usize| packet.get(from..from + len);
    match packet.first()? >> 4 {
        4 => {
            let source: [u8; 4] = at(12, 4)?.try_into().ok()?;
            let destination: [u8; 4] = at(16, 4)?.try_into().ok()?;
            Some((source.into(), destination.into()))
        }
        6 => {
            let source: [u8; 16] = at(8, 16)?.try_into().ok()?;
            let destination: [u8; 16] = at(24, 16)?.try_into().ok()?;
            Some((source.into(), destination.into()))
        }
        _ => None,
    }
}

/// Lowers the TTL or Hop Limit of a packet that passed the checks of §4.5.
/// False, with the packet unchanged, if it expires here or is no IP packet.
pub(crate) fn lower_ttl(packet: &mut [u8]) -> bool {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= 20 && packet[8] > 1 => {
            packet[8] -= 1;
            // RFC 1624: the word holding the TTL went down by 0x0100.
            let old = u16::from_be_bytes([packet[10], packet[11]]);
            let (sum, carried) = old.overflowing_add(0x0100);
            let mut new = sum.wrapping_add(u16::from(carried));
            if new == 0xffff {
                new = 0;
            }
            packet[10..12].copy_from_slice(&new.to_be_bytes());
            true
        }
        Some(6) if packet.len() >= 40 && packet[7] > 1 => {
            packet[7] -= 1;
            true
        }
        _ => false,
    }
}

/// The ICMP or ICMPv6 time exceeded message from `own`, a virtual address of
/// this node in the family of `packet`, to the sender of `packet`. `None` where
/// no error may be sent: about an ICMP error, about a later fragment, or to an
/// address that names no single host.
pub(crate) fn time_exceeded(own: IpAddr, packet: &[u8]) -> Option<Vec<u8>> {
    let (source, _) = addresses(packet)?;
    if source.is_unspecified() || source.is_multicast() {
        return None;
    }
    match (own, source) {
        (IpAddr::V4(own), IpAddr::V4(to)) => {
            let header = usize::from(packet[0] & 0x0f) * 4;
            let later = u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff != 0;
            let error =
                packet[9] == ICMP && packet.get(header).is_none_or(|kind| !matches!(kind, 0 | 8));
            if later || error || header < 20 {
                return None;
            }
            let quoted = &packet[..packet.len().min(header + 8)];
            let total = u16::try_from(28 + quoted.len()).ok()?;
            let mut out = vec![0; 28];
            out[0] = 0x45;
            out[2..4].copy_from_slice(&total.to_be_bytes());
            out[8] = 64;
            out[9] = ICMP;
            out[12..16].copy_from_slice(&own.octets());
            out[16..20].copy_from_slice(&to.octets());
            out[20] = 11;
            out.extend_from_slice(quoted);
            let sum = checksum(&[&out[..20]]);
            out[10..12].copy_from_slice(&sum.to_be_bytes());
            let sum = checksum(&[&out[20..]]);
            out[22..24].copy_from_slice(&sum.to_be_bytes());
            Some(out)
        }
        (IpAddr::V6(own), IpAddr::V6(to)) => {
            // Types below 128 are errors.
            if packet[6] == ICMPV6 && packet.get(40).is_none_or(|kind| *kind < 128) {
                return None;
            }
            let quoted = &packet[..packet.len().min(MAX_V6_ERROR - 48)];
            let length = u16::try_from(8 + quoted.len()).ok()?;
            let mut out = vec![0; 48];
            out[0] = 0x60;
            out[4..6].copy_from_slice(&length.to_be_bytes());
            out[6] = ICMPV6;
            out[7] = 64;
            out[8..24].copy_from_slice(&own.octets());
            out[24..40].copy_from_slice(&to.octets());
            out[40] = 3;
            out.extend_from_slice(quoted);
            let pseudo = [0, 0, 0, ICMPV6];
            let upper = u32::from(length).to_be_bytes();
            let sum = checksum(&[&out[8..40], &upper, &pseudo, &out[40..]]);
            out[42..44].copy_from_slice(&sum.to_be_bytes());
            Some(out)
        }
        _ => None,
    }
}

/// The Internet checksum of the parts in order; all but the last are even.
fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0_u64;
    for part in parts {
        for word in part.chunks(2) {
            let low = word.get(1).copied().unwrap_or(0);
            sum += u64::from(u16::from_be_bytes([word[0], low]));
        }
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// The ICMP budget of each session peer.
#[derive(Default)]
pub(crate) struct ErrorBudget {
    /// Per peer: when its second began and what it used of it.
    used: BTreeMap<u32, (u64, u8)>,
}

impl ErrorBudget {
    pub fn admit(&mut self, now: MonoMs, peer: u32) -> bool {
        let (since, used) = self.used.entry(peer).or_insert((now.0, 0));
        if now.0.saturating_sub(*since) >= 1_000 {
            (*since, *used) = (now.0, 0);
        }
        let admitted = *used < ERRORS_PER_SECOND;
        *used += u8::from(admitted);
        admitted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(ttl: u8) -> Vec<u8> {
        let mut packet = vec![0; 28];
        packet[0] = 0x45;
        packet[3] = 28;
        packet[8] = ttl;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[192, 168, 1, 2]);
        let sum = checksum(&[&packet[..20]]);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        packet
    }

    #[test]
    fn the_ttl_goes_down_and_the_checksum_stays_right() {
        for ttl in 2..=255 {
            let mut packet = v4(ttl);
            assert!(lower_ttl(&mut packet));
            assert_eq!(packet, v4(ttl - 1));
        }
        let mut expiring = v4(1);
        assert!(!lower_ttl(&mut expiring));
        assert_eq!(expiring, v4(1));
    }

    #[test]
    fn an_expired_packet_is_answered() {
        let own = IpAddr::from([10, 0, 0, 9]);
        let answer = time_exceeded(own, &v4(1)).unwrap();
        assert_eq!(addresses(&answer), Some((own, IpAddr::from([10, 0, 0, 1]))));
        assert_eq!((answer[20], answer[21]), (11, 0));
        assert_eq!(&answer[28..], &v4(1)[..]);
        assert_eq!(checksum(&[&answer[..20]]), 0);
        assert_eq!(checksum(&[&answer[20..]]), 0);
        // Never about an error.
        assert!(time_exceeded(own, &answer).is_none());
    }

    #[test]
    fn errors_are_limited_per_peer_and_second() {
        let mut budget = ErrorBudget::default();
        let admitted = (0..20).filter(|_| budget.admit(MonoMs(5), 1)).count();
        assert_eq!(admitted, usize::from(ERRORS_PER_SECOND));
        assert!(budget.admit(MonoMs(5), 2));
        assert!(budget.admit(MonoMs(1_005), 1));
    }
}
