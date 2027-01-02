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

/// What becomes of an arriving packet.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Forward {
    /// Goes to the virtual interface: delivered here, or forwarded with its
    /// TTL lowered.
    Write(Vec<u8>),
    /// It expires here; the answer for its sender.
    Expired(Vec<u8>),
    Drop,
}

/// Decides about a packet that passed the checks of §4.5 points 1 to 5, at a
/// node with the virtual addresses `own`. `returns` says whether a packet to
/// another address would go back where it came from (point 6).
pub(crate) fn forward(
    own: &[IpAddr],
    returns: impl FnOnce(IpAddr) -> bool,
    mut packet: Vec<u8>,
) -> Forward {
    let Some((_, destination)) = addresses(&packet) else {
        return Forward::Drop;
    };
    if own.contains(&destination) {
        return Forward::Write(packet);
    }
    if returns(destination) {
        return Forward::Drop;
    }
    if lower_ttl(&mut packet) {
        return Forward::Write(packet);
    }
    own.iter()
        .find(|own| own.is_ipv4() == destination.is_ipv4())
        .and_then(|&own| time_exceeded(own, &packet))
        .map_or(Forward::Drop, Forward::Expired)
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

    /// A UDP packet from `fd00::1` to `fd00::2`.
    fn v6(hop_limit: u8) -> Vec<u8> {
        let mut packet = vec![0; 48];
        packet[0] = 0x60;
        packet[5] = 8;
        packet[6] = 17;
        packet[7] = hop_limit;
        (packet[8], packet[23]) = (0xfd, 1);
        (packet[24], packet[39]) = (0xfd, 2);
        packet
    }

    fn own() -> [IpAddr; 2] {
        let mut v6 = [0; 16];
        (v6[0], v6[15]) = (0xfd, 9);
        [IpAddr::from([10, 0, 0, 9]), IpAddr::from(v6)]
    }

    #[test]
    fn an_expired_ipv6_packet_is_answered_with_time_exceeded() {
        let Forward::Expired(answer) = forward(&own(), |_| false, v6(1)) else {
            panic!("not answered");
        };
        let source: [u8; 16] = v6(1)[8..24].try_into().unwrap();
        assert_eq!(addresses(&answer), Some((own()[1], IpAddr::from(source))));
        assert_eq!((answer[6], answer[40], answer[41]), (ICMPV6, 3, 0));
        assert_eq!(&answer[48..], &v6(1)[..]);
        let length = u32::from(u16::from_be_bytes([answer[4], answer[5]]));
        assert_eq!(length as usize, answer.len() - 40);
        let pseudo = [0, 0, 0, ICMPV6];
        let upper = length.to_be_bytes();
        assert_eq!(
            checksum(&[&answer[8..40], &upper, &pseudo, &answer[40..]]),
            0
        );
        // Never about an error.
        let mut error = answer;
        error[7] = 1;
        assert_eq!(forward(&own(), |_| false, error), Forward::Drop);
    }

    #[test]
    fn forwarding_lowers_the_ttl_and_never_sends_a_packet_back() {
        let written = forward(&own(), |_| false, v4(9));
        assert_eq!(written, Forward::Write(v4(8)));
        assert_eq!(forward(&own(), |_| false, v6(9)), Forward::Write(v6(8)));
        // Not even an expiry is answered for a packet that would go back.
        for ttl in [1, 9] {
            assert_eq!(forward(&own(), |_| true, v4(ttl)), Forward::Drop);
        }
        // Delivered here: untouched, and the question is not asked.
        let destination = [IpAddr::from([192, 168, 1, 2])];
        let delivered = forward(&destination, |_| panic!("asked"), v4(1));
        assert_eq!(delivered, Forward::Write(v4(1)));
        // Without an address of the family there is nobody to answer from.
        assert_eq!(forward(&own()[..1], |_| false, v6(1)), Forward::Drop);
        assert_eq!(forward(&own(), |_| false, vec![0; 40]), Forward::Drop);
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
