//! STUN Binding (RFC 5389) without I/O, and NAT type from its answers
//! (spec §20.1).
//!
//! A node answers a Binding request on its UDP listening port with the
//! address the request came from, and asks other nodes' UDP listening ports
//! the same to learn how its own NAT maps it. The servers a node asks and
//! how the answers are judged are this node's own design (spec §20.1,
//! "我方设计").

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

/// The magic cookie of every STUN message (RFC 5389 §6).
pub const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
/// Length of the STUN header.
pub const HEADER_LEN: usize = 20;
/// Longest request this node answers; a longer one is dropped, so that the
/// answer, at most 44 bytes, is never much larger than what asked for it.
pub const MAX_REQUEST: usize = 548;
/// Longest answer: header, attribute header and an IPv6 address.
pub const MAX_RESPONSE: usize = HEADER_LEN + 4 + 20;
/// Binding requests answered per second to one source (an IPv4 address or an
/// IPv6 /64).
pub const PER_SOURCE_PER_SECOND: u32 = 5;
/// Binding requests answered per second to all sources together.
pub const TOTAL_PER_SECOND: u32 = 200;
/// Sources the limiter keeps a record of.
const MAX_SOURCES: usize = 4096;

const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const MAPPED_ADDRESS: u16 = 0x0001;
const XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// A transaction ID: 96 random bits, echoed in the answer.
pub type TransactionId = [u8; 12];

/// A Binding request without attributes.
pub fn binding_request(transaction: &TransactionId) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN);
    out.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&COOKIE);
    out.extend_from_slice(transaction);
    out
}

fn header(datagram: &[u8]) -> Option<(u16, TransactionId, &[u8])> {
    if datagram.len() < HEADER_LEN || datagram[0] & 0xc0 != 0 || datagram[4..8] != COOKIE {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([datagram[2], datagram[3]]));
    if length % 4 != 0 || datagram.len() != HEADER_LEN + length {
        return None;
    }
    let kind = u16::from_be_bytes([datagram[0], datagram[1]]);
    let transaction: TransactionId = datagram[8..20].try_into().ok()?;
    Some((kind, transaction, &datagram[HEADER_LEN..]))
}

/// The attributes of a message body: (type, value). `None` when an
/// attribute does not fit.
fn attributes(mut body: &[u8]) -> Option<Vec<(u16, &[u8])>> {
    let mut out = Vec::new();
    while !body.is_empty() {
        if body.len() < 4 {
            return None;
        }
        let kind = u16::from_be_bytes([body[0], body[1]]);
        let length = usize::from(u16::from_be_bytes([body[2], body[3]]));
        let padded = length.checked_add(3)? & !3;
        if body.len() < 4 + padded {
            return None;
        }
        out.push((kind, &body[4..4 + length]));
        body = &body[4 + padded..];
    }
    Some(out)
}

/// The transaction ID of a Binding request this node answers. `None` for
/// anything else: another message type, a malformed or over-long message
/// ([`MAX_REQUEST`]), or one with an attribute this node does not know that
/// the sender requires to be understood (a type below 0x8000).
pub fn parse_request(datagram: &[u8]) -> Option<TransactionId> {
    if datagram.len() > MAX_REQUEST {
        return None;
    }
    let (kind, transaction, body) = header(datagram)?;
    if kind != BINDING_REQUEST {
        return None;
    }
    // No required attribute is known: a request with one is not answered.
    if attributes(body)?.iter().any(|(kind, _)| *kind < 0x8000) {
        return None;
    }
    Some(transaction)
}

/// Whether `datagram` has the header of a Binding request (diagnostics: a
/// request [`parse_request`] refuses).
pub fn is_binding_request(datagram: &[u8]) -> bool {
    header(datagram).is_some_and(|(kind, _, _)| kind == BINDING_REQUEST)
}

/// The attribute types of a message, for diagnostics; empty when the
/// attributes do not parse.
pub fn attribute_types(datagram: &[u8]) -> Vec<u16> {
    header(datagram)
        .and_then(|(_, _, body)| attributes(body))
        .map(|list| list.iter().map(|(kind, _)| *kind).collect())
        .unwrap_or_default()
}

/// A Binding success response with the XOR-MAPPED-ADDRESS of `address`
/// (RFC 5389 §15.2). An IPv4-mapped IPv6 address is answered as IPv4.
pub fn binding_response(transaction: &TransactionId, address: SocketAddr) -> Vec<u8> {
    let port = address.port() ^ u16::from_be_bytes([COOKIE[0], COOKIE[1]]);
    let mut value = vec![0u8];
    match address.ip().to_canonical() {
        IpAddr::V4(ip) => {
            value.push(0x01);
            value.extend_from_slice(&port.to_be_bytes());
            let mut octets = ip.octets();
            for (octet, mask) in octets.iter_mut().zip(COOKIE) {
                *octet ^= mask;
            }
            value.extend_from_slice(&octets);
        }
        IpAddr::V6(ip) => {
            value.push(0x02);
            value.extend_from_slice(&port.to_be_bytes());
            let mut octets = ip.octets();
            let mask: Vec<u8> = COOKIE.iter().chain(transaction.iter()).copied().collect();
            for (octet, mask) in octets.iter_mut().zip(mask) {
                *octet ^= mask;
            }
            value.extend_from_slice(&octets);
        }
    }
    let mut out = Vec::with_capacity(HEADER_LEN + 4 + value.len());
    out.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
    out.extend_from_slice(&((4 + value.len()) as u16).to_be_bytes());
    out.extend_from_slice(&COOKIE);
    out.extend_from_slice(transaction);
    out.extend_from_slice(&XOR_MAPPED_ADDRESS.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(&value);
    out
}

fn address_of(value: &[u8], transaction: &TransactionId, xor: bool) -> Option<SocketAddr> {
    if value.len() < 8 {
        return None;
    }
    let mut port = u16::from_be_bytes([value[2], value[3]]);
    if xor {
        port ^= u16::from_be_bytes([COOKIE[0], COOKIE[1]]);
    }
    match value[1] {
        0x01 if value.len() == 8 => {
            let mut octets: [u8; 4] = value[4..8].try_into().ok()?;
            if xor {
                for (octet, mask) in octets.iter_mut().zip(COOKIE) {
                    *octet ^= mask;
                }
            }
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        }
        0x02 if value.len() == 20 => {
            let mut octets: [u8; 16] = value[4..20].try_into().ok()?;
            if xor {
                let mask: Vec<u8> = COOKIE.iter().chain(transaction.iter()).copied().collect();
                for (octet, mask) in octets.iter_mut().zip(mask) {
                    *octet ^= mask;
                }
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}

/// The transaction ID and the mapped address of a Binding success response
/// (XOR-MAPPED-ADDRESS; the plain MAPPED-ADDRESS of old servers is taken
/// when there is none). `None` for anything else.
pub fn parse_response(datagram: &[u8]) -> Option<(TransactionId, SocketAddr)> {
    let (kind, transaction, body) = header(datagram)?;
    if kind != BINDING_SUCCESS {
        return None;
    }
    let attributes = attributes(body)?;
    let mapped = attributes
        .iter()
        .find(|(kind, _)| *kind == XOR_MAPPED_ADDRESS)
        .and_then(|(_, value)| address_of(value, &transaction, true))
        .or_else(|| {
            attributes
                .iter()
                .find(|(kind, _)| *kind == MAPPED_ADDRESS)
                .and_then(|(_, value)| address_of(value, &transaction, false))
        })?;
    Some((transaction, mapped))
}

/// Limits the Binding requests a socket answers, so that it cannot be used
/// to flood a victim with answers: each source (an IPv4 address, an IPv6
/// /64) gets [`PER_SOURCE_PER_SECOND`] answers per second, all sources
/// together [`TOTAL_PER_SECOND`]. Windows of one second.
#[derive(Default)]
pub struct Limiter {
    sources: HashMap<IpAddr, (Instant, u32)>,
    total: Option<(Instant, u32)>,
}

fn source_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(ip) => IpAddr::V4(ip),
        IpAddr::V6(ip) => {
            let mut octets = ip.octets();
            octets[8..].fill(0);
            IpAddr::V6(Ipv6Addr::from(octets))
        }
    }
}

impl Limiter {
    /// Whether a request from `source` is answered now; counts it when it
    /// is.
    pub fn allow(&mut self, source: IpAddr, now: Instant) -> bool {
        let second = Duration::from_secs(1);
        let total = match self.total {
            Some((start, count)) if now.saturating_duration_since(start) < second => (start, count),
            _ => (now, 0),
        };
        if total.1 >= TOTAL_PER_SECOND {
            self.total = Some(total);
            return false;
        }
        let key = source_key(source);
        if self.sources.len() >= MAX_SOURCES && !self.sources.contains_key(&key) {
            self.sources
                .retain(|_, (start, _)| now.saturating_duration_since(*start) < second);
            if self.sources.len() >= MAX_SOURCES {
                return false;
            }
        }
        let own = match self.sources.get(&key) {
            Some(&(start, count)) if now.saturating_duration_since(start) < second => {
                (start, count)
            }
            _ => (now, 0),
        };
        if own.1 >= PER_SOURCE_PER_SECOND {
            self.sources.insert(key, own);
            return false;
        }
        self.sources.insert(key, (own.0, own.1 + 1));
        self.total = Some((total.0, total.1 + 1));
        true
    }
}

/// One answer: the server that gave it and the address it saw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample {
    pub server: SocketAddr,
    pub mapped: SocketAddr,
}

/// What an address of a server says about the node's NAT. A server on the
/// same private network sees the node's private address whatever NAT the
/// node is behind towards the internet, and a server in carrier-grade NAT
/// space sits behind the same NAT layer, so neither is asked.
pub fn server_usable(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
                || octets[0] == 0
                || octets[0] >= 240
                // 100.64.0.0/10, carrier-grade NAT.
                || (octets[0] == 100 && octets[1] & 0xc0 == 0x40))
        }
        IpAddr::V6(ip) => {
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                // fe80::/10 and fc00::/7.
                || ip.segments()[0] & 0xffc0 == 0xfe80
                || ip.segments()[0] & 0xfe00 == 0xfc00)
        }
    }
}

/// `NatType` values of route information (spec §2.2).
pub mod nat_type {
    pub const UNKNOWN: i32 = 0;
    pub const OPEN_INTERNET: i32 = 1;
    pub const NO_PAT: i32 = 2;
    pub const FULL_CONE: i32 = 3;
    pub const RESTRICTED_CONE: i32 = 4;
    pub const PORT_RESTRICTED_CONE: i32 = 5;
    pub const SYMMETRIC: i32 = 6;
}

/// The NAT type the answers of one local socket show (spec §20.1,
/// "我方设计"): the socket bound to `local_port` asked each server of
/// `samples` from the same port.
///
/// - Every answer shows the socket's own port and an address of this
///   machine (`local_ips`): no NAT, [`nat_type::OPEN_INTERNET`], even with a
///   single server.
/// - Otherwise at least two servers with different addresses are needed. All
///   answers equal: the mapping does not depend on the destination, a cone.
///   A probe cannot tell the filtering rules apart, so it is announced as
///   the strictest cone, [`nat_type::PORT_RESTRICTED_CONE`], which hole
///   punching handles as well as the others. Answers that differ: symmetric.
/// - Anything less: [`nat_type::UNKNOWN`].
///
/// IPv4 answers are judged when there are any, else IPv6 ones.
pub fn classify(local_port: u16, local_ips: &[IpAddr], samples: &[Sample]) -> i32 {
    let v4: Vec<&Sample> = samples
        .iter()
        .filter(|sample| sample.server.ip().to_canonical().is_ipv4())
        .collect();
    let used: Vec<&Sample> = if v4.is_empty() {
        samples.iter().collect()
    } else {
        v4
    };
    if used.is_empty() {
        return nat_type::UNKNOWN;
    }
    let own = |sample: &&Sample| {
        sample.mapped.port() == local_port
            && local_ips
                .iter()
                .any(|ip| ip.to_canonical() == sample.mapped.ip().to_canonical())
    };
    if used.iter().all(own) {
        return nat_type::OPEN_INTERNET;
    }
    let mut servers: Vec<IpAddr> = used
        .iter()
        .map(|sample| sample.server.ip().to_canonical())
        .collect();
    servers.sort();
    servers.dedup();
    if servers.len() < 2 {
        return nat_type::UNKNOWN;
    }
    let first = used[0].mapped;
    if used.iter().all(|sample| {
        sample.mapped.ip().to_canonical() == first.ip().to_canonical()
            && sample.mapped.port() == first.port()
    }) {
        nat_type::PORT_RESTRICTED_CONE
    } else {
        nat_type::SYMMETRIC
    }
}

/// How hole punching sees a NAT type announced in route information.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NatClass {
    Unknown,
    /// No NAT: types 1 and 2.
    Open,
    /// An endpoint-independent mapping: types 3, 4 and 5.
    Cone,
    /// Types 6 to 9.
    Symmetric,
}

impl NatClass {
    pub fn from_wire(value: i32) -> Self {
        match value {
            1 | 2 => NatClass::Open,
            3..=5 => NatClass::Cone,
            6..=9 => NatClass::Symmetric,
            _ => NatClass::Unknown,
        }
    }

    /// The name the status shows.
    pub fn as_str(self) -> &'static str {
        match self {
            NatClass::Unknown => "unknown",
            NatClass::Open => "open",
            NatClass::Cone => "cone",
            NatClass::Symmetric => "symmetric",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TX: TransactionId = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];

    fn sa(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn sample(server: &str, mapped: &str) -> Sample {
        Sample {
            server: sa(server),
            mapped: sa(mapped),
        }
    }

    #[test]
    fn a_binding_request_is_the_bare_header() {
        let request = binding_request(&TX);
        assert_eq!(request.len(), HEADER_LEN);
        assert_eq!(&request[..4], &[0, 1, 0, 0]);
        assert_eq!(&request[4..8], &COOKIE);
        assert_eq!(&request[8..], &TX);
        assert_eq!(parse_request(&request), Some(TX));
    }

    #[test]
    fn the_response_carries_the_xor_mapped_ipv4_address() {
        let response = binding_response(&TX, sa("192.0.2.1:32853"));
        assert_eq!(response.len(), 32);
        // Success response, body length 12, the cookie, the transaction.
        assert_eq!(&response[..4], &[0x01, 0x01, 0x00, 0x0c]);
        assert_eq!(&response[8..20], &TX);
        // RFC 5769's IPv4 vector: 192.0.2.1:32853 is 0xa147 and e112a643.
        assert_eq!(&response[20..24], &[0x00, 0x20, 0x00, 0x08]);
        assert_eq!(
            &response[24..32],
            &[0x00, 0x01, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43]
        );
        assert_eq!(parse_response(&response), Some((TX, sa("192.0.2.1:32853"))));
    }

    #[test]
    fn the_response_carries_the_xor_mapped_ipv6_address() {
        let address = sa("[2001:db8:1234:5678:11:2233:4455:6677]:32853");
        let response = binding_response(&TX, address);
        assert_eq!(response.len(), 44);
        assert_eq!(&response[2..4], &[0x00, 0x18]);
        assert_eq!(&response[24..28], &[0x00, 0x02, 0xa1, 0x47]);
        // The first four address bytes are XORed with the cookie, the rest
        // with the transaction ID.
        assert_eq!(&response[28..32], &[0x01, 0x13, 0xa9, 0xfa]);
        // Byte 4 of the address (0x12 of 1234) is masked with TX[0].
        assert_eq!(response[32], 0x12 ^ TX[0]);
        assert_eq!(parse_response(&response), Some((TX, address)));
    }

    #[test]
    fn an_ipv4_mapped_source_is_answered_as_ipv4() {
        let response = binding_response(&TX, sa("[::ffff:203.0.113.7]:4000"));
        assert_eq!(response.len(), 32);
        assert_eq!(
            parse_response(&response),
            Some((TX, sa("203.0.113.7:4000")))
        );
    }

    #[test]
    fn the_transaction_id_is_echoed() {
        let other: TransactionId = [9; 12];
        let response = binding_response(&other, sa("198.51.100.2:1"));
        assert_eq!(parse_response(&response).map(|(id, _)| id), Some(other));
    }

    #[test]
    fn the_answer_is_never_much_larger_than_the_request() {
        let request = binding_request(&TX);
        let response = binding_response(&TX, sa("[2001:db8::1]:1"));
        assert!(response.len() <= MAX_RESPONSE);
        // At most 2.2 times the smallest request.
        assert!(response.len() * 10 <= request.len() * 22);
    }

    #[test]
    fn a_plain_mapped_address_is_accepted_from_an_old_server() {
        let mut response = vec![0x01, 0x01, 0x00, 0x0c];
        response.extend_from_slice(&COOKIE);
        response.extend_from_slice(&TX);
        response.extend_from_slice(&[
            0x00, 0x01, 0x00, 0x08, 0x00, 0x01, 0x0f, 0xa0, 203, 0, 113, 9,
        ]);
        assert_eq!(
            parse_response(&response),
            Some((TX, sa("203.0.113.9:4000")))
        );
    }

    #[test]
    fn requests_that_are_not_plain_bindings_are_dropped() {
        let request = binding_request(&TX);
        // A response is not a request, nor a request a response.
        assert_eq!(
            parse_request(&binding_response(&TX, sa("192.0.2.1:1"))),
            None
        );
        assert_eq!(parse_response(&request), None);
        // Wrong cookie, short, long, a length that does not match.
        let mut bad = request.clone();
        bad[4] = 0;
        assert_eq!(parse_request(&bad), None);
        assert_eq!(parse_request(&request[..19]), None);
        let mut long = request.clone();
        long.extend_from_slice(&[0u8; 4]);
        assert_eq!(parse_request(&long), None);
        let mut oversize = request.clone();
        let body = vec![0u8; MAX_REQUEST];
        oversize[2..4].copy_from_slice(&(body.len() as u16).to_be_bytes());
        oversize.extend_from_slice(&body);
        assert_eq!(parse_request(&oversize), None);
        // A body that is not a multiple of four.
        let mut odd = request.clone();
        odd[2..4].copy_from_slice(&3u16.to_be_bytes());
        odd.extend_from_slice(&[0, 0, 0]);
        assert_eq!(parse_request(&odd), None);
        // The top two bits must be zero.
        let mut top = request;
        top[0] = 0x40;
        assert_eq!(parse_request(&top), None);
    }

    #[test]
    fn unknown_required_attributes_drop_the_request_and_optional_ones_do_not() {
        let with = |kind: u16| {
            let mut request = binding_request(&TX);
            request[2..4].copy_from_slice(&8u16.to_be_bytes());
            request.extend_from_slice(&kind.to_be_bytes());
            request.extend_from_slice(&4u16.to_be_bytes());
            request.extend_from_slice(b"abcd");
            request
        };
        // SOFTWARE (0x8022) may be ignored.
        assert_eq!(parse_request(&with(0x8022)), Some(TX));
        // USERNAME (0x0006) or an unassigned required type may not.
        assert_eq!(parse_request(&with(0x0006)), None);
        assert_eq!(parse_request(&with(0x7fff)), None);
        // An attribute that runs past the message.
        let mut cut = binding_request(&TX);
        cut[2..4].copy_from_slice(&4u16.to_be_bytes());
        cut.extend_from_slice(&[0x80, 0x22, 0x00, 0x20]);
        assert_eq!(parse_request(&cut), None);
    }

    #[test]
    fn a_source_gets_five_answers_a_second_and_the_window_moves() {
        let mut limiter = Limiter::default();
        let start = Instant::now();
        let source: IpAddr = "192.0.2.5".parse().unwrap();
        let answered = (0..50).filter(|_| limiter.allow(source, start)).count();
        assert_eq!(answered, PER_SOURCE_PER_SECOND as usize);
        // Another source is not held back by the first.
        assert!(limiter.allow("192.0.2.6".parse().unwrap(), start));
        // A second later the first has its answers again.
        assert!(limiter.allow(source, start + Duration::from_millis(1100)));
    }

    #[test]
    fn an_ipv6_source_is_limited_per_slash_64() {
        let mut limiter = Limiter::default();
        let now = Instant::now();
        let mut answered = 0;
        for last in 0..50u16 {
            let source: IpAddr = format!("2001:db8:1:2::{last:x}").parse().unwrap();
            if limiter.allow(source, now) {
                answered += 1;
            }
        }
        assert_eq!(answered, PER_SOURCE_PER_SECOND);
        // A mapped IPv4 source counts as its IPv4 address.
        let mapped: IpAddr = "::ffff:192.0.2.9".parse().unwrap();
        let plain: IpAddr = "192.0.2.9".parse().unwrap();
        for _ in 0..PER_SOURCE_PER_SECOND {
            assert!(limiter.allow(mapped, now));
        }
        assert!(!limiter.allow(plain, now));
    }

    #[test]
    fn all_sources_together_are_limited() {
        let mut limiter = Limiter::default();
        let now = Instant::now();
        let mut answered = 0u32;
        for n in 0..1000u32 {
            let source = IpAddr::V4(Ipv4Addr::from(0xc000_0200 + n));
            if limiter.allow(source, now) {
                answered += 1;
            }
        }
        assert_eq!(answered, TOTAL_PER_SECOND);
    }

    #[test]
    fn private_and_shared_address_space_servers_are_not_asked() {
        for text in [
            "10.0.0.1",
            "192.168.1.1",
            "172.16.0.9",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "fd00::1",
            "fe80::1",
            "::1",
        ] {
            assert!(!server_usable(text.parse().unwrap()), "{text}");
        }
        for text in ["198.18.1.1", "203.0.113.5", "8.8.8.8", "2001:db8::1"] {
            assert!(server_usable(text.parse().unwrap()), "{text}");
        }
    }

    #[test]
    fn no_translation_is_an_open_internet_even_with_one_server() {
        let ips = ["198.18.1.2".parse().unwrap()];
        let one = [sample("198.18.1.1:11010", "198.18.1.2:40000")];
        assert_eq!(classify(40000, &ips, &one), nat_type::OPEN_INTERNET);
        // The address is the machine's but the port changed: not open.
        let moved = [sample("198.18.1.1:11010", "198.18.1.2:40001")];
        assert_eq!(classify(40000, &ips, &moved), nat_type::UNKNOWN);
    }

    #[test]
    fn the_same_mapping_for_two_servers_is_a_cone_and_different_ones_are_symmetric() {
        let ips = ["192.168.1.10".parse().unwrap()];
        let cone = [
            sample("198.18.1.1:11010", "203.0.113.5:40000"),
            sample("198.18.1.4:11010", "203.0.113.5:40000"),
        ];
        assert_eq!(classify(40000, &ips, &cone), nat_type::PORT_RESTRICTED_CONE);
        let symmetric = [
            sample("198.18.1.1:11010", "203.0.113.5:40000"),
            sample("198.18.1.4:11010", "203.0.113.5:51234"),
        ];
        assert_eq!(classify(40000, &ips, &symmetric), nat_type::SYMMETRIC);
        // Two servers at different ports of one address are one server.
        let same = [
            sample("198.18.1.1:11010", "203.0.113.5:40000"),
            sample("198.18.1.1:11011", "203.0.113.5:40000"),
        ];
        assert_eq!(classify(40000, &ips, &same), nat_type::UNKNOWN);
        assert_eq!(classify(40000, &ips, &cone[..1]), nat_type::UNKNOWN);
        assert_eq!(classify(40000, &ips, &[]), nat_type::UNKNOWN);
    }

    #[test]
    fn ipv4_answers_decide_before_ipv6_ones() {
        let ips = ["192.168.1.10".parse().unwrap()];
        let mixed = [
            sample("198.18.1.1:11010", "203.0.113.5:40000"),
            sample("198.18.1.4:11010", "203.0.113.5:40000"),
            sample("[2001:db8::1]:11010", "[2001:db8:5::7]:1"),
        ];
        assert_eq!(
            classify(40000, &ips, &mixed),
            nat_type::PORT_RESTRICTED_CONE
        );
    }

    #[test]
    fn nat_types_fall_into_four_classes() {
        assert_eq!(NatClass::from_wire(0), NatClass::Unknown);
        assert_eq!(NatClass::from_wire(1), NatClass::Open);
        assert_eq!(NatClass::from_wire(2), NatClass::Open);
        for value in 3..=5 {
            assert_eq!(NatClass::from_wire(value), NatClass::Cone);
        }
        for value in 6..=9 {
            assert_eq!(NatClass::from_wire(value), NatClass::Symmetric);
        }
        assert_eq!(NatClass::from_wire(10), NatClass::Unknown);
        assert_eq!(NatClass::from_wire(-1), NatClass::Unknown);
    }
}
