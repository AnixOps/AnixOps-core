//! Handshake MACs, cookies, and responder admission (§§3.5–3.7).
//!
//! Expire reassembly slots before inspecting an incoming packet. For a first
//! fragment, call [`Admission::inspect_first`]. Only [`Disposition::Cookie`]
//! produces a reply, sent on the triggering path. On admission, give the
//! reassembler the result of [`Admission::admit_slot`] as its slot context,
//! together with the first fragment's verified MAC2 flag. Authenticate later
//! fragments with [`Admission::verifies_mac1`], and use
//! [`Admission::verifies_tail_mac2`] when the slot requires a MAC2.
//! Transfer the completed message and its original [`AdmittedSlot`] to
//! [`Admission::try_enqueue`]. Dropping the context on expiry or conflict
//! releases its quota. Report occupancy changes with [`Admission::refresh_load`].

mod cookie;
pub mod limits;
pub mod replay;
pub mod resources;
mod worker;

pub use cookie::{CookieSecrets, HandshakeMac, InitiatorCookie, COOKIE_REPLY_LEN};
pub use resources::{Platform, Resources, SlotPermit};
pub use worker::{AdmissionTime, ConnectionAction, ConnectionState, ResponderHandshake, Response};

use std::collections::{HashSet, VecDeque};
use std::hash::{BuildHasherDefault, DefaultHasher, Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use subtle::ConstantTimeEq;

/// The carrier-provided origin. Forwarded peer and session come from the authenticated link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source {
    Udp(SocketAddr),
    Tcp(SocketAddr),
    Quic(SocketAddr),
    Forwarded {
        peer: u32,
        session: u32,
        src_node: u32,
        enabled: bool,
    },
}

impl Source {
    fn connected(self) -> bool {
        matches!(self, Self::Tcp(_) | Self::Quic(_))
    }
}

/// Attribution for known-source (K-class) quotas.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Known {
    Unknown,
    Member(u32),
    Shared(IpAddr),
}

/// Endpoint-index results for this source IP and enabled members only. Supply all
/// matching sessions and registrations, including ties, from locally loaded data.
#[derive(Default)]
pub struct EndpointEvidence<'a> {
    pub sessions: &'a [(SocketAddr, u32)],
    pub registered: &'a [(IpAddr, u32, bool)],
}

impl EndpointEvidence<'_> {
    fn classify(&self, source: Source) -> Known {
        let address = match source {
            Source::Forwarded {
                peer,
                enabled: true,
                ..
            } => return Known::Member(peer),
            Source::Forwarded { .. } => return Known::Unknown,
            Source::Udp(address) | Source::Tcp(address) | Source::Quic(address) => address,
        };
        let ip = address.ip();
        let sessions = self
            .sessions
            .iter()
            .filter(|(endpoint, _)| endpoint.ip() == ip);
        if let Some(peer) = sole_peer(
            sessions
                .clone()
                .filter(|(endpoint, _)| *endpoint == address)
                .map(|(_, peer)| *peer),
        ) {
            return Known::Member(peer);
        }
        if let Some(peer) = sole_peer(sessions.clone().map(|(_, peer)| *peer)) {
            return Known::Member(peer);
        }
        let registrations = self
            .registered
            .iter()
            .filter(|(endpoint, _, _)| *endpoint == ip);
        if let Some(peer) = sole_peer(
            registrations
                .clone()
                .filter(|(_, _, verified)| *verified)
                .map(|(_, peer, _)| *peer),
        ) {
            return Known::Member(peer);
        }
        if sessions.count() == 0 {
            if let Some(peer) = sole_peer(registrations.clone().map(|(_, peer, _)| *peer)) {
                return Known::Member(peer);
            }
            if registrations.count() == 0 {
                return Known::Unknown;
            }
        }
        Known::Shared(ip)
    }
}

fn sole_peer(mut peers: impl Iterator<Item = u32>) -> Option<u32> {
    let first = peers.next()?;
    peers.all(|peer| peer == first).then_some(first)
}

/// Authentication fields borrowed from a checked §3.2 message 1 fragment.
pub struct FragmentAuthentication<'a> {
    source: Source,
    header_and_data: &'a [u8],
    through_mac1: &'a [u8],
    mac1: &'a [u8; 16],
    mac2: &'a [u8; 16],
    sender_index: u32,
    frag_idx: u8,
    frag_count: u8,
    total_len: u16,
}

impl<'a> FragmentAuthentication<'a> {
    /// `mtu` is the available datagram size for UDP and QUIC.
    pub fn parse(packet: &'a [u8], source: Source, mtu: usize) -> Option<Self> {
        if packet.len() <= 48 || packet[0] != 1 || packet[3] != 0 || packet[8..12] != [0; 4] {
            return None;
        }
        let (through_mac1, mac2) = packet.split_last_chunk::<16>()?;
        let (header_and_data, mac1) = through_mac1.split_last_chunk::<16>()?;
        let sender_index = u32::from_le_bytes(packet[4..8].try_into().ok()?);
        let (frag_idx, frag_count) = (packet[1], packet[2]);
        let total_len = u16::from_le_bytes(packet[12..14].try_into().ok()?);
        let offset = usize::from(u16::from_le_bytes(packet[14..16].try_into().ok()?));
        let len = header_and_data.len() - 16;
        if sender_index == 0
            || frag_idx >= frag_count
            || frag_count > 3
            || !(1530..=2072).contains(&total_len)
            || offset + len > usize::from(total_len)
        {
            return None;
        }
        let fragment = Self {
            source,
            header_and_data,
            through_mac1,
            mac1,
            mac2,
            sender_index,
            frag_idx,
            frag_count,
            total_len,
        };
        fragment.fits_carrier(mtu, len).then_some(fragment)
    }

    fn fits_carrier(&self, mtu: usize, len: usize) -> bool {
        let total = usize::from(self.total_len);
        let max = match self.source {
            Source::Tcp(_) => {
                return self.frag_count == 1
                    && len == total
                    && bool::from(self.mac2.ct_eq(&[0; 16]));
            }
            Source::Forwarded { .. } => 960,
            Source::Udp(_) | Source::Quic(_) => mtu.saturating_sub(48).min(1152),
        };
        self.frag_count >= 2
            && max >= 691
            && len <= max
            && total <= usize::from(self.frag_count) * max
            && (self.frag_idx + 1 == self.frag_count || len >= 691)
    }
}

/// The only packet emitted by front-door admission is a rate-limited cookie reply on `Source`.
pub enum Disposition {
    Drop,
    Cookie([u8; COOKIE_REPLY_LEN]),
    Proceed(FragmentAdmission),
}

/// Retain the first fragment's admission data in its reassembly slot.
pub struct FragmentAdmission {
    source: Source,
    known: Known,
    sender_index: u32,
    local_key: usize,
    frag_count: u8,
    total_len: u16,
    verified_address: bool,
    mac2_verified: bool,
}

impl FragmentAdmission {
    pub fn mac2_verified(&self) -> bool {
        self.mac2_verified
    }
}

/// First-fragment decisions and the quota lease held by a reassembly slot.
/// Transfer this value to the work queue only after exact reassembly succeeds.
#[must_use]
pub struct AdmittedSlot {
    first: FragmentAdmission,
    permit: SlotPermit,
}

impl AdmittedSlot {
    pub fn first(&self) -> &FragmentAdmission {
        &self.first
    }
}

#[derive(Clone, Copy, Eq)]
struct DedupKey(u32, [u8; 16]);

impl PartialEq for DedupKey {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0 && bool::from(self.1.ct_eq(&other.1))
    }
}

impl Hash for DedupKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
        self.1.hash(state);
    }
}

struct Recent {
    keys: HashSet<DedupKey, BuildHasherDefault<DefaultHasher>>,
    entries: VecDeque<(u64, DedupKey)>,
    limit: usize,
}

impl Recent {
    fn new(limit: usize) -> Self {
        Self {
            keys: HashSet::default(),
            entries: VecDeque::with_capacity(limit),
            limit,
        }
    }

    fn insert(&mut self, now_ms: u64, key: DedupKey) -> bool {
        while self
            .entries
            .front()
            .is_some_and(|(time, _)| now_ms.saturating_sub(*time) >= 10_000)
        {
            if let Some((_, expired)) = self.entries.pop_front() {
                self.keys.remove(&expired);
            }
        }
        // Preserve the ten-second replay horizon even when the fixed cache is full.
        if self.entries.len() >= self.limit || !self.keys.insert(key) {
            return false;
        }
        self.entries.push_back((now_ms, key));
        true
    }
}

#[derive(Default)]
struct Load {
    first: VecDeque<u64>,
    hard: bool,
    until_ms: u64,
}

impl Load {
    fn requires_cookie(&mut self, now_ms: u64, first: bool, hard: bool) -> bool {
        if first {
            if self.first.len() == 51 {
                self.first.pop_front();
            }
            self.first.push_back(now_ms);
        }
        while self
            .first
            .front()
            .is_some_and(|time| now_ms.saturating_sub(*time) >= 1_000)
        {
            self.first.pop_front();
        }
        if self.first.len() == 51 {
            self.until_ms = self.until_ms.max(self.first[0].saturating_add(11_000));
        }
        if self.hard && !hard {
            self.until_ms = self.until_ms.max(now_ms.saturating_add(10_000));
        }
        self.hard = hard;
        hard || now_ms < self.until_ms
    }
}

/// The bounded handshake ingress and worker queues for one network instance.
pub struct Admission<Message> {
    keys: Vec<HandshakeMac>,
    cookies: CookieSecrets,
    resources: Resources,
    recent: Recent,
    load: Load,
    ready: VecDeque<Queued<Message>>,
}

impl<Message> Admission<Message> {
    /// The caller supplies all still-accepted local keys, including any rotation predecessor.
    pub fn new(platform: Platform, keys: Vec<HandshakeMac>, cookies: CookieSecrets) -> Self {
        let resources = Resources::new(platform);
        let ready = VecDeque::with_capacity(resources.queue_limit());
        let dedup_limit = match platform {
            Platform::Desktop => 4096,
            Platform::OpenWrt | Platform::Android => 1024,
            Platform::Ios => 512,
        };
        Self {
            keys,
            cookies,
            resources,
            recent: Recent::new(dedup_limit),
            load: Load::default(),
            ready,
        }
    }

    pub fn rotate_cookie_secret(&mut self, now_ms: u64, fresh: crate::SecretBytes) {
        self.cookies.rotate(now_ms, fresh);
    }

    fn requires_cookie(&mut self, now_ms: u64, first: bool) -> bool {
        let pool = self.resources.pool_limit();
        let hard = self.resources.unverified() >= pool / 4
            || self.resources.occupied() >= pool / 2
            || self.ready.len() == self.resources.queue_limit();
        self.load.requires_cookie(now_ms, first, hard)
    }

    /// Refresh load when transport state changes and at caller-driven timer ticks.
    pub fn refresh_load(&mut self, now_ms: u64) {
        self.requires_cookie(now_ms, false);
    }

    /// Check MAC1 without allocating or consulting a reassembly slot.
    pub fn verifies_mac1(&self, input: &[u8], tag: &[u8; 16]) -> bool {
        self.keys.iter().any(|key| key.verifies_mac1(input, tag))
    }

    /// Apply the first fragment's MAC2 policy before the pool checks tail consistency.
    pub fn verifies_tail_mac2(
        &self,
        now_ms: u64,
        first: &FragmentAdmission,
        input: &[u8],
        tag: &[u8; 16],
    ) -> bool {
        !first.mac2_verified || self.cookies.verifies(now_ms, first.source, input, tag)
    }

    /// A reply salt is requested only for a fresh, eligible first fragment. Supply 16 random bytes.
    pub fn inspect_first(
        &mut self,
        now_ms: u64,
        evidence: &EndpointEvidence<'_>,
        fragment: &FragmentAuthentication<'_>,
        salt: impl FnOnce() -> [u8; 16],
    ) -> Disposition {
        if fragment.frag_idx != 0 {
            return Disposition::Drop;
        }
        let Some(key) = self
            .keys
            .iter()
            .position(|key| key.verifies_mac1(fragment.header_and_data, fragment.mac1))
        else {
            return Disposition::Drop;
        };
        let required = self.requires_cookie(now_ms, true);
        if !self
            .recent
            .insert(now_ms, DedupKey(fragment.sender_index, *fragment.mac1))
        {
            return Disposition::Drop;
        }
        let source = fragment.source;
        let expected = evidence.classify(source);
        let known_udp = matches!(source, Source::Udp(_)) && expected != Known::Unknown;
        let mac2_verified = !source.connected()
            && self
                .cookies
                .verifies(now_ms, source, fragment.through_mac1, fragment.mac2);
        if (required || known_udp) && !source.connected() && !mac2_verified {
            return self.challenge(now_ms, expected, fragment, key, salt);
        }
        let known = if matches!(source, Source::Udp(_)) && !mac2_verified {
            Known::Unknown
        } else {
            expected
        };
        let verified_address = source.connected()
            || mac2_verified
            || matches!(source, Source::Forwarded { enabled: true, .. });
        Disposition::Proceed(FragmentAdmission {
            source,
            known,
            sender_index: fragment.sender_index,
            local_key: key,
            frag_count: fragment.frag_count,
            total_len: fragment.total_len,
            verified_address,
            mac2_verified,
        })
    }

    /// Verify a later fragment against the MAC policy recorded on its first fragment.
    pub fn verify_tail(
        &self,
        now_ms: u64,
        first: &FragmentAdmission,
        tail: &FragmentAuthentication<'_>,
    ) -> bool {
        if tail.frag_idx == 0
            || tail.source != first.source
            || tail.sender_index != first.sender_index
            || tail.frag_count != first.frag_count
            || tail.total_len != first.total_len
            || !self
                .keys
                .get(first.local_key)
                .is_some_and(|key| key.verifies_mac1(tail.header_and_data, tail.mac1))
        {
            return false;
        }
        self.verifies_tail_mac2(now_ms, first, tail.through_mac1, tail.mac2)
    }

    fn challenge(
        &mut self,
        now_ms: u64,
        expected: Known,
        fragment: &FragmentAuthentication<'_>,
        key: usize,
        salt: impl FnOnce() -> [u8; 16],
    ) -> Disposition {
        let Some(cookie) = self.cookies.issue(now_ms, fragment.source) else {
            return Disposition::Drop;
        };
        if self
            .resources
            .cookie(now_ms, fragment.source, expected != Known::Unknown)
        {
            if let Some(reply) =
                self.keys[key].reply(fragment.sender_index, fragment.mac1, salt(), cookie)
            {
                return Disposition::Cookie(reply);
            }
        }
        Disposition::Drop
    }

    /// Acquire this only when the first fragment opens a new reassembly slot.
    /// Keep the permit in the slot through reassembly, conflict, or expiry.
    pub fn admit_slot(&mut self, now_ms: u64, fragment: FragmentAdmission) -> Option<AdmittedSlot> {
        let permit = self.resources.admit_slot(
            now_ms,
            fragment.source,
            fragment.known,
            fragment.verified_address,
        );
        self.refresh_load(now_ms);
        Some(AdmittedSlot {
            first: fragment,
            permit: permit?,
        })
    }

    pub fn try_enqueue(
        &mut self,
        now_ms: u64,
        slot: AdmittedSlot,
        message: Message,
        connection: Option<&mut ConnectionState>,
    ) -> ConnectionAction {
        let AdmittedSlot { first, permit } = slot;
        drop(permit);
        self.refresh_load(now_ms);
        let connection_epoch = if first.source.connected() {
            let Some(connection) = connection else {
                return ConnectionAction::Drop;
            };
            let action = connection.admit(now_ms);
            if action != ConnectionAction::Allow {
                return action;
            }
            Some(Arc::clone(&connection.epoch))
        } else {
            None
        };
        if !self.resources.stage_a(now_ms, first.source, first.known)
            || self.ready.len() == self.resources.queue_limit()
        {
            return ConnectionAction::Drop;
        }
        self.ready.push_back(Queued {
            first,
            message,
            connection_epoch,
        });
        self.refresh_load(now_ms);
        ConnectionAction::Allow
    }

    pub fn dequeue(&mut self, now_ms: u64) -> Option<Queued<Message>> {
        let message = self.ready.pop_front();
        self.refresh_load(now_ms);
        message
    }
}

/// A complete message 1 admitted through stage A and the bounded queue.
pub struct Queued<Message> {
    connection_epoch: Option<Arc<()>>,
    first: FragmentAdmission,
    message: Message,
}

impl<Message> Queued<Message> {
    pub fn source(&self) -> Source {
        self.first.source
    }
}

#[cfg(test)]
mod endpoint_tests {
    use super::*;

    #[test]
    fn rebinding_prefers_existing_session_then_unique_verified_registration() {
        let prior: SocketAddr = "192.0.2.15:5353".parse().unwrap();
        let other: SocketAddr = "192.0.2.15:5354".parse().unwrap();
        let rebound: SocketAddr = "192.0.2.15:5355".parse().unwrap();
        let ip = prior.ip();
        let udp = Source::Udp(rebound);
        let mut evidence = EndpointEvidence {
            sessions: &[(prior, 7), (other, 7)],
            registered: &[(ip, 9, false)],
        };
        assert_eq!(evidence.classify(udp), Known::Member(7));

        let sessions = [(prior, 7), (other, 8)];
        let registrations = [(ip, 7, false), (ip, 8, true)];
        evidence.sessions = &sessions;
        evidence.registered = &registrations;
        assert_eq!(evidence.classify(udp), Known::Member(8));
        assert_eq!(evidence.classify(Source::Udp(prior)), Known::Member(7));
        assert_eq!(evidence.classify(Source::Tcp(rebound)), Known::Member(8));
        assert_eq!(evidence.classify(Source::Quic(rebound)), Known::Member(8));

        let unverified = [(ip, 7, false), (ip, 8, false)];
        evidence.registered = &unverified;
        assert_eq!(evidence.classify(udp), Known::Shared(ip));
        let both_verified = [(ip, 7, true), (ip, 8, true)];
        evidence.registered = &both_verified;
        assert_eq!(evidence.classify(udp), Known::Shared(ip));
    }

    #[test]
    fn forwarded_classification_uses_authenticated_link_peer() {
        let evidence = EndpointEvidence::default();
        for claimed in [4, 9, 12] {
            let enabled = Source::Forwarded {
                peer: 7,
                session: 3,
                src_node: claimed,
                enabled: true,
            };
            let disabled = Source::Forwarded {
                peer: 7,
                session: 3,
                src_node: claimed,
                enabled: false,
            };
            assert_eq!(evidence.classify(enabled), Known::Member(7));
            assert_eq!(evidence.classify(disabled), Known::Unknown);
        }
    }
}
