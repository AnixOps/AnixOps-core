//! Handshake MACs, cookies, and responder admission (§§3.5–3.7).
//!
//! Expire reassembly slots before inspecting an incoming packet. For a first
//! fragment, call [`Admission::inspect_first`]. Only [`Disposition::Cookie`]
//! produces a reply, sent on the triggering path. On admission, give the
//! reassembler the [`AdmittedSlot`] from [`Disposition::Proceed`] as its slot context.
//! Route later fragments through [`Admission::receive_tail`]. The T3 pool locates
//! the slot and calls the T4 policy before checking coverage or copying bytes.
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
pub use worker::{
    AdmissionTime, ConnectionAction, ConnectionState, PendingConfirmation, ResponderHandshake,
    Response,
};

use crate::fragment::{Carrier, Fragment, MessageKind, ReassemblyPool, Receive};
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
    /// Build the T3 parser's carrier from transport metadata.
    pub fn carrier(self, mtu: usize) -> Carrier {
        match self {
            Self::Tcp(_) => Carrier::Tcp,
            Self::Forwarded { .. } => Carrier::Forwarded,
            Self::Udp(_) | Self::Quic(_) => Carrier::Datagram { mtu },
        }
    }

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
        let sessions = |exact: bool| {
            self.sessions.iter().filter_map(move |&(endpoint, peer)| {
                (endpoint.ip() == ip && (!exact || endpoint == address)).then_some(peer)
            })
        };
        let registrations = |verified_only: bool| {
            self.registered
                .iter()
                .filter_map(move |&(endpoint, peer, verified)| {
                    (endpoint == ip && (!verified_only || verified)).then_some(peer)
                })
        };
        if let Some(owner @ Known::Member(_)) = owner(ip, sessions(true)) {
            return owner;
        }
        owner(ip, registrations(true))
            .or_else(|| owner(ip, sessions(false)))
            .or_else(|| owner(ip, registrations(false)))
            .unwrap_or(Known::Unknown)
    }
}

/// Empty evidence falls through. Conflicting owners at a given precedence share the address.
fn owner(ip: IpAddr, mut peers: impl Iterator<Item = u32>) -> Option<Known> {
    let first = peers.next()?;
    Some(if peers.all(|peer| peer == first) {
        Known::Member(first)
    } else {
        Known::Shared(ip)
    })
}

/// The only packet emitted by front-door admission is a rate-limited cookie reply on `Source`.
pub enum Disposition {
    Drop,
    Cookie([u8; COOKIE_REPLY_LEN]),
    Proceed(AdmittedSlot),
}

struct FirstFragment {
    source: Source,
    known: Known,
    sender_index: u32,
    local_key: usize,
}

/// First-fragment decisions and the quota lease held by a reassembly slot.
/// Transfer this value to the work queue only after exact reassembly succeeds.
#[must_use]
pub struct AdmittedSlot {
    first: FirstFragment,
    permit: SlotPermit,
    mac2_verified: bool,
}

impl AdmittedSlot {
    pub fn mac2_verified(&self) -> bool {
        self.mac2_verified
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
    entries: [VecDeque<(u64, DedupKey)>; 3],
    limits: [usize; 3],
}

enum DedupLane {
    Shared,
    KnownChallenge,
    VerifiedKnown,
}

impl Recent {
    fn new(limit: usize) -> Self {
        let reserve = limit / 8;
        let limits = [limit - 2 * reserve, reserve, reserve];
        Self {
            keys: HashSet::default(),
            entries: limits.map(VecDeque::with_capacity),
            limits,
        }
    }

    fn fresh(&mut self, now_ms: u64, key: DedupKey) -> bool {
        for bucket in &mut self.entries {
            while bucket
                .front()
                .is_some_and(|(time, _)| now_ms.saturating_sub(*time) >= 10_000)
            {
                if let Some((_, expired)) = bucket.pop_front() {
                    self.keys.remove(&expired);
                }
            }
        }
        !self.keys.contains(&key)
    }

    fn available(&self, lane: DedupLane) -> Option<usize> {
        let lane = lane as usize;
        if self.entries[0].len() < self.limits[0] {
            Some(0)
        } else {
            (lane != 0 && self.entries[lane].len() < self.limits[lane]).then_some(lane)
        }
    }

    fn record(&mut self, now_ms: u64, key: DedupKey, charge: usize) {
        self.keys.insert(key);
        self.entries[charge].push_back((now_ms, key));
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
        let dedup_limit = platform.value([4096, 1024, 1024, 512]) as usize;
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

    fn mac1_key(&self, fragment: &Fragment<'_>) -> Option<usize> {
        self.keys
            .iter()
            .position(|key| key.verifies_mac1(fragment.mac1_input(), fragment.mac1()))
    }

    /// Authenticate a tail, then ask T3 to locate its first-fragment context.
    /// T4 checks the current cookie requirement and any MAC2 requirement the
    /// first fragment established. A denied tail leaves the slot available for retry.
    pub fn receive_tail<'p>(
        &mut self,
        pool: &'p mut ReassemblyPool<Source, AdmittedSlot>,
        now_ms: u64,
        source: Source,
        fragment: Fragment<'_>,
    ) -> Receive<'p, AdmittedSlot> {
        if fragment.frag_idx() == 0 {
            return Receive::Dropped;
        }
        let Some(fragment) = fragment.authenticate(|f| self.mac1_key(f).is_some()) else {
            return Receive::Dropped;
        };
        pool.receive(
            source,
            fragment,
            now_ms,
            |_, _, _| None,
            |tail, slot| self.verifies_tail_mac2(now_ms, slot, tail),
        )
    }

    /// Check the bound tail before T3 validates consistency or writes fragment data.
    pub fn verifies_tail_mac2(
        &mut self,
        now_ms: u64,
        slot: &AdmittedSlot,
        fragment: &Fragment<'_>,
    ) -> bool {
        let source = slot.first.source;
        source.connected()
            || (!slot.mac2_verified && !self.requires_cookie(now_ms, false))
            || self
                .cookies
                .verifies(now_ms, source, fragment.mac2_input(), fragment.mac2())
    }

    /// Supply a T3 fragment parsed with the source's carrier and fresh random reply salt.
    pub fn inspect_first(
        &mut self,
        now_ms: u64,
        source: Source,
        evidence: &EndpointEvidence<'_>,
        fragment: &Fragment<'_>,
        salt: impl FnOnce() -> [u8; 16],
    ) -> Disposition {
        if fragment.kind() != MessageKind::Init || fragment.frag_idx() != 0 {
            return Disposition::Drop;
        }
        let Some(local_key) = self.mac1_key(fragment) else {
            return Disposition::Drop;
        };
        let required = self.requires_cookie(now_ms, true);
        let sender_index = fragment.sender_index();
        let key = DedupKey(sender_index, *fragment.mac1());
        if !self.recent.fresh(now_ms, key) {
            return Disposition::Drop;
        }

        let known = evidence.classify(source);
        let known_udp = matches!(source, Source::Udp(_)) && known != Known::Unknown;
        let mac2_verified = !source.connected()
            && self
                .cookies
                .verifies(now_ms, source, fragment.mac2_input(), fragment.mac2());
        let challenge = !source.connected() && !mac2_verified && (required || known_udp);
        let lane = match (known, challenge) {
            (Known::Unknown, _) => DedupLane::Shared,
            (_, true) => DedupLane::KnownChallenge,
            (_, false) => DedupLane::VerifiedKnown,
        };
        let Some(charge) = self.recent.available(lane) else {
            return Disposition::Drop;
        };
        if charge == 0 || !challenge {
            self.recent.record(now_ms, key, charge);
        }
        if challenge {
            let Some(cookie) = self.cookies.issue(now_ms, source) else {
                return Disposition::Drop;
            };
            if !self
                .resources
                .cookie(now_ms, source, known != Known::Unknown)
            {
                return Disposition::Drop;
            }
            if charge != 0 {
                self.recent.record(now_ms, key, charge);
            }
            return self.keys[local_key]
                .reply(sender_index, fragment.mac1(), salt(), cookie)
                .map_or(Disposition::Drop, Disposition::Cookie);
        }

        self.open_slot(
            now_ms,
            FirstFragment {
                source,
                known,
                sender_index,
                local_key,
            },
            mac2_verified,
        )
    }

    fn open_slot(&mut self, now_ms: u64, first: FirstFragment, mac2_verified: bool) -> Disposition {
        let source = first.source;
        let verified_address = source.connected()
            || mac2_verified
            || matches!(source, Source::Forwarded { enabled: true, .. });
        let Some(permit) = self
            .resources
            .admit_slot(now_ms, source, first.known, verified_address)
        else {
            return Disposition::Drop;
        };
        self.refresh_load(now_ms);
        Disposition::Proceed(AdmittedSlot {
            first,
            permit,
            mac2_verified,
        })
    }

    pub fn try_enqueue(
        &mut self,
        now_ms: u64,
        slot: AdmittedSlot,
        message: Message,
        connection: Option<&mut ConnectionState>,
    ) -> ConnectionAction {
        let AdmittedSlot { first, permit, .. } = slot;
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
    first: FirstFragment,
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

        let verified = [(ip, 8, true)];
        evidence.registered = &verified;
        assert_eq!(evidence.classify(udp), Known::Member(8));
        assert_eq!(evidence.classify(Source::Udp(prior)), Known::Member(7));

        let both_verified = [(ip, 7, true), (ip, 8, true)];
        evidence.registered = &both_verified;
        assert_eq!(evidence.classify(udp), Known::Shared(ip));
        assert_eq!(evidence.classify(Source::Udp(prior)), Known::Member(7));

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
