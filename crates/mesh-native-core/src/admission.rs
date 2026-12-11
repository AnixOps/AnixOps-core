//! Handshake MACs, cookies, and responder admission (§§3.5–3.7).
//!
//! Pair each admission instance with one reassembly pool using the same platform.
//! Route first fragments through [`Admission::receive_first`]. Send any
//! [`FirstReceive::Cookie`] on the triggering path. Eligible first fragments
//! can receive a cookie even while all reassembly buffers are in use.
//! Route later fragments through [`Admission::receive_tail`]. The T3 pool locates
//! the slot and calls the T4 policy before checking coverage or copying bytes.
//! Pass the completed message's original [`AdmittedSlot`] to
//! [`Admission::stage_a`]. Dropping the context on expiry or conflict releases
//! its quota. Report occupancy changes with [`Admission::refresh_load`].
//! Use [`Source::ingress_key`] to bind each connected fragment to its originating
//! connection before admitting or reassembling the fragment.
//!
//! A scheduler receives [`Action::StageB`] when stage A admits a complete message.
//! Each stage owns the Noise state for this initiation. Decrypting the payload requires
//! the token issued by a successful stage C check. Only the token issued after stage D
//! and the replay commit can construct a response. The driver supplies graph decisions
//! and cannot substitute a different Noise state, timestamp, or sender index.
//! Supply current times when resuming deferred work. Stage D rechecks the connection and
//! commits the timestamp before encapsulation. For connected carriers,
//! [`CompletedAdmission::release`] binds pending confirmation to the returned
//! transport codec. Supply the originating connection when opening the first
//! authenticated transport packet for that session.

mod cookie;
pub mod limits;
pub mod replay;
pub mod resources;
mod worker;

pub use cookie::{CookieSecrets, HandshakeMac, InitiatorCookie, COOKIE_REPLY_LEN};
use resources::COOKIE_RATE_WINDOW_MS;
pub use resources::{AdmissionConfig, Resources, SlotPermit};
pub use worker::{
    AdmissionTime, AuthenticatedInitiation, Authorize, CompletedAdmission, ConnectionAction,
    ConnectionState, Finish, OpenPayload, OpenRequest, OpenStatic, StageState,
};

pub(crate) use worker::PendingConfirmation;

use crate::fragment::{Carrier, Fragment, MessageKind, ReassemblyPool, Receive};
use crate::MonoMs;
use std::collections::{BTreeSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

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

    /// Build a reassembly key from the carrier's metadata and, for TCP or QUIC,
    /// the connection that received this fragment. Refresh its permit first.
    pub fn ingress_key(
        self,
        now_ms: MonoMs,
        connection: Option<&ConnectionState>,
    ) -> Option<IngressKey> {
        let epoch = if self.connected() {
            Some(Arc::clone(connection?.ingress_epoch(now_ms)?))
        } else {
            None
        };
        Some(IngressKey {
            source: self,
            epoch,
        })
    }
}

/// The carrier address and, on a connected carrier, its current admission epoch.
/// Separate connections can share an address without sharing reassembly slots.
#[derive(Clone, Eq)]
pub struct IngressKey {
    source: Source,
    epoch: Option<Arc<()>>,
}

impl PartialEq for IngressKey {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source
            && match (&self.epoch, &other.epoch) {
                (None, None) => true,
                (Some(left), Some(right)) => Arc::ptr_eq(left, right),
                _ => false,
            }
    }
}

/// Attribution for known-source (K-class) quotas.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Known {
    Unknown,
    Member(u32),
    Shared(IpAddr),
}

/// Phase 2 networking supplies address-based attribution for §§3.5.2 and 3.7.
/// Consult locally loaded endpoints, AddrPing verification, session endpoints and
/// relay membership. Return `Member(id)` for a unique owner, `Shared(ip)` for
/// an ambiguous known IP, or `Unknown` when there is no usable evidence.
/// An exact session endpoint takes precedence. For a changed port, consider
/// both AddrPing-verified registrations and sessions on that IP when deciding
/// whether the verified owner is unique. For forwarded traffic, use the link peer.
///
/// The core uses this answer to select a cookie-reply budget. For direct UDP it
/// independently verifies MAC2 before spending reserved slots or work tokens.
/// Peer authorization later verifies the identity presented by the handshake.
pub trait SourceClassifier {
    fn classify(&self, source: Source) -> Known;
}

impl<F: Fn(Source) -> Known> SourceClassifier for F {
    fn classify(&self, source: Source) -> Known {
        self(source)
    }
}

/// The only packet emitted by front-door admission is a rate-limited cookie reply on `Source`.
pub enum Disposition {
    Drop,
    Cookie([u8; COOKIE_REPLY_LEN]),
    Proceed(AdmittedSlot),
}

/// A one-use permit for the cryptographic worker to start stage B.
#[must_use]
pub struct StageB {
    owner: Arc<()>,
    key: IngressKey,
    known: Known,
    sender_index: u32,
    local_key: usize,
}

/// First-fragment decisions and the quota lease held by a reassembly slot.
/// Transfer this value to the work queue only after exact reassembly succeeds.
#[must_use]
pub struct AdmittedSlot {
    first: StageB,
    permit: SlotPermit,
    mac2_verified: bool,
}

impl AdmittedSlot {
    pub fn mac2_verified(&self) -> bool {
        self.mac2_verified
    }
}

// Both fields are publicly visible on the wire.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct DedupKey(u32, [u8; 16]);

const FIRST_DEDUP_WINDOW_MS: u64 = 10_000;

struct Recent {
    keys: BTreeSet<DedupKey>,
    arrivals: VecDeque<(u64, DedupKey, usize)>,
    available: [usize; 3],
}

enum DedupLane {
    Shared,
    KnownChallenge,
    VerifiedKnown,
}

impl Recent {
    fn new(config: AdmissionConfig) -> Self {
        let limit = config.dedup_entries;
        let reserve = limit / 8;
        let cookie_windows = FIRST_DEDUP_WINDOW_MS.div_ceil(COOKIE_RATE_WINDOW_MS) as usize;
        // A cookie reply occupies a dedup entry for the full first-fragment window.
        let challenge = reserve.max(config.cookie_replies_per_class * cookie_windows);
        Self {
            keys: BTreeSet::new(),
            arrivals: VecDeque::with_capacity(limit),
            available: [limit - challenge - reserve, challenge, reserve],
        }
    }

    fn fresh(&mut self, now_ms: MonoMs, key: DedupKey) -> bool {
        while let Some(&(at, expired, charge)) = self.arrivals.front() {
            if now_ms.0.saturating_sub(at) < FIRST_DEDUP_WINDOW_MS {
                break;
            }
            self.arrivals.pop_front();
            self.keys.remove(&expired);
            self.available[charge] += 1;
        }
        !self.keys.contains(&key)
    }

    fn available(&self, lane: DedupLane) -> Option<usize> {
        [DedupLane::Shared as usize, lane as usize]
            .into_iter()
            .find(|&i| self.available[i] > 0)
    }

    fn record(&mut self, now_ms: MonoMs, key: DedupKey, charge: usize) {
        self.keys.insert(key);
        self.available[charge] -= 1;
        self.arrivals.push_back((now_ms.0, key, charge));
    }
}

#[derive(Default)]
struct Load {
    first: VecDeque<u64>,
    hard: bool,
    until_ms: u64,
}

impl Load {
    fn requires_cookie(&mut self, now_ms: MonoMs, first: bool, hard: bool) -> bool {
        // Only an arrival can create a new 51-packet window. Keep its 51 most
        // recent timestamps and carry the resulting deadline across timer ticks.
        if first {
            if self.first.len() == 51 {
                self.first.pop_front();
            }
            self.first.push_back(now_ms.0);
            let oldest = self.first[0];
            if self.first.len() == 51 && now_ms.0.saturating_sub(oldest) < 1_000 {
                self.until_ms = self.until_ms.max(oldest.saturating_add(11_000));
            }
        }
        if self.hard && !hard {
            self.until_ms = self.until_ms.max(now_ms.0.saturating_add(10_000));
        }
        self.hard = hard;
        hard || now_ms.0 < self.until_ms
    }
}

/// The bounded handshake ingress and rate limits for one network instance.
pub struct Admission {
    owner: Arc<()>,
    keys: Vec<HandshakeMac>,
    cookies: CookieSecrets,
    resources: Resources,
    recent: Recent,
    load: Load,
    backpressured: bool,
}

impl Admission {
    /// The caller supplies all still-accepted local keys, including any rotation predecessor.
    pub fn new(config: AdmissionConfig, keys: Vec<HandshakeMac>, cookies: CookieSecrets) -> Self {
        Self {
            owner: Arc::new(()),
            keys,
            cookies,
            resources: Resources::new(config),
            recent: Recent::new(config),
            load: Load {
                first: VecDeque::with_capacity(51),
                ..Load::default()
            },
            backpressured: false,
        }
    }

    fn owns(&self, first: &StageB) -> bool {
        Arc::ptr_eq(&self.owner, &first.owner)
    }

    pub fn rotate_cookie_secret(&mut self, now_ms: MonoMs, entropy: &mut dyn FnMut(&mut [u8])) {
        self.cookies.rotate(now_ms, entropy);
    }

    fn requires_cookie(&mut self, now_ms: MonoMs, first: bool, pool_full: bool) -> bool {
        let pool = self.resources.pool_limit();
        let hard = self.resources.unverified() >= pool / 4
            || self.resources.occupied() >= pool / 2
            || self.backpressured
            || pool_full;
        self.load.requires_cookie(now_ms, first, hard)
    }

    /// Refresh load when transport state changes and at caller-driven timer ticks.
    pub fn refresh_load(&mut self, now_ms: MonoMs) {
        self.requires_cookie(now_ms, false, false);
    }

    /// Report whether the worker queue can no longer accept a complete message.
    pub fn set_backpressure(&mut self, now_ms: MonoMs, backpressured: bool) {
        self.backpressured = backpressured;
        self.refresh_load(now_ms);
    }

    fn mac1_key(&self, fragment: &Fragment<'_>) -> Option<usize> {
        self.keys
            .iter()
            .position(|key| key.verifies_mac1(fragment.mac1_input(), fragment.mac1()))
    }

    /// Authenticate and admit a first message 1 fragment, or issue a rate-limited cookie.
    /// Supply a fragment parsed with the source's carrier and a CSPRNG callback.
    pub fn receive_first<'p>(
        &mut self,
        pool: &'p mut ReassemblyPool<IngressKey, AdmittedSlot>,
        now_ms: MonoMs,
        ingress: &IngressKey,
        classifier: &dyn SourceClassifier,
        fragment: Fragment<'_>,
        entropy: &mut dyn FnMut(&mut [u8]),
    ) -> FirstReceive<'p> {
        if fragment.kind() != MessageKind::Init || fragment.frag_idx() != 0 {
            return FirstReceive::Reassembly(Receive::Dropped);
        }
        let Some((fragment, local_key)) = fragment.authenticate_with(|f| self.mac1_key(f)) else {
            return FirstReceive::Reassembly(Receive::Dropped);
        };
        let mut cookie = None;
        let result = pool.receive_with_slot_availability(
            ingress.clone(),
            fragment,
            now_ms,
            |_, source, first, available| match self.inspect_verified_first(
                now_ms,
                source,
                classifier,
                (first, local_key),
                entropy,
                available,
            ) {
                Disposition::Proceed(slot) => Some(slot),
                Disposition::Cookie(reply) => {
                    cookie = Some(reply);
                    None
                }
                Disposition::Drop => None,
            },
            |_, _| false,
        );
        cookie.map_or(FirstReceive::Reassembly(result), FirstReceive::Cookie)
    }

    /// Authenticate a tail, then ask T3 to locate its first-fragment context.
    /// T4 checks the current cookie requirement and any MAC2 requirement the
    /// first fragment established. If load rises after a slot opens, tails also
    /// need MAC2. This is stricter than §3.5.2. A denied tail leaves the slot
    /// available for retry.
    pub fn receive_tail<'p>(
        &mut self,
        pool: &'p mut ReassemblyPool<IngressKey, AdmittedSlot>,
        now_ms: MonoMs,
        key: &IngressKey,
        fragment: Fragment<'_>,
    ) -> Receive<'p, AdmittedSlot> {
        if fragment.frag_idx() == 0 {
            return Receive::Dropped;
        }
        let Some(fragment) = fragment.authenticate(|f| self.mac1_key(f).is_some()) else {
            return Receive::Dropped;
        };
        pool.receive(
            key.clone(),
            fragment,
            now_ms,
            |_, _, _| None,
            |tail, slot| self.verifies_tail_mac2(now_ms, key, slot, tail),
        )
    }

    /// Check the bound tail before T3 validates consistency or writes fragment data.
    pub fn verifies_tail_mac2(
        &mut self,
        now_ms: MonoMs,
        key: &IngressKey,
        slot: &AdmittedSlot,
        fragment: &Fragment<'_>,
    ) -> bool {
        if !self.owns(&slot.first) || key != &slot.first.key {
            return false;
        }
        let source = key.source;
        source.connected()
            || (!slot.mac2_verified && !self.requires_cookie(now_ms, false, false))
            || self.cookies.verifies(now_ms, source, fragment)
    }

    /// Inspect a first fragment with a buffer already available.
    /// Use [`Self::receive_first`] for reassembly pools.
    pub fn inspect_first(
        &mut self,
        now_ms: MonoMs,
        ingress: &IngressKey,
        classifier: &dyn SourceClassifier,
        fragment: &Fragment<'_>,
        entropy: &mut dyn FnMut(&mut [u8]),
    ) -> Disposition {
        if fragment.kind() != MessageKind::Init || fragment.frag_idx() != 0 {
            return Disposition::Drop;
        }
        let Some(local_key) = self.mac1_key(fragment) else {
            return Disposition::Drop;
        };
        self.inspect_verified_first(
            now_ms,
            ingress,
            classifier,
            (fragment, local_key),
            entropy,
            true,
        )
    }

    fn inspect_verified_first(
        &mut self,
        now_ms: MonoMs,
        ingress: &IngressKey,
        classifier: &dyn SourceClassifier,
        (fragment, local_key): (&Fragment<'_>, usize),
        entropy: &mut dyn FnMut(&mut [u8]),
        slot_available: bool,
    ) -> Disposition {
        let required = self.requires_cookie(now_ms, true, !slot_available);
        let sender_index = fragment.sender_index();
        let key = DedupKey(sender_index, *fragment.mac1());
        if !self.recent.fresh(now_ms, key) {
            return Disposition::Drop;
        }

        let source = ingress.source;
        let known = classifier.classify(source);
        let known_udp = matches!(source, Source::Udp(_)) && known != Known::Unknown;
        let mac2_verified = !source.connected() && self.cookies.verifies(now_ms, source, fragment);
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
                .reply(fragment, entropy, cookie)
                .map_or(Disposition::Drop, Disposition::Cookie);
        }

        if !slot_available {
            return Disposition::Drop;
        }
        self.open_slot(
            now_ms,
            StageB {
                owner: Arc::clone(&self.owner),
                key: ingress.clone(),
                known,
                sender_index,
                local_key,
            },
            mac2_verified,
        )
    }

    fn open_slot(&mut self, now_ms: MonoMs, first: StageB, mac2_verified: bool) -> Disposition {
        let source = first.key.source;
        let verified_address = source.connected()
            || mac2_verified
            || matches!(source, Source::Forwarded { peer, .. } if first.known == Known::Member(peer));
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

    /// Release the reassembly quota and apply stage A to a completed message 1.
    /// Connected work must still belong to the current connection epoch.
    pub fn stage_a(
        &mut self,
        now_ms: MonoMs,
        slot: AdmittedSlot,
        connection: Option<&mut ConnectionState>,
    ) -> Action {
        let AdmittedSlot { first, permit, .. } = slot;
        drop(permit);
        self.refresh_load(now_ms);
        if !self.owns(&first) {
            return Action::Drop;
        }
        if let Some(epoch) = &first.key.epoch {
            let Some(connection) = connection else {
                return Action::Drop;
            };
            if !connection.matches_epoch(now_ms, epoch) {
                return Action::Drop;
            }
            match connection.admit(now_ms) {
                ConnectionAction::Allow => {}
                ConnectionAction::Drop => return Action::Drop,
                ConnectionAction::Close => return Action::Close,
            }
        }
        if !self
            .resources
            .stage_a(now_ms, first.key.source, first.known)
        {
            return Action::Drop;
        }
        Action::StageB(first)
    }
}

/// The result of processing a first fragment at the responder.
#[must_use]
pub enum FirstReceive<'a> {
    Cookie([u8; COOKIE_REPLY_LEN]),
    Reassembly(Receive<'a, AdmittedSlot>),
}

/// Stage A decides whether to continue the handshake or close the transport.
#[must_use]
pub enum Action {
    Drop,
    Close,
    StageB(StageB),
}

impl StageB {
    pub fn source(&self) -> Source {
        self.key.source
    }
}
