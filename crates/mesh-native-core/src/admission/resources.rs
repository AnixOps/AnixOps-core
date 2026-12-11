//! Bounded responder slot and work budgets (§3.7). Times are monotonic milliseconds.
use super::limits::{Permit, Slots};
use super::{Known, Source};
use crate::MonoMs;
use core::time::Duration;
use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;

pub(super) const COOKIE_RATE_WINDOW_MS: u64 = 1_000;

/// Fixed responder, initiator and listener budgets from §§3.7, 7.2 and 7.3.
#[derive(Clone, Copy)]
pub struct AdmissionConfig {
    reassembly_slots: usize,
    work_queue: usize,
    pub(super) dedup_entries: usize,
    pub(super) pending_initiations: usize,
    pending_packets_per_peer: usize,
    pub(super) inbound_connection_slots: Option<usize>,
    pub(super) cookie_replies_per_class: usize,
    stage_a_direct_rate: u32,
    stage_a_subnet_rate: u32,
    stage_a_forwarded_rate: u32,
    stage_b_per_class_rate: u32,
    stage_c_per_member_rate: u32,
    // Reserved K-class and shared tokens per second, respectively.
    stage_d_rates: [u32; 2],
    pub(super) replay_save_interval: Duration,
}

impl AdmissionConfig {
    pub const DESKTOP: Self = Self::config(0);
    pub const OPENWRT: Self = Self::config(1);
    pub const ANDROID: Self = Self::config(2);
    pub const IOS: Self = Self::config(3);

    const fn config(i: usize) -> Self {
        Self {
            reassembly_slots: [64, 32, 16, 8][i],
            work_queue: [16, 8, 8, 4][i],
            dedup_entries: [4096, 1024, 1024, 512][i],
            pending_initiations: [8, 8, 4, 4][i],
            pending_packets_per_peer: [16, 16, 8, 4][i],
            inbound_connection_slots: [Some(256), Some(64), None, None][i],
            cookie_replies_per_class: [50, 25, 10, 10][i],
            stage_a_direct_rate: [4, 4, 2, 2][i],
            stage_a_subnet_rate: [16, 16, 8, 8][i],
            stage_a_forwarded_rate: [40, 8, 8, 4][i],
            stage_b_per_class_rate: [200, 100, 40, 20][i],
            stage_c_per_member_rate: [2, 2, 1, 1][i],
            stage_d_rates: [[60, 40], [24, 16], [12, 8], [12, 8]][i],
            replay_save_interval: Duration::from_secs([60, 300, 60, 60][i]),
        }
    }

    pub const fn reassembly_slots(self) -> usize {
        self.reassembly_slots
    }

    pub const fn pending_packets_per_peer(self) -> usize {
        self.pending_packets_per_peer
    }

    pub const fn work_queue_capacity(self) -> usize {
        self.work_queue
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Origin {
    Address(IpAddr),
    Link(u32),
    ForwardedNode(u32, u32),
}

pub(super) fn prefixes(ip: IpAddr) -> (IpAddr, IpAddr) {
    match ip {
        IpAddr::V4(ip) => (
            ip.into(),
            (std::net::Ipv4Addr::from(u32::from(ip) & !0xff)).into(),
        ),
        IpAddr::V6(ip) => {
            let bits = u128::from(ip);
            let prefix = |shift| IpAddr::V6(std::net::Ipv6Addr::from((bits >> shift) << shift));
            (prefix(64u32), prefix(80u32))
        }
    }
}

/// A direct prefix has a subnet cap. A forwarded node shares its link peer's cap.
fn source_groups(source: Source, exact_ip: bool) -> (Origin, Origin) {
    match source {
        Source::Udp(addr) | Source::Tcp(addr) | Source::Quic(addr) => {
            let ip = addr.ip();
            let (prefix, subnet) = prefixes(ip);
            let origin = if exact_ip { ip } else { prefix };
            (Origin::Address(origin), Origin::Address(subnet))
        }
        Source::Forwarded { peer, src_node, .. } => {
            (Origin::ForwardedNode(peer, src_node), Origin::Link(peer))
        }
    }
}

/// Holds the source and address-verification quota for an active reassembly.
pub type SlotPermit = Permit<(Source, bool)>;

// Units are milliseconds times tokens/second. A stored balance is the virtual time
// when the bucket will be completely refilled. One token advances it by 1000.
fn spend(full_at: u128, now: MonoMs, rate: u32) -> Option<u128> {
    let now = u128::from(now.0) * u128::from(rate);
    let next = full_at.max(now) + 1000;
    (next <= now + u128::from(rate) * 2000).then_some(next)
}

#[derive(Default)]
struct Meters {
    entries: BTreeMap<Origin, (u128, u32)>,
    last_sweep: u64,
    known_overflow: [u128; 2],
}

impl Meters {
    /// Prepare a charge without consuming capacity until the caller commits it.
    fn prepare(
        &mut self,
        key: Origin,
        now: MonoMs,
        rate: u32,
        known: bool,
    ) -> Option<impl FnOnce() + '_> {
        if now.0.saturating_sub(self.last_sweep) >= 1000 {
            self.entries
                .retain(|_, (full, r)| *full > u128::from(now.0) * u128::from(*r));
            self.last_sweep = now.0;
        }
        let overflow = usize::from(matches!(key, Origin::Link(_)));
        let shared = self.known_overflow[overflow];
        let still_charged = shared > u128::from(now.0) * u128::from(rate);
        let (full, use_overflow) = if let Some((full, _)) = self.entries.get(&key) {
            (*full, false)
        } else if self.entries.len() < 4096 && !still_charged {
            (0, false)
        } else if known {
            // Share a bucket for new verified origins when the table is full.
            // Keep routing new origins to it until it refills so moving into
            // an exact bucket cannot reset a charge.
            (shared, true)
        } else {
            return None;
        };
        let next = spend(full, now, rate)?;
        Some(move || {
            if use_overflow {
                self.known_overflow[overflow] = next;
            } else {
                self.entries.insert(key, (next, rate));
            }
        })
    }

    fn take(&mut self, key: Origin, now: MonoMs, rate: u32, known: bool) -> bool {
        self.prepare(key, now, rate, known)
            .map(|commit| commit())
            .is_some()
    }
}

pub struct Resources {
    config: AdmissionConfig,
    slots: Slots<(Source, bool)>,
    // Per-node stage C accounting is independent of unauthenticated source cardinality.
    primary: Meters,
    aggregate: Meters,
    members: Meters,
    stages: [[u128; 2]; 2],
    replies: VecDeque<(u64, Origin, bool)>,
}

impl Resources {
    pub fn new(config: AdmissionConfig) -> Self {
        Self {
            config,
            slots: Slots::new(config.reassembly_slots()),
            primary: Meters::default(),
            aggregate: Meters::default(),
            members: Meters::default(),
            stages: [[0; 2]; 2],
            replies: VecDeque::with_capacity(config.cookie_replies_per_class * 2),
        }
    }

    pub fn pool_limit(&self) -> usize {
        self.slots.capacity()
    }

    pub fn occupied(&self) -> usize {
        self.slots.active().count()
    }

    pub fn unverified(&self) -> usize {
        self.slots
            .active()
            .filter(|((_, unverified), _)| *unverified)
            .count()
    }

    fn source_available(&self, source: Source) -> bool {
        let (primary, aggregate) = source_groups(source, false);
        let cap = if matches!(aggregate, Origin::Link(_)) {
            self.pool_limit() / 8
        } else {
            8
        };
        let groups = || {
            self.slots
                .active()
                .map(|((s, _), _)| source_groups(*s, false))
        };
        groups().filter(|(p, _)| *p == primary).count() < 2
            && groups().filter(|(_, a)| *a == aggregate).count() < cap
    }

    /// The caller has already verified MAC1. `verified_address` includes connection
    /// or authenticated link provenance as well as a valid direct UDP MAC2.
    pub fn admit_slot(
        &mut self,
        _now: MonoMs,
        source: Source,
        known: Known,
        verified_address: bool,
    ) -> Option<SlotPermit> {
        let pool = self.pool_limit();
        if !self.source_available(source) {
            return None;
        }
        let unverified = !source.connected() && !verified_address;
        if unverified && self.unverified() >= pool / 4 {
            return None;
        }
        let known = if unverified { Known::Unknown } else { known };
        self.slots
            .reserve((source, unverified), known, (pool / 16).clamp(1, 2))
    }

    pub fn cookie(&mut self, now: MonoMs, source: Source, candidate_known: bool) -> bool {
        let key = match source {
            Source::Udp(addr) => Origin::Address(prefixes(addr.ip()).0),
            Source::Forwarded { session, .. } => Origin::Link(session),
            _ => return false,
        };
        self.replies
            .retain(|(at, _, _)| now.0.saturating_sub(*at) < COOKIE_RATE_WINDOW_MS);
        let in_class = self
            .replies
            .iter()
            .filter(|(_, _, k)| *k == candidate_known);
        if in_class.count() >= self.config.cookie_replies_per_class
            || self.replies.iter().any(|(_, k, _)| *k == key)
        {
            return false;
        }
        self.replies.push_back((now.0, key, candidate_known));
        true
    }

    pub fn stage_a(&mut self, now: MonoMs, source: Source, known: Known) -> bool {
        // Unknown origins cannot exhaust storage for addresses and link peers
        // that the caller has verified. Entries expire once their buckets refill.
        let known = known != Known::Unknown;
        let (origin, group) = source_groups(source, known);
        let config = &self.config;
        if matches!(group, Origin::Link(_)) {
            return self
                .primary
                .take(group, now, config.stage_a_forwarded_rate, known);
        }
        let Some(primary) = self
            .primary
            .prepare(origin, now, config.stage_a_direct_rate, known)
        else {
            return false;
        };
        if !self
            .aggregate
            .take(group, now, config.stage_a_subnet_rate, known)
        {
            return false;
        }
        primary();
        true
    }

    fn global(&mut self, now: MonoMs, known: Known, stage: usize, rates: [u32; 2]) -> bool {
        for (i, rate) in rates.into_iter().enumerate() {
            if i == 0 && known == Known::Unknown {
                continue;
            }
            if let Some(next) = spend(self.stages[stage][i], now, rate) {
                self.stages[stage][i] = next;
                return true;
            }
        }
        false
    }

    pub fn stage_b(&mut self, now: MonoMs, known: Known) -> bool {
        self.global(now, known, 0, [self.config.stage_b_per_class_rate; 2])
    }

    pub fn stage_c(&mut self, now: MonoMs, node: u32, known: Known) -> bool {
        self.members.take(
            Origin::Link(node),
            now,
            self.config.stage_c_per_member_rate,
            known != Known::Unknown,
        )
    }

    pub fn stage_d(&mut self, now: MonoMs, known: Known) -> bool {
        self.global(now, known, 1, self.config.stage_d_rates)
    }
}
