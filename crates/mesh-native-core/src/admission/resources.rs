//! Bounded responder slot and work budgets (§3.7). Times are monotonic milliseconds.
use super::limits::{Permit, Slots};
use super::{Known, Source};
use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;

pub use crate::fragment::Platform;

impl Platform {
    pub(super) fn value(self, values: [u32; 4]) -> u32 {
        values[self as usize]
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
fn source_groups(source: Source) -> (Origin, Origin) {
    match source {
        Source::Udp(addr) | Source::Tcp(addr) | Source::Quic(addr) => {
            let (prefix, subnet) = prefixes(addr.ip());
            (Origin::Address(prefix), Origin::Address(subnet))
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
fn spend(full_at: u128, now: u64, rate: u32) -> Option<u128> {
    let now = u128::from(now) * u128::from(rate);
    let next = full_at.max(now) + 1000;
    (next <= now + u128::from(rate) * 2000).then_some(next)
}

#[derive(Default)]
struct Meters {
    entries: BTreeMap<Origin, (u128, u32)>,
    last_sweep: u64,
}

impl Meters {
    fn debit(&mut self, key: Origin, now: u64, rate: u32) -> Option<u128> {
        if now.saturating_sub(self.last_sweep) >= 1000 {
            self.entries
                .retain(|_, (full, r)| *full > u128::from(now) * u128::from(*r));
            self.last_sweep = now;
        }
        let full = match self.entries.get(&key) {
            Some((full, _)) => *full,
            None if self.entries.len() < 4096 => 0,
            None => return None,
        };
        spend(full, now, rate)
    }
}

pub struct Resources {
    platform: Platform,
    slots: Slots<(Source, bool)>,
    // Per-node stage C accounting is independent of unauthenticated source cardinality.
    primary: Meters,
    aggregate: Meters,
    members: Meters,
    stages: [[u128; 2]; 2],
    replies: VecDeque<(u64, Origin, bool)>,
}

impl Resources {
    pub fn new(platform: Platform) -> Self {
        Self {
            platform,
            slots: Slots::new(platform.reassembly_slots()),
            primary: Meters::default(),
            aggregate: Meters::default(),
            members: Meters::default(),
            stages: [[0; 2]; 2],
            replies: VecDeque::new(),
        }
    }

    pub fn pool_limit(&self) -> usize {
        self.slots.capacity()
    }

    pub fn queue_limit(&self) -> usize {
        self.platform.value([16, 8, 8, 4]) as usize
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
        let (primary, aggregate) = source_groups(source);
        let cap = if matches!(aggregate, Origin::Link(_)) {
            self.pool_limit() / 8
        } else {
            8
        };
        let groups = || self.slots.active().map(|((s, _), _)| source_groups(*s));
        groups().filter(|(p, _)| *p == primary).count() < 2
            && groups().filter(|(_, a)| *a == aggregate).count() < cap
    }

    /// The caller has already verified MAC1. `verified_address` includes connection
    /// or authenticated link provenance as well as a valid direct UDP MAC2.
    pub fn admit_slot(
        &mut self,
        _now: u64,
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

    pub fn cookie(&mut self, now: u64, source: Source, candidate_known: bool) -> bool {
        let key = match source {
            Source::Udp(addr) => Origin::Address(prefixes(addr.ip()).0),
            Source::Forwarded { session, .. } => Origin::Link(session),
            _ => return false,
        };
        self.replies
            .retain(|(at, _, _)| now.saturating_sub(*at) < 1000);
        let half = self.platform.value([50, 25, 10, 10]) as usize;
        if self.replies.iter().any(|(_, k, _)| *k == key)
            || self
                .replies
                .iter()
                .filter(|(_, _, k)| *k == candidate_known)
                .count()
                >= half
        {
            return false;
        }
        self.replies.push_back((now, key, candidate_known));
        true
    }

    pub fn stage_a(&mut self, now: u64, source: Source, known: Known) -> bool {
        let is_known = known != Known::Unknown;
        let (key, rate, aggregate) = match source {
            Source::Forwarded { peer, .. } => {
                (Origin::Link(peer), self.platform.value([40, 8, 8, 4]), None)
            }
            Source::Udp(addr) | Source::Tcp(addr) | Source::Quic(addr) => {
                let (prefix, aggregate) = prefixes(addr.ip());
                let key = if is_known { addr.ip() } else { prefix };
                (
                    Origin::Address(key),
                    self.platform.value([4, 4, 2, 2]),
                    Some(Origin::Address(aggregate)),
                )
            }
        };
        let meters = &mut self.primary;
        let Some(next) = meters.debit(key, now, rate) else {
            return false;
        };
        if let Some(prefix) = aggregate {
            let rate = self.platform.value([16, 16, 8, 8]);
            let Some(total) = self.aggregate.debit(prefix, now, rate) else {
                return false;
            };
            self.aggregate.entries.insert(prefix, (total, rate));
        }
        meters.entries.insert(key, (next, rate));
        true
    }

    fn global(&mut self, now: u64, known: Known, stage: usize, rates: [u32; 2]) -> bool {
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

    pub fn stage_b(&mut self, now: u64, known: Known) -> bool {
        self.global(now, known, 0, [self.platform.value([200, 100, 40, 20]); 2])
    }

    pub fn stage_c(&mut self, now: u64, node: u32) -> bool {
        let rate = self.platform.value([2, 2, 1, 1]);
        let key = Origin::Link(node);
        let Some(next) = self.members.debit(key, now, rate) else {
            return false;
        };
        self.members.entries.insert(key, (next, rate));
        true
    }

    pub fn stage_d(&mut self, now: u64, known: Known) -> bool {
        let reserved = self.platform.value([60, 24, 12, 12]);
        let shared = self.platform.value([40, 16, 8, 8]);
        self.global(now, known, 1, [reserved, shared])
    }
}
