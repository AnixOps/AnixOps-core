//! What is remembered about each manifest hash (§11.7 points 3 and 6a): its
//! state, who offers it, how each provider has behaved and what of it has been
//! fetched already.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use mesh_native_core::MonoMs;

use super::transfer::Object;

const CAPACITY: usize = 1_024;
/// Unverified records one neighbor can have created.
const PER_ORIGIN: usize = 128;
const UNVERIFIED_IDLE_MS: u64 = 2 * 3_600_000;
const MISMATCH_KEPT_MS: u64 = 3_600_000;
/// Records that may keep fetched bytes.
const HELD: usize = 20;

pub(crate) type Hash = [u8; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Status {
    /// Not verified: waiting, being fetched or failed.
    Wanted,
    Passed,
    /// Passed, but a class of the pending set had no room.
    Short,
    Discarded,
    TimeMismatch(MonoMs),
    WindowMismatch(MonoMs),
}

impl Status {
    fn verified(self) -> bool {
        matches!(self, Self::Passed | Self::Short)
    }
}

/// One neighbor's offer of one hash.
#[derive(Default)]
pub(crate) struct Offer {
    pub claimed: u64,
    pub fails: u32,
    /// Not before this: the failure backoff or a `retry_after`.
    pub after: MonoMs,
    /// Waiting out a PageBusy; resuming is not a new attempt.
    pub busy: bool,
    /// The first request, then the last valid answer.
    pub silent_since: Option<MonoMs>,
    pub answered: bool,
}

pub(crate) struct Record {
    pub status: Status,
    /// The signed version once `signed`, else the highest claim.
    pub version: u64,
    pub signed: bool,
    origin: u32,
    seq: u64,
    /// The last creation, attempt or progress.
    pub touched: MonoMs,
    pub offers: BTreeMap<u32, Offer>,
    /// Neighbors that announced the hash to this node.
    pub told: BTreeSet<u32>,
    pub attempts: VecDeque<MonoMs>,
    pub manifest: Option<Vec<u8>>,
    pub pages: BTreeMap<Hash, Vec<u8>>,
    /// An unfinished object, resumed with the same provider only.
    pub partial: Option<(u32, Object)>,
}

impl Record {
    pub fn release(&mut self) {
        self.manifest = None;
        self.pages.clear();
        self.partial = None;
    }

    fn holds_bytes(&self) -> bool {
        self.manifest.is_some() || self.partial.is_some()
    }
}

#[derive(Default)]
pub(crate) struct Records {
    pub map: BTreeMap<Hash, Record>,
    seq: u64,
}

impl Records {
    /// A clue from `peer`. `room` says whether the candidate queue takes a new
    /// entry of this neighbor.
    pub fn clue(&mut self, now: MonoMs, peer: u32, (version, hash): (u64, Hash), room: bool) {
        if let Some(record) = self.map.get_mut(&hash) {
            record.told.insert(peer);
            let offered = record.offers.contains_key(&peer);
            if record.status == Status::Wanted && (offered || room) {
                record.offers.entry(peer).or_default().claimed = version;
                if !record.signed {
                    record.version = record.version.max(version);
                }
            }
            return;
        }
        let created = self
            .map
            .values()
            .filter(|record| record.origin == peer && !record.status.verified())
            .count();
        if !room || created >= PER_ORIGIN || (self.map.len() >= CAPACITY && !self.evict()) {
            return;
        }
        self.seq += 1;
        let offer = Offer {
            claimed: version,
            ..Offer::default()
        };
        self.map.insert(
            hash,
            Record {
                status: Status::Wanted,
                version,
                signed: false,
                origin: peer,
                seq: self.seq,
                touched: now,
                offers: BTreeMap::from([(peer, offer)]),
                told: BTreeSet::from([peer]),
                attempts: VecDeque::new(),
                manifest: None,
                pages: BTreeMap::new(),
                partial: None,
            },
        );
    }

    /// Discarded records go first, then unverified ones, oldest first, then
    /// the passed record of the lowest version.
    fn evict(&mut self) -> bool {
        let victim = self
            .map
            .iter()
            .min_by_key(|(_, record)| match record.status {
                Status::Discarded => (0, record.seq),
                status if !status.verified() => (1, record.seq),
                _ => (2, record.version),
            })
            .map(|(&hash, _)| hash);
        victim.and_then(|hash| self.map.remove(&hash)).is_some()
    }

    /// The age rank of a record that was never attempted.
    pub fn fresh_seq(&self, hash: &Hash) -> Option<u64> {
        let record = self.map.get(hash)?;
        record.attempts.is_empty().then_some(record.seq)
    }

    /// Drops the newest record that was never attempted, to make room for one
    /// that waits out a PageBusy.
    pub fn drop_newest_fresh(&mut self) {
        let victim = self
            .map
            .iter()
            .filter(|(_, record)| record.status == Status::Wanted && record.attempts.is_empty())
            .max_by_key(|(_, record)| record.seq)
            .map(|(&hash, _)| hash);
        if let Some(hash) = victim {
            self.map.remove(&hash);
        }
    }

    /// Removes what has aged out and bounds the fetched bytes. `active` are
    /// the records with a transfer.
    pub fn expire(&mut self, now: MonoMs, active: &BTreeSet<Hash>) {
        self.map.retain(|hash, record| match record.status {
            Status::Wanted => {
                active.contains(hash) || now.0.saturating_sub(record.touched.0) < UNVERIFIED_IDLE_MS
            }
            Status::TimeMismatch(at) | Status::WindowMismatch(at) => {
                now.0.saturating_sub(at.0) < MISMATCH_KEPT_MS
            }
            _ => true,
        });
        let mut holders: Vec<(MonoMs, Hash)> = self
            .map
            .iter()
            .filter(|(hash, record)| record.holds_bytes() && !active.contains(*hash))
            .map(|(&hash, record)| (record.touched, hash))
            .collect();
        holders.sort_unstable();
        let excess = holders.len().saturating_sub(HELD);
        for (_, hash) in holders.into_iter().take(excess) {
            if let Some(record) = self.map.get_mut(&hash) {
                record.release();
            }
        }
    }

    /// A complete graph of `version` was adopted.
    pub fn adopted(&mut self, version: u64) {
        self.map.retain(|_, record| {
            !(record.status.verified() && record.version <= version)
                && record.status != Status::Short
                && !matches!(record.status, Status::WindowMismatch(_))
        });
    }

    pub fn clock_corrected(&mut self) {
        self.map
            .retain(|_, record| !matches!(record.status, Status::TimeMismatch(_)));
    }
}
