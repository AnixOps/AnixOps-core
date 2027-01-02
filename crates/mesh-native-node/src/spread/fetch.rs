//! Fetching manifests and restriction pages from neighbors (§11.7 point 3):
//! slots shared out per neighbor, timeouts that scale with progress and round
//! trip, waiting out "busy", retry backoff and the demotion of neighbors whose
//! hints do not hold up.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use mesh_native_core::MonoMs;
use mesh_native_graph::{page_hash, Manifest, RestrictionSet};

use super::records::{Hash, Records, Status};
use super::store::Store;
use super::transfer::{Object, Sent, Transfer};
use super::verify::{assess, Assessment};
use super::window::{jitter, Window};
use super::wire::Message;
use super::{Discard, Outputs, SpreadEnv};

const SLOTS: usize = 4;
const OUTSTANDING: usize = 2;
const QUEUE: usize = 16;
const QUEUE_PER_PEER: usize = 2;
const LINK_PER_SECOND: usize = 20;
const NODE_PER_SECOND: usize = 40;
const REQUEST_TIMEOUT_MS: u64 = 3_000;
const RETRIES: u8 = 3;
const NO_PROGRESS_MS: u64 = 30_000;
const BUSY_SILENCE_MS: u64 = 600_000;
const ATTEMPTS_PER_HOUR: usize = 12;
const HOUR_MS: u64 = 3_600_000;
const DEFAULT_RTT_MS: u64 = 500;
const DEMOTE_AT: usize = 3;
const DECAY_MS: u64 = 600_000;
const DEMOTED_EVERY_MS: u64 = 300_000;

/// A source manifest that passed every rule.
pub(crate) struct Verified {
    pub hash: Hash,
    pub set: RestrictionSet,
    pub manifest: Vec<u8>,
    pub pages: Vec<Vec<u8>>,
    pub told: BTreeSet<u32>,
}

struct Neighbor {
    /// Kept for a while after the link is gone, so that reconnecting clears
    /// no failures.
    linked: bool,
    rtt_ms: u64,
    sent: Window,
    /// Hints that did not hold up in the last hour.
    failures: VecDeque<MonoMs>,
    decayed: MonoMs,
    demoted_at: Option<MonoMs>,
}

impl Neighbor {
    fn demoted(&mut self, now: MonoMs) -> bool {
        while now.0.saturating_sub(self.decayed.0) >= DECAY_MS {
            self.failures.pop_front();
            self.decayed = match self.failures.is_empty() {
                true => now,
                false => MonoMs(self.decayed.0 + DECAY_MS),
            };
        }
        self.failures
            .retain(|at| now.0.saturating_sub(at.0) < HOUR_MS);
        self.failures.len() >= DEMOTE_AT
    }

    fn failed(&mut self, now: MonoMs) {
        if self.failures.is_empty() {
            self.decayed = now;
        }
        self.failures.push_back(now);
        while self.failures.len() > DEMOTE_AT {
            self.failures.pop_front();
        }
    }
}

#[derive(Default)]
pub(crate) struct Fetcher {
    records: Records,
    neighbors: BTreeMap<u32, Neighbor>,
    /// At most one slot per neighbor.
    transfers: BTreeMap<u32, Transfer>,
    turn: u32,
    sent: Window,
    pub verified: VecDeque<Verified>,
}

impl Fetcher {
    pub fn link_up(&mut self, now: MonoMs, peer: u32) {
        let neighbor = self.neighbors.entry(peer).or_insert_with(|| Neighbor {
            linked: true,
            rtt_ms: DEFAULT_RTT_MS,
            sent: Window::default(),
            failures: VecDeque::new(),
            decayed: now,
            demoted_at: None,
        });
        neighbor.linked = true;
    }

    /// A transfer cut short backs off like any other that was not answered, or
    /// a neighbor could use up the attempts of a hash by reconnecting.
    pub fn link_down(&mut self, now: MonoMs, peer: u32) {
        self.fail(now, peer, false);
        if let Some(neighbor) = self.neighbors.get_mut(&peer) {
            neighbor.linked = false;
            neighbor.rtt_ms = DEFAULT_RTT_MS;
        }
    }

    fn linked(&self, peer: u32) -> bool {
        self.neighbors.get(&peer).is_some_and(|n| n.linked)
    }

    pub fn set_rtt(&mut self, peer: u32, rtt_ms: u64) {
        if let Some(neighbor) = self.neighbors.get_mut(&peer) {
            neighbor.rtt_ms = rtt_ms;
        }
    }

    /// An unverified hint inside the version window.
    pub fn clue(&mut self, now: MonoMs, peer: u32, clue: (u64, Hash)) {
        let mine = self
            .queued(now)
            .filter(|(_, offers)| offers.contains(&peer))
            .count();
        let mut room = mine < QUEUE_PER_PEER && self.queued(now).count() < QUEUE;
        // A neighbor with nothing queued is not shut out by those that have
        // their full share.
        if !room && mine == 0 && !self.records.map.contains_key(&clue.1) {
            room = self.displace(now);
        }
        self.records.clue(now, peer, clue, room);
    }

    /// Drops the latest candidate never attempted of a neighbor that has its
    /// full share, of a demoted one first (§11.7 point 3). True if that made
    /// room.
    fn displace(&mut self, now: MonoMs) -> bool {
        let queued: Vec<(Hash, Vec<u32>)> = self.queued(now).collect();
        let mut held: BTreeMap<u32, usize> = BTreeMap::new();
        for &peer in queued.iter().flat_map(|(_, offers)| offers) {
            *held.entry(peer).or_default() += 1;
        }
        let mut full: BTreeMap<u32, bool> = BTreeMap::new();
        for (&peer, &count) in &held {
            if count >= QUEUE_PER_PEER {
                let neighbor = self.neighbors.get_mut(&peer);
                full.insert(peer, neighbor.is_some_and(|n| n.demoted(now)));
            }
        }
        let victim = queued
            .iter()
            .filter_map(|(hash, offers)| {
                // Only an entry nobody else offers leaves the queue.
                let [peer] = offers[..] else {
                    return None;
                };
                let demoted = *full.get(&peer)?;
                Some(((demoted, self.records.fresh_seq(hash)?), *hash))
            })
            .max_by_key(|&(rank, _)| rank);
        let Some((_, hash)) = victim else {
            return false;
        };
        self.records.map.remove(&hash);
        self.queued(now).count() < QUEUE
    }

    /// Each candidate with its providers: wanted, without a slot, and offered
    /// by a neighbor that is not backing off.
    fn queued(&self, now: MonoMs) -> impl Iterator<Item = (Hash, Vec<u32>)> + '_ {
        let active: BTreeSet<Hash> = self.transfers.values().map(|t| t.record).collect();
        self.records
            .map
            .iter()
            .filter(move |(hash, record)| {
                record.status == Status::Wanted && !active.contains(*hash)
            })
            .map(move |(&hash, record)| {
                let offers = record
                    .offers
                    .iter()
                    .filter(|(peer, offer)| {
                        self.linked(**peer) && (offer.busy || offer.after <= now)
                    })
                    .map(|(&peer, _)| peer)
                    .collect::<Vec<_>>();
                (hash, offers)
            })
            .filter(|(_, offers)| !offers.is_empty())
    }

    /// What each neighbor without a slot can serve now: its highest claim. The
    /// hourly limit of a hash binds only providers that have failed it, so
    /// those cannot keep another one from its first try.
    fn candidates(&self, now: MonoMs) -> BTreeMap<u32, (u64, Hash)> {
        let mut best = BTreeMap::new();
        for (&hash, record) in &self.records.map {
            if record.status != Status::Wanted || self.transfers.values().any(|t| t.record == hash)
            {
                continue;
            }
            let recent = record
                .attempts
                .iter()
                .filter(|at| now.0.saturating_sub(at.0) < HOUR_MS)
                .count();
            for (&peer, offer) in &record.offers {
                let allowed = offer.busy || offer.fails == 0 || recent < ATTEMPTS_PER_HOUR;
                if !allowed
                    || offer.after > now
                    || !self.linked(peer)
                    || self.transfers.contains_key(&peer)
                {
                    continue;
                }
                let entry = best.entry(peer).or_insert((offer.claimed, hash));
                if offer.claimed > entry.0 {
                    *entry = (offer.claimed, hash);
                }
            }
        }
        best
    }

    /// The next neighbor to get a slot: in turn after the last one, demoted
    /// neighbors last and rarely.
    fn pick(&mut self, now: MonoMs) -> Option<(u32, Hash)> {
        let best = self.candidates(now);
        let after = self.turn.saturating_add(1);
        let mut last = None;
        for (&peer, &(_, hash)) in best.range(after..).chain(best.range(..after)) {
            let neighbor = self.neighbors.get_mut(&peer)?;
            if !neighbor.demoted(now) {
                return Some((peer, hash));
            }
            let rested = neighbor
                .demoted_at
                .is_none_or(|at| now.0.saturating_sub(at.0) >= DEMOTED_EVERY_MS);
            if rested && last.is_none() {
                last = Some((peer, hash));
            }
        }
        if let Some((peer, _)) = last {
            self.neighbors.get_mut(&peer)?.demoted_at = Some(now);
        }
        last
    }

    /// Fills free slots and sends what they may ask for.
    pub fn schedule(&mut self, env: &mut SpreadEnv<'_>, store: &Store, out: &mut Outputs) {
        while self.transfers.len() < SLOTS {
            let Some((peer, hash)) = self.pick(env.now) else {
                break;
            };
            self.turn = peer;
            self.start(env, store, peer, hash);
        }
        let peers: Vec<u32> = self.transfers.keys().copied().collect();
        for peer in peers {
            self.request(env.now, peer, out);
        }
    }

    fn start(&mut self, env: &mut SpreadEnv<'_>, store: &Store, peer: u32, hash: Hash) {
        let Some(record) = self.records.map.get_mut(&hash) else {
            return;
        };
        record.touched = env.now;
        if let Some(offer) = record.offers.get_mut(&peer) {
            if !std::mem::take(&mut offer.busy) {
                record.attempts.push_back(env.now);
                while record.attempts.len() > ATTEMPTS_PER_HOUR {
                    record.attempts.pop_front();
                }
            }
        }
        let object = Object::new(hash, None);
        self.transfers
            .insert(peer, Transfer::new(env.now, hash, object));
        self.advance(env, store, peer);
    }

    /// Verifies what is held and moves the slot to the next missing object.
    fn advance(&mut self, env: &mut SpreadEnv<'_>, store: &Store, peer: u32) {
        let Some(hash) = self.transfers.get(&peer).map(|t| t.record) else {
            return;
        };
        let Some(record) = self.records.map.get_mut(&hash) else {
            self.transfers.remove(&peer);
            return;
        };
        let assessment = record
            .manifest
            .as_ref()
            .map(|manifest| assess(env, store, manifest, &record.pages));
        // Only signed content redeems a hint; anyone can hash bytes of their own.
        let signed = matches!(
            assessment,
            Some(Assessment::Need(..) | Assessment::Done(..))
        );
        let claimed = record.offers.get(&peer).map(|offer| offer.claimed);
        if signed && claimed == Some(record.version) {
            if let Some(neighbor) = self.neighbors.get_mut(&peer) {
                neighbor.failures.clear();
            }
        }
        let (wanted, len) = match assessment {
            None => (hash, None),
            Some(Assessment::Need(page, len)) => (page, Some(len)),
            Some(other) => return self.conclude(env.now, peer, hash, other),
        };
        let resumed = match record.partial.take() {
            Some((from, object)) if from == peer && object.hash == wanted => Some(object),
            other => {
                record.partial = other;
                None
            }
        };
        if let Some(transfer) = self.transfers.get_mut(&peer) {
            transfer.switch(resumed.unwrap_or_else(|| Object::new(wanted, len)));
        }
    }

    fn conclude(&mut self, now: MonoMs, peer: u32, hash: Hash, assessment: Assessment) {
        // The object of a transfer that ends here is not kept for resuming.
        if matches!(assessment, Assessment::Signature) {
            if let Some(record) = self.records.map.get_mut(&hash) {
                record.manifest = None;
                record.signed = false;
            }
            self.transfers.remove(&peer);
            return self.fail_offer(now, peer, hash, true);
        }
        self.transfers.remove(&peer);
        if matches!(assessment, Assessment::Old) {
            // Not verified either, so it must not outlive verified records.
            self.records.map.remove(&hash);
            return;
        }
        let Some(record) = self.records.map.get_mut(&hash) else {
            return;
        };
        record.status = match assessment {
            Assessment::Done(set, pages) => {
                if let Some(manifest) = record.manifest.take() {
                    self.verified.push_back(Verified {
                        hash,
                        set,
                        manifest,
                        pages,
                        told: record.told.clone(),
                    });
                }
                Status::Passed
            }
            Assessment::Time => Status::TimeMismatch(now),
            Assessment::Window => Status::WindowMismatch(now),
            _ => Status::Discarded,
        };
        record.release();
    }

    /// Frees the slot and keeps the unfinished object for the same provider.
    fn park(&mut self, peer: u32) {
        let Some(transfer) = self.transfers.remove(&peer) else {
            return;
        };
        if let Some(record) = self.records.map.get_mut(&transfer.record) {
            record.partial = Some((peer, transfer.object));
        }
    }

    /// A fetch failure of this provider (§11.7 point 3, class ii). Other
    /// providers of the hash are not affected.
    fn fail(&mut self, now: MonoMs, peer: u32, hint: bool) {
        let Some(hash) = self.transfers.get(&peer).map(|t| t.record) else {
            return;
        };
        self.park(peer);
        self.fail_offer(now, peer, hash, hint);
    }

    fn fail_offer(&mut self, now: MonoMs, peer: u32, hash: Hash, hint: bool) {
        if let Some(record) = self.records.map.get_mut(&hash) {
            record.touched = now;
            if let Some(offer) = record.offers.get_mut(&peer) {
                let backoff = 60_000_u64 << offer.fails.min(6);
                offer.fails = offer.fails.saturating_add(1);
                offer.after = MonoMs(now.0 + backoff.min(HOUR_MS));
                offer.busy = false;
                offer.silent_since = None;
            }
        }
        if hint {
            if let Some(neighbor) = self.neighbors.get_mut(&peer) {
                neighbor.failed(now);
            }
        }
    }

    fn request(&mut self, now: MonoMs, peer: u32, out: &mut Outputs) {
        let (Some(transfer), Some(neighbor)) =
            (self.transfers.get_mut(&peer), self.neighbors.get_mut(&peer))
        else {
            return;
        };
        while transfer.busy.is_none() && transfer.sent.len() < OUTSTANDING {
            let Some(offset) = transfer.object.next_offset(&transfer.sent) else {
                return;
            };
            if !neighbor.sent.free(now, 1_000, LINK_PER_SECOND)
                || !self.sent.admit(now, 1_000, NODE_PER_SECOND)
            {
                return;
            }
            neighbor.sent.admit(now, 1_000, LINK_PER_SECOND);
            transfer.sent.insert(offset, Sent { at: now, tries: 0 });
            if let Some(offer) = self
                .records
                .map
                .get_mut(&transfer.record)
                .and_then(|record| record.offers.get_mut(&peer))
            {
                offer.silent_since.get_or_insert(now);
            }
            let hash = transfer.object.hash;
            out.send(peer, &Message::PageReq { hash, offset });
        }
    }

    /// Whether `peer` was asked for exactly this and has not answered.
    fn expected(&self, peer: u32, hash: &Hash, offset: u32) -> bool {
        self.transfers.get(&peer).is_some_and(|transfer| {
            transfer.object.hash == *hash && transfer.sent.contains_key(&offset)
        })
    }

    pub fn response(
        &mut self,
        env: &mut SpreadEnv<'_>,
        store: &Store,
        peer: u32,
        (hash, offset, total): (Hash, u32, u32),
        data: &[u8],
        out: &mut Outputs,
    ) {
        if !self.expected(peer, &hash, offset) {
            return out.count(Discard::PageUnsolicited);
        }
        let Some(transfer) = self.transfers.get_mut(&peer) else {
            return;
        };
        let known = transfer.object.len.is_some();
        if !transfer.object.accept(offset, total, data) {
            return out.count(Discard::PageUnsolicited);
        }
        transfer.sent.remove(&offset);
        transfer.progress = env.now;
        if !known {
            transfer.packets += u64::from(total.div_ceil(super::wire::CHUNK));
        }
        let record = transfer.record;
        let complete = transfer.object.complete();
        if let Some(record) = self.records.map.get_mut(&record) {
            record.touched = env.now;
            if let Some(offer) = record.offers.get_mut(&peer) {
                offer.answered = true;
                offer.silent_since = Some(env.now);
            }
        }
        if let Some(bytes) = complete {
            self.completed(env, store, peer, bytes);
        }
        self.rest(env.now, peer);
    }

    fn completed(&mut self, env: &mut SpreadEnv<'_>, store: &Store, peer: u32, bytes: Vec<u8>) {
        let Some(transfer) = self.transfers.get(&peer) else {
            return;
        };
        let (key, wanted) = (transfer.record, transfer.object.hash);
        let manifest = (wanted == key)
            .then(|| Manifest::decode(&bytes).ok())
            .flatten()
            .filter(|manifest| manifest.hash() == key);
        if manifest.is_none() && (wanted == key || page_hash(&bytes) != wanted) {
            // Damaged bytes: nothing of them is worth resuming.
            self.transfers.remove(&peer);
            return self.fail_offer(env.now, peer, key, true);
        }
        let Some(record) = self.records.map.get_mut(&key) else {
            return;
        };
        match manifest {
            Some(manifest) => {
                let version = manifest.header().version;
                let claimed = record.offers.get(&peer).map(|offer| offer.claimed);
                record.version = version;
                record.signed = true;
                record.manifest = Some(bytes);
                if claimed != Some(version) {
                    if let Some(neighbor) = self.neighbors.get_mut(&peer) {
                        neighbor.failed(env.now);
                    }
                }
            }
            None => {
                record.pages.insert(wanted, bytes);
            }
        }
        self.advance(env, store, peer);
    }

    pub fn busy(
        &mut self,
        env: &mut SpreadEnv<'_>,
        peer: u32,
        (hash, offset): (Hash, u32),
        retry_after: u16,
        out: &mut Outputs,
    ) {
        if !self.expected(peer, &hash, offset) {
            return out.count(Discard::PageUnsolicited);
        }
        let wait = jitter(&mut *env.entropy, u64::from(retry_after).min(60_000)).max(400);
        if let Some(transfer) = self.transfers.get_mut(&peer) {
            let resume = MonoMs(env.now.0 + wait);
            transfer.sent.remove(&offset);
            transfer.progress = env.now;
            transfer.busy = transfer.busy.max(Some(resume));
        }
        self.rest(env.now, peer);
    }

    /// Gives up the slot of an overloaded provider once nothing it accepted is
    /// outstanding: that answer comes after the PageBusy of the next request.
    fn rest(&mut self, now: MonoMs, peer: u32) {
        let Some((hash, resume)) = self
            .transfers
            .get(&peer)
            .filter(|transfer| transfer.sent.is_empty())
            .and_then(|transfer| Some((transfer.record, transfer.busy?)))
        else {
            return;
        };
        self.park(peer);
        if let Some(offer) = self
            .records
            .map
            .get_mut(&hash)
            .and_then(|record| record.offers.get_mut(&peer))
        {
            offer.busy = true;
            offer.after = resume;
        }
        if self.queued(now).count() > QUEUE {
            self.records.drop_newest_fresh();
        }
    }

    /// Resends, gives up and ages out.
    pub fn tick(&mut self, now: MonoMs, out: &mut Outputs) {
        let peers: Vec<u32> = self.transfers.keys().copied().collect();
        for peer in peers {
            self.tick_transfer(now, peer, out);
        }
        self.tick_busy(now);
        self.neighbors.retain(|_, neighbor| {
            neighbor.linked || neighbor.demoted(now) || !neighbor.failures.is_empty()
        });
        let active: BTreeSet<Hash> = self.transfers.values().map(|t| t.record).collect();
        self.records.expire(now, &active);
    }

    fn tick_transfer(&mut self, now: MonoMs, peer: u32, out: &mut Outputs) {
        let (Some(transfer), Some(neighbor)) =
            (self.transfers.get_mut(&peer), self.neighbors.get_mut(&peer))
        else {
            return;
        };
        let timeout = REQUEST_TIMEOUT_MS.max(neighbor.rtt_ms.saturating_mul(4));
        if transfer.busy.is_some() {
            transfer
                .sent
                .retain(|_, sent| now.0.saturating_sub(sent.at.0) < timeout);
            return self.rest(now, peer);
        }
        let mut dead = now.0.saturating_sub(transfer.progress.0) >= NO_PROGRESS_MS
            || now >= transfer.limit(neighbor.rtt_ms);
        let hash = transfer.object.hash;
        for (&offset, sent) in &mut transfer.sent {
            if now.0.saturating_sub(sent.at.0) < timeout {
                continue;
            }
            if sent.tries >= RETRIES {
                dead = true;
                break;
            }
            if neighbor.sent.free(now, 1_000, LINK_PER_SECOND)
                && self.sent.admit(now, 1_000, NODE_PER_SECOND)
            {
                neighbor.sent.admit(now, 1_000, LINK_PER_SECOND);
                sent.at = now;
                sent.tries += 1;
                out.send(peer, &Message::PageReq { hash, offset });
            }
        }
        if dead {
            self.fail(now, peer, true);
        }
    }

    /// Offers that only ever answer "busy".
    fn tick_busy(&mut self, now: MonoMs) {
        let mut silent = Vec::new();
        for (&hash, record) in &self.records.map {
            for (&peer, offer) in &record.offers {
                let since = offer.silent_since.filter(|_| offer.busy);
                if since.is_some_and(|at| now.0.saturating_sub(at.0) >= BUSY_SILENCE_MS) {
                    silent.push((peer, hash, !offer.answered));
                }
            }
        }
        for (peer, hash, hint) in silent {
            self.fail_offer(now, peer, hash, hint);
        }
    }

    pub fn mark_short(&mut self, hash: &Hash) {
        if let Some(record) = self.records.map.get_mut(hash) {
            record.status = Status::Short;
        }
    }

    pub fn adopted(&mut self, version: u64) {
        self.records.adopted(version);
        let records = &self.records;
        self.transfers
            .retain(|_, transfer| records.map.contains_key(&transfer.record));
    }

    pub fn clock_corrected(&mut self) {
        self.records.clock_corrected();
    }

    /// The next resend, give-up or retry.
    pub fn next_deadline(&self, now: MonoMs) -> Option<MonoMs> {
        let transfers = self.transfers.iter().flat_map(|(peer, transfer)| {
            let rtt = self
                .neighbors
                .get(peer)
                .map_or(DEFAULT_RTT_MS, |n| n.rtt_ms);
            let timeout = REQUEST_TIMEOUT_MS.max(rtt.saturating_mul(4));
            // A request held back by a rate limit is retried within a second.
            let held = (transfer.busy.is_none()
                && transfer.sent.len() < OUTSTANDING
                && transfer.object.next_offset(&transfer.sent).is_some())
            .then(|| MonoMs(now.0 + 1_000));
            transfer
                .sent
                .values()
                .map(move |sent| MonoMs(sent.at.0 + timeout))
                .chain([
                    MonoMs(transfer.progress.0 + NO_PROGRESS_MS),
                    transfer.limit(rtt),
                ])
                .chain(held)
        });
        let retries = self
            .records
            .map
            .values()
            .filter(|record| record.status == Status::Wanted)
            .flat_map(|record| record.offers.values())
            .map(|offer| offer.after)
            .filter(|&after| after > now);
        // Anything still overdue after a tick waits for a rate window.
        let next = transfers.chain(retries).min();
        next.map(|at| if at > now { at } else { MonoMs(now.0 + 100) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_neighbor_with_nothing_queued_displaces_one_with_its_full_share() {
        let mut fetch = Fetcher::default();
        let now = MonoMs(0);
        for peer in 1..=9 {
            fetch.link_up(now, peer);
        }
        for n in 0..16u8 {
            fetch.clue(now, u32::from(n / 2) + 1, (11, [n; 32]));
        }
        fetch.clue(now, 9, (11, [99; 32]));
        assert!(fetch.records.map.contains_key(&[99; 32]));
        assert!(!fetch.records.map.contains_key(&[15; 32]));
        assert_eq!(fetch.records.map.len(), 16);
        // A neighbor that already has one waits like the others.
        fetch.clue(now, 9, (11, [100; 32]));
        assert!(!fetch.records.map.contains_key(&[100; 32]));
    }
}
