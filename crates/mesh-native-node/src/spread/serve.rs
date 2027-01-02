//! Answering PageReq (§11.7 point 7c): a hard limit per link, deduplication
//! per member, a fair share per member, a bounded queue served in turn, and
//! "busy" instead of silence when overloaded. A member has one link here, so
//! the per-link and per-member state are keyed alike.

use std::collections::{BTreeMap, VecDeque};

use mesh_native_core::MonoMs;

use super::store::Store;
use super::window::Window;
use super::wire::{Message, CHUNK};
use super::{Discard, Outputs};

const LINK_PER_SECOND: usize = 20;
const LINK_TRANSFERS: usize = 2;
/// A transfer whose last chunk was not served is forgotten after this.
const TRANSFER_IDLE_MS: u64 = 10_000;
const DEDUP_MS: u64 = 2_000;
const QUEUE_GLOBAL: usize = 400;
const QUEUE_LINK: usize = 4;
const QUEUE_FULL_RETRY_MS: u16 = 2_000;
const BUSY_LINK_PER_SECOND: usize = 6;
const BUSY_GLOBAL_PER_SECOND: usize = 2_000;
const ACTIVE_FLOOR_MS: u64 = 10_000;
const RETRY_MEMORY_MS: u64 = 60_000;
/// Millionths of a request.
const COST: u64 = 1_000_000;
/// How often idle members are dropped and the active ones counted again.
const SWEEP_MS: u64 = 500;
/// Requests the whole node may serve at once.
const SERVICE_BURST: u64 = 20;

type Hash = [u8; 32];

#[derive(Default)]
struct Member {
    received: Window,
    busy: Window,
    /// `None` until the first request that reaches the fair share.
    bucket: Option<(u64, MonoMs)>,
    asked: MonoMs,
    transfers: Vec<(Hash, MonoMs)>,
    queue: VecDeque<(Hash, u32)>,
}

pub(crate) struct Server {
    rate: u64,
    members: BTreeMap<u32, Member>,
    dedup: BTreeMap<(u32, Hash, u32), MonoMs>,
    queued: usize,
    /// The member served last.
    turn: u32,
    /// The node-wide service budget.
    service: (u64, MonoMs),
    busy: Window,
    /// The largest `retry_after` of each second of the last minute.
    retries: VecDeque<(MonoMs, u16)>,
    /// Members that asked within the window `W`, as of the last sweep.
    active: u64,
    swept: Option<MonoMs>,
}

impl Server {
    pub fn new(rate: u32) -> Self {
        Self {
            rate: u64::from(rate.max(1)),
            members: BTreeMap::new(),
            dedup: BTreeMap::new(),
            queued: 0,
            turn: 0,
            service: (SERVICE_BURST * COST, MonoMs::default()),
            busy: Window::default(),
            retries: VecDeque::new(),
            active: 0,
            swept: None,
        }
    }

    /// One PageReq of `peer`.
    pub fn request(
        &mut self,
        now: MonoMs,
        peer: u32,
        (hash, offset): (Hash, u32),
        store: &Store,
        out: &mut Outputs,
    ) {
        self.sweep(now);
        if !self.members.contains_key(&peer) {
            self.active += 1;
        }
        let member = self.members.entry(peer).or_default();
        member.asked = now;
        if !member.received.admit(now, 1_000, LINK_PER_SECOND) {
            return out.count(Discard::PageFlood);
        }
        let repeated = self
            .dedup
            .get(&(peer, hash, offset))
            .is_some_and(|at| now.0.saturating_sub(at.0) < DEDUP_MS);
        if repeated {
            return out.count(Discard::PageRepeat);
        }
        // Only what is held, at an offset inside it.
        if store
            .get(&hash)
            .is_none_or(|data| offset as usize >= data.len())
        {
            return out.count(Discard::PageUnknown);
        }
        if !self.admit_transfer(now, peer, hash) {
            return out.count(Discard::PageFlood);
        }
        match self.charge(now, peer) {
            Err(retry) => self.refuse(now, peer, (hash, offset), retry, out),
            Ok(()) => {
                self.dedup.insert((peer, hash, offset), now);
                if let Some(member) = self.members.get_mut(&peer) {
                    member.queue.push_back((hash, offset));
                    self.queued += 1;
                }
                self.serve(now, store, out);
            }
        }
    }

    fn admit_transfer(&mut self, now: MonoMs, peer: u32, hash: Hash) -> bool {
        let Some(member) = self.members.get_mut(&peer) else {
            return false;
        };
        member
            .transfers
            .retain(|(_, used)| now.0.saturating_sub(used.0) < TRANSFER_IDLE_MS);
        if let Some(transfer) = member.transfers.iter_mut().find(|(held, _)| *held == hash) {
            transfer.1 = now;
        } else if member.transfers.len() >= LINK_TRANSFERS {
            return false;
        } else {
            member.transfers.push((hash, now));
        }
        true
    }

    /// The fair share and the queue bounds. `Err` is the `retry_after`.
    fn charge(&mut self, now: MonoMs, peer: u32) -> Result<(), u16> {
        let active = self.active.max(1);
        let rate = self.rate;
        let capacity = (5 * rate).div_ceil(2 * active).max(4) * COST;
        let queued = self.queued;
        let Some(member) = self.members.get_mut(&peer) else {
            return Err(QUEUE_FULL_RETRY_MS);
        };
        let (left, at) = member.bucket.unwrap_or((capacity.min(4 * COST), now));
        let refill = now.0.saturating_sub(at.0).saturating_mul(rate * 1_000) / active;
        let left = left.saturating_add(refill).min(capacity);
        member.bucket = Some((left, now));
        if left < COST {
            let wait = (2_000 * active / rate).clamp(500, 60_000);
            return Err(u16::try_from(wait).unwrap_or(60_000));
        }
        if queued >= QUEUE_GLOBAL || member.queue.len() >= QUEUE_LINK {
            return Err(QUEUE_FULL_RETRY_MS);
        }
        member.bucket = Some((left - COST, now));
        Ok(())
    }

    fn refuse(
        &mut self,
        now: MonoMs,
        peer: u32,
        (hash, offset): (Hash, u32),
        retry_after: u16,
        out: &mut Outputs,
    ) {
        let Some(member) = self.members.get_mut(&peer) else {
            return;
        };
        if !member.busy.free(now, 1_000, BUSY_LINK_PER_SECOND)
            || !self.busy.admit(now, 1_000, BUSY_GLOBAL_PER_SECOND)
        {
            return out.count(Discard::BusyLimit);
        }
        member.busy.admit(now, 1_000, BUSY_LINK_PER_SECOND);
        match self.retries.back_mut() {
            Some((at, longest)) if now.0.saturating_sub(at.0) < 1_000 => {
                *longest = retry_after.max(*longest);
            }
            _ => self.retries.push_back((now, retry_after)),
        }
        out.send(
            peer,
            &Message::PageBusy {
                hash,
                offset,
                retry_after,
            },
        );
    }

    /// Serves queued requests in turn, as far as the node's rate allows.
    pub fn serve(&mut self, now: MonoMs, store: &Store, out: &mut Outputs) {
        let (left, at) = self.service;
        let refill = now.0.saturating_sub(at.0).saturating_mul(self.rate * 1_000);
        self.service = (left.saturating_add(refill).min(SERVICE_BURST * COST), now);
        while self.queued > 0 && self.service.0 >= COST {
            let next = self
                .members
                .range(self.turn.saturating_add(1)..)
                .chain(self.members.range(..=self.turn))
                .find(|(_, member)| !member.queue.is_empty())
                .map(|(&peer, _)| peer);
            let Some(peer) = next else {
                self.queued = 0;
                return;
            };
            self.turn = peer;
            self.service.0 -= COST;
            self.answer(peer, store, out);
        }
    }

    fn answer(&mut self, peer: u32, store: &Store, out: &mut Outputs) {
        let Some(member) = self.members.get_mut(&peer) else {
            return;
        };
        let Some((hash, offset)) = member.queue.pop_front() else {
            return;
        };
        self.queued -= 1;
        let Some(object) = store.get(&hash) else {
            return;
        };
        let end = object.len().min(offset as usize + CHUNK as usize);
        let Some(data) = object.get(offset as usize..end) else {
            return;
        };
        if end == object.len() {
            member.transfers.retain(|(held, _)| *held != hash);
        }
        out.send(
            peer,
            &Message::PageResp {
                hash,
                offset,
                total: u32::try_from(object.len()).unwrap_or(u32::MAX),
                data,
            },
        );
    }

    /// Queued requests of a link that went away. The member's share stays, so
    /// that reconnecting does not refill it.
    pub fn link_down(&mut self, peer: u32) {
        if let Some(member) = self.members.get_mut(&peer) {
            self.queued -= member.queue.len();
            member.queue.clear();
        }
    }

    /// Drops deduplication keys and idle members. Both walk every member, so a
    /// request must not pay for it each time.
    fn sweep(&mut self, now: MonoMs) {
        let recent = self
            .swept
            .is_some_and(|at| now.0.saturating_sub(at.0) < SWEEP_MS);
        if recent {
            return;
        }
        self.swept = Some(now);
        self.dedup
            .retain(|_, at| now.0.saturating_sub(at.0) < DEDUP_MS);
        self.retries
            .retain(|(at, _)| now.0.saturating_sub(at.0) < RETRY_MEMORY_MS);
        let longest = self.retries.iter().map(|&(_, ms)| u64::from(ms)).max();
        let window = (2 * longest.unwrap_or_default()).max(ACTIVE_FLOOR_MS);
        self.members.retain(|_, member| {
            !member.queue.is_empty() || now.0.saturating_sub(member.asked.0) < window
        });
        self.active = self.members.len() as u64;
    }

    pub fn next_deadline(&self, now: MonoMs) -> Option<MonoMs> {
        if self.queued == 0 {
            return None;
        }
        let missing = COST.saturating_sub(self.service.0);
        let wait = missing.div_ceil(self.rate * 1_000);
        Some(MonoMs(self.service.1 .0.saturating_add(wait).max(now.0)))
    }
}
