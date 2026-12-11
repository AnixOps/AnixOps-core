//! Bounded reassembly with first-fragment admission (§§3.2, 3.6 and 3.7).

use super::{AuthenticatedFragment, Fragment, MessageHeader, MessageKind, MAX_FRAGMENTS};

use crate::{admission::AdmissionConfig, MonoMs};

const BUFFER_LEN: usize = 2112;

/// A complete Noise message. The data borrows the released slot until the next pool mutation.
pub struct Complete<'a, A> {
    pub kind: MessageKind,
    pub sender_index: u32,
    pub receiver_index: u32,
    pub data: &'a [u8],
    /// First-fragment context for the caller's next processing stage.
    pub context: A,
}

#[must_use]
pub enum Receive<'a, A> {
    Dropped,
    Pending,
    Complete(Complete<'a, A>),
}

/// Bounded slots keyed by caller-provided source identity and sender index.
/// Source equality must include the carrier's identity as appropriate.
pub struct ReassemblyPool<S, A> {
    slots: Vec<Slot<S, A>>,
    unbound_tail_drops: u64,
}

struct Slot<S, A> {
    active: Option<Active<S, A>>,
    buffer: [u8; BUFFER_LEN],
}

struct Active<S, A> {
    source: S,
    header: MessageHeader,
    context: A,
    opened_ms: MonoMs,
    timeout_ms: u64,
    ranges: [Option<(usize, usize)>; MAX_FRAGMENTS],
}

impl<S: Eq, A> ReassemblyPool<S, A> {
    /// Allocate all slot buffers before receiving packets.
    pub fn new(config: AdmissionConfig) -> Self {
        let capacity = config.reassembly_slots();
        let mut slots = Vec::with_capacity(capacity);
        slots.resize_with(capacity, || Slot {
            active: None,
            buffer: [0; BUFFER_LEN],
        });
        Self {
            slots,
            unbound_tail_drops: 0,
        }
    }

    /// Count authenticated tail fragments dropped because their first fragment was absent.
    pub fn unbound_tail_drops(&self) -> u64 {
        self.unbound_tail_drops
    }

    pub fn active(&self) -> impl Iterator<Item = (&S, &A)> {
        self.slots.iter().filter_map(|slot| {
            let active = slot.active.as_ref()?;
            Some((&active.source, &active.context))
        })
    }

    /// Release expired slots using a monotonic timestamp in milliseconds.
    /// The original timeout is unaffected by later traffic and pool occupancy.
    pub fn expire(&mut self, now_ms: MonoMs) -> usize {
        let mut expired = 0;
        for slot in &mut self.slots {
            if slot.active.as_ref().is_some_and(|active| {
                now_ms.0.saturating_sub(active.opened_ms.0) >= active.timeout_ms
            }) {
                slot.active = None;
                expired += 1;
            }
        }
        expired
    }

    /// Receive a fragment that has passed MAC1 verification.
    ///
    /// The caller deduplicates first fragments and supplies `admit` for a first fragment that
    /// would open a slot. The returned context is retained until completion, invalidation, or
    /// expiry. Repeated first fragments and unbound tails are silently dropped.
    ///
    /// Every tail with a matching slot goes through `authorize_tail` with the retained context
    /// before reassembly checks or writes. Responder admission owns the MAC2 decision and
    /// evaluates its current cookie policy in this callback.
    /// A denial returns [`Receive::Dropped`] and leaves the slot available for authorized retries.
    pub fn receive(
        &mut self,
        source: S,
        authenticated: AuthenticatedFragment<'_>,
        now_ms: MonoMs,
        admit: impl FnOnce(&Self, &S, &Fragment<'_>) -> Option<A>,
        authorize_tail: impl FnOnce(&Fragment<'_>, &A) -> bool,
    ) -> Receive<'_, A> {
        self.receive_with_slot_availability(
            source,
            authenticated,
            now_ms,
            |pool, source, fragment, available| {
                if available {
                    admit(pool, source, fragment)
                } else {
                    None
                }
            },
            authorize_tail,
        )
    }

    /// Report slot availability to responder admission so it can challenge even when full.
    pub(crate) fn receive_with_slot_availability(
        &mut self,
        source: S,
        authenticated: AuthenticatedFragment<'_>,
        now_ms: MonoMs,
        admit: impl FnOnce(&Self, &S, &Fragment<'_>, bool) -> Option<A>,
        authorize_tail: impl FnOnce(&Fragment<'_>, &A) -> bool,
    ) -> Receive<'_, A> {
        self.expire(now_ms);
        let fragment = authenticated.0;
        let existing = self.slots.iter().position(|slot| {
            slot.active.as_ref().is_some_and(|active| {
                active.source == source && active.header.sender == fragment.header.sender
            })
        });
        if let Some(index) = existing {
            if fragment.index == 0 {
                return Receive::Dropped;
            }
            return self.slots[index].receive_tail(&fragment, authorize_tail);
        }
        if fragment.index != 0 {
            self.unbound_tail_drops = self.unbound_tail_drops.saturating_add(1);
            return Receive::Dropped;
        }
        let index = self.slots.iter().position(|slot| slot.active.is_none());
        let context = admit(self, &source, &fragment, index.is_some());
        let (Some(index), Some(context)) = (index, context) else {
            return Receive::Dropped;
        };
        let timeout_ms = slot_timeout(self.active().count() + 1, self.slots.len());
        let slot = &mut self.slots[index];
        slot.active = Some(Active {
            source,
            header: fragment.header,
            context,
            opened_ms: now_ms,
            timeout_ms,
            ranges: [None; MAX_FRAGMENTS],
        });
        slot.place(&fragment)
    }
}

impl<S, A> Slot<S, A> {
    fn receive_tail(
        &mut self,
        fragment: &Fragment<'_>,
        authorize_tail: impl FnOnce(&Fragment<'_>, &A) -> bool,
    ) -> Receive<'_, A> {
        let Some(active) = self.active.as_ref() else {
            return Receive::Dropped;
        };
        if !authorize_tail(fragment, &active.context) {
            return Receive::Dropped;
        }
        if active.header != fragment.header {
            self.active = None;
            return Receive::Dropped;
        }
        self.place(fragment)
    }

    fn place(&mut self, fragment: &Fragment<'_>) -> Receive<'_, A> {
        let Some(active) = self.active.as_mut() else {
            return Receive::Dropped;
        };
        let index = usize::from(fragment.index);
        let start = fragment.frag_offset();
        let end = start + fragment.data.len();
        if active.ranges[index] == Some((start, end)) && self.buffer[start..end] == *fragment.data {
            return Receive::Dropped;
        }
        if active.ranges[index].is_some()
            || active
                .ranges
                .iter()
                .flatten()
                .any(|&(left, right)| start < right && left < end)
        {
            self.active = None;
            return Receive::Dropped;
        }
        self.buffer[start..end].copy_from_slice(fragment.data);
        active.ranges[index] = Some((start, end));
        let present = active.ranges[..usize::from(active.header.count)].iter();
        if present.clone().any(Option::is_none) {
            return Receive::Pending;
        }
        let total_len = fragment.total_len();
        let covered = present
            .flatten()
            .map(|&(start, end)| end - start)
            .sum::<usize>();
        let Some(active) = self.active.take() else {
            return Receive::Dropped;
        };
        if covered != total_len {
            return Receive::Dropped;
        }
        Receive::Complete(Complete {
            kind: fragment.kind(),
            sender_index: fragment.sender_index(),
            receiver_index: fragment.receiver_index(),
            data: &self.buffer[..total_len],
            context: active.context,
        })
    }
}

fn slot_timeout(occupied: usize, capacity: usize) -> u64 {
    if occupied * 4 >= capacity * 3 {
        1000
    } else if occupied * 2 >= capacity {
        1500
    } else {
        3000
    }
}
