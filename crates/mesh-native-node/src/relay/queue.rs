//! The bounded send queue of each egress session (§9.3).

use std::collections::{BTreeMap, VecDeque};
use std::ops::Bound;

use mesh_native_core::MonoMs;

const MAX_PACKETS: usize = 128;
const MAX_BYTES: usize = 256 * 1024;
/// A frame that waited longer is dropped.
const MAX_DWELL_MS: u64 = 100;

/// One frame waiting to leave. The payload stays ciphertext.
pub(super) struct Queued {
    pub from: u32,
    pub frame: Vec<u8>,
    pub at: MonoMs,
}

#[derive(Default)]
struct Egress {
    held: VecDeque<Queued>,
    bytes: usize,
}

/// Queues by next hop, served in turn.
#[derive(Default)]
pub(super) struct Queues {
    egress: BTreeMap<u32, Egress>,
    last: u32,
}

impl Queues {
    pub fn has_room(&self, hop: u32, len: usize) -> bool {
        match self.egress.get(&hop) {
            Some(egress) => egress.held.len() < MAX_PACKETS && egress.bytes + len <= MAX_BYTES,
            None => len <= MAX_BYTES,
        }
    }

    /// The caller has asked [`Self::has_room`].
    pub fn push(&mut self, hop: u32, queued: Queued) {
        let egress = self.egress.entry(hop).or_default();
        egress.bytes += queued.frame.len();
        egress.held.push_back(queued);
    }

    /// The next frame still fresh and its next hop. Stale ones are counted.
    pub fn pop(&mut self, now: MonoMs, stale: &mut u64) -> Option<(u32, Queued)> {
        loop {
            let after = (Bound::Excluded(self.last), Bound::Unbounded);
            let next = self.egress.range(after).next();
            let hop = *next.or_else(|| self.egress.first_key_value())?.0;
            self.last = hop;
            let egress = self.egress.get_mut(&hop)?;
            let queued = egress.held.pop_front();
            if let Some(queued) = &queued {
                egress.bytes -= queued.frame.len();
            }
            if egress.held.is_empty() {
                self.egress.remove(&hop);
            }
            match queued {
                Some(queued) if now.0.saturating_sub(queued.at.0) <= MAX_DWELL_MS => {
                    return Some((hop, queued));
                }
                Some(_) => *stale = stale.saturating_add(1),
                None => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn queued(len: usize, at: u64) -> Queued {
        Queued {
            from: 1,
            frame: vec![0; len],
            at: MonoMs(at),
        }
    }

    #[test]
    fn a_queue_is_bounded_by_packets_and_bytes() {
        let mut queues = Queues::default();
        for _ in 0..MAX_PACKETS {
            assert!(queues.has_room(2, 10));
            queues.push(2, queued(10, 0));
        }
        assert!(!queues.has_room(2, 10));
        assert!(queues.has_room(3, MAX_BYTES));
        queues.push(3, queued(MAX_BYTES - 5, 0));
        assert!(!queues.has_room(3, 6));
        assert!(queues.has_room(3, 5));
    }

    #[test]
    fn egresses_take_turns_and_old_frames_go() {
        let mut queues = Queues::default();
        queues.push(2, queued(1, 0));
        queues.push(2, queued(2, 50));
        queues.push(3, queued(3, 50));
        let mut stale = 0;
        let order: Vec<_> = std::iter::from_fn(|| queues.pop(MonoMs(101), &mut stale))
            .map(|(hop, queued)| (hop, queued.frame.len()))
            .collect();
        assert_eq!(order, vec![(3, 3), (2, 2)]);
        assert_eq!(stale, 1);
    }
}
