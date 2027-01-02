//! Small rate limits shared by the spread state machines.

use std::collections::VecDeque;

use mesh_native_core::MonoMs;

/// At most `limit` events in any window of `span_ms`.
#[derive(Default)]
pub(crate) struct Window(VecDeque<MonoMs>);

impl Window {
    fn expire(&mut self, now: MonoMs, span_ms: u64) {
        while self
            .0
            .front()
            .is_some_and(|at| now.0.saturating_sub(at.0) >= span_ms)
        {
            self.0.pop_front();
        }
    }

    /// Whether another event would fit.
    pub fn free(&mut self, now: MonoMs, span_ms: u64, limit: usize) -> bool {
        self.expire(now, span_ms);
        self.0.len() < limit
    }

    /// Records one event if it fits.
    pub fn admit(&mut self, now: MonoMs, span_ms: u64, limit: usize) -> bool {
        let fits = self.free(now, span_ms, limit);
        if fits {
            self.0.push_back(now);
        }
        fits
    }

    /// When the next event fits, if the window is full now.
    pub fn opens(&self, span_ms: u64, limit: usize) -> Option<MonoMs> {
        let first = self.0.len().checked_sub(limit)?;
        self.0.get(first).map(|at| MonoMs(at.0 + span_ms))
    }
}

/// A uniform draw from `0..=max`.
pub(crate) fn random(entropy: &mut dyn FnMut(&mut [u8]), max: u64) -> u64 {
    let mut bytes = [0; 8];
    entropy(&mut bytes);
    u64::from_le_bytes(bytes) % max.saturating_add(1)
}

/// `base` changed by at most a fifth either way.
pub(crate) fn jitter(entropy: &mut dyn FnMut(&mut [u8]), base: u64) -> u64 {
    base - base / 5 + random(entropy, base / 5 * 2)
}
