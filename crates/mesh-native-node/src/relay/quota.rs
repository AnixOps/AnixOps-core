//! The token buckets of §9.3.

use mesh_native_core::MonoMs;

/// A sustained rate and how much may go at once, both in bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Rate {
    pub bytes_per_sec: u64,
    pub burst: u64,
}

/// A source link session with a reservation at the default rate.
pub(super) const RESERVED: Rate = Rate {
    bytes_per_sec: 2_000_000,
    burst: 512 * 1024,
};
/// A source link session without one.
pub(super) const UNRESERVED: Rate = Rate {
    bytes_per_sec: 500_000,
    burst: 128 * 1024,
};

/// The level is kept in thousandths of a byte, so that a millisecond of any
/// rate adds a whole number.
const SCALE: u64 = 1_000;

#[derive(Clone, Copy, Debug)]
pub(super) struct Bucket {
    left: u64,
    at: MonoMs,
}

impl Bucket {
    pub fn full(rate: Rate, now: MonoMs) -> Self {
        Self {
            left: rate.burst.saturating_mul(SCALE),
            at: now,
        }
    }

    pub fn refill(&mut self, rate: Rate, now: MonoMs) {
        let elapsed = now.0.saturating_sub(self.at.0);
        let added = elapsed.saturating_mul(rate.bytes_per_sec);
        let cap = rate.burst.saturating_mul(SCALE);
        self.left = self.left.saturating_add(added).min(cap);
        self.at = self.at.max(now);
    }

    pub fn covers(&self, len: usize) -> bool {
        self.left >= cost(len)
    }

    pub fn take(&mut self, len: usize) {
        self.left = self.left.saturating_sub(cost(len));
    }
}

fn cost(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX).saturating_mul(SCALE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_burst_then_the_rate() {
        let now = MonoMs(5);
        let mut bucket = Bucket::full(UNRESERVED, now);
        assert!(bucket.covers(128 * 1024));
        assert!(!bucket.covers(128 * 1024 + 1));
        bucket.take(128 * 1024);
        assert!(!bucket.covers(1));
        bucket.refill(UNRESERVED, MonoMs(7));
        assert!(bucket.covers(1_000));
        assert!(!bucket.covers(1_001));
        // An idle hour holds one burst.
        bucket.refill(UNRESERVED, MonoMs(3_600_000));
        assert!(!bucket.covers(128 * 1024 + 1));
    }
}
