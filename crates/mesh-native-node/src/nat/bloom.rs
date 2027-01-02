//! The replay filter of sessionless pings: two 120-second buckets (§8.1).

use mesh_native_core::symmetric::blake2s_hash;
use mesh_native_core::MonoMs;

const BUCKET_MS: u64 = 120_000;
/// Hashes per item for a false positive rate of one in a million.
const HASHES: u64 = 20;
/// Bits per item for the same rate, times 1000.
const BITS_PER_ITEM_MILLI: usize = 28_756;

pub(crate) struct ReplayFilter {
    salt: [u8; 16],
    bits: u64,
    epoch: u64,
    current: Vec<u64>,
    previous: Vec<u64>,
}

impl ReplayFilter {
    /// `items` is the most one bucket takes. `salt` must be unpredictable.
    pub fn new(items: usize, salt: [u8; 16]) -> Self {
        let words = (items * BITS_PER_ITEM_MILLI / 1000).div_ceil(64).max(1);
        Self {
            salt,
            bits: words as u64 * 64,
            epoch: 0,
            current: vec![0; words],
            previous: vec![0; words],
        }
    }

    fn rotate(&mut self, now: MonoMs) {
        let epoch = now.0 / BUCKET_MS;
        if epoch <= self.epoch {
            return;
        }
        std::mem::swap(&mut self.current, &mut self.previous);
        self.current.fill(0);
        if epoch - self.epoch > 1 {
            self.previous.fill(0);
        }
        self.epoch = epoch;
    }

    fn positions(&self, nonce: &[u8]) -> impl Iterator<Item = u64> {
        let digest = blake2s_hash(&[&self.salt, nonce]);
        let mut first = [0; 8];
        let mut second = [0; 8];
        first.copy_from_slice(&digest.as_array()[..8]);
        second.copy_from_slice(&digest.as_array()[8..16]);
        let (first, second) = (u64::from_le_bytes(first), u64::from_le_bytes(second) | 1);
        let bits = self.bits;
        (0..HASHES).map(move |i| first.wrapping_add(i.wrapping_mul(second)) % bits)
    }

    /// A read-only query: a replay must not cost a token.
    pub fn contains(&mut self, now: MonoMs, nonce: &[u8]) -> bool {
        self.rotate(now);
        let has = |set: &[u64]| {
            self.positions(nonce)
                .all(|bit| set[(bit / 64) as usize] & (1 << (bit % 64)) != 0)
        };
        has(&self.current) || has(&self.previous)
    }

    pub fn insert(&mut self, now: MonoMs, nonce: &[u8]) {
        self.rotate(now);
        for bit in self.positions(nonce) {
            self.current[(bit / 64) as usize] |= 1 << (bit % 64);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_item_stays_for_at_least_one_bucket() {
        let mut filter = ReplayFilter::new(2_400, [7; 16]);
        assert!(!filter.contains(MonoMs(0), b"one"));
        filter.insert(MonoMs(119_999), b"one");
        assert!(filter.contains(MonoMs(239_999), b"one"));
        assert!(!filter.contains(MonoMs(240_000), b"one"));
    }

    #[test]
    fn the_size_follows_the_capacity() {
        assert_eq!(ReplayFilter::new(12_000, [0; 16]).current.len(), 5_392);
        assert_eq!(ReplayFilter::new(2_400, [0; 16]).current.len(), 1_079);
    }
}
