const WINDOW_BITS: u64 = 4096;
const WORD_BITS: u64 = u64::BITS as u64;

pub(super) struct ReplayWindow {
    max: Option<u64>,
    words: [u64; (WINDOW_BITS / WORD_BITS) as usize],
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self {
            max: None,
            words: [0; (WINDOW_BITS / WORD_BITS) as usize],
        }
    }
}

impl ReplayWindow {
    pub(super) fn can_accept(&self, counter: u64) -> bool {
        let Some(max) = self.max else {
            return true;
        };
        if counter > max {
            return true;
        }
        let (word, mask) = position(counter);
        max - counter < WINDOW_BITS && self.words[word] & mask == 0
    }

    /// Call only after the precheck and successful authentication.
    pub(super) fn accept(&mut self, counter: u64) -> bool {
        let newest = self.max.is_none_or(|max| counter > max);
        if newest {
            if let Some(max) = self.max {
                self.clear_advanced(max, counter);
            }
            self.max = Some(counter);
        }
        let (word, mask) = position(counter);
        self.words[word] |= mask;
        newest
    }

    fn clear_advanced(&mut self, old_max: u64, new_max: u64) {
        let mut remaining = new_max - old_max;
        if remaining >= WINDOW_BITS {
            self.words.fill(0);
            return;
        }

        // Positions reused by new counters no longer describe the old window.
        let mut counter = old_max + 1;
        while remaining > 0 {
            let bit = counter % WORD_BITS;
            let length = remaining.min(WORD_BITS - bit);
            let mask = (u64::MAX >> (WORD_BITS - length)) << bit;
            let (word, _) = position(counter);
            self.words[word] &= !mask;
            remaining -= length;
            counter += length;
        }
    }
}

fn position(counter: u64) -> (usize, u64) {
    (
        ((counter % WINDOW_BITS) / WORD_BITS) as usize,
        1 << (counter % WORD_BITS),
    )
}
