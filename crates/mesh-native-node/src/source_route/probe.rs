//! The probing of one path (§6.6): every 10 s, again after 3 s without an
//! answer, and failed after three unanswered.

use mesh_native_core::MonoMs;

const INTERVAL_MS: u64 = 10_000;
const RETRY_MS: u64 = 3_000;
const MISSES: u8 = 3;
/// A probe that could not leave a pending path is tried again after this.
const UNSENT_MS: u64 = 1_000;

#[derive(Default)]
pub(super) struct Probes {
    next: MonoMs,
    /// The nonce and send time of the probe that has no answer yet.
    outstanding: Option<(u64, MonoMs)>,
    misses: u8,
    /// Answers in a row.
    pub successes: u8,
}

/// What is due.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum Due {
    Nothing,
    /// Send a probe with this nonce.
    Send(u64),
    /// Three went unanswered.
    Failed,
}

impl Probes {
    pub fn next(&self) -> MonoMs {
        self.next
    }

    /// Stops probing; the next call to [`Self::poll`] starts over.
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    pub fn poll(&mut self, now: MonoMs, nonce: impl FnOnce() -> u64) -> Due {
        if now < self.next {
            return Due::Nothing;
        }
        if self.outstanding.is_some() {
            self.successes = 0;
            self.misses = self.misses.saturating_add(1);
            if self.misses >= MISSES {
                self.misses = 0;
                self.outstanding = None;
                self.next = MonoMs(now.0.saturating_add(INTERVAL_MS));
                return Due::Failed;
            }
        }
        let nonce = nonce();
        self.outstanding = Some((nonce, now));
        self.next = MonoMs(now.0.saturating_add(RETRY_MS));
        Due::Send(nonce)
    }

    /// True if `nonce` answers the outstanding probe.
    pub fn answered(&mut self, nonce: u64) -> bool {
        let Some((_, sent)) = self.outstanding.filter(|&(held, _)| held == nonce) else {
            return false;
        };
        self.outstanding = None;
        self.misses = 0;
        self.successes = self.successes.saturating_add(1);
        self.next = MonoMs(sent.0.saturating_add(INTERVAL_MS));
        true
    }

    /// The probe `nonce` never left: do not count it.
    pub fn unsent(&mut self, now: MonoMs, nonce: u64) {
        if self.outstanding.is_some_and(|(held, _)| held == nonce) {
            self.outstanding = None;
            self.next = MonoMs(now.0.saturating_add(UNSENT_MS));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_unanswered_probes_fail() {
        let mut probes = Probes::default();
        assert_eq!(probes.poll(MonoMs(0), || 1), Due::Send(1));
        assert_eq!(probes.poll(MonoMs(2_999), || 2), Due::Nothing);
        assert_eq!(probes.poll(MonoMs(3_000), || 2), Due::Send(2));
        assert_eq!(probes.poll(MonoMs(6_000), || 3), Due::Send(3));
        assert_eq!(probes.poll(MonoMs(9_000), || 4), Due::Failed);
        assert_eq!(probes.poll(MonoMs(18_999), || 5), Due::Nothing);
        assert_eq!(probes.poll(MonoMs(19_000), || 5), Due::Send(5));
        assert!(!probes.answered(3));
        assert!(probes.answered(5));
        assert_eq!(probes.successes, 1);
        assert_eq!(probes.next(), MonoMs(29_000));
    }
}
