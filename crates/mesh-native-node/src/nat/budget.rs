//! The rate limits of §§8.1 and 8.8.

use std::net::SocketAddr;

use mesh_native_core::MonoMs;

/// Replies of one key per fixed window (§8.8 rule 4).
const WINDOW_MS: u64 = 10_000;
const PONGS_PER_WINDOW: usize = 32;
const PONGS_PER_ID: usize = 2;
const SUPPLEMENTS_PER_WINDOW: usize = 16;

/// The budgets of a platform: complete node or access device (§8.8).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ProbeProfile {
    #[default]
    Full,
    Access,
}

impl ProbeProfile {
    fn pick(self, full: u64, access: u64) -> u64 {
        match self {
            Self::Full => full,
            Self::Access => access,
        }
    }

    /// Active probes per second to one peer, and to one destination IP.
    pub(crate) fn per_target_rate(self) -> u64 {
        self.pick(20, 10)
    }

    /// Active probes per second of the whole node.
    pub(crate) fn active_rate(self) -> u64 {
        self.pick(100, 20)
    }

    /// Predicted probes get at most half of the active budget (§8.6).
    pub(crate) fn predicted_rate(self) -> u64 {
        self.pick(50, 10)
    }

    /// Time between candidate starts of one attempt (§8.5 point 2).
    pub(crate) fn candidate_spacing_ms(self) -> u64 {
        self.pick(50, 100)
    }

    pub(crate) fn concurrent_attempts(self) -> usize {
        self.pick(16, 2) as usize
    }

    pub(crate) fn predicted_ports(self) -> usize {
        self.pick(32, 16) as usize
    }

    /// Sessionless pings processed per second, for the node (§8.1 point 2).
    pub(crate) fn ping_rate(self) -> u64 {
        self.pick(100, 20)
    }

    /// The same for one peer.
    pub(crate) fn peer_ping_rate(self) -> u64 {
        self.pick(40, 20)
    }

    /// Items per 120-second replay bucket.
    pub(crate) fn replay_items(self) -> usize {
        self.pick(12_000, 2_400) as usize
    }

    /// The pre-AEAD budget shared by all known source IPs.
    pub(crate) fn known_sources_rate(self) -> u64 {
        self.pick(2_000, 200)
    }
}

/// A token bucket that starts full, in thousandths of a token.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TokenBucket {
    rate: u64,
    burst: u64,
    left: u64,
    at: MonoMs,
}

impl TokenBucket {
    pub fn new(rate: u64, burst: u64) -> Self {
        Self {
            rate: rate.max(1),
            burst,
            left: burst.saturating_mul(1000),
            at: MonoMs(0),
        }
    }

    pub fn ready(&mut self, now: MonoMs) -> bool {
        let refill = now.0.saturating_sub(self.at.0).saturating_mul(self.rate);
        let full = self.burst.saturating_mul(1000);
        self.left = self.left.saturating_add(refill).min(full);
        self.at = self.at.max(now);
        self.left >= 1000
    }

    pub fn take(&mut self, now: MonoMs) -> bool {
        let ready = self.ready(now);
        if ready {
            self.left -= 1000;
        }
        ready
    }

    /// The earliest instant at which a token is there.
    pub fn next_ready(&self) -> MonoMs {
        let missing = 1000_u64.saturating_sub(self.left);
        MonoMs(self.at.0.saturating_add(missing.div_ceil(self.rate)))
    }
}

/// The reply budget of one peer or session (§8.1 point 4, §8.1A point 1).
#[derive(Default)]
pub(crate) struct ReplyWindow {
    opened: Option<MonoMs>,
    pongs: Vec<u64>,
    supplements: Vec<SocketAddr>,
}

impl ReplyWindow {
    fn roll(&mut self, now: MonoMs) {
        if self
            .opened
            .is_some_and(|at| now.0.saturating_sub(at.0) >= WINDOW_MS)
        {
            self.opened = None;
            self.pongs.clear();
            self.supplements.clear();
        }
    }

    pub fn admit_pong(&mut self, now: MonoMs, tx_id: u64) -> bool {
        self.roll(now);
        let same = self.pongs.iter().filter(|&&id| id == tx_id).count();
        if self.pongs.len() >= PONGS_PER_WINDOW || same >= PONGS_PER_ID {
            return false;
        }
        self.opened.get_or_insert(now);
        self.pongs.push(tx_id);
        true
    }

    /// At most one supplement per source address and sixteen per window.
    pub fn admit_supplement(&mut self, now: MonoMs, source: SocketAddr) -> bool {
        self.roll(now);
        if self.supplements.len() >= SUPPLEMENTS_PER_WINDOW || self.supplements.contains(&source) {
            return false;
        }
        self.opened.get_or_insert(now);
        self.supplements.push(source);
        true
    }
}

/// The node-wide buckets for replies others trigger (§8.8).
pub(crate) struct ResponseBudget {
    all: TokenBucket,
    supplements: TokenBucket,
}

impl ResponseBudget {
    pub fn new(profile: ProbeProfile) -> Self {
        Self {
            all: TokenBucket::new(profile.pick(100, 20), profile.pick(768, 96)),
            supplements: TokenBucket::new(profile.pick(20, 5), profile.pick(256, 32)),
        }
    }

    pub fn admit_pong(&mut self, now: MonoMs) -> bool {
        self.all.take(now)
    }

    /// A supplement counts in both buckets, and in neither if one is empty.
    pub fn admit_supplement(&mut self, now: MonoMs) -> bool {
        if !self.supplements.ready(now) || !self.all.ready(now) {
            return false;
        }
        self.supplements.take(now) && self.all.take(now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(port: u16) -> SocketAddr {
        SocketAddr::from(([11, 0, 0, 1], port))
    }

    #[test]
    fn a_window_caps_pongs_per_peer_and_per_id() {
        let mut window = ReplyWindow::default();
        let now = MonoMs(5);
        assert!(window.admit_pong(now, 1));
        assert!(window.admit_pong(now, 1));
        assert!(!window.admit_pong(now, 1));
        assert!((2..32).all(|id| window.admit_pong(now, id)));
        assert!(!window.admit_pong(now, 99));
        assert!(!window.admit_pong(MonoMs(10_004), 99));
        assert!(window.admit_pong(MonoMs(10_005), 99));
    }

    #[test]
    fn a_window_caps_supplements_per_source() {
        let mut window = ReplyWindow::default();
        let now = MonoMs(0);
        assert!(window.admit_supplement(now, source(1)));
        assert!(!window.admit_supplement(now, source(1)));
        assert!((2..=16).all(|port| window.admit_supplement(now, source(port))));
        assert!(!window.admit_supplement(now, source(17)));
        assert!(window.admit_supplement(MonoMs(10_000), source(1)));
    }

    #[test]
    fn the_reply_buckets_hold_sixteen_peers_at_once() {
        for (profile, pongs, supplements) in [
            (ProbeProfile::Full, 512, 256),
            (ProbeProfile::Access, 64, 32),
        ] {
            let mut budget = ResponseBudget::new(profile);
            let now = MonoMs(0);
            assert!((0..supplements).all(|_| budget.admit_supplement(now)));
            assert!(!budget.admit_supplement(now));
            assert!((0..pongs).all(|_| budget.admit_pong(now)));
            assert!(!budget.admit_pong(now));
        }
    }

    #[test]
    fn a_bucket_without_burst_paces() {
        let mut bucket = TokenBucket::new(20, 1);
        assert!(bucket.take(MonoMs(100)));
        assert!(!bucket.take(MonoMs(149)));
        assert_eq!(bucket.next_ready(), MonoMs(150));
        assert!(bucket.take(MonoMs(150)));
    }
}
