//! Link metric measurement (§10.2) and the composite link cost (§10.5).

use std::collections::VecDeque;

use mesh_native_core::MonoMs;

/// Probes the loss ratio is taken over.
const WINDOW: usize = 32;
/// Unanswered probes in a row that take a link down.
const MAX_SILENT: usize = 3;
/// Probes needed before the loss ratio alone takes a link down.
const MIN_SAMPLES: u32 = 4;
/// How long a link has to look good before it is up again.
const RECOVERY_MS: u64 = 10_000;
/// The largest usable metric; 0xFFFF is a retraction.
pub(super) const MAX_METRIC: u16 = 0xfffe;

/// What carries a link session, for its penalty in §10.5. Backbone links take
/// their cost from the backbone and have none here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkCarrier {
    Udp,
    Quic,
    Tcp,
    Relay,
}

impl LinkCarrier {
    fn penalty(self) -> u64 {
        match self {
            Self::Udp => 0,
            Self::Quic => 3,
            Self::Tcp => 25,
            Self::Relay => 40,
        }
    }
}

/// `c_link` of §10.5 in millisecond equivalents, at least 3. `lost` of
/// `samples` probes went unanswered.
pub fn link_cost(rtt_us: u64, lost: u32, samples: u32, carrier: LinkCarrier, load: u8) -> u16 {
    // R, one way, at least a millisecond.
    let one_way_us = u128::from((rtt_us / 2).max(1_000));
    let samples = u128::from(samples.max(1));
    let lost = u128::from(lost).min(samples);
    let delay = (one_way_us * (samples + 8 * lost) + 500 * samples) / (1_000 * samples);
    let delay = u64::try_from(delay).unwrap_or(u64::MAX).max(1);
    let cost = delay
        .saturating_add(2 + carrier.penalty())
        .saturating_add(u64::from(load.min(100)));
    u16::try_from(cost).map_or(MAX_METRIC, |cost| cost.min(MAX_METRIC))
}

struct Sample {
    seq: u32,
    sent_us: u64,
    answered: bool,
}

/// The probe history of one link.
#[derive(Default)]
pub(super) struct Probes {
    next_seq: u32,
    window: VecDeque<Sample>,
    rtt_us: Option<u64>,
    down: bool,
    good_since: Option<MonoMs>,
    /// The neighbor's own report.
    pub load: u8,
    pub transit: Option<bool>,
}

impl Probes {
    /// The sequence number and timestamp of the next probe. The one before it
    /// had a whole interval to be answered.
    pub fn probe(&mut self, now: MonoMs) -> (u32, u64) {
        self.evaluate(now, true);
        self.next_seq = self.next_seq.wrapping_add(1);
        let sent_us = now.0.saturating_mul(1_000);
        self.window.push_back(Sample {
            seq: self.next_seq,
            sent_us,
            answered: false,
        });
        if self.window.len() > WINDOW {
            self.window.pop_front();
        }
        (self.next_seq, sent_us)
    }

    /// Takes an answer to a probe that is still in the window, once.
    pub fn answered(&mut self, now: MonoMs, seq: u32, tx_us: u64) -> bool {
        let Some(sample) = self
            .window
            .iter_mut()
            .find(|sample| sample.seq == seq && sample.sent_us == tx_us && !sample.answered)
        else {
            return false;
        };
        sample.answered = true;
        let rtt = now.0.saturating_mul(1_000).saturating_sub(tx_us);
        // An exponential average with a weight of 0.2.
        self.rtt_us = Some(match self.rtt_us {
            Some(old) => (old.saturating_mul(4).saturating_add(rtt)) / 5,
            None => rtt,
        });
        self.evaluate(now, false);
        true
    }

    /// Whether the newest probe may still be answered in time.
    fn pending(&self, interval_over: bool) -> bool {
        !interval_over && self.window.back().is_some_and(|last| !last.answered)
    }

    /// Lost and counted probes, without one that is still pending.
    fn loss(&self, interval_over: bool) -> (u32, u32) {
        let counted = self.window.len() - usize::from(self.pending(interval_over));
        let lost = self.window.iter().take(counted).filter(|s| !s.answered);
        (lost.count() as u32, counted as u32)
    }

    fn evaluate(&mut self, now: MonoMs, interval_over: bool) {
        let (lost, samples) = self.loss(interval_over);
        let pending = self.pending(interval_over);
        let silent = self
            .window
            .iter()
            .rev()
            .skip(usize::from(pending))
            .take_while(|sample| !sample.answered)
            .count();
        let silent = silent >= MAX_SILENT;
        if !self.down {
            self.down = silent || (samples >= MIN_SAMPLES && lost * 2 >= samples);
            self.good_since = None;
            return;
        }
        // Back up at 30 percent loss or less, held for ten seconds.
        if silent || lost * 10 > samples * 3 {
            self.good_since = None;
            return;
        }
        let since = *self.good_since.get_or_insert(now);
        if now.0.saturating_sub(since.0) >= RECOVERY_MS {
            self.down = false;
            self.good_since = None;
        }
    }

    /// `None` while the link is down or was never measured.
    pub fn cost(&self, carrier: LinkCarrier) -> Option<u16> {
        let rtt = self.rtt_us.filter(|_| !self.down)?;
        let (lost, samples) = self.loss(false);
        Some(link_cost(rtt, lost, samples, carrier, self.load))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(probes: &mut Probes, at: u64, rtt: u64) {
        let (seq, tx) = probes.probe(MonoMs(at));
        assert!(probes.answered(MonoMs(at + rtt), seq, tx));
    }

    #[test]
    fn three_silent_probes_take_a_link_down_for_ten_good_seconds() {
        let mut probes = Probes::default();
        for at in 0..8 {
            answer(&mut probes, at * 4_000, 20);
        }
        assert_eq!(probes.cost(LinkCarrier::Udp), Some(12));
        for at in 8..11 {
            probes.probe(MonoMs(at * 4_000));
        }
        // The third silent probe has its twelve seconds at the next one.
        assert!(probes.cost(LinkCarrier::Udp).is_some());
        probes.probe(MonoMs(11 * 4_000));
        assert_eq!(probes.cost(LinkCarrier::Udp), None);
        for at in 12..14 {
            answer(&mut probes, at * 4_000, 20);
            assert_eq!(probes.cost(LinkCarrier::Udp), None);
        }
        for at in 14..24 {
            answer(&mut probes, at * 4_000, 20);
        }
        assert!(probes.cost(LinkCarrier::Udp).is_some());
    }

    #[test]
    fn an_answer_counts_once_and_only_for_its_probe() {
        let mut probes = Probes::default();
        let (seq, tx) = probes.probe(MonoMs(5));
        assert!(!probes.answered(MonoMs(9), seq, tx + 1));
        assert!(!probes.answered(MonoMs(9), seq + 1, tx));
        assert!(probes.answered(MonoMs(9), seq, tx));
        assert!(!probes.answered(MonoMs(9), seq, tx));
    }
}
