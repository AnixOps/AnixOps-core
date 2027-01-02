//! One-off probes with `route_id` 0 (§6.6): the comparison through an
//! alternative next hop (§10.8 mitigation 3) and the relay path's round trip
//! (§8.7 point 1).

use std::collections::BTreeMap;

use mesh_native_core::MonoMs;

const ANSWER_MS: u64 = 3_000;
/// Between two comparisons, which is also the limit on alternative probes.
const GAP_MS: u64 = 1_000;
/// A round trip older than this says nothing.
const FRESH_MS: u64 = 30_000;
const MAX_PENDING: usize = 16;

struct Comparison {
    node: u32,
    /// The nonces through the current and the alternative next hop.
    nonces: [u64; 2],
    answered: [bool; 2],
    ends: MonoMs,
}

#[derive(Default)]
pub(super) struct OneOffs {
    comparisons: Vec<Comparison>,
    last: Option<MonoMs>,
    /// Outstanding round trip probes by node: nonce and send time.
    measuring: BTreeMap<u32, (u64, MonoMs)>,
    round_trips: BTreeMap<u32, (u32, MonoMs)>,
}

impl OneOffs {
    /// False over the limits or while `node` is being compared.
    pub fn compare(&mut self, now: MonoMs, node: u32, nonces: [u64; 2]) -> bool {
        let soon = self
            .last
            .is_some_and(|at| now.0.saturating_sub(at.0) < GAP_MS);
        let busy = self.comparisons.iter().any(|held| held.node == node);
        if soon || busy || self.comparisons.len() >= MAX_PENDING {
            return false;
        }
        self.last = Some(now);
        self.comparisons.push(Comparison {
            node,
            nonces,
            answered: [false; 2],
            ends: MonoMs(now.0.saturating_add(ANSWER_MS)),
        });
        true
    }

    /// False while a round trip to `node` is being measured.
    pub fn measure(&mut self, now: MonoMs, node: u32, nonce: u64) -> bool {
        self.measuring
            .retain(|_, &mut (_, sent)| now.0.saturating_sub(sent.0) < ANSWER_MS);
        if self.measuring.contains_key(&node) || self.measuring.len() >= MAX_PENDING {
            return false;
        }
        self.measuring.insert(node, (nonce, now));
        true
    }

    /// The probe `nonce` never left, so its silence says nothing.
    pub fn unsent(&mut self, nonce: u64) {
        self.comparisons
            .retain(|held| !held.nonces.contains(&nonce));
        self.measuring.retain(|_, &mut (held, _)| held != nonce);
    }

    pub fn answered(&mut self, now: MonoMs, node: u32, nonce: u64) {
        for held in self.comparisons.iter_mut().filter(|held| held.node == node) {
            for (answered, sent) in held.answered.iter_mut().zip(held.nonces) {
                *answered |= sent == nonce;
            }
        }
        let Some(&(held, sent)) = self.measuring.get(&node) else {
            return;
        };
        if held == nonce {
            self.measuring.remove(&node);
            let rtt = u32::try_from(now.0.saturating_sub(sent.0)).unwrap_or(u32::MAX);
            self.round_trips
                .retain(|_, &mut (_, at)| now.0.saturating_sub(at.0) < FRESH_MS);
            self.round_trips.insert(node, (rtt, now));
        }
    }

    pub fn round_trip(&self, now: MonoMs, node: u32) -> Option<u32> {
        let &(rtt, at) = self.round_trips.get(&node)?;
        (now.0.saturating_sub(at.0) < FRESH_MS).then_some(rtt)
    }

    pub fn next_deadline(&self) -> Option<MonoMs> {
        self.comparisons.iter().map(|held| held.ends).min()
    }

    /// The nodes whose alternative answered while the current next hop did not.
    pub fn expire(&mut self, now: MonoMs) -> Vec<u32> {
        let suspects = self
            .comparisons
            .iter()
            .filter(|held| now >= held.ends && held.answered == [false, true])
            .map(|held| held.node)
            .collect();
        self.comparisons.retain(|held| now < held.ends);
        suspects
    }
}
