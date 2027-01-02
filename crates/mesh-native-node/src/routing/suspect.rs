//! Limits on route poisoning (§10.8 mitigation 3): a next hop that loses the
//! traffic of one destination is left out for that destination only.

use std::collections::VecDeque;

use mesh_native_core::MonoMs;

use super::table::Dest;
use super::{admit, elapsed, RouteEnv, RouteSigner, Router, OA_PERIOD_MS};

/// Between two judgements of one pair.
const PAIR_GAP_MS: u64 = 30_000;
/// Judgements per minute over all pairs.
const PER_MINUTE: usize = 4;
/// Originators through one neighbor that make the neighbor itself suspect.
const ESCALATE_AT: usize = 4;
const ESCALATE_WINDOW_MS: u64 = 600_000;
const ESCALATION_MS: u64 = 60_000;

#[derive(Default)]
pub(super) struct Suspicion {
    judged: VecDeque<MonoMs>,
}

impl<S: RouteSigner> Router<S> {
    /// Another next hop towards `node`, to send a comparison probe through.
    pub fn alternative(&self, now: MonoMs, node: u32) -> Option<u32> {
        let entry = self.routes.get(&Dest::Node(node))?;
        let current = entry.route()?.next_hop;
        entry
            .candidates
            .iter()
            .filter(|&(&via, held)| {
                via != current && held.metric != 0xffff && !entry.demotes(now, via)
            })
            .filter_map(|(&via, held)| {
                let cost = self.neighbors.get(&via)?.cost(now)?;
                Some((held.metric.saturating_add(cost), via))
            })
            .min()
            .map(|(_, via)| via)
    }

    /// The host saw traffic to `node` go unanswered past the keepalive timeout,
    /// and a probe through [`Self::alternative`] came back while one through
    /// the current next hop did not. True if the pair was demoted: only while
    /// `node` still announces newer seqnos, and within the rate limits.
    pub fn suspect(&mut self, env: &RouteEnv<'_>, node: u32) -> bool {
        let now = env.now;
        let Some(via) = self.route(node).map(|route| route.next_hop) else {
            return false;
        };
        if !self.may_judge(now, node, via) {
            return false;
        }
        let mut demoted = Vec::new();
        for (&dest, entry) in &mut self.routes {
            let through = entry.route().is_some_and(|route| route.next_hop == via);
            if dest.origin() == node && through {
                entry.demote(now, via);
                demoted.push(dest);
            }
        }
        for dest in demoted {
            self.recompute(env, dest);
        }
        self.escalate(env, node, via);
        self.sync_next_hops();
        true
    }

    fn may_judge(&mut self, now: MonoMs, node: u32, via: u32) -> bool {
        let Some(entry) = self.routes.get(&Dest::Node(node)) else {
            return false;
        };
        let announcing = entry
            .advanced
            .is_some_and(|at| now.0.saturating_sub(at.0) <= 2 * OA_PERIOD_MS);
        if !announcing
            || self.alternative(now, node).is_none()
            || !elapsed(entry.judged(via), now, PAIR_GAP_MS)
        {
            return false;
        }
        let demoted = self
            .routes
            .values()
            .filter(|entry| entry.is_demoted(now))
            .count();
        demoted < (self.routes.len() / 16).max(1)
            && admit(&mut self.suspicion.judged, now, 60_000, PER_MINUTE)
    }

    /// Four originators in ten minutes: the whole neighbor costs more for one
    /// minute, and nothing else changes.
    fn escalate(&mut self, env: &RouteEnv<'_>, node: u32, via: u32) {
        let now = env.now;
        let Some(neighbor) = self.neighbors.get_mut(&via) else {
            return;
        };
        neighbor.suspects.insert(node, now);
        neighbor
            .suspects
            .retain(|_, at| now.0.saturating_sub(at.0) < ESCALATE_WINDOW_MS);
        if neighbor.suspects.len() < ESCALATE_AT
            || !elapsed(neighbor.escalated, now, ESCALATE_WINDOW_MS)
        {
            return;
        }
        neighbor.escalated = Some(now);
        neighbor.penalty_until = MonoMs(now.0.saturating_add(ESCALATION_MS));
        self.recompute_all(env);
    }

    /// End-to-end data from `node` arrived over the selected route: its next
    /// hop starts again with the shortest demotion.
    pub fn delivered(&mut self, now: MonoMs, node: u32) {
        for (dest, entry) in &mut self.routes {
            if let Some(route) = entry.route().filter(|_| dest.origin() == node) {
                entry.redeem(now, route.next_hop);
            }
        }
    }
}
