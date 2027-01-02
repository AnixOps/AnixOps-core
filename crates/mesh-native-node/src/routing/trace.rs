//! Path tracing (§10.9). The result is for display and nothing else.

use std::collections::{BTreeMap, VecDeque};

use mesh_native_core::MonoMs;

use super::wire::{Message, Trace, MAX_TRACED};
use super::{admit, elapsed, RouteDrop, RouteEnv, RouteOutput, RouteSigner, Router};

const TTL: u8 = 32;
/// Requests and responses per minute, per source link and for the whole node.
const PER_MINUTE: usize = 20;
const TARGET_GAP_MS: u64 = 10_000;
const ANSWER_MS: u64 = 60_000;

#[derive(Default)]
pub(super) struct Traces {
    next_id: u32,
    /// Own requests that may still be answered, by trace id.
    pending: BTreeMap<u32, MonoMs>,
    budget: VecDeque<MonoMs>,
}

impl<S: RouteSigner> Router<S> {
    /// Asks for the path to `target`. The answer arrives as
    /// [`RouteOutput::Trace`] with the returned id. `None` without a route or
    /// over the budget.
    pub fn trace(&mut self, env: &RouteEnv<'_>, target: u32) -> Option<u32> {
        let hop = self.next_hop(target)?;
        if !self.trace_budget(env.now) {
            return None;
        }
        let now = env.now;
        self.traces
            .pending
            .retain(|_, at| now.0.saturating_sub(at.0) < ANSWER_MS);
        self.traces.next_id = self.traces.next_id.wrapping_add(1);
        let trace_id = self.traces.next_id;
        self.traces.pending.insert(trace_id, now);
        let request = Trace {
            trace_id,
            origin: self.node_id,
            target,
            ttl: TTL,
            nodes: Vec::new(),
        };
        self.send(hop, &Message::TraceReq(request));
        Some(trace_id)
    }

    fn trace_budget(&mut self, now: MonoMs) -> bool {
        admit(&mut self.traces.budget, now, 60_000, PER_MINUTE)
    }

    /// The budget of the link a trace message came from, and the node's.
    fn admit_from(&mut self, now: MonoMs, from: u32) -> bool {
        let Some(neighbor) = self.neighbors.get_mut(&from) else {
            return false;
        };
        admit(&mut neighbor.traces, now, 60_000, PER_MINUTE) && self.trace_budget(now)
    }

    pub(super) fn on_trace_request(&mut self, env: &RouteEnv<'_>, from: u32, mut trace: Trace) {
        let Some(neighbor) = self.neighbors.get_mut(&from) else {
            return;
        };
        let last = neighbor.traced.get(&trace.target).copied();
        if !elapsed(last, env.now, TARGET_GAP_MS) {
            return self.count(RouteDrop::RateLimited);
        }
        neighbor
            .traced
            .retain(|_, at| env.now.0.saturating_sub(at.0) < TARGET_GAP_MS);
        if !self.admit_from(env.now, from) {
            return self.count(RouteDrop::RateLimited);
        }
        if let Some(neighbor) = self.neighbors.get_mut(&from) {
            neighbor.traced.insert(trace.target, env.now);
        }
        if trace.target == self.node_id {
            let response = Message::TraceResp {
                trace_id: trace.trace_id,
                origin: trace.origin,
                nodes: trace.nodes,
            };
            if let Some(hop) = self.next_hop(trace.origin) {
                self.send(hop, &response);
            }
            return;
        }
        if trace.origin == self.node_id || trace.ttl <= 1 {
            return;
        }
        trace.ttl -= 1;
        if trace.nodes.len() < MAX_TRACED {
            trace.nodes.push(self.node_id);
        }
        if let Some(hop) = self.next_hop(trace.target).filter(|&hop| hop != from) {
            self.send(hop, &Message::TraceReq(trace));
        }
    }

    pub(super) fn on_trace_response(
        &mut self,
        env: &RouteEnv<'_>,
        from: u32,
        (trace_id, origin, nodes): (u32, u32, Vec<u32>),
    ) {
        if !self.admit_from(env.now, from) {
            return self.count(RouteDrop::RateLimited);
        }
        if origin == self.node_id {
            if self.traces.pending.remove(&trace_id).is_some() {
                let truncated = nodes.len() >= MAX_TRACED;
                self.outputs.push_back(RouteOutput::Trace {
                    trace_id,
                    path: nodes,
                    truncated,
                });
            }
            return;
        }
        let response = Message::TraceResp {
            trace_id,
            origin,
            nodes,
        };
        if let Some(hop) = self.next_hop(origin).filter(|&hop| hop != from) {
            self.send(hop, &response);
        }
    }
}
