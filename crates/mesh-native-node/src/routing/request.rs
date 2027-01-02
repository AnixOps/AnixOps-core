//! RouteRequest and SeqnoRequest (§10.3 point 9).

use std::collections::BTreeSet;

use super::table::{seqno_newer, Dest};
use super::wire::Message;
use super::{
    admit, elapsed, startup_seqno, RouteDrop, RouteEnv, RouteSigner, Router, ANNOUNCEMENT_LIFE_MS,
};

/// `hop_count` of a new request.
const HOPS: u8 = 64;
/// How far a request may ask a seqno to move at once.
const MAX_STEP: u16 = 8;
/// How far the own seqno may run ahead of the time base.
const MAX_ADVANCE: i16 = 16;
const RAISE_GAP_MS: u64 = 30_000;

impl<S: RouteSigner> Router<S> {
    pub(super) fn on_route_request(
        &mut self,
        env: &RouteEnv<'_>,
        from: u32,
        announcements: bool,
        nodes: &[u32],
    ) {
        let Some(neighbor) = self.neighbors.get_mut(&from) else {
            return;
        };
        if !announcements || nodes.is_empty() {
            neighbor.subscriber = true;
            // Everything, or a new subscription, at most once a second.
            neighbor.wants = (!nodes.is_empty()).then(|| nodes.iter().copied().collect());
            if !elapsed(neighbor.resent, env.now, 1_000) {
                return;
            }
            neighbor.resent = Some(env.now);
            neighbor.next_full = env.now;
            for sent in neighbor.out.values_mut() {
                sent.announced = false;
            }
        } else {
            let nodes: BTreeSet<u32> = nodes.iter().copied().collect();
            for (&dest, sent) in &mut neighbor.out {
                if nodes.contains(&dest.origin()) {
                    sent.announced = false;
                    neighbor.dirty.insert(dest);
                }
            }
        }
        self.send_updates(env);
    }

    /// Asks `via` for a newer seqno of `node` to end starvation (§10.4 rule 5).
    pub(super) fn request_seqno(&mut self, node: u32, via: u32, seqno: u16) {
        let request = Message::SeqnoRequest {
            node,
            seqno,
            hop_count: HOPS,
        };
        self.send(via, &request);
    }

    pub(super) fn on_seqno_request(
        &mut self,
        env: &RouteEnv<'_>,
        from: u32,
        (node, seqno, hop_count): (u32, u16, u8),
    ) {
        let Some(neighbor) = self.neighbors.get_mut(&from) else {
            return;
        };
        if !neighbor.listens() {
            return self.count(RouteDrop::Unauthorized);
        }
        if !admit(&mut neighbor.seqno_requests, env.now, 1_000, 2) {
            return self.count(RouteDrop::RateLimited);
        }
        let window_ms = u64::from(neighbor.interval_s) * 3_500;
        let wanted = neighbor
            .demand
            .get(&node)
            .is_some_and(|at| env.now.0.saturating_sub(at.0) <= window_ms);
        if node == self.node_id {
            self.on_own_seqno_request(env, from, seqno);
        } else if wanted {
            self.forward_seqno_request(env, from, (node, seqno, hop_count));
        } else {
            self.count(RouteDrop::Unauthorized);
        }
    }

    /// Sends the announcement again, or for this node a newer one.
    fn on_own_seqno_request(&mut self, env: &RouteEnv<'_>, from: u32, seqno: u16) {
        let current = self.own.seqno;
        if !seqno_newer(seqno, current) {
            return self.resend(env, from, self.node_id);
        }
        // Signed distance from the time base.
        let advance = seqno.wrapping_sub(startup_seqno(env.unix)) as i16;
        if seqno.wrapping_sub(current) > MAX_STEP
            || advance > MAX_ADVANCE
            || !elapsed(self.own.raised, env.now, RAISE_GAP_MS)
        {
            return self.count(RouteDrop::RateLimited);
        }
        self.own.seqno = seqno;
        self.own.raised = Some(env.now);
        self.sign_own(env);
        self.send_updates(env);
    }

    fn forward_seqno_request(
        &mut self,
        env: &RouteEnv<'_>,
        from: u32,
        (node, seqno, hop_count): (u32, u16, u8),
    ) {
        let dest = Dest::Node(node);
        let Some(route) = self.route(node) else {
            return;
        };
        let known = self.routes.get(&dest).and_then(|entry| {
            let held = entry.announced.front()?;
            (env.now.0.saturating_sub(held.first_seen.0) < ANNOUNCEMENT_LIFE_MS)
                .then_some(held.announcement.seqno)
        });
        let Some(known) = known else {
            return;
        };
        if !seqno_newer(seqno, known) {
            return self.resend(env, from, node);
        }
        if seqno.wrapping_sub(known) > MAX_STEP {
            return self.count(RouteDrop::RateLimited);
        }
        if hop_count <= 1 || route.next_hop == from {
            return;
        }
        let Some(next) = self.neighbors.get_mut(&route.next_hop) else {
            return;
        };
        if !elapsed(next.forwarded.get(&node).copied(), env.now, 5_000) {
            return self.count(RouteDrop::RateLimited);
        }
        next.forwarded.insert(node, env.now);
        let request = Message::SeqnoRequest {
            node,
            seqno,
            hop_count: hop_count - 1,
        };
        self.send(route.next_hop, &request);
    }

    fn resend(&mut self, env: &RouteEnv<'_>, to: u32, node: u32) {
        let dest = Dest::Node(node);
        let Some(neighbor) = self.neighbors.get_mut(&to) else {
            return;
        };
        if let Some(sent) = neighbor.out.get_mut(&dest) {
            sent.announced = false;
        }
        neighbor.dirty.insert(dest);
        self.send_updates(env);
    }
}
