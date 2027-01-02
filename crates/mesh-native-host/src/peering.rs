//! The link sessions a node keeps without waiting for traffic: with the border
//! nodes and relays it can dial (§§8.8 and 10.1 point 4). Without them two
//! members that cannot reach each other directly never learn a route, since
//! routing runs over link sessions only (§10.3). The link probes of §10.2 then
//! keep each session in use.
//!
//! Bounded: at most a handful of members are chosen, each is dialled again
//! only after a delay that doubles up to [`MAX_DELAY_MS`], and the manager's
//! attempt window and handshake permits apply on top (§§3.7 and 3.10).

use std::collections::BTreeMap;

use mesh_native_core::MonoMs;
use mesh_native_graph::Role;
use mesh_native_node::{Env, PeerDirectory};

use crate::{Host, Store};

/// The `border` and `relay` bits of a certificate role (§2.3).
const BORDER_ROLE: u8 = 0x04;
const RELAY_ROLE: u8 = 0x08;
/// An access node's sessions: two border nodes and one more (§8.8).
const ACCESS_PEERS: usize = 3;
/// How often the chosen members are looked at.
const PASS_MS: u64 = 5_000;
/// The first delay between two attempts, longer than the 90 s window and the
/// 30 s cooldown of §3.10.
const FIRST_DELAY_MS: u64 = 125_000;
const MAX_DELAY_MS: u64 = 960_000;
/// A link up for this long is dialled again at once when it is lost. One lost
/// sooner keeps its delay: a member that accepts a session and closes it, as
/// one out of resources does (§5.4), is not asked on every pass.
const STABLE_MS: u64 = 60_000;

/// One chosen member that had or wants a link.
#[derive(Clone, Copy, Default)]
struct Dial {
    next: MonoMs,
    /// Attempts since the link was last stable.
    tries: u32,
    /// When the link was first seen up, while it is.
    up: Option<MonoMs>,
}

impl Dial {
    /// Whether to dial now. `spread` (0 to 255) keeps members that lost a relay
    /// together from returning together.
    fn due(&mut self, now: MonoMs, linked: bool, spread: u8) -> bool {
        if linked {
            let up = *self.up.get_or_insert(now);
            if now.0.saturating_sub(up.0) >= STABLE_MS {
                (self.next, self.tries) = (now, 0);
            }
            return false;
        }
        self.up = None;
        if now < self.next {
            return false;
        }
        let delay = (FIRST_DELAY_MS << self.tries.min(3)).min(MAX_DELAY_MS);
        let jitter = delay / 5 * u64::from(spread) / 255;
        self.next = MonoMs(now.0.saturating_add(delay + jitter));
        self.tries = self.tries.saturating_add(1);
        true
    }
}

pub(crate) struct Peering {
    /// The most members to keep a session with.
    limit: usize,
    next: MonoMs,
    dials: BTreeMap<u32, Dial>,
}

impl Peering {
    pub(crate) fn new(role: Role, route_neighbors: usize) -> Self {
        Self {
            limit: if role == Role::Access {
                ACCESS_PEERS.min(route_neighbors)
            } else {
                route_neighbors
            },
            next: MonoMs::default(),
            dials: BTreeMap::new(),
        }
    }

    pub(crate) fn next_deadline(&self) -> MonoMs {
        self.next
    }

    /// The network changed: what failed may work now.
    pub(crate) fn reset(&mut self) {
        self.next = MonoMs::default();
        self.dials.clear();
    }
}

/// The members to keep a session with, from `(node, role bits)` of those that
/// can be dialled: border nodes first, then relays. Every node orders equals
/// its own way, which shares the load between them.
fn choose(own: u32, limit: usize, members: impl Iterator<Item = (u32, u8)>) -> Vec<u32> {
    let mut ranked: Vec<(bool, u32, u32)> = members
        .filter(|&(node, role)| node != own && role & (BORDER_ROLE | RELAY_ROLE) != 0)
        .map(|(node, role)| {
            let order = (node ^ own).wrapping_mul(0x9e37_79b1);
            (role & BORDER_ROLE == 0, order, node)
        })
        .collect();
    ranked.sort_unstable();
    ranked
        .into_iter()
        .take(limit)
        .map(|(.., node)| node)
        .collect()
}

impl<S: Store> Host<'_, S> {
    /// Dials the chosen members that have no link session, when they are due.
    pub(crate) fn keep_links(&mut self, env: &mut Env<'_>) {
        if env.now < self.peering.next {
            return;
        }
        self.peering.next = MonoMs(env.now.0.saturating_add(PASS_MS));
        let directory = self.manager.directory();
        let dialable = directory.snapshot().active_members().filter_map(|record| {
            let node = record.node_id;
            let endpoint = directory.peer(node).and_then(|peer| peer.endpoint);
            endpoint.or_else(|| directory.tcp_endpoint(node))?;
            Some((node, record.native.as_ref()?.role.bits()))
        });
        let chosen = choose(self.manager.node_id(), self.peering.limit, dialable);
        self.peering.dials.retain(|node, _| chosen.contains(node));
        for node in chosen {
            let linked = self.manager.link_carrier(env.now, node).is_some();
            let mut spread = [0];
            (env.entropy)(&mut spread);
            let dial = self.peering.dials.entry(node).or_default();
            if dial.due(env.now, linked, spread[0]) {
                // A member that is gone is refused, and tried again later.
                let _ = self.manager.connect(env, node);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn border_nodes_and_relays_are_chosen_within_the_limit() {
        let members = [(1, 0x02), (2, 0x08), (3, 0x01), (4, 0x06), (5, 0x0a)];
        let chosen = choose(9, 16, members.into_iter());
        assert_eq!(chosen[0], 4);
        let mut rest = chosen[1..].to_vec();
        rest.sort_unstable();
        assert_eq!(rest, [2, 5]);
        assert_eq!(choose(9, 1, members.into_iter()), [4]);
        // Never itself.
        assert!(choose(4, 16, [(4, 0x06)].into_iter()).is_empty());
    }

    #[test]
    fn a_member_that_does_not_answer_is_dialled_ever_more_rarely() {
        let mut dial = Dial::default();
        let mut now = 0;
        let mut waits = Vec::new();
        for _ in 0..6 {
            assert!(dial.due(MonoMs(now), false, 128));
            let next = dial.next.0;
            assert!(!dial.due(MonoMs(next - 1), false, 128));
            waits.push(next - now);
            now = next;
        }
        assert!(waits[0] > 120_000);
        assert!(waits[1] > waits[0] && waits[2] > waits[1]);
        assert_eq!(waits[4], waits[5]);
        assert!(waits[5] <= MAX_DELAY_MS * 12 / 10);
        // A link that was stable is dialled at once when it is lost.
        assert!(!dial.due(MonoMs(now), true, 0));
        now += STABLE_MS;
        assert!(!dial.due(MonoMs(now), true, 0));
        assert!(dial.due(MonoMs(now), false, 0));
        // One that is closed right after it came up keeps its delay.
        assert!(!dial.due(MonoMs(now + PASS_MS), true, 0));
        assert!(!dial.due(MonoMs(now + 2 * PASS_MS), false, 0));
        assert!(dial.due(MonoMs(now + FIRST_DELAY_MS), false, 0));
    }

    #[test]
    fn an_access_node_keeps_few_sessions() {
        assert_eq!(Peering::new(Role::Access, 16).limit, ACCESS_PEERS);
        assert_eq!(Peering::new(Role::Full, 16).limit, 16);
    }
}
