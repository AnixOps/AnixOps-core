//! Taking a neighbor's update: announcement checks, the rules for compact
//! items and the authorization of summaries (§10.3 points 1 to 5 and 10).

use std::net::IpAddr;

use mesh_native_core::MonoMs;
use mesh_native_graph::{Prefix, Role};

use super::announce::{advertise_digest, Announcement, Subject};
use super::directory::{RouteMember, RoutingDirectory};
use super::neighbor::PREFERRED_ROLES;
use super::table::{Announced, Candidate, Dest};
use super::wire::{Item, Message, Update, MAX_REQUESTED};
use super::{admit, elapsed, Freshness, RouteDrop, RouteEnv, RouteOutput, RouteSigner, Router};

const BORDER_ROLE: u8 = 0x04;
/// An announcement signed further from now than this is refused.
pub(super) const TS_WINDOW_SECS: u64 = 3_600;
/// Invalid announcements in ten seconds that pause a session.
const MAX_INVALID: usize = 16;
const PAUSE_MS: u64 = 60_000;
/// Summaries one transit node may announce.
const MAX_TRANSIT_SUMMARIES: usize = 256;
/// And one border node: four subnets of each of 31 other regions, rounded up.
const MAX_BORDER_SUMMARIES: usize = 128;
/// Between two verified announcements of one destination.
const VERIFY_GAP_MS: u64 = 1_000;

/// Rule 5 of §10.3: who may announce which summary.
pub(super) fn summary_allowed(
    directory: &dyn RoutingDirectory,
    member: &RouteMember,
    prefix: &Prefix,
) -> bool {
    if member.role.bits() & BORDER_ROLE != 0 && directory.in_other_region_subnet(prefix) {
        return true;
    }
    member.transit
        && host_address(prefix).is_some_and(|address| directory.compatibility_address(address))
}

/// The member's signing key the announcement verifies under.
fn signer_of(
    env: &RouteEnv<'_>,
    member: &RouteMember,
    announcement: &Announcement,
) -> Option<[u8; 32]> {
    let network = env.directory.routing_network();
    [Some(member.sign_pub), member.prev_sign_pub]
        .into_iter()
        .flatten()
        .find(|key| announcement.verify(&network, key))
}

/// The address of a /32 or /128 prefix.
fn host_address(prefix: &Prefix) -> Option<IpAddr> {
    let address = prefix.address();
    match (prefix.family(), prefix.prefix_len()) {
        (4, 32) => {
            let mut octets = [0; 4];
            octets.copy_from_slice(&address[..4]);
            Some(IpAddr::from(octets))
        }
        (6, 128) => Some(IpAddr::from(*address)),
        _ => None,
    }
}

/// A compact item.
struct Compact {
    dest: Dest,
    seqno: u16,
    metric: u16,
    hops: u8,
}

impl<S: RouteSigner> Router<S> {
    pub(super) fn on_update(&mut self, env: &RouteEnv<'_>, from: u32, update: Update) {
        let Some(neighbor) = self.neighbors.get_mut(&from) else {
            return;
        };
        neighbor.interval_s = update.interval_s.clamp(16, 120);
        if update.full {
            neighbor.heard = Some(env.now);
        }
        if update.full && neighbor.sequence.is_none() {
            neighbor.sequence = Some(env.now);
        }
        let mut touched = Vec::new();
        for item in update.items {
            let compact = match item {
                Item::Announce(announcement) => {
                    self.on_announcement(env, from, announcement);
                    continue;
                }
                Item::Node {
                    seqno,
                    metric,
                    hops,
                    node,
                } => Compact {
                    dest: Dest::Node(node),
                    seqno,
                    metric,
                    hops,
                },
                Item::Summary {
                    seqno,
                    metric,
                    hops,
                    origin,
                    prefix,
                } => Compact {
                    dest: Dest::Summary(origin, prefix),
                    seqno,
                    metric,
                    hops,
                },
            };
            let dest = compact.dest;
            if self.on_compact(env, from, compact) {
                touched.push(dest);
            } else {
                self.note_missing(from, dest.origin());
            }
        }
        if update.last {
            self.end_sequence(from, &mut touched);
        }
        for dest in touched {
            self.recompute(env, dest);
        }
        self.request_announcements(env.now, from);
        self.send_updates(env);
    }

    /// Entries that two complete sequences in a row left out are gone.
    fn end_sequence(&mut self, from: u32, touched: &mut Vec<Dest>) {
        let Some(neighbor) = self.neighbors.get_mut(&from) else {
            return;
        };
        let Some(started) = neighbor.sequence.take() else {
            return;
        };
        let Some(previous) = neighbor.previous_sequence.replace(started) else {
            return;
        };
        for (&dest, entry) in &mut self.routes {
            let stale = entry
                .candidates
                .get(&from)
                .is_some_and(|held| held.updated < previous);
            if stale {
                entry.forget(from);
                touched.push(dest);
            }
        }
    }

    /// Members only, so the set is bounded by the graph.
    fn note_missing(&mut self, from: u32, origin: u32) {
        if let Some(neighbor) = self.neighbors.get_mut(&from) {
            neighbor.missing.insert(origin);
        }
    }

    pub(super) fn request_missing(&mut self, now: MonoMs) {
        let nodes: Vec<u32> = self.neighbors.keys().copied().collect();
        for node in nodes {
            self.request_announcements(now, node);
        }
    }

    /// One request a second. What it does not bring is noted again by the next
    /// update.
    fn request_announcements(&mut self, now: MonoMs, from: u32) {
        let Some(neighbor) = self.neighbors.get_mut(&from) else {
            return;
        };
        if neighbor.missing.is_empty() || !elapsed(neighbor.requested, now, 1_000) {
            return;
        }
        neighbor.requested = Some(now);
        let nodes: Vec<u32> = std::iter::from_fn(|| neighbor.missing.pop_first())
            .take(MAX_REQUESTED)
            .collect();
        let request = Message::Request {
            summaries: true,
            announcements: true,
            nodes,
        };
        self.send(from, &request);
    }

    /// An access node keeps only what it subscribed to and the border nodes
    /// (§10.3 point 11).
    fn keeps(&self, origin: u32, member: &RouteMember) -> bool {
        self.role != Role::Access
            || member.role.bits() & BORDER_ROLE != 0
            || self
                .subscriptions
                .as_ref()
                .is_none_or(|nodes| nodes.contains(&origin))
    }

    fn invalid(&mut self, now: MonoMs, from: u32, reason: RouteDrop) {
        self.count(reason);
        let Some(neighbor) = self.neighbors.get_mut(&from) else {
            return;
        };
        if !admit(&mut neighbor.invalid, now, 10_000, MAX_INVALID - 1) {
            neighbor.paused_until = MonoMs(now.0.saturating_add(PAUSE_MS));
            neighbor.invalid.clear();
        }
    }

    fn on_announcement(&mut self, env: &RouteEnv<'_>, from: u32, announcement: Announcement) {
        let origin = announcement.origin;
        if origin == self.node_id {
            return;
        }
        let Some(member) = env.directory.member(origin) else {
            // It costs no verification, and a neighbor whose graph is newer
            // sends many of them in good faith: no reason to pause it.
            return self.count(RouteDrop::Unauthorized);
        };
        let dest = match announcement.subject {
            Subject::Node { .. } => Dest::Node(origin),
            Subject::Summary(prefix) => {
                if !summary_allowed(env.directory, &member, &prefix)
                    || self.too_many_summaries(Dest::Summary(origin, prefix), &member)
                {
                    return self.invalid(env.now, from, RouteDrop::Unauthorized);
                }
                Dest::Summary(origin, prefix)
            }
        };
        if env.unix.abs_diff(u64::from(announcement.ts)) > TS_WINDOW_SECS {
            return self.invalid(env.now, from, RouteDrop::Stale);
        }
        if !self.keeps(origin, &member) || self.holds(dest, &announcement) {
            return;
        }
        let seen = self.freshness.get(&origin).copied();
        let superseded = seen.is_some_and(|seen| {
            announcement.ts < seen.ts
                || (announcement.ts == seen.ts && announcement.seqno != seen.seqno)
        });
        if superseded {
            return self.count(RouteDrop::Stale);
        }
        if !self.may_verify(env.now, from, dest) {
            return self.count(RouteDrop::RateLimited);
        }
        let Some(key) = signer_of(env, &member, &announcement) else {
            return self.invalid(env.now, from, RouteDrop::BadSignature);
        };
        let first_seen = seen
            .filter(|seen| seen.seqno == announcement.seqno)
            .map_or(env.now, |seen| seen.first_seen);
        let fresh = Freshness {
            ts: announcement.ts,
            seqno: announcement.seqno,
            first_seen,
        };
        self.freshness.insert(origin, fresh);
        if let Subject::Node { adv_digest } = announcement.subject {
            if adv_digest != advertise_digest(&member.advertise) {
                self.outputs
                    .push_back(RouteOutput::Refresh { node: origin });
            }
        }
        let held = Announced {
            announcement,
            first_seen,
            key,
        };
        let entry = self.entry(dest, env.now);
        entry.preferred = member.role.bits() & PREFERRED_ROLES != 0;
        entry.verified = Some(env.now);
        entry.announce(env.now, held);
    }

    /// The very announcement already held needs no second verification.
    fn holds(&self, dest: Dest, announcement: &Announcement) -> bool {
        self.routes.get(&dest).is_some_and(|entry| {
            entry
                .announced
                .iter()
                .any(|held| held.announcement == *announcement)
        })
    }

    fn too_many_summaries(&self, dest: Dest, member: &RouteMember) -> bool {
        let mut max = 0;
        if member.transit {
            max += MAX_TRANSIT_SUMMARIES;
        }
        if member.role.bits() & BORDER_ROLE != 0 {
            max += MAX_BORDER_SUMMARIES;
        }
        !self.routes.contains_key(&dest)
            && self
                .routes
                .keys()
                .filter(|held| matches!(held, Dest::Summary(origin, _) if *origin == dest.origin()))
                .count()
                >= max
    }

    /// A quarter of the budget stays with destinations that have a route, one
    /// neighbor gets at most half of it, and one destination a single
    /// verification a second: an originator can sign any number of valid
    /// announcements.
    fn may_verify(&mut self, now: MonoMs, from: u32, dest: Dest) -> bool {
        let budget = self.config.verify_per_sec;
        let entry = self.routes.get(&dest);
        let routed = entry.is_some_and(|entry| entry.route().is_some());
        let recent = entry.and_then(|entry| entry.verified);
        if !elapsed(recent, now, VERIFY_GAP_MS) {
            return false;
        }
        let max = if routed { budget } else { budget - budget / 4 };
        let share = (budget / 2).max(1);
        let Some(neighbor) = self.neighbors.get_mut(&from) else {
            return false;
        };
        admit(&mut neighbor.verified, now, 1_000, share)
            && admit(&mut self.verified, now, 1_000, max)
    }

    /// Whether the sender may stand between this node and others.
    fn may_transit(&self, env: &RouteEnv<'_>, from: u32) -> bool {
        let declined = self
            .neighbors
            .get(&from)
            .is_some_and(|neighbor| neighbor.probes.transit == Some(false));
        !declined
            && env
                .directory
                .member(from)
                .is_some_and(|member| member.role != Role::Access)
    }

    /// False if the item refers to an announcement this node lacks.
    fn on_compact(&mut self, env: &RouteEnv<'_>, from: u32, item: Compact) -> bool {
        let origin = item.dest.origin();
        if origin == self.node_id {
            return true;
        }
        let Some(neighbor) = self.neighbors.get(&from) else {
            return true;
        };
        let lifetime_ms = u64::from(neighbor.interval_s) * 3_500;
        if item.metric == 0xffff {
            if let Some(entry) = self.routes.get_mut(&item.dest) {
                entry.forget(from);
            }
            return true;
        }
        if origin != from && !self.may_transit(env, from) {
            self.count(RouteDrop::Unauthorized);
            return true;
        }
        if u32::from(item.metric) < 3 * u32::from(item.hops) {
            self.count(RouteDrop::Metric);
            return true;
        }
        let Some(member) = env.directory.member(origin) else {
            self.count(RouteDrop::Unauthorized);
            return true;
        };
        if !self.keeps(origin, &member) {
            return true;
        }
        // Members only: the map must not grow with made-up node IDs.
        if let Some(neighbor) = self.neighbors.get_mut(&from) {
            neighbor.demand.insert(origin, env.now);
        }
        let Some(entry) = self.routes.get_mut(&item.dest) else {
            if let Dest::Summary(_, prefix) = item.dest {
                if !summary_allowed(env.directory, &member, &prefix) {
                    self.count(RouteDrop::Unauthorized);
                    return true;
                }
            }
            return false;
        };
        if entry.announcement(env.now, item.seqno).is_none() {
            return false;
        }
        let candidate = Candidate {
            seqno: item.seqno,
            metric: item.metric,
            hops: item.hops,
            updated: env.now,
            lifetime_ms,
        };
        entry.offer(env.now, from, candidate);
        true
    }
}
