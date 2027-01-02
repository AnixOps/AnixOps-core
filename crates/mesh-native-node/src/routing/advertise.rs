//! What this node originates (§10.3 point 7) and the updates it sends (§10.3
//! points 2, 6 and 11).

use std::collections::{BTreeMap, BTreeSet};

use mesh_native_core::MonoMs;
use mesh_native_graph::{Prefix, Role};

use super::announce::{advertise_digest, Announcement, Subject};
use super::ingest::TS_WINDOW_SECS;
use super::neighbor::Sent;
use super::table::{seqno_newer, Dest};
use super::wire::{Item, Message, Update, MAX_ITEMS, MAX_UPDATE, UPDATE_HEADER};
use super::{admit, startup_seqno, RouteEnv, RouteSigner, Router, OA_PERIOD_MS};

const BORDER_ROLE: u8 = 0x04;
/// Between two triggered updates of one destination.
const TRIGGER_GAP_MS: u64 = 1_000;
/// Triggered update messages a link gets per second.
const TRIGGER_RATE: usize = 20;
/// The fewest destinations one message holds: 91 + 10 or 93 + 28 bytes each.
const PER_MESSAGE: usize = 9;

/// This node's own announcements.
#[derive(Default)]
pub(super) struct Origination {
    pub seqno: u16,
    /// `None` until the first period begins.
    next_period: Option<MonoMs>,
    /// The issue time of this period, shared by everything it signs.
    ts: u32,
    pub node: Option<Announcement>,
    summaries: BTreeMap<Prefix, u16>,
    signed: BTreeMap<Prefix, Announcement>,
    /// When a request last raised the seqno.
    pub raised: Option<MonoMs>,
}

impl Origination {
    /// Installs the new set and returns the prefixes that changed.
    pub fn replace_summaries(&mut self, summaries: BTreeMap<Prefix, u16>) -> Vec<Prefix> {
        let changed = self
            .summaries
            .keys()
            .chain(summaries.keys())
            .filter(|&prefix| self.summaries.get(prefix) != summaries.get(prefix))
            .copied()
            .collect::<BTreeSet<_>>();
        self.signed
            .retain(|prefix, _| summaries.contains_key(prefix));
        self.summaries = summaries;
        changed.into_iter().collect()
    }
}

impl<S: RouteSigner> Router<S> {
    /// Starts a new period when one is due, and signs what has no announcement.
    pub(super) fn originate(&mut self, env: &RouteEnv<'_>) {
        let due = self.own.next_period.is_none_or(|at| env.now >= at);
        if due {
            let base = startup_seqno(env.unix);
            let next = self.own.seqno.wrapping_add(1);
            self.own.seqno = if self.own.next_period.is_none() || seqno_newer(base, next) {
                base
            } else {
                next
            };
            self.own.next_period = Some(MonoMs(env.now.0.saturating_add(OA_PERIOD_MS)));
            self.sign_own(env);
        } else if self
            .own
            .summaries
            .keys()
            .any(|prefix| !self.own.signed.contains_key(prefix))
        {
            self.sign_summaries(env);
        }
    }

    pub(super) fn sign_own(&mut self, env: &RouteEnv<'_>) {
        // The wire field holds 32 bits. Receivers refuse another seqno with the
        // same or an older time (§10.3 point 3), so a second announcement within
        // a second, or after the clock was set back a little, counts on.
        let unix = env.unix as u32;
        let next = self.own.ts.saturating_add(1);
        let ahead = u64::from(next.saturating_sub(unix));
        self.own.ts = if ahead < TS_WINDOW_SECS {
            next.max(unix)
        } else {
            unix
        };
        let prefixes = env
            .directory
            .member(self.node_id)
            .map_or_else(Vec::new, |member| member.advertise);
        let subject = Subject::Node {
            adv_digest: advertise_digest(&prefixes),
        };
        self.own.node = Some(self.sign(env, subject));
        self.own.signed.clear();
        self.sign_summaries(env);
        self.mark_dirty(Dest::Node(self.node_id));
    }

    fn sign(&self, env: &RouteEnv<'_>, subject: Subject) -> Announcement {
        Announcement::sign(
            &env.directory.routing_network(),
            self.node_id,
            (self.own.seqno, self.own.ts),
            subject,
            &self.signer,
        )
    }

    fn sign_summaries(&mut self, env: &RouteEnv<'_>) {
        // Only a border node summarizes other regions (§10.3 point 5).
        if self.role == Role::Access {
            return;
        }
        let missing: Vec<Prefix> = self
            .own
            .summaries
            .keys()
            .filter(|&prefix| !self.own.signed.contains_key(prefix))
            .copied()
            .collect();
        for prefix in missing {
            let announcement = self.sign(env, Subject::Summary(prefix));
            self.own.signed.insert(prefix, announcement);
            self.mark_dirty(Dest::Summary(self.node_id, prefix));
        }
    }

    /// The compact item for `dest` towards `to`, with its announcement if the
    /// neighbor lacks it, and the seqno announced. An empty list with `None`
    /// means there is nothing to say.
    fn items_for(&self, env: &RouteEnv<'_>, to: u32, dest: Dest) -> (Vec<Item>, Option<u16>) {
        let Some(neighbor) = self.neighbors.get(&to) else {
            return (Vec::new(), None);
        };
        if dest.origin() == to || !self.wanted_by(env, &neighbor.wants, dest.origin()) {
            return (Vec::new(), None);
        }
        let sent = neighbor.out.get(&dest);
        let told = sent.and_then(|sent| sent.seqno);
        let announced = sent.is_some_and(|sent| sent.announced);
        let offer = if dest.origin() == self.node_id {
            self.own_offer(dest)
        } else {
            self.route_offer(env.now, to, dest)
        };
        let Some((announcement, metric, hops)) = offer else {
            // Withdraw what this neighbor was told.
            let gone = told.map(|seqno| compact(dest, seqno, 0xffff, 0));
            return (gone.into_iter().collect(), None);
        };
        let seqno = announcement.seqno;
        let mut items = Vec::with_capacity(2);
        if told != Some(seqno) || !announced {
            items.push(Item::Announce(announcement));
        }
        items.push(compact(dest, seqno, metric, hops));
        (items, Some(seqno))
    }

    fn own_offer(&self, dest: Dest) -> Option<(Announcement, u16, u8)> {
        let (announcement, metric) = match dest {
            Dest::Node(_) => (self.own.node.clone()?, u16::from(self.load_penalty)),
            Dest::Summary(_, prefix) => (
                self.own.signed.get(&prefix)?.clone(),
                *self.own.summaries.get(&prefix)?,
            ),
        };
        Some((announcement, metric, 0))
    }

    /// A route is not offered back to its own next hop: after a demotion
    /// (§10.8) resets a feasibility distance, that would loop.
    fn route_offer(&self, now: MonoMs, to: u32, dest: Dest) -> Option<(Announcement, u16, u8)> {
        if !self.forwards() {
            return None;
        }
        let entry = self.routes.get(&dest)?;
        let route = entry.route().filter(|route| route.next_hop != to)?;
        let held = entry.announcement(now, route.seqno)?;
        Some((held.announcement.clone(), route.metric, route.hops))
    }

    /// A subscriber gets what it named, this node and the border nodes.
    fn wanted_by(&self, env: &RouteEnv<'_>, wants: &Option<BTreeSet<u32>>, origin: u32) -> bool {
        wants.as_ref().is_none_or(|wants| {
            origin == self.node_id
                || wants.contains(&origin)
                || env
                    .directory
                    .member(origin)
                    .is_some_and(|member| member.role.bits() & BORDER_ROLE != 0)
        })
    }

    pub(super) fn send_updates(&mut self, env: &RouteEnv<'_>) {
        let listeners: Vec<(u32, bool)> = self
            .neighbors
            .iter()
            .filter(|(_, neighbor)| neighbor.listens())
            .map(|(&node, neighbor)| (node, env.now >= neighbor.next_full))
            .collect();
        for (node, full) in listeners {
            if full {
                self.send_full(env, node);
            } else {
                self.send_triggered(env, node);
            }
        }
    }

    fn send_full(&mut self, env: &RouteEnv<'_>, to: u32) {
        let own = self.node_id;
        let mut dests: BTreeSet<Dest> = self.routes.keys().copied().collect();
        dests.insert(Dest::Node(own));
        let summaries = self.own.signed.keys();
        dests.extend(summaries.map(|&prefix| Dest::Summary(own, prefix)));
        if let Some(neighbor) = self.neighbors.get(&to) {
            dests.extend(neighbor.out.keys().copied());
        }
        let count = dests.len();
        let interval_s = count.div_ceil(32).clamp(16, 120) as u16;
        if let Some(neighbor) = self.neighbors.get_mut(&to) {
            let next = env.now.0.saturating_add(u64::from(interval_s) * 1_000);
            neighbor.next_full = MonoMs(next);
            neighbor.send_interval_s = interval_s;
            neighbor.dirty.clear();
        }
        let groups = self.collect(env, to, dests);
        let mut messages = pack(groups);
        // An empty sequence still lets the neighbor reclaim old entries.
        if messages.is_empty() {
            messages.push(Vec::new());
        }
        let total = messages.len();
        for (at, items) in messages.into_iter().enumerate() {
            let update = Update {
                full: true,
                last: at + 1 == total,
                interval_s,
                items,
            };
            self.send(to, &Message::Update(update));
        }
    }

    fn send_triggered(&mut self, env: &RouteEnv<'_>, to: u32) {
        let Some(neighbor) = self.neighbors.get_mut(&to) else {
            return;
        };
        let now = env.now;
        neighbor
            .triggered
            .retain(|at| now.0.saturating_sub(at.0) < 1_000);
        let free = TRIGGER_RATE.saturating_sub(neighbor.triggered.len());
        let due: Vec<Dest> = neighbor
            .dirty
            .iter()
            .filter(|&dest| {
                neighbor
                    .out
                    .get(dest)
                    .is_none_or(|sent| now.0.saturating_sub(sent.at.0) >= TRIGGER_GAP_MS)
            })
            .take(free * PER_MESSAGE)
            .copied()
            .collect();
        if due.is_empty() {
            return;
        }
        let interval_s = neighbor.send_interval_s;
        let groups = self.collect(env, to, due.iter().copied());
        for items in pack(groups) {
            let Some(neighbor) = self.neighbors.get_mut(&to) else {
                return;
            };
            if !admit(&mut neighbor.triggered, now, 1_000, TRIGGER_RATE) {
                return;
            }
            let update = Update {
                full: false,
                last: false,
                interval_s,
                items,
            };
            self.send(to, &Message::Update(update));
        }
        if let Some(neighbor) = self.neighbors.get_mut(&to) {
            for dest in due {
                neighbor.dirty.remove(&dest);
            }
        }
    }

    /// The items of each destination, noting what the neighbor now knows.
    fn collect(
        &mut self,
        env: &RouteEnv<'_>,
        to: u32,
        dests: impl IntoIterator<Item = Dest>,
    ) -> Vec<Vec<Item>> {
        let mut groups = Vec::new();
        for dest in dests {
            let (items, seqno) = self.items_for(env, to, dest);
            let Some(neighbor) = self.neighbors.get_mut(&to) else {
                break;
            };
            if items.is_empty() {
                neighbor.out.remove(&dest);
                continue;
            }
            let at = env.now;
            let sent = Sent {
                seqno,
                announced: seqno.is_some(),
                at,
            };
            neighbor.out.insert(dest, sent);
            neighbor.demand.insert(dest.origin(), at);
            groups.push(items);
        }
        groups
    }
}

fn compact(dest: Dest, seqno: u16, metric: u16, hops: u8) -> Item {
    match dest {
        Dest::Node(node) => Item::Node {
            seqno,
            metric,
            hops,
            node,
        },
        Dest::Summary(origin, prefix) => Item::Summary {
            seqno,
            metric,
            hops,
            origin,
            prefix,
        },
    }
}

/// Fills messages of at most 1100 bytes and 100 items, keeping an
/// announcement with its item.
fn pack(groups: Vec<Vec<Item>>) -> Vec<Vec<Item>> {
    let mut messages = Vec::new();
    let mut items: Vec<Item> = Vec::new();
    let mut length = UPDATE_HEADER;
    for group in groups {
        let added: usize = group.iter().map(Item::encoded_len).sum();
        if !items.is_empty()
            && (length + added > MAX_UPDATE || items.len() + group.len() > MAX_ITEMS)
        {
            messages.push(std::mem::take(&mut items));
            length = UPDATE_HEADER;
        }
        length += added;
        items.extend(group);
    }
    if !items.is_empty() {
        messages.push(items);
    }
    messages
}
