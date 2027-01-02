//! The route table: candidates, the source table with its feasibility
//! condition, selection with hysteresis and damping, and demotion (§§10.4,
//! 10.6 and 10.8).

use std::collections::{BTreeMap, VecDeque};

use mesh_native_core::MonoMs;
use mesh_native_graph::Prefix;

use super::announce::Announcement;
use super::directory::RouteMember;
use super::{admit, elapsed, ANNOUNCEMENT_LIFE_MS};

/// A source table entry is reclaimed this long after its last update.
const SOURCE_LIFE_MS: u64 = 180_000;
/// A better route has to stay better this long.
const SWITCH_AFTER_MS: u64 = 20_000;
/// More changes than this in a minute freeze the choice for a minute.
const MAX_CHANGES: usize = 6;
const DAMPING_MS: u64 = 60_000;
/// Between two seqno requests for one destination.
const STARVED_EVERY_MS: u64 = 5_000;

/// What a route leads to.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Dest {
    Node(u32),
    /// A summary prefix of the named originator.
    Summary(u32, Prefix),
}

impl Dest {
    pub fn origin(self) -> u32 {
        match self {
            Self::Node(node) | Self::Summary(node, _) => node,
        }
    }
}

/// How candidates are compared (R7).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MetricMode {
    Latency,
    /// Fewest hops first, then the metric.
    Hops,
}

/// A selected route.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Route {
    pub next_hop: u32,
    pub metric: u16,
    pub hops: u8,
    pub seqno: u16,
}

/// Comparison of sequence numbers modulo 2^16.
pub fn seqno_newer(a: u16, b: u16) -> bool {
    a != b && a.wrapping_sub(b) < 0x8000
}

/// The feasibility condition of §10.4 for an update `(seqno, metric)` against
/// the feasibility distance `(seqno, metric)` of the source table.
pub fn feasible(distance: Option<(u16, u16)>, seqno: u16, metric: u16) -> bool {
    metric == 0xffff
        || distance.is_none_or(|(seqno_fd, metric_fd)| {
            seqno_newer(seqno, seqno_fd) || (seqno == seqno_fd && metric < metric_fd)
        })
}

/// A source table entry.
#[derive(Clone, Copy)]
pub(super) struct Distance {
    seqno: u16,
    metric: u16,
    /// When a route of this seqno was last in use.
    updated: MonoMs,
}

impl Distance {
    pub fn expired(&self, now: MonoMs) -> bool {
        now.0.saturating_sub(self.updated.0) >= SOURCE_LIFE_MS
    }
}

/// What one neighbor last said about a destination.
#[derive(Clone, Copy)]
pub(super) struct Candidate {
    pub seqno: u16,
    pub metric: u16,
    pub hops: u8,
    pub updated: MonoMs,
    /// 3.5 update intervals of that neighbor.
    pub lifetime_ms: u64,
}

/// One way to the destination, priced with the link to the neighbor.
#[derive(Clone, Copy)]
pub(super) struct Path {
    pub via: u32,
    /// What the neighbor advertised, which feasibility judges.
    pub advertised: u16,
    pub metric: u16,
    pub hops: u8,
    pub seqno: u16,
    /// The link to the destination itself, which cannot loop.
    pub direct: bool,
}

impl Path {
    pub fn key(&self, mode: MetricMode) -> (u16, u16, u32) {
        match mode {
            MetricMode::Latency => (self.metric, u16::from(self.hops), self.via),
            MetricMode::Hops => (u16::from(self.hops), self.metric, self.via),
        }
    }

    fn route(&self) -> Route {
        Route {
            next_hop: self.via,
            metric: self.metric,
            hops: self.hops,
            seqno: self.seqno,
        }
    }
}

/// The change of §10.6 that counts, for a metric of `current`.
pub(super) fn margin(current: u16) -> u16 {
    (current / 10).max(8)
}

fn clearly_better(mode: MetricMode, new: &Path, current: &Path) -> bool {
    let cheaper =
        u32::from(new.metric) + u32::from(margin(current.metric)) <= u32::from(current.metric);
    match mode {
        MetricMode::Latency => cheaper,
        MetricMode::Hops => new.hops < current.hops || (new.hops == current.hops && cheaper),
    }
}

/// An announcement with the moment it first arrived and the key it verified
/// under.
pub(super) struct Announced {
    pub announcement: Announcement,
    pub first_seen: MonoMs,
    pub key: [u8; 32],
}

impl Announced {
    pub fn alive(&self, now: MonoMs) -> bool {
        now.0.saturating_sub(self.first_seen.0) < ANNOUNCEMENT_LIFE_MS
    }
}

#[derive(Clone, Copy)]
struct Demotion {
    until: MonoMs,
    period_ms: u64,
    at: MonoMs,
}

/// What selection asks the router to do.
#[derive(Default)]
pub(super) struct Outcome {
    /// The neighbors should hear about it before the periodic update.
    pub publish: bool,
    /// Only infeasible routes are left: ask this neighbor for this seqno.
    pub starved: Option<(u32, u16)>,
}

/// Everything held about one destination.
pub(super) struct Entry {
    /// The two latest, newest first.
    pub announced: VecDeque<Announced>,
    /// By neighbor.
    pub candidates: BTreeMap<u32, Candidate>,
    /// When an announcement with a newer seqno last arrived (§10.8).
    pub advanced: Option<MonoMs>,
    selected: Option<Route>,
    distance: Option<Distance>,
    challenger: Option<(u32, MonoMs)>,
    changes: VecDeque<MonoMs>,
    held_until: MonoMs,
    published: Option<Route>,
    asked: Option<MonoMs>,
    demoted: BTreeMap<u32, Demotion>,
    /// The next hop at the last selection.
    settled: Option<u32>,
    /// When an announcement last went to signature verification.
    pub verified: Option<MonoMs>,
    /// From a border node or a relay.
    pub preferred: bool,
    /// When traffic was last seen on it, and when an update last was.
    pub used: Option<MonoMs>,
    pub touched: MonoMs,
}

impl Entry {
    /// `distance` is what the source table still holds for the destination.
    pub fn new(now: MonoMs, distance: Option<Distance>) -> Self {
        Self {
            announced: VecDeque::new(),
            candidates: BTreeMap::new(),
            advanced: None,
            selected: None,
            distance,
            challenger: None,
            changes: VecDeque::new(),
            held_until: MonoMs::default(),
            published: None,
            asked: None,
            demoted: BTreeMap::new(),
            settled: None,
            verified: None,
            preferred: false,
            used: None,
            touched: now,
        }
    }

    pub fn route(&self) -> Option<Route> {
        self.selected
    }

    pub fn distance(&self) -> Option<(u16, u16)> {
        self.distance.map(|held| (held.seqno, held.metric))
    }

    /// What has to outlive the entry.
    pub fn retire(self) -> Option<Distance> {
        self.distance
    }

    /// Whether the next hop is another one than at the last call.
    pub fn moved(&mut self) -> bool {
        let hop = self.selected.map(|route| route.next_hop);
        std::mem::replace(&mut self.settled, hop) != hop
    }

    /// The announcement that a compact item of `seqno` refers to.
    pub fn announcement(&self, now: MonoMs, seqno: u16) -> Option<&Announced> {
        self.announced
            .iter()
            .find(|held| held.announcement.seqno == seqno && held.alive(now))
    }

    pub fn latest_seqno(&self) -> Option<u16> {
        self.announced.front().map(|held| held.announcement.seqno)
    }

    pub fn announce(&mut self, now: MonoMs, held: Announced) {
        let seqno = held.announcement.seqno;
        if self
            .latest_seqno()
            .is_none_or(|old| seqno_newer(seqno, old))
        {
            self.advanced = Some(now);
        }
        self.announced.retain(|old| old.announcement.seqno != seqno);
        self.announced.push_front(held);
        self.announced.truncate(2);
        self.touched = now;
    }

    pub fn offer(&mut self, now: MonoMs, via: u32, candidate: Candidate) {
        self.candidates.insert(via, candidate);
        self.touched = now;
    }

    pub fn forget(&mut self, neighbor: u32) {
        self.candidates.remove(&neighbor);
        if self
            .selected
            .is_some_and(|route| route.next_hop == neighbor)
        {
            self.selected = None;
        }
    }

    pub fn retain_members(&mut self, linked: impl Fn(u32) -> bool) {
        self.candidates.retain(|&via, _| linked(via));
        if self.selected.is_some_and(|route| !linked(route.next_hop)) {
            self.selected = None;
        }
    }

    pub fn retain_keys(&mut self, member: &RouteMember) {
        self.announced
            .retain(|held| held.key == member.sign_pub || member.prev_sign_pub == Some(held.key));
    }

    pub fn demotes(&self, now: MonoMs, neighbor: u32) -> bool {
        self.demoted
            .get(&neighbor)
            .is_some_and(|demotion| now < demotion.until)
    }

    pub fn is_demoted(&self, now: MonoMs) -> bool {
        self.demoted.values().any(|demotion| now < demotion.until)
    }

    /// When the pair was last judged suspect.
    pub fn judged(&self, neighbor: u32) -> Option<MonoMs> {
        self.demoted.get(&neighbor).map(|demotion| demotion.at)
    }

    /// Rule 6 of §10.4: forget the metric of the feasibility distance and
    /// leave `neighbor` out, for twice as long each time.
    pub fn demote(&mut self, now: MonoMs, neighbor: u32) {
        let period_ms = self
            .demoted
            .get(&neighbor)
            .map_or(60_000, |old| (old.period_ms * 2).min(600_000));
        let until = MonoMs(now.0.saturating_add(period_ms));
        let demotion = Demotion {
            until,
            period_ms,
            at: now,
        };
        self.demoted.insert(neighbor, demotion);
        if let Some(distance) = self.distance.as_mut() {
            distance.metric = 0xffff;
        }
        if self
            .selected
            .is_some_and(|route| route.next_hop == neighbor)
        {
            self.selected = None;
        }
    }

    /// Data arrived through `neighbor`: its demotion period starts over.
    pub fn redeem(&mut self, now: MonoMs, neighbor: u32) {
        if !self.demotes(now, neighbor) {
            self.demoted.remove(&neighbor);
        }
    }

    /// Selects among `paths`, which hold no retraction and no demoted
    /// neighbor.
    pub fn select(&mut self, now: MonoMs, paths: &[Path], mode: MetricMode) -> Outcome {
        let distance = self.distance();
        let usable = paths
            .iter()
            .filter(|path| path.direct || feasible(distance, path.seqno, path.advertised));
        let best = usable.clone().min_by_key(|path| path.key(mode));
        let current = self
            .selected
            .and_then(|route| usable.clone().find(|path| path.via == route.next_hop));
        let chosen = match (current, best) {
            (_, None) => None,
            (None, Some(best)) => Some(*best),
            (Some(current), Some(best)) => Some(self.settle(now, mode, *current, *best)),
        };
        self.adopt(now, chosen);
        let mut outcome = Outcome {
            publish: self.publishes(),
            starved: None,
        };
        if chosen.is_none() {
            outcome.starved = self.starving(now, paths, mode);
        }
        outcome
    }

    /// Hysteresis and damping between a working route and a cheaper one.
    fn settle(&mut self, now: MonoMs, mode: MetricMode, current: Path, best: Path) -> Path {
        if best.via == current.via || !clearly_better(mode, &best, &current) {
            self.challenger = None;
            return current;
        }
        let since = match self.challenger {
            Some((via, since)) if via == best.via => since,
            _ => now,
        };
        self.challenger = Some((best.via, since));
        if now.0.saturating_sub(since.0) < SWITCH_AFTER_MS || now < self.held_until {
            return current;
        }
        self.challenger = None;
        best
    }

    fn adopt(&mut self, now: MonoMs, chosen: Option<Path>) {
        let old = self.selected.map(|route| route.next_hop);
        self.selected = chosen.map(|path| path.route());
        let Some(path) = chosen else {
            return;
        };
        // Without an announcement there is no seqno to hold a distance for.
        if path.direct && self.announced.is_empty() {
            return;
        }
        if old.is_some_and(|old| old != path.via)
            && !admit(&mut self.changes, now, DAMPING_MS, MAX_CHANGES)
        {
            self.held_until = MonoMs(now.0.saturating_add(DAMPING_MS));
        }
        let metric = match self.distance {
            Some(held) if held.seqno == path.seqno => held.metric.min(path.metric),
            // A direct link with an older seqno: the entry is left to expire,
            // or an originator that restarted would stay behind it.
            Some(held) if !seqno_newer(path.seqno, held.seqno) => return,
            _ => path.metric,
        };
        self.distance = Some(Distance {
            seqno: path.seqno,
            metric,
            updated: now,
        });
    }

    /// Whether the route changed enough since it was last published.
    fn publishes(&mut self) -> bool {
        let changed = match (self.published, self.selected) {
            (None, None) => false,
            (Some(old), Some(new)) => {
                old.next_hop != new.next_hop
                    || old.seqno != new.seqno
                    || old.metric.abs_diff(new.metric) >= margin(old.metric)
            }
            _ => true,
        };
        if changed {
            self.published = self.selected;
        }
        changed
    }

    fn starving(&mut self, now: MonoMs, paths: &[Path], mode: MetricMode) -> Option<(u32, u16)> {
        let (seqno, _) = self.distance()?;
        let best = paths.iter().min_by_key(|path| path.key(mode))?;
        if !elapsed(self.asked, now, STARVED_EVERY_MS) {
            return None;
        }
        self.asked = Some(now);
        Some((best.via, seqno.wrapping_add(1)))
    }

    pub fn expire(&mut self, now: MonoMs) {
        self.candidates
            .retain(|_, held| now.0.saturating_sub(held.updated.0) < held.lifetime_ms);
        if self.distance.is_some_and(|held| held.expired(now)) {
            self.distance = None;
        }
    }

    /// Nothing about it is worth keeping.
    pub fn spent(&self, now: MonoMs) -> bool {
        self.candidates.is_empty()
            && self.distance.is_none()
            && self.selected.is_none()
            && self.published.is_none()
            && !self.announced.iter().any(|held| held.alive(now))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(via: u32, advertised: u16, metric: u16, seqno: u16) -> Path {
        Path {
            via,
            advertised,
            metric,
            hops: 2,
            seqno,
            direct: false,
        }
    }

    fn entry() -> Entry {
        Entry::new(MonoMs(0), None)
    }

    fn via(entry: &Entry) -> Option<u32> {
        entry.route().map(|route| route.next_hop)
    }

    fn select(entry: &mut Entry, now: u64, paths: &[Path]) -> Outcome {
        entry.select(MonoMs(now), paths, MetricMode::Latency)
    }

    #[test]
    fn a_cheaper_route_waits_twenty_seconds() {
        let mut entry = entry();
        select(&mut entry, 0, &[path(2, 50, 100, 1)]);
        let both = [path(2, 50, 100, 1), path(3, 40, 80, 1)];
        select(&mut entry, 1_000, &both);
        assert_eq!(via(&entry), Some(2));
        select(&mut entry, 20_999, &both);
        assert_eq!(via(&entry), Some(2));
        select(&mut entry, 21_000, &both);
        assert_eq!(via(&entry), Some(3));
        // Eight or a tenth cheaper is the least that counts.
        let slight = [path(3, 40, 80, 1), path(4, 20, 73, 1)];
        select(&mut entry, 30_000, &slight);
        select(&mut entry, 60_000, &slight);
        assert_eq!(via(&entry), Some(3));
    }

    #[test]
    fn a_lost_route_falls_to_a_feasible_one_or_asks_for_a_new_seqno() {
        let mut entry = entry();
        select(&mut entry, 0, &[path(2, 10, 20, 7)]);
        // Advertised 30 is above the distance of 20: it may be our own route
        // coming back.
        let outcome = select(&mut entry, 1_000, &[path(3, 30, 40, 7)]);
        assert_eq!(via(&entry), None);
        assert_eq!(outcome.starved, Some((3, 8)));
        assert!(outcome.publish);
        assert_eq!(
            select(&mut entry, 2_000, &[path(3, 30, 40, 7)]).starved,
            None
        );
        select(&mut entry, 3_000, &[path(3, 30, 40, 8)]);
        assert_eq!(via(&entry), Some(3));
    }

    #[test]
    fn demotion_doubles_up_to_ten_minutes_and_resets_the_distance() {
        let mut entry = entry();
        select(&mut entry, 0, &[path(2, 10, 20, 7)]);
        entry.demote(MonoMs(1_000), 2);
        assert_eq!(entry.distance(), Some((7, 0xffff)));
        assert!(entry.demotes(MonoMs(60_999), 2));
        assert!(!entry.demotes(MonoMs(61_000), 2));
        entry.demote(MonoMs(100_000), 2);
        assert!(entry.demotes(MonoMs(219_999), 2));
        for at in 2..8 {
            entry.demote(MonoMs(at * 1_000_000), 2);
        }
        assert!(!entry.demotes(MonoMs(7_000_000 + 600_000), 2));
    }

    /// An originator that restarted announces older seqnos than before.
    #[test]
    fn a_distance_expires_while_only_infeasible_updates_arrive() {
        let mut entry = entry();
        select(&mut entry, 0, &[path(2, 10, 20, 30)]);
        for at in 1..=18 {
            let now = MonoMs(at * 10_000);
            let candidate = Candidate {
                seqno: 20,
                metric: 10,
                hops: 1,
                updated: now,
                lifetime_ms: 56_000,
            };
            entry.offer(now, 2, candidate);
            entry.expire(now);
            select(&mut entry, now.0, &[path(2, 10, 20, 20)]);
            assert_eq!(via(&entry), (at == 18).then_some(2), "{at}");
        }
    }

    #[test]
    fn an_evicted_entry_keeps_its_distance() {
        let mut first = entry();
        select(&mut first, 0, &[path(2, 10, 20, 7)]);
        let mut again = Entry::new(MonoMs(1_000), first.retire());
        // This may be our own route coming back.
        select(&mut again, 1_000, &[path(3, 30, 40, 7)]);
        assert_eq!(via(&again), None);
        select(&mut again, 2_000, &[path(3, 30, 40, 8)]);
        assert_eq!(via(&again), Some(3));
    }

    #[test]
    fn seqnos_wrap() {
        assert!(seqno_newer(0, 0xffff));
        assert!(!seqno_newer(0xffff, 0));
        assert!(!seqno_newer(5, 5));
        assert!(feasible(Some((0xffff, 1)), 0, 100));
        assert!(!feasible(Some((0, 100)), 0xffff, 1));
    }
}
