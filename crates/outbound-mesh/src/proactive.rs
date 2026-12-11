//! Which members an access node of a legacy network connects to on its own
//! (spec §20.2.1 item 8): a small budget, in-use members first.

use std::collections::BTreeSet;
use std::time::Duration;

use crate::config::{NetworkKind, Role};

/// Most direct connections an access node holds for members that are not in
/// use. A phone pays for each one with a keep-alive, a socket and a session;
/// eight is the number of attempts a full node runs at once.
pub const MAX_HELD: usize = 8;
/// Most attempts at the same time for members that are not in use.
pub const MAX_ATTEMPTS: usize = 2;

/// Whether this node tries members on its own within a budget: the access
/// nodes of legacy networks (managed networks stay on demand).
pub fn applies(kind: NetworkKind, role: Role) -> bool {
    kind == NetworkKind::Legacy && role == Role::Access
}

/// What is known about a member for ranking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rank {
    /// It relays for others (a full node, so an access point) rather than
    /// being a leaf.
    pub relays: bool,
    /// It announces itself as a public server.
    pub public: bool,
    /// This node's round-trip time to it, when measured.
    pub rtt: Option<Duration>,
}

/// One member as the budget sees it.
#[derive(Clone, Copy, Debug)]
pub struct Candidate {
    pub peer: u32,
    /// A connection this node made for it is up, or an attempt is running.
    pub held: bool,
    /// Traffic within the on-demand window.
    pub in_use: bool,
    pub rank: Rank,
}

/// The idle members this node may try now, within the budget. Members in
/// use are not here: they are never limited. A member in use takes a place
/// of the budget first, so fewer idle ones fit.
pub fn pick(budget: usize, members: &[Candidate]) -> BTreeSet<u32> {
    let in_use = members.iter().filter(|member| member.in_use).count();
    let mut idle: Vec<&Candidate> = members.iter().filter(|member| !member.in_use).collect();
    idle.sort_by_key(|member| {
        (
            !member.held,
            !member.rank.relays,
            !member.rank.public,
            member.rank.rtt.is_none(),
            member.rank.rtt,
            member.peer,
        )
    });
    idle.into_iter()
        .take(budget.saturating_sub(in_use))
        .map(|member| member.peer)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::direct::{Connector, MemberFacts, State};
    use std::time::Instant;

    fn member(peer: u32) -> Candidate {
        Candidate {
            peer,
            held: false,
            in_use: false,
            rank: Rank {
                relays: true,
                public: false,
                rtt: None,
            },
        }
    }

    fn ms(peer: u32, rtt: u64) -> Candidate {
        let mut found = member(peer);
        found.rank.rtt = Some(Duration::from_millis(rtt));
        found
    }

    #[test]
    fn only_a_legacy_access_node_uses_the_budget() {
        assert!(applies(NetworkKind::Legacy, Role::Access));
        assert!(!applies(NetworkKind::Legacy, Role::Full));
        assert!(!applies(NetworkKind::Managed, Role::Access));
        assert!(!applies(NetworkKind::Managed, Role::Full));
    }

    #[test]
    fn the_budget_caps_the_idle_members() {
        let members: Vec<Candidate> = (1..=20).map(member).collect();
        assert_eq!(pick(MAX_HELD, &members).len(), MAX_HELD);
        assert!(pick(0, &members).is_empty());
    }

    #[test]
    fn members_in_use_take_places_and_are_never_picked_as_idle() {
        let mut members: Vec<Candidate> = (1..=12).map(member).collect();
        for member in members.iter_mut().take(3) {
            member.in_use = true;
        }
        let picked = pick(MAX_HELD, &members);
        assert_eq!(picked.len(), MAX_HELD - 3);
        assert!(!picked.contains(&1) && !picked.contains(&3));
        // More in use than the budget: no idle member is tried at all.
        for member in &mut members {
            member.in_use = true;
        }
        assert!(pick(MAX_HELD, &members).is_empty());
    }

    #[test]
    fn a_held_link_keeps_its_place_then_access_points_then_latency() {
        let mut held = ms(9, 900);
        held.held = true;
        let mut leaf = ms(1, 1);
        leaf.rank.relays = false;
        let mut public = ms(5, 80);
        public.rank.public = true;
        let near = ms(3, 10);
        let far = ms(2, 50);
        let unknown = member(4);
        let members = [leaf, far, unknown, public, near, held];
        // One place: the held link.
        assert_eq!(pick(1, &members), BTreeSet::from([9]));
        // Three: held, then the public server, then the nearest.
        assert_eq!(pick(3, &members), BTreeSet::from([9, 5, 3]));
        // The leaf comes last whatever its latency.
        assert_eq!(pick(5, &members), BTreeSet::from([9, 5, 3, 2, 4]));
    }

    // The connector with the budget, as `Node::direct_round` drives it.

    fn facts(peer: u32, neighbour: bool) -> MemberFacts {
        MemberFacts {
            peer,
            neighbour,
            known: true,
            peer_disables: false,
            peer_needs: false,
        }
    }

    /// Rounds until `ask` is empty, making each asked member a neighbour
    /// in the next round (the attempt succeeded); `up` collects them.
    fn settle(connector: &mut Connector, now: Instant, total: u32, up: &mut Vec<u32>) {
        let mut quiet = 0;
        for _ in 0..40 {
            let members: Vec<MemberFacts> = (1..=total)
                .map(|peer| facts(peer, up.contains(&peer)))
                .collect();
            let plan = connector.round(now, &members);
            // The round after an attempt succeeded still counts it as one
            // in progress: two rounds without a request mean it is settled.
            quiet = if plan.ask.is_empty() { quiet + 1 } else { 0 };
            if quiet == 2 {
                return;
            }
            // Two at a time: the attempt limit.
            assert!(plan.ask.len() <= MAX_ATTEMPTS);
            up.extend(plan.ask.iter().map(|(peer, _)| *peer));
        }
        panic!("the connector never settled");
    }

    fn budgeted() -> Connector {
        let mut connector = Connector::new(false);
        connector.set_ranks(Default::default());
        connector
    }

    #[test]
    fn an_access_node_tries_the_best_ranked_members_two_at_a_time() {
        let now = Instant::now();
        let mut connector = budgeted();
        let mut ranks = std::collections::BTreeMap::new();
        for peer in 1..=20u32 {
            // Lower ids are farther away; 7 and 13 are public.
            let mut rank = member(peer).rank;
            rank.rtt = Some(Duration::from_millis(u64::from(100 - peer)));
            rank.public = peer == 7 || peer == 13;
            ranks.insert(peer, rank);
        }
        connector.set_ranks(ranks);
        let members: Vec<MemberFacts> = (1..=20).map(|peer| facts(peer, false)).collect();
        let plan = connector.round(now, &members);
        let asked: Vec<u32> = plan.ask.iter().map(|(peer, _)| *peer).collect();
        assert_eq!(asked, vec![7, 13]);
        // The others wait: not attempted.
        let status = connector.status(20).unwrap();
        assert_eq!(status.state, State::NotAttempted);
    }

    #[test]
    fn the_held_links_stop_at_the_budget() {
        let now = Instant::now();
        let mut connector = budgeted();
        let mut up = Vec::new();
        settle(&mut connector, now, 20, &mut up);
        assert_eq!(up.len(), MAX_HELD);
        // A later round with the same links asks nobody more.
        let members: Vec<MemberFacts> = (1..=20).map(|p| facts(p, up.contains(&p))).collect();
        assert!(connector.round(now, &members).ask.is_empty());
    }

    #[test]
    fn a_member_in_use_goes_past_the_budget_and_takes_an_idle_place() {
        let now = Instant::now();
        let mut connector = budgeted();
        let mut up = Vec::new();
        settle(&mut connector, now, 20, &mut up);
        // Traffic to three members that hold no link.
        let busy: Vec<u32> = (1..=20).filter(|p| !up.contains(p)).take(3).collect();
        for peer in &busy {
            connector.note_traffic(*peer, now);
        }
        let members: Vec<MemberFacts> = (1..=20).map(|p| facts(p, up.contains(&p))).collect();
        let asked: Vec<u32> = connector
            .round(now, &members)
            .ask
            .iter()
            .map(|(peer, _)| *peer)
            .collect();
        // All three are tried at once (the idle attempt limit is not theirs),
        // although eight links are held already.
        assert_eq!(asked, busy);
        // With them up, the budget is spent: no idle member is tried, and
        // the held idle links are left alone.
        up.extend(&busy);
        let members: Vec<MemberFacts> = (1..=20).map(|p| facts(p, up.contains(&p))).collect();
        assert!(connector.round(now, &members).ask.is_empty());
    }

    #[test]
    fn more_members_in_use_than_the_budget_leave_no_place_for_idle_ones() {
        let now = Instant::now();
        let mut connector = budgeted();
        for peer in 1..=MAX_HELD as u32 {
            connector.note_traffic(peer, now);
        }
        let members: Vec<MemberFacts> = (1..=20).map(|peer| facts(peer, false)).collect();
        let asked: Vec<u32> = connector
            .round(now, &members)
            .ask
            .iter()
            .map(|(peer, _)| *peer)
            .collect();
        assert_eq!(asked, (1..=MAX_HELD as u32).collect::<Vec<_>>());
    }

    #[test]
    fn without_the_budget_idle_members_are_left_alone() {
        let now = Instant::now();
        let mut connector = Connector::new(false);
        let members: Vec<MemberFacts> = (1..=20).map(|peer| facts(peer, false)).collect();
        assert!(connector.round(now, &members).ask.is_empty());
    }
}
