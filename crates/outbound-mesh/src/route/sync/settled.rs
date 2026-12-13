use std::collections::BTreeSet;

use super::RouteSync;

impl RouteSync {
    /// Whether the view of the network is complete enough to tell a member
    /// that does not exist from one whose information has not arrived: at
    /// least one neighbour, each of them has sent its connection graph, and
    /// every node reachable through the rows held has its information.
    pub fn view_settled(&self) -> bool {
        if self.sessions.is_empty()
            || self
                .sessions
                .values()
                .any(|session| session.graph_received.is_none())
        {
            return false;
        }
        let mut seen: BTreeSet<u32> = BTreeSet::new();
        let mut queue: Vec<u32> = self.own_row.neighbours.iter().copied().collect();
        while let Some(id) = queue.pop() {
            if id == self.id() || !seen.insert(id) {
                continue;
            }
            if !self.infos.contains_key(&id) {
                return false;
            }
            if let Some(row) = self.rows.get(&id) {
                queue.extend(row.neighbours.iter().copied());
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::Instant;

    use super::super::tests::{connect, info, node, round};
    use super::super::{Row, Stored};

    #[test]
    fn the_view_is_settled_only_once_every_neighbour_has_sent_its_graph() {
        let now = Instant::now();
        let mut nodes = [node(1, now), node(2, now)];
        // Alone, or with a neighbour that has not sent anything: not settled.
        assert!(!nodes[0].view_settled());
        let (a, b) = nodes.split_at_mut(1);
        connect(&mut a[0], &mut b[0], now);
        assert!(!nodes[0].view_settled());
        assert!(!nodes[1].view_settled());
        round(&mut nodes, now);
        round(&mut nodes, now);
        assert!(nodes[0].view_settled());
        assert!(nodes[1].view_settled());
        // A neighbour that goes down leaves none to learn from.
        nodes[0].neighbour_down(2);
        assert!(!nodes[0].view_settled());
    }

    #[test]
    fn a_node_named_by_a_row_without_its_information_keeps_the_view_unsettled() {
        let now = Instant::now();
        let mut nodes = [node(1, now), node(2, now)];
        let (a, b) = nodes.split_at_mut(1);
        connect(&mut a[0], &mut b[0], now);
        round(&mut nodes, now);
        round(&mut nodes, now);
        assert!(nodes[0].view_settled());
        // Node 2 now has a neighbour 3 whose information has not arrived.
        nodes[0].rows.insert(
            2,
            Row {
                version: 2,
                neighbours: BTreeSet::from([1, 3]),
            },
        );
        assert!(!nodes[0].view_settled());
        nodes[0].infos.insert(
            3,
            Stored {
                info: info(3, 3000),
                received: now,
                from: 2,
            },
        );
        assert!(nodes[0].view_settled());
    }
}
