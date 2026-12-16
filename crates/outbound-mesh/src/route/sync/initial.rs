//! The Profile initial route sync barrier (spec §15.10.3).

use super::*;
use crate::rpc::snapshot::{valid_items, Item, Sessions, Snapshot};

#[derive(Default)]
pub(super) struct Received {
    infos: BTreeMap<u32, (u64, u32)>,
    rows: BTreeMap<u32, u32>,
}

impl Received {
    fn covers(&self, item: &Item) -> bool {
        self.infos
            .get(&item.peer_id)
            .is_some_and(|&(id, version)| id == item.route_id && version >= item.route_version)
            && self
                .rows
                .get(&item.peer_id)
                .is_some_and(|&v| v >= item.conn_version)
    }
}

/// Remote session numbers a neighbour has already left, oldest first.
///
/// Numbers are random 64-bit values, so forgetting the oldest one once the
/// bound is reached makes a replay of it vanishingly unlikely while keeping
/// memory fixed (spec §15.10.3 item 5). Filling up never refuses the
/// neighbour.
#[derive(Default)]
struct Retired {
    order: VecDeque<u64>,
    set: BTreeSet<u64>,
}

impl Retired {
    const CAP: usize = MAX_GRAPH_NODES;

    fn contains(&self, remote: u64) -> bool {
        self.set.contains(&remote)
    }

    fn insert(&mut self, remote: u64) {
        if !self.set.insert(remote) {
            return;
        }
        self.order.push_back(remote);
        while self.order.len() > Self::CAP {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Evidence {
    retired: Retired,
    received: Received,
    pub(super) saw_request: bool,
    first_full: Option<Vec<Item>>,
    pinned: Option<Vec<Item>>,
    unsupported: bool,
    i22_verified: bool,
}

impl Evidence {
    fn clear_round(&mut self) {
        *self = Self {
            retired: std::mem::take(&mut self.retired),
            ..Self::default()
        };
    }
}

impl Session {
    pub(super) fn stale_initial(&self, remote: u64) -> bool {
        self.initial
            .as_ref()
            .is_some_and(|proof| proof.retired.contains(remote))
    }

    pub(super) fn retire_initial(&mut self) {
        if let Some(old) = &mut self.initial {
            if let Some(remote) = self.theirs {
                old.retired.insert(remote);
            }
            old.clear_round();
        }
    }

    /// Rotate the local session number and discard evidence for its old pair.
    /// The remote session number can stay the same across the full resend.
    pub(super) fn restart_local(&mut self, mut mine: u64) {
        if let Some(proof) = &mut self.initial {
            if mine == self.mine {
                mine = mine.wrapping_add(1);
            }
            proof.clear_round();
            self.graph_confirmed = None;
            self.graph_sent_at = None;
        } else {
            self.theirs = None;
        }
        self.mine = mine;
        self.forget_sent();
        self.graph_since = None;
        self.graph_cut = None;
        self.graph_timeouts = 0;
    }

    fn pair(&self) -> Option<Sessions> {
        let responder = self.theirs?;
        (self.initial.is_some() && !self.stale_initial(responder)).then_some(Sessions {
            requester: self.mine,
            responder,
        })
    }
}

impl RouteSync {
    /// Enable the extension for a caller-confirmed Profile network.
    pub fn enable_profile_sync(&mut self) {
        if std::mem::replace(&mut self.profile_sync, true) {
            return;
        }
        for session in self.sessions.values_mut() {
            session.initial = Some(Evidence::default());
            // The changed number prompts the neighbour to resend its full state.
            session.restart_local(session.mine.wrapping_add(1));
        }
    }

    pub fn profile_sync_enabled(&self) -> bool {
        self.profile_sync
    }

    /// Begin a fresh round after the authenticated direct connection changes.
    /// The caller must isolate late packets from the old connection.
    pub fn invalidate_profile_peer(&mut self, peer: u32) {
        if let Some(session) = self.sessions.get_mut(&peer).filter(|s| s.initial.is_some()) {
            session.restart_local(session.mine.wrapping_add(1));
            *session = Session {
                theirs: session.theirs,
                initial: session.initial.take(),
                ..Session::new(session.mine, session.since)
            };
        }
    }

    /// Check the remote session before binding a Profile round to a link.
    /// Replacing a binding requires a fresh remote session.
    pub(crate) fn can_bind_profile_link(&self, peer: u32, remote: u64, replace: bool) -> bool {
        self.sessions.get(&peer).is_some_and(|session| {
            !session.stale_initial(remote) && (!replace || session.theirs != Some(remote))
        })
    }

    pub fn snapshot_request(&self, peer: u32) -> Option<Sessions> {
        let session = self.sessions.get(&peer)?;
        let proof = session.initial.as_ref()?;
        (!proof.unsupported && proof.pinned.is_none())
            .then(|| session.pair())
            .flatten()
    }

    /// Serve a snapshot only for the current authenticated direct sessions.
    pub fn snapshot_response(&self, peer: u32, request: Sessions) -> Option<Snapshot> {
        let session = self.sessions.get(&peer)?;
        let pair = session.pair()?;
        if request.requester != pair.responder || request.responder != pair.requester {
            return None;
        }
        let items = self
            .view(self.id(), peer)
            .filter(|view| {
                session.graph_cut.is_none()
                    && view.keys().all(|id| !session.cut_rows.contains_key(id))
            })
            .and_then(|view| view.into_values().collect());
        Some(Snapshot {
            sessions: request,
            items,
        })
    }

    pub fn accept_snapshot(&mut self, peer: u32, response: Snapshot) {
        let own = self.id();
        if let Some(proof) = self.proof_for(peer, response.sessions) {
            if proof.pinned.is_none() {
                proof.pinned = response.items.filter(|items| {
                    valid_items(items)
                        && items.iter().any(|item| item.peer_id == peer)
                        && items.iter().all(|item| item.peer_id != own)
                });
            }
        }
    }

    /// The current snapshot RPC returned InvalidService or InvalidMethod.
    pub fn snapshot_unsupported(&mut self, peer: u32, request: Sessions) {
        if let Some(proof) = self.proof_for(peer, request) {
            proof.unsupported = true;
        }
    }

    /// Attest that this connection's remote implementation and release passed
    /// I22. Callers must establish this out of band, never from an RPC error
    /// or a remotely supplied version string.
    pub fn attest_i22(&mut self, peer: u32, sessions: Sessions) {
        if let Some(proof) = self.proof_for(peer, sessions) {
            proof.i22_verified = true;
        }
    }

    fn proof_for(&mut self, peer: u32, pair: Sessions) -> Option<&mut Evidence> {
        let session = self.sessions.get_mut(&peer)?;
        if session.pair() != Some(pair) {
            return None;
        }
        session.initial.as_mut()
    }

    /// Check the current candidate before persistence. The caller still
    /// rechecks occupancy and local routing before enabling the data plane.
    pub fn initial_sync_ready(&mut self) -> bool {
        self.barrier_complete(true)
    }

    /// Whether the barrier a node passed before installing its address still
    /// holds: the same check, except that a neighbour need not yet have
    /// answered the newest own information. Publishing the active claim
    /// raises the own version, and the answer to it takes a round trip; a slow
    /// link must not withdraw an address that is installed (spec 15.10.3
    /// item 5: only a new neighbour or session, a conflict or an invalid range
    /// asks for revalidation).
    pub fn initial_sync_holds(&mut self) -> bool {
        self.barrier_complete(false)
    }

    fn barrier_complete(&mut self, answered: bool) -> bool {
        // The barrier concerns neighbours only. A node that has not chosen an
        // address yet (the candidate is derived after the barrier) is ready
        // when every neighbour, possibly none, has completed the sync.
        if !self.profile_sync || self.conflict {
            return false;
        }
        let peers: Vec<_> = self.sessions.keys().copied().collect();
        peers
            .into_iter()
            .all(|peer| self.initial_peer_ready(peer, answered))
    }

    fn initial_peer_ready(&mut self, peer: u32, answered: bool) -> bool {
        let Some(current) = self.view(peer, self.id()) else {
            return false;
        };
        let Some(session) = self.sessions.get_mut(&peer).filter(|s| s.pair().is_some()) else {
            return false;
        };
        let version = session.sent.infos.get(&self.own.peer_id).copied();
        let Some(proof) = session.initial.as_mut() else {
            return false;
        };
        let find = |id| current.get(&id).and_then(Option::as_ref);
        if let Some(pinned) = &proof.pinned {
            let replaced = pinned.iter().any(|item| {
                find(item.peer_id).is_some_and(|now| {
                    now.route_id != item.route_id
                        && now.route_version > item.route_version
                        && proof.received.covers(now)
                })
            });
            let newer_graph = pinned.iter().any(|item| {
                proof
                    .received
                    .rows
                    .get(&item.peer_id)
                    .is_some_and(|&v| v > item.conn_version)
            });
            if replaced
                || (newer_graph
                    && pinned
                        .iter()
                        .any(|item| !current.contains_key(&item.peer_id)))
            {
                proof.pinned = None;
                return false;
            }
        }
        let legacy = (proof.unsupported && proof.i22_verified)
            .then_some(proof.first_full.as_ref())
            .flatten();
        let Some(manifest) = proof.pinned.as_ref().or(legacy) else {
            return false;
        };
        (!answered || version.is_some_and(|version| version >= self.own.version))
            && manifest.iter().all(|item| {
                proof.received.covers(item)
                    && find(item.peer_id).is_some_and(|now| {
                        now.route_id == item.route_id
                            && now.route_version >= item.route_version
                            && now.conn_version >= item.conn_version
                    })
            })
            && current.values().all(|item| {
                item.as_ref().is_some_and(|item| {
                    manifest
                        .binary_search_by_key(&item.peer_id, |known| known.peer_id)
                        .is_ok()
                        || proof.received.covers(item)
                })
            })
    }

    fn view(&self, start: u32, skip: u32) -> Option<BTreeMap<u32, Option<Item>>> {
        let own = self.id();
        let row = |id| self.rows.get(&id).or((id == own).then_some(&self.own_row));
        let members = reachable(start, skip, row)?.into_iter().map(|id| {
            let info = self.info(id).or((id == own).then_some(&self.own));
            let version = info
                .zip(row(id))
                .map(|(i, r)| item(id, (i.route_id, i.version), r));
            (id, version)
        });
        Some(members.collect())
    }
}

fn item(peer_id: u32, (route_id, route_version): (u64, u32), row: &Row) -> Item {
    Item {
        peer_id,
        route_id,
        route_version,
        conn_version: row.version,
    }
}

fn reachable<'a>(
    start: u32,
    skip: u32,
    row: impl Fn(u32) -> Option<&'a Row>,
) -> Option<BTreeSet<u32>> {
    let mut pending = VecDeque::from([start]);
    let mut members = BTreeSet::from([start]);
    while let Some(id) = pending.pop_front() {
        for &next in row(id).into_iter().flat_map(|row| &row.neighbours) {
            if next != skip && members.insert(next) {
                if members.len() > MAX_GRAPH_NODES {
                    return None;
                }
                pending.push_back(next);
            }
        }
    }
    Some(members)
}

impl RouteSync {
    pub(super) fn capture_initial(
        &self,
        peer: u32,
        request: &SyncRouteRequest,
        first: bool,
    ) -> (Received, Option<Vec<Item>>) {
        let mut seen = Received::default();
        for info in &request.peer_infos {
            if info.peer_id != self.id() && info.version != 0 && self.admits(info) {
                seen.infos
                    .insert(info.peer_id, (info.route_id, info.version));
            }
        }
        let Some(graph) = request
            .conn_graph
            .as_ref()
            .filter(|_| !request.graph_dropped)
        else {
            return (seen, None);
        };
        seen.rows.extend(graph.peers.iter().copied());
        if seen.rows.len() != graph.peers.len() {
            seen.rows.clear();
            return (seen, None);
        }
        let full = if first && request.skipped_infos == 0 {
            same_batch_snapshot(graph, &seen, peer, self.id())
        } else {
            None
        };
        (seen, full)
    }

    pub(super) fn record_initial(&mut self, peer: u32, batch: (Received, Option<Vec<Item>>)) {
        let (seen, first_full) = batch;
        let own = self.id();
        let Some(proof) = self
            .sessions
            .get_mut(&peer)
            .and_then(|s| s.initial.as_mut())
        else {
            return;
        };
        let infos = &self.infos;
        let rows = &self.rows;
        let valid_info = |id: &u32, route_id, version| {
            infos.get(id).is_some_and(|known| {
                known.info.route_id == route_id && known.info.version >= version
            })
        };
        let first_full = first_full.filter(|_| {
            seen.rows.iter().all(|(id, &version)| {
                *id == own
                    || (rows.get(id).is_some_and(|row| row.version >= version)
                        && seen
                            .infos
                            .get(id)
                            .is_some_and(|&(rid, version)| valid_info(id, rid, version)))
            })
        });
        proof
            .received
            .infos
            .retain(|id, (route, version)| valid_info(id, *route, *version));
        proof.received.rows.retain(|id, _| rows.contains_key(id));
        for (id, (route_id, version)) in seen.infos {
            if valid_info(&id, route_id, version) {
                let entry = proof
                    .received
                    .infos
                    .entry(id)
                    .or_insert((route_id, version));
                entry.1 = entry.1.max(version);
            }
        }
        for (id, version) in seen.rows {
            if version != 0 && rows.get(&id).is_some_and(|known| known.version >= version) {
                let entry = proof.received.rows.entry(id).or_default();
                *entry = (*entry).max(version);
            }
        }
        if !proof.saw_request {
            proof.saw_request = true;
            proof.first_full = first_full;
        }
    }
}

fn same_batch_snapshot(
    graph: &ConnGraph,
    seen: &Received,
    start: u32,
    skip: u32,
) -> Option<Vec<Item>> {
    let mut rows: BTreeMap<_, _> = seen
        .rows
        .iter()
        .map(|(&id, &version)| {
            let neighbours = BTreeSet::new();
            (
                id,
                Row {
                    version,
                    neighbours,
                },
            )
        })
        .collect();
    for &(from, to) in &graph.edges {
        let &(from, _) = graph.peers.get(from)?;
        let &(to, _) = graph.peers.get(to)?;
        rows.get_mut(&from)?.neighbours.insert(to);
    }
    if rows
        .iter()
        .any(|(id, row)| *id != skip && (row.version == 0 || !seen.infos.contains_key(id)))
    {
        return None;
    }
    reachable(start, skip, |id| rows.get(&id))?
        .into_iter()
        .map(|id| Some(item(id, *seen.infos.get(&id)?, rows.get(&id)?)))
        .collect()
}

/// The longest encoded connection graph of `n` nodes, by the bitmap form:
/// each node item at most 14 bytes, the bitmap `n²` bits, and the field
/// headers.
pub(super) fn graph_bound(n: usize) -> usize {
    n * 14 + (n * n).div_ceil(8) + 16
}

/// How many of the `ordered` rows a connection graph of at most `budget`
/// bytes, [`MAX_GRAPH_NODES`] nodes and [`MAX_GRAPH_EDGES`] edges holds,
/// counting the placeholder nodes their neighbours add.
pub(super) fn graph_rows_within(ordered: &[(u32, &Row)], budget: usize) -> usize {
    let mut nodes: BTreeSet<u32> = BTreeSet::new();
    let mut edges = 0usize;
    for (kept, (id, row)) in ordered.iter().enumerate() {
        let added = std::iter::once(id)
            .chain(&row.neighbours)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter(|node| !nodes.contains(node))
            .count();
        let total = nodes.len() + added;
        let edges_after = edges + row.neighbours.len();
        if total > MAX_GRAPH_NODES || edges_after > MAX_GRAPH_EDGES || graph_bound(total) > budget {
            return kept;
        }
        nodes.insert(*id);
        nodes.extend(row.neighbours.iter().copied());
        edges = edges_after;
    }
    ordered.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;

    fn info(peer_id: u32) -> RoutePeerInfo {
        RoutePeerInfo {
            peer_id,
            route_id: u64::from(peer_id),
            version: 1,
            ..Default::default()
        }
    }

    fn fixture(now: Instant) -> RouteSync {
        let mut own = info(1);
        own.profile_auto_addrs.ipv4 = Some(("192.0.2.2".parse().unwrap(), 29));
        let mut sync = RouteSync::new(own, now);
        sync.enable_profile_sync();
        sync.neighbour_up(2, &SystemRandom::new(), now).unwrap();
        sync.sessions.get_mut(&2).unwrap().mine = 42;
        sync
    }

    fn receive(sync: &mut RouteSync, session: u64, ids: &[u32], graph: bool, now: Instant) {
        let request = SyncRouteRequest {
            my_peer_id: 2,
            my_session_id: session,
            peer_infos: ids.iter().copied().map(info).collect(),
            conn_graph: graph.then_some(ConnGraph {
                peers: vec![(2, 1), (3, 1)],
                edges: vec![(0, 1)],
            }),
            ..Default::default()
        };
        sync.on_request(2, request, now);
    }

    fn ack(sync: &mut RouteSync, remote: u64, now: Instant) {
        let batch = sync.poll(now, (0, 0)).into_iter().next().unwrap();
        let response = SyncRouteResponse {
            session_id: remote,
            ..Default::default()
        };
        sync.on_response(2, batch.id, Ok(response), &SystemRandom::new(), now)
            .unwrap();
    }

    #[test]
    fn local_restarts_reject_old_snapshots_and_keep_retired_remote_sessions() {
        let now = Instant::now();
        let mut sync = fixture(now);
        receive(&mut sync, 7, &[2], false, now);
        receive(&mut sync, 8, &[2], false, now);
        let mut pair = sync.snapshot_request(2).unwrap();
        let snapshot = Snapshot {
            sessions: pair,
            items: Some(vec![Item {
                peer_id: 2,
                route_id: 2,
                route_version: 1,
                conn_version: 1,
            }]),
        };
        sync.accept_snapshot(2, snapshot.clone());
        assert!(sync.snapshot_request(2).is_none());

        let session = sync.sessions.get_mut(&2).unwrap();
        session.restart_local(pair.requester);
        pair.requester += 1;
        sync.accept_snapshot(2, snapshot);
        receive(&mut sync, 7, &[2], false, now);
        assert_eq!(sync.snapshot_request(2), Some(pair));

        sync.invalidate_profile_peer(2);
        receive(&mut sync, 7, &[2], false, now);
        pair.requester += 1;
        assert_eq!(sync.snapshot_request(2), Some(pair));
    }

    #[test]
    fn retired_remote_sessions_evict_oldest_instead_of_refusing_the_neighbour() {
        let now = Instant::now();
        let mut sync = fixture(now);
        let first = 1_000_000_007u64;
        let total = (MAX_GRAPH_NODES + 10) as u64;
        for n in 0..total {
            receive(&mut sync, first + n, &[2], false, now);
        }
        let current = first + total;
        receive(&mut sync, current, &[2], false, now);

        // A fresh session is accepted and ordinary sync proceeds.
        let pair = sync.snapshot_request(2).unwrap();
        assert_eq!(pair.responder, current);
        assert!(sync.can_bind_profile_link(2, current + 1, true));
        let answer = sync.on_request(
            2,
            SyncRouteRequest {
                my_peer_id: 2,
                my_session_id: current + 1,
                peer_infos: vec![info(2)],
                ..Default::default()
            },
            now,
        );
        assert_ne!(answer.error, Some(sync_error::STOPPED));

        // A recently retired number is still refused, the evicted oldest is not.
        assert!(sync.sessions[&2].stale_initial(current - 1));
        assert!(!sync.sessions[&2].stale_initial(first));

        // Memory stays bounded.
        let retired = &sync.sessions[&2].initial.as_ref().unwrap().retired;
        assert_eq!(retired.order.len(), MAX_GRAPH_NODES);
        assert_eq!(retired.set.len(), MAX_GRAPH_NODES);
    }

    #[test]
    fn invalidating_the_peer_keeps_retired_numbers_without_refusing_it() {
        let now = Instant::now();
        let mut sync = fixture(now);
        for n in 0..(MAX_GRAPH_NODES as u64 + 3) {
            receive(&mut sync, 100 + n, &[2], false, now);
        }
        let last = 100 + MAX_GRAPH_NODES as u64 + 3;
        receive(&mut sync, last, &[2], false, now);
        sync.invalidate_profile_peer(2);
        assert!(sync.sessions[&2].stale_initial(last - 1));
        assert_eq!(sync.snapshot_request(2).unwrap().responder, last);
    }

    #[test]
    fn enabling_profile_sync_rotates_existing_sessions_once() {
        let now = Instant::now();
        let mut sync = RouteSync::new(info(1), now);
        sync.neighbour_up(2, &SystemRandom::new(), now).unwrap();
        receive(&mut sync, 7, &[2], false, now);
        ack(&mut sync, 7, now);
        let previous = sync.sessions[&2].mine;

        sync.enable_profile_sync();
        let pair = sync.snapshot_request(2).unwrap();
        assert_eq!(pair.requester, previous.wrapping_add(1));
        assert_eq!(pair.responder, 7);
        sync.snapshot_unsupported(2, pair);

        sync.enable_profile_sync();
        assert_eq!(sync.sessions[&2].mine, pair.requester);
        assert!(sync.snapshot_request(2).is_none());
    }

    #[test]
    fn both_batch_orders_complete_the_first_manifest_and_late_sessions_do_not() {
        for info_first in [false, true] {
            let now = Instant::now();
            let mut sync = fixture(now);
            receive(&mut sync, 7, &[2], false, now);
            ack(&mut sync, 7, now);
            let sessions = sync.snapshot_request(2).unwrap();
            let items = [2, 3].map(|peer_id| Item {
                peer_id,
                route_id: u64::from(peer_id),
                route_version: 1,
                conn_version: 1,
            });
            for manifest in [&items[..], &items[..1]] {
                let items = Some(manifest.to_vec());
                sync.accept_snapshot(2, Snapshot { sessions, items });
            }
            assert!(!sync.initial_sync_ready());
            let infos: &[_] = if info_first { &[3] } else { &[] };
            receive(&mut sync, 7, infos, !info_first, now);
            assert!(!sync.initial_sync_ready());
            let infos: &[_] = if info_first { &[] } else { &[3] };
            receive(&mut sync, 7, infos, info_first, now);
            assert!(sync.initial_sync_ready());
            let replacement = SyncRouteRequest {
                my_peer_id: 2,
                my_session_id: 7,
                conn_graph: Some(ConnGraph {
                    peers: vec![(2, 2), (4, 0)],
                    edges: vec![(0, 1)],
                }),
                ..Default::default()
            };
            sync.on_request(2, replacement, now);
            assert!(!sync.initial_sync_ready());
            assert_eq!(sync.snapshot_request(2), Some(sessions));
            receive(&mut sync, 8, &[2], false, now);
            receive(&mut sync, 7, &[2, 3], true, now);
            assert_eq!(sync.snapshot_request(2).unwrap().responder, 8);
            assert!(!sync.initial_sync_ready());
        }
    }

    #[test]
    fn original_peer_requires_attestation_and_one_complete_initial_batch() {
        for complete in [false, true] {
            let now = Instant::now();
            let mut sync = fixture(now);
            let ids: &[_] = if complete { &[2, 3] } else { &[2] };
            receive(&mut sync, 7, ids, true, now);
            let pair = sync.snapshot_request(2).unwrap();
            sync.snapshot_unsupported(2, pair);
            ack(&mut sync, 7, now);
            assert!(!sync.initial_sync_ready());
            sync.attest_i22(2, pair);
            receive(&mut sync, 7, &[2, 3], true, now);
            assert_eq!(sync.initial_sync_ready(), complete);
        }
    }

    #[test]
    fn snapshot_skips_the_requester_and_requires_complete_directed_rows() {
        let now = Instant::now();
        let mut sync = fixture(now);
        receive(&mut sync, 7, &[2], true, now);
        let pair = sync.snapshot_request(2).unwrap();
        let sessions = Sessions {
            requester: pair.responder,
            responder: pair.requester,
        };
        let items = |sync: &RouteSync| sync.snapshot_response(2, sessions).unwrap().items;
        assert!(sync.snapshot_response(2, pair).is_none());
        assert_eq!(items(&sync).unwrap()[0].peer_id, 1);
        sync.own_row.neighbours.insert(3);
        assert!(items(&sync).is_none());
        receive(&mut sync, 7, &[3], false, now);
        assert_eq!(items(&sync).unwrap().len(), 2);
        sync.rows.remove(&3);
        assert!(items(&sync).is_none());
    }
}
