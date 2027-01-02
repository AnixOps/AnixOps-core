//! Publishing candidate sets, reflection and the periodic sweep.

use mesh_native_core::MonoMs;

use super::candidate_set::{
    Candidate, CandidateKind, CandidateSet, SetRejection, CANDIDATE_SET, DEFAULT_TTL_SECS,
};
use super::coordinator::Nat;
use super::filter::Rejection;
use super::path::{PathAction, PathState, PathView};
use super::predict::predicted_from_reflexive;
use super::reflect::{REFLECT_REQ, REFLECT_RESP};
use super::traversal::ACTIVE_MS;
use crate::{Env, Manager, PeerDirectory};

/// How often held peers are looked at while there is traffic.
const SWEEP_MS: u64 = 500;
const REFLECT_MS: u64 = 60_000;

impl Nat {
    /// This node's signed candidate set, for the control plane to carry
    /// (§8.4 point 1). After handing it over, call [`Self::published_to`].
    pub fn local_set<D: PeerDirectory>(
        &mut self,
        manager: &Manager<'_, D>,
        env: &Env<'_>,
    ) -> Option<Vec<u8>> {
        // Rising, and carrying the time, without anything stored.
        self.own_seq = self.own_seq.saturating_add(1).max(manager.wall_ms(env));
        let set = CandidateSet {
            node_id: manager.node_id(),
            seq: self.own_seq,
            ttl_secs: DEFAULT_TTL_SECS,
            candidates: self.own.clone(),
        };
        let host = &self.host;
        set.encode(&manager.directory().network_id(), |message| {
            host.sign(message)
        })
    }

    /// A candidate set from any channel. Its signature decides who published
    /// it, and only that node is probed (§8.8 rule 3).
    pub fn import_set<D: PeerDirectory>(
        &mut self,
        manager: &Manager<'_, D>,
        env: &Env<'_>,
        bytes: &[u8],
    ) -> Result<(), SetRejection> {
        let claimed = CandidateSet::parse(bytes).ok_or(SetRejection::Malformed)?;
        let node = claimed.node_id;
        let keys = if node != manager.node_id() && manager.directory().peer(node).is_some() {
            self.host.sign_keys(node)
        } else {
            Vec::new()
        };
        let network_id = manager.directory().network_id();
        let set = self
            .store
            .accept(bytes, &network_id, manager.wall_ms(env), &keys)?;
        let mut candidates = Vec::new();
        for candidate in &set.candidates {
            match self.filter.check(candidate) {
                Ok(()) => candidates.push(*candidate),
                Err(Rejection::Tunnel) => self.count_tunnelled(),
                Err(_) => {}
            }
        }
        // Ports guessed from two reflexive candidates join any the peer guessed
        // itself; both belong to the second phase (§8.6).
        let mut guessed =
            predicted_from_reflexive(&candidates, self.config.profile.predicted_ports());
        // A guess can reach a port that no candidate may name.
        guessed.retain(|&address| {
            let kind = CandidateKind::Predicted;
            self.filter.check(&Candidate { kind, address }).is_ok()
        });
        let (listed, ordinary): (Vec<Candidate>, Vec<Candidate>) = candidates
            .into_iter()
            .partition(|candidate| candidate.kind == CandidateKind::Predicted);
        let predicted = listed
            .into_iter()
            .map(|candidate| candidate.address)
            .chain(guessed)
            .collect();
        let addresses = ordinary
            .into_iter()
            .map(|candidate| candidate.address)
            .collect();
        let low_power = self.config.low_power || self.host.low_power(node);
        let lifetime = u64::from(set.ttl_secs) * 1000;
        self.engine
            .expire_at(node, MonoMs(env.now.0.saturating_add(lifetime)));
        self.engine
            .set_candidates(env.now, node, addresses, predicted, low_power);
        self.next_sweep = env.now;
        Ok(())
    }

    /// Whether the control message is one of this layer's.
    pub(super) fn takes(&self, body: &[u8]) -> bool {
        matches!(
            body.first(),
            Some(&CANDIDATE_SET | &REFLECT_REQ | &REFLECT_RESP)
        )
    }

    pub(super) fn on_control<D: PeerDirectory>(
        &mut self,
        manager: &mut Manager<'_, D>,
        env: &mut Env<'_>,
        (node, relayed): (u32, bool),
        body: &[u8],
    ) {
        match body.first() {
            Some(&CANDIDATE_SET) => {
                // A bad set is dropped without an answer.
                let _ = self.import_set(manager, env, body);
            }
            // Reflection speaks about the link session only.
            Some(&REFLECT_REQ) if !relayed && self.config.reflect_service => {
                let Some(source) = manager.link_address(env.now, node) else {
                    return;
                };
                if let Some(reply) = self.reflect_server.answer(env.now, node, body, source) {
                    let _ = manager.send_control(env, node, &reply);
                }
            }
            Some(&REFLECT_RESP) if !relayed => {
                if self.reflect_client.response(node, body) {
                    self.local.reflexive = self.reflect_client.addresses();
                    self.refresh_own();
                }
            }
            _ => {}
        }
    }

    /// Two reflectors saw this node on different ports (§8.6).
    pub fn hard_nat(&self) -> bool {
        self.reflect_client.hard_nat()
    }

    /// Runs every timer. Call it at [`Self::next_deadline`].
    pub fn tick<D: PeerDirectory>(&mut self, manager: &mut Manager<'_, D>, env: &mut Env<'_>) {
        if env.now >= self.next_sweep {
            self.next_sweep = MonoMs(env.now.0.saturating_add(SWEEP_MS));
            self.sweep(manager, env);
        }
        self.send_probes(manager, env);
    }

    /// Nothing runs while no peer has had traffic for a minute (§8.8).
    pub fn next_deadline<D: PeerDirectory>(
        &self,
        manager: &Manager<'_, D>,
        now: MonoMs,
    ) -> Option<MonoMs> {
        let busy = manager
            .latest_data()
            .is_some_and(|at| now.0.saturating_sub(at.0) < ACTIVE_MS);
        let sweep = busy.then_some(self.next_sweep);
        sweep
            .into_iter()
            .chain(self.engine.next_deadline(now))
            .min()
    }

    fn sweep<D: PeerDirectory>(&mut self, manager: &mut Manager<'_, D>, env: &mut Env<'_>) {
        let held = manager.held_peers();
        for node in self.paths.nodes() {
            if !held.contains(&node) {
                self.forget(node);
            }
        }
        for node in held {
            let last = manager.last_data(node);
            // Probing looks for a path only where there is no direct one.
            // A detour off a live direct link is routing's choice, not a path
            // to look for.
            let apart = !manager.has_session(env.now, node)
                || (manager.relay_hop(env.now, node).is_some() && !manager.detoured(env.now, node));
            match last {
                Some(at) if apart => self.engine.traffic(at, node),
                _ => self.engine.rest(node),
            }
            self.switch_path(manager, env, node);
            let active = last.is_some_and(|at| env.now.0.saturating_sub(at.0) < ACTIVE_MS);
            if self.foreground && active {
                self.publish(manager, env, node);
            }
        }
        self.ask_reflectors(manager, env);
    }

    fn view<D: PeerDirectory>(
        &mut self,
        manager: &mut Manager<'_, D>,
        env: &Env<'_>,
        node: u32,
    ) -> PathView {
        let relay_heard = manager.relay_heard(node);
        let is_direct = manager.relay_hop(env.now, node).is_none();
        if let Some(hop) = manager.relay_hop(env.now, node) {
            self.hops.insert(node, hop);
        }
        let hop = self
            .hops
            .get(&node)
            .copied()
            .or(relay_heard.map(|(hop, _)| hop));
        PathView {
            hop,
            relay_alive: hop.is_some_and(|hop| manager.link_up(env.now, hop)),
            direct_heard: manager.direct_heard(node),
            relay_heard: relay_heard.map(|(_, at)| at),
            is_direct,
            traffic: manager.last_data(node),
            relay_cost_ms: self.host.relay_cost_ms(node),
        }
    }

    fn switch_path<D: PeerDirectory>(
        &mut self,
        manager: &mut Manager<'_, D>,
        env: &mut Env<'_>,
        node: u32,
    ) {
        // The next hop decides until it is taken back (§10).
        if manager.detoured(env.now, node) {
            self.paths.forget(node);
            return;
        }
        let state = self.paths.state(node);
        if !manager.has_session(env.now, node) {
            // The session that moved is gone, and with it the proof that the
            // address still answers: the next handshake takes the relay again.
            if matches!(state, PathState::Direct { .. }) && self.hop_up(manager, env, node) {
                self.leave_direct(manager, env, node);
            }
            return;
        }
        let address = match state {
            PathState::Relay => {
                // A verified address that nothing uses, because it stopped
                // answering or the session came up through the relay after all.
                self.engine.failed(env.now, node);
                None
            }
            PathState::Settling { address, .. } | PathState::Direct { address, .. } => {
                Some(address)
            }
        };
        // The exclusions or the routing table may have changed since (§8.2
        // points 5 and 6).
        if address.is_some_and(|address| !self.reachable(address)) {
            self.leave_direct(manager, env, node);
            return;
        }
        let view = self.view(manager, env, node);
        match self.paths.check(env.now, node, view) {
            Some(PathAction::Ping { node, address }) => {
                if self.engine.admit_keepalive(env.now, node, address) {
                    let tx_id = self.engine.track(env.now, node, address, &mut *env.entropy);
                    manager.addr_ping(env, node, address, tx_id, false);
                }
            }
            Some(PathAction::UseDirect { node, address }) => {
                if !manager.use_direct(env, node, address) {
                    self.paths.forget(node);
                }
            }
            Some(PathAction::UseRelay { node, hop }) => {
                if manager.use_relay(env, node, hop) {
                    // Probing starts over (§8.7 point 3).
                    self.engine.restart(env.now, Some(node));
                }
            }
            None => {}
        }
    }

    /// Whether the relay `node` was last reached through has its link up.
    fn hop_up<D: PeerDirectory>(
        &self,
        manager: &mut Manager<'_, D>,
        env: &Env<'_>,
        node: u32,
    ) -> bool {
        let hop = self.hops.get(&node).copied();
        hop.is_some_and(|hop| manager.link_up(env.now, hop))
    }

    /// Gives up the direct address of `node`, for the relay if that is up.
    fn leave_direct<D: PeerDirectory>(
        &mut self,
        manager: &mut Manager<'_, D>,
        env: &mut Env<'_>,
        node: u32,
    ) {
        let direct = matches!(self.paths.state(node), PathState::Direct { .. });
        let up = self.hop_up(manager, env, node);
        self.paths.forget(node);
        self.engine.restart(env.now, Some(node));
        if let Some(&hop) = self.hops.get(&node).filter(|_| direct && up) {
            manager.use_relay(env, node, hop);
        }
    }

    fn publish<D: PeerDirectory>(
        &mut self,
        manager: &mut Manager<'_, D>,
        env: &mut Env<'_>,
        node: u32,
    ) {
        // An empty list still tells the peer to expect probes.
        if !self.publish_due(env.now, node) || !manager.has_session(env.now, node) {
            return;
        }
        let Some(set) = self.local_set(manager, env) else {
            return;
        };
        if manager.send_control(env, node, &set).is_ok() {
            self.published_to(env.now, node);
        }
    }

    fn ask_reflectors<D: PeerDirectory>(
        &mut self,
        manager: &mut Manager<'_, D>,
        env: &mut Env<'_>,
    ) {
        for reflector in self.reflectors.clone() {
            let recent = self
                .asked
                .get(&reflector)
                .is_some_and(|at| env.now.0.saturating_sub(at.0) < REFLECT_MS);
            // Over a direct link session only (§8.3).
            if recent || manager.link_address(env.now, reflector).is_none() {
                continue;
            }
            let request = self
                .reflect_client
                .request(env.now, reflector, &mut *env.entropy);
            if let Some(request) = request {
                if manager.send_control(env, reflector, &request).is_ok() {
                    self.asked.insert(reflector, env.now);
                }
            }
        }
    }
}
