//! Joins the probing parts to a [`Manager`].
//!
//! Give it every datagram through [`Nat::handle_datagram`], every manager event
//! through [`Nat::handle_event`] and call [`Nat::tick`] at
//! [`Nat::next_deadline`]. Its datagrams leave through the manager's outputs.
//! The manager needs `probe_events` on and the same probe profile.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use mesh_native_core::MonoMs;
use mesh_native_graph::{Lookup, Snapshot, TransitionKind, VerifiedGraph};

use super::budget::{ProbeProfile, ReplyWindow};
use super::candidate_set::{Candidate, CandidateStore};
use super::candidates::{LocalCandidates, LocalSources};
use super::filter::{CandidateFilter, Exclusions, Net};
use super::path::{PathState, PathSupervisor};
use super::probe::{Probe, ProbeKind};
use super::reflect::{ReflectClient, ReflectServer};
use super::region::RegionResponder;
use super::responder::{ProbeResponder, Received};
use super::traversal::{Send as ProbeSend, Traversal, Verified};
use crate::{Env, Event, Manager, PeerDirectory};

/// A set is sent again before it expires.
const REPUBLISH_MS: u64 = 60_000;
/// At most one set per peer in this time.
const PUBLISH_GAP_MS: u64 = 1_000;

#[derive(Clone, Copy, Debug, Default)]
pub struct NatConfig {
    pub profile: ProbeProfile,
    /// This node's certificate carries the `reflect` capability (§8.3).
    pub reflect_service: bool,
    /// This node's certificate has the `border` role (§8.9).
    pub region_responder: bool,
    /// This node's certificate carries `low_power` (§8.8).
    pub low_power: bool,
}

/// What only the host knows.
pub trait NatHost {
    /// An Ed25519 signature with this node's signing key.
    fn sign(&self, message: &[u8]) -> [u8; 64];
    /// `sign_pub` of an enabled, unrevoked member, and `prev_sign_pub` during a
    /// rotation. [`graph_sign_keys`] reads them from a graph.
    fn sign_keys(&self, node: u32) -> Vec<[u8; 32]>;
    /// Whether the routing table sends `address` into a virtual interface.
    fn via_tunnel(&self, address: IpAddr) -> bool;
    /// The measured round trip of the relay path to `node`.
    fn relay_cost_ms(&self, _node: u32) -> Option<u32> {
        None
    }
    /// The member carries the `low_power` capability.
    fn low_power(&self, _node: u32) -> bool {
        false
    }
}

/// The signing keys of `node` in an adopted graph.
pub fn graph_sign_keys(snapshot: &Snapshot, node: u32) -> Vec<[u8; 32]> {
    if !snapshot
        .active_members()
        .any(|record| record.node_id == node)
    {
        return Vec::new();
    }
    let Lookup::Present(record) = snapshot.lookup(node) else {
        return Vec::new();
    };
    let current = record.native.iter().map(|native| native.sign_pub);
    let previous = VerifiedGraph::transitions(snapshot, node)
        .iter()
        .filter_map(|transition| match transition.kind {
            TransitionKind::Rotation { prev_sign_pub, .. } => Some(prev_sign_pub),
            TransitionKind::Renewal => None,
        });
    current.chain(previous).collect()
}

/// The virtual subnets of every region and the enabled advertised prefixes of
/// the loaded members (§8.2 point 5). The host adds its other networks and
/// interface routes.
pub fn graph_exclusions(snapshot: &Snapshot) -> Vec<Net> {
    let regions = snapshot.regions().iter().flat_map(|region| &region.subnets);
    let advertised = snapshot
        .active_members()
        .filter_map(|record| record.native.as_ref())
        .flat_map(|native| &native.enabled_advertise);
    regions.chain(advertised).map(Net::from).collect()
}

/// Probing, candidate exchange and path switching for one network.
pub struct Nat {
    pub(super) config: NatConfig,
    pub(super) host: Box<dyn NatHost + std::marker::Send>,
    pub(super) filter: CandidateFilter,
    pub(super) local: LocalCandidates,
    /// The published list.
    pub(super) own: Vec<Candidate>,
    /// Counts the changes of the list.
    own_version: u64,
    pub(super) own_seq: u64,
    pub(super) engine: Traversal,
    pub(super) paths: PathSupervisor,
    pub(super) store: CandidateStore,
    pub(super) responder: ProbeResponder,
    /// Supplement budgets of sessions (§8.1A point 1).
    windows: BTreeMap<u32, ReplyWindow>,
    region: RegionResponder,
    pub(super) reflect_server: ReflectServer,
    pub(super) reflect_client: ReflectClient,
    pub(super) reflectors: Vec<u32>,
    pub(super) asked: BTreeMap<u32, MonoMs>,
    /// When a list last went to each peer, and which version of it.
    published: BTreeMap<u32, (MonoMs, u64)>,
    /// The relay each peer was reached through.
    pub(super) hops: BTreeMap<u32, u32>,
    pub(super) foreground: bool,
    pub(super) next_sweep: MonoMs,
    tunnelled: u64,
}

impl Nat {
    pub fn new<D: PeerDirectory>(
        config: NatConfig,
        host: Box<dyn NatHost + std::marker::Send>,
        manager: &Manager<'_, D>,
        env: &mut Env<'_>,
    ) -> Self {
        let network_id = manager.directory().network_id();
        Self {
            engine: Traversal::new(config.profile),
            responder: ProbeResponder::new(
                config.profile,
                network_id,
                manager.node_id(),
                &mut *env.entropy,
            ),
            config,
            host,
            filter: CandidateFilter::default(),
            local: LocalCandidates::default(),
            own: Vec::new(),
            own_version: 0,
            own_seq: 0,
            paths: PathSupervisor::default(),
            store: CandidateStore::default(),
            windows: BTreeMap::new(),
            region: RegionResponder::default(),
            reflect_server: ReflectServer::default(),
            reflect_client: ReflectClient::default(),
            reflectors: Vec::new(),
            asked: BTreeMap::new(),
            published: BTreeMap::new(),
            hops: BTreeMap::new(),
            foreground: true,
            next_sweep: MonoMs(0),
            tunnelled: 0,
        }
    }

    /// Candidates dropped because they lead into a tunnel: the
    /// `candidate_via_tunnel` counter.
    pub fn candidate_via_tunnel(&self) -> u64 {
        self.tunnelled
    }

    /// The prefixes nothing may be probed in, and the on-link prefixes of the
    /// physical interfaces. Call it whenever either changes.
    pub fn set_filter(&mut self, excluded: Exclusions, on_link: Vec<Net>) {
        self.filter = CandidateFilter { excluded, on_link };
        self.refresh_own();
    }

    /// The interface addresses and listening ports (§8.2).
    pub fn set_local(&mut self, sources: LocalSources) {
        self.local.sources = sources;
        self.refresh_own();
    }

    /// External addresses from the port mapping client, empty when lost.
    pub fn set_mapped(&mut self, mapped: Vec<SocketAddr>) {
        self.local.mapped = mapped;
        self.refresh_own();
    }

    /// The members with `reflect` to ask, at least two to tell a hard NAT.
    pub fn set_reflectors(&mut self, reflectors: Vec<u32>) {
        self.reflectors = reflectors;
    }

    /// Where the session with `node` stands.
    pub fn path_state(&self, node: u32) -> PathState {
        self.paths.state(node)
    }

    /// No foreground traffic or low-power mode: nothing new is started (§8.8).
    pub fn set_foreground(&mut self, foreground: bool) {
        self.foreground = foreground;
        self.engine.set_paused(!foreground);
    }

    /// The network changed, as from Wi-Fi to cellular: observations are stale,
    /// and active peers are tried again.
    pub fn network_changed(&mut self, env: &Env<'_>) {
        self.reflect_client.clear();
        self.asked.clear();
        self.local.reflexive.clear();
        self.own_version = self.own_version.saturating_add(1);
        self.engine.restart(env.now, None);
        self.refresh_own();
        self.next_sweep = env.now;
    }

    /// The graph or this node's own identity changed: cached secrets and
    /// removed peers go.
    pub fn directory_changed<D: PeerDirectory>(&mut self, manager: &Manager<'_, D>) {
        self.responder.forget_keys();
        let directory = manager.directory();
        for node in self.paths.nodes() {
            if directory.peer(node).is_none() {
                self.forget(node);
            }
        }
    }

    /// The control plane or a session took this node's set to `node`.
    pub fn published_to(&mut self, now: MonoMs, node: u32) {
        self.published.insert(node, (now, self.own_version));
        self.engine.published(node);
        self.next_sweep = now;
    }

    /// A changed list goes out within a second or two (§8.2 point 4), an
    /// unchanged one again before it expires.
    pub(super) fn publish_due(&self, now: MonoMs, node: u32) -> bool {
        self.published.get(&node).is_none_or(|&(at, version)| {
            let since = now.0.saturating_sub(at.0);
            since >= REPUBLISH_MS || (version != self.own_version && since >= PUBLISH_GAP_MS)
        })
    }

    pub(super) fn forget(&mut self, node: u32) {
        self.engine.forget(node);
        self.paths.forget(node);
        self.windows.remove(&node);
        self.published.remove(&node);
        self.hops.remove(&node);
        self.asked.remove(&node);
    }

    pub(super) fn refresh_own(&mut self) {
        let (own, tunnelled) = self.local.gather(&self.filter.excluded);
        self.tunnelled = self.tunnelled.saturating_add(tunnelled);
        if own != self.own {
            self.own = own;
            // Everyone gets the new list, paced by the sweep.
            self.own_version = self.own_version.saturating_add(1);
        }
    }

    /// Whether `address` may be sent to at all.
    pub(super) fn reachable(&mut self, address: SocketAddr) -> bool {
        let ip = address.ip();
        let tunnel = self.filter.excluded.covers(ip) || self.host.via_tunnel(ip);
        if tunnel {
            self.tunnelled = self.tunnelled.saturating_add(1);
        }
        !tunnel
    }

    pub(super) fn count_tunnelled(&mut self) {
        self.tunnelled = self.tunnelled.saturating_add(1);
    }

    /// One datagram of the carrier, probes included.
    pub fn handle_datagram<D: PeerDirectory>(
        &mut self,
        manager: &mut Manager<'_, D>,
        env: &mut Env<'_>,
        from: SocketAddr,
        datagram: &[u8],
    ) {
        match datagram.first() {
            Some(5) => self.on_probe(manager, env, from, datagram),
            Some(6) => self.on_region_probe(manager, env, from, datagram),
            _ => manager.handle_datagram(env, from, datagram),
        }
    }

    /// Takes the events of the probing layer and returns the others.
    pub fn handle_event<D: PeerDirectory>(
        &mut self,
        manager: &mut Manager<'_, D>,
        env: &mut Env<'_>,
        event: Event,
    ) -> Option<Event> {
        match event {
            Event::DirectPing {
                peer,
                from,
                supplement,
            } => self.on_direct_ping(manager, env, (peer, from), supplement),
            Event::DirectPong {
                peer, from, tx_id, ..
            } => self.on_pong(manager, env, peer, from, tx_id),
            Event::Control {
                peer,
                relayed,
                body,
            } if self.takes(&body) => self.on_control(manager, env, (peer, relayed), &body),
            Event::AttemptFailed { peer } => {
                // A probed address that takes no handshake is probed anew.
                self.engine.failed(env.now, peer);
                return Some(event);
            }
            other => return Some(other),
        }
        None
    }

    fn on_direct_ping<D: PeerDirectory>(
        &mut self,
        manager: &mut Manager<'_, D>,
        env: &mut Env<'_>,
        (node, from): (u32, SocketAddr),
        supplement: bool,
    ) {
        if !self.reachable(from) {
            return;
        }
        let verified = self.engine.on_ping(env.now, node, from);
        // One supplementary ping opens the other direction (§8.5 point 3).
        if !supplement
            && self
                .windows
                .entry(node)
                .or_default()
                .admit_supplement(env.now, from)
            && manager.replies_mut().admit_supplement(env.now)
        {
            let tx_id = self.engine.track(env.now, node, from, &mut *env.entropy);
            manager.addr_ping(env, node, from, tx_id, true);
        }
        self.on_verified(manager, env, verified);
    }

    fn on_pong<D: PeerDirectory>(
        &mut self,
        manager: &mut Manager<'_, D>,
        env: &mut Env<'_>,
        node: u32,
        from: SocketAddr,
        tx_id: u64,
    ) {
        let verified = self.engine.on_pong(env.now, node, from, tx_id);
        if let Some(rtt) = self.engine.round_trip(node, from) {
            self.paths.answered(env.now, node, from, rtt);
        }
        self.on_verified(manager, env, verified);
    }

    fn on_verified<D: PeerDirectory>(
        &mut self,
        manager: &mut Manager<'_, D>,
        env: &mut Env<'_>,
        verified: Option<Verified>,
    ) {
        let Some(Verified {
            node,
            address,
            rtt_ms,
        }) = verified
        else {
            return;
        };
        if !manager.has_session(env.now, node) {
            manager.set_probed_endpoint(env, node, address);
            manager.connect(env, node);
            return;
        }
        manager.mark_verified(node, address.ip());
        if manager.detoured(env.now, node) {
            return;
        }
        if let Some(hop) = manager.relay_hop(env.now, node) {
            self.hops.insert(node, hop);
            self.paths.verified(env.now, node, address, rtt_ms);
            self.next_sweep = env.now;
        }
    }

    /// Sends the probes the engine has due, inside a session where there is one.
    pub(super) fn send_probes<D: PeerDirectory>(
        &mut self,
        manager: &mut Manager<'_, D>,
        env: &mut Env<'_>,
    ) {
        for ProbeSend { node, to, tx_id } in self.engine.poll(env.now, &mut *env.entropy) {
            if !self.reachable(to) {
                continue;
            }
            if manager.has_session(env.now, node) {
                manager.addr_ping(env, node, to, tx_id, false);
            } else {
                self.send_sessionless(manager, env, (node, to), tx_id, ProbeKind::Ping);
            }
        }
    }

    fn send_sessionless<D: PeerDirectory>(
        &mut self,
        manager: &mut Manager<'_, D>,
        env: &mut Env<'_>,
        (node, to): (u32, SocketAddr),
        tx_id: u64,
        kind: ProbeKind,
    ) {
        let Some(record) = manager.directory().peer(node) else {
            return;
        };
        let identity = manager.local_identity();
        let probe = Probe {
            kind,
            tx_id,
            time_ms: manager.wall_ms(env),
            observed: None,
        };
        let dh = |public: &[u8; 32]| identity.current.secret.diffie_hellman(public).ok();
        let packet = self
            .responder
            .build(node, record.static_public, dh, probe, &mut *env.entropy);
        if let Some(packet) = packet {
            manager.transmit_probe(to, packet);
        }
    }

    fn on_probe<D: PeerDirectory>(
        &mut self,
        manager: &mut Manager<'_, D>,
        env: &mut Env<'_>,
        from: SocketAddr,
        datagram: &[u8],
    ) {
        let from = SocketAddr::new(from.ip().to_canonical(), from.port());
        let Some((sender, _)) = Probe::header(datagram) else {
            return;
        };
        // Before anything that costs more than a lookup (§8.1 point 1(a)).
        let known = manager.knows_ip(from.ip());
        if !self.responder.admit_source(env.now, from.ip(), known) {
            return;
        }
        let member = manager
            .directory()
            .peer(sender)
            .map(|record| record.static_public);
        let now_ms = manager.wall_ms(env);
        let identity = manager.local_identity();
        let dh = |public: &[u8; 32]| identity.current.secret.diffie_hellman(public).ok();
        let received = self.responder.receive(
            env.now,
            now_ms,
            from,
            datagram,
            |_| member,
            dh,
            manager.replies_mut(),
            &mut *env.entropy,
        );
        match received {
            Some(Received::Ping {
                node,
                pong,
                may_supplement,
                ..
            }) => {
                if !self.reachable(from) {
                    return;
                }
                if let Some(pong) = pong {
                    manager.transmit_probe(from, pong);
                }
                let verified = self.engine.on_ping(env.now, node, from);
                if may_supplement {
                    let tx_id = self.engine.track(env.now, node, from, &mut *env.entropy);
                    let kind = ProbeKind::Supplement;
                    self.send_sessionless(manager, env, (node, from), tx_id, kind);
                }
                self.on_verified(manager, env, verified);
            }
            Some(Received::Pong { node, tx_id, .. }) => {
                self.on_pong(manager, env, node, from, tx_id);
            }
            None => {}
        }
    }

    fn on_region_probe<D: PeerDirectory>(
        &mut self,
        manager: &mut Manager<'_, D>,
        env: &mut Env<'_>,
        from: SocketAddr,
        datagram: &[u8],
    ) {
        if !self.config.region_responder {
            return;
        }
        let network_id = manager.directory().network_id();
        let now_ms = manager.wall_ms(env);
        let identity = manager.local_identity();
        let secret = &identity.current.secret;
        let reply = self.region.answer(
            env.now,
            now_ms,
            from,
            datagram,
            &network_id,
            &secret.public_key(),
            |e| secret.diffie_hellman(e).ok(),
            &mut *env.entropy,
        );
        if let Some(reply) = reply {
            manager.transmit_probe(from, reply);
        }
    }
}
