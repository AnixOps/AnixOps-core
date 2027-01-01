//! The per-peer session state machine (§§3.2 to 3.10, 4 and 7.2).

mod data;
mod initiator;
mod responder;

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;

use mesh_native_core::admission::limits::PendingInitiations;
use mesh_native_core::admission::replay::{
    InitiatorTimestamps, ResponderReplay, ResponderSnapshot,
};
use mesh_native_core::admission::{AdmittedSlot, CookieSecrets, HandshakeMac, IngressKey};
use mesh_native_core::authorization::{
    authorize_peer, AuthorizationDecision, HandshakeDrop, PeerAuthorization, PeerIdentity,
};
use mesh_native_core::fragment::{Carrier, Fragments, MessageKind, ReassemblyPool};
use mesh_native_core::session::{IndexReservation, IndexTable, Slot};
use mesh_native_core::{MonoMs, WallTime};
use mesh_native_driver::Driver;

use crate::peer::Peer;
use crate::{
    Env, Event, LocalIdentity, NodeConfig, Output, PeerDirectory, PeerGrant, Restored, SourceIndex,
};

/// Handshake datagrams never exceed this, whatever the carrier allows (§3.2).
const HANDSHAKE_MTU: usize = 1200;
/// Session slots one peer can report (§3.10).
const SLOTS_PER_PEER: usize = 6;

/// One network's sessions. See the crate documentation for the calling rules:
/// after each call, drain [`Self::poll_output`] and rearm a timer for
/// [`Self::next_deadline`], calling [`Self::tick`] when it fires.
pub struct Manager<'key, D> {
    identity: &'key LocalIdentity,
    directory: D,
    config: NodeConfig,
    driver: Driver<Vec<u8>>,
    requests: ReassemblyPool<IngressKey, AdmittedSlot>,
    responses: ReassemblyPool<SocketAddr, ()>,
    indices: IndexTable,
    permits: PendingInitiations,
    replay: ResponderReplay,
    timestamps: BTreeMap<(u32, [u8; 32]), InitiatorTimestamps>,
    sources: SourceIndex,
    peers: BTreeMap<u32, Peer<'key>>,
    outputs: VecDeque<Output>,
}

impl<'key, D: PeerDirectory> Manager<'key, D> {
    /// Pass `restored` on hosts with persistent storage, empty on first start.
    /// Returns `None` for an invalid configuration or an identity of another
    /// network.
    pub fn new(
        identity: &'key LocalIdentity,
        directory: D,
        config: NodeConfig,
        restored: Option<Restored>,
        env: &mut Env<'_>,
    ) -> Option<Self> {
        if !config.valid() || identity.network_id != directory.network_id() {
            return None;
        }
        let boot = directory.now(env.wall, env.now);
        let mut timestamps = BTreeMap::new();
        let replay = match restored {
            Some(restored) => {
                for (node, key, saved) in restored.initiators {
                    timestamps.insert((node, key), InitiatorTimestamps::new(Some(saved))?);
                }
                ResponderReplay::persistent(boot, config.admission, restored.responder)
            }
            None => ResponderReplay::volatile(boot),
        };
        let mut sources = SourceIndex::new(config.max_peers.saturating_mul(SLOTS_PER_PEER));
        directory.fill_sources(&mut sources);
        Some(Self {
            driver: new_driver(identity, &config, env),
            requests: ReassemblyPool::new(config.admission),
            responses: ReassemblyPool::new(config.admission),
            indices: IndexTable::default(),
            permits: PendingInitiations::new(config.admission),
            replay,
            timestamps,
            sources,
            peers: BTreeMap::new(),
            outputs: VecDeque::new(),
            identity,
            directory,
            config,
        })
    }

    pub fn directory(&self) -> &D {
        &self.directory
    }

    /// Change the directory, then call [`Self::directory_changed`].
    pub fn directory_mut(&mut self) -> &mut D {
        &mut self.directory
    }

    pub fn poll_output(&mut self) -> Option<Output> {
        self.outputs.pop_front()
    }

    /// Processes one datagram from the UDP carrier.
    pub fn handle_datagram(&mut self, env: &mut Env<'_>, from: SocketAddr, datagram: &[u8]) {
        self.advance(env);
        let from = canonical(from);
        match datagram.first() {
            Some(1) => self.on_initiation(env, from, datagram),
            Some(2) => self.on_response(env, from, datagram),
            Some(3) => self.on_cookie(env, from, datagram),
            Some(4) => self.on_data(env, from, datagram),
            _ => {}
        }
    }

    /// Runs every timer that is due. Process datagrams of the same instant
    /// first (§3.10).
    pub fn tick(&mut self, env: &mut Env<'_>) {
        self.advance(env);
        let nodes: Vec<u32> = self.peers.keys().copied().collect();
        for node in nodes {
            self.tick_peer(env, node);
        }
    }

    /// The earliest instant at which [`Self::tick`] has work.
    pub fn next_deadline(&self, now: MonoMs) -> Option<MonoMs> {
        self.peers
            .values()
            .filter_map(|peer| {
                let waiting = (peer.wanted() && peer.retry.message_id().is_none())
                    .then(|| peer.hold_until.max(peer.quiet_until))
                    .filter(|at| *at > now);
                let expiry = peer.meta.values().map(|meta| meta.ends).min();
                [
                    peer.retry.deadline(),
                    peer.sessions.next_deadline(),
                    waiting,
                    expiry,
                ]
                .into_iter()
                .flatten()
                .min()
            })
            .min()
    }

    /// Asks for a session with `node` without waiting for traffic.
    pub fn connect(&mut self, env: &mut Env<'_>, node: u32) -> bool {
        if !self.ensure_peer(node) {
            return false;
        }
        if let Some(peer) = self.peers.get_mut(&node) {
            peer.connect = !peer.has_current(env.now);
        }
        self.maybe_start(env, node);
        true
    }

    /// Rechecks every session against the directory's new content (§2.7).
    pub fn directory_changed(&mut self, env: &mut Env<'_>) {
        self.directory.fill_sources(&mut self.sources);
        let nodes: Vec<u32> = self.peers.keys().copied().collect();
        for node in nodes {
            let listed = self.directory.peer(node).is_some();
            let Some(peer) = self.peers.get_mut(&node) else {
                continue;
            };
            let directory = &self.directory;
            let revoked: Vec<NonZeroU32> = peer
                .meta
                .iter()
                .filter(|(_, meta)| !listed || !directory.permits(node, &meta.grant))
                .map(|(&index, _)| index)
                .collect();
            for index in revoked {
                peer.sessions.invalidate(index);
            }
            if !listed {
                peer.cancel_attempt();
                peer.connect = false;
                while peer.dequeue().is_some() {}
            }
            self.settle(env.now, node);
        }
    }

    /// Switches keys or certificate, for renewal and rotation (§2.6). Sessions
    /// continue; outstanding handshakes start over. Both identities must
    /// outlive the manager.
    pub fn set_identity(&mut self, env: &mut Env<'_>, identity: &'key LocalIdentity) -> bool {
        if identity.network_id != self.identity.network_id
            || identity.node_id != self.identity.node_id
        {
            return false;
        }
        self.identity = identity;
        self.driver = new_driver(identity, &self.config, env);
        self.requests = ReassemblyPool::new(self.config.admission);
        for peer in self.peers.values_mut() {
            peer.cancel_attempt();
        }
        true
    }

    /// A responder replay snapshot that is due for storage (§3.7).
    pub fn responder_snapshot(&mut self, env: &mut Env<'_>) -> Option<ResponderSnapshot> {
        let wall = self.directory.now(env.wall, env.now);
        self.replay.snapshot(wall, env.now)
    }

    /// Initiator timestamps that are due for storage (§3.7).
    pub fn timestamp_snapshots(
        &mut self,
        env: &mut Env<'_>,
        shutting_down: bool,
    ) -> Vec<(u32, [u8; 32], WallTime)> {
        let wall = self.directory.now(env.wall, env.now);
        self.timestamps
            .iter_mut()
            .filter_map(|(&(node, key), stamps)| {
                let saved = stamps.snapshot(wall, env.now, shutting_down)?;
                Some((node, key, saved))
            })
            .collect()
    }

    /// Rotates the cookie secret and releases expired reassembly slots.
    fn advance(&mut self, env: &mut Env<'_>) {
        self.requests.expire(env.now);
        self.responses.expire(env.now);
        let admission = self.driver.admission_mut();
        admission.rotate_cookie_secret(env.now, &mut *env.entropy);
        admission.refresh_load(env.now);
    }

    fn ensure_peer(&mut self, node: u32) -> bool {
        if self.peers.contains_key(&node) {
            return true;
        }
        if node == self.identity.node_id.get()
            || self.peers.len() >= self.config.max_peers
            || self.directory.peer(node).is_none()
        {
            return false;
        }
        match Peer::new(&self.config) {
            Some(peer) => self.peers.insert(node, peer).is_none(),
            None => false,
        }
    }

    /// Forgets released slots and reports the others' endpoints.
    fn settle(&mut self, now: MonoMs, node: u32) {
        let Some(peer) = self.peers.get_mut(&node) else {
            return;
        };
        let mut released = Vec::new();
        for (&index, meta) in &peer.meta {
            match peer.sessions.slot(now, index) {
                None => released.push(index),
                Some(Slot::Next) => {}
                Some(slot) => {
                    if slot == Slot::Current {
                        peer.endpoint = Some(meta.tracker.current());
                    }
                    if meta.reportable {
                        self.sources
                            .set_session(index, node, meta.tracker.current());
                    }
                }
            }
        }
        for index in released {
            peer.meta.remove(&index);
            self.sources.remove_session(index);
        }
    }

    fn transmit(&mut self, to: SocketAddr, datagram: Vec<u8>) {
        self.outputs.push_back(Output::Transmit { to, datagram });
    }

    fn event(&mut self, event: Event) {
        self.outputs.push_back(Output::Event(event));
    }
}

fn new_driver(identity: &LocalIdentity, config: &NodeConfig, env: &mut Env<'_>) -> Driver<Vec<u8>> {
    let keys = identity
        .keys()
        .map(|key| HandshakeMac::new(&identity.network_id, &key.secret.public_key()))
        .collect();
    let cookies = CookieSecrets::new(env.now, &mut *env.entropy);
    Driver::new(config.admission, keys, cookies)
}

/// Folds an IPv4-mapped address so that every layer sees one form of it.
fn canonical(address: SocketAddr) -> SocketAddr {
    match address.ip() {
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(mapped) => SocketAddr::new(IpAddr::V4(mapped), address.port()),
            None => address,
        },
        IpAddr::V4(_) => address,
    }
}

/// A zero or live index asks for another draw.
fn reserve(
    indices: &mut IndexTable,
    node: u32,
    entropy: &mut dyn FnMut(&mut [u8]),
) -> Option<IndexReservation> {
    (0..4).find_map(|_| indices.reserve(node, &mut *entropy))
}

/// §3.8 through the core's authorization boundary, for both roles.
fn authorize<D: PeerDirectory>(
    directory: &D,
    static_public: &[u8; 32],
    identity: PeerIdentity,
    certificate: &[u8],
    now_secs: u64,
) -> Option<PeerGrant> {
    let network_id = directory.network_id();
    let request = PeerAuthorization {
        network_id: &network_id,
        static_public,
        identity,
        certificate,
    };
    let directory = std::panic::AssertUnwindSafe(directory);
    authorize_peer(
        request,
        move |request| {
            let directory = directory;
            directory
                .0
                .authorize(request, now_secs)
                .map(AuthorizationDecision::Accept)
                .ok_or(())
        },
        Ok::<_, HandshakeDrop>,
    )
    .ok()
}

/// The wire fragments of one handshake message. `mac2` returns zeros without a
/// usable cookie.
fn frames(
    kind: MessageKind,
    indices: (u32, u32),
    message: &[u8],
    mtu: usize,
    mac: &HandshakeMac,
    mac2: impl Fn(&[u8]) -> [u8; 16],
) -> Option<Vec<Vec<u8>>> {
    let carrier = Carrier::Datagram {
        mtu: mtu.min(HANDSHAKE_MTU),
    };
    Fragments::new(kind, indices.0, indices.1, message, carrier)?
        .map(|fragment| {
            let mut buffer = [0; HANDSHAKE_MTU];
            fragment
                .write(&mut buffer, |bytes| mac.mac1(bytes), &mac2)
                .map(<[u8]>::to_vec)
        })
        .collect()
}
