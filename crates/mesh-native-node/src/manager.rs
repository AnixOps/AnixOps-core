//! The per-peer session state machine (§§3.2 to 3.10, 4 and 7.2).

mod data;
mod direct;
mod initiator;
mod path;
#[cfg(feature = "tcp")]
mod race;
mod relay;
mod responder;
#[cfg(feature = "tcp")]
mod select;
#[cfg(feature = "source-route")]
mod source_route;
#[cfg(feature = "tcp")]
mod stream;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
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

use crate::link::Path;
use crate::local::LINK_DROPS;
use crate::nat::ResponseBudget;
use crate::peer::{Peer, Peers, SessionLink};
#[cfg(feature = "tcp")]
use crate::streams::Streams;
#[cfg(feature = "tcp")]
use crate::ConnectionId;
use crate::{
    AccessFilter, Env, Event, LocalIdentity, LocalKey, LocalPolicy, NodeConfig, Output, PacketDrop,
    PeerDirectory, PeerGrant, Restored, SourceIndex,
};

/// The largest handshake packet of any carrier, a whole message over TCP.
const HANDSHAKE_BUFFER: usize = 2200;
/// Session slots one peer can report (§3.10).
const SLOTS_PER_PEER: usize = 6;

/// One network's sessions. See the crate documentation for the calling rules:
/// after each call, drain [`Self::poll_output`] and rearm a timer for
/// [`Self::next_deadline`], calling [`Self::tick`] when it fires.
pub struct Manager<'key, D> {
    identity: &'key LocalIdentity,
    /// See [`Self::accept_key`].
    incoming: Option<&'key LocalKey>,
    directory: D,
    config: NodeConfig,
    driver: Driver<Vec<u8>>,
    requests: ReassemblyPool<IngressKey, AdmittedSlot>,
    /// Keyed by source and by the outstanding message 1 they answer.
    responses: ReassemblyPool<(Path, NonZeroU32), ()>,
    indices: IndexTable,
    permits: PendingInitiations,
    replay: ResponderReplay,
    timestamps: BTreeMap<(u32, [u8; 32]), InitiatorTimestamps>,
    sources: SourceIndex,
    filter: AccessFilter,
    /// This node as the directory sees its current certificate.
    local: Option<LocalPolicy>,
    peers: Peers<'key>,
    /// The next hop of each destination reached through one.
    routes: BTreeMap<u32, u32>,
    /// Destinations given a next hop while their direct link was in use: path
    /// switching leaves those alone (§8.7).
    detours: BTreeSet<u32>,
    link_drops: [u64; LINK_DROPS],
    /// The configured source routes of this node's own packets (§6).
    #[cfg(feature = "source-route")]
    source_paths: crate::source_route::SourceTable,
    /// Replies other nodes may trigger (§8.8).
    replies: ResponseBudget,
    /// The last inner packet of any peer.
    latest_data: Option<MonoMs>,
    #[cfg(feature = "tcp")]
    tcp: Streams,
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
            driver: new_driver(identity, None, &config, env),
            requests: ReassemblyPool::new(config.admission),
            responses: ReassemblyPool::new(config.admission),
            indices: IndexTable::default(),
            permits: PendingInitiations::new(config.admission),
            replay,
            timestamps,
            sources,
            filter: AccessFilter::new(config.flows),
            local: local_policy(&directory, identity),
            peers: Peers::default(),
            routes: BTreeMap::new(),
            detours: BTreeSet::new(),
            link_drops: [0; LINK_DROPS],
            #[cfg(feature = "source-route")]
            source_paths: Default::default(),
            replies: ResponseBudget::new(config.probe),
            latest_data: None,
            #[cfg(feature = "tcp")]
            tcp: Streams::new(config.admission),
            outputs: VecDeque::new(),
            identity,
            incoming: None,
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

    /// How many inner packets were dropped for `reason`.
    pub fn dropped(&self, reason: PacketDrop) -> u64 {
        self.filter.dropped(reason)
    }

    /// The diagnostic `local_certificate_mismatch` of §4.5: this node's current
    /// certificate grants something else than the graph's record of it.
    pub fn local_certificate_mismatch(&self) -> bool {
        self.local
            .as_ref()
            .is_some_and(|local| local.certificate_mismatch)
    }

    pub fn poll_output(&mut self) -> Option<Output> {
        self.outputs.pop_front()
    }

    /// Processes one datagram from the UDP carrier.
    pub fn handle_datagram(&mut self, env: &mut Env<'_>, from: SocketAddr, datagram: &[u8]) {
        self.advance(env);
        self.receive(env, Origin::Udp(canonical(from)), datagram);
        self.peers.rearm(env.now);
    }

    /// One protocol datagram, from the carrier or out of a forwarding frame.
    fn receive(&mut self, env: &mut Env<'_>, origin: Origin, datagram: &[u8]) {
        match datagram.first() {
            Some(1) => self.on_initiation(env, origin, datagram),
            Some(2) => self.on_response(env, origin, datagram),
            Some(3) => self.on_cookie(env, origin, datagram),
            Some(4) => self.on_data(env, origin, datagram),
            _ => {}
        }
    }

    /// Runs every timer that is due. Process datagrams of the same instant
    /// first (§3.10).
    pub fn tick(&mut self, env: &mut Env<'_>) {
        self.advance(env);
        self.tick_streams(env);
        for node in self.peers.due(env.now) {
            self.tick_peer(env, node);
        }
        self.peers.rearm(env.now);
    }

    /// The earliest instant at which [`Self::tick`] has work.
    pub fn next_deadline(&self) -> Option<MonoMs> {
        let streams = self.stream_deadline();
        self.peers.next_deadline().into_iter().chain(streams).min()
    }

    /// Asks for a session with `node` without waiting for traffic.
    pub fn connect(&mut self, env: &mut Env<'_>, node: u32) -> bool {
        if !self.ensure_peer(env.now, node) {
            return false;
        }
        if let Some(peer) = self.peers.get_mut(node) {
            peer.connect = !peer.has_current(env.now);
        }
        self.maybe_start(env, node);
        self.peers.rearm(env.now);
        true
    }

    /// Rechecks every session against the directory's new content (§2.7) and
    /// forgets peers it no longer lists, also as next hops. A member on a page
    /// that is not loaded counts as not listed, so load the pages of held peers
    /// and next hops first, and this node's own: without it every inner packet
    /// is dropped.
    pub fn directory_changed(&mut self, env: &mut Env<'_>) {
        self.directory.fill_sources(&mut self.sources);
        self.local = local_policy(&self.directory, self.identity);
        let directory = &self.directory;
        self.routes.retain(|&node, hop| {
            directory.peer(node).is_some()
                && directory.peer(*hop).is_some()
                && directory.may_relay(*hop)
        });
        for node in self.peers.nodes() {
            let listed = self.directory.peer(node).is_some();
            let Some(peer) = self.peers.get_mut(node) else {
                continue;
            };
            let directory = &self.directory;
            let revoked: Vec<NonZeroU32> = peer
                .meta
                .iter()
                .filter(|(_, meta)| !listed || !directory.permits(node, &meta.grant))
                .map(|(&index, _)| index)
                .collect();
            let lost = !listed || !revoked.is_empty();
            if lost {
                self.filter.forget(node);
            }
            for index in revoked {
                peer.sessions.invalidate(index);
            }
            // Nothing can leave through a next hop that is gone or became an
            // access node.
            for (&index, meta) in &peer.meta {
                let SessionLink::Relayed(hop) = meta.link else {
                    continue;
                };
                if directory.peer(hop).is_none() || !directory.may_relay(hop) {
                    peer.sessions.invalidate(index);
                }
            }
            if lost {
                self.drop_streams(env.now, node);
            }
            self.settle(env.now, node);
            if !listed {
                self.peers.remove(node);
            }
        }
        // An attempt permit or a new endpoint may let others start.
        self.kick(env);
        self.peers.rearm(env.now);
    }

    /// Also answers initiations for the key of a certificate that is not in use
    /// yet: peers whose graph already lists it address this node by it (§2.6
    /// point 4). This node's own initiations keep the current key. `None` ends
    /// it, and so does [`Self::set_identity`].
    pub fn accept_key(&mut self, env: &mut Env<'_>, key: Option<&'key LocalKey>) {
        if key.is_none() && self.incoming.is_none() {
            return;
        }
        self.incoming = key;
        self.renew_driver(env);
    }

    /// Admission for the keys now accepted. Half-received initiations go.
    fn renew_driver(&mut self, env: &mut Env<'_>) {
        self.driver = new_driver(self.identity, self.incoming, &self.config, env);
        self.requests = ReassemblyPool::new(self.config.admission);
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
        self.local = local_policy(&self.directory, identity);
        self.incoming = None;
        self.renew_driver(env);
        for node in self.peers.nodes() {
            if let Some(peer) = self.peers.get_mut(node) {
                peer.cancel_attempt();
            }
        }
        self.kick(env);
        self.peers.rearm(env.now);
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

    /// Makes sure `node` holds state, in place of an idle peer if need be.
    fn ensure_peer(&mut self, now: MonoMs, node: u32) -> bool {
        if self.peers.contains(node) {
            return true;
        }
        if node == self.identity.node_id.get() || self.directory.peer(node).is_none() {
            return false;
        }
        let Some(peer) = Peer::new(&self.config) else {
            return false;
        };
        if self.peers.len() >= self.config.max_peers {
            let Some(idle) = self.peers.idle(now) else {
                return false;
            };
            self.peers.remove(idle);
            // Flows belong to held peers, so that a revocation finds them all.
            self.filter.forget(idle);
            self.drop_streams(now, idle);
        }
        self.peers.insert(node, peer);
        true
    }

    /// Forgets released slots, reports the others' endpoints and the path in
    /// use, and closes a dialled connection that has no session left.
    fn settle(&mut self, now: MonoMs, node: u32) {
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        let mut released = Vec::new();
        for (&index, meta) in &peer.meta {
            match peer.sessions.slot(now, index) {
                None => released.push(index),
                Some(Slot::Next) => {}
                Some(slot) => {
                    // A TCP source port is nowhere to send a datagram.
                    if let (Slot::Current, SessionLink::Direct(tracker)) = (slot, &meta.link) {
                        peer.endpoint = Some(tracker.current());
                    }
                    let Some(seen) = meta.link.reported() else {
                        continue;
                    };
                    if meta.reportable {
                        self.sources.set_session(index, node, seen);
                    }
                }
            }
        }
        for index in released {
            peer.meta.remove(&index);
            self.sources.remove_session(index);
        }
        self.drop_spent(now, node);
        self.note_better(now, node);
        self.report_path(now, node);
    }

    fn transmit(&mut self, to: SocketAddr, datagram: Vec<u8>) {
        self.outputs.push_back(Output::Transmit { to, datagram });
    }

    fn event(&mut self, event: Event) {
        self.outputs.push_back(Output::Event(event));
    }
}

fn local_policy<D: PeerDirectory>(directory: &D, identity: &LocalIdentity) -> Option<LocalPolicy> {
    directory.local(identity.node_id.get(), &identity.current.certificate)
}

fn new_driver(
    identity: &LocalIdentity,
    incoming: Option<&LocalKey>,
    config: &NodeConfig,
    env: &mut Env<'_>,
) -> Driver<Vec<u8>> {
    let keys = identity
        .keys(incoming)
        .map(|key| HandshakeMac::new(&identity.network_id, &key.secret.public_key()))
        .collect();
    let cookies = CookieSecrets::new(env.now, &mut *env.entropy);
    Driver::new(config.admission, keys, cookies)
}

/// Where a protocol datagram came from.
#[derive(Clone, Copy)]
enum Origin {
    Udp(SocketAddr),
    /// Out of a forwarding frame that the link session `index` of `hop`
    /// carried. `src` is only claimed.
    Relay {
        hop: u32,
        index: NonZeroU32,
        src: u32,
    },
    /// On a TCP connection with this remote address.
    #[cfg(feature = "tcp")]
    Stream(ConnectionId, SocketAddr),
}

impl Origin {
    /// The way an answer goes back.
    fn path(self) -> Path {
        match self {
            Self::Udp(from) => Path::Udp(from),
            Self::Relay { hop, .. } => Path::Via(hop),
            #[cfg(feature = "tcp")]
            Self::Stream(connection, from) => Path::Stream(connection, from),
        }
    }

    fn address(self) -> Option<SocketAddr> {
        match self {
            Self::Udp(from) => Some(from),
            Self::Relay { .. } => None,
            #[cfg(feature = "tcp")]
            Self::Stream(_, from) => Some(from),
        }
    }

    /// Whether the frame named someone else than the authenticated `node`.
    fn contradicts(self, node: u32) -> bool {
        matches!(self, Self::Relay { src, .. } if src != node)
    }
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
    carrier: Carrier,
    mac: &HandshakeMac,
    mac2: impl Fn(&[u8]) -> [u8; 16],
) -> Option<Vec<Vec<u8>>> {
    Fragments::new(kind, indices.0, indices.1, message, carrier)?
        .map(|fragment| {
            let mut buffer = [0; HANDSHAKE_BUFFER];
            fragment
                .write(&mut buffer, |bytes| mac.mac1(bytes), &mac2)
                .map(<[u8]>::to_vec)
        })
        .collect()
}
