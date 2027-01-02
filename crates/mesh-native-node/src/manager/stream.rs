//! The TCP carrier seen from the session manager (§§3.5.2 and 7.2). The host
//! owns the sockets: it reports connections and bytes, and carries out
//! [`Output::Connect`], [`Output::Stream`] and [`Output::Disconnect`].
//!
//! With a TCP endpoint in the directory the manager chooses by itself when TCP
//! is tried (§7.6, `race.rs`); `connect_tcp` stays for endpoints the host knows.

use std::net::SocketAddr;

use mesh_native_core::admission::replay::ReplayPeer;
use mesh_native_core::admission::{
    ConnectionAction, ConnectionState, FirstReceive, HandshakeMac, Source,
};
use mesh_native_core::fragment::{Carrier, Fragment, MessageKind, Receive};
use mesh_native_core::session::{Retry, Slot, REKEY_TIMEOUT, RETRY_COOLDOWN};
use mesh_native_core::MonoMs;
use mesh_native_driver::Response as Outcome;

use super::initiator::later;
use super::{canonical, Manager, Origin};
use crate::link::Path;
use crate::peer::SessionLink;
use crate::stream_frame::{self, Step};
use crate::{ConnectionId, Env, Event, Output, PeerDirectory};

/// What one frame means for its connection.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Verdict {
    Keep,
    /// Not something a peer sends here: closes a connection nobody has
    /// authenticated, and is dropped otherwise.
    Invalid,
    Close,
}

impl<D: PeerDirectory> Manager<'_, D> {
    /// A connection the host accepted from `from`. `None` means close it: the
    /// platform does not listen, or a limit of §7.2 point 5 is reached.
    pub fn tcp_accept(&mut self, env: &mut Env<'_>, from: SocketAddr) -> Option<ConnectionId> {
        self.tick_streams(env);
        let from = canonical(from);
        let permit = self
            .tcp
            .inbound
            .as_mut()?
            .try_acquire(from, &self.sources)?;
        let state = ConnectionState::open(permit);
        Some(self.tcp.accept(from, env.now, state))
    }

    /// The fallback path: a TCP connection to `node` at `to`. Returns the
    /// connection it already has, unless every session on that one has ended, or
    /// asks the host to connect with [`Output::Connect`]. The host then calls
    /// [`Self::tcp_opened`], or [`Self::tcp_closed`] if connecting failed.
    pub fn connect_tcp(
        &mut self,
        env: &mut Env<'_>,
        node: u32,
        to: SocketAddr,
    ) -> Option<ConnectionId> {
        self.tick_streams(env);
        if node == self.identity.node_id.get() || self.directory.peer(node).is_none() {
            return None;
        }
        if let Some(held) = self.tcp.of_peer(node) {
            if !self.spent(env.now, held) {
                return Some(held);
            }
            self.close_stream(env.now, held);
            self.peers.rearm(env.now);
        }
        let to = canonical(to);
        let connection = self.tcp.dial(node, to, env.now);
        self.outputs.push_back(Output::Connect { connection, to });
        Some(connection)
    }

    /// The connection of [`Output::Connect`] is up: start a handshake on it,
    /// replacing whatever attempt or cooldown UDP left behind.
    pub fn tcp_opened(&mut self, env: &mut Env<'_>, connection: ConnectionId) {
        self.advance(env);
        let Some(held) = self.tcp.connections.get_mut(&connection) else {
            return;
        };
        held.open = true;
        held.active(env.now);
        let (lane, auto) = (held.lane, held.auto);
        let Some(node) = held.peer() else {
            return;
        };
        self.tcp.rearm(connection);
        if lane {
            // Beside the datagram handshake, which goes on.
            self.send_lane(env, node);
            self.peers.rearm(env.now);
            return;
        }
        if !self.ensure_peer(env.now, node) || (auto && self.heard_elsewhere(env.now, node)) {
            self.close_stream(env.now, connection);
            self.peers.rearm(env.now);
            return;
        }
        if let Some(peer) = self.peers.get_mut(node) {
            peer.cancel_attempt();
            peer.retry = Retry::default();
            peer.quiet_until = env.now;
            peer.hold_until = env.now;
            peer.connect = true;
        }
        // The dialled connection is a direct path: any next hop stays out.
        self.start_link(env, node);
        self.peers.rearm(env.now);
    }

    /// The host lost or failed to open a connection.
    pub fn tcp_closed(&mut self, env: &mut Env<'_>, connection: ConnectionId) {
        self.advance(env);
        let held = self.tcp.connections.get(&connection);
        let lost = held.and_then(|held| {
            let only = held.outbound && held.bound.is_none() && !held.lane;
            let failed = held.outbound && held.bound.is_none();
            Some((held.peer()?, only, failed))
        });
        if let Some((node, _, failed)) = lost {
            self.pace_lost(env.now, node, connection, failed);
        }
        self.close_stream(env.now, connection);
        if let Some((node, only, _)) = lost {
            self.event(Event::StreamClosed { peer: node });
            if only {
                self.dial_failed(env, node);
            }
        }
        self.kick(env);
        self.peers.rearm(env.now);
    }

    /// A lost connection must not be followed by another at once, however often
    /// the network cuts it: nothing falls back to TCP for a while after one that
    /// `failed` before any session, and the next handshake comes no sooner than
    /// `REKEY_TIMEOUT` after the one that set up the sessions lost now.
    fn pace_lost(&mut self, now: MonoMs, node: u32, id: ConnectionId, failed: bool) {
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        if failed {
            peer.dial_after = later(now, RETRY_COOLDOWN);
        }
        let latest = peer
            .meta
            .values()
            .filter(|meta| meta.link.path().stream() == Some(id.0))
            .map(|meta| meta.installed)
            .max();
        if let Some(installed) = latest {
            peer.hold_until = peer.hold_until.max(later(installed, REKEY_TIMEOUT));
        }
    }

    /// Bytes received on a connection, split anywhere.
    pub fn handle_stream(&mut self, env: &mut Env<'_>, connection: ConnectionId, bytes: &[u8]) {
        self.advance(env);
        self.tick_stream(env.now, connection);
        let mut input = bytes;
        while let Some(held) = self.tcp.connections.get_mut(&connection) {
            let authenticated = held.state.is_authenticated();
            let step = held
                .decoder
                .next(&mut input, authenticated, &self.tcp.buffers);
            held.watch_large(env.now);
            match step {
                Step::More => break,
                Step::Discarded => self.tcp.discarded = self.tcp.discarded.saturating_add(1),
                Step::Violation => self.close_stream(env.now, connection),
                // The borrowed block goes back when the frame is dropped.
                Step::Frame(frame) => self.on_stream_frame(env, connection, &frame.data),
            }
        }
        self.tcp.rearm(connection);
        self.peers.rearm(env.now);
    }

    /// Large frames of authenticated connections dropped for want of a buffer.
    pub fn discarded_frames(&self) -> u64 {
        self.tcp.discarded
    }

    fn on_stream_frame(&mut self, env: &mut Env<'_>, id: ConnectionId, packet: &[u8]) {
        if self.refresh_stream(env.now, id) == ConnectionAction::Close {
            self.close_stream(env.now, id);
            return;
        }
        let Some(held) = self.tcp.connections.get(&id) else {
            return;
        };
        let stranger = !held.outbound && !held.state.is_authenticated();
        let verdict = match packet.first() {
            Some(1) => self.on_stream_initiation(env, id, packet),
            // The client speaks first: nothing else opens a connection.
            _ if !held.outbound && held.nodes.is_empty() => Verdict::Close,
            Some(2) => self.on_stream_response(env, id, packet),
            Some(4) => self.on_stream_data(env, id, packet),
            _ => Verdict::Invalid,
        };
        if verdict == Verdict::Close || (verdict == Verdict::Invalid && stranger) {
            self.close_stream(env.now, id);
        }
    }

    /// One whole message 1 (§3.2 point 4) through the admission of §3.6.
    fn on_stream_initiation(
        &mut self,
        env: &mut Env<'_>,
        id: ConnectionId,
        packet: &[u8],
    ) -> Verdict {
        let Some(fragment) = Fragment::parse(packet, Carrier::Tcp) else {
            return Verdict::Invalid;
        };
        let network = &self.identity.network_id;
        let authentic = self.identity.keys(self.incoming).any(|key| {
            HandshakeMac::new(network, &key.secret.public_key())
                .verifies_mac1(fragment.mac1_input(), fragment.mac1())
        });
        if fragment.kind() != MessageKind::Init || !authentic {
            return Verdict::Invalid;
        }
        let Some(held) = self.tcp.connections.get_mut(&id) else {
            return Verdict::Keep;
        };
        held.first_frame_seen();
        let from = held.address;
        // Lent to the admission while `self` is borrowed as a whole.
        let mut state = std::mem::take(&mut held.state);
        let verdict = self.admit_stream(env, (id, from), &mut state, fragment);
        if let Some(held) = self.tcp.connections.get_mut(&id) {
            held.state = state;
        }
        verdict
    }

    fn admit_stream(
        &mut self,
        env: &mut Env<'_>,
        (id, from): (ConnectionId, SocketAddr),
        state: &mut ConnectionState,
        fragment: Fragment<'_>,
    ) -> Verdict {
        let source = Source::Tcp(from);
        let Some(ingress) = source.ingress_key(env.now, Some(&*state)) else {
            return Verdict::Invalid;
        };
        let received = self.driver.admission_mut().receive_first(
            &mut self.requests,
            env.now,
            &ingress,
            &self.sources,
            fragment,
            &mut *env.entropy,
        );
        let FirstReceive::Reassembly(Receive::Complete(message)) = received else {
            return Verdict::Keep;
        };
        let queued =
            self.driver
                .try_enqueue_with(env.now, message.context, Some(&mut *state), || {
                    message.data.to_vec()
                });
        if queued == ConnectionAction::Close {
            return Verdict::Close;
        }
        let mut verdict = Verdict::Keep;
        // The queue is drained after every message, so this is the one above.
        while let Some(work) = self.driver.dequeue(env.now) {
            if work.source() != source {
                continue;
            }
            let origin = Origin::Stream(id, from);
            match self.respond(env, origin, work, Some(&mut *state)) {
                Outcome::ConnectedReply { reply, authorized } => {
                    self.accept(env, origin, reply, authorized);
                    if let Some(held) = self.tcp.connections.get_mut(&id) {
                        held.active(env.now);
                    }
                }
                Outcome::Close => verdict = Verdict::Close,
                Outcome::Drop | Outcome::Reply { .. } => {}
            }
        }
        verdict
    }

    /// One whole message 2 for a message 1 this connection carried.
    fn on_stream_response(
        &mut self,
        env: &mut Env<'_>,
        id: ConnectionId,
        packet: &[u8],
    ) -> Verdict {
        let Some(fragment) = Fragment::parse(packet, Carrier::Tcp) else {
            return Verdict::Invalid;
        };
        let index = std::num::NonZeroU32::new(fragment.receiver_index());
        let (Some(index), MessageKind::Response) = (index, fragment.kind()) else {
            return Verdict::Invalid;
        };
        let Some(node) = self.indices.peer(index) else {
            return Verdict::Invalid;
        };
        let Some((path, peer_static)) = self
            .peers
            .get(node)
            .and_then(|peer| {
                peer.outstanding()
                    .find(|p| p.reservation.index() == index && p.path.stream() == Some(id.0))
            })
            .map(|p| (p.path, p.peer_static))
        else {
            return Verdict::Invalid;
        };
        let public = self.identity.current.secret.public_key();
        let mac = HandshakeMac::new(&self.identity.network_id, &public);
        if !mac.verifies_mac1(fragment.mac1_input(), fragment.mac1()) {
            return Verdict::Invalid;
        }
        let indices = (fragment.sender_index(), fragment.receiver_index());
        let Path::Stream(_, address) = path else {
            return Verdict::Invalid;
        };
        let origin = Origin::Stream(id, address);
        self.complete_initiation(env, node, origin, indices, fragment.data());
        let installed = self
            .peers
            .get(node)
            .is_some_and(|peer| peer.meta.contains_key(&index));
        let Some(node_id) = std::num::NonZeroU32::new(node).filter(|_| installed) else {
            return Verdict::Keep;
        };
        if let Some(held) = self.tcp.connections.get_mut(&id) {
            let binding = ReplayPeer {
                node_id,
                static_public: peer_static,
            };
            // This also hands back an inbound connection's unauthenticated quota.
            held.state = ConnectionState::authenticated(binding, env.now);
        }
        self.bind_stream(env.now, id, node);
        Verdict::Keep
    }

    fn on_stream_data(&mut self, env: &mut Env<'_>, id: ConnectionId, packet: &[u8]) -> Verdict {
        let Some(held) = self.tcp.connections.get_mut(&id) else {
            return Verdict::Keep;
        };
        let from = held.address;
        let mut state = std::mem::take(&mut held.state);
        let origin = Origin::Stream(id, from);
        let opened = self.on_session_packet(env, origin, packet, Some(&mut state));
        if let Some(held) = self.tcp.connections.get_mut(&id) {
            held.state = state;
        }
        let Some((node, confirmed)) = opened else {
            return Verdict::Keep;
        };
        if confirmed {
            self.bind_stream(env.now, id, node);
        } else if let Some(held) = self.tcp.connections.get_mut(&id) {
            held.active(env.now);
        }
        Verdict::Keep
    }

    /// A bound connection whose sessions have all ended, with no handshake
    /// under way on it.
    fn spent(&mut self, now: MonoMs, id: ConnectionId) -> bool {
        self.without_session(now, id, |_| true)
    }

    /// The same, or only the previous session is left on it.
    pub(super) fn retired(&mut self, now: MonoMs, id: ConnectionId) -> bool {
        self.without_session(now, id, |slot| slot != Slot::Previous)
    }

    fn without_session(
        &mut self,
        now: MonoMs,
        id: ConnectionId,
        counts: impl Fn(Slot) -> bool,
    ) -> bool {
        let Some(node) = self.tcp.connections.get(&id).and_then(|held| held.bound) else {
            return false;
        };
        let Some(peer) = self.peers.get_mut(node) else {
            return true;
        };
        if peer.outstanding().any(|p| p.path.stream() == Some(id.0)) {
            return false;
        }
        let sessions = &mut peer.sessions;
        !peer.meta.iter().any(|(&index, meta)| {
            matches!(meta.link, SessionLink::Stream(held, _) if held == id)
                && sessions.slot(now, index).is_some_and(&counts)
        })
    }

    /// §7.2 point 7: a dialled connection that carries no session any more is
    /// closed at once.
    pub(super) fn drop_spent(&mut self, now: MonoMs, node: u32) {
        // A handshake that was given up leaves its connection behind.
        let raced = self
            .peers
            .get(node)
            .and_then(|peer| peer.race.as_ref())
            .and_then(|race| race.connection);
        for id in self.tcp.unbound_lanes(node) {
            if Some(id) != raced {
                self.close_stream(now, id);
            }
        }
        for id in self.tcp.bound_dials(node) {
            if self.spent(now, id) {
                self.close_stream(now, id);
            }
        }
    }

    /// A handshake completed on `id`: it is now the one connection of `node`.
    fn bind_stream(&mut self, now: MonoMs, id: ConnectionId, node: u32) {
        // A late confirmation must not displace the newer connection that
        // already holds the current session.
        let current = self.current_path(now, node);
        if matches!(current, Some(Path::Stream(newer, _)) if newer != id) {
            self.close_stream(now, id);
            return;
        }
        let Some(held) = self.tcp.connections.get_mut(&id) else {
            return;
        };
        held.bound = Some(node);
        held.active(now);
        held.authenticated_until(now);
        if !held.nodes.contains(&node) {
            held.nodes.push(node);
        }
        self.tcp.rearm(id);
        for other in self.tcp.holding(node) {
            let replaced = self
                .tcp
                .connections
                .get(&other)
                .is_some_and(|c| c.peer() == Some(node));
            if other != id && replaced {
                self.close_stream(now, other);
            }
        }
    }

    /// Closes a connection and the sessions that only exist on it.
    pub(super) fn close_stream(&mut self, now: MonoMs, id: ConnectionId) {
        let Some(mut held) = self.tcp.remove(id) else {
            return;
        };
        self.outputs
            .push_back(Output::Disconnect { connection: id });
        if let Some(node) = held.peer() {
            if !held.nodes.contains(&node) {
                held.nodes.push(node);
            }
        }
        for node in held.nodes {
            let Some(peer) = self.peers.get_mut(node) else {
                continue;
            };
            for (&index, meta) in &peer.meta {
                if matches!(meta.link, SessionLink::Stream(held, _) if held == id) {
                    peer.sessions.invalidate(index);
                }
            }
            if peer
                .pending
                .as_ref()
                .is_some_and(|p| p.path.stream() == Some(id.0))
            {
                peer.cancel_attempt();
                peer.connect = false;
            }
            // The entry stays: one parallel handshake per window.
            let raced = peer.race.as_mut();
            if let Some(race) = raced.filter(|race| race.connection == Some(id)) {
                race.pending = None;
                race.permit = None;
            }
            self.settle(now, node);
        }
    }

    /// §7.2 point 5: an expired binding puts the connection back among the
    /// unauthenticated ones, if there is room. Dialled connections just close.
    fn refresh_stream(&mut self, now: MonoMs, id: ConnectionId) -> ConnectionAction {
        let sources = &self.sources;
        let inbound = &mut self.tcp.inbound;
        let Some(held) = self.tcp.connections.get_mut(&id) else {
            return ConnectionAction::Close;
        };
        let (address, outbound) = (held.address, held.outbound);
        // A dialled connection has no binding before its first session.
        if outbound && held.bound.is_none() {
            return ConnectionAction::Allow;
        }
        held.state.refresh(now, || {
            if outbound {
                return None;
            }
            inbound.as_mut()?.try_acquire(address, sources)
        })
    }

    fn tick_stream(&mut self, now: MonoMs, id: ConnectionId) {
        let Some(held) = self.tcp.connections.get(&id) else {
            return;
        };
        if held.overdue(now) {
            self.close_stream(now, id);
            return;
        }
        if !held.auth_due(now) {
            // A deadline that moved on since it was armed.
            self.tcp.rearm(id);
            return;
        }
        if self.refresh_stream(now, id) == ConnectionAction::Close {
            self.close_stream(now, id);
            return;
        }
        if let Some(held) = self.tcp.connections.get_mut(&id) {
            if held.state.is_authenticated() {
                held.authenticated_until(now);
            } else {
                held.binding_expired(now);
            }
        }
        self.tcp.rearm(id);
    }

    pub(crate) fn tick_streams(&mut self, env: &mut Env<'_>) {
        for id in self.tcp.due(env.now) {
            self.tick_stream(env.now, id);
        }
        self.peers.rearm(env.now);
    }

    pub(crate) fn stream_deadline(&self) -> Option<MonoMs> {
        self.tcp.next_deadline()
    }

    /// The connection the next handshake with `node` goes on: that of its
    /// current session, else one just dialled for it. `None` for a datagram
    /// attempt.
    pub(crate) fn attempt_stream(&mut self, now: MonoMs, node: u32) -> Option<Path> {
        if let Some(path @ Path::Stream(..)) = self.current_path(now, node) {
            return Some(path);
        }
        let id = self.tcp.fresh_dial(node)?;
        let held = self.tcp.connections.get(&id)?;
        Some(Path::Stream(id, held.address))
    }

    /// False if this connection takes no further message 1.
    pub(crate) fn take_stream_send(&mut self, path: Path) -> bool {
        let Path::Stream(id, _) = path else {
            return true;
        };
        self.tcp
            .connections
            .get_mut(&id)
            .is_some_and(|held| held.take_send())
    }

    pub(crate) fn note_session(&mut self, path: Path, node: u32) {
        let Path::Stream(id, _) = path else {
            return;
        };
        if let Some(held) = self.tcp.connections.get_mut(&id) {
            if !held.nodes.contains(&node) {
                held.nodes.push(node);
            }
        }
    }

    pub(crate) fn stream_send(&mut self, connection: ConnectionId, packet: &[u8]) {
        if !self.tcp.connections.contains_key(&connection) {
            return;
        }
        if let Some(bytes) = stream_frame::encode(packet) {
            self.outputs.push_back(Output::Stream { connection, bytes });
        }
    }

    /// Gives up every connection still without a session: another path was
    /// chosen for `node`.
    pub(super) fn drop_dials(&mut self, now: MonoMs, node: u32) {
        for id in self.tcp.unbound_dials(node) {
            self.close_stream(now, id);
        }
    }

    /// For a node that was revoked, removed or evicted.
    pub(crate) fn drop_streams(&mut self, now: MonoMs, node: u32) {
        for id in self.tcp.holding(node) {
            self.close_stream(now, id);
        }
    }

    /// For an attempt window that failed over TCP.
    pub(crate) fn drop_dial(&mut self, now: MonoMs, node: u32) {
        if let Some(id) = self.tcp.fresh_dial(node) {
            self.close_stream(now, id);
        }
    }
}
