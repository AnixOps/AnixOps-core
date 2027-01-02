//! The initiating side: attempt windows, retries, cookies and message 2.

use std::collections::btree_map::Entry;
use std::net::SocketAddr;
use std::num::NonZeroU32;

use mesh_native_core::admission::limits::{
    InitiationPermit, InitiatorTransport, PendingInitiations,
};
use mesh_native_core::admission::replay::InitiatorTimestamps;
use mesh_native_core::admission::HandshakeMac;
use mesh_native_core::authorization::PeerIdentity;
use mesh_native_core::fragment::{Carrier, Fragment, MessageKind, Receive};
use mesh_native_core::handshake::{CompletedInitiator, Initiation, Initiator, Timestamp};
use mesh_native_core::session::{
    RetryAction, RetryMessageId, Session, Slot, REKEY_ATTEMPT_TIME, RETRY_COOLDOWN,
};
use mesh_native_core::{MonoMs, WallTime};

use super::{authorize, frames, reserve, Manager, Origin};
use crate::link::{Path, HANDSHAKE_MTU};
use crate::peer::{Pending, SessionLink, SessionMeta};
use crate::{Env, Event, LinkDrop, PeerDirectory, PeerGrant};

const TAG: usize = 16;

pub(super) fn later(now: MonoMs, by: std::time::Duration) -> MonoMs {
    MonoMs(
        now.0
            .saturating_add(u64::try_from(by.as_millis()).unwrap_or(u64::MAX)),
    )
}

/// ±20 percent (§3.10).
fn jitter(env: &mut Env<'_>) -> i8 {
    let mut byte = [0];
    (env.entropy)(&mut byte);
    (byte[0] % 41) as i8 - 20
}

/// Part of the pool is kept for peers with a `usable` session (§3.7).
pub(super) fn claim(
    permits: &mut PendingInitiations,
    usable: bool,
    id: NonZeroU32,
    transport: InitiatorTransport,
) -> Option<InitiationPermit> {
    if usable {
        permits.try_start(id, transport)
    } else {
        permits.try_start_new(id, transport)
    }
}

impl<'key, D: PeerDirectory> Manager<'key, D> {
    /// Lets peers that wait for a free attempt permit start.
    pub(super) fn kick(&mut self, env: &mut Env<'_>) {
        for node in self.peers.waiting() {
            self.maybe_start(env, node);
        }
    }

    /// Starts a window for a peer that has something to send and no session.
    pub(super) fn maybe_start(&mut self, env: &mut Env<'_>, node: u32) {
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        if peer.wanted() && !peer.has_current(env.now) {
            self.start_attempt(env, node);
        }
    }

    /// Opens an attempt window unless one is open or the peer is cooling down.
    /// A peer behind a next hop waits until the link session with it is up
    /// (§6.2 point 2).
    pub(super) fn start_attempt(&mut self, env: &mut Env<'_>, node: u32) {
        let hop = self.handshake_hop(env.now, node);
        self.open_window(env, node, hop, false);
    }

    /// The same for a link session, whatever path the peer's session takes now.
    pub(super) fn start_link(&mut self, env: &mut Env<'_>, node: u32) {
        self.open_window(env, node, None, true);
    }

    fn open_window(&mut self, env: &mut Env<'_>, node: u32, hop: Option<u32>, linking: bool) {
        let Some(record) = self.directory.peer(node) else {
            return;
        };
        // A next hop carries the attempt instead of a connection.
        let mut stream = match hop {
            Some(_) => None,
            None => self.attempt_stream(env.now, node),
        };
        let beside = self.udp_again(env.now, node, stream);
        if beside.is_some() {
            stream = None;
        }
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        let Some(id) = NonZeroU32::new(node) else {
            return;
        };
        if env.now < peer.quiet_until
            || env.now < peer.hold_until
            || peer.retry.message_id().is_some()
        {
            return;
        }
        if hop.is_none() && stream.is_none() && record.endpoint.or(peer.endpoint).is_none() {
            // Without a UDP candidate TCP starts at once (§7.6).
            self.dial_only(env, node);
            return;
        }
        if let Some(hop) = hop.filter(|&hop| !self.has_link(env.now, hop)) {
            self.connect_link(env, hop);
            return;
        }
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        let transport = stream.map_or(InitiatorTransport::Udp, Path::transport);
        let usable = peer.has_current(env.now);
        let Some(permit) = claim(&mut self.permits, usable, id, transport) else {
            return;
        };
        if !peer.retry.start(env.now, jitter(env)) {
            return;
        }
        peer.permit = Some(permit);
        peer.linking = linking;
        peer.round = peer.round.wrapping_add(1);
        // TCP answers a rekey before the second address gets its turn, so the
        // turns go by window there.
        peer.sends = u32::from(beside.is_some() && peer.round & 1 == 1);
        peer.window_ends = later(env.now, REKEY_ATTEMPT_TIME);
        self.clear_race(env.now, node);
        if let Some(path) = beside {
            self.arm_rekey(env.now, node, path);
        }
        self.send_initiation(env, node, false);
        if hop.is_none() && stream.is_none() {
            self.arm_race(env.now, node);
        }
    }

    /// A fresh handshake for every message 1 (§3.10). A failure here is
    /// retried by the window's schedule.
    fn send_initiation(&mut self, env: &mut Env<'_>, node: u32, after_cookie: bool) {
        let Some(record) = self.directory.peer(node) else {
            return;
        };
        if !self.window_permit(env.now, node) {
            return;
        }
        let Some((message_id, path)) = self.next_target(env.now, node, record.endpoint) else {
            return;
        };
        let built = self.build_initiation(env, node, (message_id, path), after_cookie);
        let Some((pending, datagrams)) = built else {
            return;
        };
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        peer.pending = Some(pending);
        for datagram in datagrams {
            self.dispatch(env, node, path, datagram);
        }
    }

    /// The handshake beside this one may have taken its permit (`race.rs`).
    fn window_permit(&mut self, now: MonoMs, node: u32) -> bool {
        let (Some(id), Some(peer)) = (NonZeroU32::new(node), self.peers.get_mut(node)) else {
            return false;
        };
        if peer.permit.is_none() {
            let usable = peer.has_current(now);
            peer.permit = claim(&mut self.permits, usable, id, InitiatorTransport::Udp);
        }
        peer.permit.is_some()
    }

    /// One message 1 for `path`, and what has to be kept for its answer.
    pub(super) fn build_initiation(
        &mut self,
        env: &mut Env<'_>,
        node: u32,
        (message_id, path): (RetryMessageId, Path),
        after_cookie: bool,
    ) -> Option<(Pending<'key>, Vec<Vec<u8>>)> {
        let identity = self.identity;
        let record = self.directory.peer(node)?;
        let wall = self.directory.now(env.wall, env.now);
        let reservation = reserve(&mut self.indices, node, &mut *env.entropy)?;
        let timestamp = self.next_timestamp((node, record.static_public), wall)?;
        let sender_index = reservation.index().get();
        let payload = Initiation {
            sender_index,
            timestamp,
            graph_version: self.directory.graph_version(),
            certificate: &identity.current.certificate,
        };
        let (message, initiator) = Initiator::start(
            &identity.network_id,
            &identity.current.secret,
            &record.static_public,
            &reservation,
            &mut *env.entropy,
            payload,
        )
        .ok()?;
        let peer = self.peers.get(node)?;
        let mac = HandshakeMac::new(&identity.network_id, &record.static_public);
        let cookie = peer
            .cookie
            .as_ref()
            .filter(|(at, _)| *at == path)
            .map(|(_, cookie)| cookie);
        let now = env.now;
        let datagrams = frames(
            MessageKind::Init,
            (sender_index, 0),
            &message,
            path.carrier(self.config.datagram_mtu),
            &mac,
            |bytes| {
                cookie
                    .and_then(|cookie| cookie.mac2(now, bytes))
                    .unwrap_or([0; TAG])
            },
        )?;
        let mac1 = datagrams.first().and_then(|first| first_mac1(first))?;
        let pending = Pending {
            initiator,
            reservation,
            peer_static: record.static_public,
            mac1,
            message_id,
            sent: env.now,
            path,
            after_cookie,
        };
        Some((pending, datagrams))
    }

    /// Drops the previous message 1 and picks where the next one goes.
    fn next_target(
        &mut self,
        now: MonoMs,
        node: u32,
        listed: Option<SocketAddr>,
    ) -> Option<(RetryMessageId, Path)> {
        let linking = self.peers.get(node).is_some_and(|peer| peer.linking);
        let hop = if linking {
            None
        } else {
            self.handshake_hop(now, node)
        };
        let stream = match hop {
            None if !self.datagram_first(node) => self.attempt_stream(now, node),
            _ => None,
        };
        if stream.is_some_and(|path| !self.take_stream_send(path)) {
            return None;
        }
        let peer = self.peers.get_mut(node)?;
        let message_id = peer.retry.message_id()?;
        peer.pending = None;
        let path = match (hop, stream) {
            (Some(hop), _) => Path::Via(hop),
            (None, Some(path)) => path,
            (None, None) => Path::Udp(peer.pick_endpoint(listed)?),
        };
        Some((message_id, path))
    }

    /// Strictly increasing per destination static key (§3.7).
    fn next_timestamp(&mut self, key: (u32, [u8; 32]), wall: WallTime) -> Option<Timestamp> {
        let stamps = match self.timestamps.entry(key) {
            Entry::Occupied(held) => held.into_mut(),
            Entry::Vacant(free) => free.insert(InitiatorTimestamps::new(None)?),
        };
        let stamp = stamps.next(wall)?;
        Some(Timestamp {
            seconds: stamp.0.as_secs(),
            nanoseconds: stamp.0.subsec_nanos(),
        })
    }

    pub(super) fn on_cookie(&mut self, env: &mut Env<'_>, origin: Origin, reply: &[u8]) {
        let Some(index) = reply
            .get(4..8)
            .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
            .map(u32::from_le_bytes)
            .and_then(NonZeroU32::new)
        else {
            return;
        };
        let Some(node) = self.indices.peer(index) else {
            return;
        };
        if origin.contradicts(node) {
            self.count_drop(LinkDrop::Source);
            return;
        }
        let from = origin.path();
        let network = self.identity.network_id;
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        // Only the path that carried message 1 may answer it (§3.5).
        let Some(pending) = peer
            .pending
            .as_ref()
            .filter(|p| p.reservation.index() == index && p.path == from)
        else {
            return;
        };
        let mac = HandshakeMac::new(&network, &pending.peer_static);
        let Some(cookie) = mac.open_reply(env.now, index.get(), &pending.mac1, reply) else {
            return;
        };
        let (message_id, resend) = (pending.message_id, !pending.after_cookie);
        peer.cookie = Some((from, cookie));
        // One immediate resend; its own cookie reply only refreshes the cookie,
        // so a peer that keeps challenging cannot drive a tight loop.
        if resend && peer.retry.cookie(env.now, message_id) {
            peer.sends = peer.sends.wrapping_sub(1);
            self.send_initiation(env, node, true);
        }
    }

    pub(super) fn on_response(&mut self, env: &mut Env<'_>, origin: Origin, datagram: &[u8]) {
        let carrier = match origin {
            Origin::Udp(_) => Carrier::Datagram { mtu: HANDSHAKE_MTU },
            Origin::Relay { .. } => Carrier::Forwarded,
            #[cfg(feature = "tcp")]
            Origin::Stream(..) => Carrier::Tcp,
        };
        let Some(fragment) = Fragment::parse(datagram, carrier) else {
            return;
        };
        if fragment.kind() != MessageKind::Response {
            return;
        }
        let Some(index) = NonZeroU32::new(fragment.receiver_index()) else {
            return;
        };
        let Some(node) = self.indices.peer(index) else {
            return;
        };
        if origin.contradicts(node) {
            self.count_drop(LinkDrop::Source);
            return;
        }
        let Some(sent_to) = self
            .peers
            .get(node)
            .and_then(|peer| peer.pending.as_ref())
            // A message 1 on a connection is only answered there.
            .filter(|pending| {
                pending.reservation.index() == index && pending.path.stream().is_none()
            })
            .map(|pending| pending.path)
        else {
            return;
        };
        let public = self.identity.current.secret.public_key();
        let mac = HandshakeMac::new(&self.identity.network_id, &public);
        let Some(fragment) = fragment.authenticate(|f| mac.verifies_mac1(f.mac1_input(), f.mac1()))
        else {
            return;
        };
        // One slot for the path message 1 went on and one for all others, so
        // that no responder can crowd out the answers to other handshakes. The
        // answer may take another path than the request (§5.3 point 3).
        let from = origin.path();
        let expected = from == sent_to;
        let received = self.responses.receive(
            (from, index),
            fragment,
            env.now,
            |pool, _, _| {
                let free = pool
                    .active()
                    .all(|(&(at, answered), _)| answered != index || (at == sent_to) != expected);
                free.then_some(())
            },
            |_, _| true,
        );
        let Receive::Complete(message) = received else {
            return;
        };
        let indices = (message.sender_index, message.receiver_index);
        let body = message.data.to_vec();
        self.complete_initiation(env, node, origin, indices, &body);
    }

    /// Authenticates and authorizes message 2, then confirms the session.
    pub(super) fn complete_initiation(
        &mut self,
        env: &mut Env<'_>,
        node: u32,
        origin: Origin,
        (sender, receiver): (u32, u32),
        body: &[u8],
    ) {
        let now_secs = self.directory.now(env.wall, env.now).0.as_secs();
        let (Some(id), Some(index)) = (NonZeroU32::new(node), NonZeroU32::new(receiver)) else {
            return;
        };
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        let Some(slot) = peer.slot_for(index) else {
            return;
        };
        let Some(pending) = slot.as_mut() else {
            return;
        };
        let Ok(completed) = pending.initiator.finish(sender, receiver, body) else {
            return;
        };
        let Some(grant) = authorize(
            &self.directory,
            completed.peer_static(),
            PeerIdentity::Responder { node_id: id },
            completed.response().certificate,
            now_secs,
        ) else {
            // The handshake is consumed; the window's schedule sends anew.
            *slot = None;
            return;
        };
        if !peer.take_completion(env.now) {
            return;
        }
        let Some(pending) = peer.slot_for(index).and_then(Option::take) else {
            return;
        };
        peer.connect = false;
        let checked = (grant, now_secs);
        self.install_initiated(env, (node, origin), pending, completed, checked);
    }

    /// The session becomes current, or a standby if another handshake of the
    /// same window came first (§3.10).
    fn install_initiated(
        &mut self,
        env: &mut Env<'_>,
        (node, origin): (u32, Origin),
        pending: Pending<'key>,
        completed: CompletedInitiator,
        (grant, now_secs): (PeerGrant, u64),
    ) {
        let path = pending.path;
        let index = pending.reservation.index();
        #[cfg(feature = "tcp")]
        let sent = pending.sent;
        let Some(session) = Session::new(
            pending.reservation,
            path.session(),
            env.now,
            completed.into_data_session(),
        ) else {
            return;
        };
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        let mtu = path.datagram_mtu(self.config.datagram_mtu);
        let Some(confirmation) = peer
            .sessions
            .install_initiator(env.now, session, peer.round, mtu)
        else {
            return;
        };
        let current = peer.sessions.slot(env.now, index) == Some(Slot::Current);
        // An address that did not answer has not shown that it can be reached.
        let answered = match path {
            Path::Via(_) => false,
            _ => origin.path() == path,
        };
        let link = SessionLink::new(path);
        #[cfg_attr(not(feature = "tcp"), allow(unused_mut))]
        let mut meta = SessionMeta::new(link, grant, answered, env.now, now_secs);
        #[cfg(feature = "tcp")]
        meta.measured(env.now, sent);
        peer.meta.insert(index, meta);
        self.note_session(path, node);
        self.dispatch(env, node, path, confirmation);
        if current {
            self.check_renewed(env, node);
            self.event(Event::SessionUp { peer: node });
        }
        self.settle(env.now, node);
        self.flush(env, node);
        self.kick(env);
    }

    pub(super) fn tick_retry(&mut self, env: &mut Env<'_>, node: u32) {
        let jitter = jitter(env);
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        match peer.retry.tick(env.now, jitter) {
            RetryAction::Idle => {}
            RetryAction::Send => {
                if !self.give_up_stream(env, node) {
                    self.send_initiation(env, node, false);
                    self.send_lane(env, node);
                }
            }
            RetryAction::Failed => {
                // From the window boundary, even when polled late.
                let until = later(peer.window_ends, RETRY_COOLDOWN);
                self.end_window(env, node, until);
            }
        }
    }

    /// An attempt failed: no new one for `node` before `until`.
    pub(super) fn end_window(&mut self, env: &mut Env<'_>, node: u32, until: MonoMs) {
        self.fail(node, until);
        self.drop_dial(env.now, node);
        self.drop_spent(env.now, node);
        // Peers that wait for this link have nothing to wait for.
        for behind in self.waiting_on(node) {
            self.fail(behind, until);
        }
        self.kick(env);
    }

    fn fail(&mut self, node: u32, until: MonoMs) {
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        peer.cancel_attempt();
        peer.connect = false;
        peer.endpoint = None;
        while peer.dequeue().is_some() {}
        peer.quiet_until = until;
        self.event(Event::AttemptFailed { peer: node });
    }
}

/// `mac1` sits before the trailing `mac2` (§3.2).
fn first_mac1(datagram: &[u8]) -> Option<[u8; TAG]> {
    let end = datagram.len().checked_sub(TAG)?;
    datagram.get(end.checked_sub(TAG)?..end)?.try_into().ok()
}
