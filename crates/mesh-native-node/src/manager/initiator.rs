//! The initiating side: attempt windows, retries, cookies and message 2.

use std::collections::btree_map::Entry;
use std::net::SocketAddr;
use std::num::NonZeroU32;

use mesh_native_core::admission::limits::InitiatorTransport;
use mesh_native_core::admission::replay::InitiatorTimestamps;
use mesh_native_core::admission::HandshakeMac;
use mesh_native_core::authorization::PeerIdentity;
use mesh_native_core::fragment::{Carrier, Fragment, MessageKind, Receive};
use mesh_native_core::handshake::{Initiation, Initiator, Timestamp};
use mesh_native_core::session::{
    Carrier as SessionCarrier, RetryAction, RetryMessageId, Session, REKEY_ATTEMPT_TIME,
    RETRY_COOLDOWN,
};
use mesh_native_core::{MonoMs, WallTime};

use super::{authorize, frames, reserve, Manager, HANDSHAKE_MTU};
use crate::peer::{Pending, SessionMeta};
use crate::{Env, Event, PeerDirectory};

const TAG: usize = 16;

fn later(now: MonoMs, by: std::time::Duration) -> MonoMs {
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

impl<D: PeerDirectory> Manager<'_, D> {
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
    pub(super) fn start_attempt(&mut self, env: &mut Env<'_>, node: u32) {
        let Some(record) = self.directory.peer(node) else {
            return;
        };
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        let Some(id) = NonZeroU32::new(node) else {
            return;
        };
        if env.now < peer.quiet_until
            || env.now < peer.hold_until
            || peer.retry.message_id().is_some()
            || record.endpoint.or(peer.endpoint).is_none()
        {
            return;
        }
        // Part of the pool is kept for rekeys (§3.7).
        let permit = if peer.has_current(env.now) {
            self.permits.try_start(id, InitiatorTransport::Udp)
        } else {
            self.permits.try_start_new(id, InitiatorTransport::Udp)
        };
        let Some(permit) = permit else {
            return;
        };
        if !peer.retry.start(env.now, jitter(env)) {
            return;
        }
        peer.permit = Some(permit);
        peer.round = peer.round.wrapping_add(1);
        peer.sends = 0;
        peer.window_ends = later(env.now, REKEY_ATTEMPT_TIME);
        self.send_initiation(env, node, false);
    }

    /// A fresh handshake for every message 1 (§3.10). A failure here is
    /// retried by the window's schedule.
    fn send_initiation(&mut self, env: &mut Env<'_>, node: u32, after_cookie: bool) {
        let identity = self.identity;
        let Some(record) = self.directory.peer(node) else {
            return;
        };
        let wall = self.directory.now(env.wall, env.now);
        let Some((message_id, endpoint)) = self.next_target(node, record.endpoint) else {
            return;
        };
        let Some(reservation) = reserve(&mut self.indices, node, &mut *env.entropy) else {
            return;
        };
        let Some(timestamp) = self.next_timestamp((node, record.static_public), wall) else {
            return;
        };
        let sender_index = reservation.index().get();
        let payload = Initiation {
            sender_index,
            timestamp,
            graph_version: self.directory.graph_version(),
            certificate: &identity.current.certificate,
        };
        let Ok((message, initiator)) = Initiator::start(
            &identity.network_id,
            &identity.current.secret,
            &record.static_public,
            &reservation,
            &mut *env.entropy,
            payload,
        ) else {
            return;
        };
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        let mac = HandshakeMac::new(&identity.network_id, &record.static_public);
        let cookie = peer
            .cookie
            .as_ref()
            .filter(|(at, _)| *at == endpoint)
            .map(|(_, cookie)| cookie);
        let now = env.now;
        let Some(datagrams) = frames(
            MessageKind::Init,
            (sender_index, 0),
            &message,
            self.config.datagram_mtu,
            &mac,
            |bytes| {
                cookie
                    .and_then(|cookie| cookie.mac2(now, bytes))
                    .unwrap_or([0; TAG])
            },
        ) else {
            return;
        };
        let Some(mac1) = datagrams.first().and_then(|first| first_mac1(first)) else {
            return;
        };
        peer.pending = Some(Pending {
            initiator,
            reservation,
            peer_static: record.static_public,
            mac1,
            message_id,
            sent: env.now,
            endpoint,
            after_cookie,
        });
        for datagram in datagrams {
            self.transmit(endpoint, datagram);
        }
    }

    /// Drops the previous message 1 and picks where the next one goes.
    fn next_target(
        &mut self,
        node: u32,
        listed: Option<SocketAddr>,
    ) -> Option<(RetryMessageId, SocketAddr)> {
        let peer = self.peers.get_mut(node)?;
        let message_id = peer.retry.message_id()?;
        peer.pending = None;
        Some((message_id, peer.pick_endpoint(listed)?))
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

    pub(super) fn on_cookie(&mut self, env: &mut Env<'_>, from: SocketAddr, reply: &[u8]) {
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
        let network = self.identity.network_id;
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        // Only the path that carried message 1 may answer it (§3.5).
        let Some(pending) = peer
            .pending
            .as_ref()
            .filter(|p| p.reservation.index() == index && p.endpoint == from)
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

    pub(super) fn on_response(&mut self, env: &mut Env<'_>, from: SocketAddr, datagram: &[u8]) {
        let carrier = Carrier::Datagram { mtu: HANDSHAKE_MTU };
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
        let Some(endpoint) = self
            .peers
            .get(node)
            .and_then(|peer| peer.pending.as_ref())
            .filter(|pending| pending.reservation.index() == index)
            .map(|pending| pending.endpoint)
        else {
            return;
        };
        let public = self.identity.current.secret.public_key();
        let mac = HandshakeMac::new(&self.identity.network_id, &public);
        let Some(fragment) = fragment.authenticate(|f| mac.verifies_mac1(f.mac1_input(), f.mac1()))
        else {
            return;
        };
        // One slot for the address message 1 went to and one for all others, so
        // that no responder can crowd out the answers to other handshakes.
        let expected = from == endpoint;
        let received = self.responses.receive(
            (from, index),
            fragment,
            env.now,
            |pool, _, _| {
                let free = pool
                    .active()
                    .all(|(&(at, answered), _)| answered != index || (at == endpoint) != expected);
                free.then_some(())
            },
            |_, _| true,
        );
        let Receive::Complete(message) = received else {
            return;
        };
        let indices = (message.sender_index, message.receiver_index);
        let body = message.data.to_vec();
        self.complete_initiation(env, node, from, indices, &body);
    }

    /// Authenticates and authorizes message 2, then confirms the session.
    fn complete_initiation(
        &mut self,
        env: &mut Env<'_>,
        node: u32,
        from: SocketAddr,
        (sender, receiver): (u32, u32),
        body: &[u8],
    ) {
        let now_secs = self.directory.now(env.wall, env.now).0.as_secs();
        let Some(id) = NonZeroU32::new(node) else {
            return;
        };
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        let Some(pending) = peer.pending.as_mut() else {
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
            peer.pending = None;
            return;
        };
        if !peer.retry.complete(env.now) {
            return;
        }
        let Some(pending) = peer.pending.take() else {
            return;
        };
        peer.permit = None;
        peer.connect = false;
        let endpoint = pending.endpoint;
        let index = pending.reservation.index();
        let Some(session) = Session::new(
            pending.reservation,
            SessionCarrier::Udp,
            env.now,
            completed.into_data_session(),
        ) else {
            return;
        };
        let Some(confirmation) =
            peer.sessions
                .install_initiator(env.now, session, peer.round, self.config.datagram_mtu)
        else {
            return;
        };
        // An address that did not answer has not shown that it can be reached.
        let meta = SessionMeta::new(endpoint, grant, from == endpoint, env.now, now_secs);
        peer.meta.insert(index, meta);
        self.transmit(endpoint, confirmation);
        self.event(Event::SessionUp { peer: node });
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
            RetryAction::Send => self.send_initiation(env, node, false),
            RetryAction::Failed => {
                peer.cancel_attempt();
                peer.connect = false;
                peer.endpoint = None;
                while peer.dequeue().is_some() {}
                // From the window boundary, even when polled late.
                peer.quiet_until = later(peer.window_ends, RETRY_COOLDOWN);
                self.event(Event::AttemptFailed { peer: node });
                self.kick(env);
            }
        }
    }
}

/// `mac1` sits before the trailing `mac2` (§3.2).
fn first_mac1(datagram: &[u8]) -> Option<[u8; TAG]> {
    let end = datagram.len().checked_sub(TAG)?;
    datagram.get(end.checked_sub(TAG)?..end)?.try_into().ok()
}
