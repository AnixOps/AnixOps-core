//! The responding side: admission, the driver's handshake hooks and glare.

use std::cell::Cell;
use std::num::NonZeroU32;

use mesh_native_core::admission::replay::ReplayPeer;
use mesh_native_core::admission::{AdmissionTime, FirstReceive, HandshakeMac, Source};
use mesh_native_core::asymmetric::X25519Secret;
use mesh_native_core::authorization::PeerIdentity;
use mesh_native_core::data::EndpointTracker;
use mesh_native_core::fragment::{Fragment, MessageKind, Receive};
use mesh_native_core::handshake::{Initiation, Response};
use mesh_native_core::session::{
    yield_initiation, Carrier, IndexReservation, IndexTable, Session, REKEY_TIMEOUT,
};
use mesh_native_core::MonoMs;
use mesh_native_driver::{ResponderHandshake, Response as Outcome, Work, WorkerReply};

use super::{authorize, frames, reserve, Manager, Origin, HANDSHAKE_MTU};
use crate::peer::{Path, Peers, SessionLink, SessionMeta};
use crate::{Env, LinkDrop, LocalIdentity, PeerDirectory, PeerGrant};

/// An authorized initiation, with what message 2 needs.
pub(super) struct Granted {
    node: NonZeroU32,
    grant: PeerGrant,
    reservation: IndexReservation,
    remote_index: u32,
    remote_static: [u8; 32],
    certificate: Vec<u8>,
    now_secs: u64,
}

/// The driver's view of the manager while it answers one initiation.
struct Answer<'a, 'key, D> {
    identity: &'a LocalIdentity,
    directory: &'a D,
    peers: &'a Peers<'key>,
    max_peers: usize,
    indices: &'a mut IndexTable,
    entropy: &'a mut dyn FnMut(&mut [u8]),
    now: MonoMs,
    now_secs: u64,
    /// The local key that opened message 1.
    key: Cell<usize>,
    /// The `src_node` of the frame that carried message 1, if one did.
    claimed: Option<u32>,
    /// Set when the authenticated peer is not `claimed`.
    contradicted: bool,
}

impl<D: PeerDirectory> ResponderHandshake<Vec<u8>> for Answer<'_, '_, D> {
    type Authorized = Granted;

    fn local_key(&self, local_key: usize) -> Option<(&[u8; 16], &X25519Secret)> {
        let key = self.identity.keys().nth(local_key)?;
        self.key.set(local_key);
        Some((&self.identity.network_id, &key.secret))
    }

    fn message<'a>(&self, message: &'a Vec<u8>) -> &'a [u8] {
        message
    }

    fn identify(&self, static_public: [u8; 32]) -> Option<ReplayPeer> {
        let node_id = NonZeroU32::new(self.directory.node_by_static_key(&static_public)?)?;
        (node_id != self.identity.node_id).then_some(ReplayPeer {
            node_id,
            static_public,
        })
    }

    fn authorize(&mut self, peer: ReplayPeer, payload: Initiation<'_>) -> Option<Granted> {
        let node = peer.node_id.get();
        // The reply is routed to `src_node`, so it must be who authenticated.
        if self.claimed.is_some_and(|claimed| claimed != node) {
            self.contradicted = true;
            return None;
        }
        let held = self.peers.get(node);
        // Glare (§3.10): the smaller node ID keeps its own initiation. Only one
        // sent at almost the same time counts. An older one went unanswered, and
        // the peer's initiation may be the only direction that works.
        let recent = held
            .and_then(|state| state.pending.as_ref())
            .is_some_and(|pending| {
                let age = self.now.0.saturating_sub(pending.sent.0);
                u128::from(age) < REKEY_TIMEOUT.as_millis()
            });
        if recent && !yield_initiation(self.identity.node_id.get(), node) {
            return None;
        }
        if held.is_none()
            && self.peers.len() >= self.max_peers
            && self.peers.idle(self.now).is_none()
        {
            return None;
        }
        let grant = authorize(
            self.directory,
            &peer.static_public,
            PeerIdentity::Initiator {
                node_id: peer.node_id,
            },
            payload.certificate,
            self.now_secs,
        )?;
        let certificate = self
            .identity
            .keys()
            .nth(self.key.get())?
            .certificate
            .clone();
        Some(Granted {
            node: peer.node_id,
            grant,
            reservation: reserve(self.indices, node, &mut *self.entropy)?,
            remote_index: payload.sender_index,
            remote_static: peer.static_public,
            certificate,
            now_secs: self.now_secs,
        })
    }

    fn response<'a>(
        &mut self,
        authorized: &'a Granted,
    ) -> Option<(&'a IndexReservation, Response<'a>)> {
        let response = Response {
            sender_index: authorized.reservation.index().get(),
            receiver_index: authorized.remote_index,
            graph_version: self.directory.graph_version(),
            certificate: &authorized.certificate,
        };
        Some((&authorized.reservation, response))
    }

    fn entropy(&mut self, output: &mut [u8]) {
        (self.entropy)(output);
    }
}

impl<D: PeerDirectory> Manager<'_, D> {
    /// One fragment of message 1 through admission and reassembly (§3.6).
    pub(super) fn on_initiation(&mut self, env: &mut Env<'_>, origin: Origin, datagram: &[u8]) {
        // Quotas of a forwarded initiation go to the link peer, not to the
        // claimed source (§§3.7 and 5.3).
        let source = match origin {
            Origin::Udp(from) => Source::Udp(from),
            Origin::Relay { hop, index, src } => Source::Forwarded {
                peer: hop,
                session: index.get(),
                src_node: src,
            },
        };
        let Some(ingress) = source.ingress_key(env.now, None) else {
            return;
        };
        let Some(fragment) = Fragment::parse(datagram, source.carrier(HANDSHAKE_MTU)) else {
            return;
        };
        let admission = self.driver.admission_mut();
        let received = if fragment.frag_idx() == 0 {
            match admission.receive_first(
                &mut self.requests,
                env.now,
                &ingress,
                &self.sources,
                fragment,
                &mut *env.entropy,
            ) {
                FirstReceive::Cookie(reply) => {
                    // Back on the link that brought it (§3.5.2).
                    let to = match origin {
                        Origin::Udp(_) => 0,
                        Origin::Relay { src, .. } => src,
                    };
                    self.dispatch(env, to, origin.path(), reply.to_vec());
                    return;
                }
                FirstReceive::Reassembly(received) => received,
            }
        } else {
            admission.receive_tail(&mut self.requests, env.now, &ingress, fragment)
        };
        let Receive::Complete(message) = received else {
            return;
        };
        // A full queue or a stage A denial drops the message silently.
        let _ = self
            .driver
            .try_enqueue_with(env.now, message.context, None, || message.data.to_vec());
        while let Some(work) = self.driver.dequeue(env.now) {
            self.answer(env, work);
        }
    }

    fn answer(&mut self, env: &mut Env<'_>, work: Work<Vec<u8>>) {
        let origin = match work.source() {
            Source::Udp(from) => Origin::Udp(from),
            Source::Forwarded {
                peer,
                session,
                src_node,
            } => {
                let Some(index) = NonZeroU32::new(session) else {
                    return;
                };
                Origin::Relay {
                    hop: peer,
                    index,
                    src: src_node,
                }
            }
            Source::Tcp(_) | Source::Quic(_) => return,
        };
        let at = AdmissionTime {
            monotonic_ms: env.now,
            wall: self.directory.now(env.wall, env.now),
        };
        let mut handshake = Answer {
            identity: self.identity,
            directory: &self.directory,
            peers: &self.peers,
            max_peers: self.config.max_peers,
            indices: &mut self.indices,
            entropy: &mut *env.entropy,
            now: env.now,
            now_secs: at.wall.0.as_secs(),
            key: Cell::new(0),
            claimed: match origin {
                Origin::Udp(_) => None,
                Origin::Relay { src, .. } => Some(src),
            },
            contradicted: false,
        };
        let outcome = self
            .driver
            .respond(at, &mut self.replay, work, None, &mut handshake);
        if handshake.contradicted {
            self.count_drop(LinkDrop::Source);
        }
        if let Outcome::Reply { reply, authorized } = outcome {
            self.accept(env, origin, reply, authorized);
        }
    }

    /// Stages the unconfirmed session and sends message 2.
    fn accept(&mut self, env: &mut Env<'_>, origin: Origin, reply: WorkerReply, peer: Granted) {
        let node = peer.node.get();
        if !self.ensure_peer(env.now, node) {
            return;
        }
        let Some(state) = self.peers.get_mut(node) else {
            return;
        };
        state.cancel_attempt();
        let hold = u64::try_from(REKEY_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
        state.hold_until = MonoMs(env.now.0.saturating_add(hold));
        let index = peer.reservation.index();
        let (carrier, link) = match origin {
            Origin::Udp(from) => (
                Carrier::Udp,
                SessionLink::Direct(EndpointTracker::new(from)),
            ),
            Origin::Relay { hop, .. } => (Carrier::Relay, SessionLink::Relayed(hop)),
        };
        let Some(session) = Session::new(peer.reservation, carrier, env.now, reply.session) else {
            return;
        };
        if !state.sessions.install_responder(env.now, session) {
            return;
        }
        state.meta.insert(
            index,
            SessionMeta::new(link, peer.grant, false, env.now, peer.now_secs),
        );
        let mac = HandshakeMac::new(&self.identity.network_id, &peer.remote_static);
        // The answer follows this node's own next hop, if it has one (§5.3
        // point 3).
        let path = self
            .routes
            .get(&node)
            .map_or(origin.path(), |&hop| Path::Via(hop));
        let datagrams = frames(
            MessageKind::Response,
            (index.get(), peer.remote_index),
            &reply.message,
            (path, self.config.datagram_mtu),
            &mac,
            |_| [0; 16],
        );
        for datagram in datagrams.into_iter().flatten() {
            self.dispatch(env, node, path, datagram);
        }
        self.settle(env.now, node);
        // A yielded attempt returned its permit.
        self.kick(env);
    }
}
