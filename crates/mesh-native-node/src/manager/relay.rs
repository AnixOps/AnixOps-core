//! The two layers of §5.1: next hops, and forwarding frames in link sessions.

use std::num::NonZeroU32;

use mesh_native_core::data::{DataPayload, Padding};
use mesh_native_core::session::Slot;
use mesh_native_core::MonoMs;

use super::{Manager, Origin};
use crate::link::{Path, FORWARD_OVERHEAD};
use crate::local::MIN_DATAGRAM;
use crate::peer::SessionLink;
use crate::{Env, Event, Frame, LinkDrop, PeerDirectory};

/// A direct link heard this recently gets a rekey's first messages 1; link
/// probes are at most 15 s apart (§10.2).
const DIRECT_FRESH_MS: u64 = 20_000;
/// How many go over it before the attempt takes the next hop.
const DIRECT_TRIES: u32 = 2;

impl<D: PeerDirectory> Manager<'_, D> {
    /// Reaches `node` through a link session with `hop`, or directly again with
    /// `None`. A session set up directly carries over to the new path (§5.1
    /// point 5). One set up through frames has no address and is closed when
    /// the next hop goes. A session on a TCP connection cannot move into frames
    /// and is closed when a next hop is set, together with a dialled connection
    /// left without one. Returns false, changing nothing, for a next hop that
    /// is not another listed member that may relay, or that would nest one
    /// route in another, and while `datagram_mtu` is below the 786 bytes a
    /// forwarded handshake needs.
    pub fn set_next_hop(&mut self, env: &mut Env<'_>, node: u32, hop: Option<u32>) -> bool {
        match hop {
            Some(hop) => {
                if !self.may_route(node, hop) {
                    return false;
                }
                let current = self.current_path(env.now, node);
                if matches!(current, Some(Path::Udp(_))) {
                    self.detours.insert(node);
                }
                // Repeating a route must not restart a running handshake.
                if self.routes.get(&node) == Some(&hop) {
                    return true;
                }
                self.routes.insert(node, hop);
                // A session on a connection cannot move into frames, and one
                // still being dialled would undo the route.
                self.drop_dials(env.now, node);
                self.close_where(env.now, node, |link| link.path().stream().is_some());
            }
            None => {
                self.routes.remove(&node);
                self.detours.remove(&node);
                self.close_where(env.now, node, |link| !link.is_link());
            }
        }
        // An outstanding message 1 went the old way.
        if let Some(peer) = self.peers.get_mut(node) {
            peer.cancel_attempt();
        }
        self.drop_spent(env.now, node);
        self.maybe_start(env, node);
        self.kick(env);
        self.peers.rearm(env.now);
        true
    }

    /// How many frames, control messages and payloads were dropped for `reason`.
    pub fn link_dropped(&self, reason: LinkDrop) -> u64 {
        self.link_drops[reason as usize]
    }

    /// Sends a frame that arrived from the link peer `from`, as
    /// [`Event::Transit`] reported it, on to `next_hop` with its `ttl` lowered.
    /// The caller decides whether this node may forward it at all, and owes the
    /// quotas of §9.3. False if nothing was sent: hand-off is off, the frame is
    /// for this node, it would return where it came from, its `ttl` ran out, or
    /// there is no link session with `next_hop`.
    pub fn relay(&mut self, env: &mut Env<'_>, from: u32, next_hop: u32, frame: &[u8]) -> bool {
        let own = self.identity.node_id.get();
        // An access node forwards nothing (§9.1).
        let allowed = self.config.relay_handoff
            && self.directory.may_relay(own)
            && next_hop != from
            && Frame::parse(frame).is_some_and(|parsed| {
                parsed.src_node != own && parsed.target() != own && parsed.ttl > 1
            });
        if !allowed {
            return false;
        }
        let mut onward = frame.to_vec();
        if let Some(ttl) = onward.get_mut(1) {
            *ttl -= 1;
        }
        let sent = self.send_frame(env, next_hop, &onward);
        self.peers.rearm(env.now);
        sent
    }

    pub(super) fn count_drop(&mut self, reason: LinkDrop) {
        let counter = &mut self.link_drops[reason as usize];
        *counter = counter.saturating_add(1);
    }

    /// One frame from the link session `index` of `link` (§5.2 point 2).
    pub(super) fn on_frame(
        &mut self,
        env: &mut Env<'_>,
        (link, index): (u32, NonZeroU32),
        bytes: &[u8],
    ) {
        let own = self.identity.node_id.get();
        let Some(frame) = Frame::parse(bytes) else {
            return self.count_drop(LinkDrop::Frame);
        };
        if frame.src_node == own {
            return self.count_drop(LinkDrop::Loop);
        }
        let passing = frame.route_pos < frame.route_len();
        if frame.dst_node == own && passing {
            return self.count_drop(LinkDrop::Frame);
        }
        if passing || frame.dst_node != own {
            if !self.config.relay_handoff || !self.directory.may_relay(own) {
                return self.count_drop(LinkDrop::Transit);
            }
            return self.event(Event::Transit {
                from: link,
                frame: bytes.to_vec(),
            });
        }
        if frame.payload.first() == Some(&8) {
            #[cfg(feature = "source-route")]
            return self.event(Event::PathError {
                link,
                packet: frame.payload.to_vec(),
            });
            #[cfg(not(feature = "source-route"))]
            return self.count_drop(LinkDrop::Payload);
        }
        let origin = Origin::Relay {
            hop: link,
            index,
            src: frame.src_node,
        };
        self.receive(env, origin, frame.payload);
    }

    /// Puts one protocol datagram for `node` on its way.
    pub(super) fn dispatch(&mut self, env: &mut Env<'_>, node: u32, path: Path, datagram: Vec<u8>) {
        match path {
            Path::Udp(to) => self.transmit(to, datagram),
            #[cfg(feature = "tcp")]
            Path::Stream(connection, _) => self.stream_send(connection, &datagram),
            Path::Via(hop) => {
                let frame = Frame::encode(self.identity.node_id.get(), node, &datagram);
                // A lost frame is a lost datagram, but ask for the link.
                if !self.send_frame(env, hop, &frame) {
                    self.connect_link(env, hop);
                }
            }
        }
    }

    /// Seals a frame in the current link session with `hop`. A link session
    /// never runs through another next hop.
    pub(super) fn send_frame(&mut self, env: &mut Env<'_>, hop: u32, frame: &[u8]) -> bool {
        let mtu = self.carrier_mtu(env.now, hop);
        let Some(peer) = self.peers.get_mut(hop) else {
            return false;
        };
        let Some((traffic, datagram)) =
            peer.sessions
                .send(env.now, DataPayload::Forward(frame), Padding::None, mtu)
        else {
            return false;
        };
        let path = peer.meta.get(&traffic.index).map(|meta| meta.link.path());
        // A link session is direct, so this never comes back here.
        let Some(path) = path.filter(|path| !matches!(path, Path::Via(_))) else {
            return false;
        };
        self.dispatch(env, hop, path, datagram);
        if traffic.rekey {
            self.start_attempt(env, hop);
        }
        self.watch_sent(env.now, hop);
        true
    }

    /// The next hop of `node`: the configured one, or the link peer its current
    /// relayed session was last heard through. A current session on a
    /// connection only speaks there, so it has none.
    pub(super) fn next_hop(&mut self, now: MonoMs, node: u32) -> Option<u32> {
        let current = self.current_path(now, node);
        if current.is_some_and(|path| path.stream().is_some()) {
            return None;
        }
        self.routes.get(&node).copied().or(match current {
            Some(Path::Via(hop)) => Some(hop),
            _ => None,
        })
    }

    /// The next hop a handshake with `node` takes. None while the direct link
    /// under a next hop still answers, for the first messages 1 of an attempt,
    /// so that a rekey keeps that link (§5.3 point 5).
    pub(super) fn handshake_hop(&mut self, now: MonoMs, node: u32) -> Option<u32> {
        let hop = self.next_hop(now, node)?;
        let direct = self.link_kept(now, node)
            && self.peers.get(node).is_some_and(|peer| {
                let heard = peer
                    .direct_heard
                    .is_some_and(|at| now.0.saturating_sub(at.0) < DIRECT_FRESH_MS);
                // Between attempts the count of the last one still stands.
                heard && (peer.retry.message_id().is_none() || peer.sends < DIRECT_TRIES)
            });
        (!direct).then_some(hop)
    }

    /// A next hop overrides a direct link session with `node`.
    fn link_kept(&mut self, now: MonoMs, node: u32) -> bool {
        self.routes.contains_key(&node)
            && matches!(self.current_path(now, node), Some(Path::Udp(_)))
    }

    /// The next hop of `node` was chosen over its direct link, by routing or the
    /// host, and is not path switching's to undo.
    pub(crate) fn detoured(&mut self, now: MonoMs, node: u32) -> bool {
        self.detours.contains(&node) && self.link_kept(now, node)
    }

    /// Whether frames can leave through `hop` now.
    pub(super) fn has_link(&mut self, now: MonoMs, hop: u32) -> bool {
        let Some(peer) = self.peers.get_mut(hop) else {
            return false;
        };
        let sessions = &mut peer.sessions;
        peer.meta.iter().any(|(&index, meta)| {
            meta.link.is_link() && sessions.slot(now, index) == Some(Slot::Current)
        })
    }

    /// Asks for the link session a peer behind `hop` waits for. A session that
    /// `hop` set up through a relay is none, so the attempt goes out directly.
    pub(super) fn connect_link(&mut self, env: &mut Env<'_>, hop: u32) {
        if self.has_link(env.now, hop) || !self.ensure_peer(env.now, hop) {
            return;
        }
        if let Some(peer) = self.peers.get_mut(hop) {
            peer.connect = !peer.has_current(env.now);
        }
        self.start_link(env, hop);
    }

    /// Destinations behind `hop` that have no attempt of their own open.
    pub(super) fn waiting_on(&self, hop: u32) -> Vec<u32> {
        self.peers
            .waiting()
            .into_iter()
            .filter(|node| self.routes.get(node) == Some(&hop))
            .collect()
    }

    pub(super) fn may_route(&self, node: u32, hop: u32) -> bool {
        let own = self.identity.node_id.get();
        self.config.datagram_mtu >= MIN_DATAGRAM + FORWARD_OVERHEAD
            && node != own
            && hop != own
            && hop != node
            && !self.routes.contains_key(&hop)
            && !self.routes.values().any(|&used| used == node)
            && self.directory.peer(node).is_some()
            && self.directory.peer(hop).is_some()
            && self.directory.may_relay(hop)
    }

    pub(super) fn close_where(
        &mut self,
        now: MonoMs,
        node: u32,
        gone: impl Fn(&SessionLink) -> bool,
    ) {
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        for (&index, meta) in &peer.meta {
            if gone(&meta.link) {
                peer.sessions.invalidate(index);
            }
        }
        self.settle(now, node);
    }
}
