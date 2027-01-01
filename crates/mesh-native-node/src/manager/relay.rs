//! The two layers of §5.1: next hops, and forwarding frames in link sessions.

use std::num::NonZeroU32;

use mesh_native_core::data::{DataPayload, Padding};
use mesh_native_core::session::Slot;
use mesh_native_core::MonoMs;

use super::{Manager, Origin};
use crate::peer::{Path, SessionLink};
use crate::{Env, Event, Frame, LinkDrop, PeerDirectory};

impl<D: PeerDirectory> Manager<'_, D> {
    /// Reaches `node` through a link session with `hop`, or directly again with
    /// `None`. A session set up directly carries over to the new path (§5.1
    /// point 5). One set up through frames has no address and is closed when
    /// the next hop goes. Returns false, changing nothing, for a next hop that
    /// is not another listed member, or that would nest one route in another.
    pub fn set_next_hop(&mut self, env: &mut Env<'_>, node: u32, hop: Option<u32>) -> bool {
        match hop {
            Some(hop) => {
                if !self.may_route(node, hop) {
                    return false;
                }
                // Repeating a route must not restart a running handshake.
                if self.routes.get(&node) == Some(&hop) {
                    return true;
                }
                self.routes.insert(node, hop);
            }
            None => {
                self.routes.remove(&node);
                self.close_relayed(env.now, node);
            }
        }
        // An outstanding message 1 went the old way.
        if let Some(peer) = self.peers.get_mut(node) {
            peer.cancel_attempt();
        }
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
        let allowed = self.config.relay_handoff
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
            if !self.config.relay_handoff {
                return self.count_drop(LinkDrop::Transit);
            }
            return self.event(Event::Transit {
                from: link,
                frame: bytes.to_vec(),
            });
        }
        if frame.payload.first() == Some(&8) {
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
    fn send_frame(&mut self, env: &mut Env<'_>, hop: u32, frame: &[u8]) -> bool {
        let mtu = self.config.datagram_mtu;
        let Some(peer) = self.peers.get_mut(hop) else {
            return false;
        };
        let Some((traffic, datagram)) =
            peer.sessions
                .send(env.now, DataPayload::Forward(frame), Padding::None, mtu)
        else {
            return false;
        };
        let address = peer
            .meta
            .get(&traffic.index)
            .and_then(|meta| meta.link.endpoint());
        let Some(to) = address else {
            return false;
        };
        self.transmit(to, datagram);
        if traffic.rekey {
            self.start_attempt(env, hop);
        }
        true
    }

    /// The next hop of `node`: the configured one, or the link peer its current
    /// relayed session was last heard through.
    pub(super) fn next_hop(&mut self, now: MonoMs, node: u32) -> Option<u32> {
        if let Some(&hop) = self.routes.get(&node) {
            return Some(hop);
        }
        let peer = self.peers.get_mut(node)?;
        let sessions = &mut peer.sessions;
        let (_, meta) = peer
            .meta
            .iter()
            .find(|&(&index, _)| sessions.slot(now, index) == Some(Slot::Current))?;
        match meta.link {
            SessionLink::Relayed(hop) => Some(hop),
            SessionLink::Direct(_) => None,
        }
    }

    /// Whether frames can leave through `hop` now.
    pub(super) fn has_link(&mut self, now: MonoMs, hop: u32) -> bool {
        let Some(peer) = self.peers.get_mut(hop) else {
            return false;
        };
        let sessions = &mut peer.sessions;
        peer.meta.iter().any(|(&index, meta)| {
            meta.link.endpoint().is_some() && sessions.slot(now, index) == Some(Slot::Current)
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

    fn may_route(&self, node: u32, hop: u32) -> bool {
        let own = self.identity.node_id.get();
        node != own
            && hop != own
            && hop != node
            && !self.routes.contains_key(&hop)
            && !self.routes.values().any(|&used| used == node)
            && self.directory.peer(node).is_some()
            && self.directory.peer(hop).is_some()
    }

    fn close_relayed(&mut self, now: MonoMs, node: u32) {
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        for (&index, meta) in &peer.meta {
            if meta.link.endpoint().is_none() {
                peer.sessions.invalidate(index);
            }
        }
        self.settle(now, node);
    }
}
