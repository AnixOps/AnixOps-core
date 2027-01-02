//! What the manager does for source routing (§6): the route of the inner
//! packets it originates, path probes and PathError packets.

use mesh_native_core::data::{DataPayload, Padding};

use super::data::Way;
use super::Manager;
use crate::control::PATH_PROBE;
use crate::link::{DATA_OVERHEAD, FORWARD_OVERHEAD};
use crate::source_route::{PathTarget, SourceRoute, MAX_WAYPOINTS};
use crate::{Env, Frame, PeerDirectory, SendError};

impl<D: PeerDirectory> Manager<'_, D> {
    /// Routes the inner packets of one path, or forgets it (§6.1).
    /// [`crate::source_route::SourceRouter::pump`] calls this.
    pub fn set_source_path(&mut self, route_id: u32, entry: Option<(PathTarget, SourceRoute)>) {
        self.source_paths.set(route_id, entry);
    }

    /// Sends a PathProbe in the session with `node`, through the waypoints
    /// `via` (§6.6). It leaves through the link session with `first_hop`, or
    /// with the next hop towards the first waypoint. A missing session is asked
    /// for, and nothing is queued.
    pub fn send_probe(
        &mut self,
        env: &mut Env<'_>,
        node: u32,
        (first_hop, via): (Option<u32>, &[u32]),
        body: &[u8],
    ) -> Result<(), SendError> {
        let result = self.probe_out(env, node, (first_hop, via), body);
        self.peers.rearm(env.now);
        result
    }

    fn probe_out(
        &mut self,
        env: &mut Env<'_>,
        node: u32,
        (first_hop, via): (Option<u32>, &[u32]),
        body: &[u8],
    ) -> Result<(), SendError> {
        if body.first() != Some(&PATH_PROBE) || via.len() > MAX_WAYPOINTS {
            return Err(SendError::Packet);
        }
        let first = first_hop.or_else(|| via.first().map(|&waypoint| self.hop_to(waypoint)));
        let next = first.filter(|&next| {
            let own = self.identity.node_id.get();
            next != own && !via.contains(&node) && (next != node || via.is_empty())
        });
        let Some(next) = next else {
            return Err(SendError::Route);
        };
        if !self.ready_link(env, next) {
            return Err(SendError::NoSession);
        }
        if !self.ensure_peer(env.now, node) {
            return Err(SendError::UnknownPeer);
        }
        self.close_expired(env.now, node);
        let current = self.current_path(env.now, node);
        if current.is_none_or(|path| path.stream().is_some()) {
            self.connect(env, node);
            return Err(SendError::NoSession);
        }
        let mtu = self
            .config
            .datagram_mtu
            .saturating_sub(FORWARD_OVERHEAD + via.len() * 4);
        let Some(peer) = self.peers.get_mut(node) else {
            return Err(SendError::NoSession);
        };
        let Some((traffic, datagram)) =
            peer.sessions
                .send(env.now, DataPayload::Control(body), Padding::None, mtu)
        else {
            return Err(SendError::Mtu {
                available: mtu.saturating_sub(DATA_OVERHEAD),
            });
        };
        self.send_routed(env, (next, node), via, &datagram);
        if traffic.rekey {
            self.start_attempt(env, node);
        }
        Ok(())
    }

    /// How the next inner packet for `node` travels (§§6.1 and 6.4). A path
    /// that cannot leave falls back to default routing unless it is strict.
    pub(super) fn way(
        &mut self,
        env: &mut Env<'_>,
        node: u32,
        packet: &[u8],
    ) -> Result<Way, SendError> {
        let route = self.source_paths.select(node, packet).cloned();
        let (waypoints, strict) = match route {
            Some(SourceRoute::Blocked) => return Err(SendError::Blocked),
            Some(SourceRoute::Via { waypoints, strict }) => (waypoints, strict),
            Some(SourceRoute::Usual) | None => (Vec::new(), false),
        };
        // The path ends where it meets the destination.
        let via: Vec<u32> = waypoints
            .into_iter()
            .take_while(|&waypoint| waypoint != node)
            .collect();
        let Some(&first) = via.first() else {
            return Ok(Way::Usual(self.next_hop(env.now, node)));
        };
        let next = self.hop_to(first);
        // A session on a connection cannot move into frames (§7.2).
        let bound = self
            .current_path(env.now, node)
            .is_some_and(|path| path.stream().is_some());
        let usable = !bound && next != node && next != self.identity.node_id.get();
        if usable && self.ready_link(env, next) {
            return Ok(Way::Source { next, via });
        }
        if strict {
            return Err(SendError::Unreachable);
        }
        Ok(Way::Usual(self.next_hop(env.now, node)))
    }

    /// The link peer a frame for the waypoint `node` goes to (§6.2 point 3).
    fn hop_to(&self, node: u32) -> u32 {
        self.routes.get(&node).copied().unwrap_or(node)
    }

    /// Whether frames can leave through `hop`, asking for the link if not.
    fn ready_link(&mut self, env: &mut Env<'_>, hop: u32) -> bool {
        let up = self.has_link(env.now, hop);
        if !up {
            self.connect_link(env, hop);
        }
        up
    }

    /// One end-to-end datagram for `node` in a source-routed frame.
    pub(super) fn send_routed(
        &mut self,
        env: &mut Env<'_>,
        (next, node): (u32, u32),
        via: &[u32],
        datagram: &[u8],
    ) {
        let own = self.identity.node_id.get();
        let frame = Frame::encode_routed(own, node, via, datagram);
        if !self.send_frame(env, next, &frame) {
            self.connect_link(env, next);
        }
    }

    /// Sends a PathError towards `originator` through the link session with
    /// `hop`, as an ordinary frame (§6.5).
    #[cfg(feature = "relay")]
    pub(crate) fn send_path_error(
        &mut self,
        env: &mut Env<'_>,
        hop: u32,
        originator: u32,
        packet: &[u8],
    ) {
        let frame = Frame::encode(self.identity.node_id.get(), originator, packet);
        // A report that cannot leave is a lost datagram.
        let _ = self.send_frame(env, hop, &frame);
        self.peers.rearm(env.now);
    }
}
