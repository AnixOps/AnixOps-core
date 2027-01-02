//! What probing and path switching need from the manager (§§5.1 and 8). A
//! session moves between a relay and a direct path without a new handshake.

use std::net::{IpAddr, SocketAddr};

use mesh_native_core::data::EndpointTracker;
use mesh_native_core::MonoMs;

use super::Manager;
use crate::control::ADDR_PING;
use crate::link::Path;
use crate::nat::ResponseBudget;
use crate::peer::SessionLink;
use crate::{Env, LocalIdentity, PeerDirectory};

impl<'key, D: PeerDirectory> Manager<'key, D> {
    pub fn node_id(&self) -> u32 {
        self.identity.node_id.get()
    }

    /// Sends an AddrPing of the current session straight to `to`, whatever path
    /// the session takes (§8.1A). False without a datagram session.
    pub fn addr_ping(
        &mut self,
        env: &mut Env<'_>,
        node: u32,
        to: SocketAddr,
        tx_id: u64,
        supplement: bool,
    ) -> bool {
        self.close_expired(env.now, node);
        let usable = self
            .current_path(env.now, node)
            .is_some_and(|path| path.stream().is_none());
        if usable {
            let mut body = [0; 10];
            body[0] = ADDR_PING;
            body[1..9].copy_from_slice(&tx_id.to_le_bytes());
            body[9] = u8::from(supplement);
            self.send_on_address(env, node, &body, to);
        }
        self.peers.rearm(env.now);
        usable
    }

    /// Sends the session with `node` straight to the validated address `at`
    /// (§5.1 point 5). A configured next hop is dropped.
    pub fn use_direct(&mut self, env: &mut Env<'_>, node: u32, at: SocketAddr) -> bool {
        self.close_expired(env.now, node);
        let usable = self
            .current_path(env.now, node)
            .is_some_and(|path| path.stream().is_none());
        if !usable {
            return false;
        }
        self.routes.remove(&node);
        self.detours.remove(&node);
        self.drop_dials(env.now, node);
        if let Some(peer) = self.peers.get_mut(node) {
            for meta in peer.meta.values_mut() {
                if meta.link.path().stream().is_none() {
                    meta.link = SessionLink::Direct(EndpointTracker::new(at));
                    meta.reportable = true;
                }
            }
            // An outstanding message 1 went the old way.
            peer.cancel_attempt();
        }
        self.settle(env.now, node);
        self.maybe_start(env, node);
        self.peers.rearm(env.now);
        true
    }

    /// Sends the session with `node` through `hop` again (§8.7 point 2). Refused
    /// while TCP carries it: that session cannot move into frames (§7.2 point
    /// 8), and the path it replaced is no reason to give it up.
    pub fn use_relay(&mut self, env: &mut Env<'_>, node: u32, hop: u32) -> bool {
        if !self.may_route(node, hop) {
            return false;
        }
        self.close_expired(env.now, node);
        let current = self.current_path(env.now, node);
        if current.is_some_and(|path| path.stream().is_some()) {
            return false;
        }
        self.routes.insert(node, hop);
        self.detours.remove(&node);
        self.drop_dials(env.now, node);
        self.close_where(env.now, node, |link| link.path().stream().is_some());
        if let Some(peer) = self.peers.get_mut(node) {
            for (&index, meta) in &mut peer.meta {
                if matches!(meta.link, SessionLink::Direct(_)) {
                    self.sources.remove_session(index);
                    meta.link = SessionLink::Relayed(hop);
                    meta.reportable = false;
                }
            }
            peer.cancel_attempt();
        }
        self.settle(env.now, node);
        self.maybe_start(env, node);
        self.peers.rearm(env.now);
        true
    }

    pub(crate) fn local_identity(&self) -> &'key LocalIdentity {
        self.identity
    }

    pub(crate) fn replies_mut(&mut self) -> &mut ResponseBudget {
        &mut self.replies
    }

    /// The effective time of §2.5 in milliseconds.
    pub(crate) fn wall_ms(&self, env: &Env<'_>) -> u64 {
        let wall = self.directory.now(env.wall, env.now);
        u64::try_from(wall.0.as_millis()).unwrap_or(u64::MAX)
    }

    pub(crate) fn knows_ip(&self, ip: IpAddr) -> bool {
        self.sources.knows_ip(ip)
    }

    pub(crate) fn mark_verified(&mut self, node: u32, ip: IpAddr) {
        self.sources.record_verified(node, ip);
    }

    /// Queues a datagram that belongs to no session.
    pub(crate) fn transmit_probe(&mut self, to: SocketAddr, datagram: Vec<u8>) {
        self.transmit(to, datagram);
    }

    pub(crate) fn held_peers(&self) -> Vec<u32> {
        self.peers.nodes()
    }

    pub(crate) fn latest_data(&self) -> Option<MonoMs> {
        self.latest_data
    }

    pub(crate) fn last_data(&self, node: u32) -> Option<MonoMs> {
        self.peers.get(node)?.last_data
    }

    pub(crate) fn direct_heard(&self, node: u32) -> Option<MonoMs> {
        self.peers.get(node)?.direct_heard
    }

    /// The link peer a fresh packet of `node` last came through, and when.
    pub(crate) fn relay_heard(&self, node: u32) -> Option<(u32, MonoMs)> {
        self.peers.get(node)?.relay_heard
    }

    pub(crate) fn has_session(&mut self, now: MonoMs, node: u32) -> bool {
        self.current_path(now, node).is_some()
    }

    /// Where the current link session with `node` comes from, if direct.
    pub(crate) fn link_address(&mut self, now: MonoMs, node: u32) -> Option<SocketAddr> {
        match self.current_path(now, node) {
            Some(Path::Udp(at)) if !self.routes.contains_key(&node) => Some(at),
            _ => None,
        }
    }

    pub(crate) fn relay_hop(&mut self, now: MonoMs, node: u32) -> Option<u32> {
        self.next_hop(now, node)
    }

    pub(crate) fn link_up(&mut self, now: MonoMs, hop: u32) -> bool {
        self.has_link(now, hop)
    }

    /// Records where a sessionless probe reached `node`, for the handshake. A
    /// message 1 on its way to an address that proved nothing is given up.
    pub(crate) fn set_probed_endpoint(&mut self, env: &mut Env<'_>, node: u32, at: SocketAddr) {
        if !self.ensure_peer(env.now, node) {
            return;
        }
        if let Some(peer) = self.peers.get_mut(node) {
            let proven = [Some(at), peer.endpoint];
            let astray = peer.pending.as_ref().is_some_and(
                |pending| matches!(pending.path, Path::Udp(to) if !proven.contains(&Some(to))),
            );
            if astray {
                peer.cancel_attempt();
            }
            peer.endpoint = Some(at);
        }
        self.peers.rearm(env.now);
    }
}
