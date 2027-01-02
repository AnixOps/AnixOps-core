//! The few places of the manager that depend on a session's carrier.

use mesh_native_core::data::{DataPayload, Padding};
use mesh_native_core::session::Slot;
use mesh_native_core::MonoMs;
#[cfg(not(feature = "tcp"))]
use std::num::NonZeroU32;

use super::Manager;
use crate::control::SESSION_CLOSE;
use crate::link::Path;
#[cfg(feature = "routing")]
use crate::routing::LinkCarrier;
use crate::{Env, Event, PathKind, PeerDirectory};

impl<D: PeerDirectory> Manager<'_, D> {
    /// What carries the current link session with `node`; `None` without one.
    #[cfg(feature = "routing")]
    pub fn link_carrier(&mut self, now: MonoMs, node: u32) -> Option<LinkCarrier> {
        match self.current_path(now, node)? {
            Path::Udp(_) => Some(LinkCarrier::Udp),
            Path::Via(_) => None,
            #[cfg(feature = "tcp")]
            Path::Stream(..) => Some(LinkCarrier::Tcp),
        }
    }

    /// How the packets for `node` travel now; `None` without a current
    /// session.
    pub fn session_path(&mut self, now: MonoMs, node: u32) -> Option<PathKind> {
        let current = self.current_path(now, node)?;
        Some(match (self.next_hop(now, node), current) {
            (Some(_), _) | (None, Path::Via(_)) => PathKind::Relay,
            (None, Path::Udp(_)) => PathKind::Udp,
            #[cfg(feature = "tcp")]
            (None, Path::Stream(..)) => PathKind::Tcp,
        })
    }

    /// Tells every peer with a current session that it closes, and ends that
    /// session (§13.9 point 2: before the native plane is given up).
    pub fn close_sessions(&mut self, env: &mut Env<'_>) {
        /// SessionClose, reason 1: a normal close (§5.4).
        const CLOSE: [u8; 2] = [SESSION_CLOSE, 1];
        let (relayed, direct): (Vec<u32>, Vec<u32>) = self
            .peers
            .nodes()
            .into_iter()
            .partition(|&node| self.next_hop(env.now, node).is_some());
        // The relayed ones first: their message travels in a link session.
        for node in relayed.into_iter().chain(direct) {
            let hop = self.next_hop(env.now, node);
            let mtu = self.carrier_mtu(env.now, hop.unwrap_or(node));
            let Some(peer) = self.peers.get_mut(node) else {
                continue;
            };
            let payload = DataPayload::Control(&CLOSE);
            let Some((traffic, datagram)) =
                peer.sessions.send(env.now, payload, Padding::None, mtu)
            else {
                continue;
            };
            let direct = peer.meta.get(&traffic.index).map(|meta| meta.link.path());
            peer.sessions.invalidate(traffic.index);
            // A lost message only leaves the peer to time the session out.
            if let Some(path) = hop.map(Path::Via).or(direct) {
                self.dispatch(env, node, path, datagram);
            }
        }
        self.peers.rearm(env.now);
    }

    /// Tells the host when the packets for `node` take another way (§7.6
    /// point 5).
    pub(super) fn report_path(&mut self, now: MonoMs, node: u32) {
        let Some(current) = self.current_path(now, node) else {
            return;
        };
        let path = match (self.next_hop(now, node), current) {
            (Some(_), _) | (None, Path::Via(_)) => PathKind::Relay,
            (None, Path::Udp(_)) => PathKind::Udp,
            #[cfg(feature = "tcp")]
            (None, Path::Stream(..)) => PathKind::Tcp,
        };
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        if peer.reported != path {
            peer.reported = path;
            self.event(Event::PathChanged { peer: node, path });
        }
    }

    /// The datagram budget towards the link peer `node`.
    pub(super) fn carrier_mtu(&mut self, now: MonoMs, node: u32) -> usize {
        let configured = self.config.datagram_mtu;
        self.current_path(now, node)
            .map_or(configured, |path| path.datagram_mtu(configured))
    }

    /// The path of the current session with `node`.
    pub(super) fn current_path(&mut self, now: MonoMs, node: u32) -> Option<Path> {
        let peer = self.peers.get_mut(node)?;
        let sessions = &mut peer.sessions;
        peer.meta
            .iter()
            .find(|&(&index, _)| sessions.slot(now, index) == Some(Slot::Current))
            .map(|(_, meta)| meta.link.path())
    }
}

/// Without TCP there are no connections to keep.
#[cfg(not(feature = "tcp"))]
impl<D: PeerDirectory> Manager<'_, D> {
    /// `None`: a datagram attempt.
    pub(super) fn attempt_stream(&mut self, _now: MonoMs, _node: u32) -> Option<Path> {
        None
    }

    pub(super) fn take_stream_send(&mut self, _path: Path) -> bool {
        true
    }

    pub(super) fn note_session(&mut self, _path: Path, _node: u32) {}

    pub(super) fn drop_streams(&mut self, _now: MonoMs, _node: u32) {}

    pub(super) fn drop_dial(&mut self, _now: MonoMs, _node: u32) {}

    pub(super) fn drop_spent(&mut self, _now: MonoMs, _node: u32) {}

    pub(super) fn tick_streams(&mut self, _env: &mut Env<'_>) {}

    pub(super) fn dial_only(&mut self, _env: &mut Env<'_>, _node: u32) {}

    pub(super) fn clear_race(&mut self, _now: MonoMs, _node: u32) {}

    pub(super) fn arm_race(&mut self, _now: MonoMs, _node: u32) {}

    pub(super) fn udp_again(
        &mut self,
        _now: MonoMs,
        _node: u32,
        _stream: Option<Path>,
    ) -> Option<Path> {
        None
    }

    pub(super) fn arm_rekey(&mut self, _now: MonoMs, _node: u32, _path: Path) {}

    pub(super) fn datagram_first(&self, _node: u32) -> bool {
        false
    }

    pub(super) fn send_lane(&mut self, _env: &mut Env<'_>, _node: u32) {}

    pub(super) fn give_up_stream(&mut self, _env: &mut Env<'_>, _node: u32) -> bool {
        false
    }

    pub(super) fn watch_sent(&mut self, _now: MonoMs, _node: u32) {}

    pub(super) fn carrier_heard(&mut self, _now: MonoMs, _node: u32, _index: NonZeroU32) {}

    pub(super) fn note_better(&mut self, _now: MonoMs, _node: u32) {}

    pub(super) fn check_renewed(&mut self, _env: &mut Env<'_>, _node: u32) {}

    pub(super) fn drop_dials(&mut self, _now: MonoMs, _node: u32) {}

    pub(super) fn tick_select(&mut self, _env: &mut Env<'_>, _node: u32) {}

    pub(super) fn stream_deadline(&self) -> Option<MonoMs> {
        None
    }
}
