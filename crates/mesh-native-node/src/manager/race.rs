//! Handshakes over TCP beside or instead of the datagram one (§7.6, §3.10
//! retry point 6). QUIC DATAGRAM would be one more such handshake, started
//! after 250 ms; here TCP starts after 500 ms, or at once without a UDP
//! candidate. A path with a configured next hop is left to routing.

use std::num::NonZeroU32;
use std::time::Duration;

use mesh_native_core::session::RETRY_COOLDOWN;
use mesh_native_core::MonoMs;

use super::initiator::later;
use super::{canonical, Manager};
use crate::link::Path;
use crate::peer::Race;
use crate::{Env, Output, PeerDirectory};

const TCP_DELAY: Duration = Duration::from_millis(500);

impl<D: PeerDirectory> Manager<'_, D> {
    /// Dials a peer that has no UDP candidate; the handshake starts on
    /// `tcp_opened`.
    pub(super) fn dial_only(&mut self, env: &mut Env<'_>, node: u32) {
        if self.tcp.of_peer(node).is_some() {
            return;
        }
        let Some(to) = self.directory.tcp_endpoint(node).map(canonical) else {
            return;
        };
        let connection = self.tcp.dial(node, to, env.now);
        self.outputs.push_back(Output::Connect { connection, to });
    }

    /// Forgets the parallel handshake of an earlier window.
    pub(super) fn clear_race(&mut self, now: MonoMs, node: u32) {
        if let Some(peer) = self.peers.get_mut(node) {
            peer.race = None;
        }
        self.drop_spent(now, node);
    }

    /// TCP follows the datagram handshake of a window that has no session to
    /// lean on.
    pub(super) fn arm_race(&mut self, now: MonoMs, node: u32) {
        if self.routes.contains_key(&node) || self.directory.tcp_endpoint(node).is_none() {
            return;
        }
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        if peer.retry.message_id().is_none() || peer.has_current(now) {
            return;
        }
        peer.race = Some(Race {
            due: Some(later(now, TCP_DELAY)),
            connection: None,
            pending: None,
            permit: None,
        });
    }

    /// A rekey of a session that went to TCP tries UDP first again: the
    /// connection it has, if the next window should run beside it.
    pub(super) fn udp_again(
        &mut self,
        now: MonoMs,
        node: u32,
        stream: Option<Path>,
    ) -> Option<Path> {
        let path @ Path::Stream(..) = stream? else {
            return None;
        };
        if self.current_path(now, node) != Some(path) {
            return None;
        }
        // Without a TCP endpoint the host manages TCP, and the session stays.
        self.directory.tcp_endpoint(node)?;
        self.directory.peer(node)?.endpoint?;
        Some(path)
    }

    /// Sends the rekey on `path` only if the datagram one is not answered.
    pub(super) fn arm_rekey(&mut self, now: MonoMs, node: u32, path: Path) {
        let Path::Stream(connection, _) = path else {
            return;
        };
        if let Some(peer) = self.peers.get_mut(node) {
            peer.race = Some(Race {
                due: Some(later(now, TCP_DELAY)),
                connection: Some(connection),
                pending: None,
                permit: None,
            });
        }
    }

    /// The window's own handshake stays on datagrams while another runs on TCP.
    pub(super) fn datagram_first(&self, node: u32) -> bool {
        self.peers.get(node).is_some_and(|peer| peer.race.is_some())
    }

    /// Opens the connection of the parallel handshake, within an open window.
    pub(super) fn dial_lane(&mut self, env: &mut Env<'_>, node: u32) {
        if self.routes.contains_key(&node) || self.tcp.of_peer(node).is_some() {
            return;
        }
        let Some(to) = self.directory.tcp_endpoint(node).map(canonical) else {
            return;
        };
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        let dialled = peer
            .race
            .as_ref()
            .is_some_and(|race| race.connection.is_some());
        if peer.retry.message_id().is_none() || dialled {
            return;
        }
        let connection = self.tcp.dial_lane(node, to, env.now);
        peer.race = Some(Race {
            due: None,
            connection: Some(connection),
            pending: None,
            permit: None,
        });
        self.outputs.push_back(Output::Connect { connection, to });
    }

    /// A fresh message 1 on the parallel connection, when it opens and with
    /// every scheduled resend. A connection that takes no more is closed.
    pub(super) fn send_lane(&mut self, env: &mut Env<'_>, node: u32) {
        let Some(peer) = self.peers.get(node) else {
            return;
        };
        let raced = peer.race.as_ref().and_then(|race| race.connection);
        let (Some(id), Some(message_id)) = (raced, peer.retry.message_id()) else {
            return;
        };
        let Some(held) = self.tcp.connections.get(&id).filter(|held| held.open) else {
            return;
        };
        let path = Path::Stream(id, held.address);
        if !self.lane_permit(env.now, node, path) {
            return;
        }
        if !self.take_stream_send(path) {
            self.close_stream(env.now, id);
            return;
        }
        let built = self.build_initiation(env, node, (message_id, path), false);
        let Some((pending, datagrams)) = built else {
            return;
        };
        let Some(race) = self.peers.get_mut(node).and_then(|peer| peer.race.as_mut()) else {
            return;
        };
        race.pending = Some(pending);
        for datagram in datagrams {
            self.dispatch(env, node, path, datagram);
        }
    }

    /// Each carrier's handshake holds an attempt permit of its own (§3.7).
    fn lane_permit(&mut self, now: MonoMs, node: u32, path: Path) -> bool {
        let (Some(id), Some(peer)) = (NonZeroU32::new(node), self.peers.get_mut(node)) else {
            return false;
        };
        let usable = peer.has_current(now);
        let Some(race) = peer.race.as_mut() else {
            return false;
        };
        if race.permit.is_none() {
            let transport = path.transport();
            race.permit = if usable {
                self.permits.try_start(id, transport)
            } else {
                self.permits.try_start_new(id, transport)
            };
        }
        race.permit.is_some()
    }

    /// At a resend of a handshake on a connection that may carry no more: the
    /// connection is closed and the window has failed (§3.10 retry point 6).
    pub(super) fn give_up_stream(&mut self, env: &mut Env<'_>, node: u32) -> bool {
        let pending = self.peers.get(node).and_then(|peer| peer.pending.as_ref());
        let Some(Path::Stream(id, _)) = pending.map(|pending| pending.path) else {
            return false;
        };
        let held = self.tcp.connections.get(&id);
        if !held.is_some_and(|held| held.exhausted()) {
            return false;
        }
        self.close_stream(env.now, id);
        self.end_window(env, node, later(env.now, RETRY_COOLDOWN));
        true
    }

    /// The only way to a peer could not be used: cool down rather than dial
    /// again at once.
    pub(super) fn dial_failed(&mut self, env: &mut Env<'_>, node: u32) {
        let listed = self.directory.peer(node).and_then(|record| record.endpoint);
        let routed = self.routes.contains_key(&node);
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        if routed || listed.or(peer.endpoint).is_some() || peer.has_current(env.now) {
            return;
        }
        self.end_window(env, node, later(env.now, RETRY_COOLDOWN));
    }
}
