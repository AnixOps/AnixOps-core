//! Handshakes over TCP beside or instead of the datagram one (§7.6, §3.10
//! retry point 6). QUIC DATAGRAM would be one more such handshake, started
//! after 250 ms; here TCP starts after 500 ms, or at once without a UDP
//! candidate. A path with a configured next hop is left to routing.

use std::num::NonZeroU32;
use std::time::Duration;

use mesh_native_core::session::RETRY_COOLDOWN;
use mesh_native_core::MonoMs;

use super::initiator::{claim, later};
use super::{canonical, Manager};
use crate::link::Path;
use crate::peer::Race;
use crate::{Env, Output, PeerDirectory};

const TCP_DELAY: Duration = Duration::from_millis(500);
/// Connections without a session that may be open at once for peers reached
/// over TCP alone. The others are bounded by the attempt permits.
const MAX_DIALS: usize = 8;

impl<D: PeerDirectory> Manager<'_, D> {
    /// Opens a connection for a handshake on TCP alone, which starts on
    /// `tcp_opened`: for a peer without a UDP candidate, or one whose UDP path
    /// carries no data.
    pub(super) fn dial_only(&mut self, env: &mut Env<'_>, node: u32) {
        let Some(to) = self.directory.tcp_endpoint(node).map(canonical) else {
            return;
        };
        // One that waits is started again when another attempt ends.
        if self.tcp.dialling() >= MAX_DIALS || !self.room_to_dial(env.now, node) {
            return;
        }
        let connection = self.tcp.dial_auto(node, to, env.now);
        self.outputs.push_back(Output::Connect { connection, to });
    }

    /// False if `node` has a connection that is, or may get, in use. One left
    /// over from before the current session is closed: a peer has only one.
    fn room_to_dial(&mut self, now: MonoMs, node: u32) -> bool {
        while let Some(held) = self.tcp.of_peer(node) {
            if !self.retired(now, held) {
                return false;
            }
            self.close_stream(now, held);
        }
        true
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
        let allowed = self.peers.get(node)?.udp_after;
        (now >= allowed).then_some(path)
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
        if self.routes.contains_key(&node) {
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
        if peer.retry.message_id().is_none() || dialled || !self.room_to_dial(env.now, node) {
            return;
        }
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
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

    /// Each carrier's handshake holds an attempt permit of its own (§3.7). When
    /// none is left, the datagram handshake gives up its own: otherwise a few
    /// peers behind a blocked UDP path would hold every permit for 90 seconds
    /// and TCP would never start.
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
            race.permit = claim(&mut self.permits, usable, id, transport);
            if race.permit.is_none() {
                peer.pending = None;
                peer.permit = None;
                race.permit = claim(&mut self.permits, usable, id, transport);
            }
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
