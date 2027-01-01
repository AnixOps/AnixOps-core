//! The data plane: packets, endpoint validation and keepalives (§4).

use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;

use mesh_native_core::data::{
    inner_ip_mtu, DataHeader, DataPath, DataPayload, IpFamily, IpSendError, Padding,
};
use mesh_native_core::session::Slot;
use mesh_native_core::MonoMs;

use super::Manager;
use crate::peer::Peer;
use crate::{Env, Event, PeerDirectory, SendError};

/// Receiving is bounded by UDP itself, not by this node's send budget.
const MAX_DATAGRAM: usize = 65_535;
/// Envelope and body header of a data packet (§4.6).
const DATA_OVERHEAD: usize = 35;
const ADDR_PING: u8 = 0x27;
const ADDR_PONG: u8 = 0x28;
const SESSION_CLOSE: u8 = 0x70;

impl<D: PeerDirectory> Manager<'_, D> {
    /// Sends one IP packet to `node`, queueing it while a handshake runs.
    pub fn send(&mut self, env: &mut Env<'_>, node: u32, packet: &[u8]) -> Result<(), SendError> {
        let result = self.send_packet(env, node, packet);
        self.peers.rearm(env.now);
        result
    }

    fn send_packet(
        &mut self,
        env: &mut Env<'_>,
        node: u32,
        packet: &[u8],
    ) -> Result<(), SendError> {
        let family = match packet.first().map(|byte| byte >> 4) {
            Some(4) => IpFamily::V4,
            Some(6) => IpFamily::V6,
            _ => return Err(SendError::Packet),
        };
        let mtu = self.config.datagram_mtu;
        if inner_ip_mtu(mtu, DataPath::Direct, family).is_none_or(|limit| packet.len() > limit) {
            return Err(SendError::Mtu {
                available: mtu.saturating_sub(DATA_OVERHEAD),
            });
        }
        if self.directory.peer(node).is_none() {
            return Err(SendError::UnknownPeer);
        }
        let checked = self.filter.outbound(&self.directory, node, packet)?;
        if !self.ensure_peer(env.now, node) {
            return Err(SendError::UnknownPeer);
        }
        self.close_expired(env.now, node);
        let Some(peer) = self.peers.get_mut(node) else {
            return Err(SendError::UnknownPeer);
        };
        // A queued packet opens its flow when it leaves.
        if peer.has_current(env.now) {
            self.filter.track(env.now, &checked)?;
        }
        match peer
            .sessions
            .send_ip(env.now, packet, family, DataPath::Direct, mtu)
        {
            Ok((traffic, datagram)) => {
                if let Some(meta) = peer.meta.get(&traffic.index) {
                    let to = meta.tracker.current();
                    self.transmit(to, datagram);
                }
                if traffic.rekey {
                    self.start_attempt(env, node);
                }
                Ok(())
            }
            Err(IpSendError::Mtu { available }) => Err(SendError::Mtu { available }),
            Err(_) if self.directory.peer(node).is_none() => Err(SendError::UnknownPeer),
            Err(_) if env.now < peer.quiet_until => Err(SendError::Unreachable),
            Err(_) => {
                peer.enqueue(packet.to_vec());
                self.maybe_start(env, node);
                Ok(())
            }
        }
    }

    /// Sends what waited for a session. Nothing leaves without one.
    pub(super) fn flush(&mut self, env: &mut Env<'_>, node: u32) {
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        if !peer.has_current(env.now) {
            return;
        }
        // Bounded, in case a packet cannot be sent and queues again.
        for _ in 0..peer.queued() {
            let Some(packet) = self.peers.get_mut(node).and_then(Peer::dequeue) else {
                return;
            };
            // Its size and family were checked when it was queued.
            let _ = self.send_packet(env, node, &packet);
        }
    }

    pub(super) fn on_data(&mut self, env: &mut Env<'_>, from: SocketAddr, datagram: &[u8]) {
        let Some(header) = DataHeader::parse(datagram) else {
            return;
        };
        let index = header.receiver_index;
        let Some(node) = self.indices.peer(index) else {
            return;
        };
        self.close_expired(env.now, node);
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        let before = peer.sessions.slot(env.now, index);
        let Ok((traffic, received)) = peer.sessions.receive(env.now, datagram, MAX_DATAGRAM, None)
        else {
            return;
        };
        let after = peer.sessions.slot(env.now, index);
        let confirmed = before == Some(Slot::Next);
        if confirmed {
            peer.connect = false;
        }
        let mut challenge = None;
        let mut moved = false;
        if let Some(meta) = peer.meta.get_mut(&index) {
            if confirmed {
                meta.reportable = meta.tracker.current() == from;
            }
            // A challenge can only be sent inside the current session.
            if after == Some(Slot::Current) {
                let old = meta.tracker.current();
                challenge = meta
                    .tracker
                    .observe(&received, from, env.now, &mut *env.entropy);
                moved = meta.tracker.current() != old;
                meta.reportable |= moved;
            }
        }
        // A late confirmation can land in a standby slot instead.
        if confirmed && after == Some(Slot::Current) {
            self.event(Event::SessionUp { peer: node });
        }
        if let Some(challenge) = challenge {
            self.send_control(env, node, &challenge.control_body(), challenge.destination);
        }
        let closed = self.deliver(env, (node, index), from, received.payload());
        if closed || moved || before != after {
            self.settle(env.now, node);
        }
        if traffic.rekey {
            self.start_attempt(env, node);
        }
        if confirmed {
            self.flush(env, node);
        }
    }

    /// Acts on one authenticated payload. True if it closed the session.
    fn deliver(
        &mut self,
        env: &mut Env<'_>,
        (node, index): (u32, NonZeroU32),
        from: SocketAddr,
        payload: DataPayload<'_>,
    ) -> bool {
        match payload {
            DataPayload::Ip(body) => {
                if self.admits(env.now, (node, index), body) {
                    self.event(Event::Packet {
                        peer: node,
                        packet: body.to_vec(),
                    });
                }
            }
            DataPayload::Control([ADDR_PING, id @ .., _flags]) => {
                if let Ok(id) = <[u8; 8]>::try_from(id) {
                    self.answer_ping(env, node, index, id, from);
                }
            }
            DataPayload::Control([SESSION_CLOSE, _reason]) => {
                self.close(node, index);
                return true;
            }
            // Forwarding frames and other control belong to later layers.
            DataPayload::Control(_) | DataPayload::Forward(_) | DataPayload::Keepalive => {}
        }
        false
    }

    /// Nothing reaches the host unless the session's grant and the rules allow
    /// it (§§4.5 and 12).
    fn admits(&mut self, now: MonoMs, (node, index): (u32, NonZeroU32), packet: &[u8]) -> bool {
        let Some(meta) = self.peers.get(node).and_then(|peer| peer.meta.get(&index)) else {
            return false;
        };
        let local = self.local.as_ref();
        let peer = (node, &meta.grant);
        self.filter
            .inbound(now, &self.directory, local, peer, packet)
            .is_ok()
    }

    fn close(&mut self, node: u32, index: NonZeroU32) {
        if let Some(peer) = self.peers.get_mut(node) {
            peer.sessions.invalidate(index);
        }
    }

    fn send_control(&mut self, env: &mut Env<'_>, node: u32, body: &[u8], to: SocketAddr) {
        let mtu = self.config.datagram_mtu;
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        if let Some((_, datagram)) =
            peer.sessions
                .send(env.now, DataPayload::Control(body), Padding::None, mtu)
        {
            self.transmit(to, datagram);
        }
    }

    /// AddrPong goes back to where the AddrPing came from (§8.1A).
    fn answer_ping(
        &mut self,
        env: &mut Env<'_>,
        node: u32,
        index: NonZeroU32,
        id: [u8; 8],
        from: SocketAddr,
    ) {
        let admitted = self
            .peers
            .get_mut(node)
            .and_then(|peer| peer.meta.get_mut(&index))
            .is_some_and(|meta| meta.admit_pong(env.now, u64::from_le_bytes(id)));
        if !admitted {
            return;
        }
        let mut body = [0; 28];
        body[0] = ADDR_PONG;
        body[1..9].copy_from_slice(&id);
        match from.ip() {
            IpAddr::V4(ip) => {
                body[9] = 4;
                body[10..14].copy_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                body[9] = 6;
                body[10..26].copy_from_slice(&ip.octets());
            }
        }
        body[26..].copy_from_slice(&from.port().to_le_bytes());
        self.send_control(env, node, &body, from);
    }

    /// Closes sessions whose peer certificate ran out (§2.5), also when a packet
    /// comes before the timer.
    fn close_expired(&mut self, now: MonoMs, node: u32) {
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        let mut closed = false;
        for (&index, meta) in &peer.meta {
            if now >= meta.ends {
                closed |= peer.sessions.invalidate(index);
            }
        }
        if closed {
            self.settle(now, node);
        }
    }

    pub(super) fn tick_peer(&mut self, env: &mut Env<'_>, node: u32) {
        self.tick_retry(env, node);
        self.close_expired(env.now, node);
        let mtu = self.config.datagram_mtu;
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        if peer.sessions.tick(env.now).keepalive {
            if let Some((traffic, datagram)) =
                peer.sessions
                    .send(env.now, DataPayload::Keepalive, Padding::None, mtu)
            {
                if let Some(meta) = peer.meta.get(&traffic.index) {
                    let to = meta.tracker.current();
                    self.transmit(to, datagram);
                }
                if traffic.rekey {
                    self.start_attempt(env, node);
                }
            }
        }
        self.settle(env.now, node);
        self.maybe_start(env, node);
    }
}
