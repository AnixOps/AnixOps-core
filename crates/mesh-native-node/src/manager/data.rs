//! The data plane: packets, endpoint validation and keepalives (§4).

use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;

use mesh_native_core::admission::ConnectionState;
use mesh_native_core::data::{
    inner_ip_mtu, DataHeader, DataPath, DataPayload, EndpointChallenge, IpFamily, IpSendError,
    Padding, Received,
};
use mesh_native_core::session::Slot;
use mesh_native_core::MonoMs;

use super::{Manager, Origin};
use crate::control::{
    scope, Scope, ADDR_PING, ADDR_PONG, PATH_PROBE, PATH_PROBE_ACK, SESSION_CLOSE,
};
use crate::link::{Path, DATA_OVERHEAD, FORWARD_OVERHEAD};
use crate::peer::{Peer, SessionLink, SessionMeta};
use crate::{Env, Event, LinkDrop, PeerDirectory, SendError};

/// Receiving is bounded by UDP itself, not by this node's send budget.
const MAX_DATAGRAM: usize = 65_535;

/// How an inner packet leaves.
pub(super) enum Way {
    /// Directly, or through the next hop of default routing.
    Usual(Option<u32>),
    /// Through these waypoints, to the link peer `next` first (§6.2).
    #[cfg(feature = "source-route")]
    Source { next: u32, via: Vec<u32> },
}

impl Way {
    /// What the core counts against the datagram budget, and the bytes (§4.6).
    fn cost(&self) -> (DataPath, usize) {
        match self {
            Self::Usual(None) => (DataPath::Direct, DATA_OVERHEAD),
            Self::Usual(Some(_)) => (
                DataPath::Relayed { waypoints: 0 },
                DATA_OVERHEAD + FORWARD_OVERHEAD,
            ),
            #[cfg(feature = "source-route")]
            Self::Source { via, .. } => {
                let waypoints = u8::try_from(via.len()).unwrap_or(u8::MAX);
                let overhead = DATA_OVERHEAD + FORWARD_OVERHEAD + via.len() * 4;
                (DataPath::Relayed { waypoints }, overhead)
            }
        }
    }

    /// The link peer whose carrier sets the datagram budget towards `node`.
    fn link(&self, node: u32) -> u32 {
        match self {
            Self::Usual(hop) => hop.unwrap_or(node),
            #[cfg(feature = "source-route")]
            Self::Source { next, .. } => *next,
        }
    }

    /// Whether silence after this packet speaks about the carrier with its
    /// destination.
    fn watched(&self) -> bool {
        match self {
            Self::Usual(_) => true,
            #[cfg(feature = "source-route")]
            Self::Source { .. } => false,
        }
    }

    fn hop(&self) -> Option<u32> {
        match self {
            Self::Usual(hop) => *hop,
            #[cfg(feature = "source-route")]
            Self::Source { .. } => None,
        }
    }
}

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
        // Through a next hop the link session takes its share too (§4.6).
        let way = self.way(env, node, packet)?;
        let hop = way.hop();
        let (route, overhead) = way.cost();
        let mtu = self.carrier_mtu(env.now, way.link(node));
        if inner_ip_mtu(mtu, route, family).is_none_or(|limit| packet.len() > limit) {
            return Err(SendError::Mtu {
                available: mtu.saturating_sub(overhead),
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
        let hop_down = hop.is_some_and(|hop| {
            !self.has_link(env.now, hop)
                && self
                    .peers
                    .get(hop)
                    .is_some_and(|link| env.now < link.quiet_until)
        });
        let Some(peer) = self.peers.get_mut(node) else {
            return Err(SendError::UnknownPeer);
        };
        peer.last_data = Some(env.now);
        self.latest_data = Some(env.now);
        // A queued packet opens its flow when it leaves.
        if peer.has_current(env.now) {
            self.filter.track(env.now, &checked)?;
        }
        match peer.sessions.send_ip(env.now, packet, family, route, mtu) {
            Ok((traffic, datagram)) => {
                let direct = peer.meta.get(&traffic.index).map(|meta| meta.link.path());
                self.put(env, node, (&way, direct), datagram);
                if traffic.rekey {
                    self.start_attempt(env, node);
                }
                // Source-routed data says nothing about the carrier with
                // `node`; `send_frame` watches the link it left on (§7.6).
                if way.watched() {
                    self.watch_sent(env.now, node);
                }
                Ok(())
            }
            Err(IpSendError::Mtu { available }) => Err(SendError::Mtu { available }),
            Err(_) if self.directory.peer(node).is_none() => Err(SendError::UnknownPeer),
            Err(_) if env.now < peer.quiet_until || hop_down => Err(SendError::Unreachable),
            Err(_) => {
                peer.enqueue(packet.to_vec());
                self.maybe_start(env, node);
                Ok(())
            }
        }
    }

    #[cfg(not(feature = "source-route"))]
    fn way(&mut self, env: &mut Env<'_>, node: u32, _packet: &[u8]) -> Result<Way, SendError> {
        Ok(Way::Usual(self.next_hop(env.now, node)))
    }

    /// Puts one sealed inner packet on its way; `direct` is its session's path.
    fn put(
        &mut self,
        env: &mut Env<'_>,
        node: u32,
        (way, direct): (&Way, Option<Path>),
        datagram: Vec<u8>,
    ) {
        match way {
            Way::Usual(hop) => {
                if let Some(path) = hop.map(Path::Via).or(direct) {
                    self.dispatch(env, node, path, datagram);
                }
            }
            #[cfg(feature = "source-route")]
            Way::Source { next, via } => self.send_routed(env, (*next, node), via, &datagram),
        }
    }

    /// Sends a control message of §5.4 in the current session with `node`, for
    /// the layers above. Types the manager handles itself are refused, and so
    /// are hop-by-hop types to a node behind a next hop.
    pub fn send_control(
        &mut self,
        env: &mut Env<'_>,
        node: u32,
        body: &[u8],
    ) -> Result<(), SendError> {
        let result = self.control_out(env, node, body);
        self.peers.rearm(env.now);
        result
    }

    fn control_out(&mut self, env: &mut Env<'_>, node: u32, body: &[u8]) -> Result<(), SendError> {
        let kind = body.first().and_then(|&msg_type| scope(msg_type));
        if !matches!(kind, Some(Scope::Link | Scope::EndToEnd)) {
            return Err(SendError::Packet);
        }
        // A link message uses the link session itself, also while packets for
        // this node take a next hop: probing it is how the link is judged.
        let linked = kind == Some(Scope::Link) && self.has_link(env.now, node);
        let hop = self.next_hop(env.now, node).filter(|_| !linked);
        if hop.is_some() && kind == Some(Scope::Link) {
            return Err(SendError::Route);
        }
        let mut mtu = self.carrier_mtu(env.now, hop.unwrap_or(node));
        if hop.is_some() {
            mtu = mtu.saturating_sub(FORWARD_OVERHEAD);
        }
        self.close_expired(env.now, node);
        let Some(peer) = self.peers.get_mut(node) else {
            return Err(SendError::NoSession);
        };
        if !peer.has_current(env.now) {
            return Err(SendError::NoSession);
        }
        let Some((traffic, datagram)) =
            peer.sessions
                .send(env.now, DataPayload::Control(body), Padding::None, mtu)
        else {
            return Err(SendError::Mtu {
                available: mtu.saturating_sub(DATA_OVERHEAD),
            });
        };
        let direct = peer.meta.get(&traffic.index).map(|meta| meta.link.path());
        if let Some(path) = hop.map(Path::Via).or(direct) {
            self.dispatch(env, node, path, datagram);
        }
        if traffic.rekey {
            self.start_attempt(env, node);
        }
        Ok(())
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

    pub(super) fn on_data(&mut self, env: &mut Env<'_>, origin: Origin, datagram: &[u8]) {
        self.on_session_packet(env, origin, datagram, None);
    }

    /// One data packet of any carrier. `connection` is the one it came on, if
    /// any. Returns the peer of an authenticated packet and whether the packet
    /// confirmed its session.
    pub(super) fn on_session_packet(
        &mut self,
        env: &mut Env<'_>,
        origin: Origin,
        datagram: &[u8],
        connection: Option<&mut ConnectionState>,
    ) -> Option<(u32, bool)> {
        let index = DataHeader::parse(datagram)?.receiver_index;
        let node = self.indices.peer(index)?;
        if origin.contradicts(node) {
            self.count_drop(LinkDrop::Source);
            return None;
        }
        self.close_expired(env.now, node);
        let peer = self.peers.get_mut(node)?;
        // A session made on a connection only speaks there, and no other one
        // speaks on a connection.
        let stream = origin.path().stream();
        if peer
            .meta
            .get(&index)
            .is_none_or(|meta| meta.link.path().stream() != stream)
        {
            return None;
        }
        let before = peer.sessions.slot(env.now, index);
        let (traffic, received) = peer
            .sessions
            .receive(env.now, datagram, MAX_DATAGRAM, connection)
            .ok()?;
        let after = peer.sessions.slot(env.now, index);
        note_heard(peer, origin, received.newest, env.now);
        let confirmed = before == Some(Slot::Next);
        if confirmed {
            peer.connect = false;
            // From message 2 to its confirmation is one round trip.
            #[cfg(feature = "tcp")]
            if let Some(meta) = peer.meta.get_mut(&index) {
                meta.measured(env.now, meta.installed);
            }
        }
        // Over budget, the message has no effect at all (§5.4).
        let throttled =
            matches!(received.payload(), DataPayload::Control(_)) && !peer.control.admit(env.now);
        let (mut challenge, mut moved) = (None, false);
        if let Some(meta) = peer.meta.get_mut(&index) {
            if confirmed {
                meta.reportable = meta.link.is_link() && meta.link.path() == origin.path();
            }
            // A challenge can only be sent inside the current session.
            let validate = after == Some(Slot::Current) && !throttled;
            (challenge, moved) = follow_path(meta, origin, &received, validate, env);
        }
        // A late confirmation can land in a standby slot instead.
        if confirmed && after == Some(Slot::Current) {
            self.event(Event::SessionUp { peer: node });
        }
        if let Some(challenge) = challenge {
            self.send_on_address(env, node, &challenge.control_body(), challenge.destination);
        }
        let closed = if throttled {
            self.count_drop(LinkDrop::ControlRate);
            false
        } else {
            self.deliver(env, (node, index), origin, received.payload())
        };
        self.carrier_heard(env.now, node, index);
        if closed || moved || before != after {
            self.settle(env.now, node);
        }
        if traffic.rekey {
            self.start_attempt(env, node);
        }
        if confirmed {
            self.flush(env, node);
            // Peers behind this link may start now.
            self.kick(env);
        }
        Some((node, confirmed))
    }

    /// Acts on one authenticated payload. True if it closed the session.
    fn deliver(
        &mut self,
        env: &mut Env<'_>,
        (node, index): (u32, NonZeroU32),
        origin: Origin,
        payload: DataPayload<'_>,
    ) -> bool {
        match payload {
            // The filter judges by the session's own peer, never by a link
            // peer that carried the packet (§§4.5 and 12.2).
            DataPayload::Ip(body) => {
                if self.admits(env.now, (node, index), body) {
                    self.latest_data = Some(env.now);
                    if let Some(peer) = self.peers.get_mut(node) {
                        peer.last_data = Some(env.now);
                    }
                    self.event(Event::Packet {
                        peer: node,
                        packet: body.to_vec(),
                    });
                }
            }
            DataPayload::Forward(body) => match origin {
                Origin::Udp(_) => self.on_frame(env, (node, index), body),
                #[cfg(feature = "tcp")]
                Origin::Stream(..) => self.on_frame(env, (node, index), body),
                // An end-to-end session is no link to forward from.
                Origin::Relay { .. } => self.count_drop(LinkDrop::Frame),
            },
            DataPayload::Control(body) => {
                return self.on_control(env, (node, index), origin, body);
            }
            DataPayload::Keepalive => {}
        }
        false
    }

    /// Dispatches a control message that is within budget (§5.4). True if it
    /// closed the session.
    fn on_control(
        &mut self,
        env: &mut Env<'_>,
        (node, index): (u32, NonZeroU32),
        origin: Origin,
        body: &[u8],
    ) -> bool {
        let from = origin.address();
        let kind = body.first().and_then(|&msg_type| scope(msg_type));
        match (kind, body) {
            // Address validation speaks about a direct path, so a forwarded
            // AddrPing or AddrPong means nothing.
            (Some(Scope::Session), [ADDR_PING, id @ .., flags]) => {
                match (from, <[u8; 8]>::try_from(id)) {
                    (Some(from), Ok(id)) => {
                        self.answer_ping(env, node, index, id, from);
                        self.ping_event(node, origin, flags & 1 != 0);
                    }
                    _ => self.count_drop(LinkDrop::ControlType),
                }
            }
            // The endpoint tracker has already read it.
            (Some(Scope::Session), [ADDR_PONG, ..]) if from.is_some() => {
                self.pong_event(node, origin, body);
            }
            (Some(Scope::Session), [SESSION_CLOSE, _reason]) => {
                self.close(node, index);
                return true;
            }
            // The destination of a path answers by default routing (§6.6).
            (Some(Scope::EndToEnd), [PATH_PROBE, echo @ ..]) if echo.len() == 12 => {
                let mut answer = [PATH_PROBE_ACK; 13];
                answer[1..].copy_from_slice(echo);
                // A lost answer is a lost probe.
                let _ = self.control_out(env, node, &answer);
            }
            (Some(Scope::Link), _) if from.is_some() => self.control_event(node, false, body),
            (Some(Scope::EndToEnd), _) => self.control_event(node, from.is_none(), body),
            _ => self.count_drop(LinkDrop::ControlType),
        }
        false
    }

    /// For the probing layer: only datagrams speak about direct paths.
    fn ping_event(&mut self, peer: u32, origin: Origin, supplement: bool) {
        if let (true, Origin::Udp(from)) = (self.config.probe_events, origin) {
            self.event(Event::DirectPing {
                peer,
                from,
                supplement,
            });
        }
    }

    fn pong_event(&mut self, peer: u32, origin: Origin, body: &[u8]) {
        let (true, Origin::Udp(from)) = (self.config.probe_events, origin) else {
            return;
        };
        let tx_id = body.get(1..9).and_then(|id| <[u8; 8]>::try_from(id).ok());
        let observed = body.get(9..).and_then(crate::nat::observed_address);
        if let (Some(tx_id), Some(observed)) = (tx_id, observed) {
            self.event(Event::DirectPong {
                peer,
                from,
                tx_id: u64::from_le_bytes(tx_id),
                observed,
            });
        }
    }

    fn control_event(&mut self, peer: u32, relayed: bool, body: &[u8]) {
        self.event(Event::Control {
            peer,
            relayed,
            body: body.to_vec(),
        });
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

    /// A control message to one carrier address, whatever the session's path:
    /// for address validation (§4.4). A session on a connection has only that
    /// one place to send to.
    pub(super) fn send_on_address(
        &mut self,
        env: &mut Env<'_>,
        node: u32,
        body: &[u8],
        to: SocketAddr,
    ) {
        let mtu = self.carrier_mtu(env.now, node);
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        if let Some((traffic, datagram)) =
            peer.sessions
                .send(env.now, DataPayload::Control(body), Padding::None, mtu)
        {
            let path = peer
                .meta
                .get(&traffic.index)
                .map(|meta| meta.link.path())
                .filter(|path| path.stream().is_some())
                .unwrap_or(Path::Udp(to));
            self.dispatch(env, node, path, datagram);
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
        // The answer leaves on the current session, which has to be on the path
        // the ping came by.
        let arrived = self
            .peers
            .get(node)
            .and_then(|peer| peer.meta.get(&index))
            .and_then(|meta| meta.link.path().stream());
        let current = self.current_path(env.now, node).and_then(Path::stream);
        if current != arrived {
            return;
        }
        let admitted = self
            .peers
            .get_mut(node)
            .and_then(|peer| peer.meta.get_mut(&index))
            .is_some_and(|meta| meta.admit_pong(env.now, u64::from_le_bytes(id)));
        // The node-wide reply budget of §8.8 holds over all sessions.
        if !admitted || !self.replies.admit_pong(env.now) {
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
        self.send_on_address(env, node, &body, from);
    }

    /// Closes sessions whose peer certificate ran out (§2.5), also when a packet
    /// comes before the timer.
    pub(super) fn close_expired(&mut self, now: MonoMs, node: u32) {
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
        self.tick_select(env, node);
        let hop = self.next_hop(env.now, node);
        let mtu = self.carrier_mtu(env.now, hop.unwrap_or(node));
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        if peer.sessions.tick(env.now).keepalive {
            if let Some((traffic, datagram)) =
                peer.sessions
                    .send(env.now, DataPayload::Keepalive, Padding::None, mtu)
            {
                let direct = peer.meta.get(&traffic.index).map(|meta| meta.link.path());
                if let Some(path) = hop.map(Path::Via).or(direct) {
                    self.dispatch(env, node, path, datagram);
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

/// Which way the peer was last heard, for path switching (§8.7).
fn note_heard(peer: &mut Peer<'_>, origin: Origin, newest: bool, now: MonoMs) {
    match origin {
        Origin::Udp(_) => peer.direct_heard = Some(now),
        Origin::Relay { hop, .. } if newest => peer.relay_heard = Some((hop, now)),
        _ => {}
    }
}

/// What an authenticated packet says about the path of its session. Returns the
/// challenge to send, if any, and whether the endpoint moved.
fn follow_path(
    meta: &mut SessionMeta,
    origin: Origin,
    received: &Received,
    validate: bool,
    env: &mut Env<'_>,
) -> (Option<EndpointChallenge<SocketAddr>>, bool) {
    // Answers follow the peer to another relay (§5.3 point 3). That link peer
    // is authenticated, and only a fresh packet counts.
    if let (Origin::Relay { hop, .. }, SessionLink::Relayed(back)) = (origin, &mut meta.link) {
        if received.newest {
            *back = hop;
        }
    }
    let (true, Some(from), SessionLink::Direct(tracker)) =
        (validate, origin.address(), &mut meta.link)
    else {
        return (None, false);
    };
    let old = tracker.current();
    let challenge = tracker.observe(received, from, env.now, &mut *env.entropy);
    let moved = tracker.current() != old;
    meta.reportable |= moved;
    (challenge, moved)
}
