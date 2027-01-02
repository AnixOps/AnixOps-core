//! The TCP connections of one manager, their limits and deadlines (§7.2).

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use mesh_native_core::admission::limits::{ConnectedTransport, InboundConnections};
use mesh_native_core::admission::{AdmissionConfig, ConnectionState};
use mesh_native_core::session::REJECT_AFTER_TIME;
use mesh_native_core::MonoMs;

use crate::stream_frame::{BorrowPool, Decoder};
use crate::ConnectionId;

/// An accepted connection must show a valid message 1 this soon.
const FIRST_FRAME_MS: u64 = 5_000;
/// An accepted connection must complete a handshake this soon, and again after
/// its binding ran out.
const HANDSHAKE_MS: u64 = 30_000;
/// A frame above the data limit must be complete this soon.
const LARGE_FRAME_MS: u64 = 5_000;
/// Nothing authenticated for this long closes the connection.
const IDLE_MS: u64 = 120_000;
/// Message 1s an outbound connection without a session may carry.
const MAX_FIRST_SENDS: u8 = 3;

fn after(now: MonoMs, millis: u64) -> MonoMs {
    MonoMs(now.0.saturating_add(millis))
}

pub(crate) struct Connection {
    /// The remote address, IPv4-mapped form folded.
    pub address: SocketAddr,
    pub outbound: bool,
    /// Dialled to race or replace a datagram path (§7.6); the datagram
    /// handshake does not move onto it.
    pub lane: bool,
    /// Dialled by the manager on its own for a handshake on TCP alone, which is
    /// pointless once the peer is heard over another carrier.
    pub auto: bool,
    /// False while the host is still connecting.
    pub open: bool,
    pub state: ConnectionState,
    pub decoder: Decoder,
    /// The node this connection was dialled for.
    dialled: Option<u32>,
    /// The node of the session that authenticated it.
    pub bound: Option<u32>,
    /// Nodes that got a session on it, for teardown.
    pub nodes: Vec<u32>,
    /// Message 1s sent on it before it was bound.
    sends: u8,
    first_until: Option<MonoMs>,
    /// Only on accepted connections, while no session authenticates them.
    handshake_until: Option<MonoMs>,
    large_until: Option<MonoMs>,
    idle_until: MonoMs,
    /// When the binding of the latest handshake runs out.
    auth_until: Option<MonoMs>,
    armed: Option<MonoMs>,
}

impl Connection {
    fn new(address: SocketAddr, now: MonoMs, outbound: bool) -> Self {
        Self {
            address,
            outbound,
            lane: false,
            auto: false,
            open: !outbound,
            state: ConnectionState::default(),
            decoder: Decoder::default(),
            dialled: None,
            bound: None,
            nodes: Vec::new(),
            sends: 0,
            first_until: (!outbound).then(|| after(now, FIRST_FRAME_MS)),
            handshake_until: (!outbound).then(|| after(now, HANDSHAKE_MS)),
            large_until: None,
            idle_until: after(now, IDLE_MS),
            auth_until: None,
            armed: None,
        }
    }

    /// The node the connection belongs to, as far as that is known.
    pub fn peer(&self) -> Option<u32> {
        self.bound.or(self.dialled)
    }

    pub fn first_frame_seen(&mut self) {
        self.first_until = None;
    }

    /// Something authenticated arrived.
    pub fn active(&mut self, now: MonoMs) {
        self.idle_until = after(now, IDLE_MS);
    }

    pub fn authenticated_until(&mut self, now: MonoMs) {
        let life = u64::try_from(REJECT_AFTER_TIME.as_millis()).unwrap_or(u64::MAX);
        self.auth_until = Some(after(now, life));
        self.handshake_until = None;
    }

    /// Starts or ends the large-frame deadline after input was decoded.
    pub fn watch_large(&mut self, now: MonoMs) {
        self.large_until = self.decoder.large_pending().then(|| {
            self.large_until
                .unwrap_or_else(|| after(now, LARGE_FRAME_MS))
        });
    }

    /// One of the deadlines that close the connection has passed.
    pub fn overdue(&self, now: MonoMs) -> bool {
        now >= self.idle_until
            || [self.first_until, self.handshake_until, self.large_until]
                .into_iter()
                .flatten()
                .any(|at| now >= at)
    }

    /// An accepted connection is unauthenticated again and gets a new time
    /// limit for its next handshake.
    pub fn binding_expired(&mut self, now: MonoMs) {
        self.auth_until = None;
        self.handshake_until = Some(after(now, HANDSHAKE_MS));
    }

    pub fn auth_due(&self, now: MonoMs) -> bool {
        self.auth_until.is_some_and(|at| now >= at)
    }

    fn deadline(&self) -> MonoMs {
        [
            self.first_until,
            self.handshake_until,
            self.large_until,
            self.auth_until,
        ]
        .into_iter()
        .flatten()
        .fold(self.idle_until, MonoMs::min)
    }

    /// No further message 1 may go on it and no session came of them
    /// (§3.10 retry point 6).
    pub fn exhausted(&self) -> bool {
        self.bound.is_none() && self.sends >= MAX_FIRST_SENDS
    }

    /// Takes one of the message 1s the server accepts before a session.
    pub fn take_send(&mut self) -> bool {
        if self.bound.is_some() {
            return true;
        }
        let left = self.sends < MAX_FIRST_SENDS;
        self.sends = self.sends.saturating_add(u8::from(left));
        left
    }
}

pub(crate) struct Streams {
    pub connections: BTreeMap<ConnectionId, Connection>,
    /// The latest connection dialled for each node.
    dials: BTreeMap<u32, ConnectionId>,
    /// Quota of unauthenticated inbound connections; `None` on platforms that
    /// do not listen.
    pub inbound: Option<InboundConnections>,
    pub buffers: BorrowPool,
    timers: BTreeSet<(MonoMs, ConnectionId)>,
    next_id: u64,
    /// Large frames dropped because the borrow pool was empty.
    pub discarded: u64,
}

impl Streams {
    pub fn new(config: AdmissionConfig) -> Self {
        Self {
            connections: BTreeMap::new(),
            dials: BTreeMap::new(),
            inbound: InboundConnections::new(config, ConnectedTransport::Tcp),
            buffers: BorrowPool::new(config.reassembly_slots().saturating_mul(2)),
            timers: BTreeSet::new(),
            next_id: 0,
            discarded: 0,
        }
    }

    fn insert(&mut self, connection: Connection) -> ConnectionId {
        self.next_id += 1;
        let id = ConnectionId(self.next_id);
        self.connections.insert(id, connection);
        self.rearm(id);
        id
    }

    pub fn accept(
        &mut self,
        address: SocketAddr,
        now: MonoMs,
        state: ConnectionState,
    ) -> ConnectionId {
        let mut connection = Connection::new(address, now, false);
        connection.state = state;
        self.insert(connection)
    }

    pub fn dial(&mut self, node: u32, address: SocketAddr, now: MonoMs) -> ConnectionId {
        let mut connection = Connection::new(address, now, true);
        connection.dialled = Some(node);
        let id = self.insert(connection);
        self.dials.insert(node, id);
        id
    }

    /// The same on the manager's own account (§7.6).
    pub fn dial_auto(&mut self, node: u32, address: SocketAddr, now: MonoMs) -> ConnectionId {
        let id = self.dial(node, address, now);
        if let Some(connection) = self.connections.get_mut(&id) {
            connection.auto = true;
        }
        id
    }

    /// How many of those have no session yet.
    pub fn dialling(&self) -> usize {
        self.connections
            .values()
            .filter(|c| c.auto && c.bound.is_none())
            .count()
    }

    /// Connections dialled for `node` that no session bound.
    pub fn unbound_dials(&self, node: u32) -> Vec<ConnectionId> {
        self.connections
            .iter()
            .filter(|(_, c)| c.bound.is_none() && c.dialled == Some(node))
            .map(|(&id, _)| id)
            .collect()
    }

    /// A connection for a handshake of its own beside the datagram one.
    pub fn dial_lane(&mut self, node: u32, address: SocketAddr, now: MonoMs) -> ConnectionId {
        let mut connection = Connection::new(address, now, true);
        connection.dialled = Some(node);
        connection.lane = true;
        self.insert(connection)
    }

    /// Such connections of `node` that no session bound.
    pub fn unbound_lanes(&self, node: u32) -> Vec<ConnectionId> {
        self.connections
            .iter()
            .filter(|(_, c)| c.lane && c.bound.is_none() && c.dialled == Some(node))
            .map(|(&id, _)| id)
            .collect()
    }

    /// The open connection dialled for `node` that has no session yet.
    pub fn fresh_dial(&self, node: u32) -> Option<ConnectionId> {
        let id = *self.dials.get(&node)?;
        let connection = self.connections.get(&id)?;
        (connection.open && connection.bound.is_none()).then_some(id)
    }

    /// Any connection of `node`, dialled or bound.
    pub fn of_peer(&self, node: u32) -> Option<ConnectionId> {
        self.connections
            .iter()
            .find(|(_, connection)| connection.peer() == Some(node))
            .map(|(&id, _)| id)
    }

    /// Connections dialled for `node` that a session authenticated.
    pub fn bound_dials(&self, node: u32) -> Vec<ConnectionId> {
        self.connections
            .iter()
            .filter(|(_, c)| c.outbound && c.bound == Some(node))
            .map(|(&id, _)| id)
            .collect()
    }

    /// Connections that hold anything of `node`.
    pub fn holding(&self, node: u32) -> Vec<ConnectionId> {
        self.connections
            .iter()
            .filter(|(_, c)| c.peer() == Some(node) || c.nodes.contains(&node))
            .map(|(&id, _)| id)
            .collect()
    }

    pub fn remove(&mut self, id: ConnectionId) -> Option<Connection> {
        let connection = self.connections.remove(&id)?;
        if let Some(at) = connection.armed {
            self.timers.remove(&(at, id));
        }
        if let Some(node) = connection.dialled {
            if self.dials.get(&node) == Some(&id) {
                self.dials.remove(&node);
            }
        }
        Some(connection)
    }

    /// Brings the timer of one connection up to date.
    pub fn rearm(&mut self, id: ConnectionId) {
        let Some(connection) = self.connections.get_mut(&id) else {
            return;
        };
        let deadline = Some(connection.deadline());
        if deadline == connection.armed {
            return;
        }
        if let Some(at) = connection.armed {
            self.timers.remove(&(at, id));
        }
        if let Some(at) = deadline {
            self.timers.insert((at, id));
        }
        connection.armed = deadline;
    }

    pub fn next_deadline(&self) -> Option<MonoMs> {
        self.timers.first().map(|&(at, _)| at)
    }

    pub fn due(&self, now: MonoMs) -> Vec<ConnectionId> {
        self.timers
            .range(..=(now, ConnectionId(u64::MAX)))
            .map(|&(_, id)| id)
            .collect()
    }
}
