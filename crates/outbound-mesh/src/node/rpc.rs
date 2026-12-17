//! Peer RPC: calls, their pieces and answers.

use super::*;
use crate::route::messages::{SyncRouteRequest, SyncRouteResponse};
use crate::route::profile;
use crate::route::sync::Notice;
use crate::rpc::packet::{reassembly_timeout_ms, route_sync_timeout_ms, split};
use crate::rpc::packet::{Descriptor, RpcError, RpcPacket};
use crate::rpc::packet::{RpcRequest, RpcResponse, DEFAULT_TIMEOUT_MS};
use crate::rpc::reassembly::{Binding, Call, Dropped as RpcDropped};
use crate::rpc::snapshot;
use crate::waypoint::leases::RequestSession;
use crate::waypoint::registration::{RPC_REGISTER, RPC_REVOKE};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CallKind {
    SyncRoute,
    InitialSnapshot(snapshot::Sessions),
    ReportPeers,
    GetPeerMap,
    /// `MeshPathRpc.Capabilities` (spec §17.2.4).
    PathCaps,
    /// `DirectConnectorRpc.GetIpList` (spec §20.2 step 1). The attempt
    /// number in `batch` is 0 for the question to a neighbour about its UDP
    /// listening ports, which serve as STUN servers (spec §20.1).
    GetIpList,
    /// `UdpHolePunchRpc.SelectPunchListener` (spec §20.3 step 1).
    SelectPunch,
    /// `UdpHolePunchRpc.SendPunchPacketCone` (spec §20.3 step 2).
    PunchCone,
    /// `DirectConnectorRpc.SendUdpHolePunchPacket` (spec §20.2 step 3);
    /// the answer is of no use.
    PunchAssist,
    /// `MeshPathRpc.RegisterBidirectional` to the last waypoint (spec
    /// §17.2.9); `batch` holds the request token.
    BidirRegister,
    /// `MeshPathRpc.RevokeBidirectional`; the empty answer is of no use.
    BidirRevoke,
}

impl CallKind {
    fn route_sync(self) -> bool {
        matches!(self, Self::SyncRoute | Self::InitialSnapshot(_))
    }
}

pub(super) struct Outgoing {
    pub(super) peer: u32,
    pub(super) kind: CallKind,
    pub(super) deadline: Instant,
    /// The route sync batch the call carries, or the direct connection
    /// attempt it belongs to (0 for other calls).
    pub(super) batch: u64,
    direct: Option<ConnId>,
}

#[derive(Default)]
pub(super) struct ProfileSync {
    /// Each neighbour's route and snapshot calls share one direct link.
    links: BTreeMap<u32, ConnId>,
    /// Identity renewal closes all links before the new round can begin.
    awaiting_reconnect: bool,
    /// Whether the neighbours were established, out of band, as within I22
    /// scope (spec section 15.10.3 item 5). No build sets it today; an
    /// unsupported snapshot answer alone proves nothing.
    attest_legacy: bool,
    /// The address acquisition state for the status.
    pub(super) status: Option<crate::profile_address::Status>,
    pub(super) runtime: Option<crate::profile_address::Runtime>,
}

impl Node {
    /// Enables snapshot exchange for a Profile before opening any connections.
    pub fn enable_profile_sync(&mut self) -> bool {
        if !self.conns.is_empty() {
            return false;
        }
        if !self.sync.profile_sync_enabled() {
            self.reassembler = Reassembler::new();
            self.sync.enable_profile_sync();
        }
        true
    }

    /// Set only for neighbours established as within I22 scope per spec
    /// §15.10.3 item 5: then a neighbour that reports the snapshot method
    /// unsupported is a verified legacy member that sends its full state in
    /// one batch. Never derive it from an RPC error, a build feature or
    /// anything a peer sent; with it unset an error proves nothing.
    pub fn attest_legacy_snapshots(&mut self, attested: bool) {
        self.profile_sync.attest_legacy = attested;
    }

    /// Lets a fixed-address member of a Profile network answer snapshot
    /// calls, so neighbours that choose automatic addresses can finish the
    /// initial sync (spec section 15.10.3 item 5). Returns false for a
    /// network that is not a Profile network or once connections exist.
    pub fn serve_profile_snapshots(&mut self) -> bool {
        self.settings.kind == crate::config::NetworkKind::Legacy && self.enable_profile_sync()
    }

    /// Updates automatic address announcements after Profile sync is enabled.
    /// Returns false when Profile sync is disabled or identity renewal still
    /// requires revalidation before an active claim can be published. Address
    /// installation and Data enablement must finish before publishing it.
    pub fn update_profile_addresses(
        &mut self,
        updates: [profile::AddressUpdate; 2],
        now: Instant,
    ) -> Result<bool, profile::UpdateError> {
        if !self.sync.profile_sync_enabled() {
            return Ok(false);
        }
        if self.profile_sync.awaiting_reconnect
            && updates
                .iter()
                .any(|update| matches!(update, profile::AddressUpdate::Active(_)))
            && !self.profile_initial_sync_ready()
        {
            return Ok(false);
        }
        profile::update_own(&mut self.sync, updates, now).map(|()| true)
    }

    /// Whether all current neighbours have completed the initial sync barrier.
    pub fn profile_initial_sync_ready(&mut self) -> bool {
        if self.duplicate_id
            || (self.profile_sync.awaiting_reconnect && self.profile_sync.links.is_empty())
            || !self.sync.initial_sync_ready()
        {
            return false;
        }
        self.profile_sync.awaiting_reconnect = false;
        true
    }

    /// Whether the barrier an installed automatic address was committed under
    /// still holds (see `Sync::initial_sync_holds`).
    pub fn profile_initial_sync_holds(&mut self) -> bool {
        !self.duplicate_id
            && !(self.profile_sync.awaiting_reconnect && self.profile_sync.links.is_empty())
            && self.sync.initial_sync_holds()
    }

    pub(super) fn renew_route_sync(
        &mut self,
        identity: &Identity,
        had_neighbours: bool,
        now: Instant,
    ) {
        let profile = self.sync.profile_sync_enabled();
        let own = self.renewed_info(identity);
        let auto = own.profile_auto_addrs;
        let had_neighbours = had_neighbours || self.profile_sync.awaiting_reconnect;
        self.profile_sync.awaiting_reconnect =
            had_neighbours && (auto.ipv4.is_some() || auto.ipv6.is_some());
        self.profile_sync.links.clear();
        // The address was announced under the old identity: close the data
        // plane until the new round completes (§15.10.3 item 5).
        self.install_profile_addresses([None; 2], now);
        self.sync = RouteSync::new(own, now);
        self.sync.set_admitted(admitted_keys(&self.settings));
        if profile {
            self.sync.enable_profile_sync();
        }
    }

    fn clear_sync_calls(&mut self, peer: u32) {
        self.calls
            .retain(|_, call| call.peer != peer || !call.kind.route_sync());
    }

    pub(super) fn sync_link_closed(&mut self, peer: u32, conn: ConnId, now: Instant) {
        let last = !self.is_neighbour(peer);
        if self.sync.profile_sync_enabled() {
            self.reassembler.forget_connection(conn);
            if self.profile_sync.links.get(&peer) == Some(&conn) {
                self.profile_sync.links.remove(&peer);
            }
            if !last {
                self.profile_link_changed(peer);
            }
        }
        if last {
            self.clear_sync_calls(peer);
            self.sync.neighbour_down(peer);
            self.refresh_routes(now);
        }
    }

    pub(super) fn profile_link_changed(&mut self, peer: u32) {
        self.clear_sync_calls(peer);
        for (&conn, state) in &self.conns {
            if state.peer == Some(peer) {
                self.reassembler.forget_connection(conn);
            }
        }
        self.sync.invalidate_profile_peer(peer);
    }

    fn pin_profile_link(&mut self, peer: u32) -> Option<ConnId> {
        if let Some(&conn) = self.profile_sync.links.get(&peer) {
            return Some(conn);
        }
        let conn = self
            .next_hop_conn(peer, false)
            .filter(|conn| self.conns.get(conn).and_then(|state| state.peer) == Some(peer))?;
        self.profile_sync.links.insert(peer, conn);
        Some(conn)
    }

    fn profile_route_request(
        &mut self,
        peer: u32,
        conn: ConnId,
        request: &SyncRouteRequest,
    ) -> bool {
        let pinned = self.profile_sync.links.get(&peer).copied();
        if pinned == Some(conn) {
            return true;
        }
        if request.my_peer_id != peer
            || !self
                .sync
                .can_bind_profile_link(peer, request.my_session_id, pinned.is_some())
        {
            return false;
        }
        // The smaller peer chooses the link. Its fresh session can move the
        // larger peer off a different link selected while starting up.
        if self.local.id < peer {
            return self.pin_profile_link(peer) == Some(conn);
        }
        if pinned.is_some() {
            self.profile_link_changed(peer);
        }
        self.profile_sync.links.insert(peer, conn);
        true
    }

    /// Retry from the node's periodic tick, with at most one call per peer.
    pub(super) fn poll_snapshots(&mut self, now: Instant) {
        if !self.sync.profile_sync_enabled() {
            return;
        }
        self.calls.retain(|_, call| match call.kind {
            CallKind::InitialSnapshot(pair) => self.sync.snapshot_request(call.peer) == Some(pair),
            _ => true,
        });
        let pending: BTreeSet<_> = self
            .calls
            .values()
            .filter(|call| matches!(call.kind, CallKind::InitialSnapshot(_)))
            .map(|call| call.peer)
            .collect();
        for peer in self.neighbours() {
            if pending.contains(&peer) || !self.profile_sync.links.contains_key(&peer) {
                continue;
            }
            if let Some(sessions) = self.sync.snapshot_request(peer) {
                self.call(
                    peer,
                    CallKind::InitialSnapshot(sessions),
                    sessions.encode(),
                    now,
                );
            }
        }
    }

    pub(super) fn expire_rpc_state(&mut self, now: Instant) {
        self.reassembler.expire(now);
        let mut authority = self.waypoint_authority();
        authority.leases.expire(now);
        authority.sync_nat(now);
        drop(authority);
        self.registration_limit.expire(now);
    }

    pub(super) fn next_transaction(&mut self) -> i64 {
        self.next_transaction = self.next_transaction.wrapping_add(1).max(1);
        self.next_transaction
    }

    pub(super) fn descriptor(&self, service: &str, method: u32) -> Descriptor {
        Descriptor {
            domain: self.settings.network_name.clone(),
            service: service.into(),
            method_index: method,
        }
    }

    pub(super) fn send_rpc(
        &mut self,
        to: u32,
        transaction: i64,
        descriptor: &Descriptor,
        (is_request, direct): (bool, Option<ConnId>),
        body: &[u8],
        now: Instant,
    ) {
        if body.len() > MAX_RPC_BODY {
            self.counters.oversize_rpc += 1;
            return;
        }
        for piece in split(self.local.id, to, transaction, descriptor, is_request, body) {
            let kind = if is_request {
                packet_type::RPC_REQ
            } else {
                packet_type::RPC_RESP
            };
            let encoded = piece.encode();
            let sent = if let Some(conn) = direct {
                self.originate_on(conn, to, kind, &encoded, now)
            } else {
                self.originate(to, kind, &encoded, now)
            };
            if !sent {
                return;
            }
        }
    }

    /// Sends a call; returns its transaction.
    pub(super) fn call(&mut self, to: u32, kind: CallKind, request: Vec<u8>, now: Instant) -> i64 {
        let (service, method, timeout_ms) = match kind {
            // 3 s plus 2 s per MiB of the request, at most 15 s (spec §11).
            CallKind::SyncRoute => (
                ROUTE_SERVICE,
                METHOD_SYNC_ROUTE_INFO,
                route_sync_timeout_ms(request.len()),
            ),
            CallKind::InitialSnapshot(_) => {
                (snapshot::SERVICE, snapshot::METHOD, DEFAULT_TIMEOUT_MS)
            }
            CallKind::ReportPeers => (
                center::SERVICE,
                center::METHOD_REPORT_PEERS,
                DEFAULT_TIMEOUT_MS,
            ),
            CallKind::GetPeerMap => (
                center::SERVICE,
                center::METHOD_GET_GLOBAL_PEER_MAP,
                DEFAULT_TIMEOUT_MS,
            ),
            CallKind::PathCaps => (
                waypoint::RPC_SERVICE,
                waypoint::RPC_CAPABILITIES,
                PATH_QUERY_TIMEOUT_MS,
            ),
            CallKind::GetIpList => (
                direct::SERVICE,
                direct::METHOD_GET_IP_LIST,
                DEFAULT_TIMEOUT_MS,
            ),
            CallKind::SelectPunch => (
                direct::PUNCH_SERVICE,
                direct::METHOD_SELECT_PUNCH_LISTENER,
                DEFAULT_TIMEOUT_MS,
            ),
            CallKind::PunchCone => (
                direct::PUNCH_SERVICE,
                direct::METHOD_SEND_PUNCH_PACKET_CONE,
                DEFAULT_TIMEOUT_MS,
            ),
            CallKind::PunchAssist => (
                direct::SERVICE,
                direct::METHOD_SEND_UDP_HOLE_PUNCH_PACKET,
                DEFAULT_TIMEOUT_MS,
            ),
            CallKind::BidirRegister => (waypoint::RPC_SERVICE, RPC_REGISTER, DEFAULT_TIMEOUT_MS),
            CallKind::BidirRevoke => (waypoint::RPC_SERVICE, RPC_REVOKE, DEFAULT_TIMEOUT_MS),
        };
        let transaction = self.next_transaction();
        let body = RpcRequest {
            request,
            timeout_ms: timeout_ms as i32,
        }
        .encode();
        let descriptor = self.descriptor(service, method);
        let bound = kind.route_sync() && self.sync.profile_sync_enabled();
        let direct = match kind {
            CallKind::SyncRoute if bound => self.pin_profile_link(to),
            CallKind::InitialSnapshot(_) if bound => self.profile_sync.links.get(&to).copied(),
            _ => None,
        };
        self.calls.insert(
            transaction,
            Outgoing {
                peer: to,
                kind,
                deadline: now + Duration::from_millis(u64::from(timeout_ms)),
                batch: 0,
                direct,
            },
        );
        if !bound || direct.is_some() {
            self.send_rpc(to, transaction, &descriptor, (true, direct), &body, now);
        }
        transaction
    }

    fn rpc_session(&self, inbound: &link::Inbound, piece: &RpcPacket) -> Option<RequestSession> {
        if self.settings.security != SecurityMode::ForwardSecrecy
            || !inbound.was_encrypted
            || !matches!(
                inbound.header.packet_type,
                packet_type::RPC_REQ | packet_type::RPC_RESP
            )
            || piece.to_peer != self.local.id
            || piece
                .descriptor
                .as_ref()
                .is_some_and(|descriptor| descriptor.domain != self.settings.network_name)
        {
            return None;
        }
        let mut key = self.direct_key(inbound.header.from);
        if inbound.relay_session {
            key.namespace = Namespace::Relay;
        }
        let session = self.sessions.get(&key)?;
        Some(RequestSession {
            peer: key.peer_id,
            namespace: key.namespace,
            generation: session.generation(),
            identity: session.peer_static(),
        })
    }

    /// One RPC piece that arrived over a connection to `neighbour`.
    pub(super) fn rpc_piece(
        &mut self,
        inbound: &link::Inbound,
        conn: ConnId,
        neighbour: u32,
        rng: &dyn SecureRandom,
        now: Instant,
    ) {
        let from = inbound.header.from;
        let direct = (from == neighbour).then_some(conn);
        let Ok(piece) = RpcPacket::decode(&inbound.payload) else {
            self.counters.dropped += 1;
            return;
        };
        // A request's own timeout is read only once it is whole, so its
        // reassembly is bounded by what a route sync of its size may take,
        // at least the default and at most 15 s (spec §11).
        let timeout_ms = if piece.is_request {
            reassembly_timeout_ms(piece.total_pieces)
        } else {
            DEFAULT_TIMEOUT_MS
        };
        let timeout = Duration::from_millis(u64::from(timeout_ms));
        // The alert counts only route synchronisation from the neighbour
        // the connection authenticated, so that no member can raise it, or
        // skew a size measurement, under another node's ID.
        let route_sync = direct.is_some()
            && piece.descriptor.as_ref().is_some_and(|descriptor| {
                descriptor.service == ROUTE_SERVICE
                    && descriptor.method_index == METHOD_SYNC_ROUTE_INFO
            });
        let binding = Binding {
            direct,
            session: self.rpc_session(inbound, &piece),
        };
        let assembled = self
            .reassembler
            .push_bound(from, piece, timeout, now, binding);
        let (call, binding) = match assembled {
            Ok(Some(call)) => call,
            Ok(None) => return,
            Err(RpcDropped::CallTooLarge(bytes)) => {
                self.counters.dropped += 1;
                self.counters.oversize_calls += 1;
                if route_sync {
                    self.sync_oversize.received = Some((from, bytes));
                }
                return;
            }
            Err(_) => {
                self.counters.dropped += 1;
                return;
            }
        };
        self.dispatch_rpc(call, binding, conn, direct.is_some(), rng, now);
    }

    fn dispatch_rpc(
        &mut self,
        call: Call,
        binding: Binding,
        conn: ConnId,
        arrived_direct: bool,
        rng: &dyn SecureRandom,
        now: Instant,
    ) {
        let from = call.from_peer;
        let proof = binding.direct;
        let session = binding.session;
        let secure = self.settings.security == SecurityMode::ForwardSecrecy;
        let registration = (self.paths_on() || secure)
            && matches!(
                (
                    call.descriptor.service.as_str(),
                    call.descriptor.method_index
                ),
                (waypoint::RPC_SERVICE, RPC_REGISTER | RPC_REVOKE)
            );
        if registration && !call.is_request {
            self.bidir_answered(&call, session, now);
            return;
        }
        if registration && session.is_none() {
            self.counters.dropped += 1;
            return;
        }
        if call.is_request {
            // Route synchronisation only with the neighbour the connection
            // authenticated, never with a header `from` (spec §12.2).
            let route_sync = call.descriptor.service == ROUTE_SERVICE
                && call.descriptor.method_index == METHOD_SYNC_ROUTE_INFO;
            let bound = call.descriptor.service == snapshot::SERVICE
                || (route_sync && self.sync.profile_sync_enabled());
            if (bound && proof.is_none()) || (route_sync && !arrived_direct) {
                self.counters.dropped += 1;
                return;
            }
            if let Some(session) = session.filter(|_| registration) {
                let method = call.descriptor.method_index;
                let result = RpcRequest::decode(&call.body)
                    .map_err(|_| RpcError::Decode)
                    .and_then(|request| {
                        if !self.paths_on() {
                            return Err(RpcError::InvalidService);
                        }
                        self.serve_registration(session, method, &request.request, rng, now)
                    });
                self.send_registration_reply(&call, conn, session, result, now);
                return;
            }
            let result = self.serve_on(from, &call.descriptor, &call.body, proof, now);
            let body = RpcResponse {
                result,
                runtime_us: 0,
            }
            .encode();
            self.send_rpc(
                from,
                call.transaction_id,
                &call.descriptor,
                (false, proof.filter(|_| bound)),
                &body,
                now,
            );
        } else {
            self.answered(call, (arrived_direct, proof), rng, now);
        }
    }

    /// 沿完成重组的分片来路发送，使用全部分片共有的会话。
    pub(super) fn send_registration_reply(
        &mut self,
        call: &Call,
        conn: ConnId,
        session: RequestSession,
        result: Result<Vec<u8>, RpcError>,
        now: Instant,
    ) {
        let key = SessionKey {
            namespace: session.namespace,
            ..self.direct_key(session.peer)
        };
        let session_live = self.sessions.get(&key).is_some_and(|current| {
            current.generation() == session.generation && current.peer_static() == session.identity
        });
        if !session_live || self.conns.get(&conn).and_then(|state| state.peer).is_none() {
            self.counters.unroutable += 1;
            return;
        }
        let body = RpcResponse {
            result,
            runtime_us: 0,
        }
        .encode();
        let from = self.local.id;
        for piece in split(
            from,
            session.peer,
            call.transaction_id,
            &call.descriptor,
            false,
            &body,
        ) {
            let mut payload = piece.encode();
            let mut header = NodeHeader::new(
                from,
                session.peer,
                packet_type::RPC_RESP,
                payload.len() as u32,
            );
            if self.sessions.seal(&key, &mut payload, now).is_err() {
                self.counters.unroutable += 1;
                return;
            }
            header.flags = flags::ENCRYPTED;
            if self.settings.route_policy == RoutePolicy::Latency {
                header.flags |= flags::LATENCY_FIRST;
            }
            let mut packet = Vec::with_capacity(HEADER_LEN + payload.len());
            packet.extend_from_slice(&header.encode());
            packet.extend_from_slice(&payload);
            self.actions.push_back(Action::Send { conn, packet });
        }
    }

    #[cfg(test)]
    pub(super) fn serve(
        &mut self,
        from: u32,
        descriptor: &Descriptor,
        body: &[u8],
        now: Instant,
    ) -> Result<Vec<u8>, RpcError> {
        self.serve_on(from, descriptor, body, None, now)
    }

    fn serve_on(
        &mut self,
        from: u32,
        descriptor: &Descriptor,
        body: &[u8],
        proof: Option<ConnId>,
        now: Instant,
    ) -> Result<Vec<u8>, RpcError> {
        let request = RpcRequest::decode(body).map_err(|_| RpcError::Decode)?;
        // With `node.p2p` off the direct connector and hole punching
        // services are not offered: the same answer as for a method this
        // node does not implement (spec §20.2.1, §20.3).
        if !self.settings.p2p
            && matches!(
                descriptor.service.as_str(),
                direct::SERVICE | direct::PUNCH_SERVICE
            )
        {
            return Err(RpcError::InvalidMethod);
        }
        match (descriptor.service.as_str(), descriptor.method_index) {
            (ROUTE_SERVICE, METHOD_SYNC_ROUTE_INFO) => {
                // Only a direct neighbour synchronises with this node.
                let request =
                    SyncRouteRequest::decode(&request.request).map_err(|_| RpcError::Decode)?;
                if self.sync.profile_sync_enabled() {
                    let conn = proof.ok_or(RpcError::Decode)?;
                    if descriptor.domain != self.settings.network_name
                        || !self.profile_route_request(from, conn, &request)
                    {
                        return Err(RpcError::Decode);
                    }
                }
                let traced = crate::route::sync_debug::enabled().then(|| {
                    (
                        crate::route::sync_debug::request_received(from, &request),
                        request.my_peer_id,
                    )
                });
                let response = self.sync.on_request(from, request, now);
                if let Some((received, claimed)) = traced {
                    crate::route::sync_debug::request_handled(from, &received, claimed, &response);
                }
                self.refresh_routes(now);
                Ok(response.encode())
            }
            (ROUTE_SERVICE, _) => Err(RpcError::InvalidMethod),
            (snapshot::SERVICE, _) if !self.sync.profile_sync_enabled() => {
                Err(RpcError::InvalidService)
            }
            (snapshot::SERVICE, snapshot::METHOD) => {
                if descriptor.domain != self.settings.network_name
                    || proof.is_none()
                    || self.profile_sync.links.get(&from).copied() != proof
                {
                    return Err(RpcError::Decode);
                }
                let request =
                    snapshot::Sessions::decode(&request.request).map_err(|_| RpcError::Decode)?;
                self.sync
                    .snapshot_response(from, request)
                    .map(|response| response.encode())
                    .ok_or(RpcError::Decode)
            }
            (snapshot::SERVICE, _) => Err(RpcError::InvalidMethod),
            (center::SERVICE, center::METHOD_REPORT_PEERS) => {
                let report = ReportPeers::decode(&request.request).map_err(|_| RpcError::Decode)?;
                if report.my_peer_id != from {
                    return Err(RpcError::Decode);
                }
                let _ = self.centre.report(report, now);
                Ok(Vec::new())
            }
            (center::SERVICE, center::METHOD_GET_GLOBAL_PEER_MAP) => {
                let digest =
                    center::decode_get_request(&request.request).map_err(|_| RpcError::Decode)?;
                Ok(self.centre.get(digest).encode())
            }
            (center::SERVICE, _) => Err(RpcError::InvalidMethod),
            (direct::SERVICE, direct::METHOD_GET_IP_LIST) => Ok(self.ip_list().encode()),
            (direct::SERVICE, direct::METHOD_SEND_UDP_HOLE_PUNCH_PACKET) => {
                self.serve_hole_punch(from, &request.request, now)
            }
            (direct::SERVICE, _) => Err(RpcError::InvalidMethod),
            (direct::PUNCH_SERVICE, direct::METHOD_SELECT_PUNCH_LISTENER) => {
                self.serve_select_punch(from, &request.request, now)
            }
            (direct::PUNCH_SERVICE, direct::METHOD_SEND_PUNCH_PACKET_CONE) => {
                self.serve_punch_cone(from, &request.request, now)
            }
            // Symmetric NAT punching (methods 3 to 5) is not offered.
            (direct::PUNCH_SERVICE, _) => Err(RpcError::InvalidMethod),
            // 装有外部桥接的节点必须应答能力查询，否则 W 会把它当成没有该服务的
            // 原版节点而放行（§17.2.4、§17.2.9）。
            (waypoint::RPC_SERVICE, waypoint::RPC_CAPABILITIES)
                if self.settings.external_bridge.is_some() =>
            {
                Ok(self.capabilities().encode())
            }
            (waypoint::RPC_SERVICE, _) if !self.paths_on() => Err(RpcError::InvalidService),
            (waypoint::RPC_SERVICE, waypoint::RPC_CAPABILITIES) => Ok(self.capabilities().encode()),
            (waypoint::RPC_SERVICE, _) => Err(RpcError::InvalidMethod),
            _ => Err(RpcError::InvalidService),
        }
    }

    /// Profile sync answers must return over the connection that sent the request.
    fn answered(
        &mut self,
        call: Call,
        (arrived_direct, proof): (bool, Option<ConnId>),
        rng: &dyn SecureRandom,
        now: Instant,
    ) {
        let from = call.from_peer;
        let body = &call.body;
        let Some(outgoing) = self.calls.get(&call.transaction_id) else {
            return;
        };
        if outgoing.peer != from {
            return;
        }
        let expected = match outgoing.kind {
            CallKind::SyncRoute => Some((ROUTE_SERVICE, METHOD_SYNC_ROUTE_INFO)),
            CallKind::InitialSnapshot(_) => Some((snapshot::SERVICE, snapshot::METHOD)),
            _ => None,
        };
        if let Some((service, method)) = expected {
            let bound = self.sync.profile_sync_enabled();
            if !arrived_direct
                || (bound
                    && (proof.is_none()
                        || outgoing.direct != proof
                        || self.profile_sync.links.get(&from).copied() != proof
                        || now >= outgoing.deadline
                        || call.descriptor.domain != self.settings.network_name
                        || call.descriptor.service != service
                        || call.descriptor.method_index != method))
            {
                if crate::route::sync_debug::enabled() {
                    crate::route::sync_debug::dropped(
                        from,
                        "response over another neighbour's connection",
                    );
                }
                self.counters.dropped += 1;
                return;
            }
        }
        let Some(outgoing) = self.calls.remove(&call.transaction_id) else {
            return;
        };
        if let CallKind::InitialSnapshot(sessions) = outgoing.kind {
            self.snapshot_answered(from, sessions, body, now);
            return;
        }
        let result = RpcResponse::decode(body).ok().and_then(|r| r.result.ok());
        if crate::direct::punch_debug()
            && matches!(
                outgoing.kind,
                CallKind::GetIpList | CallKind::SelectPunch | CallKind::PunchCone
            )
            && !(outgoing.kind == CallKind::GetIpList && outgoing.batch == 0)
        {
            let outcome = match RpcResponse::decode(body) {
                Err(error) => format!("undecodable response ({error:?}), {} bytes", body.len()),
                Ok(response) => match response.result {
                    Ok(bytes) => format!(
                        "ok, {} bytes {:02x?}",
                        bytes.len(),
                        &bytes[..bytes.len().min(48)]
                    ),
                    Err(error) => format!("RPC error {error:?}"),
                },
            };
            punch_trace!(
                "member {from}: {:?} (attempt {}) answered: {outcome}",
                outgoing.kind,
                outgoing.batch
            );
        }
        match outgoing.kind {
            CallKind::InitialSnapshot(_) => {}
            CallKind::SyncRoute => {
                let response = result
                    .and_then(|bytes| SyncRouteResponse::decode(&bytes).ok())
                    .ok_or(Failure::Error);
                if crate::route::sync_debug::enabled() {
                    crate::route::sync_debug::response_received(
                        from,
                        outgoing.batch,
                        response.as_ref().ok(),
                    );
                }
                if let Ok(Some(Notice::DuplicatePeerId)) =
                    self.sync
                        .on_response(from, outgoing.batch, response, rng, now)
                {
                    self.id_conflict(rng, now);
                }
                self.invalidate_routes();
                // 路由与地址归属变化须在处理下一包之前重新核对登记（协议 §17.2.9）。
                self.refresh_routes(now);
            }
            CallKind::ReportPeers => {}
            CallKind::GetPeerMap => {
                if let Some(map) = result.and_then(|bytes| GlobalPeerMap::decode(&bytes).ok()) {
                    // An empty answer without a digest: nothing changed.
                    if map.digest.is_some() {
                        self.peer_map = map;
                        self.invalidate_routes();
                    }
                }
            }
            CallKind::GetIpList if outgoing.batch == 0 => self.stun_ports_answered(from, result),
            CallKind::GetIpList => self.ip_list_answered(from, outgoing.batch, result, rng, now),
            CallKind::SelectPunch => self.punch_selected(from, outgoing.batch, result, rng, now),
            CallKind::PunchCone => {
                self.punch_cone_answered(from, outgoing.batch, result.is_some(), rng, now);
            }
            CallKind::PunchAssist | CallKind::BidirRegister | CallKind::BidirRevoke => {}
            CallKind::PathCaps => {
                let answer = match RpcResponse::decode(body).map(|response| response.result) {
                    Ok(Ok(bytes)) => {
                        Capabilities::decode(&bytes).map_or(Answer::Failed, Answer::Capabilities)
                    }
                    Ok(Err(RpcError::InvalidService)) => Answer::InvalidService,
                    _ => Answer::Failed,
                };
                self.paths.answered(from, answer, now);
                let facts = facts!(self);
                self.paths.evaluate(&facts, now);
                // B 的桥接声明变化时撤销相应登记（§17.2.9）。
                self.revalidate_registrations(now);
            }
        }
    }

    fn snapshot_answered(
        &mut self,
        peer: u32,
        sessions: snapshot::Sessions,
        body: &[u8],
        now: Instant,
    ) {
        match RpcResponse::decode(body).map(|response| response.result) {
            Ok(Ok(bytes)) => {
                if let Some(response) = snapshot::Snapshot::decode(&bytes)
                    .ok()
                    .filter(|response| response.sessions == sessions)
                {
                    self.sync.accept_snapshot(peer, response);
                    // 地址归属变化须在处理下一包之前重新核对登记（协议 §17.2.9）。
                    self.refresh_routes(now);
                }
            }
            Ok(Err(RpcError::InvalidMethod | RpcError::InvalidService)) => {
                self.sync.snapshot_unsupported(peer, sessions);
                if self.profile_sync.attest_legacy {
                    self.sync.attest_i22(peer, sessions);
                }
            }
            _ => {}
        }
    }
}
