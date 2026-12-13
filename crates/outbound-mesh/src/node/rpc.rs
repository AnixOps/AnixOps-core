//! Peer RPC: calls, their pieces and answers.

use super::*;
use crate::route::messages::SyncRouteRequest;
use crate::route::messages::SyncRouteResponse;
use crate::route::sync::Notice;
use crate::rpc::packet::reassembly_timeout_ms;
use crate::rpc::packet::route_sync_timeout_ms;
use crate::rpc::packet::split;
use crate::rpc::packet::Descriptor;
use crate::rpc::packet::RpcError;
use crate::rpc::packet::RpcPacket;
use crate::rpc::packet::RpcRequest;
use crate::rpc::packet::RpcResponse;
use crate::rpc::packet::DEFAULT_TIMEOUT_MS;
use crate::rpc::reassembly::{Call, Dropped as RpcDropped};
use crate::waypoint::leases::RequestSession;
use crate::waypoint::registration::{RPC_REGISTER, RPC_REVOKE};

impl Node {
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
        is_request: bool,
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
            if !self.originate(to, kind, &piece.encode(), now) {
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
        };
        let transaction = self.next_transaction();
        let body = RpcRequest {
            request,
            timeout_ms: timeout_ms as i32,
        }
        .encode();
        let descriptor = self.descriptor(service, method);
        self.calls.insert(
            transaction,
            Outgoing {
                peer: to,
                kind,
                deadline: now + Duration::from_millis(u64::from(timeout_ms)),
                batch: 0,
            },
        );
        self.send_rpc(to, transaction, &descriptor, true, &body, now);
        transaction
    }

    fn rpc_session(&self, inbound: &link::Inbound, piece: &RpcPacket) -> Option<RequestSession> {
        if self.settings.security != SecurityMode::ForwardSecrecy
            || !inbound.was_encrypted
            || inbound.header.packet_type != packet_type::RPC_REQ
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
        let route_sync = from == neighbour
            && piece.descriptor.as_ref().is_some_and(|descriptor| {
                descriptor.service == ROUTE_SERVICE
                    && descriptor.method_index == METHOD_SYNC_ROUTE_INFO
            });
        let session = self.rpc_session(inbound, &piece);
        let assembled = self
            .reassembler
            .push_bound(from, piece, timeout, now, session);
        let (call, session) = match assembled {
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
        let secure = self.settings.security == SecurityMode::ForwardSecrecy;
        let registration = (self.paths_on() || secure)
            && matches!(
                (
                    call.descriptor.service.as_str(),
                    call.descriptor.method_index
                ),
                (waypoint::RPC_SERVICE, RPC_REGISTER | RPC_REVOKE)
            );
        if registration && (!call.is_request || session.is_none()) {
            self.counters.dropped += 1;
            return;
        }
        if call.is_request {
            // Route synchronisation only with the neighbour the connection
            // authenticated, never with a header `from` (spec §12.2).
            let route_sync = call.descriptor.service == ROUTE_SERVICE
                && call.descriptor.method_index == METHOD_SYNC_ROUTE_INFO;
            if route_sync && from != neighbour {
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
            let result = self.serve(from, &call.descriptor, &call.body, now);
            let body = RpcResponse {
                result,
                runtime_us: 0,
            }
            .encode();
            self.send_rpc(
                from,
                call.transaction_id,
                &call.descriptor,
                false,
                &body,
                now,
            );
        } else {
            self.answered(from, neighbour, call.transaction_id, &call.body, rng, now);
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

    pub(super) fn serve(
        &mut self,
        from: u32,
        descriptor: &Descriptor,
        body: &[u8],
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
            (waypoint::RPC_SERVICE, _) if !self.paths_on() => Err(RpcError::InvalidService),
            (waypoint::RPC_SERVICE, waypoint::RPC_CAPABILITIES) => Ok(self.capabilities().encode()),
            (waypoint::RPC_SERVICE, _) => Err(RpcError::InvalidMethod),
            _ => Err(RpcError::InvalidService),
        }
    }

    /// An answer from `from` that arrived over the connection to
    /// `neighbour`. Route synchronisation answers count only from the
    /// neighbour the connection authenticated (spec §12.2), as requests do.
    pub(super) fn answered(
        &mut self,
        from: u32,
        neighbour: u32,
        transaction: i64,
        body: &[u8],
        rng: &dyn SecureRandom,
        now: Instant,
    ) {
        let Some(outgoing) = self.calls.get(&transaction) else {
            return;
        };
        if outgoing.peer != from {
            return;
        }
        if outgoing.kind == CallKind::SyncRoute && from != neighbour {
            if crate::route::sync_debug::enabled() {
                crate::route::sync_debug::dropped(
                    from,
                    "response over another neighbour's connection",
                );
            }
            self.counters.dropped += 1;
            return;
        }
        let Some(outgoing) = self.calls.remove(&transaction) else {
            return;
        };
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
            CallKind::PunchAssist => {}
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
            }
        }
    }
}
