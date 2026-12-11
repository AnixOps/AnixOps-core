//! Listeners, NAT information and the direct-connection (hole punching) state machine with its RPC services.

use super::*;
use crate::direct::IpList;
use crate::direct::MemberFacts;
use crate::proactive;
use crate::rpc::packet::RpcError;
use crate::stun::NatClass;
use crate::stun::Sample;

impl Node {
    /// The listeners the driver bound, with their actual ports; what
    /// `GetIpList` announces (spec §20.2). A node that does not listen
    /// keeps none.
    pub fn set_listeners(&mut self, listeners: &[(ListenTransport, SocketAddr)]) {
        self.listeners = if self.settings.role == Role::Full {
            listeners.to_vec()
        } else {
            Vec::new()
        };
        let udp: Vec<u16> = self
            .listeners
            .iter()
            .filter(|(transport, _)| *transport == ListenTransport::Udp)
            .map(|(_, address)| address.port())
            .collect();
        self.nat.set_listeners(&udp);
    }

    /// The state of the direct connection to a member, for the status. A
    /// member that does not accept direct connections and announces a
    /// symmetric NAT is shown with that reason (spec §20.3).
    pub fn direct_status(&self, peer: u32) -> Option<direct::Status> {
        self.direct.status(peer).map(|mut status| {
            if status.state == direct::State::Disabled
                && status.reason == Some(direct::Reason::PeerDisableP2p)
                && self.peer_nat_class(peer) == NatClass::Symmetric
            {
                status.reason = Some(direct::Reason::SymmetricNat);
            }
            status
        })
    }

    /// The NAT class a member announced in its route information.
    fn peer_nat_class(&self, peer: u32) -> NatClass {
        self.sync
            .info(peer)
            .map_or(NatClass::Unknown, |info| NatClass::from_wire(info.udp_nat))
    }

    /// This node's own NAT measurement (spec §20.1).
    pub fn nat_info(&self) -> nat::NatInfo {
        self.nat.info()
    }

    /// The attempt to connect to `peer` ended: `connected` when a
    /// connection to it was established (and has ended since), else every
    /// candidate failed, or the hole punching did.
    pub fn direct_finished(
        &mut self,
        peer: u32,
        attempt: u64,
        connected: bool,
        rng: &dyn SecureRandom,
        now: Instant,
    ) {
        if connected {
            self.punches.remove(&peer);
            self.direct.succeeded(peer, attempt, now);
            return;
        }
        match self.direct.phase(peer, attempt) {
            Some(direct::Phase::Punching) => self.punch_failed(
                peer,
                attempt,
                direct::Reason::PunchFailed,
                "no connection came up from the Syn",
                rng,
                now,
            ),
            _ => {
                self.candidates_failed(peer, attempt, direct::Reason::AllCandidatesFailed, rng, now)
            }
        }
    }

    /// No candidate of the attempt worked: punch a hole when it can help
    /// (spec §20.3), else the attempt fails with `fallback`.
    fn candidates_failed(
        &mut self,
        peer: u32,
        attempt: u64,
        fallback: direct::Reason,
        rng: &dyn SecureRandom,
        now: Instant,
    ) {
        let own_raw = self.nat.info().nat_type;
        let own = NatClass::from_wire(own_raw);
        let peer_class = self.peer_nat_class(peer);
        let peer_raw = self.sync.info(peer).map(|info| info.udp_nat);
        let own_info = self.nat.info();
        let own_mapped = own_info.mapped_v4.is_some() || own_info.mapped_v6.is_some();
        let decision = crate::stun::punch_decision_mapped(own, own_mapped, peer_class);
        punch_trace!(
            "member {peer} attempt {attempt}: candidates failed ({}); own NatType {own_raw} ({}, mapped {own_mapped}), \
             member udp_nat {peer_raw:?} ({}), disable_p2p {:?}: {decision:?}",
            fallback.as_str(),
            own.as_str(),
            peer_class.as_str(),
            self.sync.info(peer).map(|info| info.features.disable_p2p),
        );
        let reason = match decision {
            direct::PunchDecision::Go => {
                if self.begin_punch(peer, attempt, now) {
                    return;
                }
                direct::Reason::PunchNoSocket
            }
            direct::PunchDecision::Skip(reason) => reason.unwrap_or(fallback),
        };
        self.direct
            .failed(peer, attempt, reason, now, random_u32(rng));
    }

    /// Starts the hole punching towards `peer` (spec §20.3 step 1): asks it
    /// which socket to send to. `false` when this node has no socket with a
    /// mapped address or the attempt is not the one in progress.
    fn begin_punch(&mut self, peer: u32, attempt: u64, now: Instant) -> bool {
        let any_v4 = SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0));
        let any_v6 = SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0));
        let Some((endpoint, local)) = self
            .nat
            .dial_socket(any_v4)
            .or_else(|| self.nat.dial_socket(any_v6))
        else {
            punch_trace!("member {peer}: no local socket with a mapped address to punch from");
            return false;
        };
        if !self.direct.punching(peer, attempt) {
            punch_trace!("member {peer}: attempt {attempt} is no longer the one in progress");
            return false;
        }
        punch_trace!(
            "member {peer}: SelectPunchListener asked; punching from local socket mapped to {local}"
        );
        self.punches.insert(
            peer,
            direct::PunchSession {
                attempt,
                endpoint,
                local,
                step: direct::PunchStep::Selecting {
                    deadline: now + direct::PUNCH_STEP_TIMEOUT,
                },
            },
        );
        let request = direct::SelectRequest::default().encode();
        let transaction = self.call(peer, CallKind::SelectPunch, request, now);
        if let Some(call) = self.calls.get_mut(&transaction) {
            call.batch = attempt;
        }
        true
    }

    /// The hole punching of `attempt` failed.
    pub(super) fn punch_failed(
        &mut self,
        peer: u32,
        attempt: u64,
        reason: direct::Reason,
        why: &str,
        rng: &dyn SecureRandom,
        now: Instant,
    ) {
        punch_trace!(
            "member {peer} attempt {attempt}: hole punching failed ({}): {why}",
            reason.as_str()
        );
        if self
            .punches
            .get(&peer)
            .is_some_and(|session| session.attempt == attempt)
        {
            self.punches.remove(&peer);
        }
        self.direct
            .failed(peer, attempt, reason, now, random_u32(rng));
    }

    /// `peer` named its socket (spec §20.3 step 1): ask it to send packets
    /// to this node's.
    pub(super) fn punch_selected(
        &mut self,
        peer: u32,
        attempt: u64,
        result: Option<Vec<u8>>,
        rng: &dyn SecureRandom,
        now: Instant,
    ) {
        let Some(session) = self
            .punches
            .get(&peer)
            .copied()
            .filter(|session| session.attempt == attempt)
        else {
            return;
        };
        let mesh = self.mesh_space();
        let why = match &result {
            None => "SelectPunchListener got no result (error answer)".to_string(),
            Some(bytes) => match direct::decode_select_response(bytes) {
                Err(error) => format!("undecodable answer ({error:?}), {} bytes", bytes.len()),
                Ok(address) => {
                    let address = nat::canonical(address);
                    if !direct::punch_target_ok(address) {
                        format!("answered address {address} is not a usable target")
                    } else if mesh.iter().any(|net| net.contains(address.ip())) {
                        format!("answered address {address} lies in the mesh address space")
                    } else {
                        format!("answered {address}")
                    }
                }
            },
        };
        punch_trace!("member {peer}: SelectPunchListener: {why}");
        let remote = result
            .and_then(|bytes| direct::decode_select_response(&bytes).ok())
            .map(nat::canonical)
            .filter(|remote| {
                direct::punch_target_ok(*remote)
                    && !mesh.iter().any(|net| net.contains(remote.ip()))
            });
        let Some(remote) = remote else {
            self.punch_failed(
                peer,
                attempt,
                direct::Reason::PunchSelectFailed,
                &why,
                rng,
                now,
            );
            return;
        };
        let request = direct::ConeRequest {
            listener_mapped: remote,
            dest: session.local,
            transaction_id: random_u32(rng),
            schedule: direct::CONE_ASK,
        }
        .encode();
        let transaction = self.call(peer, CallKind::PunchCone, request, now);
        if let Some(call) = self.calls.get_mut(&transaction) {
            call.batch = attempt;
        }
        self.punches.insert(
            peer,
            direct::PunchSession {
                step: direct::PunchStep::Sending {
                    remote,
                    syn_at: now + direct::PUNCH_SYN_DELAY,
                    answered: false,
                    deadline: now + direct::PUNCH_STEP_TIMEOUT,
                },
                ..session
            },
        );
    }

    /// `peer` answered `SendPunchPacketCone` (spec §20.3 step 2): the Syn
    /// goes out when the first delay is over too ([`Node::wake`]).
    pub(super) fn punch_cone_answered(
        &mut self,
        peer: u32,
        attempt: u64,
        succeeded: bool,
        rng: &dyn SecureRandom,
        now: Instant,
    ) {
        if !succeeded {
            self.punch_failed(
                peer,
                attempt,
                direct::Reason::PunchConeFailed,
                "SendPunchPacketCone got no result (error answer)",
                rng,
                now,
            );
            return;
        }
        punch_trace!("member {peer}: SendPunchPacketCone answered; the Syn follows");
        if let Some(session) = self.punches.get_mut(&peer) {
            if session.attempt == attempt {
                if let direct::PunchStep::Sending { answered, .. } = &mut session.step {
                    *answered = true;
                }
            }
        }
    }

    /// The steps of the hole punching that are due: the Syn, and the
    /// timeouts.
    pub(super) fn punch_wake(&mut self, rng: &dyn SecureRandom, now: Instant) {
        let peers: Vec<u32> = self.punches.keys().copied().collect();
        for peer in peers {
            let Some(session) = self.punches.get(&peer).copied() else {
                continue;
            };
            match session.step {
                direct::PunchStep::Selecting { deadline } if now >= deadline => {
                    self.punch_failed(
                        peer,
                        session.attempt,
                        direct::Reason::PunchSelectFailed,
                        "SelectPunchListener step timed out",
                        rng,
                        now,
                    );
                }
                direct::PunchStep::Sending {
                    remote,
                    syn_at,
                    answered: true,
                    ..
                } if now >= syn_at => {
                    self.actions.push_back(Action::PunchDial {
                        peer,
                        attempt: session.attempt,
                        endpoint: session.endpoint,
                        remote,
                    });
                    if let Some(entry) = self.punches.get_mut(&peer) {
                        entry.step = direct::PunchStep::Dialing;
                    }
                }
                direct::PunchStep::Sending {
                    answered: false,
                    deadline,
                    ..
                } if now >= deadline => {
                    self.punch_failed(
                        peer,
                        session.attempt,
                        direct::Reason::PunchConeFailed,
                        "SendPunchPacketCone step timed out",
                        rng,
                        now,
                    );
                }
                _ => {}
            }
        }
    }

    /// When the next step of a hole punching is due.
    pub(super) fn punch_due(&self) -> Option<Instant> {
        self.punches
            .values()
            .filter_map(|session| match session.step {
                direct::PunchStep::Selecting { deadline } => Some(deadline),
                direct::PunchStep::Sending {
                    syn_at,
                    answered: true,
                    ..
                } => Some(syn_at),
                direct::PunchStep::Sending { deadline, .. } => Some(deadline),
                direct::PunchStep::Dialing => None,
            })
            .min()
    }

    /// The addresses of this machine, as far as they were read.
    fn local_ips(&self) -> Vec<IpAddr> {
        self.local_networks.iter().map(IpNet::address).collect()
    }

    /// What a measurement of this node's NAT found (spec §20.1).
    pub fn stun_finished(
        &mut self,
        endpoint: Endpoint,
        round: u64,
        samples: &[Sample],
        rng: &dyn SecureRandom,
        now: Instant,
    ) {
        let local = self.local_ips();
        self.nat.finished(
            endpoint,
            round,
            samples,
            &local,
            now,
            Some(self.clock),
            random_u32(rng),
        );
        self.announce_nat(now);
    }

    /// The punch socket `id` is open on `local_port`.
    pub fn punch_opened(&mut self, id: u32, local_port: u16) {
        self.nat.punch_opened(id, local_port);
    }

    /// The punch socket `id` could not be opened or has been closed.
    pub fn punch_closed(&mut self, id: u32) {
        self.nat.punch_closed(id);
    }

    /// Puts this node's NAT type into its route information, and whether
    /// others may try to reach it: a node that listens always may, one that
    /// does not only when hole punching can work for it (a measured cone or
    /// no NAT; spec §20.3). With `node.p2p` off it always asks not to be
    /// reached (spec §20.3.1). The version goes up when this changes.
    pub(super) fn announce_nat(&mut self, now: Instant) {
        let nat_type = self.nat.info().nat_type;
        let listens = self.settings.role == Role::Full && !self.settings.listen.is_empty();
        let disable = !self.settings.p2p || !(listens || self.nat.punchable());
        let own = self.sync.own();
        if own.udp_nat == nat_type && own.features.disable_p2p == disable {
            return;
        }
        let mut next = own.clone();
        next.udp_nat = nat_type;
        next.features.disable_p2p = disable;
        self.sync.set_own(next, now);
    }

    /// The neighbours' UDP listening ports as STUN servers: only for
    /// connections this node dialled (the address is where the peer
    /// listens), and only public addresses.
    fn stun_neighbours(&self) -> Vec<SocketAddr> {
        let mut out: Vec<SocketAddr> = Vec::new();
        for conn in self.conns.values() {
            let (Some(peer), Some(remote), true) = (conn.peer, conn.remote, conn.outbound) else {
                continue;
            };
            let Some(ports) = self.nat.neighbour_ports(peer) else {
                continue;
            };
            for port in ports {
                let address = SocketAddr::new(remote.ip().to_canonical(), *port);
                if crate::stun::server_usable(address.ip()) && !out.contains(&address) {
                    out.push(address);
                }
            }
        }
        out
    }

    /// Asks new neighbours for their listening ports and has the driver
    /// measure the NAT when it is due (spec §20.1).
    pub(super) fn nat_round(&mut self, rng: &dyn SecureRandom, now: Instant) {
        // With `node.p2p` off nothing is measured: no neighbour is asked
        // for its ports, no STUN request goes out, no punch socket opens.
        if !self.settings.p2p || self.withdrawn || self.waits_for_native_keys() {
            return;
        }
        // Only connections whose underlay address the driver told: the
        // address of the server is the one this node dialled.
        let up: BTreeSet<u32> = self
            .conns
            .values()
            .filter(|conn| conn.outbound && conn.remote.is_some())
            .filter_map(|conn| conn.peer)
            .collect();
        self.punched
            .retain(|_, at| now.saturating_duration_since(*at) < PUNCHED_MEMORY);
        self.nat.retain_neighbours(&up);
        self.stun_asked.retain(|peer| up.contains(peer));
        let ask: Vec<u32> = up
            .iter()
            .copied()
            .filter(|peer| !self.stun_asked.contains(peer))
            .collect();
        for peer in ask {
            self.stun_asked.insert(peer);
            self.call(peer, CallKind::GetIpList, Vec::new(), now);
        }
        let servers = self.stun_neighbours();
        let local = self.local_ips();
        let plan = self.nat.plan(&servers, &local, now, random_u32(rng));
        for id in plan.open {
            self.actions.push_back(Action::PunchOpen { id });
        }
        if let Some(probe) = plan.probe {
            self.actions.push_back(Action::StunProbe(probe));
        }
        self.announce_nat(now);
    }

    /// The UDP listening ports a neighbour announced (a STUN server each).
    pub(super) fn stun_ports_answered(&mut self, peer: u32, result: Option<Vec<u8>>) {
        let mut ports: Vec<u16> = Vec::new();
        if let Some(list) = result.and_then(|bytes| IpList::decode(&bytes).ok()) {
            for url in &list.listeners {
                if let Some((ListenTransport::Udp, _, port)) = direct::parse_url(url) {
                    if !ports.contains(&port) {
                        ports.push(port);
                    }
                }
            }
        }
        self.nat.set_neighbour_ports(peer, ports);
    }

    /// The address space the mesh itself carries: an address inside it is
    /// reached through the tunnel, never underneath it.
    fn mesh_space(&self) -> Vec<IpNet> {
        let mut nets = self.settings.virtual_subnets();
        nets.extend(self.routes.system_routes());
        nets.extend(self.foreign_routes.iter().copied());
        nets.extend(self.migration_subnets.iter().copied());
        nets
    }

    /// This node's `DirectConnectorRpc.GetIpList` answer (spec §20.2): the
    /// listeners as bound, the addresses of this machine's interfaces
    /// outside the mesh's own space, and the public addresses its NAT shows
    /// (spec §20.1; the address of the mapped endpoint without its port,
    /// when outside the mesh's space). A node that does not listen has
    /// nothing to announce.
    pub(super) fn ip_list(&self) -> IpList {
        let mut list = IpList::default();
        if self.settings.role != Role::Full || self.listeners.is_empty() {
            return list;
        }
        list.listeners = self
            .listeners
            .iter()
            .map(|(transport, address)| direct::listener_url(*transport, *address))
            .collect();
        let mesh = self.mesh_space();
        let filter = direct::Filter {
            local: &[],
            mesh: &mesh,
        };
        for network in &self.local_networks {
            let address = network.address().to_canonical();
            if !direct::candidate_ok(address, &filter) {
                continue;
            }
            match address {
                IpAddr::V4(address) => {
                    if !list.interface_ipv4.contains(&address)
                        && list.interface_ipv4.len() < direct::MAX_LIST_ENTRIES
                    {
                        list.interface_ipv4.push(address);
                    }
                }
                IpAddr::V6(address) => {
                    if !list.interface_ipv6.contains(&address)
                        && list.interface_ipv6.len() < direct::MAX_LIST_ENTRIES
                    {
                        list.interface_ipv6.push(address);
                    }
                }
            }
        }
        let measured = self.nat.info();
        for mapped in [measured.mapped_v4, measured.mapped_v6]
            .into_iter()
            .flatten()
        {
            let address = mapped.ip().to_canonical();
            if !direct::candidate_ok(address, &filter) {
                continue;
            }
            match address {
                IpAddr::V4(address) => list.public_ipv4 = Some(address),
                IpAddr::V6(address) => list.public_ipv6 = Some(address),
            }
        }
        list
    }

    /// `UdpHolePunchRpc.SelectPunchListener` (spec §20.3 step 1): which of
    /// this node's UDP sockets a member punches towards, by its mapped
    /// address. The answer only comes from sockets whose mapped address is
    /// already known; `force_new` asks for one no member has been given.
    pub(super) fn serve_select_punch(
        &mut self,
        from: u32,
        body: &[u8],
        now: Instant,
    ) -> Result<Vec<u8>, RpcError> {
        let request = direct::SelectRequest::decode(body).map_err(|_| RpcError::Decode)?;
        if !self.cone_limit.allow(from, now) {
            return Err(RpcError::Execution);
        }
        let (_, mapped) = self
            .nat
            .select(request.force_new)
            .map_err(|_| RpcError::Execution)?;
        Ok(direct::encode_select_response(mapped))
    }

    /// `UdpHolePunchRpc.SendPunchPacketCone` (spec §20.3 step 2): hole
    /// punching packets from the socket the caller named to the address it
    /// gave. The call makes this node send to an address a member chose, so
    /// the socket must be one of this node's own (named by its mapped
    /// address), the address a real unicast address outside the mesh's
    /// space, the schedule is cut down to [`direct::ConeSchedule::clamped`]
    /// and each caller and all callers together are limited.
    pub(super) fn serve_punch_cone(
        &mut self,
        from: u32,
        body: &[u8],
        now: Instant,
    ) -> Result<Vec<u8>, RpcError> {
        let request = direct::ConeRequest::decode(body).map_err(|_| RpcError::Decode)?;
        let schedule = request.schedule.clamped().ok_or(RpcError::Execution)?;
        let target = nat::canonical(request.dest);
        let mesh = self.mesh_space();
        if !direct::punch_target_ok(target) || mesh.iter().any(|net| net.contains(target.ip())) {
            return Err(RpcError::Execution);
        }
        let endpoint = self
            .nat
            .socket_of(request.listener_mapped)
            .ok_or(RpcError::Execution)?;
        if !self.cone_limit.allow(from, now) {
            return Err(RpcError::Execution);
        }
        self.punched.insert(from, now);
        self.actions.push_back(Action::PunchCone {
            endpoint,
            to: request.dest,
            transaction_id: request.transaction_id,
            schedule,
        });
        Ok(Vec::new())
    }

    /// `DirectConnectorRpc.SendUdpHolePunchPacket` (spec §20.2 step 3): one
    /// packet from a UDP listener of this node to an address the caller
    /// names. The call makes this node send to an address a member chose,
    /// so it is refused unless the port is one of this node's UDP
    /// listeners and the address is a real unicast address, and each caller
    /// and all callers together are limited ([`direct::PunchLimiter`]).
    pub(super) fn serve_hole_punch(
        &mut self,
        from: u32,
        body: &[u8],
        now: Instant,
    ) -> Result<Vec<u8>, RpcError> {
        let request = direct::HolePunchRequest::decode(body).map_err(|_| RpcError::Decode)?;
        let port = u16::try_from(request.listener_port).map_err(|_| RpcError::Execution)?;
        let listening = self.listeners.iter().any(|(transport, address)| {
            *transport == ListenTransport::Udp && address.port() == port
        });
        if !listening || !direct::punch_target_ok(request.connector) {
            return Err(RpcError::Execution);
        }
        if !self.punch.allow(from, now) {
            return Err(RpcError::Execution);
        }
        self.actions.push_back(Action::HolePunch {
            port,
            to: request.connector,
        });
        Ok(Vec::new())
    }

    /// One round of the direct connector (spec §20.2): members this node
    /// should connect to on its own are asked for their addresses.
    pub(super) fn direct_round(&mut self, now: Instant) {
        if self.withdrawn || self.waits_for_native_keys() {
            return;
        }
        let own = self.local.id;
        let routes = self.compute_routes(Metric::Hops);
        if proactive::applies(self.settings.kind, self.settings.role) {
            // What ranks the members for the budget of an access node
            // (spec §20.2.1 item 8): access points first, then the nearest.
            let ranks = routes
                .iter()
                .filter(|(peer, _)| **peer != own)
                .map(|(peer, route)| {
                    let features = self.sync.info(*peer).map(|info| info.features);
                    let rank = proactive::Rank {
                        relays: features.is_some_and(|f| !f.avoid_relay_data),
                        public: features.is_some_and(|f| f.is_public_server),
                        rtt: self
                            .path_latency(&route.path)
                            .map(|ms| Duration::from_millis(u64::from(ms))),
                    };
                    (*peer, rank)
                })
                .collect();
            self.direct.set_ranks(ranks);
        }
        let members: Vec<MemberFacts> = routes
            .keys()
            .copied()
            .filter(|peer| *peer != own)
            .map(|peer| {
                let info = self.sync.info(peer);
                MemberFacts {
                    peer,
                    neighbour: self.is_neighbour(peer),
                    known: info.is_some(),
                    peer_disables: info.is_some_and(|info| info.features.disable_p2p),
                    peer_needs: info.is_some_and(|info| info.features.need_p2p),
                }
            })
            .collect();
        let plan = self.direct.round(now, &members);
        // A connection with a member that asked this node to punch towards
        // it came up by punching, whichever side's Syn made it. After the
        // round, so that it overrides the stage-derived method.
        let punched: Vec<u32> = self.punched.keys().copied().collect();
        for peer in punched {
            if self.is_neighbour(peer) {
                self.direct.note_method(peer, direct::Method::Punch);
            }
        }
        for peer in plan.cancel {
            self.punches.remove(&peer);
            self.actions.push_back(Action::DirectCancel { peer });
        }
        for (peer, attempt) in plan.ask {
            let transaction = self.call(peer, CallKind::GetIpList, Vec::new(), now);
            if let Some(call) = self.calls.get_mut(&transaction) {
                call.batch = attempt;
            }
        }
    }

    /// The address list of `peer` arrived (or did not decode).
    pub(super) fn ip_list_answered(
        &mut self,
        peer: u32,
        attempt: u64,
        result: Option<Vec<u8>>,
        rng: &dyn SecureRandom,
        now: Instant,
    ) {
        let Some(list) = result.and_then(|bytes| IpList::decode(&bytes).ok()) else {
            punch_trace!("member {peer} attempt {attempt}: no usable GetIpList answer");
            self.direct.failed(
                peer,
                attempt,
                direct::Reason::RpcFailed,
                now,
                random_u32(rng),
            );
            return;
        };
        let mut local: Vec<IpAddr> = self.local_networks.iter().map(IpNet::address).collect();
        local.extend(self.settings.local_addresses());
        let mesh = self.mesh_space();
        let targets = direct::targets(
            &list,
            &direct::Filter {
                local: &local,
                mesh: &mesh,
            },
            direct::MAX_CANDIDATES,
        );
        punch_trace!(
            "member {peer} attempt {attempt}: GetIpList has {} listener(s), public v4 {:?} v6 {:?}, {} candidate(s) to dial",
            list.listeners.len(),
            list.public_ipv4,
            list.public_ipv6,
            targets.len()
        );
        if targets.is_empty() {
            self.candidates_failed(peer, attempt, direct::Reason::NoCandidates, rng, now);
        } else if self.direct.is_current(peer, attempt) {
            self.direct.dialing(peer, attempt);
            let (endpoint, assisted) = self.assist_udp_candidates(peer, &targets, now);
            self.actions.push_back(Action::DirectDial {
                peer,
                attempt,
                targets,
                endpoint,
                assisted,
            });
        }
    }

    /// Behind a NAT with a measured mapping, the UDP candidates are dialled
    /// from one local socket whose mapped address the member is told first:
    /// it sends a hole punching packet from its listener to that address
    /// (spec §20.2 step 3). The mapped address must belong to the socket
    /// that sends the Syn, so a new socket per candidate would not do.
    /// Returns that socket, and whether the member was asked. Without a
    /// NAT, or without a measured mapping, nothing changes: each candidate
    /// gets a new socket and no packet is asked for.
    fn assist_udp_candidates(
        &mut self,
        peer: u32,
        targets: &[direct::Target],
        now: Instant,
    ) -> (Option<Endpoint>, bool) {
        if NatClass::from_wire(self.nat.info().nat_type) != NatClass::Cone {
            return (None, false);
        }
        let Some(first) = targets
            .iter()
            .find(|target| target.transport == ListenTransport::Udp)
        else {
            return (None, false);
        };
        let Some((endpoint, mapped)) = self.nat.dial_socket(first.address) else {
            return (None, false);
        };
        let mut ports: Vec<u16> = Vec::new();
        for target in targets {
            let same_family = target.address.ip().to_canonical().is_ipv4() == mapped.ip().is_ipv4();
            if target.transport == ListenTransport::Udp
                && same_family
                && !ports.contains(&target.address.port())
                && ports.len() < direct::MAX_ASSIST_PORTS
            {
                ports.push(target.address.port());
            }
        }
        for port in &ports {
            let request = direct::HolePunchRequest {
                connector: mapped,
                listener_port: u32::from(*port),
            }
            .encode();
            self.call(peer, CallKind::PunchAssist, request, now);
        }
        (Some(endpoint), !ports.is_empty())
    }
}
