//! The node's configured state and what it advertises: names, native keys, host groups, migration subnets, local networks, border and route overrides, system routes.

use super::*;
use crate::config::HostGroup;
use crate::dns::DnsSettings;
use crate::dns::MemberNames;

impl Node {
    /// Rebuilds the advertisement under a new identity. Automatic claims
    /// return to candidate state and must complete synchronization again.
    pub(super) fn renewed_info(&self, identity: &Identity) -> RoutePeerInfo {
        let mut info = own_info(
            &self.settings,
            identity,
            &self.local.static_key,
            &self.announced(),
        );
        if self.sync.profile_sync_enabled() {
            info.profile_auto_addrs = self.sync.own().profile_auto_addrs;
            if info.profile_auto_addrs.ipv4.is_some() {
                info.ipv4 = None;
                info.network_length = 0;
            }
            if info.profile_auto_addrs.ipv6.is_some() {
                info.ipv6 = None;
            }
        }
        info
    }

    /// The intranet name list as of the last [`tick`](Self::tick): what
    /// the engine's split DNS answers from, and what the status shows.
    pub fn names(&self) -> &Arc<Names> {
        &self.names
    }

    /// Replaces the `dns` settings while the node runs: the panel names a
    /// new member, or the resolver address changes. Nothing else restarts.
    pub fn set_dns(&mut self, dns: DnsSettings) {
        self.settings.dns = dns;
        self.refresh_names();
    }

    /// Turns relaying for other nodes on or off while the node runs
    /// (`mesh_set_relay`, spec §14.2): the route information gets
    /// `avoid_relay_data` set or cleared (spec §12.3) and a new version,
    /// so that the members stop or start choosing this node as a relay
    /// once they have it. Packets for others that still arrive after
    /// switching off are counted and dropped (spec §14). The caller has
    /// refused an access node and `node.waypoint_relay` (spec §14.2).
    pub fn set_relay(&mut self, relay: bool, now: Instant) {
        if self.settings.relay == relay {
            return;
        }
        self.settings.relay = relay;
        let mut info = self.sync.own().clone();
        info.features.avoid_relay_data = !self.relays_for_others();
        self.sync.set_own(info, now);
    }

    /// Builds the name list again from the settings and the reachable
    /// members' route information; keeps the old one when nothing changed.
    pub(super) fn refresh_names(&mut self) {
        let members: Vec<MemberNames> = self
            .paths()
            .into_keys()
            .filter_map(|peer| {
                let view = self.routes.peer(PeerId(peer))?;
                Some(MemberNames {
                    hostname: self.sync.info(peer).and_then(|info| info.hostname.clone()),
                    addresses: view.addresses.to_vec(),
                    subnets: view.subnets.to_vec(),
                })
            })
            .collect();
        let host_groups: Vec<IpNet> = self
            .settings
            .host_groups
            .iter()
            .map(|group| group.cidr)
            .collect();
        let names = Names::build(
            &self.settings.dns,
            &NetworkView {
                virtual_subnets: &self.settings.virtual_subnets(),
                host_groups: &host_groups,
                local_addresses: &self.settings.local_addresses(),
                own_hostname: self.settings.hostname.as_deref(),
                members: &members,
            },
        );
        if *self.names != names {
            self.names = Arc::new(names);
        }
    }

    /// Replaces the native key list of a managed network while it runs
    /// (spec §8.3.1): the panel lists a new member, or drops one. Route
    /// information, direct connections and relay sessions of keys no
    /// longer on the list go; the rest stay up. A list that no longer
    /// holds this node makes [`Node::waits_for_native_keys`] true, and the
    /// caller stops the node.
    pub fn set_native_keys(&mut self, keys: Option<Vec<[u8; LEN]>>, now: Instant) {
        self.settings.native_keys = keys;
        let admitted = admitted_keys(&self.settings);
        self.local.native_keys = admitted.clone();
        self.sync.set_admitted(admitted);
        let refused = self.sessions.refused_by(|key| self.settings.admits(key));
        for key in refused {
            let conns: Vec<ConnId> = match key.namespace {
                Namespace::Direct => self
                    .conns
                    .iter()
                    .filter(|(_, state)| state.peer == Some(key.peer_id))
                    .map(|(&conn, _)| conn)
                    .collect(),
                Namespace::Relay => Vec::new(),
            };
            for conn in conns {
                self.close(conn, CloseReason::NotNative(key.peer_id), now);
            }
            self.sessions.invalidate(&key);
            self.relays.remove(&key.peer_id);
        }
        // Answers not yet confirmed by a packet, and handshakes this node
        // started under the old list, go too.
        let settings = &self.settings;
        self.sessions
            .drop_pending_refused(|key| settings.admits(key));
        let stale: Vec<u32> = self
            .relays
            .iter()
            .filter(|(_, relay)| {
                relay
                    .initiator
                    .as_ref()
                    .is_some_and(|initiator| !settings.admits(&initiator.peer_static()))
            })
            .map(|(&peer, _)| peer)
            .collect();
        for peer in stale {
            self.drop_relay(peer);
        }
        // A new list is a new start for refusals (spec §8.3.1 rule 5).
        self.not_native = None;
        self.refresh_routes(now);
        // 即使该身份没有路由通告，更新准入名单也会使其登记失效。
        self.revalidate_registrations(now);
    }

    /// Replaces the host groups while the node runs (spec §15.7): the
    /// panel adds, changes or removes a group, or moves it with its gateway
    /// to another region. What this node carries and advertises follows at
    /// once; the custom paths were checked against the new groups with the
    /// rest of the config. `withheld` replaces
    /// [`MeshSettings::withheld_groups`]: the ranges this machine cannot
    /// carry, for which it acts as no gateway.
    pub fn set_host_groups(&mut self, groups: Vec<HostGroup>, withheld: Vec<IpNet>, now: Instant) {
        self.settings.host_groups = groups;
        self.settings.withheld_groups = withheld;
        self.routes.set_host_groups(
            self.settings
                .host_groups
                .iter()
                .map(|group| group.cidr)
                .collect(),
        );
        let carried = self.settings.carried_subnets();
        self.refit_migration_subnets(carried);
        let backups: Vec<IpNet> = self.backup_ranges();
        self.standing_in.retain(|cidr| backups.contains(cidr));
        self.update_advertising(now);
        self.refresh_routes_now(now);
        self.refresh_names();
    }

    /// Replace the prefixes whose migration rules are installed on this
    /// exact live interface. This is a local driver update, not a new
    /// configuration input. An empty update revokes the complete set.
    pub fn set_migration_subnets(
        &mut self,
        mut prefixes: Vec<IpNet>,
        now: Instant,
    ) -> Result<(), &'static str> {
        prefixes.sort_unstable();
        prefixes.dedup();
        let carried = self.settings.carried_subnets();
        if !prefixes.is_empty()
            && (self.withdrawn
                || self.settings.role != crate::config::Role::Full
                || !self.settings.relay
                || !self.migration_subnets_fit(&prefixes, &carried))
        {
            return Err("invalid migration prefixes for this network");
        }
        if self.migration_subnets != prefixes {
            self.migration_subnets = prefixes;
            self.set_carried_routes(carried);
            self.update_advertising(now);
            self.refresh_routes_now(now);
        }
        Ok(())
    }

    fn migration_subnets_fit(&self, prefixes: &[IpNet], carried: &[IpNet]) -> bool {
        let local = self.settings.virtual_subnets();
        carried.len() + self.routes.border().len() + prefixes.len() <= routes::MAX_SUBNETS_PER_PEER
            && prefixes.iter().enumerate().all(|(index, prefix)| {
                prefix.address() == prefix.network()
                    && crate::scope::is_intranet_network(prefix)
                    && !local
                        .iter()
                        .chain(carried)
                        .chain(self.routes.border())
                        .chain(&prefixes[..index])
                        .any(|other| other.overlaps(prefix))
            })
    }

    #[cfg(feature = "runtime")]
    pub(crate) fn non_migration_advertisement_count(&self) -> usize {
        self.settings.carried_subnets().len() + self.routes.border().len()
    }

    fn refit_migration_subnets(&mut self, ordinary: Vec<IpNet>) {
        // Restore the backbone's full allocation before considering migration.
        self.routes.set_advertised(ordinary.clone());
        if self.migration_subnets.is_empty() {
            return;
        }
        if self.migration_subnets_fit(&self.migration_subnets, &ordinary) {
            self.set_carried_routes(ordinary);
        } else {
            self.migration_subnets.clear();
        }
    }

    fn set_carried_routes(&mut self, mut ordinary: Vec<IpNet>) {
        ordinary.extend(self.migration_subnets.iter().copied());
        self.routes.set_advertised(ordinary);
    }

    /// What this node advertises now (field 5).
    pub fn advertising(&self) -> &[IpNet] {
        &self.advertising
    }

    /// Host group ranges this node advertises as the standby gateway.
    pub fn standing_in(&self) -> &[IpNet] {
        &self.standing_in
    }

    /// Whether the node withdrew its advertisements to stop.
    pub fn is_withdrawn(&self) -> bool {
        self.withdrawn
    }

    /// Starts a graceful stop (spec §15.7 rule 6, §15.8 rule 6): removes
    /// every subnet from field 5, raises the version and pushes the change
    /// to every neighbour at once. The node keeps forwarding; the caller
    /// closes the connections [`WITHDRAW_WAIT`] later. Returns whether
    /// anything was advertised, that is whether there is anything to wait
    /// for.
    pub fn withdraw(&mut self, now: Instant, unix_now: (i64, i32)) -> bool {
        let had = !self.announced().is_empty();
        self.withdrawn = true;
        self.revalidate_registrations(now);
        self.standing_in.clear();
        self.update_advertising(now);
        if had {
            self.push_sync(now, unix_now);
        }
        had
    }

    /// Sends the route synchronisation batches that are due.
    pub(super) fn push_sync(&mut self, now: Instant, unix_now: (i64, i32)) {
        for batch in self.sync.poll(now, unix_now) {
            if crate::route::sync_debug::enabled() {
                crate::route::sync_debug::request_sent(batch.peer, batch.id, &batch.request);
            }
            let transaction =
                self.call(batch.peer, CallKind::SyncRoute, batch.request.encode(), now);
            if let Some(call) = self.calls.get_mut(&transaction) {
                call.batch = batch.id;
            }
        }
    }

    fn backup_ranges(&self) -> Vec<IpNet> {
        self.settings
            .gateway_groups()
            .into_iter()
            .filter(|(_, role)| *role == GatewayRole::Backup)
            .map(|(group, _)| group.cidr)
            .collect()
    }

    /// Decides which host group ranges the standby gateway advertises
    /// (spec §15.7 rule 5): a range no other reachable member advertises,
    /// once this node has had a neighbour for [`STANDBY_SETTLE`], so that a
    /// standby that has just started learns of an online gateway first.
    /// It stops as soon as another member advertises the range again.
    pub(super) fn standby_round(&mut self, now: Instant) {
        if self.neighbours().is_empty() {
            self.neighbours_since = None;
        } else if self.neighbours_since.is_none() {
            self.neighbours_since = Some(now);
        }
        let backups = self.backup_ranges();
        if backups.is_empty() || self.withdrawn {
            self.standing_in.clear();
            return;
        }
        let settled = self
            .neighbours_since
            .is_some_and(|since| now.saturating_duration_since(since) >= STANDBY_SETTLE);
        let reachable = self.compute_routes(Metric::Hops);
        let own = self.id();
        let mut next = Vec::new();
        for cidr in backups {
            let advertised_elsewhere = self.sync.infos().any(|info| {
                info.peer_id != own
                    && reachable.contains_key(&info.peer_id)
                    && info
                        .proxy_cidrs
                        .iter()
                        .filter_map(|text| IpNet::parse(text))
                        .any(|subnet| subnet.trunc() == cidr)
            });
            let standing = self.standing_in.contains(&cidr);
            if !advertised_elsewhere && (settled || standing) {
                next.push(cidr);
            }
        }
        self.standing_in = next;
    }

    /// Puts what this node should advertise into its information; the
    /// version goes up when that changes (spec §12.3).
    pub(super) fn update_advertising(&mut self, now: Instant) {
        self.advertising = advertising(&self.settings, &self.standing_in, self.withdrawn);
        if !self.withdrawn {
            self.advertising
                .extend(self.migration_subnets.iter().copied());
        }
        self.announce(now);
    }

    /// Field 5 of this node's route information: what it advertises from
    /// its settings and, on a border node, the other regions' summary
    /// prefixes it carries; nothing once it withdrew to stop.
    pub(super) fn announced(&self) -> Vec<IpNet> {
        let mut out = self.announced_all();
        // Members take no more from one peer; what this node advertises
        // from its settings comes first.
        out.truncate(routes::MAX_SUBNETS_PER_PEER);
        out
    }

    /// What this node would advertise without the limit of one peer.
    fn announced_all(&self) -> Vec<IpNet> {
        if self.withdrawn {
            return Vec::new();
        }
        let mut out = self.advertising.clone();
        for net in self.routes.border() {
            if !out.contains(net) {
                out.push(*net);
            }
        }
        out
    }

    /// How many prefixes this node leaves out of its route information:
    /// border prefixes that did not fit, and whatever the limit of one
    /// peer cuts off the end.
    pub fn left_out_subnets(&self) -> usize {
        self.routes.border_left_out()
            + self
                .announced_all()
                .len()
                .saturating_sub(routes::MAX_SUBNETS_PER_PEER)
    }

    /// Puts [`announced`](Self::announced) into this node's information;
    /// the version goes up only when it changes (spec §12.3).
    fn announce(&mut self, now: Instant) {
        let next: Vec<String> = self.announced().iter().map(IpNet::to_string).collect();
        if self.sync.own().proxy_cidrs == next {
            return;
        }
        let mut info = self.sync.own().clone();
        info.proxy_cidrs = next;
        self.sync.set_own(info, now);
    }

    /// The other regions' summary prefixes this border node carries (spec
    /// §15.6 item 3; empty withdraws them): advertised to the members in
    /// this node's route information, packets to them come out as
    /// [`Action::ToBackbone`]. A full node only; on an access node nothing
    /// is carried. Returns how many prefixes did not fit
    /// ([`RouteTable::set_border`]).
    pub fn set_border(&mut self, prefixes: &[IpNet], now: Instant) -> usize {
        let prefixes: &[IpNet] = if self.settings.role == Role::Full {
            prefixes
        } else {
            &[]
        };
        self.routes.set_border(prefixes);
        if !self.migration_subnets.is_empty() {
            self.refit_migration_subnets(self.settings.carried_subnets());
            if self.migration_subnets.is_empty() {
                self.update_advertising(now);
                self.refresh_routes_now(now);
            }
        }
        self.announce(now);
        self.routes.border_left_out()
    }

    /// An IP packet the backbone delivered for this network
    /// ([`RouteTable::classify_from_backbone`]).
    pub fn send_from_backbone(&mut self, packet: &[u8], now: Instant) -> Result<(), Denied> {
        let peer = match self.routes.classify_from_backbone(packet) {
            Ok(peer) => peer,
            Err(denied) => {
                self.counters.refused_outgoing += 1;
                return Err(denied);
            }
        };
        if self.send_data(peer.0, packet, now) {
            Ok(())
        } else {
            Err(Denied::NoRoute)
        }
    }

    /// 记录本机其他接口最近一次成功读取的网段（规格 §15.4）。
    pub fn set_local_networks(&mut self, interfaces: &[IpNet]) {
        self.set_local_networks_with_claims(interfaces, &[]);
    }

    /// 记录成功读取的接口网段及同进程其他组网实例的路由声明。
    pub(crate) fn set_local_networks_with_claims(
        &mut self,
        interfaces: &[IpNet],
        claims: &[IpNet],
    ) {
        let addresses = |networks: &[IpNet]| -> BTreeSet<IpAddr> {
            networks.iter().map(IpNet::address).collect()
        };
        // A new address may mean a new NAT: measure it again (spec §20.1).
        if addresses(&self.local_networks) != addresses(interfaces) {
            self.nat.mark_dirty();
        }
        self.local_networks = interfaces.to_vec();
        self.local_networks_read = true;
        self.other_claims = claims.to_vec();
        self.apply_local_networks();
    }

    /// Routes that other mesh programs' virtual interfaces carry here, as
    /// the system actually selects them (spec §15.4): treated like the
    /// interface networks, and reported apart ([`Self::foreign_overlaps`]).
    pub fn set_foreign_routes(&mut self, routes: &[IpNet]) {
        self.foreign_routes = routes.iter().map(IpNet::trunc).collect();
        self.apply_local_networks();
    }

    /// 因与其他组网程序的路由重叠而保留在本机的子网。
    /// 与本机接口网段或同进程其他实例的声明重叠时，按本机冲突处理。
    pub fn foreign_overlaps(&self) -> Vec<IpNet> {
        let mut found: Vec<IpNet> = self
            .routes
            .local_conflicts()
            .into_iter()
            .map(|(_, subnet)| subnet)
            .filter(|subnet| {
                self.foreign_routes
                    .iter()
                    .any(|route| route.overlaps(subnet))
                    && !self
                        .local_networks
                        .iter()
                        .chain(&self.other_claims)
                        .any(|network| network.overlaps(subnet))
            })
            .collect();
        found.sort_by_key(ToString::to_string);
        found.dedup();
        found
    }

    fn apply_local_networks(&mut self) {
        let networks: Vec<IpNet> = self
            .local_networks
            .iter()
            .chain(&self.other_claims)
            .chain(&self.foreign_routes)
            .copied()
            .collect();
        self.routes
            .set_local_networks(&networks, &self.route_overrides);
        self.choose_system_routes();
    }

    /// Subnets the user routes through the mesh although they overlap a
    /// network of this machine (`mesh_set_subnet_route` with
    /// `route = mesh`, spec §15.4): an accepted subnet equal to one of them
    /// is routed and installed again. Replaces the earlier list; a local
    /// override, never sent to other members.
    pub fn set_route_overrides(&mut self, overrides: &[IpNet]) {
        self.route_overrides.clear();
        for subnet in overrides.iter().map(IpNet::trunc) {
            if !self.route_overrides.contains(&subnet) {
                self.route_overrides.push(subnet);
            }
        }
        self.apply_local_networks();
    }

    /// Subnets to route into the virtual interface: accepted and routed,
    /// limited to `routing.system_routes` when it is set, at most
    /// [`MAX_SYSTEM_ROUTES`] in address order. When more are routable,
    /// members share the room fairly, nearer members first (see
    /// [`fair_share`]), so that no member can push out the routes of the
    /// others by advertising many subnets.
    pub fn system_routes(&self) -> Vec<IpNet> {
        self.system_routes.clone()
    }

    /// Routable subnets left out of [`Node::system_routes`] for want of
    /// room; more than zero raises `system_routes_truncated`.
    pub fn system_routes_truncated(&self) -> usize {
        self.system_routes_truncated
    }

    pub(super) fn choose_system_routes(&mut self) {
        let hops = self.compute_routes(Metric::Hops);
        let mut by_peer: Vec<(PeerId, Vec<IpNet>)> =
            self.routes.system_routes_by_peer().into_iter().collect();
        by_peer.sort_by_key(|(peer, _)| {
            (
                hops.get(&peer.0).map_or(u32::MAX, |route| route.hops),
                peer.0,
            )
        });
        let allowed = self.settings.system_routes.as_deref();
        let lists = by_peer
            .into_iter()
            .map(|(_, subnets)| match allowed {
                None => subnets,
                Some(allowed) => subnets
                    .into_iter()
                    .filter(|subnet| allowed.iter().any(|allowed| allowed.covers(subnet)))
                    .collect(),
            })
            .collect::<Vec<_>>();
        let (chosen, truncated) = fair_share(&lists, MAX_SYSTEM_ROUTES);
        self.system_routes = chosen;
        self.system_routes_truncated = truncated;
    }
}
