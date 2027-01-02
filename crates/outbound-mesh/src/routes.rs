//! The route table: which peer carries which intranet address.
//!
//! A peer contributes its virtual addresses and the subnets it advertises.
//! Every entry passes the intranet scope of [`crate::scope`], so nothing a
//! peer says can route public traffic into the mesh. Outgoing traffic is
//! checked with [`RouteTable::lookup`] or [`RouteTable::check_outgoing`]
//! before it is handed to any session; packets a peer delivers are checked
//! with [`RouteTable::check_incoming`], which drops spoofed sources and
//! anything not addressed to this node's stack (the node is never an exit;
//! relaying for other peers happens on mesh frames in the session layer).
//! The one exception is a border node (spec §15.6, §17.3): it advertises
//! the other regions' summary prefixes ([`RouteTable::set_border`]), takes
//! packets addressed to them for the backbone, and sends packets from them
//! that the backbone delivered ([`RouteTable::classify_from_backbone`]).
//!
//! A [`PeerId`] here is the peer that owns an address, not the next hop: when
//! a packet travels through relay peers, the session layer resolves the path
//! to the owner and reports the originating peer of what it delivers. Path
//! choice (lowest latency or fewest hops, or a path the user fixed) belongs
//! to that layer; a custom path for a subnet first finds the owner here by
//! longest prefix and then uses that owner's path policy.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

use crate::config::MeshSettings;
use crate::net::IpNet;
use crate::packet::{self, Malformed};
use crate::scope::{is_intranet_address, is_intranet_network};

mod bidirectional;
pub(crate) use bidirectional::SubnetRefusal;

/// Most subnets one peer may advertise; the rest are refused.
pub const MAX_SUBNETS_PER_PEER: usize = 256;
/// Most virtual addresses one peer may claim.
pub const MAX_ADDRESSES_PER_PEER: usize = 4;

/// A peer as the session layer identifies it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId(pub u32);

/// A whole advertised prefix currently selected by the ordinary lookup.
/// This is a route-table fact, not an authorization or next-hop proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WholeSubnetSelection {
    pub prefix: IpNet,
    pub advertiser: PeerId,
    pub hops: u32,
}

/// Where an outgoing packet goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outgoing {
    Peer(PeerId),
    /// A copy to every direct neighbour (spec §15.3).
    Neighbours,
}

/// Why traffic or a route was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denied {
    /// The address or network is outside the intranet ranges.
    NotIntranet,
    /// One of this node's own addresses.
    Local,
    /// Intranet, but no peer carries it.
    NoRoute,
    /// Outside the `subnets.accept` the user configured.
    NotAllowed,
    /// A virtual address outside the virtual subnets, or a subnet that
    /// overlaps them.
    VirtualSubnet,
    /// Another peer already holds this virtual address.
    Conflict,
    /// The peer advertised more than its share.
    TooMany,
    /// A delivered packet whose source the peer does not own.
    Spoofed,
    /// A delivered packet not addressed to this node.
    NotForUs,
    /// A packet whose source is not this node.
    ForeignSource,
    /// A subnet that overlaps one of this node's own networks: the subnets
    /// it advertises or the networks of its interfaces (spec §15.4). Such a
    /// subnet is kept and shown as a conflict, but neither routed nor
    /// installed as a system route, which would take traffic away from the
    /// local network; see [`RouteTable::local_conflicts`].
    LocalNetwork,
    Malformed(Malformed),
}

impl fmt::Display for Denied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Denied::NotIntranet => "destination is outside the mesh's intranet ranges",
            Denied::Local => "destination is this mesh node",
            Denied::NoRoute => "no mesh peer carries this destination",
            Denied::NotAllowed => "destination is outside the configured subnets.accept",
            Denied::VirtualSubnet => "address conflicts with the virtual subnet",
            Denied::Conflict => "virtual address is held by another peer",
            Denied::TooMany => "peer advertised too many routes",
            Denied::Spoofed => "packet source does not belong to the delivering peer",
            Denied::NotForUs => "packet is not addressed to this mesh node",
            Denied::ForeignSource => "packet source is not this mesh node",
            Denied::LocalNetwork => "subnet overlaps a network of this node",
            Denied::Malformed(_) => "malformed IP packet",
        })
    }
}

impl std::error::Error for Denied {}

/// What [`RouteTable::set_peer`] kept and what it refused.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PeerUpdate {
    pub addresses: Vec<IpAddr>,
    pub subnets: Vec<IpNet>,
    pub refused_addresses: Vec<(IpAddr, Denied)>,
    pub refused_subnets: Vec<(IpNet, Denied)>,
    /// Kept in `subnets` but not routed: they overlap a network of this
    /// node ([`Denied::LocalNetwork`]).
    pub local_conflicts: Vec<IpNet>,
}

#[derive(Default)]
struct PeerRoutes {
    addresses: Vec<IpAddr>,
    subnets: Vec<IpNet>,
    /// Subnets of the peer's last advertisement that were refused.
    refused_subnets: u64,
    /// This node's own virtual addresses the peer also claims (R29).
    claims_local: Vec<IpAddr>,
}

/// What one peer contributes to the table, for the status.
#[derive(Clone, Copy, Debug)]
pub struct PeerView<'a> {
    /// Its virtual addresses, as accepted.
    pub addresses: &'a [IpAddr],
    /// The subnets it advertises, as accepted (routed or not).
    pub subnets: &'a [IpNet],
}

pub struct RouteTable {
    local: Vec<IpAddr>,
    virtual_subnets: Vec<IpNet>,
    allowed: Vec<IpNet>,
    /// Subnets this node advertises; never accepted from a peer.
    advertised: Vec<IpNet>,
    /// 本机接口网段与其他组网实例和程序的冲突检查前缀。
    interfaces: Vec<IpNet>,
    /// Advertised subnets the user chose to reach through the mesh even
    /// though they overlap an interface network.
    mesh_overrides: Vec<IpNet>,
    /// Other regions' summary prefixes this border node carries to the
    /// backbone; advertised like `advertised` and never accepted from a peer.
    border: Vec<IpNet>,
    /// What [`set_border`](Self::set_border) was last given, usable
    /// prefixes only; `border` is fitted from it again whenever this node's
    /// own subnets or the host groups change.
    border_offered: Vec<IpNet>,
    /// How many of `border_offered` the last fit left out for lack of room.
    border_left_out: usize,
    /// The network's host group ranges (spec §15.7): a peer's subnet that
    /// overlaps one without being equal to it is a conflict (spec §15.4),
    /// so that nobody singles out a member of a group (requirement R25).
    host_groups: Vec<IpNet>,
    peers: BTreeMap<PeerId, PeerRoutes>,
    #[cfg(test)]
    documentation_routes: bool,
}

impl RouteTable {
    pub fn new(settings: &MeshSettings) -> Self {
        Self {
            local: settings.local_addresses(),
            virtual_subnets: settings.virtual_subnets(),
            allowed: settings.accept_subnets.clone(),
            advertised: settings.carried_subnets(),
            interfaces: Vec::new(),
            mesh_overrides: Vec::new(),
            border: Vec::new(),
            border_offered: Vec::new(),
            border_left_out: 0,
            host_groups: settings
                .host_groups
                .iter()
                .map(|group| group.cidr)
                .collect(),
            peers: BTreeMap::new(),
            #[cfg(test)]
            documentation_routes: false,
        }
    }

    /// Follows a change of the node's own addresses (spec §15.10.3 item 5).
    pub fn set_own_addresses(&mut self, settings: &MeshSettings) {
        self.local = settings.local_addresses();
        self.virtual_subnets = settings.virtual_subnets();
    }

    /// Lets this test table admit and look up routes using documentation addresses.
    #[cfg(test)]
    pub(crate) fn allow_documentation_routes(&mut self) {
        self.documentation_routes = true;
    }

    #[cfg(test)]
    fn documentation_route_allowed(&self, net: &IpNet) -> bool {
        const RANGES: [&str; 4] = [
            "192.0.2.0/24",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "2001:db8::/32",
        ];
        self.documentation_routes
            && RANGES
                .iter()
                .any(|range| IpNet::parse(range).unwrap().covers(net))
    }

    /// Replaces the host group ranges. Peers' subnets that now split one
    /// stop being routed at once (routing is decided on each lookup); the
    /// border prefixes are fitted again.
    pub fn set_host_groups(&mut self, ranges: Vec<IpNet>) {
        self.host_groups = ranges;
        self.fit_border();
    }

    /// Replaces the subnets this node carries ([`MeshSettings::carried_subnets`]):
    /// they are never taken from a peer, and packets from them are accepted.
    /// Peers' subnets that now overlap them stop being routed at the next
    /// update of the peer.
    pub fn set_advertised(&mut self, advertised: Vec<IpNet>) {
        self.advertised = advertised;
        self.fit_border();
    }

    /// Sets the other regions' summary prefixes this border node carries
    /// (empty: none, the backbone is down or this is no border node). Only
    /// intranet prefixes outside this network's virtual subnets are kept,
    /// none inside one of this network's host group ranges (the group's
    /// gateways advertise those, spec §15.7 rule 1), and no more than the
    /// members accept from one peer together with the subnets this node
    /// carries itself ([`MAX_SUBNETS_PER_PEER`]). Returns how many usable
    /// prefixes were left out by that limit.
    pub fn set_border(&mut self, prefixes: &[IpNet]) -> usize {
        let mut offered: Vec<IpNet> = prefixes
            .iter()
            .map(IpNet::trunc)
            .filter(|net| {
                is_intranet_network(net)
                    && !self.virtual_subnets.iter().any(|own| own.overlaps(net))
            })
            .collect();
        offered.sort();
        offered.dedup();
        self.border_offered = offered;
        self.fit_border()
    }

    /// Fits `border` from `border_offered` to the host groups and the room
    /// this node's own subnets leave; returns how many were left out by the
    /// room.
    fn fit_border(&mut self) -> usize {
        let mut border: Vec<IpNet> = self
            .border_offered
            .iter()
            .filter(|net| !self.host_groups.iter().any(|range| range.covers(net)))
            .copied()
            .collect();
        let room = MAX_SUBNETS_PER_PEER.saturating_sub(self.advertised.len());
        let left_out = border.len().saturating_sub(room);
        border.truncate(room);
        self.border = border;
        self.border_left_out = left_out;
        left_out
    }

    /// How many border prefixes the last fit left out for lack of room.
    pub fn border_left_out(&self) -> usize {
        self.border_left_out
    }

    /// The prefixes [`set_border`](Self::set_border) kept.
    pub fn border(&self) -> &[IpNet] {
        &self.border
    }

    fn in_border(&self, address: IpAddr) -> bool {
        let address = unmap(address);
        self.border.iter().any(|net| net.contains(address))
    }

    /// Whether a packet [`check_incoming`](Self::check_incoming) accepted
    /// goes to the backbone rather than to this node's interface.
    pub fn for_backbone(&self, packet: &[u8]) -> bool {
        packet::addresses(packet).is_ok_and(|addresses| {
            !self.is_ours(unmap(addresses.destination)) && self.in_border(addresses.destination)
        })
    }

    /// Sets the networks of this node's interfaces and the subnets the user
    /// routes through the mesh anyway (`mesh_set_subnet_route`). Accepted
    /// subnets that now overlap stop being routed at once and start again
    /// when the overlap is gone; the conflicts are returned for the status.
    pub fn set_local_networks(
        &mut self,
        interfaces: &[IpNet],
        mesh_overrides: &[IpNet],
    ) -> Vec<(PeerId, IpNet)> {
        self.interfaces = interfaces.iter().map(IpNet::trunc).collect();
        self.mesh_overrides = mesh_overrides.iter().map(IpNet::trunc).collect();
        self.local_conflicts()
    }

    /// Accepted subnets that overlap a network of this node (spec §15.4):
    /// shown as conflicts, not routed, not installed as system routes.
    pub fn local_conflicts(&self) -> Vec<(PeerId, IpNet)> {
        self.peers
            .iter()
            .flat_map(|(peer, routes)| routes.subnets.iter().map(move |subnet| (*peer, *subnet)))
            .filter(|(_, subnet)| !self.routable(subnet))
            .collect()
    }

    /// The subnets to install as system routes: every accepted subnet that
    /// is routed, once each. The driver further limits them to
    /// `routing.system_routes`.
    pub fn system_routes(&self) -> Vec<IpNet> {
        let mut routes: Vec<IpNet> = self
            .peers
            .values()
            .flat_map(|routes| routes.subnets.iter().copied())
            .filter(|subnet| self.routable(subnet))
            .collect();
        routes.sort_by_key(order);
        routes.dedup();
        routes
    }

    /// The routed subnets of each member, each list in address order
    /// without repeats, for choosing system routes member by member.
    pub fn system_routes_by_peer(&self) -> BTreeMap<PeerId, Vec<IpNet>> {
        self.peers
            .iter()
            .map(|(peer, routes)| {
                let mut subnets: Vec<IpNet> = routes
                    .subnets
                    .iter()
                    .copied()
                    .filter(|subnet| self.routable(subnet))
                    .collect();
                subnets.sort_by_key(order);
                subnets.dedup();
                (*peer, subnets)
            })
            .filter(|(_, subnets)| !subnets.is_empty())
            .collect()
    }

    fn routable(&self, subnet: &IpNet) -> bool {
        !self.overlaps_local(subnet) && !self.splits_a_host_group(subnet)
    }

    /// A subnet inside a host group range and longer than it (spec §15.4,
    /// §15.7 rule 7): only the group's gateways advertise the range, and
    /// they advertise it whole, so a longer prefix would take a member's
    /// traffic, or vouch for its source address, away from the gateway.
    fn splits_a_host_group(&self, subnet: &IpNet) -> bool {
        self.host_groups
            .iter()
            .any(|range| range.covers(subnet) && range != subnet)
    }

    fn overlaps_local(&self, subnet: &IpNet) -> bool {
        if self
            .advertised
            .iter()
            .chain(&self.border)
            .any(|own| own.overlaps(subnet))
        {
            return true;
        }
        self.interfaces.iter().any(|own| own.overlaps(subnet))
            && !self.mesh_overrides.contains(subnet)
    }

    /// Replaces everything `peer` advertises. Entries that fail a check are
    /// refused one by one; the rest take effect.
    pub fn set_peer(
        &mut self,
        peer: PeerId,
        addresses: &[IpAddr],
        subnets: &[IpNet],
    ) -> PeerUpdate {
        self.peers.remove(&peer);
        let mut update = PeerUpdate::default();
        let mut routes = PeerRoutes::default();

        for &address in addresses {
            let verdict = if routes.addresses.len() >= MAX_ADDRESSES_PER_PEER {
                Err(Denied::TooMany)
            } else {
                self.admit_address(address)
            };
            match verdict {
                Ok(()) if routes.addresses.contains(&address) => {}
                Ok(()) => {
                    routes.addresses.push(address);
                    update.addresses.push(address);
                }
                Err(denied) => {
                    if denied == Denied::Local {
                        routes.claims_local.push(address);
                    }
                    update.refused_addresses.push((address, denied));
                }
            }
        }

        for subnet in subnets {
            let subnet = subnet.trunc();
            let verdict = if routes.subnets.len() >= MAX_SUBNETS_PER_PEER {
                Err(Denied::TooMany)
            } else {
                self.admit_subnet(&subnet)
            };
            match verdict {
                Ok(()) if routes.subnets.contains(&subnet) => {}
                Ok(()) => {
                    if !self.routable(&subnet) {
                        update.local_conflicts.push(subnet);
                    }
                    routes.subnets.push(subnet);
                    update.subnets.push(subnet);
                }
                Err(denied) => {
                    routes.refused_subnets += 1;
                    update.refused_subnets.push((subnet, denied));
                }
            }
        }

        self.peers.insert(peer, routes);
        update
    }

    /// Peers with routes in the table.
    pub fn peers(&self) -> impl Iterator<Item = PeerId> + '_ {
        self.peers.keys().copied()
    }

    /// Forgets a peer and everything it advertised.
    pub fn remove_peer(&mut self, peer: PeerId) {
        self.peers.remove(&peer);
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// What `peer` contributes, if it is in the table.
    pub fn peer(&self, peer: PeerId) -> Option<PeerView<'_>> {
        self.peers.get(&peer).map(|routes| PeerView {
            addresses: &routes.addresses,
            subnets: &routes.subnets,
        })
    }

    /// Subnets refused from the peers' current advertisements: outside
    /// the intranet ranges, the accepted subnets or the virtual subnets,
    /// or past a peer's share (R16, R17).
    pub fn refused_subnet_count(&self) -> u64 {
        self.peers
            .values()
            .map(|routes| routes.refused_subnets)
            .sum()
    }

    /// Peers that claim one of this node's own virtual addresses (R29).
    pub fn address_conflicts(&self) -> Vec<(PeerId, IpAddr)> {
        self.peers
            .iter()
            .flat_map(|(peer, routes)| {
                routes
                    .claims_local
                    .iter()
                    .map(move |address| (*peer, *address))
            })
            .collect()
    }

    /// The checks of a member's address that need no virtual subnet.
    pub(crate) fn admit_scope(&self, address: IpAddr) -> Result<(), Denied> {
        let in_scope = is_intranet_address(address);
        #[cfg(test)]
        let in_scope = in_scope || self.documentation_route_allowed(&IpNet::host(address));
        if !in_scope {
            return Err(Denied::NotIntranet);
        }
        if self.local.contains(&address) {
            return Err(Denied::Local);
        }
        Ok(())
    }

    fn admit_address(&self, address: IpAddr) -> Result<(), Denied> {
        self.admit_scope(address)?;
        let subnet = self
            .virtual_subnets
            .iter()
            .find(|subnet| subnet.contains(address))
            .ok_or(Denied::VirtualSubnet)?;
        // The network and broadcast addresses are nobody's (spec §15.3).
        if !subnet.is_host(address) {
            return Err(Denied::VirtualSubnet);
        }
        if self
            .peers
            .values()
            .any(|peer| peer.addresses.contains(&address))
        {
            return Err(Denied::Conflict);
        }
        Ok(())
    }

    fn admit_subnet(&self, subnet: &IpNet) -> Result<(), Denied> {
        let in_scope = is_intranet_network(subnet);
        #[cfg(test)]
        let in_scope = in_scope || self.documentation_route_allowed(subnet);
        if !in_scope {
            return Err(Denied::NotIntranet);
        }
        if self.virtual_subnets.iter().any(|own| own.overlaps(subnet)) {
            return Err(Denied::VirtualSubnet);
        }
        if !accepts(&self.allowed, subnet) {
            return Err(Denied::NotAllowed);
        }
        // Overlap with this node's own networks is kept, as a conflict
        // (spec §15.4); the same subnet as this node advertises is how
        // several advertisers are detected (spec §15.4, R16).
        Ok(())
    }

    /// The peer that owns `destination` (spec §15.2): the holder of a virtual
    /// address, else the longest advertised subnet; among peers advertising
    /// that subnet, the fewest hops away and then the smallest ID. `hops`
    /// gives a peer's distance, `None` when it is unreachable (it is then
    /// skipped).
    pub fn lookup_by(
        &self,
        destination: IpAddr,
        hops: impl Fn(PeerId) -> Option<u32>,
    ) -> Result<PeerId, Denied> {
        self.lookup_route_by(destination, hops)
            .map(|(peer, _)| peer)
    }

    pub(crate) fn lookup_route_by(
        &self,
        destination: IpAddr,
        hops: impl Fn(PeerId) -> Option<u32>,
    ) -> Result<(PeerId, Option<IpNet>), Denied> {
        let destination = unmap(destination);
        let in_scope = is_intranet_address(destination);
        #[cfg(test)]
        let in_scope = in_scope || self.documentation_route_allowed(&IpNet::host(destination));
        if !in_scope {
            return Err(Denied::NotIntranet);
        }
        if self.local.contains(&destination) {
            return Err(Denied::Local);
        }
        if self
            .virtual_subnets
            .iter()
            .any(|subnet| subnet.contains(destination))
        {
            return self
                .peers
                .iter()
                .find(|(_, routes)| routes.addresses.contains(&destination))
                .map(|(peer, _)| (*peer, None))
                .ok_or(Denied::NoRoute);
        }
        if !self.allowed.is_empty() && !self.allowed.iter().any(|net| net.contains(destination)) {
            return Err(Denied::NotAllowed);
        }
        self.lookup_subnet_by(destination, hops)
            .map(|(peer, subnet)| (peer, Some(subnet)))
    }

    /// [`lookup_by`](Self::lookup_by) with every peer at the same distance.
    pub fn lookup(&self, destination: IpAddr) -> Result<PeerId, Denied> {
        self.lookup_by(destination, |_| Some(0))
    }

    /// Observe a single, unshadowed advertised prefix under the same
    /// admissibility and reachable-advertiser ordering as `lookup_by`.
    /// Refuse all narrower advertised rows conservatively, even when their
    /// advertiser is currently unreachable. The caller must separately
    /// verify its grant, authenticated source, host route and actual path.
    pub fn whole_subnet_selection(
        &self,
        prefix: IpNet,
        hops: impl Fn(PeerId) -> Option<u32>,
    ) -> Option<WholeSubnetSelection> {
        if prefix.address() != prefix.network()
            || !is_intranet_network(&prefix)
            || !self.routable(&prefix)
            || self.virtual_subnets.iter().any(|own| own.overlaps(&prefix))
            || (!self.allowed.is_empty()
                && !self.allowed.iter().any(|allowed| allowed.covers(&prefix)))
            || self.peers.values().any(|peer| {
                peer.subnets.iter().any(|other| {
                    other.prefix() > prefix.prefix() && prefix.covers(other) && self.routable(other)
                })
            })
        {
            return None;
        }
        let distances: BTreeMap<_, _> = self
            .peers
            .keys()
            .filter_map(|peer| hops(*peer).map(|distance| (*peer, distance)))
            .collect();
        let advertiser = self
            .lookup_by(prefix.network(), |peer| distances.get(&peer).copied())
            .ok()?;
        if !self.peers.get(&advertiser)?.subnets.contains(&prefix) {
            return None;
        }
        Some(WholeSubnetSelection {
            prefix,
            advertiser,
            hops: *distances.get(&advertiser)?,
        })
    }

    /// Destinations every direct neighbour gets a copy of (spec §15.3):
    /// multicast, the limited broadcast and the broadcast address of the
    /// IPv4 virtual subnet (/30 and wider).
    pub fn is_flood(&self, address: IpAddr) -> bool {
        match unmap(address) {
            IpAddr::V4(v4) => {
                v4.is_multicast()
                    || v4.is_broadcast()
                    || self
                        .virtual_subnets
                        .iter()
                        .any(|subnet| bidirectional::is_directed_broadcast(subnet, v4.into()))
            }
            IpAddr::V6(v6) => v6.is_multicast(),
        }
    }

    /// Where a packet this node is about to send goes: one peer
    /// ([`check_outgoing`](Self::check_outgoing)), or every direct
    /// neighbour for a broadcast or multicast destination. A broadcast or
    /// multicast must come from one of this node's virtual addresses (spec
    /// §15.3); a unicast may also come from a subnet this node advertises.
    /// With every peer at the same distance; the data path uses
    /// [`classify_outgoing_by`](Self::classify_outgoing_by).
    pub fn classify_outgoing(&self, packet: &[u8]) -> Result<Outgoing, Denied> {
        self.classify_outgoing_by(packet, |_| Some(0))
    }

    /// [`classify_outgoing`](Self::classify_outgoing) choosing among the
    /// advertisers of a subnet by `hops`, as
    /// [`lookup_by`](Self::lookup_by) does (spec §15.2, requirement R7).
    pub fn classify_outgoing_by(
        &self,
        packet: &[u8],
        hops: impl Fn(PeerId) -> Option<u32>,
    ) -> Result<Outgoing, Denied> {
        let addresses = packet::addresses(packet).map_err(Denied::Malformed)?;
        if self.is_flood(addresses.destination) {
            if !self.local.contains(&addresses.source) {
                return Err(Denied::ForeignSource);
            }
            return Ok(Outgoing::Neighbours);
        }
        self.check_outgoing_by(packet, hops).map(Outgoing::Peer)
    }

    /// Checks a unicast packet this node is about to send: it must come from
    /// one of this node's virtual addresses or a subnet it advertises, and go
    /// to a routed intranet address. Every peer counts as the same distance.
    pub fn check_outgoing(&self, packet: &[u8]) -> Result<PeerId, Denied> {
        self.check_outgoing_by(packet, |_| Some(0))
    }

    /// [`check_outgoing`](Self::check_outgoing) choosing among the
    /// advertisers of a subnet by `hops` ([`lookup_by`](Self::lookup_by)).
    pub fn check_outgoing_by(
        &self,
        packet: &[u8],
        hops: impl Fn(PeerId) -> Option<u32>,
    ) -> Result<PeerId, Denied> {
        let addresses = packet::addresses(packet).map_err(Denied::Malformed)?;
        if !self.is_ours(unmap(addresses.source)) {
            return Err(Denied::ForeignSource);
        }
        self.lookup_by(addresses.destination, hops)
    }

    /// Where a packet the backbone delivered goes (spec §17.3.6): its source
    /// lies in another region's summary prefix this node carries, and its
    /// destination is a routed address of this network, never a flood and
    /// never back into the border prefixes.
    pub fn classify_from_backbone(&self, packet: &[u8]) -> Result<PeerId, Denied> {
        let addresses = packet::addresses(packet).map_err(Denied::Malformed)?;
        if !self.in_border(addresses.source) {
            return Err(Denied::ForeignSource);
        }
        if self.in_border(addresses.destination) || self.is_flood(addresses.destination) {
            return Err(Denied::NoRoute);
        }
        self.lookup(addresses.destination)
    }

    /// Whether `address` is this node's: one of its virtual addresses, or
    /// inside a subnet it advertises (a full node proxying its LAN: the
    /// interface forwards those packets on, and replies from the LAN leave
    /// with their own source address).
    fn is_ours(&self, address: IpAddr) -> bool {
        self.local.contains(&address)
            || self
                .advertised
                .iter()
                .any(|subnet| subnet.contains(address))
    }

    /// Checks a packet `peer` delivered: it must be addressed to this node or
    /// a subnet it advertises (or be a broadcast or multicast,
    /// [`is_flood`](Self::is_flood)),
    /// and its source must belong to `peer` by the same rule outgoing
    /// traffic is routed with (a reverse-path check). The source is one of
    /// the peer's virtual addresses, or lies in the longest advertised subnet
    /// that contains it and the peer is one of that subnet's advertisers. A
    /// peer advertising a wider subnet cannot use the source addresses of a
    /// narrower subnet another peer advertises.
    pub fn check_incoming(&self, peer: PeerId, packet: &[u8]) -> Result<(), Denied> {
        let addresses = packet::addresses(packet).map_err(Denied::Malformed)?;
        if !self.is_ours(unmap(addresses.destination))
            && !self.is_flood(addresses.destination)
            && !self.in_border(addresses.destination)
        {
            return Err(Denied::NotForUs);
        }
        if self.owns_source(peer, addresses.source) {
            Ok(())
        } else {
            Err(Denied::Spoofed)
        }
    }

    /// Whether `source` belongs to `peer`: one of its virtual addresses, or
    /// in the longest routable advertised subnet containing it, which `peer`
    /// advertises.
    pub(crate) fn owns_source(&self, peer: PeerId, source: IpAddr) -> bool {
        let Some(routes) = self.peers.get(&peer) else {
            return false;
        };
        let source = unmap(source);
        if routes.addresses.contains(&source) {
            return true;
        }
        if self
            .virtual_subnets
            .iter()
            .any(|subnet| subnet.contains(source))
        {
            return false;
        }
        let longest = self
            .peers
            .values()
            .flat_map(|routes| routes.subnets.iter())
            .filter(|subnet| subnet.contains(source) && self.routable(subnet))
            .map(IpNet::prefix)
            .max();
        longest.is_some_and(|longest| {
            routes.subnets.iter().any(|subnet| {
                subnet.prefix() == longest && subnet.contains(source) && self.routable(subnet)
            })
        })
    }
}

/// Whether `subnets.accept` lets a peer's `subnet` be routed: an empty list
/// sets no limit.
pub fn accepts(allowed: &[IpNet], subnet: &IpNet) -> bool {
    allowed.is_empty() || allowed.iter().any(|allowed| allowed.covers(subnet))
}

/// Whether `routing.system_routes` lets the routed `subnet` into the system
/// routing table: an absent list sets no limit, an empty one installs none.
pub fn installs(system_routes: Option<&[IpNet]>, subnet: &IpNet) -> bool {
    system_routes.is_none_or(|listed| listed.iter().any(|listed| listed.covers(subnet)))
}

fn unmap(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Subnets in address order, then by prefix length: a stable order that
/// does not depend on how the text was written.
fn order(subnet: &IpNet) -> (IpAddr, u8) {
    (subnet.network(), subnet.prefix())
}

#[cfg(test)]
mod tests;
