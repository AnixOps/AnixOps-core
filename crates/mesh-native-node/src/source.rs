//! Source classification for handshake admission (§§0.4, 3.5.2 and 3.7).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::ops::RangeInclusive;

use mesh_native_core::admission::{Known, Source, SourceClassifier};
use mesh_native_graph::{Endpoint, Snapshot};

/// Verified addresses retained for one member. A graph lists at most eight
/// endpoints per member, so this keeps all their IPs beside recent roaming.
pub const VERIFIED_PER_MEMBER: usize = 16;

/// Members with retained verified addresses, the member limit of a graph.
const MAX_VERIFIED_MEMBERS: usize = 4096;

/// A transport address without IPv6 flow and scope, IPv4-mapped form folded.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
struct Address {
    ip: IpAddr,
    port: u16,
}

impl From<SocketAddr> for Address {
    fn from(address: SocketAddr) -> Self {
        Self {
            ip: address.ip().to_canonical(),
            port: address.port(),
        }
    }
}

/// The K-class evidence of one network: enabled members and their registered
/// endpoints from the graph, endpoints of held sessions, and addresses each
/// member has proved. Link peers of forwarded frames are checked against the
/// enabled members. Everything is in memory and bounded.
pub struct SourceIndex {
    max_sessions: usize,
    /// Enabled members and the IPs of their registered endpoints.
    members: BTreeMap<u32, BTreeSet<IpAddr>>,
    /// The same registrations by IP.
    registrants: BTreeMap<IpAddr, BTreeSet<u32>>,
    /// Held sessions by local receiver index.
    sessions: BTreeMap<NonZeroU32, (u32, Address)>,
    /// The same sessions as `(port, member, index)` by address.
    session_addresses: BTreeMap<IpAddr, BTreeSet<(u16, u32, NonZeroU32)>>,
    /// IPs a member answered from or held a session on, oldest first. Ports are
    /// left out: behind a NAT, or over TCP and QUIC, the port a member is seen
    /// on need not be the one it registers.
    verified: BTreeMap<u32, Vec<IpAddr>>,
    /// How many members hold each IP in `verified`.
    verified_ips: BTreeMap<IpAddr, usize>,
}

impl SourceIndex {
    /// `max_sessions` bounds held session slots: the platform's peer session
    /// limit times six, for one `current`, one `previous` and up to four
    /// `standby` slots per peer (§3.10).
    pub fn new(max_sessions: usize) -> Self {
        Self {
            max_sessions,
            members: BTreeMap::new(),
            registrants: BTreeMap::new(),
            sessions: BTreeMap::new(),
            session_addresses: BTreeMap::new(),
            verified: BTreeMap::new(),
            verified_ips: BTreeMap::new(),
        }
    }

    /// Takes members and endpoints from the loaded pages of an adopted graph.
    /// Call it after every adoption and after every batch of page loads.
    pub fn update_graph(&mut self, snapshot: &Snapshot) {
        self.set_members(snapshot.active_members().map(|record| {
            let endpoints = record.endpoints.iter().filter_map(socket_address);
            (record.node_id, endpoints)
        }));
    }

    /// Replaces the enabled members and their registered endpoints. A member
    /// left out loses its K-class standing even while sessions are still held.
    /// [`Self::update_graph`] is the usual source.
    pub fn set_members<E>(&mut self, members: impl IntoIterator<Item = (u32, E)>)
    where
        E: IntoIterator<Item = SocketAddr>,
    {
        self.members.clear();
        self.registrants.clear();
        for (node_id, endpoints) in members {
            let registered = self.members.entry(node_id).or_default();
            for ip in endpoints.into_iter().map(|at| at.ip().to_canonical()) {
                registered.insert(ip);
                self.registrants.entry(ip).or_default().insert(node_id);
            }
        }
    }

    /// Records or moves the endpoint of a `current`, `previous` or `standby`
    /// session. Do not report a session still awaiting confirmation, and report
    /// a new endpoint only after it passed address validation (§4.4). A session
    /// carried in forwarded frames has no address and is not reported. Returns
    /// false, changing nothing, when a new session exceeds the bound.
    pub fn set_session(&mut self, index: NonZeroU32, peer: u32, endpoint: SocketAddr) -> bool {
        if !self.sessions.contains_key(&index) && self.sessions.len() >= self.max_sessions {
            return false;
        }
        self.remove_session(index);
        let address = Address::from(endpoint);
        self.sessions.insert(index, (peer, address));
        let at_ip = self.session_addresses.entry(address.ip).or_default();
        at_ip.insert((address.port, peer, index));
        // An address that was a session endpoint stays verified (§3.7).
        self.record_verified(peer, address.ip);
        true
    }

    /// Drops a session slot. What it verified about its address is retained.
    pub fn remove_session(&mut self, index: NonZeroU32) {
        let Some((peer, address)) = self.sessions.remove(&index) else {
            return;
        };
        if let Some(at_ip) = self.session_addresses.get_mut(&address.ip) {
            at_ip.remove(&(address.port, peer, index));
            if at_ip.is_empty() {
                self.session_addresses.remove(&address.ip);
            }
        }
    }

    /// Records that an `AddrPong` inside a session with `peer` arrived from `ip`
    /// and matched an `AddrPing` sent there (§§4.4, 8.1A). Beyond the per-member
    /// bound the oldest IP without a registered endpoint goes first. Returns
    /// false if no room can be made for a further member.
    pub fn record_verified(&mut self, peer: u32, ip: IpAddr) -> bool {
        if !self.verified.contains_key(&peer) && self.verified.len() >= MAX_VERIFIED_MEMBERS {
            let mut held = self.verified.keys().copied();
            let Some(gone) = held.find(|id| !self.members.contains_key(id)) else {
                return false;
            };
            for ip in self.verified.remove(&gone).into_iter().flatten() {
                release(&mut self.verified_ips, ip);
            }
        }
        let ip = ip.to_canonical();
        let registered = self.members.get(&peer);
        let list = self.verified.entry(peer).or_default();
        if let Some(at) = list.iter().position(|held| *held == ip) {
            list.remove(at);
        } else {
            if list.len() >= VERIFIED_PER_MEMBER {
                let spare = list
                    .iter()
                    .position(|held| !registered.is_some_and(|set| set.contains(held)));
                release(&mut self.verified_ips, list.remove(spare.unwrap_or(0)));
            }
            *self.verified_ips.entry(ip).or_default() += 1;
        }
        list.push(ip);
        true
    }

    /// Enabled members with a held session at `ip`, on `ports` only.
    fn session_peers(
        &self,
        ip: IpAddr,
        ports: RangeInclusive<u16>,
    ) -> impl Iterator<Item = u32> + '_ {
        let first = (*ports.start(), 0, NonZeroU32::MIN);
        let last = (*ports.end(), u32::MAX, NonZeroU32::MAX);
        self.session_addresses
            .get(&ip)
            .into_iter()
            .flat_map(move |at_ip| at_ip.range(first..=last))
            .map(|&(_, peer, _)| peer)
            .filter(move |peer| self.members.contains_key(peer))
    }

    /// Enabled members with an endpoint registered at `ip`.
    fn registered_at(&self, ip: IpAddr) -> impl Iterator<Item = u32> + '_ {
        self.registrants.get(&ip).into_iter().flatten().copied()
    }

    /// Whether `ip` is a registered, session or verified address of a member
    /// (§8.1 point 1(a)). It runs before any rate limit, so it only looks up.
    pub(crate) fn knows_ip(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.registrants.contains_key(&ip)
            || self.session_addresses.contains_key(&ip)
            || self.verified_ips.contains_key(&ip)
    }

    fn is_verified(&self, node_id: u32, ip: IpAddr) -> bool {
        self.verified
            .get(&node_id)
            .is_some_and(|list| list.contains(&ip))
    }

    /// In order: sessions at the exact address; sessions at the IP together
    /// with verified registrations there; all registrations there. The first
    /// level with evidence decides, and two members at one level share the IP.
    fn classify_address(&self, Address { ip, port }: Address, exact: bool) -> Known {
        let at_port = exact
            .then(|| owner(ip, self.session_peers(ip, port..=port)))
            .flatten();
        if let Some(known) = at_port {
            return known;
        }
        let held = self.session_peers(ip, 0..=u16::MAX);
        let verified = self
            .registered_at(ip)
            .filter(|&node_id| self.is_verified(node_id, ip));
        owner(ip, held.chain(verified))
            .or_else(|| owner(ip, self.registered_at(ip)))
            .unwrap_or(Known::Unknown)
    }
}

impl SourceClassifier for SourceIndex {
    fn classify(&self, source: Source) -> Known {
        match source {
            // The link peer is authenticated; the claimed source node is not.
            Source::Forwarded { peer, .. } if self.members.contains_key(&peer) => {
                Known::Member(peer)
            }
            Source::Forwarded { .. } => Known::Unknown,
            Source::Udp(address) => self.classify_address(Address::from(address), true),
            // The source port of a connection proves nothing: only the IP
            // counts (§3.7, K class item 3).
            Source::Tcp(address) | Source::Quic(address) => {
                self.classify_address(Address::from(address), false)
            }
        }
    }
}

/// One member fewer holds `ip` as verified.
fn release(held: &mut BTreeMap<IpAddr, usize>, ip: IpAddr) {
    if let Some(count) = held.get_mut(&ip) {
        *count -= 1;
        if *count == 0 {
            held.remove(&ip);
        }
    }
}

/// No evidence falls through. Conflicting members share the address.
fn owner(ip: IpAddr, mut peers: impl Iterator<Item = u32>) -> Option<Known> {
    let first = peers.next()?;
    Some(if peers.all(|peer| peer == first) {
        Known::Member(first)
    } else {
        Known::Shared(ip)
    })
}

pub(crate) fn socket_address(endpoint: &Endpoint) -> Option<SocketAddr> {
    let ip = match endpoint.family {
        4 => {
            let [a, b, c, d, ..] = endpoint.address;
            IpAddr::V4(Ipv4Addr::new(a, b, c, d))
        }
        6 => IpAddr::V6(Ipv6Addr::from(endpoint.address)),
        _ => return None,
    };
    Some(SocketAddr::new(ip, endpoint.port))
}
