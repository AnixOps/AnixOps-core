//! What the session manager needs to know about the network's members.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};

use mesh_native_core::authorization::{AuthorizationDecision, PeerAuthorization};
use mesh_native_core::{MonoMs, WallTime};
use mesh_native_graph::{
    active_member, authorize_peer, effective_now, AccessList, Certificate, Lookup, MemberRecord,
    PendingSet, Prefix, Role, SigningKeyCache, Snapshot, VerifiedGraph,
};

use crate::source::socket_address;
use crate::SourceIndex;

/// The `carrier` value of a UDP endpoint in the graph (§11.2).
const UDP_CARRIER: u8 = 1;
/// The same for TCP.
const TCP_CARRIER: u8 = 2;
/// The `border` bit of a certificate role (§2.3).
const BORDER_ROLE: u8 = 0x04;

/// How to reach one member.
#[derive(Clone, Copy, Debug)]
pub struct PeerRecord {
    pub static_public: [u8; 32],
    pub endpoint: Option<SocketAddr>,
}

/// What a session keeps from authorization so that it can be rechecked (§2.7)
/// and its packets filtered (§§4.5 and 12).
#[derive(Clone, Debug)]
pub struct PeerGrant {
    pub generation: u32,
    pub static_key_hash: [u8; 16],
    pub certificate_not_after: u64,
    pub role: Role,
    pub groups: Vec<u16>,
    /// The certificate's source prefixes. What the graph adds on top is asked
    /// of [`PeerDirectory::carries`] per packet.
    pub allowed_src: Vec<Prefix>,
    /// All zero means none.
    pub vaddr4: [u8; 4],
    pub vaddr6: [u8; 16],
}

/// What this node's own certificate says about the packets it may receive.
#[derive(Clone, Debug)]
pub struct LocalPolicy {
    pub node_id: u32,
    pub groups: Vec<u16>,
    /// All zero means none.
    pub vaddr4: [u8; 4],
    pub vaddr6: [u8; 16],
    /// The certificate's advertised prefixes. Only those the graph enables
    /// ([`PeerDirectory::routes`]) take packets.
    pub advertise: Vec<Prefix>,
    /// The certificate grants something else than the graph's record of this
    /// node, as it may while a new one is not yet in use (§4.5). Packets are
    /// still delivered.
    pub certificate_mismatch: bool,
}

/// A verified view of one network. [`GraphDirectory`] is the production one.
pub trait PeerDirectory {
    fn network_id(&self) -> [u8; 16];
    fn graph_version(&self) -> u64;
    /// The effective time of §2.5.
    fn now(&self, wall: WallTime, monotonic: MonoMs) -> WallTime;
    /// An enabled native member.
    fn peer(&self, node_id: u32) -> Option<PeerRecord>;
    /// Where the member listens for TCP. With it the manager races TCP against
    /// UDP and falls back to it on its own (§7.6); without it only
    /// `Manager::connect_tcp` opens connections.
    fn tcp_endpoint(&self, _node_id: u32) -> Option<SocketAddr> {
        None
    }
    /// Whether the member may forward frames for others: any role but an access
    /// node (§9.1). False for a member that is not loaded.
    fn may_relay(&self, node_id: u32) -> bool;
    /// The sender of an inbound handshake, among loaded members only.
    fn node_by_static_key(&self, static_public: &[u8; 32]) -> Option<u32>;
    /// Every check of §3.8.
    fn authorize(&self, request: PeerAuthorization<'_>, now_secs: u64) -> Option<PeerGrant>;
    /// Whether a session authorized earlier may continue.
    fn permits(&self, node_id: u32, grant: &PeerGrant) -> bool;
    /// This node as its certificate and the graph describe it. `None` stops all
    /// inner packets from being delivered.
    fn local(&self, node_id: u32, certificate: &[u8]) -> Option<LocalPolicy>;
    /// Whether the graph adds `address` to what an enabled member sends and
    /// receives: another region's virtual subnet behind a border node, or a
    /// compatibility-only member behind a transit node (§4.5).
    fn carries(&self, node_id: u32, address: IpAddr) -> bool;
    /// Whether packets for `address` belong to `node_id`: its virtual address,
    /// an enabled advertised prefix, or what [`Self::carries`] adds (§10.7).
    fn routes(&self, node_id: u32, address: IpAddr) -> bool;
    /// The rules of §12.2.
    fn access_list(&self) -> &AccessList;
    /// Loads enabled members and registered endpoints into the source index.
    fn fill_sources(&self, sources: &mut SourceIndex);
}

/// [`PeerDirectory`] over an adopted network graph.
pub struct GraphDirectory {
    snapshot: Snapshot,
    cache: SigningKeyCache,
    adopted: MonoMs,
    configured: BTreeMap<u32, SocketAddr>,
    /// Native members that nothing excludes, recomputed per snapshot.
    active: BTreeSet<u32>,
    /// Virtual addresses of compatibility-only members, per snapshot.
    compatibility: BTreeSet<IpAddr>,
    /// Restrictions of §11.7 that outlive a graph replacement.
    pending: PendingSet,
}

impl GraphDirectory {
    pub fn new(snapshot: Snapshot, now: MonoMs) -> Self {
        Self {
            active: active(&snapshot),
            compatibility: compatibility(&snapshot),
            snapshot,
            cache: SigningKeyCache::default(),
            adopted: now,
            configured: BTreeMap::new(),
            pending: PendingSet::default(),
        }
    }

    /// Installs a newly adopted graph. Redelivery of the same version keeps the
    /// original adoption time (§2.5). Tell the manager with
    /// [`crate::Manager::directory_changed`].
    pub fn replace(&mut self, mut snapshot: Snapshot, now: MonoMs) {
        if snapshot.manifest().header().version != self.snapshot.manifest().header().version {
            self.adopted = now;
        }
        snapshot.set_pending(&self.pending);
        self.active = active(&snapshot);
        self.compatibility = compatibility(&snapshot);
        self.snapshot = snapshot;
    }

    /// Installs the pending revocations of §11.7, on top of every graph. Tell
    /// the manager with [`crate::Manager::directory_changed`], which closes the
    /// sessions they end. Install the persisted set before the first one.
    pub fn set_pending(&mut self, pending: &PendingSet) {
        self.pending.clone_from(pending);
        self.snapshot.set_pending(pending);
        self.active = active(&self.snapshot);
        self.compatibility = compatibility(&self.snapshot);
    }

    /// Seconds since this version was first adopted, for the next adoption.
    pub fn elapsed_secs(&self, now: MonoMs) -> u64 {
        now.0.saturating_sub(self.adopted.0) / 1000
    }

    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }

    /// A locally configured endpoint, preferred over the registered ones.
    pub fn set_endpoint(&mut self, node_id: u32, endpoint: SocketAddr) {
        self.configured.insert(node_id, endpoint);
    }

    /// Where this node can send UDP datagrams to the member.
    fn udp_endpoint(&self, record: &MemberRecord) -> Option<SocketAddr> {
        let configured = self.configured.get(&record.node_id).copied();
        configured.or_else(|| {
            record
                .endpoints
                .iter()
                .filter(|endpoint| endpoint.carrier == UDP_CARRIER)
                .find_map(socket_address)
        })
    }
}

fn active(snapshot: &Snapshot) -> BTreeSet<u32> {
    snapshot
        .active_members()
        .map(|record| record.node_id)
        .collect()
}

fn compatibility(snapshot: &Snapshot) -> BTreeSet<IpAddr> {
    snapshot
        .compatibility_members()
        .flat_map(|record| virtual_addresses(record.vaddr4, record.vaddr6))
        .collect()
}

/// The addresses of a pair in which all zero means none.
pub(crate) fn virtual_addresses(v4: [u8; 4], v6: [u8; 16]) -> impl Iterator<Item = IpAddr> {
    let v4 = (v4 != [0; 4]).then(|| IpAddr::from(v4));
    let v6 = (v6 != [0; 16]).then(|| IpAddr::from(v6));
    v4.into_iter().chain(v6)
}

impl GraphDirectory {
    /// The record of an enabled native member.
    fn record(&self, node_id: u32) -> Option<&MemberRecord> {
        let Lookup::Present(record) = self.snapshot.lookup(node_id) else {
            return None;
        };
        (record.native.is_some() && self.active.contains(&node_id)).then_some(record)
    }

    /// Whether the member is native and nothing excludes it.
    #[cfg(feature = "routing")]
    pub(crate) fn is_active(&self, node_id: u32) -> bool {
        self.active.contains(&node_id)
    }

    /// Whether `address` belongs to a compatibility-only member.
    #[cfg(feature = "routing")]
    pub(crate) fn is_compatibility(&self, address: IpAddr) -> bool {
        self.compatibility.contains(&address)
    }

    fn in_other_region(&self, address: IpAddr) -> bool {
        let own = self.snapshot.network_id();
        self.snapshot
            .regions()
            .iter()
            .filter(|region| region.network_id != *own)
            .any(|region| region.subnets.iter().any(|subnet| subnet.covers(address)))
    }
}

impl PeerDirectory for GraphDirectory {
    fn network_id(&self) -> [u8; 16] {
        *self.snapshot.network_id()
    }

    fn graph_version(&self) -> u64 {
        self.snapshot.manifest().header().version
    }

    fn now(&self, wall: WallTime, monotonic: MonoMs) -> WallTime {
        let issued = self.snapshot.manifest().header().issued_at;
        let floor = effective_now(0, issued, self.elapsed_secs(monotonic));
        wall.max(WallTime(std::time::Duration::from_secs(floor)))
    }

    fn peer(&self, node_id: u32) -> Option<PeerRecord> {
        let record = self.record(node_id)?;
        let native = record.native.as_ref()?;
        Some(PeerRecord {
            static_public: native.static_pub,
            endpoint: self.udp_endpoint(record),
        })
    }

    fn tcp_endpoint(&self, node_id: u32) -> Option<SocketAddr> {
        self.record(node_id)?
            .endpoints
            .iter()
            .filter(|endpoint| endpoint.carrier == TCP_CARRIER)
            .find_map(socket_address)
    }

    fn may_relay(&self, node_id: u32) -> bool {
        self.record(node_id)
            .and_then(|record| record.native.as_ref())
            .is_some_and(|native| native.role != Role::Access)
    }

    fn node_by_static_key(&self, static_public: &[u8; 32]) -> Option<u32> {
        self.snapshot.node_by_static_key(static_public)
    }

    fn authorize(&self, request: PeerAuthorization<'_>, now_secs: u64) -> Option<PeerGrant> {
        match authorize_peer(&self.cache, &self.snapshot, now_secs, request, |_| ()).ok()? {
            AuthorizationDecision::Accept(permissions) => Some(PeerGrant {
                generation: permissions.generation,
                static_key_hash: permissions.static_key_hash,
                certificate_not_after: permissions.certificate_not_after,
                role: permissions.role,
                groups: permissions.groups,
                allowed_src: permissions.allowed_src,
                vaddr4: permissions.vaddr4,
                vaddr6: permissions.vaddr6,
            }),
            AuthorizationDecision::Reject => None,
        }
    }

    fn permits(&self, node_id: u32, grant: &PeerGrant) -> bool {
        active_member(
            &self.snapshot,
            node_id,
            grant.generation,
            &grant.static_key_hash,
        )
        .is_ok()
    }

    fn local(&self, node_id: u32, certificate: &[u8]) -> Option<LocalPolicy> {
        // The host's own certificate is trusted input; it is only parsed.
        let certificate = Certificate::decode(certificate).ok()?;
        let fields = certificate.fields();
        let native = self.record(node_id)?.native.as_ref()?;
        if fields.node_id != node_id
            || fields.network_id != *self.snapshot.network_id()
            || fields.vaddr4 != native.vaddr4
            || fields.vaddr6 != native.vaddr6
        {
            return None;
        }
        let key_hash = certificate.static_key_hash();
        active_member(&self.snapshot, node_id, fields.generation, &key_hash).ok()?;
        Some(LocalPolicy {
            node_id,
            groups: fields.groups.clone(),
            vaddr4: fields.vaddr4,
            vaddr6: fields.vaddr6,
            advertise: fields.advertise.clone(),
            certificate_mismatch: certificate.hashes().auth_hash != native.hashes.auth_hash,
        })
    }

    fn carries(&self, node_id: u32, address: IpAddr) -> bool {
        let Some(record) = self.record(node_id) else {
            return false;
        };
        let border = record
            .native
            .as_ref()
            .is_some_and(|native| native.role.bits() & BORDER_ROLE != 0);
        (border && self.in_other_region(address))
            || (record.transit && self.compatibility.contains(&address))
    }

    fn routes(&self, node_id: u32, address: IpAddr) -> bool {
        let Some(record) = self.record(node_id) else {
            return false;
        };
        virtual_addresses(record.vaddr4, record.vaddr6).any(|own| own == address)
            || record.native.as_ref().is_some_and(|native| {
                let enabled = &native.enabled_advertise;
                enabled.iter().any(|prefix| prefix.covers(address))
            })
            || self.carries(node_id, address)
    }

    fn access_list(&self) -> &AccessList {
        self.snapshot.access_list()
    }

    fn fill_sources(&self, sources: &mut SourceIndex) {
        // Any registered address marks its member, whatever the carrier (§3.7).
        sources.set_members(self.snapshot.active_members().map(|record| {
            let configured = self.configured.get(&record.node_id).copied();
            let registered = record.endpoints.iter().filter_map(socket_address);
            (record.node_id, configured.into_iter().chain(registered))
        }));
    }
}
