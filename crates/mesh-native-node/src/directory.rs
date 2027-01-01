//! What the session manager needs to know about the network's members.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use mesh_native_core::authorization::{AuthorizationDecision, PeerAuthorization};
use mesh_native_core::{MonoMs, WallTime};
use mesh_native_graph::{
    active_member, authorize_peer, effective_now, Lookup, MemberRecord, SigningKeyCache, Snapshot,
    VerifiedGraph,
};

use crate::source::socket_address;
use crate::SourceIndex;

/// The `carrier` value of a UDP endpoint in the graph (§11.2).
const UDP_CARRIER: u8 = 1;

/// How to reach one member.
#[derive(Clone, Copy, Debug)]
pub struct PeerRecord {
    pub static_public: [u8; 32],
    pub endpoint: Option<SocketAddr>,
}

/// What a session keeps from authorization so that it can be rechecked (§2.7).
#[derive(Clone, Copy, Debug)]
pub struct PeerGrant {
    pub generation: u32,
    pub static_key_hash: [u8; 16],
    pub certificate_not_after: u64,
}

/// A verified view of one network. [`GraphDirectory`] is the production one.
pub trait PeerDirectory {
    fn network_id(&self) -> [u8; 16];
    fn graph_version(&self) -> u64;
    /// The effective time of §2.5.
    fn now(&self, wall: WallTime, monotonic: MonoMs) -> WallTime;
    /// An enabled native member.
    fn peer(&self, node_id: u32) -> Option<PeerRecord>;
    /// The sender of an inbound handshake, among loaded members only.
    fn node_by_static_key(&self, static_public: &[u8; 32]) -> Option<u32>;
    /// Every check of §3.8.
    fn authorize(&self, request: PeerAuthorization<'_>, now_secs: u64) -> Option<PeerGrant>;
    /// Whether a session authorized earlier may continue.
    fn permits(&self, node_id: u32, grant: &PeerGrant) -> bool;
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
}

impl GraphDirectory {
    pub fn new(snapshot: Snapshot, now: MonoMs) -> Self {
        Self {
            active: active(&snapshot),
            snapshot,
            cache: SigningKeyCache::default(),
            adopted: now,
            configured: BTreeMap::new(),
        }
    }

    /// Installs a newly adopted graph. Redelivery of the same version keeps the
    /// original adoption time (§2.5). Tell the manager with
    /// [`crate::Manager::directory_changed`].
    pub fn replace(&mut self, snapshot: Snapshot, now: MonoMs) {
        if snapshot.manifest().header().version != self.snapshot.manifest().header().version {
            self.adopted = now;
        }
        self.active = active(&snapshot);
        self.snapshot = snapshot;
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
        let Lookup::Present(record) = self.snapshot.lookup(node_id) else {
            return None;
        };
        let native = record.native.as_ref()?;
        if !self.active.contains(&node_id) {
            return None;
        }
        Some(PeerRecord {
            static_public: native.static_pub,
            endpoint: self.udp_endpoint(record),
        })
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

    fn fill_sources(&self, sources: &mut SourceIndex) {
        // Any registered address marks its member, whatever the carrier (§3.7).
        sources.set_members(self.snapshot.active_members().map(|record| {
            let configured = self.configured.get(&record.node_id).copied();
            let registered = record.endpoints.iter().filter_map(socket_address);
            (record.node_id, configured.into_iter().chain(registered))
        }));
    }
}
