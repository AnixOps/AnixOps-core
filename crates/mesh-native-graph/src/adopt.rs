//! Accepting a graph: signatures, monotonic versions, freshness and the
//! rooted revocation rules (§§2.8, 11.3 and 11.4). The caller owns storage and
//! clocks; nothing here performs I/O.

use std::collections::BTreeMap;

use crate::snapshot::{baseline_digest_of, read_ca_keys, PageSet};
use crate::tables::CaKeyRecord;
use crate::wire::hash;
use crate::{
    effective_now, Ed25519PublicKey, GraphError, Lookup, Manifest, ManifestHeader, RevocationKey,
    Snapshot,
};

const DAY: u64 = 24 * 60 * 60;
const SKEW: u64 = 300;
const MAX_VERSION_STEP: u64 = 1 << 20;
const RELIABLE_FUTURE: u64 = 3600;
const UNRELIABLE_ADVANCE: u64 = 40 * DAY;

/// The offline root pinned by an enrollment credential.
#[derive(Clone, Copy)]
pub struct RootPin {
    public_key: Ed25519PublicKey,
    min_rc_version: u64,
    max_age_days: u8,
}

impl RootPin {
    /// `max_age_days` is `T_rc`; `None` outside 7 to 60.
    pub fn new(
        public_key: Ed25519PublicKey,
        min_rc_version: u64,
        max_age_days: u8,
    ) -> Option<Self> {
        (7..=60).contains(&max_age_days).then_some(Self {
            public_key,
            min_rc_version,
            max_age_days,
        })
    }
}

/// Trust anchors from the enrollment credential (§2.9).
#[derive(Clone, Copy)]
pub struct Enrollment {
    pub network_id: [u8; 16],
    /// BLAKE2s-256 of the network CA public key.
    pub ca_key_hash: [u8; 32],
    pub min_graph_version: u64,
    pub root: Option<RootPin>,
    /// When the credential was issued.
    pub ref_time: u64,
}

/// The local clock at the moment of a decision.
#[derive(Clone, Copy)]
pub struct Clock {
    pub wall: u64,
    /// Monotonic seconds since the current version was first adopted; zero
    /// without one. Redelivery of the same version must not restart it.
    pub elapsed: u64,
    /// Synchronized within the last 24 hours.
    pub reliable: bool,
}

/// Rooted-network state. `revocations` and `suspensions` are the union `U` of
/// §2.8, keyed without `since`, with the first accepted `since` as value.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RootState {
    pub rc_version: u64,
    pub rc_signed_at: u64,
    pub rc_digest: [u8; 32],
    pub rs_digest: [u8; 32],
    /// `L`: when a graph with a fresh root signature was last accepted.
    pub last_fresh_at: u64,
    pub revocations: BTreeMap<RevocationKey, u64>,
    pub suspensions: BTreeMap<u32, u64>,
}

/// What a node must persist apart from its page cache (§11.4). The default is
/// a node without persistent state.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TrustState {
    pub max_version: u64,
    pub manifest_hash: [u8; 32],
    /// `issued_at` of the accepted graph (`A` in §2.5).
    pub issued_at: u64,
    pub max_issued_at: u64,
    /// CA public keys of the accepted graph with their expiry; one of them must
    /// sign the next.
    pub ca_keys: BTreeMap<[u8; 32], u64>,
    pub root: Option<RootState>,
}

impl TrustState {
    /// The time used for certificate and freshness checks (§§2.5 and 11.4).
    pub fn now(&self, enrollment: &Enrollment, clock: Clock) -> u64 {
        let now = effective_now(clock.wall, self.issued_at, clock.elapsed);
        if !clock.reliable && self.max_version == 0 {
            now.max(enrollment.ref_time)
        } else {
            now
        }
    }
}

/// Verifies a newly delivered manifest with its pages. `pages` must contain
/// every page of the always-loaded kinds and any on-demand pages wanted now.
///
/// On success the caller stores the returned state and the graph's bytes
/// together before using the graph. On failure nothing changes.
pub fn adopt(
    enrollment: &Enrollment,
    state: &TrustState,
    clock: Clock,
    manifest: &[u8],
    pages: &[&[u8]],
) -> Result<(Snapshot, TrustState), GraphError> {
    let manifest = Manifest::decode(manifest)?;
    if manifest.header().network_id != enrollment.network_id {
        return Err(GraphError::Network);
    }
    check_version(enrollment, state, &manifest)?;
    let now = state.now(enrollment, clock);
    check_times(enrollment, state, clock, now, &manifest)?;
    let pages = PageSet::new(&manifest, pages)?;
    let ca_keys = read_ca_keys(&manifest, &pages)?;
    let signer_expiry = check_ca_signature(enrollment, state, &manifest, &ca_keys)?;
    if now > signer_expiry {
        return Err(GraphError::CaKey);
    }
    check_root_signature(enrollment, &manifest)?;
    let rooted = enrollment.root.is_some();
    let graph = Snapshot::assemble(manifest, rooted, ca_keys, &pages)?;
    let root = match &enrollment.root {
        Some(pin) => {
            let items = Items {
                header: graph.manifest().header(),
                revocations: graph.revocations(),
                suspensions: graph.suspensions(),
                absent: &|node_id| matches!(graph.lookup(node_id), Lookup::Absent),
            };
            Some(check_root_state(pin, state.root.as_ref(), now, &items)?)
        }
        None => None,
    };
    let header = *graph.manifest().header();
    let next = TrustState {
        max_version: header.version,
        manifest_hash: graph.manifest().hash(),
        issued_at: header.issued_at,
        max_issued_at: state.max_issued_at.max(header.issued_at),
        ca_keys: graph.ca_keys(),
        root,
    };
    Ok((graph, next))
}

/// Reopens the cached copy of the already accepted graph. It may be expired:
/// a node keeps working on its last verified graph (§11.4 item 5).
pub fn restore(
    enrollment: &Enrollment,
    state: &TrustState,
    manifest: &[u8],
    pages: &[&[u8]],
) -> Result<Snapshot, GraphError> {
    let manifest = Manifest::decode(manifest)?;
    if manifest.header().network_id != enrollment.network_id {
        return Err(GraphError::Network);
    }
    if manifest.header().version != state.max_version || manifest.hash() != state.manifest_hash {
        return Err(GraphError::CacheMismatch);
    }
    let pages = PageSet::new(&manifest, pages)?;
    let ca_keys = read_ca_keys(&manifest, &pages)?;
    check_ca_signature(enrollment, state, &manifest, &ca_keys)?;
    check_root_signature(enrollment, &manifest)?;
    let rooted = enrollment.root.is_some();
    let graph = Snapshot::assemble(manifest, rooted, ca_keys, &pages)?;
    let header = graph.manifest().header();
    if rooted && graph.baseline_digest(header.rc_version) != header.rs_digest {
        return Err(GraphError::RootSetDigest);
    }
    Ok(graph)
}

fn check_version(
    enrollment: &Enrollment,
    state: &TrustState,
    manifest: &Manifest,
) -> Result<(), GraphError> {
    let version = manifest.header().version;
    if state.max_version == 0 {
        if version < enrollment.min_graph_version {
            return Err(GraphError::BelowEnrollment);
        }
        return Ok(());
    }
    if version < state.max_version {
        return Err(GraphError::Rollback);
    }
    if version == state.max_version && manifest.hash() != state.manifest_hash {
        return Err(GraphError::VersionConflict);
    }
    if version - state.max_version > MAX_VERSION_STEP {
        return Err(GraphError::VersionGap);
    }
    Ok(())
}

pub(crate) fn check_times(
    enrollment: &Enrollment,
    state: &TrustState,
    clock: Clock,
    now: u64,
    manifest: &Manifest,
) -> Result<(), GraphError> {
    let header = manifest.header();
    if header.valid_until < now {
        return Err(GraphError::Expired);
    }
    let latest = if clock.reliable {
        clock.wall.saturating_add(RELIABLE_FUTURE)
    } else if state.max_issued_at == 0 {
        enrollment.ref_time.saturating_add(UNRELIABLE_ADVANCE)
    } else {
        state.max_issued_at.saturating_add(UNRELIABLE_ADVANCE)
    };
    if header.issued_at > latest {
        return Err(GraphError::IssuedInFuture);
    }
    Ok(())
}

/// The signer must be listed by this graph and already trusted: by the
/// credential for a first graph, by the previous CA page afterwards.
/// Returns the signer's expiry. Without an offline root, an expired key must not
/// extend itself through the page it signs, so the earlier recorded expiry wins.
/// With a root, the page is root controlled and its expiry is authoritative.
fn check_ca_signature(
    enrollment: &Enrollment,
    state: &TrustState,
    manifest: &Manifest,
    ca_keys: &[CaKeyRecord],
) -> Result<u64, GraphError> {
    let signer = ca_keys
        .iter()
        .find(|record| record.key_id == manifest.ca_key_id())
        .ok_or(GraphError::CaKey)?;
    let expiry = if state.ca_keys.is_empty() {
        if hash(&[&signer.public]) != enrollment.ca_key_hash {
            return Err(GraphError::CaKey);
        }
        signer.not_after
    } else {
        let recorded = *state.ca_keys.get(&signer.public).ok_or(GraphError::CaKey)?;
        if enrollment.root.is_some() {
            signer.not_after
        } else {
            signer.not_after.min(recorded)
        }
    };
    signer
        .key
        .verify(&manifest.signing_message(), manifest.ca_signature())
        .map_err(|_| GraphError::CaSignature)?;
    Ok(expiry)
}

/// The root checks that need no state.
pub(crate) fn check_root_signature(
    enrollment: &Enrollment,
    manifest: &Manifest,
) -> Result<(), GraphError> {
    let h = manifest.header();
    let Some(pin) = &enrollment.root else {
        let unused = h.rc_version == 0
            && h.rc_signed_at == 0
            && h.rc_digest == [0; 32]
            && h.rs_digest == [0; 32]
            && manifest.root_signature().is_none();
        return if unused {
            Ok(())
        } else {
            Err(GraphError::RootFields)
        };
    };
    let signature = manifest.root_signature().ok_or(GraphError::RootFields)?;
    if h.rc_version == 0
        || h.rc_version > h.version
        || h.rc_signed_at == 0
        || h.rc_signed_at > h.issued_at.saturating_add(SKEW)
    {
        return Err(GraphError::RootFields);
    }
    pin.public_key
        .verify(&manifest.root_signing_message(), signature)
        .map_err(|_| GraphError::RootSignature)?;
    if manifest.root_content_digest() != h.rc_digest {
        return Err(GraphError::RootContentDigest);
    }
    Ok(())
}

/// The restriction tables of one signed manifest, as the rooted rules see them.
pub(crate) struct Items<'a> {
    pub(crate) header: &'a ManifestHeader,
    pub(crate) revocations: &'a BTreeMap<RevocationKey, u64>,
    pub(crate) suspensions: &'a BTreeMap<u32, u64>,
    /// Whether the member set under the held root signature lacks a node.
    pub(crate) absent: &'a dyn Fn(u32) -> bool,
}

pub(crate) fn check_root_state(
    pin: &RootPin,
    previous: Option<&RootState>,
    now: u64,
    items: &Items<'_>,
) -> Result<RootState, GraphError> {
    let h = items.header;
    let baseline = baseline_digest_of(
        &h.network_id,
        h.rc_version,
        items.revocations,
        items.suspensions,
    );
    if baseline != h.rs_digest {
        return Err(GraphError::RootSetDigest);
    }
    let mut same_signature = false;
    match previous {
        None if h.rc_version < pin.min_rc_version => return Err(GraphError::BelowEnrollment),
        None => {}
        Some(prev) if h.rc_version < prev.rc_version => return Err(GraphError::RootRollback),
        Some(prev) if h.rc_version == prev.rc_version => {
            same_signature = h.rc_signed_at == prev.rc_signed_at
                && h.rc_digest == prev.rc_digest
                && h.rs_digest == prev.rs_digest;
            if !same_signature {
                return Err(GraphError::RootConflict);
            }
        }
        Some(_) => {}
    }
    let max_age = u64::from(pin.max_age_days) * DAY;
    let fresh = now.saturating_sub(h.rc_signed_at) <= max_age + SKEW;
    let last_fresh_at = match previous {
        _ if fresh => now,
        Some(prev) if same_signature && now.saturating_sub(prev.last_fresh_at) <= max_age => {
            prev.last_fresh_at
        }
        _ => return Err(GraphError::RootSignatureStale),
    };
    if let Some(prev) = previous {
        check_union(prev, items)?;
    }
    Ok(RootState {
        rc_version: h.rc_version,
        rc_signed_at: h.rc_signed_at,
        rc_digest: h.rc_digest,
        rs_digest: h.rs_digest,
        last_fresh_at,
        revocations: union_of(items.revocations, previous.map(|p| &p.revocations)),
        suspensions: union_of(items.suspensions, previous.map(|p| &p.suspensions)),
    })
}

/// Items this node holds may disappear only when a newer root signature
/// reviewed a version that already contained them (§2.8 item 7).
fn check_union(previous: &RootState, items: &Items<'_>) -> Result<(), GraphError> {
    let rc_version = items.header.rc_version;
    let equal = rc_version == previous.rc_version;
    let required = |since: u64| equal || since > rc_version;
    let revocations = previous
        .revocations
        .iter()
        .filter(|&(key, &since)| required(since) && !items.revocations.contains_key(key))
        .map(|(_, &since)| since);
    let suspensions = previous
        .suspensions
        .iter()
        .filter(|&(&node_id, &since)| {
            // Under one signature a suspended member may have been deleted.
            required(since)
                && !items.suspensions.contains_key(&node_id)
                && !(equal && (items.absent)(node_id))
        })
        .map(|(_, &since)| since);
    let (missing, highest_since) = revocations
        .chain(suspensions)
        .fold((0, 0), |(count, highest), since| {
            (count + 1, since.max(highest))
        });
    if missing > 0 {
        return Err(GraphError::RevocationRollback {
            missing,
            highest_since,
        });
    }
    Ok(())
}

/// The graph's items, keeping the `since` this node first accepted.
fn union_of<K: Ord + Clone>(
    graph: &BTreeMap<K, u64>,
    previous: Option<&BTreeMap<K, u64>>,
) -> BTreeMap<K, u64> {
    graph
        .iter()
        .map(|(key, &since)| {
            let first = previous.and_then(|map| map.get(key)).copied();
            (key.clone(), first.unwrap_or(since))
        })
        .collect()
}
