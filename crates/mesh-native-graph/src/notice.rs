//! Checking a manifest obtained from a peer and its restriction pages (§11.7
//! point 3). The acceptance rules are those of a complete graph; only the
//! member and other pages are not needed. Nothing here changes trust state.

use std::collections::BTreeMap;

use crate::adopt::{check_root_signature, check_root_state, check_times, Items};
use crate::snapshot::PageSet;
use crate::{
    Clock, Enrollment, GraphError, Lookup, Manifest, PageItem, PageKind, RevocationKey, Snapshot,
    TrustState, VerifiedGraph,
};

/// The widest version step above the adopted graph (§11.2).
const VERSION_WINDOW: u64 = 1 << 20;
/// Record bytes of both tables at their limits (§11.2). More cannot be valid,
/// whatever the page count, and is refused before any page is fetched.
const MAX_RESTRICTION_BYTES: u64 = 4096 * 17 + 1024 * 25 + 4096 * 12;
const PAGE_HEADER_LEN: u64 = 5;

/// The revocations and suspensions of one verified manifest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RestrictionSet {
    /// The signed `version` of the manifest.
    pub version: u64,
    pub revocations: BTreeMap<RevocationKey, u64>,
    pub suspensions: BTreeMap<u32, u64>,
}

impl Manifest {
    /// The revocation and suspension pages, the only ones a peer is asked for.
    pub fn restriction_pages(&self) -> impl Iterator<Item = &PageItem> {
        self.pages()
            .iter()
            .filter(|item| matches!(item.kind, PageKind::Revocations | PageKind::Suspensions))
    }
}

/// Everything that needs the manifest alone: version window, freshness, the CA
/// key of the adopted graph, and the root signature of a rooted network.
///
/// `GraphError::Rollback` means the version is not above the adopted one.
pub fn check_source_manifest(
    enrollment: &Enrollment,
    state: &TrustState,
    adopted: &Snapshot,
    clock: Clock,
    bytes: &[u8],
) -> Result<Manifest, GraphError> {
    let manifest = Manifest::decode(bytes)?;
    let header = manifest.header();
    if header.network_id != enrollment.network_id {
        return Err(GraphError::Network);
    }
    if header.version <= state.max_version {
        return Err(GraphError::Rollback);
    }
    if header.version - state.max_version > VERSION_WINDOW {
        return Err(GraphError::VersionGap);
    }
    let now = state.now(enrollment, clock);
    check_times(enrollment, state, clock, now, &manifest)?;
    let signer = adopted.ca(manifest.ca_key_id()).ok_or(GraphError::CaKey)?;
    if now > signer.not_after {
        return Err(GraphError::CaKey);
    }
    signer
        .key
        .verify(&manifest.signing_message(), manifest.ca_signature())
        .map_err(|_| GraphError::CaSignature)?;
    check_root_signature(enrollment, &manifest)?;
    let records: u64 = manifest
        .restriction_pages()
        .map(|item| u64::from(item.len).saturating_sub(PAGE_HEADER_LEN))
        .sum();
    if records > MAX_RESTRICTION_BYTES {
        return Err(GraphError::SizeLimit);
    }
    Ok(manifest)
}

/// Loads every revocation and suspension page of a manifest that
/// [`check_source_manifest`] accepted and applies the remaining rules. The
/// result is only ever a source of pending items, never an adopted graph.
pub fn check_restriction_pages(
    enrollment: &Enrollment,
    state: &TrustState,
    adopted: &Snapshot,
    clock: Clock,
    manifest: Manifest,
    pages: &[&[u8]],
) -> Result<RestrictionSet, GraphError> {
    let set = PageSet::new(&manifest, pages)?;
    let items: Vec<PageItem> = manifest.restriction_pages().copied().collect();
    let mut loaded = Snapshot::empty(manifest, enrollment.root.is_some());
    let mut unused = None;
    for item in &items {
        let bytes = set.get(item).ok_or(GraphError::MissingPage)?;
        loaded.load_required(item, bytes, &mut unused)?;
    }
    if let Some(pin) = &enrollment.root {
        let now = state.now(enrollment, clock);
        let tables = Items {
            header: loaded.manifest().header(),
            revocations: loaded.revocations(),
            suspensions: loaded.suspensions(),
            absent: &|node_id| matches!(adopted.lookup(node_id), Lookup::Absent),
        };
        check_root_state(pin, state.root.as_ref(), now, &tables)?;
    }
    Ok(RestrictionSet {
        version: loaded.manifest().header().version,
        revocations: loaded.revocations().clone(),
        suspensions: loaded.suspensions().clone(),
    })
}
