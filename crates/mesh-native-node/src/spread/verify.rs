//! Deciding what a fetched manifest still needs, and what it is worth
//! (§11.7 point 3). The rules themselves live in the graph crate.

use std::collections::BTreeMap;

use mesh_native_graph::{
    check_restriction_pages, check_source_manifest, GraphError, RestrictionSet,
};

use super::store::Store;
use super::SpreadEnv;

type Hash = [u8; 32];

pub(crate) enum Assessment {
    /// A restriction page that is not held yet.
    Need(Hash, u32),
    /// Every rule passed. `pages` are the restriction pages, for serving.
    Done(RestrictionSet, Vec<Vec<u8>>),
    /// Not above the adopted version: nothing to apply, now or later.
    Old,
    /// Depends on the local clock; not held against the hash for good.
    Time,
    /// Above the version window; may fit after the next adoption.
    Window,
    /// The signature block is not part of the manifest hash, so a bad one
    /// condemns the bytes of this provider and not the hash.
    Signature,
    /// The signed content breaks a rule: the hash is never fetched again.
    Content,
}

pub(crate) fn assess(
    env: &SpreadEnv<'_>,
    store: &Store,
    manifest: &[u8],
    held: &BTreeMap<Hash, Vec<u8>>,
) -> Assessment {
    let checked =
        match check_source_manifest(env.enrollment, env.state, env.graph, env.clock, manifest) {
            Ok(checked) => checked,
            Err(error) => return classify(error),
        };
    let mut pages = Vec::new();
    for item in checked.restriction_pages() {
        let bytes = held.get(&item.hash).map(Vec::as_slice);
        match bytes.or_else(|| store.get(&item.hash)) {
            Some(bytes) => pages.push(bytes.to_vec()),
            None => return Assessment::Need(item.hash, item.len),
        }
    }
    let slices: Vec<&[u8]> = pages.iter().map(Vec::as_slice).collect();
    let result = check_restriction_pages(
        env.enrollment,
        env.state,
        env.graph,
        env.clock,
        checked,
        &slices,
    );
    match result {
        Ok(set) => Assessment::Done(set, pages),
        Err(error) => classify(error),
    }
}

fn classify(error: GraphError) -> Assessment {
    match error {
        GraphError::Rollback => Assessment::Old,
        // The age of a root signature is a matter of the clock as well.
        GraphError::Expired | GraphError::IssuedInFuture | GraphError::RootSignatureStale => {
            Assessment::Time
        }
        GraphError::VersionGap => Assessment::Window,
        GraphError::CaKey
        | GraphError::CaSignature
        | GraphError::RootFields
        | GraphError::RootSignature => Assessment::Signature,
        _ => Assessment::Content,
    }
}
