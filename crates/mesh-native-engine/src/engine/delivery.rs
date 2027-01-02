//! What reaches a network through the control plane, with or without a running
//! node: the parameters of a request, and a graph as manifest and pages.

use std::collections::BTreeMap;
use std::path::Path;

use mesh_native_graph::{page_hash, Enrollment, Manifest};
use mesh_native_host::{first_graph, EnrollParameters, Kept};
use outbound_mesh::native_control::NativeParameters;

use super::{wall, EngineError};
use crate::state::{Loaded, NetworkState};

/// The control plane's answer to a request for parameters (§2.9).
#[derive(Clone, Copy)]
pub struct RequestParameters {
    pub enrollment: Enrollment,
    /// All zero in a renewal.
    pub credential_id: [u8; 16],
    pub panel_nonce: [u8; 16],
}

impl From<NativeParameters> for RequestParameters {
    fn from(wanted: NativeParameters) -> Self {
        Self {
            enrollment: Enrollment {
                network_id: wanted.network_id,
                ca_key_hash: wanted.ca_key_hash,
                min_graph_version: wanted.min_graph_version,
                root: None,
                ref_time: wanted.ref_time,
            },
            credential_id: wanted.credential_id,
            panel_nonce: wanted.panel_nonce,
        }
    }
}

/// The signed enrollment or renewal request. The first one pins the network CA.
/// Send it at once: its timestamp is the parameters' reference time.
pub fn enrollment_request(
    state: &NetworkState,
    parameters: &RequestParameters,
    instance_id: &str,
) -> Result<Vec<u8>, EngineError> {
    state.pin(&parameters.enrollment)?;
    let wanted = EnrollParameters {
        network_id: parameters.enrollment.network_id,
        credential_id: parameters.credential_id,
        panel_nonce: parameters.panel_nonce,
    };
    Ok(state.request(&wanted, instance_id, parameters.enrollment.ref_time)?)
}

/// Adopts a complete graph and stores it without opening a node, as while the
/// network is preparing (§13.9). What was accepted before still counts.
pub fn adopt_graph(
    dir: &Path,
    clock_reliable: bool,
    manifest: &[u8],
    pages: &[&[u8]],
) -> Result<(), EngineError> {
    let mut store = NetworkState::open(dir)?;
    let enrollment = store
        .enrollment()?
        .ok_or(crate::state::StateError::Pinned)?;
    let kept = match store.load()? {
        Loaded::Graph(stored) => Kept {
            state: stored.state,
            pending: stored.pending,
            replay: stored.replay,
        },
        Loaded::NoGraph(kept) => kept,
    };
    first_graph(
        &enrollment,
        kept,
        wall(),
        clock_reliable,
        manifest,
        pages,
        &mut store,
    )?;
    Ok(())
}

/// Every page `manifest` lists, from the held ones and the delivered ones, or
/// the hashes of those that are in neither.
pub(super) fn assemble(
    held: &BTreeMap<[u8; 32], Vec<u8>>,
    manifest: &[u8],
    new: &[Vec<u8>],
) -> Result<BTreeMap<[u8; 32], Vec<u8>>, EngineError> {
    let manifest = Manifest::decode(manifest).map_err(EngineError::Graph)?;
    let mut new: BTreeMap<[u8; 32], &Vec<u8>> =
        new.iter().map(|page| (page_hash(page), page)).collect();
    let mut pages = BTreeMap::new();
    let mut missing = Vec::new();
    for item in manifest.pages() {
        match new.remove(&item.hash).or_else(|| held.get(&item.hash)) {
            Some(page) => {
                pages.insert(item.hash, page.clone());
            }
            None => missing.push(item.hash),
        }
    }
    if missing.is_empty() {
        Ok(pages)
    } else {
        Err(EngineError::Missing(missing))
    }
}
