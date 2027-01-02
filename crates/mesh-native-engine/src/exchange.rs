//! What the control plane delivers to one network: requests, certificates and
//! graphs, given to the running engine or, without one (preparing, or an
//! engine that did not start), applied to the state directory. The caller
//! applies one operation of a network at a time.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use mesh_native_graph::{page_hash, Certificate, Manifest};
use outbound_mesh::control_device::{NativeCertificate, NativeFailure, NativeGraph, NativeStatus};
use outbound_mesh::native_control::{
    NativeAdopted, NativeDelivery, NativeError, NativeGraphState, NativeParameters,
};
use tokio::sync::{mpsc, oneshot};

use crate::engine::{adopt_graph, enrollment_request, EngineError, Reply, RequestParameters};
use crate::runner::Job;
use crate::state::{Loaded, NetworkState, StateError};

/// One network's state directory and its engine, if one runs.
pub struct Target {
    pub dir: PathBuf,
    pub engine: Option<mpsc::Sender<Job>>,
}

/// A manifest waiting for its pages.
struct Staged {
    manifest: Vec<u8>,
    version: u64,
    wanted: Vec<[u8; 32]>,
    pages: BTreeMap<[u8; 32], Vec<u8>>,
}

/// The graph delivery of one network across its operations.
#[derive(Default)]
pub struct Graphs {
    staged: Option<Staged>,
    /// The last complete graph was refused; the one before stays.
    pub rejected: bool,
}

impl Graphs {
    /// Takes the delivery in progress for one operation, leaving what the
    /// status reads. Put the result back afterwards.
    pub fn hand_over(&mut self) -> Self {
        Self {
            staged: self.staged.take(),
            rejected: self.rejected,
        }
    }

    /// Takes a manifest or pages, or neither, and answers what is missing. A
    /// graph is adopted once every page is there.
    pub async fn take(
        &mut self,
        target: &Target,
        manifest: Option<Vec<u8>>,
        pages: Vec<Vec<u8>>,
        clock_reliable: bool,
    ) -> Result<NativeGraphState, NativeError> {
        let (mut adopted, held) = stored_graph(&target.dir)?;
        if let Some(manifest) = manifest {
            // Whatever comes of it, the one before is no longer wanted.
            self.staged = None;
            self.staged = stage(manifest, &adopted)?;
            if self.staged.is_none() {
                // The graph in use is the delivered one again.
                self.rejected = false;
            }
        }
        if let Some(staged) = self.staged.as_mut() {
            for page in pages {
                let hash = page_hash(&page);
                if staged.wanted.contains(&hash) {
                    staged.pages.insert(hash, page);
                }
            }
        }
        let complete = |staged: &mut Staged| {
            staged
                .wanted
                .iter()
                .all(|hash| staged.pages.contains_key(hash) || held.contains_key(hash))
        };
        if let Some(ready) = self.staged.take_if(complete) {
            let result = deliver(target, &ready, &held, clock_reliable).await;
            self.rejected = result.is_err();
            // A refused graph leaves the old one; the status says so.
            if let Err(error @ NativeError::Failed(_)) = result {
                return Err(error);
            }
            adopted = stored_graph(&target.dir)?.0;
        }
        let (pending, wanted) = match &self.staged {
            Some(staged) => (
                Some(staged.version),
                staged
                    .wanted
                    .iter()
                    .filter(|hash| !staged.pages.contains_key(*hash) && !held.contains_key(*hash))
                    .map(|hash| hex(hash))
                    .collect(),
            ),
            None => (None, Vec::new()),
        };
        Ok(NativeGraphState {
            adopted,
            pending,
            wanted,
        })
    }
}

fn state_error(error: StateError) -> NativeError {
    match error {
        StateError::Io(_) | StateError::Damaged(_) => NativeError::Failed(error.to_string()),
        _ => NativeError::Invalid(error.to_string()),
    }
}

fn engine_error(error: EngineError) -> NativeError {
    match error {
        EngineError::State(error) => state_error(error),
        EngineError::Port(_) | EngineError::Host => NativeError::Failed(error.to_string()),
        _ => NativeError::Invalid(error.to_string()),
    }
}

/// Sends a job and waits for its answer.
async fn ask<T>(
    engine: &mpsc::Sender<Job>,
    job: impl FnOnce(Reply<T>) -> Job,
) -> Result<T, NativeError> {
    let gone = || NativeError::Failed("the native engine has ended".to_owned());
    let (reply, answer) = oneshot::channel();
    engine.send(job(reply)).await.map_err(|_| gone())?;
    answer.await.map_err(|_| gone())?.map_err(engine_error)
}

/// The signed enrollment or renewal request.
pub async fn request(
    target: &Target,
    wanted: NativeParameters,
    instance_id: &str,
) -> Result<Vec<u8>, NativeError> {
    let parameters = RequestParameters::from(wanted);
    match &target.engine {
        Some(engine) => {
            let instance_id = instance_id.to_owned();
            ask(engine, |reply| Job::Request {
                parameters: Box::new(parameters),
                instance_id,
                reply,
            })
            .await
        }
        None => {
            let state = NetworkState::open(&target.dir).map_err(state_error)?;
            enrollment_request(&state, &parameters, instance_id).map_err(engine_error)
        }
    }
}

/// Takes a delivered certificate.
pub async fn certificate(target: &Target, bytes: Vec<u8>) -> Result<NativeDelivery, NativeError> {
    let generation = |bytes: &[u8]| {
        Certificate::decode(bytes)
            .map(|certificate| certificate.fields().generation)
            .map_err(|_| NativeError::Invalid("certificate: not understood".to_owned()))
    };
    let delivered = generation(&bytes)?;
    match &target.engine {
        Some(engine) => ask(engine, |reply| Job::Certificate(bytes, reply)).await?,
        None => NetworkState::open(&target.dir)
            .and_then(|state| state.set_certificate(&bytes))
            .map_err(state_error)?,
    }
    let held = NetworkState::open(&target.dir)
        .and_then(|state| state.identity())
        .map_err(state_error)?;
    let in_use =
        held.is_some_and(|identity| generation(&identity.current.certificate) == Ok(delivered));
    Ok(NativeDelivery {
        generation: u64::from(delivered),
        in_use,
    })
}

/// A delivered manifest, unless it is the adopted one.
fn stage(manifest: Vec<u8>, adopted: &NativeAdopted) -> Result<Option<Staged>, NativeError> {
    let decoded = Manifest::decode(&manifest)
        .map_err(|error| NativeError::Invalid(format!("manifest: {error:?}")))?;
    if adopted.manifest_hash.as_deref() == Some(hex(&decoded.hash()).as_str()) {
        return Ok(None);
    }
    Ok(Some(Staged {
        version: decoded.header().version,
        wanted: decoded.pages().iter().map(|item| item.hash).collect(),
        pages: BTreeMap::new(),
        manifest,
    }))
}

/// Gives a complete graph to the engine, or adopts it on disk.
async fn deliver(
    target: &Target,
    staged: &Staged,
    held: &BTreeMap<[u8; 32], Vec<u8>>,
    clock_reliable: bool,
) -> Result<(), NativeError> {
    let pages: Vec<Vec<u8>> = staged
        .wanted
        .iter()
        .filter_map(|hash| staged.pages.get(hash).or_else(|| held.get(hash)))
        .cloned()
        .collect();
    let manifest = staged.manifest.clone();
    match &target.engine {
        Some(engine) => {
            ask(engine, |reply| Job::Graph {
                manifest,
                pages,
                reply,
            })
            .await
        }
        None => {
            let parts: Vec<&[u8]> = pages.iter().map(Vec::as_slice).collect();
            adopt_graph(&target.dir, clock_reliable, &manifest, &parts).map_err(engine_error)
        }
    }
}

/// The adopted graph and its pages by hash.
type StoredGraph = (NativeAdopted, BTreeMap<[u8; 32], Vec<u8>>);

fn stored_graph(dir: &Path) -> Result<StoredGraph, NativeError> {
    let loaded = NetworkState::open(dir)
        .and_then(|state| state.load())
        .map_err(state_error)?;
    let Loaded::Graph(stored) = loaded else {
        return Ok(Default::default());
    };
    let manifest = Manifest::decode(&stored.manifest)
        .map_err(|_| NativeError::Failed("the stored graph is damaged".to_owned()))?;
    let adopted = NativeAdopted {
        version: manifest.header().version,
        manifest_hash: Some(hex(&manifest.hash())),
    };
    let pages = stored
        .pages
        .into_iter()
        .map(|page| (page_hash(&page), page))
        .collect();
    Ok((adopted, pages))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// A failure of the status.
pub fn failure(code: &str, detail: &str) -> Option<NativeFailure> {
    Some(NativeFailure {
        code: code.to_owned(),
        detail: detail.to_owned(),
    })
}

/// What a status reads from a state directory without an engine. What cannot be
/// read is left out.
pub struct Stored {
    pub certificate: Option<NativeCertificate>,
    pub graph: Option<NativeGraph>,
}

impl Stored {
    pub fn read(dir: &Path) -> Self {
        let state = NetworkState::open(dir).ok();
        let certificate = state.as_ref().and_then(|state| {
            let newest = state.renewed_identity().ok().flatten();
            let identity = newest.or_else(|| state.identity().ok().flatten())?;
            let certificate = Certificate::decode(&identity.current.certificate).ok()?;
            let fields = certificate.fields();
            Some(NativeCertificate {
                generation: u64::from(fields.generation),
                not_after: fields.not_after,
            })
        });
        let graph = state.as_ref().and_then(|state| {
            let Loaded::Graph(stored) = state.load().ok()? else {
                return None;
            };
            let manifest = Manifest::decode(&stored.manifest).ok()?;
            let header = manifest.header();
            Some(NativeGraph {
                version: header.version,
                valid_until: header.valid_until,
                expired: now() > header.valid_until,
            })
        });
        Self { certificate, graph }
    }

    /// What keeps a network that wants the native protocol from running it.
    pub fn missing(&self) -> Option<NativeFailure> {
        match (self.certificate, self.graph) {
            (None, _) => failure("certificate_pending", ""),
            (_, None) => failure("graph_missing", ""),
            (Some(held), _) if held.not_after < now() => failure("certificate_expired", ""),
            (_, Some(graph)) if graph.expired => failure("graph_expired", ""),
            _ => None,
        }
    }
}

/// The status of a running engine.
pub async fn running_status(engine: &mpsc::Sender<Job>) -> Option<NativeStatus> {
    let (reply, answer) = oneshot::channel();
    engine.send(Job::Status(reply)).await.ok()?;
    answer.await.ok()
}
