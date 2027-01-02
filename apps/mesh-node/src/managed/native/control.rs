//! The management side of the native plane: requests, certificates and graphs,
//! given to the running engine or, without one (preparing, or an engine that
//! did not start), applied to the state directory; and the status.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use mesh_native_graph::{page_hash, Certificate, Enrollment, Manifest};
use mesh_native_host::NativeState;
use outbound_mesh::control_device::{
    NativeCertificate, NativeFailure, NativeGraph, NativeState as Reported, NativeStatus,
};
use outbound_mesh::native_control::{
    NativeAdopted, NativeControl, NativeDelivery, NativeError, NativeGraphState, NativeParameters,
    NativeSection,
};
use outbound_mesh::status::BoxFuture;
use tokio::sync::{mpsc, oneshot};

use super::super::{lock, ManagedMesh};
use super::engine::{clock_reliable, Job};
use super::Entry;
use crate::native_engine::{
    adopt_graph, enrollment_request, EngineError, Reply, RequestParameters,
};
use crate::native_state::{Loaded, NetworkState, StateError};

/// A manifest waiting for its pages.
#[derive(Clone)]
pub(super) struct Staged {
    manifest: Vec<u8>,
    version: u64,
    wanted: Vec<[u8; 32]>,
    pages: BTreeMap<[u8; 32], Vec<u8>>,
}

/// What of an entry an operation works with.
struct Target {
    tag: String,
    dir: PathBuf,
    engine: Option<mpsc::Sender<Job>>,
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

impl ManagedMesh {
    /// The network of `network_id` whose native protocol is not off.
    fn target(&self, network_id: [u8; 16]) -> Result<Target, NativeError> {
        lock(&self.inner.native.networks)
            .iter()
            .find(|(_, entry)| {
                entry.network.network_id == network_id
                    && entry.wanted != NativeState::Off
                    && entry.broken.is_none()
            })
            .map(|(tag, entry)| Target {
                tag: tag.clone(),
                dir: entry.dir.clone(),
                engine: entry.engine.as_ref().and_then(mpsc::WeakSender::upgrade),
            })
            .filter(|target| target.dir.is_dir())
            .ok_or(NativeError::UnknownNetwork)
    }

    fn with_entry<T>(&self, tag: &str, operation: impl FnOnce(&mut Entry) -> T) -> Option<T> {
        lock(&self.inner.native.networks)
            .get_mut(tag)
            .map(operation)
    }

    async fn take_request(&self, wanted: NativeParameters) -> Result<Vec<u8>, NativeError> {
        let target = self.target(wanted.network_id)?;
        let parameters = RequestParameters {
            enrollment: Enrollment {
                network_id: wanted.network_id,
                ca_key_hash: wanted.ca_key_hash,
                min_graph_version: wanted.min_graph_version,
                root: None,
                ref_time: wanted.ref_time,
            },
            credential_id: wanted.credential_id,
            panel_nonce: wanted.panel_nonce,
        };
        let instance_id = self.instance_id().to_owned();
        match &target.engine {
            Some(engine) => {
                ask(engine, |reply| Job::Request {
                    parameters: Box::new(parameters),
                    instance_id,
                    reply,
                })
                .await
            }
            None => {
                let state = NetworkState::open(&target.dir).map_err(state_error)?;
                enrollment_request(&state, &parameters, &instance_id).map_err(engine_error)
            }
        }
    }

    async fn take_certificate(
        &self,
        network_id: [u8; 16],
        bytes: Vec<u8>,
    ) -> Result<NativeDelivery, NativeError> {
        let target = self.target(network_id)?;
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

    async fn take_graph(
        &self,
        network_id: [u8; 16],
        manifest: Option<Vec<u8>>,
        pages: Vec<Vec<u8>>,
    ) -> Result<NativeGraphState, NativeError> {
        let target = self.target(network_id)?;
        let (mut adopted, held) = stored_graph(&target.dir)?;
        let mut staged = self
            .with_entry(&target.tag, |entry| entry.staged.take())
            .flatten();
        if let Some(manifest) = manifest {
            staged = stage(manifest, &adopted)?;
            if staged.is_none() {
                // The graph in use is the delivered one again.
                self.with_entry(&target.tag, |entry| entry.graph_rejected = false);
            }
        }
        if let Some(staged) = staged.as_mut() {
            for page in pages {
                let hash = page_hash(&page);
                if staged.wanted.contains(&hash) {
                    staged.pages.insert(hash, page);
                }
            }
        }
        let complete = |staged: &Staged| {
            staged
                .wanted
                .iter()
                .all(|hash| staged.pages.contains_key(hash) || held.contains_key(hash))
        };
        if let Some(ready) = staged.take_if(|staged| complete(staged)) {
            let result = deliver(&target, &ready, &held).await;
            self.with_entry(&target.tag, |entry| {
                entry.graph_rejected = result.is_err();
            });
            // A refused graph leaves the old one; the status says so.
            if let Err(error @ NativeError::Failed(_)) = result {
                return Err(error);
            }
            adopted = stored_graph(&target.dir)?.0;
        }
        let (pending, wanted) = match &staged {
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
        self.with_entry(&target.tag, |entry| entry.staged = staged);
        Ok(NativeGraphState {
            adopted,
            pending,
            wanted,
        })
    }

    async fn native_status(&self) -> BTreeMap<String, NativeStatus> {
        let listed: Vec<_> = lock(&self.inner.native.networks)
            .iter()
            // A network without a section and not native has no `native`.
            .filter(|(_, entry)| {
                entry.requested.is_some()
                    || entry.wanted == NativeState::Active
                    || entry.broken.is_some()
            })
            .map(|(tag, entry)| {
                (
                    tag.clone(),
                    entry.engine.as_ref().and_then(mpsc::WeakSender::upgrade),
                )
            })
            .collect();
        let mut statuses = BTreeMap::new();
        for (tag, engine) in listed {
            let running = match engine {
                Some(engine) => {
                    let (reply, answer) = oneshot::channel();
                    match engine.send(Job::Status(reply)).await {
                        Ok(()) => answer.await.ok(),
                        Err(_) => None,
                    }
                }
                None => None,
            };
            let status = self.with_entry(&tag, |entry| entry_status(entry, running));
            if let Some(status) = status {
                statuses.insert(tag, status);
            }
        }
        statuses
    }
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
            adopt_graph(&target.dir, clock_reliable(), &manifest, &parts).map_err(engine_error)
        }
    }
}

/// The adopted graph and its pages by hash.
type StoredGraph = (NativeAdopted, BTreeMap<[u8; 32], Vec<u8>>);

/// The adopted graph and its pages.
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

fn failure(code: &str, detail: &str) -> Option<NativeFailure> {
    Some(NativeFailure {
        code: code.to_owned(),
        detail: detail.to_owned(),
    })
}

/// What the last configuration and delivery found wrong.
fn entry_failure(entry: &Entry) -> Option<NativeFailure> {
    if entry.broken.is_some() {
        failure("state_unreadable", "")
    } else if entry.port_busy {
        failure(
            "native_port_in_use",
            &format!("udp/tcp {}", entry.network.listen_port),
        )
    } else if let Some(feature) = entry.unsupported {
        failure("feature_unsupported", feature)
    } else if entry.graph_rejected {
        failure("graph_rejected", "")
    } else if entry.unsaved {
        failure("state_unwritable", "")
    } else {
        None
    }
}

/// The status of one network: the running engine's, or what is stored.
fn entry_status(entry: &Entry, running: Option<NativeStatus>) -> NativeStatus {
    if let Some(mut status) = running {
        status.failure = status.failure.or_else(|| entry_failure(entry));
        return status;
    }
    let state = NetworkState::open(&entry.dir).ok();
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
    let reported = match entry.wanted {
        NativeState::Off => Reported::Off,
        NativeState::Preparing => Reported::Preparing,
        // Active without an engine.
        NativeState::Active => Reported::Failed,
    };
    let missing = match (certificate, graph) {
        _ if entry.wanted == NativeState::Off => None,
        (None, _) => failure("certificate_pending", ""),
        (_, None) => failure("graph_missing", ""),
        (Some(held), _) if held.not_after < now() => failure("certificate_expired", ""),
        (_, Some(graph)) if graph.expired => failure("graph_expired", ""),
        _ => None,
    };
    NativeStatus {
        state: reported,
        failure: entry_failure(entry).or(missing),
        certificate,
        graph,
        peers: Vec::new(),
    }
}

/// What is delivered waits for a replacement in progress, which may outlive
/// its request: an engine that is starting reads the same state.
impl NativeControl for ManagedMesh {
    fn set_sections(&self, sections: BTreeMap<String, NativeSection>) {
        *lock(&self.inner.native.delivered) = sections;
    }

    fn request(&self, parameters: NativeParameters) -> BoxFuture<'_, Result<Vec<u8>, NativeError>> {
        Box::pin(async move {
            let _turn = self.inner.applying.lock().await;
            self.take_request(parameters).await
        })
    }

    fn certificate(
        &self,
        network_id: [u8; 16],
        certificate: Vec<u8>,
    ) -> BoxFuture<'_, Result<NativeDelivery, NativeError>> {
        Box::pin(async move {
            let _turn = self.inner.applying.lock().await;
            self.take_certificate(network_id, certificate).await
        })
    }

    fn graph(
        &self,
        network_id: [u8; 16],
        manifest: Option<Vec<u8>>,
        pages: Vec<Vec<u8>>,
    ) -> BoxFuture<'_, Result<NativeGraphState, NativeError>> {
        Box::pin(async move {
            let _turn = self.inner.applying.lock().await;
            self.take_graph(network_id, manifest, pages).await
        })
    }

    fn status(&self) -> BoxFuture<'_, BTreeMap<String, NativeStatus>> {
        Box::pin(self.native_status())
    }
}
