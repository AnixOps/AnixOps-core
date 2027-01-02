//! The management side of the native plane: requests, certificates and graphs
//! of the network they name ([`mesh_native_engine::exchange`]), and the
//! status.

use std::collections::BTreeMap;

use mesh_native_engine::exchange::{self, failure, Stored, Target};
use mesh_native_engine::NativeState;
use outbound_mesh::control_device::{NativeFailure, NativeState as Reported, NativeStatus};
use outbound_mesh::native_control::{
    NativeControl, NativeDelivery, NativeError, NativeGraphState, NativeParameters, NativeSection,
};
use outbound_mesh::status::BoxFuture;
use tokio::sync::mpsc;

use super::super::{lock, ManagedMesh};
use super::system::clock_reliable;
use super::Entry;

impl ManagedMesh {
    /// The tag and target of the network of `network_id` whose native protocol
    /// is not off.
    fn target(&self, network_id: [u8; 16]) -> Result<(String, Target), NativeError> {
        lock(&self.inner.native.networks)
            .iter()
            .find(|(_, entry)| {
                entry.network.network_id == network_id
                    && entry.wanted != NativeState::Off
                    && entry.broken.is_none()
            })
            .map(|(tag, entry)| {
                let target = Target {
                    dir: entry.dir.clone(),
                    engine: entry.engine.as_ref().and_then(mpsc::WeakSender::upgrade),
                };
                (tag.clone(), target)
            })
            .filter(|(_, target)| target.dir.is_dir())
            .ok_or(NativeError::UnknownNetwork)
    }

    fn with_entry<T>(&self, tag: &str, operation: impl FnOnce(&mut Entry) -> T) -> Option<T> {
        lock(&self.inner.native.networks)
            .get_mut(tag)
            .map(operation)
    }

    async fn take_graph(
        &self,
        network_id: [u8; 16],
        manifest: Option<Vec<u8>>,
        pages: Vec<Vec<u8>>,
    ) -> Result<NativeGraphState, NativeError> {
        let (tag, target) = self.target(network_id)?;
        let mut graphs = self
            .with_entry(&tag, |entry| entry.graphs.hand_over())
            .unwrap_or_default();
        let result = graphs
            .take(&target, manifest, pages, clock_reliable())
            .await;
        self.with_entry(&tag, |entry| entry.graphs = graphs);
        result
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
                Some(engine) => exchange::running_status(&engine).await,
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
    } else if entry.graphs.rejected {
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
    let stored = Stored::read(&entry.dir);
    let reported = match entry.wanted {
        NativeState::Off => Reported::Off,
        NativeState::Preparing => Reported::Preparing,
        // Active without an engine.
        NativeState::Active => Reported::Failed,
    };
    let missing = match entry.wanted {
        NativeState::Off => None,
        _ => stored.missing(),
    };
    NativeStatus {
        state: reported,
        failure: entry_failure(entry).or(missing),
        certificate: stored.certificate,
        graph: stored.graph,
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
            let (_, target) = self.target(parameters.network_id)?;
            exchange::request(&target, parameters, self.instance_id()).await
        })
    }

    fn certificate(
        &self,
        network_id: [u8; 16],
        certificate: Vec<u8>,
    ) -> BoxFuture<'_, Result<NativeDelivery, NativeError>> {
        Box::pin(async move {
            let _turn = self.inner.applying.lock().await;
            let (_, target) = self.target(network_id)?;
            exchange::certificate(&target, certificate).await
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
