//! The native plane of one managed network inside a client (feature
//! `mesh-native`; `docs/protocols/mesh-native.md`, agent contract §7).
//!
//! The engine is the one `anixops-mesh` and anixcore run
//! ([`mesh_native_engine`]). In place of a system interface it has a
//! [`PacketPort`]: the host, or the userspace stack, passes whole IP packets
//! through it, installs [`NativeMeshNetwork::routes`] into its tunnel and
//! reports the device's networks with [`NativeMeshNetwork::network_changed`].
//!
//! The certificate and the graph are taken with or without a running engine,
//! so a network that is still preparing needs no tunnel. [`command`] answers
//! the `mesh_native_*` control requests.
//!
//! The runtime's control channel and routing use these through `hub`, which
//! puts the private stack of a mesh network on the packet port. A host that
//! drives one itself stops the compatibility network of the same ID before
//! [`NativeMeshNetwork::start`]. The engine's sockets go through the host's
//! socket protector ([`crate::protect`]).
//!
//! [`command`]: NativeMeshNetwork::command

mod command;
pub(crate) mod hub;
pub(crate) mod rows;
#[cfg(test)]
mod tests;
mod tunnel;

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use mesh_native_engine::engine::{DnsFeed, EngineError, PlaneGate, Policy, PublishedNames};
use mesh_native_engine::exchange::{self, failure, Graphs, Stored, Target};
use mesh_native_engine::runner::{self, Boot, Job, Spawned};
use mesh_native_engine::state::NetworkState;
use mesh_native_engine::NativeState as Plane;
use outbound_mesh::control_device::{NativeState, NativeStatus};
use outbound_mesh::dns::DnsSettings;
use outbound_mesh::MeshSettings;
use tokio::sync::{mpsc, oneshot, watch};

pub use mesh_native_engine::runner::StartError;
pub use tunnel::PacketPort;

use tunnel::Device;

/// Where one network keeps its state.
pub struct NativeMeshConfig {
    /// The network's own directory; it holds its private keys and must not be
    /// restored to another device from a backup.
    pub dir: PathBuf,
    pub network_id: [u8; 16],
    /// The installation, as the enrollment request names it.
    pub instance_id: String,
    /// The wall clock was synchronized within the last 24 hours (§11.4).
    pub clock_reliable: fn() -> bool,
}

struct Running {
    jobs: mpsc::Sender<Job>,
    done: oneshot::Receiver<()>,
    exit: Arc<Mutex<Option<String>>>,
    dns: watch::Sender<DnsSettings>,
}

/// One managed network on the native plane.
pub struct NativeMeshNetwork {
    config: NativeMeshConfig,
    device: Device,
    running: Option<Running>,
    graphs: Graphs,
    names: PublishedNames,
}

fn state_failed(error: mesh_native_engine::state::StateError) -> StartError {
    StartError::Engine(EngineError::State(error))
}

impl NativeMeshNetwork {
    pub fn new(config: NativeMeshConfig) -> Self {
        Self {
            config,
            device: Device::default(),
            running: None,
            graphs: Graphs::default(),
            names: PublishedNames::default(),
        }
    }

    /// Stores the native plane and runs its engine, replacing a running one.
    /// `listen_port` is 0 for an access node. Without certificate and graph
    /// the engine runs and carries nothing; [`Self::status`] says why.
    pub async fn start(
        &mut self,
        settings: &MeshSettings,
        listen_port: u16,
    ) -> Result<PacketPort, StartError> {
        self.stop().await;
        self.activate().map_err(state_failed)?;
        let (dns, updates) = watch::channel(settings.dns.clone());
        let boot = Boot {
            dir: self.config.dir.clone(),
            listen_port,
            clock_reliable: self.config.clock_reliable,
            dns: DnsFeed {
                settings: updates,
                virtual_subnets: settings.virtual_subnets(),
                local_addresses: settings.local_addresses(),
                published: Arc::clone(&self.names),
            },
            policy: Policy::of(settings),
        };
        let (port, factory) = self.device.connect();
        let Spawned {
            jobs,
            ready,
            done,
            exit,
        } = runner::spawn(boot, factory).map_err(|error| StartError::Stopped(error.to_string()))?;
        // Kept before the wait: if this future is dropped, `stop` still waits
        // for the engine.
        self.running = Some(Running {
            jobs,
            done,
            exit,
            dns,
        });
        let error = match ready.await {
            Ok(Ok(_)) => return Ok(port),
            Ok(Err(error)) => error,
            Err(_) => StartError::Stopped("the engine did not start".to_owned()),
        };
        self.stop().await;
        Err(error)
    }

    fn activate(&self) -> Result<(), mesh_native_engine::state::StateError> {
        let state = NetworkState::open(&self.config.dir)?;
        PlaneGate::open(&state)?.request(Some(Plane::Active))?;
        Ok(())
    }

    /// Ends the engine and releases its sockets. The stored plane stays
    /// native. A call that is dropped before it ends leaves the engine to the
    /// next one: the plane is never given up while it may still run.
    pub async fn stop(&mut self) {
        if let Some(running) = &mut self.running {
            let _ = running.jobs.send(Job::Stop).await;
            let _ = (&mut running.done).await;
        }
        self.running = None;
    }

    /// The control plane says `off`: ends the engine and gives the plane up,
    /// after which the compatibility network may start (§13.9).
    pub async fn deactivate(&mut self) -> Result<(), StartError> {
        self.stop().await;
        let state = NetworkState::open(&self.config.dir).map_err(state_failed)?;
        let mut gate = PlaneGate::open(&state).map_err(state_failed)?;
        gate.request(Some(Plane::Off)).map_err(state_failed)?;
        gate.stopped().map_err(state_failed)
    }

    fn target(&self) -> Target {
        Target {
            dir: self.config.dir.clone(),
            engine: self
                .running
                .as_ref()
                .map(|running| running.jobs.clone())
                .filter(|jobs| !jobs.is_closed()),
        }
    }

    /// The intranet names the running engine publishes.
    pub(crate) fn names(&self) -> PublishedNames {
        Arc::clone(&self.names)
    }

    /// The routes as a handle that outlives a borrow of the network.
    fn device(&self) -> Device {
        self.device.clone()
    }

    /// The routes the host's tunnel needs for this network.
    pub fn routes(&self) -> Vec<(std::net::IpAddr, u8)> {
        self.device.routes()
    }

    /// The device's network changed; `local` are its address networks, which
    /// no route of the mesh may overlap, or `None` if they could not be read:
    /// the last ones stay, and before the first ones nothing is routed.
    pub async fn network_changed(&mut self, local: Option<Vec<(std::net::IpAddr, u8)>>) {
        if let Some(local) = local {
            self.device.set_local(local);
        }
        if let Some(running) = &self.running {
            let _ = running.jobs.send(Job::NetworkChanged).await;
        }
    }

    /// The `dns` section changed.
    pub fn set_dns(&self, dns: DnsSettings) {
        if let Some(running) = &self.running {
            let _ = running.dns.send(dns);
        }
    }

    /// The network's `native` status (agent contract §7.8).
    pub async fn status(&self) -> NativeStatus {
        let exit = self.running.as_ref().and_then(|running| {
            let exit = running.exit.lock().unwrap_or_else(PoisonError::into_inner);
            exit.clone()
        });
        let rejected = || {
            self.graphs
                .rejected
                .then(|| failure("graph_rejected", ""))
                .flatten()
        };
        if let Some(engine) = self.target().engine {
            if let Some(mut status) = exchange::running_status(&engine).await {
                status.failure = status.failure.or_else(rejected);
                return status;
            }
        }
        let stored = Stored::read(&self.config.dir);
        let active = NetworkState::open(&self.config.dir)
            .and_then(|state| state.plane())
            .map(|plane| plane.is_active());
        let (state, broken) = match active {
            Ok(false) => (NativeState::Preparing, None),
            // Active without an engine.
            Ok(true) => (NativeState::Failed, None),
            Err(_) => (NativeState::Failed, failure("state_unreadable", "")),
        };
        let ended = exit.and_then(|detail| failure("engine_stopped", &detail));
        NativeStatus {
            state,
            failure: broken
                .or(ended)
                .or_else(rejected)
                .or_else(|| stored.missing()),
            certificate: stored.certificate,
            graph: stored.graph,
            peers: Vec::new(),
        }
    }
}
