//! The native plane of the managed networks (feature `mesh-native`;
//! `docs/protocols/mesh-native.md` §13.9, agent contract §7): which plane each
//! network of a configuration runs, and the engine of each active one.
//!
//! The order is that of §13.9. [`plan`] only reads, while the networks still
//! run. What leaves or changes its plane is then stopped, and [`start`] acts on
//! the stored plane: a network becomes native once its compatibility network
//! has stopped, and goes back only after its engine has ended.
//!
//! `ManagedMesh::features` does not list `mesh_native_protocol_v1` yet, so the
//! control plane sends no section.
//! TODO(kalijerry, once two engines pass traffic end to end): list it.

mod control;
mod system;

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use mesh_native_engine::engine::{DnsFeed, EngineError, PlaneGate, Policy, PublishedNames};
use mesh_native_engine::exchange::Graphs;
use mesh_native_engine::runner::{self, Boot, Job, Spawned, StartError};
use mesh_native_engine::state::{write, NetworkState, StateError};
use mesh_native_engine::{NativeState, PlaneChange};
use outbound_mesh::config::MeshSettings;
use outbound_mesh::dns::DnsSettings;
use outbound_mesh::native_control::{NativeNetwork, NativeSection};
use outbound_mesh::status::{FailureCode, ManagedNetwork, ManagedNetworkStatus, NetworkFailure};
use outbound_mesh::IpNet;
use tokio::sync::{mpsc, oneshot, watch};

use self::system::{clock_reliable, SystemTunnel};
use super::{file_stem, lock, refusal, report, subnets, Inner, Instance, State, INTERFACE_PREFIX};

/// The section a network was last configured with, beside its state: a
/// configuration without one does not move an active network (§13.9).
const SECTION: &str = "section.json";

pub(super) type Sections = BTreeMap<String, NativeSection>;

/// The native side of the managed networks, by tag.
#[derive(Default)]
pub(super) struct Planes {
    /// The sections of the configuration that is handed over next.
    delivered: Mutex<Sections>,
    /// The sections of the configuration being applied.
    sections: Mutex<Sections>,
    networks: Mutex<BTreeMap<String, Entry>>,
}

/// A network that has or had a native section.
struct Entry {
    dir: PathBuf,
    network: NativeNetwork,
    /// The plane the network should be in.
    wanted: NativeState,
    /// The state of the configuration; `None` when it has no section.
    requested: Option<NativeState>,
    /// Why the stored state cannot be read: neither plane starts, unless the
    /// control plane says `off`.
    broken: Option<String>,
    /// The section could not be written down.
    unsaved: bool,
    /// A setting the native plane does not carry. Reported as a failure, so
    /// that a preparing network is not switched over (§13.9).
    unsupported: Option<&'static str>,
    port_busy: bool,
    /// The fixed port, held while preparing (§13.9).
    reserved: Option<Reservation>,
    /// The running engine's jobs.
    engine: Option<mpsc::WeakSender<Job>>,
    /// The graph delivery in progress.
    graphs: Graphs,
}

/// The listen port of a network that is not native yet: a port in use shows
/// before the switch. Nothing is read or answered.
struct Reservation {
    port: u16,
    _udp: UdpSocket,
    _tcp: TcpListener,
}

impl Reservation {
    fn bind(port: u16) -> Option<Self> {
        // The IPv6 socket of Linux takes IPv4 too.
        let udp = UdpSocket::bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)))
            .or_else(|_| UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))))
            .ok()?;
        let tcp = TcpListener::bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)))
            .or_else(|_| TcpListener::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))))
            .ok()?;
        Some(Self {
            port,
            _udp: udp,
            _tcp: tcp,
        })
    }
}

fn save_section(dir: &Path, network: &NativeNetwork) -> std::io::Result<()> {
    if load_section(dir).as_ref() == Some(network) {
        return Ok(());
    }
    write(dir, SECTION, &serde_json::to_vec(network)?)
}

fn load_section(dir: &Path) -> Option<NativeNetwork> {
    serde_json::from_slice(&std::fs::read(dir.join(SECTION)).ok()?).ok()
}

/// What of `settings` the native plane does not carry yet.
fn unsupported(settings: &MeshSettings) -> Option<&'static str> {
    if !settings.advertise_subnets.is_empty() {
        Some("subnets")
    } else if !settings.host_groups.is_empty() {
        Some("host_groups")
    } else if settings.external_bridge.is_some() {
        Some("external_bridge")
    } else if !settings.paths.is_empty() || settings.waypoint_relay {
        Some("paths")
    } else {
        None
    }
}

impl Entry {
    /// `None` for a network that never had the native protocol.
    fn new(
        dir: PathBuf,
        section: Option<NativeSection>,
        old: Option<Self>,
        settings: &MeshSettings,
    ) -> Option<Self> {
        let (requested, received) = match section {
            None => (None, None),
            Some(NativeSection::Off) => (Some(NativeState::Off), None),
            Some(NativeSection::Preparing(network)) => {
                (Some(NativeState::Preparing), Some(network))
            }
            Some(NativeSection::Active(network)) => (Some(NativeState::Active), Some(network)),
        };
        if received.is_none() && !dir.exists() {
            return None;
        }
        let mut broken = None;
        let stored = match NetworkState::open(&dir).and_then(|state| state.plane()) {
            Ok(plane) => plane.is_active(),
            Err(error) => {
                broken = Some(error.to_string());
                false
            }
        };
        // Only a later configuration without the section needs the file: a
        // failure is reported and stops no network.
        let unsaved = received
            .as_ref()
            .filter(|_| broken.is_none())
            .is_some_and(|network| save_section(&dir, network).is_err());
        let network = match received.or_else(|| load_section(&dir)) {
            Some(network) => network,
            None => {
                if stored {
                    broken.get_or_insert_with(|| "native section is lost".to_owned());
                }
                broken.as_ref()?;
                NativeNetwork {
                    network_id: [0; 16],
                    ca_key_hash: [0; 32],
                    listen_port: 0,
                }
            }
        };
        let wanted = match requested {
            Some(NativeState::Off) => NativeState::Off,
            Some(NativeState::Active) => NativeState::Active,
            // Only `off` leaves the active state.
            _ if stored => NativeState::Active,
            Some(NativeState::Preparing) => NativeState::Preparing,
            None => NativeState::Off,
        };
        let (reserved, engine, graphs) = match old {
            Some(old) => (old.reserved, old.engine, old.graphs),
            None => (None, None, Graphs::default()),
        };
        let port = network.listen_port;
        let reserve = wanted == NativeState::Preparing && port != 0;
        let reserved = reserved.filter(|held| reserve && held.port == port);
        let reserved = reserved.or_else(|| reserve.then(|| Reservation::bind(port)).flatten());
        Some(Self {
            port_busy: reserve && reserved.is_none(),
            unsupported: unsupported(settings).filter(|_| wanted != NativeState::Off),
            dir,
            network,
            wanted,
            requested,
            broken,
            unsaved,
            reserved,
            engine,
            graphs,
        })
    }

    /// Why neither plane may run. An explicit `off` is the way out of a native
    /// plane that does not work and waits for nothing (§13.9).
    fn blocked(&self) -> Option<&str> {
        self.broken
            .as_deref()
            .filter(|_| self.requested != Some(NativeState::Off))
    }
}

/// The sections that came with the configuration handed over now. They stay
/// with it while it waits for its turn: a later one may be handed over before.
pub(super) fn take_sections(inner: &Inner) -> Sections {
    std::mem::take(&mut *lock(&inner.native.delivered))
}

/// It is the turn of the configuration `sections` came with.
pub(super) fn use_sections(inner: &Inner, sections: Sections) {
    *lock(&inner.native.sections) = sections;
}

/// Takes the plane of every network of a configuration.
pub(super) fn plan(inner: &Inner, wanted: &[ManagedNetwork]) {
    let mut sections = std::mem::take(&mut *lock(&inner.native.sections));
    let mut networks = lock(&inner.native.networks);
    let mut previous = std::mem::take(&mut *networks);
    for network in wanted {
        let dir = inner
            .dir
            .join("native")
            .join(file_stem(&network.settings.network_name));
        let section = sections.remove(&network.tag);
        let old = previous.remove(&network.tag).filter(|old| old.dir == dir);
        if let Some(entry) = Entry::new(dir, section, old, &network.settings) {
            networks.insert(network.tag.clone(), entry);
        }
    }
}

/// Whether the running `instance` stays, in whichever plane it is.
pub(super) fn keep_plane(
    inner: &Inner,
    tag: &str,
    instance: &mut Instance,
    settings: &MeshSettings,
) -> bool {
    let native = lock(&inner.native.networks)
        .get(tag)
        .filter(|entry| entry.wanted == NativeState::Active || entry.blocked().is_some())
        .map(|entry| (entry.network, entry.blocked().is_some()));
    match (&instance.state, native) {
        (State::Native(running), Some((network, false))) => {
            // The state directory goes by the name.
            let same = running.alive()
                && instance.settings.network_name == settings.network_name
                && running.network.network_id == network.network_id
                && running.network.listen_port == network.listen_port
                && instance.settings.address == settings.address
                && instance.settings.address_v6 == settings.address_v6
                // The engine takes these at its start only.
                && Policy::of(&instance.settings) == Policy::of(settings);
            if same {
                if instance.settings.dns != settings.dns {
                    let _ = running.dns.send(settings.dns.clone());
                }
                instance.settings = settings.clone();
            }
            same
        }
        (State::Native(_), _) | (_, Some(_)) => false,
        (_, None) => super::keep(instance, settings),
    }
}

/// Moves the stored plane where `wanted` says, with no plane running.
fn move_plane(
    dir: &Path,
    wanted: NativeState,
    requested: Option<NativeState>,
) -> Result<(), StateError> {
    let state = NetworkState::open(dir)?;
    let mut gate = PlaneGate::open(&state)?;
    if wanted == NativeState::Active {
        // Stored before the engine first runs.
        gate.request(Some(NativeState::Active))?;
    } else if gate.request(requested)? == PlaneChange::Deactivate {
        gate.stopped()?;
    }
    Ok(())
}

/// Starts the network `tag` if it is not to run on the compatibility plane:
/// its engine, or why neither plane runs. `None`: the compatibility network
/// starts.
pub(super) async fn start(
    inner: &Inner,
    tag: &str,
    settings: &MeshSettings,
    taken: &mut Vec<String>,
    occupied: &[IpNet],
) -> Option<State> {
    let (dir, network, wanted, requested, blocked) = {
        let networks = lock(&inner.native.networks);
        let entry = networks.get(tag)?;
        (
            entry.dir.clone(),
            entry.network,
            entry.wanted,
            entry.requested,
            entry.blocked().map(str::to_owned),
        )
    };
    let refused = |code, detail| Some(State::Refused(code, detail));
    if let Some(detail) = blocked {
        return refused(FailureCode::StartRefused, detail);
    }
    if let Err(error) = move_plane(&dir, wanted, requested) {
        if requested == Some(NativeState::Off) {
            // No engine runs, and the next `off` tries again.
            crate::serve::warn("native", &error.to_string());
            return None;
        }
        return refused(FailureCode::StartRefused, error.to_string());
    }
    if wanted != NativeState::Active {
        return None;
    }
    if let Some((code, detail)) = subnets::clash(settings, occupied) {
        return refused(code, detail);
    }
    if settings.auto_pending(true) {
        let detail = "the native plane needs a fixed virtual address";
        return refused(FailureCode::StartRefused, detail.to_owned());
    }
    let address = match crate::auto_host::interface_addresses(settings) {
        Ok(address) => address,
        Err((code, detail)) => return refused(code, detail),
    };
    let interface = (0..)
        .map(|n| format!("{INTERFACE_PREFIX}{n}"))
        .find(|name| !taken.contains(name))
        .unwrap_or_default();
    let (dns, dns_updates) = watch::channel(settings.dns.clone());
    let names = PublishedNames::default();
    let boot = Boot {
        dns: DnsFeed {
            settings: dns_updates,
            virtual_subnets: settings.virtual_subnets(),
            local_addresses: settings.local_addresses(),
            published: Arc::clone(&names),
        },
        policy: Policy::of(settings),
        dir,
        listen_port: network.listen_port,
        clock_reliable,
    };
    let what = format!("interface {interface}");
    let tunnel = move || SystemTunnel::create(&interface, address);
    let Spawned {
        jobs,
        ready,
        done,
        exit,
    } = match runner::spawn(boot, tunnel) {
        Ok(spawned) => spawned,
        Err(error) => return refused(FailureCode::StartRefused, error.to_string()),
    };
    let name = match ready.await {
        Ok(Ok(name)) => name,
        Ok(Err(error)) => {
            let (code, detail) = start_failure(&what, &error);
            if let Some(entry) = lock(&inner.native.networks).get_mut(tag) {
                entry.port_busy = code == FailureCode::PortInUse;
            }
            return refused(code, detail);
        }
        Err(_) => {
            let detail = "the native engine did not start".to_owned();
            return refused(FailureCode::StartRefused, detail);
        }
    };
    if let Some(entry) = lock(&inner.native.networks).get_mut(tag) {
        entry.engine = Some(jobs.downgrade());
    }
    taken.push(name.clone());
    Some(State::Native(Box::new(Running {
        interface: name,
        network,
        dns,
        names,
        jobs,
        done,
        exit,
    })))
}

/// How the start of an engine failed; `what` names its interface.
fn start_failure(what: &str, error: &StartError) -> (FailureCode, String) {
    match error {
        StartError::Tunnel(error) => refusal(what, error, FailureCode::TunInUse),
        StartError::Engine(EngineError::Port(error)) => {
            refusal("listen", error, FailureCode::PortInUse)
        }
        _ => (FailureCode::StartRefused, error.to_string()),
    }
}

/// A running engine, on a thread of its own.
pub(super) struct Running {
    interface: String,
    network: NativeNetwork,
    /// The `dns` section, handed to the running engine.
    dns: watch::Sender<DnsSettings>,
    /// The engine's name list.
    names: PublishedNames,
    /// Dropping it stops the engine.
    jobs: mpsc::Sender<Job>,
    /// Ends with the thread.
    done: oneshot::Receiver<()>,
    /// Why the engine ended on its own, once it has.
    exit: Arc<Mutex<Option<String>>>,
}

impl Running {
    fn alive(&self) -> bool {
        !self.jobs.is_closed()
    }

    pub(super) fn interface(&self) -> &str {
        &self.interface
    }

    /// Returns once the engine has ended and released its port.
    pub(super) async fn stop(self) {
        let _ = self.jobs.send(Job::Stop).await;
        let _ = self.done.await;
    }

    /// The members and the certificate are in the `native` status.
    pub(super) fn describe(&self, status: &mut ManagedNetworkStatus, settings: &MeshSettings) {
        if let Some(exit) = lock(&self.exit).clone() {
            status.error.clone_from(&exit);
            status.failure = Some(NetworkFailure {
                code: FailureCode::StartRefused,
                detail: exit,
            });
        } else if !self.alive() {
            status.error = "stopped".to_owned();
        } else {
            status.running = true;
            status.address = Some(settings.address);
            let names = lock(&self.names).clone();
            report::name_status(status, settings, names.as_deref());
        }
        status.external_bridge = Some(None);
    }
}

#[cfg(test)]
mod tests;
