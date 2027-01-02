//! The native networks of the process, which like the mesh engine outlive a
//! runtime: their engines, the private stacks over their packet ports, what
//! the routing and the tunnel DNS read, and the `native` status. Everything
//! asynchronous runs on one thread here; the callers are synchronous.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, PoisonError, RwLock};
use std::time::Duration;

use mesh_native_engine::engine::{Policy, PublishedNames, INTERFACE_MTU};
use mesh_native_engine::exchange::failure;
use mesh_native_engine::state::{give_up_plane, supply_keys};
use outbound_mesh::control_device::{NativeFailure, NativeState, NativeStatus};
use outbound_mesh::dns::Names;
use outbound_mesh::native_control::{parse_network_id, NativeSection};
use outbound_mesh::outbound::name_book::OutsideNames;
use outbound_mesh::outbound::{Instance, MeshOutbound};
use outbound_mesh::{IpNet, MeshSettings};
use serde_json::{json, Value};
use tokio::runtime::Handle;
use tokio::sync::Mutex;

use super::rows::{Keys, Wanted};
use super::tunnel::Device;
use super::{NativeMeshConfig, NativeMeshNetwork};
use crate::protect::{path_generation, path_moved};

/// Longest a caller waits for the thread of the networks.
const ANSWER: Duration = Duration::from_secs(30);

static HUB: Mutex<Hub> = Mutex::const_new(Hub::new());
/// The active networks, as the routing and DNS read them.
static TABLE: RwLock<Vec<Route>> = RwLock::new(Vec::new());
static WORKER: OnceLock<Option<Handle>> = OnceLock::new();
/// The runtime that last started or configured the networks: only its stop
/// ends them, not the late stop of one it replaced.
static OWNER: AtomicU64 = AtomicU64::new(0);

/// An active network. Without an instance it still claims its addresses, so
/// that nothing for them leaves by another outbound.
#[derive(Clone)]
struct Route {
    name: String,
    own: Vec<IpAddr>,
    subnets: Vec<IpNet>,
    device: Device,
    names: PublishedNames,
    /// Claimed without an instance too; `None` with names off.
    claimed: Option<OutsideNames>,
    instance: Option<Arc<Instance>>,
}

impl Route {
    fn routes(&self) -> Vec<IpNet> {
        let mut routes = self.subnets.clone();
        for (network, prefix) in self.device.routes() {
            if let Some(net) = IpNet::new(network, prefix) {
                if !routes.contains(&net) {
                    routes.push(net);
                }
            }
        }
        routes
    }

    fn names(&self) -> Option<Arc<Names>> {
        self.instance.as_ref()?;
        let names = self.names.lock().unwrap_or_else(PoisonError::into_inner);
        names.clone()
    }
}

struct Entry {
    network: NativeMeshNetwork,
    network_id: [u8; 16],
    dir: PathBuf,
    listen_port: u16,
    active: bool,
    settings: MeshSettings,
    keys: Keys,
    instance: Option<Arc<Instance>>,
    /// The socket path the running engine's sockets were made on.
    path: u64,
    failure: Option<NativeFailure>,
}

struct Hub {
    /// By row id.
    entries: BTreeMap<String, Entry>,
    /// What the status last reported, and its version.
    published: (Vec<IpNet>, Vec<String>),
    version: u64,
    /// The tunnel of [`OWNER`] runs. Otherwise no engine may: the VPN is off.
    live: bool,
}

impl Hub {
    const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            published: (Vec::new(), Vec::new()),
            version: 0,
            live: false,
        }
    }

    /// Makes [`TABLE`] that of the active entries.
    fn publish(&self) {
        let routes = self
            .entries
            .values()
            .filter(|entry| entry.active)
            .map(|entry| Route {
                name: entry.settings.network_name.clone(),
                own: entry.settings.local_addresses(),
                subnets: entry.settings.virtual_subnets(),
                device: entry.network.device(),
                names: entry.network.names(),
                claimed: OutsideNames::of(&entry.settings),
                instance: entry.instance.clone(),
            })
            .collect();
        *TABLE.write().unwrap_or_else(PoisonError::into_inner) = routes;
    }

    async fn start_all(&mut self) {
        for entry in self.entries.values_mut() {
            entry.start().await;
        }
        self.publish();
    }
}

fn local(settings: &MeshSettings) -> Option<Vec<(IpAddr, u8)>> {
    let networks = crate::mesh::local_networks(&settings.local_addresses())?;
    let networks = networks.iter().map(|net| (net.address(), net.prefix()));
    Some(networks.collect())
}

/// A setting the native plane does not carry.
fn unsupported(settings: &MeshSettings) -> Option<&'static str> {
    if !settings.advertise_subnets.is_empty() {
        Some("subnets")
    } else if !settings.host_groups.is_empty() {
        Some("host_groups")
    } else if !settings.paths.is_empty() || settings.waypoint_relay {
        Some("paths")
    } else {
        None
    }
}

impl Entry {
    /// Ends the engine and the stack; the stored plane stays.
    async fn halt(&mut self) {
        self.network.stop().await;
        if let Some(instance) = self.instance.take() {
            instance.retire();
        }
    }

    /// Runs the engine of an active network that does not run.
    async fn start(&mut self) {
        if !self.active || self.instance.is_some() {
            return;
        }
        self.failure = None;
        // Stored even if the engine cannot run: no later configuration may
        // put the network back on the compatibility plane by omission.
        if let Err(error) = self.network.activate() {
            self.failure = failure("engine_stopped", &error.to_string());
            return;
        }
        // `status` reports it.
        if unsupported(&self.settings).is_some() {
            return;
        }
        self.path = path_generation();
        self.network.network_changed(local(&self.settings)).await;
        let started = self.network.start(&self.settings, self.listen_port).await;
        let port = match started {
            Ok(port) => port,
            Err(error) => {
                self.failure = failure("engine_stopped", &error.to_string());
                return;
            }
        };
        let mut settings = self.settings.clone();
        settings.mtu = settings.mtu.min(INTERFACE_MTU);
        let stack =
            Instance::over_channels(settings, port.to_mesh, port.from_mesh, &Handle::current());
        match stack {
            Ok(instance) => self.instance = Some(instance),
            Err(error) => {
                self.failure = failure("engine_stopped", &error.to_string());
                self.network.stop().await;
            }
        }
    }

    /// Whether the running engine can stay with `next`.
    fn keeps(&self, next: &Wanted) -> bool {
        self.keys == next.keys
            && self.settings.network_name == next.settings.network_name
            && self.settings.instance_id == next.settings.instance_id
            && self.settings.address == next.settings.address
            && self.settings.address_v6 == next.settings.address_v6
            && Policy::of(&self.settings) == Policy::of(&next.settings)
            && unsupported(&self.settings) == unsupported(&next.settings)
    }

    async fn status(&self) -> NativeStatus {
        let mut status = self.network.status().await;
        // While preparing too, so that Control does not switch a network to
        // a plane that would not carry it (agent contract §7.3).
        let unsupported =
            unsupported(&self.settings).and_then(|what| failure("feature_unsupported", what));
        if !self.active {
            status.state = NativeState::Preparing;
        } else if let Some(failure) = self.failure.as_ref().or(unsupported.as_ref()) {
            status.state = NativeState::Failed;
            status.failure = Some(failure.clone());
        }
        status.failure = unsupported.or(status.failure);
        status
    }
}

/// The directory of a row's network.
fn directory(wanted: &Wanted, network_id: [u8; 16]) -> PathBuf {
    let id: String = network_id
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    wanted.dir.join(id)
}

fn entry(wanted: Wanted) -> Option<Entry> {
    let (network, active) = match wanted.section {
        NativeSection::Active(network) => (network, true),
        NativeSection::Preparing(network) => (network, false),
        NativeSection::Off => return None,
    };
    let dir = directory(&wanted, network.network_id);
    let config = NativeMeshConfig {
        dir: dir.clone(),
        network_id: network.network_id,
        instance_id: wanted.settings.instance_id.clone().unwrap_or_default(),
        // No platform tells a client when its clock was last synchronized
        // (§11.4 point 3): the bounds for an unproven clock apply.
        clock_reliable: || false,
    };
    Some(Entry {
        network: NativeMeshNetwork::new(config),
        network_id: network.network_id,
        dir,
        listen_port: network.listen_port,
        active,
        settings: wanted.settings,
        keys: wanted.keys,
        instance: None,
        path: 0,
        failure: None,
    })
}

/// Gives the planes of a switched off row back: every network it had.
fn give_up(row: &Path) -> std::io::Result<()> {
    let networks = match std::fs::read_dir(row) {
        Ok(networks) => networks,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    for network in networks {
        give_up_plane(&network?.path())?;
    }
    Ok(())
}

/// Gives the row's keys to the state of its network; no engine of it runs.
fn take_keys(row: &Wanted) -> Result<(), String> {
    let network = match row.section {
        NativeSection::Active(network) | NativeSection::Preparing(network) => network,
        NativeSection::Off => return give_up(&row.dir).map_err(|error| error.to_string()),
    };
    // The owner-only directory of the network is made inside this one.
    std::fs::create_dir_all(&row.dir).map_err(|error| error.to_string())?;
    let dir = directory(row, network.network_id);
    let previous = row.keys.previous.as_ref();
    let previous = previous.map(|(static_key, sign_seed)| (&**static_key, &**sign_seed));
    supply_keys(&dir, &row.keys.static_key, &row.keys.sign_seed, previous)
        .map_err(|error| error.to_string())
}

/// Before the compatibility networks of a generation are applied: stops every
/// engine that the generation does not leave running as it is, so that the
/// two planes of one network never run together.
async fn stop_for(wanted: &[Wanted]) -> Result<(), String> {
    let mut hub = HUB.lock().await;
    let ids: BTreeSet<&str> = wanted.iter().map(|row| row.id.as_str()).collect();
    for (id, entry) in &mut hub.entries {
        if !ids.contains(id.as_str()) {
            entry.halt().await;
        }
    }
    for row in wanted {
        if let Some(entry) = hub.entries.get_mut(&row.id) {
            let stays = matches!(row.section, NativeSection::Active(network)
                if entry.network_id == network.network_id && entry.keeps(row));
            if !stays {
                entry.halt().await;
            }
        }
        take_keys(row)?;
        if row.section == NativeSection::Off {
            hub.entries.remove(&row.id);
        }
    }
    hub.publish();
    Ok(())
}

/// Once the compatibility networks took the generation: the native ones.
async fn start_for(wanted: Vec<Wanted>) {
    let mut hub = HUB.lock().await;
    hub.live = true;
    let ids: BTreeSet<String> = wanted.iter().map(|row| row.id.clone()).collect();
    hub.entries.retain(|id, _| ids.contains(id));
    for row in wanted {
        if row.section == NativeSection::Off {
            continue;
        }
        let active = matches!(row.section, NativeSection::Active(_));
        let network_id = match row.section {
            NativeSection::Active(network) | NativeSection::Preparing(network) => {
                network.network_id
            }
            NativeSection::Off => continue,
        };
        let held = hub.entries.get_mut(&row.id).filter(|entry| {
            entry.network_id == network_id
                && entry.dir == directory(&row, network_id)
                && entry.keeps(&row)
        });
        if let Some(held) = held {
            held.active = active;
            held.network.set_dns(row.settings.dns.clone());
            held.settings = row.settings;
            held.start().await;
            continue;
        }
        if let Some(mut old) = hub.entries.remove(&row.id) {
            old.halt().await;
        }
        let id = row.id.clone();
        if let Some(mut made) = entry(row) {
            made.start().await;
            hub.entries.insert(id, made);
        }
    }
    hub.publish();
}

async fn command_for(name: String, request: Vec<u8>) -> Value {
    let value: Option<Value> = serde_json::from_slice(&request).ok();
    let id = value
        .as_ref()
        .and_then(|value| value["network_id"].as_str())
        .and_then(|text| parse_network_id(text).ok());
    let mut hub = HUB.lock().await;
    let entry = hub
        .entries
        .values_mut()
        .find(|entry| Some(entry.network_id) == id);
    let answer = match entry {
        Some(entry) => entry.network.command(&name, &request).await,
        None => None,
    };
    answer.unwrap_or_else(
        || json!({"ok": false, "error": {"code": "not_found", "detail": "unknown network"}}),
    )
}

/// What `mesh_status` adds for the native networks.
#[derive(Default)]
pub(crate) struct Report {
    /// Network name and `native` status.
    pub networks: Vec<(String, NativeStatus)>,
    pub routes: Vec<IpNet>,
    pub domains: Vec<String>,
    /// Moves when `routes` or `domains` do.
    pub version: u64,
}

async fn report_for() -> Report {
    let mut hub = HUB.lock().await;
    let mut report = Report::default();
    for entry in hub.entries.values_mut() {
        if entry.instance.is_some() && !entry.network.device().knows_local() {
            entry.network.network_changed(local(&entry.settings)).await;
        }
        let status = entry.status().await;
        report
            .networks
            .push((entry.settings.network_name.clone(), status));
    }
    hub.publish();
    report.routes = routes();
    report.domains = match_domains();
    let now = (report.routes.clone(), report.domains.clone());
    if hub.published != now {
        hub.published = now;
        hub.version += 1;
    }
    report.version = hub.version;
    report
}

async fn resume_all() {
    let mut hub = HUB.lock().await;
    hub.live = true;
    hub.start_all().await;
}

/// After a generation that was refused once its engines had stopped.
async fn restore_all() {
    let mut hub = HUB.lock().await;
    if hub.live {
        hub.start_all().await;
    }
}

async fn halt_all(forget: bool) {
    let mut hub = HUB.lock().await;
    hub.live = false;
    for entry in hub.entries.values_mut() {
        entry.halt().await;
    }
    if forget {
        hub.entries.clear();
    }
    hub.publish();
}

async fn changed() {
    let mut hub = HUB.lock().await;
    if !hub.live {
        return;
    }
    for entry in hub.entries.values_mut() {
        let ended = entry
            .instance
            .as_ref()
            .is_some_and(|instance| !instance.state().0);
        if ended {
            entry.halt().await;
        }
        if entry.instance.is_none() {
            entry.start().await;
        } else if entry.path != path_generation() {
            // The sockets stay on the path they were made on.
            entry.halt().await;
            entry.start().await;
        } else {
            entry.network.network_changed(local(&entry.settings)).await;
        }
    }
    hub.publish();
}

/// Moves the engines to new sockets when the host pins sockets to another
/// interface, which it may say after the network change itself.
async fn follow_path() {
    let mut seen = path_generation();
    loop {
        seen = path_moved(seen).await;
        changed().await;
    }
}

fn worker() -> Option<&'static Handle> {
    let made = WORKER.get_or_init(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .ok()?;
        let handle = runtime.handle().clone();
        std::thread::Builder::new()
            .name("mesh-native-hub".to_owned())
            .spawn(move || runtime.block_on(std::future::pending::<()>()))
            .ok()?;
        handle.spawn(follow_path());
        Some(handle)
    });
    made.as_ref()
}

/// Runs `future` on the thread of the networks and waits for it.
fn on<T: Send + 'static>(future: impl Future<Output = T> + Send + 'static) -> Option<T> {
    let (done, answer) = std::sync::mpsc::sync_channel(1);
    worker()?.spawn(async move {
        let _ = done.send(future.await);
    });
    answer.recv_timeout(ANSWER).ok()
}

/// Whether there ever was a native network.
fn used() -> bool {
    WORKER.get().is_some()
}

pub(crate) fn before_generation(wanted: Vec<Wanted>) -> Result<(), String> {
    on(async move { stop_for(&wanted).await })
        .unwrap_or_else(|| Err("the native networks did not answer".to_owned()))
}

/// The generation was refused after [`before_generation`]: what it stopped
/// runs again.
pub(crate) fn restore() {
    on(restore_all());
}

pub(crate) fn after_generation(owner: u64, wanted: Vec<Wanted>) {
    OWNER.store(owner, Ordering::SeqCst);
    on(start_for(wanted));
}

pub(crate) fn command(name: &str, request: &[u8]) -> Value {
    let answer = on(command_for(name.to_owned(), request.to_vec()));
    answer.unwrap_or_else(
        || json!({"ok": false, "error": {"code": "internal", "detail": "the native networks did not answer"}}),
    )
}

pub(crate) fn report() -> Option<Report> {
    used().then(|| on(report_for())).flatten()
}

/// The tunnel of `owner` started: its engines run again.
pub(crate) fn resume(owner: u64) {
    OWNER.store(owner, Ordering::SeqCst);
    if used() {
        on(resume_all());
    }
}

/// The tunnel of `owner` stopped.
pub(crate) fn release(owner: u64) {
    if used() && OWNER.load(Ordering::SeqCst) == owner {
        on(halt_all(false));
    }
}

/// The user closed the VPN of `owner`.
pub(crate) fn close(owner: u64) {
    if used() && OWNER.load(Ordering::SeqCst) == owner {
        on(halt_all(true));
    }
}

/// The device's network changed.
pub(crate) fn network_changed() {
    if used() {
        on(changed());
    }
}

fn table() -> Vec<Route> {
    TABLE.read().unwrap_or_else(PoisonError::into_inner).clone()
}

/// Whether an active native network has this name: its compatibility network
/// must not run.
pub(crate) fn holds(name: &str) -> bool {
    table().iter().any(|route| route.name == name)
}

/// The native network that routes `address`, and its outbound; `None` for the
/// outbound of a network that cannot carry anything now.
pub(crate) fn route_for(address: IpAddr) -> Option<(String, Option<MeshOutbound>)> {
    table().into_iter().find_map(|route| {
        let routes = route.routes();
        if route.own.contains(&address) || !routes.iter().any(|net| net.contains(address)) {
            return None;
        }
        let names = route.names();
        let outbound = route.instance.as_ref().map(|instance| {
            instance.set_reachable(routes, names);
            MeshOutbound::from_instance(Arc::clone(instance))
        });
        Some((route.name, outbound))
    })
}

/// Every address the native networks claim.
fn routes() -> Vec<IpNet> {
    let mut routes = Vec::new();
    for route in table() {
        for net in route.routes() {
            if !routes.contains(&net) {
                routes.push(net);
            }
        }
    }
    routes
}

/// What every active native network claims among the intranet names, with the
/// names its engine publishes.
pub(crate) fn claimed_names() -> Vec<OutsideNames> {
    table()
        .iter()
        .filter_map(|route| Some(route.claimed.as_ref()?.with(route.names())))
        .collect()
}

fn match_domains() -> Vec<String> {
    let mut domains = Vec::new();
    for domain in claimed_names().iter().flat_map(OutsideNames::domains) {
        if !domains.contains(&domain) {
            domains.push(domain);
        }
    }
    domains
}
