//! `run`: the node itself. Reads the mesh configuration the importer or the
//! panel wrote, binds the listeners, creates the virtual interface and runs
//! the mesh module's socket driver until SIGTERM or SIGINT.
//!
//! Exit codes: 0 stopped by a signal, 2 configuration, 3 a port or the
//! interface is taken (another program still runs), 1 anything else.

use std::collections::HashSet;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use outbound_mesh::config::{
    encode_key, CustomPath, HostGroupUpdate, NetworkKind, PathTarget, RoutePolicy,
};
use outbound_mesh::dns::DnsSettings;
use outbound_mesh::driver::{self, Channels, Listeners, Snapshot};
use outbound_mesh::secure::noise::{KeyPair, LEN};
use outbound_mesh::waypoint::Reason;
use outbound_mesh::{IpNet, MeshConfig, MeshSettings};
use ring::rand::SystemRandom;
#[cfg(unix)]
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::{mpsc, watch};
use zeroize::Zeroizing;

pub(crate) use outbound_mesh::claims::HostRoutes;

use crate::host_routes;
use crate::tun::{self, Tun};

/// Interface name when the configuration names none.
pub const DEFAULT_INTERFACE: &str = "anixmesh0";

/// Packets queued between the interface and the driver in each direction.
const QUEUE: usize = 256;

/// How often the networks of the other interfaces are read again.
const LOCAL_NETWORKS_EVERY: Duration = Duration::from_secs(30);

/// How soon the interfaces are read again while they could not be read
/// yet: no subnet is installed until then.
const LOCAL_NETWORKS_RETRY: Duration = Duration::from_secs(5);

/// How long one read of the interfaces, or of the routes, may take.
const SCAN_TIMEOUT: Duration = Duration::from_secs(10);

/// The networks of the other interfaces (spec §15.4). Our own mesh
/// interfaces, and `device`, are left out.
fn read_local_networks(device: &str) -> io::Result<Vec<IpNet>> {
    let own = |name: &str| host_routes::is_own_interface(name, &[device]);
    Ok(tun::local_networks(own)?
        .into_iter()
        .filter_map(|(address, prefix)| IpNet::new(address, prefix))
        .collect())
}

/// Clears a read's busy flag when the read ends, however it ends.
struct Reading(Arc<AtomicBool>);

impl Drop for Reading {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Runs `read` off the packet loop, unless the previous read behind `busy`
/// still runs (a blocking read goes on past its timeout). `None` when
/// skipped, failed or longer than [`SCAN_TIMEOUT`].
async fn read_off_loop<T: Send + 'static>(
    busy: &Arc<AtomicBool>,
    what: &str,
    read: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> Option<T> {
    if busy.swap(true, Ordering::AcqRel) {
        warn(what, "the previous read is still running");
        return None;
    }
    let reading = Reading(busy.clone());
    let task = tokio::task::spawn_blocking(move || {
        let _reading = reading;
        read()
    });
    match tokio::time::timeout(SCAN_TIMEOUT, task).await {
        Ok(Ok(Ok(found))) => Some(found),
        Ok(Ok(Err(error))) => {
            warn(what, &error.to_string());
            None
        }
        Ok(Err(error)) => {
            warn(what, &error.to_string());
            None
        }
        Err(_) => {
            warn(what, "the read timed out");
            None
        }
    }
}

/// What the host reaches without the mesh: the networks of the other
/// interfaces, and the routes of other mesh programs as the system selects
/// them. The two are read apart, so that the interfaces count even when
/// the routing tables cannot be read; a part that fails keeps its previous
/// result.
struct Scanner {
    device: String,
    interfaces: Arc<AtomicBool>,
    routes: Arc<AtomicBool>,
}

impl Scanner {
    fn new(device: &str) -> Self {
        Self {
            device: device.to_owned(),
            interfaces: Arc::default(),
            routes: Arc::default(),
        }
    }

    async fn interfaces(&self) -> Option<Vec<IpNet>> {
        let device = self.device.clone();
        read_off_loop(&self.interfaces, "interfaces", move || {
            read_local_networks(&device)
        })
        .await
    }

    async fn routes(&self) -> Option<Vec<IpNet>> {
        let device = self.device.clone();
        let found = read_off_loop(&self.routes, "routes", move || {
            host_routes::foreign_routes(&device)
        })
        .await?;
        if found.unchecked > 0 {
            warn(
                "routes",
                &format!(
                    "{} routes of other programs were not checked",
                    found.unchecked
                ),
            );
        }
        Some(found.routes)
    }

    async fn both(&self) -> (Option<Vec<IpNet>>, Option<Vec<IpNet>>) {
        tokio::join!(self.interfaces(), self.routes())
    }
}

/// Stores `fresh` when it differs, so that the driver wakes on changes only.
fn store<T: PartialEq>(sender: &watch::Sender<T>, fresh: T) {
    sender.send_if_modified(|current| {
        let changed = *current != fresh;
        if changed {
            *current = fresh;
        }
        changed
    });
}

/// `networks` with the routes the other networks of this process hold.
fn with_others(mut networks: Vec<IpNet>, others: Option<&(HostRoutes, String)>) -> Vec<IpNet> {
    if let Some((routes, owner)) = others {
        networks.extend(routes.others(owner));
    }
    networks
}

/// Aborts the task when dropped.
struct StopTask(tokio::task::JoinHandle<()>);

impl Drop for StopTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Routes to add and to remove to go from `installed` to `wanted`, in
/// their given order; set lookups keep it linear.
fn route_changes(installed: &[IpNet], wanted: &[IpNet]) -> (Vec<IpNet>, Vec<IpNet>) {
    let installed_set: HashSet<&IpNet> = installed.iter().collect();
    let wanted_set: HashSet<&IpNet> = wanted.iter().collect();
    let add = wanted
        .iter()
        .filter(|net| !installed_set.contains(net))
        .copied()
        .collect();
    let remove = installed
        .iter()
        .filter(|net| !wanted_set.contains(net))
        .copied()
        .collect();
    (add, remove)
}

/// Releases a network's routes in [`HostRoutes`] however its serving ends,
/// including when the task is cut off.
struct Claim {
    routes: HostRoutes,
    owner: String,
}

impl Drop for Claim {
    fn drop(&mut self) {
        self.routes.release(&self.owner);
    }
}

/// Aborts a task when dropped: the driver of a network that is cut off
/// stops with it and frees its sockets.
pub(crate) struct AbortOnDrop(pub(crate) tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Why `run` stopped.
#[derive(Debug)]
pub enum Failure {
    /// Exit code 2.
    Config(String),
    /// Exit code 3: a startup conflict (requirement R12). `conflict` is one
    /// of the codes in `docs/architecture/mesh-module.md` (exit codes).
    Busy {
        conflict: &'static str,
        detail: String,
    },
    /// Exit code 1.
    Other(String),
}

impl Failure {
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Config(_) => 2,
            Self::Busy { .. } => 3,
            Self::Other(_) => 1,
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::Config(_) => "config",
            Self::Busy { .. } => "conflict",
            Self::Other(_) => "runtime",
        }
    }

    pub fn detail(&self) -> &str {
        match self {
            Self::Config(detail) | Self::Busy { detail, .. } | Self::Other(detail) => detail,
        }
    }

    /// The conflict code of a startup conflict, `None` otherwise.
    pub fn conflict(&self) -> Option<&'static str> {
        match self {
            Self::Busy { conflict, .. } => Some(conflict),
            Self::Config(_) | Self::Other(_) => None,
        }
    }

    /// The last line written to stderr when `run` fails (exit code
    /// contract in `docs/architecture/mesh-module.md`).
    pub fn json(&self) -> serde_json::Value {
        let mut line = serde_json::json!({ "error": self.kind(), "detail": self.detail() });
        if let Some(conflict) = self.conflict() {
            line["conflict"] = serde_json::Value::from(conflict);
        }
        line
    }
}

/// Parses and validates a configuration file's text.
pub fn settings_from_json(text: &str) -> Result<MeshSettings, Failure> {
    let config: MeshConfig =
        serde_json::from_str(text).map_err(|error| Failure::Config(error.to_string()))?;
    config
        .validate()
        .map_err(|error| Failure::Config(error.into()))
}

fn busy(conflict: &'static str, what: &str, error: &io::Error) -> Failure {
    let conflict = || Failure::Busy {
        conflict,
        detail: format!("{what}: {error}"),
    };
    match error.kind() {
        io::ErrorKind::AddrInUse | io::ErrorKind::ResourceBusy => conflict(),
        // The kernel answers EBUSY for an interface another program holds.
        #[cfg(unix)]
        _ if error.raw_os_error() == Some(libc::EBUSY) => conflict(),
        _ => Failure::Other(format!("{what}: {error}")),
    }
}

fn warn(kind: &str, detail: &str) {
    eprintln!(
        "{}",
        serde_json::json!({ "warning": kind, "detail": detail })
    );
}

/// One status line for the service log; only printed when it changes.
fn status_line(snapshot: &Snapshot, interface: &str) -> String {
    serde_json::json!({
        "interface": interface,
        "peer_id": snapshot.peer_id,
        "neighbours": snapshot.neighbours,
        "reachable": snapshot.routes.len(),
        "duplicate_id": snapshot.duplicate_id,
        "static_key": snapshot.static_key.as_ref().map(encode_key),
        "not_native": snapshot.not_native,
        // The last handshake that did not complete, or unencrypted traffic
        // refused: `null` or `{"code", "address"}` (mesh-status.md,
        // "握手阶段被拒的记录"). Never carries the network secret.
        "refused": snapshot.refusal.map(|info| serde_json::json!({
            "code": info.kind.code(),
            "address": info.remote.map(|address| address.to_string()),
        })),
        "system_routes": snapshot
            .system_routes
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        // What this node advertises now, host group ranges included, and
        // the ranges it carries as standby gateway (spec §15.7).
        "advertising": snapshot
            .advertising
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        "standing_in": snapshot
            .standing_in
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        // Custom path states, as in GET /v1/mesh (mesh-status.md).
        "paths": snapshot
            .paths
            .iter()
            .map(|path| {
                serde_json::json!({
                    "id": path.id,
                    "to": match path.target {
                        PathTarget::Peer(address) => address.to_string(),
                        PathTarget::Subnet(net) => net.to_string(),
                    },
                    "via": path.via.iter().map(ToString::to_string).collect::<Vec<_>>(),
                    "state": path.state,
                    "reason": path.reason.map(Reason::as_str),
                    "unreachable": path.unreachable.map(|address| address.to_string()),
                })
            })
            .collect::<Vec<_>>(),
        // Every reachable member: how it is reached and this node's own
        // attempts to connect to it directly (mesh-status.md,
        // `members[].direct`). No latency: it would change every line.
        "members": snapshot
            .members
            .iter()
            .map(|member| {
                serde_json::json!({
                    "peer_id": member.peer_id,
                    "connection": if member.via.is_empty() { "direct" } else { "relay" },
                    "hops": member.via.len(),
                    "via": member.via,
                    "transport": member.transport,
                    "direct": member.direct.map(|direct| serde_json::json!({
                        "state": direct.state,
                        "reason": direct.reason,
                        "failures": direct.failures,
                        "method": direct.method,
                    })),
                })
            })
            .collect::<Vec<_>>(),
        // This node's NAT as measured (spec §20.1; mesh-status.md,
        // `self.nat`).
        "nat": snapshot.nat.map(|nat| serde_json::json!({
            "type": nat.class,
            "code": nat.code,
            "mapped_v4": nat.mapped_v4.map(|address| address.to_string()),
            "mapped_v6": nat.mapped_v6.map(|address| address.to_string()),
            "checked_at": nat.checked_at,
        })),
        "local_networks_read": snapshot.local_networks_read,
        "foreign_overlaps": snapshot
            .foreign_overlaps
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        // Measures a network before a bridge is built to it (spec §11.2).
        "sync_oversize": {
            "received": snapshot
                .sync_oversize
                .received
                .map(|(peer, bytes)| serde_json::json!({ "peer": peer, "bytes": bytes })),
            "undelivered": snapshot.sync_oversize.undelivered,
            "oversize_calls": snapshot.counters.oversize_calls,
            "graph_timeouts": snapshot.counters.graph_timeouts,
            "sync_errors": snapshot.counters.sync_errors,
            "cut_graphs": snapshot.counters.cut_graphs,
            "refused_at_capacity": snapshot.counters.refused_at_capacity,
            "refused_over_budget": snapshot.counters.refused_over_budget,
        },
    })
    .to_string()
}

/// Where the network's static key is kept: next to its configuration.
pub fn key_path(config: &Path) -> std::path::PathBuf {
    let mut name = config.file_name().unwrap_or_default().to_os_string();
    name.push(".key");
    config.with_file_name(name)
}

/// The network's static key, kept across restarts until the network is
/// removed (spec §8.2); node and route IDs are new at every start. A
/// missing file gets a new key, written readable by the owner only.
pub fn static_key(path: &Path) -> Result<KeyPair, Failure> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;

    match std::fs::read(path).map(Zeroizing::new) {
        Ok(bytes) => {
            let private: Zeroizing<[u8; LEN]> =
                Zeroizing::new(bytes.as_slice().try_into().map_err(|_| {
                    Failure::Config(format!("{}: not a {LEN}-byte key", path.display()))
                })?);
            return Ok(KeyPair::from_private(*private));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(Failure::Other(format!("{}: {error}", path.display()))),
    }
    let key = KeyPair::generate(&SystemRandom::new())
        .map_err(|_| Failure::Other("no system randomness".into()))?;
    // Written whole to a temporary file and linked into place, so that a
    // crash or a full disk never leaves a short key behind, and a key
    // another process wrote first is kept.
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{}.tmp", std::process::id()));
    let temporary = path.with_file_name(name);
    let _ = std::fs::remove_file(&temporary);
    let failed = |error: io::Error| Failure::Other(format!("{}: {error}", path.display()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    // Readable by the owner only. On Windows the file takes the access
    // list of its directory, which the installer limits to SYSTEM and
    // Administrators.
    #[cfg(unix)]
    options.mode(0o600);
    let written = options
        .open(&temporary)
        .and_then(|mut file| {
            file.write_all(&key.private()[..])?;
            file.sync_all()
        })
        .and_then(|()| std::fs::hard_link(&temporary, path));
    let _ = std::fs::remove_file(&temporary);
    match written {
        Ok(()) => {
            if let Some(dir) = path.parent() {
                let _ = std::fs::File::open(dir).and_then(|dir| dir.sync_all());
            }
            Ok(key)
        }
        // Another process made the key meanwhile: use that one.
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => static_key(path),
        Err(error) => Err(failed(error)),
    }
}

/// Runs the node from the configuration at `path`.
pub fn run(path: &Path, interface: Option<&str>) -> Result<(), Failure> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| Failure::Config(format!("{}: {error}", path.display())))?;
    let settings = settings_from_json(&text)?;
    let (address, address_v6) = tun::addresses(
        settings.address.address(),
        settings.address.prefix(),
        settings
            .address_v6
            .map(|address| (address.address(), address.prefix())),
    )
    .ok_or_else(|| Failure::Config("virtual address families are wrong".into()))?;
    let interface = interface.unwrap_or(DEFAULT_INTERFACE).to_owned();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|error| Failure::Other(format!("runtime: {error}")))?;
    // The key the configuration carries (from the system key store), or
    // the one kept next to the configuration.
    let static_key = match &settings.private_key {
        Some(private) => KeyPair::from_private_ref(private),
        None => static_key(&key_path(path))?,
    };
    runtime.block_on(async move {
        if settings.waits_for_native_keys(&static_key.public()) {
            return wait_for_native_keys(&static_key).await;
        }
        let listeners = Listeners::bind(&settings)
            .await
            .map_err(|error| busy("port_in_use", "listen", &error))?;
        let device = Tun::create(&interface, address, address_v6, settings.mtu)
            .map_err(|error| busy("tun_in_use", &format!("interface {interface}"), &error))?;
        let stop = signals()?;
        let mut last = String::new();
        let mut listen_ports: Vec<u16> = listeners
            .local_addrs()
            .map_err(|error| Failure::Other(format!("listen: {error}")))?
            .iter()
            .map(|(_, address)| address.port())
            .collect();
        listen_ports.sort_unstable();
        listen_ports.dedup();
        let mut settings = settings;
        let mut report = HostReport::default();
        // A Windows node with only host group ranges and no listen port
        // changes nothing on the host (the ranges are left to another
        // gateway): it takes no host lock for its lifetime, but still puts
        // back what an earlier run left, holding the lock only for that.
        let inbound = settings.role == outbound_mesh::Role::Full && !listen_ports.is_empty();
        let idle = cfg!(windows) && forwards(&settings) && !needs_host_changes(&settings, inbound);
        let recovery = if idle {
            recover_host_idle(&mut report)
        } else {
            recover_host_once(&mut report)
        };
        let host = start_host(
            &settings,
            &recovery,
            device.name(),
            &listen_ports,
            &mut report,
        );
        report.print();
        #[cfg(target_os = "linux")]
        let _forwarding_watch = forwards(&settings)
            .then(|| StopTask(tokio::spawn(watch_linux_forwarding(linux_switches()))));
        if forwards(&settings) {
            let withdrawn = withdraw_uncarried(&mut settings, &host.carried);
            let withdrawn = unreported(withdrawn, &settings.withheld_groups, cfg!(windows));
            if !withdrawn.is_empty() {
                warn(
                    "advertise_withdrawn",
                    &format!(
                        "not advertised, this machine does not carry them: {}",
                        join_subnets(&withdrawn)
                    ),
                );
            }
        }
        // Kept until the node stops, then undone before it reports so.
        let mut forwarding = host.forwarder;
        let virtual_subnets = settings.virtual_subnets();
        // Nothing updates the native key list of a standalone node: the
        // Agent writes a new configuration and starts it again.
        let (_keep, native_keys) = watch::channel(None);
        let (_keep_dns, dns) = watch::channel(settings.dns.clone());
        let (_keep_paths, paths) = watch::channel(Vec::new());
        // The policy is the settings' for as long as the node runs.
        let (_keep_policy, route_policy) = watch::channel(settings.route_policy);
        let (_keep_groups, host_groups) = watch::channel(HostGroupUpdate::default());
        // Subnet route overrides belong to the managed networks
        // (`PUT /v1/mesh/subnet_route`); a standalone node has none.
        let (_keep_overrides, route_overrides) = watch::channel(Vec::new());
        let result = serve_with(
            settings,
            static_key,
            listeners,
            device,
            stop,
            Updates {
                native_keys,
                dns,
                paths,
                route_policy,
                host_groups,
                route_overrides,
                migration_routes: None,
                legacy_witness: None,
            },
            None,
            None,
            |snapshot, name| {
                if let Some(forwarding) = forwarding.as_mut() {
                    let mut sources = virtual_subnets.clone();
                    sources.extend(snapshot.system_routes.iter().copied());
                    if let Err(error) = forwarding.set_sources(&sources) {
                        warn("forwarding", &error.to_string());
                    }
                }
                let line = status_line(snapshot, name);
                if line != last {
                    println!("{line}");
                    last = line;
                }
            },
        )
        .await;
        if let Some(forwarding) = forwarding.take() {
            for warning in forwarding.shutdown() {
                warn("host_changes", &warning);
            }
        }
        result
    })
}

/// The host side of carrying advertised subnets, held while the node runs.
pub(crate) trait HostForwarder: Send {
    /// Replaces the mesh sources translated towards the advertised subnets.
    fn set_sources(&mut self, sources: &[IpNet]) -> io::Result<()>;

    /// Undoes the host changes now, before the node reports that it has
    /// stopped. Returns problems as warnings.
    fn shutdown(self: Box<Self>) -> Vec<String> {
        Vec::new()
    }
}

#[cfg(target_os = "macos")]
impl HostForwarder for crate::forward_macos::HostForwarding {
    fn set_sources(&mut self, sources: &[IpNet]) -> io::Result<()> {
        crate::forward_macos::HostForwarding::set_sources(self, sources)
    }
}

/// What the host side gave the node: the guard to hold, and the advertised
/// subnets the machine actually carries. The others are not advertised.
pub(crate) struct HostSide {
    pub(crate) forwarder: Option<Box<dyn HostForwarder>>,
    pub(crate) carried: Vec<IpNet>,
}

/// What the host side found: `run` prints it, a managed network turns it
/// into alerts and log lines.
#[derive(Debug, Default)]
pub(crate) struct HostReport {
    /// `ip_forwarding` (`on`, `off` or `not_needed`) and its detail.
    pub(crate) forwarding: (&'static str, Option<String>),
    /// Warnings as (kind, detail), in the order they came.
    pub(crate) warnings: Vec<(&'static str, String)>,
    /// Another process holds the host changes (Windows): none were made.
    /// Set on Linux too, by the managed networks (`run` warns instead).
    pub(crate) lock_held: bool,
}

impl HostReport {
    fn forwarding(&mut self, state: &'static str, detail: Option<&str>) {
        self.forwarding = (state, detail.map(str::to_owned));
    }

    fn warn(&mut self, kind: &'static str, detail: &str) {
        self.warnings.push((kind, detail.to_owned()));
    }

    /// `run`'s output: the warnings on standard error, then the
    /// `ip_forwarding` line.
    fn print(&self) {
        for (kind, detail) in &self.warnings {
            warn(kind, detail);
        }
        forwarding_line(self.forwarding.0, self.forwarding.1.as_deref());
    }
}

/// How putting back what an earlier run left went. Only Windows refuses:
/// macOS reports a failure as a warning and goes on, Linux changes nothing.
#[derive(Clone, Debug)]
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) enum Recovery {
    Done,
    /// Another process holds the host changes; the detail says so.
    Busy(String),
    /// Recovery failed; no host change may be made.
    Failed(String),
}

/// Whether this process has already put back what earlier runs left.
static RECOVERED: std::sync::Mutex<bool> = std::sync::Mutex::new(false);

#[cfg(windows)]
fn recover_host_done() -> bool {
    *RECOVERED.lock().unwrap_or_else(|e| e.into_inner())
}

/// Puts back what an earlier run left, once per process and before any
/// host change: a second recovery would undo the changes of the networks
/// already running (Windows refuses it). Only a recovery that went through
/// is kept; one that was refused (another process held the host lock) or
/// failed is tried again on the next call: no host change was made after
/// it, so no guard is held. Callers are one at a
/// time (`run`, or the managed networks under their apply lock).
pub(crate) fn recover_host_once(report: &mut HostReport) -> Recovery {
    let mut recovered = RECOVERED.lock().unwrap_or_else(|e| e.into_inner());
    if *recovered {
        return Recovery::Done;
    }
    let outcome = recover_host(report);
    *recovered = matches!(outcome, Recovery::Done);
    outcome
}

/// Whether an idle recovery (see [`recover_host_idle`]) was already
/// attempted in this process, whether it went through or failed.
#[cfg(windows)]
static IDLE_RECOVERY_ATTEMPTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// What an idle node (nothing to change on the host) does about recovery:
/// once per process, and not when the process already recovered through
/// [`recover_host_once`]. Pure so the decision is tested on every platform.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn idle_recovery_needed(recovered: bool, attempted: bool) -> bool {
    !recovered && !attempted
}

/// Recovery for a node that makes no host change (Windows, only host group
/// ranges and nothing to allow inbound): runs the full recovery of what
/// earlier runs left (forwarding record, firewall rules, NAT objects) at
/// most once per process, whether or not a forwarding record exists, and
/// lets go of the host lock right after, so the node does not hold the lock
/// for its lifetime. Another process holding the lock owns the leftovers:
/// no warning. The attempt is marked whether it succeeds or fails. Does not
/// mark the process as recovered: a network that does change the host still
/// recovers first.
#[cfg(windows)]
pub(crate) fn recover_host_idle(report: &mut HostReport) -> Recovery {
    use std::sync::atomic::Ordering;
    // Callers are one at a time, like those of `recover_host_once`.
    if !idle_recovery_needed(
        recover_host_done(),
        IDLE_RECOVERY_ATTEMPTED.swap(true, Ordering::SeqCst),
    ) {
        return Recovery::Done;
    }
    match platform_windows::mesh_host::recover_mesh_host_and_release() {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::ResourceBusy => {}
        Err(error) => report.warn(
            "host_recovery_failed",
            &format!("what an earlier run left could not be put back: {error}"),
        ),
    }
    Recovery::Done
}

#[cfg(not(windows))]
pub(crate) fn recover_host_idle(_report: &mut HostReport) -> Recovery {
    Recovery::Done
}

/// Linux: nothing to put back here; the router cleans up under the host
/// lock when it starts ([`start_host`]).
#[cfg(target_os = "linux")]
fn recover_host(_report: &mut HostReport) -> Recovery {
    Recovery::Done
}

/// Windows: `recover_mesh_host`. Busy when another process (normally the
/// client or another node) holds the host lock.
#[cfg(windows)]
fn recover_host(_report: &mut HostReport) -> Recovery {
    match platform_windows::mesh_host::recover_mesh_host() {
        Ok(_) => Recovery::Done,
        Err(error) if error.kind() == io::ErrorKind::ResourceBusy => Recovery::Busy(
            "another process (normally the client or another node) holds the host lock; what an earlier run left was not cleaned".to_owned(),
        ),
        Err(error) => Recovery::Failed(format!(
            "what an earlier run left could not be put back: {error}"
        )),
    }
}

impl HostSide {
    pub(crate) fn none() -> Self {
        Self {
            forwarder: None,
            carried: Vec::new(),
        }
    }
}

/// Whether this node carries traffic to its advertised subnets: a full
/// node with subnets to advertise (requirement R10).
pub(crate) fn forwards(settings: &MeshSettings) -> bool {
    settings.role == outbound_mesh::Role::Full && !settings.carried_subnets().is_empty()
}

/// Whether this node makes host changes: it allows inbound traffic to a
/// listening full node (`inbound`) or forwards to advertised subnets. On
/// Windows the host group ranges do not count: it cannot carry them, so a
/// node with only those changes nothing and takes no host lock.
pub(crate) fn needs_host_changes(settings: &MeshSettings, inbound: bool) -> bool {
    if inbound {
        return true;
    }
    #[cfg(windows)]
    {
        settings.role == outbound_mesh::Role::Full
            && !plain_subnets(settings, &settings.carried_subnets()).is_empty()
    }
    #[cfg(not(windows))]
    {
        forwards(settings)
    }
}

/// The withdrawn subnets less the host group ranges `start_host` already
/// reported with their own reason (Windows): each range is reported once.
fn unreported(mut withdrawn: Vec<IpNet>, groups: &[IpNet], windows: bool) -> Vec<IpNet> {
    if windows {
        withdrawn.retain(|subnet| !groups.contains(subnet));
    }
    withdrawn
}

/// Keeps only the advertised subnets the machine carries, host group
/// ranges included, and returns the others: a subnet it does not carry
/// would draw traffic that is dropped, or forwarded by the host outside our
/// rules. A gateway that cannot carry its group's range acts as no gateway
/// for it ([`MeshSettings::withheld_groups`]), so that the standby gateway
/// takes over.
pub(crate) fn withdraw_uncarried(settings: &mut MeshSettings, carried: &[IpNet]) -> Vec<IpNet> {
    let groups: Vec<IpNet> = settings
        .gateway_groups()
        .into_iter()
        .map(|(group, _)| group.cidr)
        .filter(|cidr| !carried.contains(cidr))
        .collect();
    let withdrawn: Vec<IpNet> = settings
        .plain_advertised()
        .into_iter()
        .filter(|subnet| !carried.contains(subnet))
        .chain(groups.iter().copied())
        .collect();
    settings
        .advertise_subnets
        .retain(|subnet| carried.contains(subnet));
    settings.withheld_groups = groups;
    withdrawn
}

/// Why a Windows node leaves its host group ranges to the other gateway:
/// WinNAT translates by the internal prefix and cannot exempt a
/// destination, so it cannot carry a range without address translation
/// (spec §15.7 rule 3).
pub(crate) const WINDOWS_GROUPS_WITHHELD: &str = "Windows cannot carry host group ranges without address translation; this node does not advertise them, so the group needs a gateway on another platform";

/// The ranges of the host groups this node is a gateway or standby gateway
/// of.
#[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
pub(crate) fn group_ranges(settings: &MeshSettings) -> Vec<IpNet> {
    settings
        .gateway_groups()
        .into_iter()
        .map(|(group, _)| group.cidr)
        .collect()
}

/// `subnets` less the host group ranges of this node: what a host that
/// translates addresses (Windows) can be given. The ranges stay out of
/// what it carries, so [`withdraw_uncarried`] and the managed networks
/// withhold them for the other gateway.
#[cfg(any(windows, test))]
pub(crate) fn plain_subnets(settings: &MeshSettings, subnets: &[IpNet]) -> Vec<IpNet> {
    let groups = group_ranges(settings);
    subnets
        .iter()
        .copied()
        .filter(|subnet| !groups.contains(subnet))
        .collect()
}

/// The LAN entries to translate towards: those of plain advertised
/// subnets. Host group ranges are forwarded but not translated (spec §15.7
/// rule 3), so no `nat` rule names them.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn nat_targets(
    settings: &MeshSettings,
    lan: &[(String, IpNet)],
) -> Vec<(String, IpNet)> {
    let groups = group_ranges(settings);
    lan.iter()
        .filter(|(_, subnet)| !groups.contains(subnet))
        .cloned()
        .collect()
}

/// Subnets as `a, b, c`.
pub(crate) fn join_subnets(subnets: &[IpNet]) -> String {
    subnets
        .iter()
        .map(IpNet::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// One line saying whether the host forwards for the advertised subnets
/// (`ipForwarding` in the status: `on`, `off` or `not_needed`).
fn forwarding_line(state: &str, detail: Option<&str>) {
    println!(
        "{}",
        serde_json::json!({ "ip_forwarding": state, "detail": detail })
    );
}

/// The advertised subnets of `lan`, once each.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn carried(lan: &[(String, IpNet)]) -> Vec<IpNet> {
    let mut subnets: Vec<IpNet> = lan.iter().map(|(_, subnet)| *subnet).collect();
    subnets.sort_by_key(IpNet::to_string);
    subnets.dedup();
    subnets
}

/// The machine's interfaces as the host side sees them.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
struct HostInterfaces {
    /// LAN interfaces as (name, address network) pairs.
    lan: Vec<(String, IpNet)>,
    /// Names of other programs' virtual interfaces. Only macOS reads it:
    /// forwarding there is system-wide. Windows forwards per interface and
    /// reports the interfaces that actually forward instead.
    #[cfg_attr(any(target_os = "linux", windows), allow(dead_code))]
    others: Vec<String>,
}

/// The machine's LAN interfaces and the names of other programs' virtual
/// interfaces. Neither list holds our own mesh interfaces; virtual
/// interfaces never count as LAN, so a subnet a VPN also covers is not
/// forwarded into that VPN.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn host_interfaces(interface: &str) -> io::Result<HostInterfaces> {
    let own = |name: &str| host_routes::is_own_interface(name, &[interface]);
    let mut others: Vec<String> = host_routes::host_links()?
        .into_values()
        .filter(|link| link.is_virtual && !own(&link.name))
        .map(|link| link.name)
        .collect();
    others.sort();
    others.dedup();
    let lan = tun::local_interfaces(|name| own(name) || others.iter().any(|other| other == name))?
        .into_iter()
        .filter_map(|(name, address, prefix)| Some((name, IpNet::new(address, prefix)?)))
        .collect();
    Ok(HostInterfaces { lan, others })
}

/// macOS: puts back what an earlier run left (`forward_macos::recover`).
/// Warnings only: a failure here does not stop the host changes.
#[cfg(target_os = "macos")]
fn recover_host(report: &mut HostReport) -> Recovery {
    use crate::forward_macos::{self as forward, MacSystem};

    match forward::recover(&MacSystem, Path::new(forward::STATE_DIR)) {
        Ok(warnings) => {
            for warning in warnings {
                report.warn("forwarding", &warning);
            }
        }
        Err(error) => report.warn(
            "forwarding",
            &format!("what an earlier run left could not be checked: {error}"),
        ),
    }
    Recovery::Done
}

/// macOS: switches IPv4 forwarding on and translates mesh traffic to the
/// advertised IPv4 subnets (`forward_macos`). IPv6 subnets are not
/// advertised: IPv6 forwarding stays off. A failure is reported and the
/// node runs on without advertising subnets.
#[cfg(target_os = "macos")]
pub(crate) fn start_host(
    settings: &MeshSettings,
    _recovery: &Recovery,
    interface: &str,
    _listen_ports: &[u16],
    report: &mut HostReport,
) -> HostSide {
    use crate::forward_macos::{self as forward, HostForwarding, MacSystem};

    let dir = Path::new(forward::STATE_DIR);
    if !forwards(settings) {
        report.forwarding("not_needed", None);
        return HostSide::none();
    }
    let (v4, v6): (Vec<IpNet>, Vec<IpNet>) = settings
        .carried_subnets()
        .iter()
        .partition(|subnet| subnet.is_ipv4());
    if !v6.is_empty() {
        report.warn(
            "ipv6_forwarding_off",
            "IPv6 forwarding stays off, since it stops the system from accepting router advertisements",
        );
    }
    let HostInterfaces {
        lan: interfaces,
        others,
    } = match host_interfaces(interface) {
        Ok(found) => found,
        Err(error) => {
            report.forwarding("off", Some(&error.to_string()));
            return HostSide::none();
        }
    };
    let lan = host_routes::lan_interfaces(&interfaces, &v4, interface);
    for warning in host_routes::missing_interfaces(&lan, &v4) {
        report.warn("forwarding", &warning);
    }
    if lan.is_empty() {
        report.forwarding(
            "off",
            Some("no interface of this machine is on the advertised subnets"),
        );
        return HostSide::none();
    }
    if !others.is_empty() {
        report.warn(
            "forwarding",
            &format!(
                "forwarding is system-wide on macOS: traffic can also pass between the LAN and {}",
                others.join(", ")
            ),
        );
    }
    match HostForwarding::start(
        Box::new(MacSystem),
        dir,
        &settings.network_name,
        // Host group ranges are forwarded, not translated.
        nat_targets(settings, &lan),
        &settings.virtual_subnets(),
    ) {
        Ok((forwarding, warnings)) => {
            for warning in warnings {
                report.warn("forwarding", &warning);
            }
            report.forwarding("on", None);
            HostSide {
                forwarder: Some(Box::new(forwarding)),
                carried: carried(&lan),
            }
        }
        Err(error) => {
            report.forwarding("off", Some(&error.to_string()));
            HostSide::none()
        }
    }
}

#[cfg(windows)]
impl HostForwarder for crate::forward_windows::HostChanges {
    /// WinNAT translates the IPv4 virtual subnet only; subnets routed in
    /// from other nodes are not translated (see `forward_windows`).
    fn set_sources(&mut self, _sources: &[IpNet]) -> io::Result<()> {
        Ok(())
    }

    fn shutdown(self: Box<Self>) -> Vec<String> {
        crate::forward_windows::HostChanges::shutdown(*self)
    }
}

/// Windows: after [`recover_host`], allows inbound traffic to a
/// listening full node, and for a full node with subnets to advertise
/// switches forwarding on and translates the virtual subnet
/// (`forward_windows`). One process per host makes these changes: when the
/// client (or another node) holds them, this node says so and runs without
/// them, advertising no subnets. Any other failure is reported and the node
/// runs on.
#[cfg(windows)]
pub(crate) fn start_host(
    settings: &MeshSettings,
    recovery: &Recovery,
    interface: &str,
    listen_ports: &[u16],
    report: &mut HostReport,
) -> HostSide {
    // Windows never carries host group ranges: said once, with this reason,
    // whatever else happens to the host changes.
    let groups = group_ranges(settings);
    if !groups.is_empty() {
        report.warn(
            "advertise_withdrawn",
            &format!("{}: {WINDOWS_GROUPS_WITHHELD}", join_subnets(&groups)),
        );
    }
    let refused = match recovery {
        Recovery::Done => None,
        Recovery::Busy(detail) => {
            report.lock_held = true;
            Some(detail.as_str())
        }
        Recovery::Failed(detail) => Some(detail.as_str()),
    };
    if let Some(detail) = refused {
        report.warn("host_changes", detail);
        if forwards(settings) {
            // Without recovery, originals recorded now could be values an
            // earlier run set.
            report.forwarding("off", Some(detail));
        } else {
            report.forwarding("not_needed", None);
        }
        return HostSide::none();
    }
    let mut host = crate::forward_windows::HostChanges::default();
    if settings.role == outbound_mesh::Role::Full && !listen_ports.is_empty() {
        if let Err(error) = host.allow_inbound(&settings.network_name, listen_ports, interface) {
            report.warn("firewall", &error.to_string());
        }
    }
    if !forwards(settings) {
        report.forwarding("not_needed", None);
        return HostSide {
            forwarder: Some(Box::new(host)),
            carried: Vec::new(),
        };
    }
    let ipv6 = settings.address_v6.is_some();
    // Host group ranges are left out: WinNAT would translate them.
    let wanted: Vec<IpNet> = plain_subnets(settings, &settings.carried_subnets())
        .into_iter()
        .filter(|subnet| ipv6 || subnet.is_ipv4())
        .collect();
    if wanted.is_empty() {
        // Only host group ranges: nothing to forward or translate.
        report.forwarding("not_needed", None);
        return HostSide {
            forwarder: Some(Box::new(host)),
            carried: Vec::new(),
        };
    }
    let lan = match host_interfaces(interface) {
        Ok(found) => host_routes::lan_interfaces(&found.lan, &wanted, interface),
        Err(error) => {
            report.forwarding("off", Some(&error.to_string()));
            return HostSide {
                forwarder: Some(Box::new(host)),
                carried: Vec::new(),
            };
        }
    };
    for warning in host_routes::missing_interfaces(&lan, &wanted) {
        report.warn("forwarding", &warning);
    }
    if lan.is_empty() {
        report.forwarding(
            "off",
            Some("no interface of this machine is on the advertised subnets"),
        );
        return HostSide {
            forwarder: Some(Box::new(host)),
            carried: Vec::new(),
        };
    }
    let carried = carried(&lan);
    match host.forward(
        &settings.network_name,
        interface,
        &lan,
        crate::forward_windows::ipv4(&settings.address),
        ipv6,
    ) {
        Ok(warnings) => {
            for warning in warnings {
                report.warn("forwarding", &warning);
            }
            report.forwarding("on", None);
            HostSide {
                forwarder: Some(Box::new(host)),
                carried,
            }
        }
        Err(error) => {
            report.forwarding("off", Some(&error.to_string()));
            HostSide {
                forwarder: Some(Box::new(host)),
                carried: Vec::new(),
            }
        }
    }
}

/// Linux: the advertised subnets (its own and the ranges of the host groups
/// it is a gateway of) that a LAN interface of this machine is on: what the
/// router is to carry. `None` when there are none, or the interfaces cannot
/// be listed; `report` then says why forwarding is off. Warns about
/// advertised subnets no interface is on. Shared by `run` ([`start_host`])
/// and the managed networks (`managed::host_changes`).
#[cfg(target_os = "linux")]
pub(crate) fn linux_wanted(
    settings: &MeshSettings,
    interface: &str,
    report: &mut HostReport,
) -> Option<Vec<IpNet>> {
    let interfaces = match host_interfaces(interface) {
        Ok(found) => found,
        Err(error) => {
            report.forwarding("off", Some(&error.to_string()));
            return None;
        }
    };
    let advertised = &settings.carried_subnets();
    let lan = host_routes::lan_interfaces(&interfaces.lan, advertised, interface);
    for warning in host_routes::missing_interfaces(&lan, advertised) {
        report.warn("forwarding", &warning);
    }
    let wanted = carried(&lan);
    if wanted.is_empty() {
        report.forwarding(
            "off",
            Some("no interface of this machine is on the advertised subnets"),
        );
        return None;
    }
    Some(wanted)
}

/// Linux: routes the virtual subnets to the advertised subnets a LAN
/// interface of this machine is on, through a router table under the
/// host-wide lock (`forward_linux`), with IPv4 forwarding held on. IPv6
/// subnets are routed only when the host forwards IPv6 itself
/// (`ipv6_forwarding_off` otherwise). A node that cannot take the lock, or
/// whose rules fail, advertises nothing (requirement R10).
#[cfg(target_os = "linux")]
pub(crate) fn start_host(
    settings: &MeshSettings,
    _recovery: &Recovery,
    interface: &str,
    _listen_ports: &[u16],
    report: &mut HostReport,
) -> HostSide {
    use crate::forward_linux::{lock_held_alert, LinuxRouter, Refused};

    if !forwards(settings) {
        report.forwarding("not_needed", None);
        return HostSide::none();
    }
    let Some(wanted) = linux_wanted(settings, interface, report) else {
        return HostSide::none();
    };
    // The host group ranges are forwarded but not masqueraded (§15.7
    // rule 3); the router's table names them apart from the plain subnets.
    let groups = group_ranges(settings);
    match LinuxRouter::start(interface, &settings.virtual_subnets(), &wanted, &groups) {
        Ok((router, routed, alerts)) => {
            for alert in alerts {
                report.warn(alert.code, &alert.detail);
            }
            report.forwarding(if routed.is_empty() { "off" } else { "on" }, None);
            HostSide {
                forwarder: Some(Box::new(router)),
                carried: routed,
            }
        }
        Err(refused) => {
            if let Refused::LockHeld(detail) = &refused {
                let alert = lock_held_alert(detail);
                report.warn(alert.code, &alert.detail);
            }
            report.forwarding("off", Some(&refused.to_string()));
            HostSide::none()
        }
    }
}

#[cfg(target_os = "linux")]
impl HostForwarder for crate::forward_linux::LinuxRouter {
    /// The router names the virtual subnets only (routes into the mesh
    /// from other nodes need a route back), so this changes nothing.
    fn set_sources(&mut self, _sources: &[IpNet]) -> io::Result<()> {
        Ok(())
    }

    fn shutdown(mut self: Box<Self>) -> Vec<String> {
        crate::forward_linux::LinuxRouter::shutdown(&mut self)
    }
}

/// The host's IPv4 and IPv6 forwarding switches.
#[cfg(target_os = "linux")]
fn linux_switches() -> (bool, bool) {
    (
        sysctl_on("/proc/sys/net/ipv4/ip_forward"),
        sysctl_on("/proc/sys/net/ipv6/conf/all/forwarding"),
    )
}

/// Reads the host's forwarding switches every [`LOCAL_NETWORKS_EVERY`]
/// and warns once for each change from `at_start`: what is advertised was
/// decided at start, so a change only applies after a restart.
#[cfg(target_os = "linux")]
async fn watch_linux_forwarding(at_start: (bool, bool)) {
    let mut last = at_start;
    loop {
        tokio::time::sleep(LOCAL_NETWORKS_EVERY).await;
        let now = linux_switches();
        if let Some(detail) = forwarding_change(last, now) {
            warn("forwarding_changed", &detail);
        }
        last = now;
    }
}

/// What changed between two readings of the (IPv4, IPv6) forwarding
/// switches, for a warning; `None` when nothing did.
#[cfg(any(target_os = "linux", test))]
fn forwarding_change(before: (bool, bool), now: (bool, bool)) -> Option<String> {
    let mut changes = Vec::new();
    for (family, was, is) in [("IPv4", before.0, now.0), ("IPv6", before.1, now.1)] {
        if was != is {
            changes.push(format!(
                "{family} forwarding was switched {}",
                if is { "on" } else { "off" }
            ));
        }
    }
    if changes.is_empty() {
        return None;
    }
    Some(format!(
        "{}; the advertised subnets follow the setting at start, restart the node to apply it",
        changes.join(", ")
    ))
}

/// Whether a forwarding switch under `/proc/sys` reads 1; a missing one
/// (no IPv6) counts as off.
#[cfg(target_os = "linux")]
fn sysctl_on(path: &str) -> bool {
    std::fs::read_to_string(path).is_ok_and(|text| text.trim() == "1")
}

/// Puts back what a node that died left on the host (`anixops-mesh
/// restore-host`, run by the uninstallers after the service stops).
/// Returns warnings.
#[cfg(target_os = "macos")]
pub fn restore_host() -> io::Result<Vec<String>> {
    use crate::forward_macos::{recover, MacSystem, STATE_DIR};
    recover(&MacSystem, Path::new(STATE_DIR))
}

/// Puts back what a node that died left on the host (`anixops-mesh
/// restore-host`, run by the uninstallers after the service stops).
/// Returns warnings.
#[cfg(windows)]
pub fn restore_host() -> io::Result<Vec<String>> {
    let report = platform_windows::mesh_host::recover_mesh_host()?;
    let mut warnings = Vec::new();
    if report.forwarding_kept > 0 {
        warnings.push(format!(
            "{} interface forwarding values could not be restored and stay recorded",
            report.forwarding_kept
        ));
    }
    if report.state_set_aside {
        warnings.push("the forwarding record could not be read and was set aside".into());
    }
    if !report.firewall_cleared {
        warnings.push("leftover firewall rules could not be removed".into());
    }
    if !report.nat_cleared {
        warnings.push("leftover address translation could not be removed".into());
    }
    Ok(warnings)
}

/// Puts back what a node that died left on the host (`anixops-mesh
/// restore-host`, run by the uninstallers after the service stops).
///
/// A killed subnet router leaves its nftables table, the tracked
/// connections it translated, and IPv4 forwarding switched on. Under the
/// host-wide lock this removes the tables and deletes the connections, and
/// switches forwarding back off when the active mark recorded it off before
/// the node turned it on. Without a mark nothing records the original
/// value, so forwarding is left as it is and a warning says so. A running
/// node program holds the lock: that is a `WouldBlock` error, since
/// cleaning up under it would remove the running node's tables.
/// Returns warnings.
#[cfg(target_os = "linux")]
pub fn restore_host() -> io::Result<Vec<String>> {
    use mesh_bridge::apply::IPV4_FORWARD;
    use mesh_bridge::lock::acquire_waiting;

    let dir = mesh_bridge::HostDir::host();
    let _lock = acquire_waiting(&dir).map_err(|error| {
        if error.kind() == io::ErrorKind::WouldBlock {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                format!(
                    "a node program holds the host lock ({error}); stop it before restore-host"
                ),
            )
        } else {
            error
        }
    })?;
    let host = mesh_bridge::SystemHost;
    let (count, marked) = crate::forward_linux::clean_host(&host, &dir)?;
    let mut warnings = Vec::new();
    if count > 0 {
        warnings.push(format!("removed {count} bridge or router table(s)"));
    }
    // A table without a mark cannot come from the router, which writes the
    // mark first; on a host that never ran it, forwarding is the host's own
    // business, so only a removal makes the unknown value worth a warning.
    if !marked && count > 0 && sysctl_on(IPV4_FORWARD) {
        warnings.push(
            "IPv4 forwarding is on and its original value is unknown (no active mark), \
             so it is left as it is"
                .into(),
        );
    }
    Ok(warnings)
}

/// Resolves on SIGTERM or SIGINT.
#[cfg(unix)]
fn signals() -> Result<impl std::future::Future<Output = ()>, Failure> {
    let mut terminate =
        signal(SignalKind::terminate()).map_err(|error| Failure::Other(error.to_string()))?;
    let mut interrupt =
        signal(SignalKind::interrupt()).map_err(|error| Failure::Other(error.to_string()))?;
    Ok(async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    })
}

/// Resolves on Ctrl+C, or when the service manager stops the service.
#[cfg(windows)]
fn signals() -> Result<impl std::future::Future<Output = ()>, Failure> {
    Ok(async {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            () = crate::service_windows::stop_requested() => {}
        }
    })
}

/// A managed network whose native key list lacks this node (spec §8.3.1
/// rule 1): no listening, interface or routes. The status gives the public
/// key for the panel's list; the Agent writes the new configuration and
/// starts the node again.
async fn wait_for_native_keys(static_key: &KeyPair) -> Result<(), Failure> {
    println!(
        "{}",
        serde_json::json!({
            "state": "not_joined",
            "reason": "native_keys_pending",
            "static_key": encode_key(&static_key.public()),
        })
    );
    signals()?.await;
    Ok(())
}

/// What can change in a running network without a restart.
pub(crate) struct Updates {
    /// A new native key list (spec §8.3.1).
    pub native_keys: watch::Receiver<Option<Vec<[u8; 32]>>>,
    /// A new `dns` section (R28, spec §15.9.2).
    pub dns: watch::Receiver<DnsSettings>,
    /// A new list of custom paths (spec §17.2.8).
    pub paths: watch::Receiver<Vec<CustomPath>>,
    /// A new route policy (`mesh_set_policy` of the embedded engine). The
    /// programs of this crate keep the settings' policy: they change it
    /// with a new configuration.
    pub route_policy: watch::Receiver<RoutePolicy>,
    /// New host groups and the ranges among them this machine does not
    /// carry (spec §15.7).
    pub host_groups: watch::Receiver<HostGroupUpdate>,
    /// New subnet route overrides (spec §15.4, `PUT /v1/mesh/subnet_route`).
    pub route_overrides: watch::Receiver<Vec<IpNet>>,
    /// Locally installed migration routes. Standalone programs never receive these updates.
    pub migration_routes: Option<mpsc::Receiver<driver::MigrationRoutes>>,
    /// Observes actual legacy next hops for a qualified managed driver.
    pub legacy_witness: Option<driver::LegacyWitnessServer>,
}

/// Runs one network over `device` until `until` resolves: moves packets
/// between the interface and the driver, keeps the system routes in step
/// with the driver's snapshot and hands each new snapshot to `observe`.
/// `updates` carries new native keys, a new `dns` section, custom paths,
/// host groups and subnet route overrides into the running driver;
/// `border` connects a border node's network to its backbone. With
/// `host`, the network installs only routes no other network of the
/// process holds, under the given owner name.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_with(
    settings: MeshSettings,
    static_key: KeyPair,
    listeners: Listeners,
    device: Tun,
    until: impl std::future::Future<Output = ()>,
    updates: Updates,
    border: Option<driver::Border>,
    host: Option<(HostRoutes, String)>,
    mut observe: impl FnMut(&Snapshot, &str),
) -> Result<(), Failure> {
    let Updates {
        native_keys,
        dns,
        paths,
        route_policy,
        host_groups,
        route_overrides,
        migration_routes,
        legacy_witness,
    } = updates;
    let mtu = usize::from(settings.mtu);
    let (to_node, from_interface) = mpsc::channel::<Vec<u8>>(QUEUE);
    let (to_interface, mut from_node) = mpsc::channel::<Vec<u8>>(QUEUE);
    let (snapshots, mut status) = watch::channel(Snapshot::default());
    let (stop, shutdown) = watch::channel(false);
    let claim = host.map(|(routes, owner)| {
        let mut ranges = vec![settings.address.trunc()];
        ranges.extend(settings.address_v6.map(|net| net.trunc()));
        routes.join(&owner, settings.kind == NetworkKind::Managed, &ranges);
        Claim { routes, owner }
    });
    let mut others_changed = claim.as_ref().map(|claim| claim.routes.subscribe());
    // What this network last acted on, so that a notice it caused itself
    // does not wake it again.
    let mut seen = claim
        .as_ref()
        .map(|claim| claim.routes.view(&claim.owner))
        .unwrap_or_default();
    // Recorded as ours, so that no other network of this process takes
    // its routes for another program's.
    let _own = host_routes::claim_own_interface(device.name());
    // This machine's networks are its other interfaces and the routes the
    // other networks of this process hold.
    let others = claim
        .as_ref()
        .map(|claim| (claim.routes.clone(), claim.owner.clone()));
    let scanner = Scanner::new(device.name());
    let (mut interfaces, foreign) = scanner.both().await;
    // `None` until the interfaces were read once: the driver installs no
    // subnet before (spec §15.4).
    let (networks, local_networks) = watch::channel(
        interfaces
            .clone()
            .map(|found| with_others(found, others.as_ref())),
    );
    let (foreign_tx, foreign_routes) = watch::channel(foreign.unwrap_or_default());
    // Scanned again off the packet loop, one read of each kind at a time,
    // and whenever another network takes or frees routes.
    let _scanner = StopTask(tokio::spawn({
        let mut changed = others.as_ref().map(|(routes, _)| routes.subscribe());
        async move {
            let period = |known: bool| {
                if known {
                    LOCAL_NETWORKS_EVERY
                } else {
                    LOCAL_NETWORKS_RETRY
                }
            };
            let mut next = tokio::time::Instant::now() + period(interfaces.is_some());
            loop {
                tokio::select! {
                    () = tokio::time::sleep_until(next) => {
                        let (local, foreign) = scanner.both().await;
                        if local.is_some() {
                            interfaces = local;
                        }
                        if let Some(foreign) = foreign {
                            store(&foreign_tx, foreign);
                        }
                        next = tokio::time::Instant::now() + period(interfaces.is_some());
                    }
                    Some(Ok(())) = async {
                        match &mut changed {
                            Some(changed) => Some(changed.changed().await),
                            None => std::future::pending().await,
                        }
                    } => {}
                }
                // Only a change wakes the driver (spec §15.4).
                if let Some(found) = &interfaces {
                    store(&networks, Some(with_others(found.clone(), others.as_ref())));
                }
            }
        }
    }));
    let mut installed: Vec<IpNet> = Vec::new();
    let mut stopping = false;
    let mut wanted: Vec<IpNet> = Vec::new();
    tokio::pin!(until);
    let node = tokio::spawn(driver::run_with_migration_and_witness(
        settings,
        static_key,
        listeners,
        Channels {
            from_interface,
            to_interface,
            snapshots,
            local_networks,
            native_keys,
            dns,
            paths,
            waypoint_updates: None,
            route_policy,
            host_groups,
            route_overrides,
            foreign_routes,
            shutdown,
            border,
        },
        migration_routes,
        legacy_witness,
    ));
    let _abort = AbortOnDrop(node.abort_handle());
    let mut node = node;
    // Installs what the driver wants, less what other networks hold.
    let reconcile = |installed: &mut Vec<IpNet>, wanted: &[IpNet]| {
        let allowed = match &claim {
            Some(claim) => claim.routes.claim(&claim.owner, wanted),
            None => wanted.to_vec(),
        };
        let (add, remove) = route_changes(installed, &allowed);
        let mut removed = HashSet::new();
        for net in remove {
            if let Err(error) = device.remove_route(net.network(), net.prefix()) {
                warn("route", &format!("{net}: {error}"));
            }
            removed.insert(net);
        }
        installed.retain(|net| !removed.contains(net));
        for net in add {
            match device.add_route(net.network(), net.prefix()) {
                Ok(()) => installed.push(net),
                Err(error) => warn("route", &format!("{net}: {error}")),
            }
        }
        if let Some(claim) = &claim {
            // Only what is installed stays claimed.
            claim.routes.narrow(&claim.owner, installed);
        }
    };
    // Room for one packet larger than the MTU, so that an oversized one is
    // read whole and refused by the node instead of being cut short.
    let mut buffer = vec![0u8; mtu + 1];
    loop {
        tokio::select! {
            read = device.recv(&mut buffer) => {
                let length = read.map_err(|error| Failure::Other(format!("interface: {error}")))?;
                // A full queue drops the packet like a full interface would.
                let _ = to_node.try_send(buffer[..length].to_vec());
            }
            Some(packet) = from_node.recv() => {
                if let Err(error) = device.send(&packet).await {
                    // A packet the kernel refuses (for example an address
                    // that is not configured) does not stop the node.
                    warn("interface", &error.to_string());
                }
            }
            changed = status.changed() => {
                if changed.is_err() {
                    break;
                }
                let snapshot = status.borrow_and_update().clone();
                wanted.clone_from(&snapshot.system_routes);
                reconcile(&mut installed, &wanted);
                if let Some(claim) = &claim {
                    seen = claim.routes.view(&claim.owner);
                }
                observe(&snapshot, device.name());
            }
            Some(Ok(())) = async {
                match &mut others_changed {
                    Some(changed) => Some(changed.changed().await),
                    None => std::future::pending().await,
                }
            } => {
                // Another network took or freed routes: freed ones may be
                // ours now (the scanner updates this machine's networks),
                // and a managed network may have taken ours.
                if let Some(claim) = &claim {
                    let now = claim.routes.view(&claim.owner);
                    if now != seen {
                        reconcile(&mut installed, &wanted);
                        seen = claim.routes.view(&claim.owner);
                    }
                }
            }
            // The node may keep running for a moment after withdrawing its
            // advertisements (spec §15.7 rule 6); the interface keeps
            // carrying its traffic until it ends.
            () = &mut until, if !stopping => {
                stopping = true;
                let _ = stop.send(true);
            }
            result = &mut node => {
                return match result {
                    Ok(Ok(())) if stopping => Ok(()),
                    Ok(Ok(())) => Err(Failure::Other("the node stopped".into())),
                    Ok(Err(error)) => Err(Failure::Other(error.to_string())),
                    Err(error) => Err(Failure::Other(error.to_string())),
                };
            }
        }
    }
    let _ = stop.send(true);
    match node.await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(Failure::Other(error.to_string())),
        Err(error) => Err(Failure::Other(error.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_gateway_that_cannot_carry_its_group_range_stops_being_its_gateway() {
        let net = |text: &str| IpNet::parse(text).unwrap();
        let text = serde_json::json!({
            "config_version": 1,
            "network": { "name": "office", "secret": "s3cret", "kind": "legacy" },
            "node": { "address": "10.144.144.5/24", "role": "full", "instance_id": "gw-a" },
            "peers": [{ "server": "peer.example", "port": 40000 }],
            "subnets": { "advertise": ["192.168.10.0/24", "192.168.20.0/24"] },
            "host_groups": [
                { "cidr": "10.127.1.0/24", "gateway": "gw-a" },
                { "cidr": "10.127.2.0/24", "gateway": "gw-b", "backup_gateway": "gw-a" },
                { "cidr": "10.127.3.0/24", "gateway": "gw-a" },
            ],
        })
        .to_string();
        let mut settings = settings_from_json(&text).expect("valid");
        assert!(forwards(&settings));
        assert_eq!(settings.carried_subnets().len(), 5);
        // The host carries one LAN and one group range only.
        let withdrawn = withdraw_uncarried(
            &mut settings,
            &[net("192.168.10.0/24"), net("10.127.3.0/24")],
        );
        // The alert lists the subnets and the group ranges alike.
        assert_eq!(
            withdrawn,
            vec![
                net("192.168.20.0/24"),
                net("10.127.1.0/24"),
                net("10.127.2.0/24")
            ]
        );
        assert_eq!(settings.advertise_subnets, vec![net("192.168.10.0/24")]);
        assert_eq!(
            settings.withheld_groups,
            vec![net("10.127.1.0/24"), net("10.127.2.0/24")]
        );
        let roles: Vec<IpNet> = settings
            .gateway_groups()
            .into_iter()
            .map(|(group, _)| group.cidr)
            .collect();
        assert_eq!(roles, vec![net("10.127.3.0/24")]);
        assert_eq!(
            settings.carried_subnets(),
            vec![net("192.168.10.0/24"), net("10.127.3.0/24")]
        );
        // The groups stay known (custom paths and names are checked
        // against them).
        assert_eq!(settings.host_groups.len(), 3);
    }

    #[test]
    fn group_ranges_are_forwarded_but_never_translated() {
        let net = |text: &str| IpNet::parse(text).unwrap();
        let text = serde_json::json!({
            "config_version": 1,
            "network": { "name": "office", "secret": "s3cret", "kind": "legacy" },
            "node": { "address": "10.144.144.5/24", "role": "full", "instance_id": "gw-a" },
            "peers": [{ "server": "peer.example", "port": 40000 }],
            "subnets": { "advertise": ["192.168.10.0/24"] },
            "host_groups": [
                { "cidr": "10.127.1.0/24", "gateway": "gw-a" },
                { "cidr": "10.127.2.0/24", "gateway": "gw-b", "backup_gateway": "gw-a" },
                { "cidr": "10.127.3.0/24", "gateway": "gw-b" },
            ],
        })
        .to_string();
        let settings = settings_from_json(&text).expect("valid");
        let carried = settings.carried_subnets();
        assert_eq!(carried.len(), 3);
        // A host that translates (Windows) is given the plain subnet only,
        // so the group ranges are withheld for the other gateway.
        assert_eq!(
            plain_subnets(&settings, &carried),
            vec![net("192.168.10.0/24")]
        );
        let lan = vec![
            ("en0".to_owned(), net("192.168.10.0/24")),
            ("en1".to_owned(), net("10.127.1.0/24")),
            ("en0".to_owned(), net("10.127.2.0/24")),
        ];
        // macOS: forwarded on every LAN interface, translated only towards
        // the plain subnet.
        assert_eq!(
            nat_targets(&settings, &lan),
            vec![("en0".to_owned(), net("192.168.10.0/24"))]
        );
        // Only group ranges: forwarding without any translation target.
        assert!(nat_targets(&settings, &lan[1..]).is_empty());
        let plain = plain_subnets(&settings, &carried);
        let mut settings = settings;
        let withdrawn = withdraw_uncarried(&mut settings, &plain);
        assert_eq!(withdrawn, vec![net("10.127.1.0/24"), net("10.127.2.0/24")]);
        assert_eq!(
            settings.withheld_groups,
            vec![net("10.127.1.0/24"), net("10.127.2.0/24")]
        );
        assert!(WINDOWS_GROUPS_WITHHELD.starts_with("Windows cannot carry host group ranges"));
        assert!(WINDOWS_GROUPS_WITHHELD.ends_with("needs a gateway on another platform"));
        // Windows: the group ranges were reported by `start_host`; the
        // generic warning lists only the rest. Elsewhere it lists all.
        let all = vec![net("192.168.10.0/24"), net("10.127.1.0/24")];
        let groups = vec![net("10.127.1.0/24")];
        assert_eq!(
            unreported(all.clone(), &groups, true),
            vec![net("192.168.10.0/24")]
        );
        assert_eq!(unreported(all.clone(), &groups, false), all);
    }

    #[test]
    fn an_idle_node_recovers_once_per_process_unless_already_recovered() {
        // Nothing recovered, no idle attempt yet: recover (no record needed).
        assert!(idle_recovery_needed(false, false));
        // An earlier idle attempt, successful or not: not again.
        assert!(!idle_recovery_needed(false, true));
        // This process already recovered: the record is its own guards'.
        assert!(!idle_recovery_needed(true, false));
        assert!(!idle_recovery_needed(true, true));
    }

    fn config(address: &str) -> String {
        serde_json::json!({
            "config_version": 1,
            "network": { "name": "office", "secret": "s3cret", "kind": "legacy" },
            "node": { "address": address, "role": "access" },
            "peers": [{ "server": "peer.example", "port": 40000 }],
        })
        .to_string()
    }

    #[test]
    fn a_change_of_the_forwarding_switches_is_named() {
        assert_eq!(forwarding_change((true, false), (true, false)), None);
        let off = forwarding_change((true, false), (false, false)).unwrap();
        assert!(
            off.starts_with("IPv4 forwarding was switched off;"),
            "{off}"
        );
        let both = forwarding_change((true, false), (false, true)).unwrap();
        assert!(
            both.starts_with("IPv4 forwarding was switched off, IPv6 forwarding was switched on;"),
            "{both}"
        );
    }

    #[test]
    fn a_bad_configuration_is_a_configuration_failure() {
        let failure = settings_from_json("{").err().expect("not json");
        assert_eq!(failure.exit_code(), 2);
        assert_eq!(failure.kind(), "config");
        assert!(failure.json().get("conflict").is_none());
        let failure = settings_from_json("{\"config_version\": 999}")
            .err()
            .expect("missing fields");
        assert_eq!(failure.exit_code(), 2);
    }

    #[test]
    fn a_port_in_use_is_busy() {
        let error = io::Error::from(io::ErrorKind::AddrInUse);
        let failure = busy("port_in_use", "listen", &error);
        assert_eq!(failure.exit_code(), 3);
        let line = failure.json();
        assert_eq!(line["error"], "conflict");
        assert_eq!(line["conflict"], "port_in_use");
        #[cfg(unix)]
        {
            let error = io::Error::from_raw_os_error(libc::EBUSY);
            let failure = busy("tun_in_use", "interface", &error);
            assert_eq!(failure.exit_code(), 3);
            assert_eq!(failure.json()["conflict"], "tun_in_use");
        }
        let error = io::Error::from(io::ErrorKind::PermissionDenied);
        let failure = busy("tun_in_use", "interface", &error);
        assert_eq!(failure.exit_code(), 1);
        assert_eq!(failure.json()["error"], "runtime");
        assert!(failure.json().get("conflict").is_none());
    }

    #[test]
    fn the_status_line_names_the_interface_and_neighbours() {
        let snapshot = Snapshot {
            peer_id: 7,
            neighbours: vec![3, 9],
            routes: vec![(3, 3, 1), (9, 9, 1), (12, 9, 2)],
            ..Snapshot::default()
        };
        let line: serde_json::Value =
            serde_json::from_str(&status_line(&snapshot, "anixmesh0")).expect("json");
        assert_eq!(line["interface"], "anixmesh0");
        assert_eq!(line["neighbours"], serde_json::json!([3, 9]));
        assert_eq!(line["reachable"], 3);
        assert_eq!(line["duplicate_id"], false);
        assert_eq!(line["static_key"], serde_json::Value::Null);
        assert_eq!(line["local_networks_read"], false);
        assert_eq!(line["foreign_overlaps"], serde_json::json!([]));
        assert_eq!(line["advertising"], serde_json::json!([]));
        assert_eq!(line["standing_in"], serde_json::json!([]));
        assert_eq!(line["paths"], serde_json::json!([]));
        assert_eq!(line["members"], serde_json::json!([]));
        let members = Snapshot {
            members: vec![
                outbound_mesh::driver::Member {
                    peer_id: 3,
                    hops: 1,
                    transport: Some("tcp"),
                    direct: Some(outbound_mesh::driver::DirectInfo {
                        state: "connected",
                        reason: None,
                        failures: 0,
                        method: Some("punch"),
                    }),
                    ..Default::default()
                },
                outbound_mesh::driver::Member {
                    peer_id: 12,
                    via: vec![3],
                    hops: 2,
                    direct: Some(outbound_mesh::driver::DirectInfo {
                        state: "backoff",
                        reason: Some("all_candidates_failed"),
                        failures: 1,
                        method: None,
                    }),
                    ..Default::default()
                },
            ],
            ..Snapshot::default()
        };
        let line: serde_json::Value =
            serde_json::from_str(&status_line(&members, "anixmesh0")).expect("json");
        assert_eq!(
            line["members"],
            serde_json::json!([
                {"peer_id": 3, "connection": "direct", "hops": 0, "via": [],
                 "transport": "tcp",
                 "direct": {"state": "connected", "reason": null, "failures": 0,
                            "method": "punch"}},
                {"peer_id": 12, "connection": "relay", "hops": 1, "via": [3],
                 "transport": null,
                 "direct": {"state": "backoff", "reason": "all_candidates_failed",
                            "failures": 1, "method": null}},
            ])
        );
        let carried = Snapshot {
            advertising: vec![IpNet::parse("172.20.0.0/24").unwrap()],
            standing_in: vec![IpNet::parse("172.20.0.0/24").unwrap()],
            ..Snapshot::default()
        };
        let line: serde_json::Value =
            serde_json::from_str(&status_line(&carried, "anixmesh0")).expect("json");
        assert_eq!(line["advertising"], serde_json::json!(["172.20.0.0/24"]));
        assert_eq!(line["standing_in"], serde_json::json!(["172.20.0.0/24"]));
        let read = Snapshot {
            local_networks_read: true,
            foreign_overlaps: vec![IpNet::parse("100.64.0.0/10").unwrap()],
            ..Snapshot::default()
        };
        let line: serde_json::Value =
            serde_json::from_str(&status_line(&read, "anixmesh0")).expect("json");
        assert_eq!(line["local_networks_read"], true);
        assert_eq!(
            line["foreign_overlaps"],
            serde_json::json!(["100.64.0.0/10"])
        );
        let secure = Snapshot {
            static_key: Some([7; 32]),
            not_native: Some(12),
            ..Snapshot::default()
        };
        let line: serde_json::Value =
            serde_json::from_str(&status_line(&secure, "anixmesh0")).expect("json");
        assert_eq!(line["static_key"], encode_key(&[7; 32]));
        assert_eq!(line["not_native"], 12);
        assert_eq!(line["refused"], serde_json::Value::Null);
        assert_eq!(line["sync_oversize"]["received"], serde_json::Value::Null);

        let refused = Snapshot {
            refusal: Some(outbound_mesh::node::RefusalInfo {
                kind: outbound_mesh::link::Refusal::SecretMismatch,
                remote: Some("192.0.2.5:40000".parse().unwrap()),
            }),
            ..Snapshot::default()
        };
        let line: serde_json::Value =
            serde_json::from_str(&status_line(&refused, "anixmesh0")).expect("json");
        assert_eq!(
            line["refused"],
            serde_json::json!({"code": "secret_mismatch", "address": "192.0.2.5:40000"})
        );

        let mut oversize = Snapshot::default();
        oversize.sync_oversize.received = Some((9, 8_400_000));
        oversize.counters.refused_at_capacity = 3;
        let line: serde_json::Value =
            serde_json::from_str(&status_line(&oversize, "anixmesh0")).expect("json");
        assert_eq!(line["sync_oversize"]["received"]["peer"], 9);
        assert_eq!(line["sync_oversize"]["received"]["bytes"], 8_400_000);
        assert_eq!(line["sync_oversize"]["refused_at_capacity"], 3);
    }

    #[test]
    fn the_static_key_is_kept_next_to_the_configuration() {
        let dir = std::env::temp_dir().join(format!("mesh-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let config = dir.join("mesh.json");
        let path = key_path(&config);
        assert_eq!(path, dir.join("mesh.json.key"));
        let _ = std::fs::remove_file(&path);
        let first = static_key(&path).expect("new key");
        let second = static_key(&path).expect("same key");
        assert_eq!(first.public(), second.public());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path)
                .expect("key file")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::write(&path, b"short").expect("overwrite");
        assert_eq!(static_key(&path).err().map(|f| f.exit_code()), Some(2));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn route_changes_add_the_new_and_remove_the_gone() {
        let net = |text: &str| IpNet::parse(text).expect("network");
        let installed = [net("192.168.10.0/24"), net("172.16.0.0/16")];
        let wanted = [net("192.168.10.0/24"), net("10.20.0.0/16")];
        let (add, remove) = route_changes(&installed, &wanted);
        assert_eq!(add, [net("10.20.0.0/16")]);
        assert_eq!(remove, [net("172.16.0.0/16")]);
        let (add, remove) = route_changes(&wanted, &wanted);
        assert!(add.is_empty() && remove.is_empty());
    }

    #[test]
    fn a_key_file_is_written_whole_and_kept() {
        let dir = std::env::temp_dir().join(format!("mesh-key-whole-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("office.key");
        let first = static_key(&path).expect("made").public();
        assert_eq!(std::fs::read(&path).unwrap().len(), LEN);
        assert_eq!(static_key(&path).expect("read").public(), first);
        // No temporary file is left behind.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_valid_configuration_gives_matching_interface_addresses() {
        let settings = settings_from_json(&config("10.144.0.5/24")).expect("valid");
        let (address, v6) =
            tun::addresses(settings.address.address(), settings.address.prefix(), None)
                .expect("IPv4 address");
        assert_eq!(address, (std::net::Ipv4Addr::new(10, 144, 0, 5), 24));
        assert!(v6.is_none());
    }
}
