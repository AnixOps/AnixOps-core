//! The managed networks a node agent runs through the kernel's local
//! management API (`GET` / `PUT /v1/mesh`, `docs/architecture/mesh-status.md`
//! "节点程序管理 API"): one listener set, virtual interface and socket
//! driver per network, as `run` has for one.
//!
//! The kernel does not keep the networks: the agent sends its last `PUT`
//! again after a restart. What it does keep, in its state directory:
//!
//! - `instance_id`: this device's instance ID, made once and shared by all
//!   networks; it changes only when the directory is removed.
//! - `keys/<network>.key`: each network's static key (named by a digest of
//!   `network.name`, readable by the owner only), unless the configuration
//!   carries `node.private_key`. Keys stay when a network leaves the list,
//!   so that taking it back keeps the key the panel already lists.
//! - `overrides/<network>.json`: the subnets the user routes through the
//!   mesh although they overlap a network of this machine
//!   (`PUT /v1/mesh/subnet_route`, spec §15.4), `{"mesh": ["<cidr>", ...]}`,
//!   named like the key. A local override: it outlives restarts and leaving
//!   the list, and never changes the network's configuration.
//!
//! - `region-probe.json` and `keys/region-probe`: the region measurement
//!   history and the probe responder's key ([`crate::region_probe`]).
//!
//! A border node's request also carries a `backbone` section; its backbone
//! runs beside the networks and meets its region network through that
//! network's hub ([`crate::border`]).
//! External network bridges (spec §15.12, `docs/architecture/mesh-bridge.md`)
//! run beside the networks that carry an `external_bridge` section, only
//! when the switch `mesh_external_bridge` is on (`anixcore` since kernel
//! 0.4.0: unless its config says false; `ManagedMesh::open` alone: off). Then the node
//! probes nftables (one transaction, no lock) and checks that the host
//! directory is fit before it lists `mesh_external_bridge`, and holds no
//! lock until a `PUT` installs a network with an `external_bridge`: it takes
//! the host's bridge lock then, for those networks only, and lets go when no
//! network bridges any more (a subnet router of another node program on the
//! same host keeps working meanwhile). The host-wide mark
//! `/run/anixops-mesh-host/bridge-active` says a bridge was installed: only then
//! does a node program clear the bridge tables, under the host lock, at
//! start-up (bridges on or off) and when it goes. Off and without the mark,
//! the node never calls `nft` or touches conntrack.
//!
//! On Linux, a network that advertises subnets this machine carries routes
//! the mesh to them through a `mesh_bridge::router` table (requirement R10,
//! `docs/architecture/mesh-module.md`, Linux host changes), under the same
//! host lock and the same active mark as the bridges. The first such network
//! takes the lock if no bridge holds it yet, cleans up what an earlier
//! process left and probes nftables ([`Bridging::routers`]); that is tried
//! while the lock is held; a refusal lasts for the process, so a process
//! that lost the lock to a `run` node stays without routing, and withdraws
//! its advertised subnets (`subnet_router_lock_held`), until it restarts.
//! The lock is held while a bridge or a router runs and released, with the
//! mark cleaned up, when the last of them goes.
//! The top-level `region` object starts the region measurement and, on
//! border nodes, the probe responder.

use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use mesh_bridge::apply::{ALERT_APPLY_FAILED, ALERT_IPV6_FORWARDING_OFF};
use mesh_bridge::{
    ApplyError as BridgeApplyError, Bridge, Forwarding, Host as BridgeHost, HostDir, HostLock,
    SystemHost,
};
use outbound_mesh::address_allocations::FEATURE as ADDRESS_ALLOCATIONS_FEATURE;
use outbound_mesh::bridge::ExternalBridge;
use outbound_mesh::config::{encode_key, CustomPath, GatewayRole, HostGroupUpdate, PathTarget};
use outbound_mesh::dns::DnsSettings;
use outbound_mesh::driver::{Listeners, Snapshot};
use outbound_mesh::secure::noise::KeyPair;
use outbound_mesh::status::{
    Alert, AlertCode, ApplyError, BoxFuture, ExternalBridgeStatus, FailureCode, HostGroupState,
    ManagedBackbone, ManagedNetwork, ManagedNetworkStatus, ManagedPath, ManagedPathTarget,
    ManagedPeer, ManagedStatus, MeshControl, NetworkFailure, NetworkStaticKey, OverrideError,
    SubnetRoute, MAX_ROUTE_OVERRIDES,
};
use outbound_mesh::waypoint::Reason;
use outbound_mesh::{IpNet, MeshSettings};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

use crate::border::{BorderInstance, Hub, RegionView};
use crate::region_probe::RegionRuntime;
use crate::serve::{self, AbortOnDrop, Failure, HostRoutes};
use crate::tun::{self, Tun};
use outbound_mesh::region::directory::RegionSection;

#[cfg(target_os = "linux")]
mod legacy_host;
#[cfg(target_os = "linux")]
mod legacy_lifecycle;
#[cfg(target_os = "linux")]
mod legacy_observation;

/// Features this implementation adds to `GET /v1/status`. `mesh_dns` and
/// `mesh_resolver_address`: each network's `dns` section, with the
/// resolver address answered on the network's interface (spec §15.9.2).
/// `mesh_native_keys`
/// is listed because `network.kind` and `native_keys` are handled as spec
/// §8.3.1 asks: admission, waiting for the list (`native_keys_pending`),
/// refusing members off the list (`peer_not_native`) and `static_keys`.
/// `mesh_address_allocations` supplies the evidence for address alerts.
/// [`HOST_GROUPS_FEATURE`], [`REGION_PROBE_FEATURE`] and [`PATHS_FEATURE`]
/// are added only when the operator turned host groups
/// ([`ManagedMesh::with_host_groups`]), regions
/// ([`ManagedMesh::with_regions`]) or custom paths
/// ([`ManagedMesh::with_paths`]) on; no list below has them.
pub const FEATURES: &[&str] = &[
    "mesh",
    "mesh_dns",
    "mesh_resolver_address",
    "mesh_native_keys",
    ADDRESS_ALLOCATIONS_FEATURE,
];

/// Listed only while host groups are enabled (`mesh_host_groups`; `anixcore`
/// enables it unless its config says false): the `host_groups` section of a network is then applied
/// (spec §15.7: gateway and standby gateway advertisement, DNS answers and
/// reverse zones for the group ranges). Off, an `apply` whose networks
/// carry a non-empty `host_groups` is refused ([`HOST_GROUPS_DISABLED`]).
pub const HOST_GROUPS_FEATURE: &str = "mesh_host_groups";

/// The refusal of `host_groups` while host groups are off.
pub const HOST_GROUPS_DISABLED: &str = "host_groups_disabled";

/// Listed only while regions are enabled (`mesh_regions`; `anixcore` enables
/// it unless its config says false): `PUT /v1/mesh` then takes the top-level `region` object, which
/// starts the region measurement and, on a border node, the probe
/// responder, and `GET /v1/mesh` gives `region_probe` (appendix D.9). Off,
/// the management API refuses the object (`regions_disabled`), a region
/// handed over anyway is dropped and no `region_probe` is given.
pub use outbound_mesh::control_device::REGION_PROBE_FEATURE;

/// Listed with [`REGION_PROBE_FEATURE`], under the same switch: a network's
/// `region_request` (appendix D.7 item 3) is then taken, and a pending one
/// holds back the region change suggestion (D.9.2). Off, the management
/// API refuses it (`regions_disabled`).
pub use outbound_mesh::control_device::REGION_REQUEST_FEATURE;

/// The refusal of a network whose advertised prefixes (`subnets.advertise`
/// with `external_bridge.routes`) and host group ranges exceed field 5.
pub const SUBNETS_OVER_LIMIT: &str = "subnets_over_limit";

/// Listed only while custom paths are enabled (`mesh_paths`; `anixcore`
/// enables it unless its config says false): `routing.paths` is then applied as spec §17.2 asks
/// (waypoint encapsulation, capability queries, fallback and the `paths`
/// status), and a changed path list reaches a running network without a
/// restart (`mesh_set_paths`). Off, a body with `routing.paths` or
/// `node.waypoint_relay` is refused ([`PATHS_DISABLED`]).
pub const PATHS_FEATURE: &str = "mesh_paths";

/// The refusal of `routing.paths` while custom paths are off.
pub const PATHS_DISABLED: &str = "paths_disabled";

/// [`FEATURES`] once this process can bridge: it holds the host's bridge
/// lock, nftables took the probe and the start-up cleanup ran. Every
/// feature of [`FEATURES`] stays listed.
pub const FEATURES_WITH_BRIDGE: &[&str] = &[
    "mesh",
    "mesh_dns",
    "mesh_resolver_address",
    "mesh_native_keys",
    ADDRESS_ALLOCATIONS_FEATURE,
    mesh_bridge::FEATURE,
];

/// Listed only when the operator turned the backbone on
/// ([`ManagedMesh::with_backbone`]): `PUT /v1/mesh` then takes the
/// top-level `backbone` section and `GET /v1/mesh` gives its status (spec
/// §17.3, appendix B and C). Off, a body with the section is refused.
pub const BACKBONE_FEATURE: &str = "mesh_backbone";

/// [`FEATURES`] with the backbone on.
pub const FEATURES_WITH_BACKBONE: &[&str] = &[
    "mesh",
    "mesh_dns",
    "mesh_resolver_address",
    "mesh_native_keys",
    ADDRESS_ALLOCATIONS_FEATURE,
    BACKBONE_FEATURE,
];

/// [`FEATURES_WITH_BRIDGE`] with the backbone on.
pub const FEATURES_WITH_BRIDGE_AND_BACKBONE: &[&str] = &[
    "mesh",
    "mesh_dns",
    "mesh_resolver_address",
    "mesh_native_keys",
    ADDRESS_ALLOCATIONS_FEATURE,
    mesh_bridge::FEATURE,
    BACKBONE_FEATURE,
];

/// The refusal of a `backbone` section while the backbone is off.
pub const BACKBONE_DISABLED: &str = "backbone_disabled";

/// Interface names: `anixmesh-<n>`, the lowest number free (the adapter's
/// name on Windows). macOS names a `utun` interface itself; the name it
/// gave is the one kept.
const INTERFACE_PREFIX: &str = "anixmesh-";

/// Tries to take the host lock for a network that carries a bridge before
/// it is refused: five waits of [`mesh_bridge::lock::LOCK_RETRY`], about a
/// second.
const BRIDGE_LOCK_ATTEMPTS: u32 = 6;

/// How long a stopped network may take to close before it is cut off: more
/// than the wait after withdrawing its advertisements (spec §15.7 rule 6).
const STOP_TIMEOUT: Duration = Duration::from_secs(5);
const _: () = assert!(STOP_TIMEOUT.as_secs() > outbound_mesh::node::WITHDRAW_WAIT.as_secs());

/// A running network that has reached none of its configured peers for
/// this long reports `unreachable_peers`.
const UNREACHABLE_AFTER: Duration = Duration::from_secs(30);

/// The managed mesh of one node program.
pub struct ManagedMesh {
    inner: Arc<Inner>,
}

struct Inner {
    dir: PathBuf,
    instance_id: String,
    networks: Mutex<Vec<Instance>>,
    /// One per network of the last request, by tag.
    hubs: Mutex<BTreeMap<String, Arc<Hub>>>,
    backbone: Mutex<Option<BorderInstance>>,
    /// The operator's switch (`mesh_backbone`; `anixcore` passes true unless its
    /// config says false, a library caller that never sets it gets off): off, no
    /// backbone section is taken and this node never carries other
    /// regions' prefixes.
    backbone_enabled: AtomicBool,
    /// The operator's switch (`mesh_paths`; same defaults as `backbone_enabled`): off, no
    /// network takes `routing.paths`, so the waypoint code stays closed.
    paths_enabled: AtomicBool,
    /// The operator's switch (`mesh_regions`; same defaults as `backbone_enabled`): off, no
    /// region object is taken, so neither the measurement nor the probe
    /// responder runs.
    regions_enabled: AtomicBool,
    /// The operator's switch (`mesh_host_groups`; same defaults as `backbone_enabled`): off, no
    /// network takes `host_groups`.
    host_groups_enabled: AtomicBool,
    #[cfg(target_os = "linux")]
    legacy_forwarding: Mutex<legacy_lifecycle::MigrationState>,
    #[cfg(target_os = "linux")]
    legacy_forwarding_enabled: AtomicBool,
    bridging: Arc<Bridging>,
    /// Held by the task that replaces the networks, not by the request:
    /// a request that times out does not let the next one start while
    /// the first is still at work.
    applying: tokio::sync::Mutex<()>,
    /// The status from before the replacement in progress, given while
    /// the networks are being replaced.
    previous: Mutex<Option<ManagedStatus>>,
    /// The system routes the running networks installed.
    routes: HostRoutes,
    region: Mutex<RegionRuntime>,
}

/// The host side of external bridges and, on Linux, of the subnet routers:
/// both go through the one host, forwarding switch, lock and mark.
struct Bridging {
    host: Arc<dyn BridgeHost>,
    forwarding: Arc<Forwarding>,
    /// The operator left bridges on and nftables took the probe: this
    /// process may bridge ([`Bridging::available`]). Only then is the
    /// capability listed. It does not mean the host lock is held: that is
    /// taken only while a network carries an `external_bridge`
    /// ([`Bridging::take_bridge_lock`]).
    bridges: bool,
    /// The host lock, shared by the bridges and the routers of this
    /// process. Held only while one of them needs it.
    held: Mutex<Held>,
    /// The last attempt to take the lock for a bridge failed (another
    /// process holds it, or the host directory is not fit); why. Only the
    /// networks that carry an `external_bridge` show it.
    lock_denied: Mutex<Option<String>>,
    /// The host directory is not fit to hold the lock, found at the start-up
    /// cleanup of a left mark (spec §15.12 item 9). A node-wide alert. A lock
    /// another live process holds is not this: the mark is then that
    /// process's, and nothing is alerted.
    lock_held: bool,
    /// Why, when `lock_held`: the alert detail.
    lock_detail: Option<String>,
    /// The start-up cleanup under the mark failed; the error. Bridge rules
    /// may be left, so the mark stays (`external_bridge_cleanup_failed`).
    /// Linux: a subnet router's cleanup that then succeeds, as the lock
    /// holder, resets it ([`Bridging::take_routing_lock`]).
    cleanup_failed: Mutex<Option<String>>,
    /// That reset happened: the host is clean now, but the bridges stay off
    /// until the process restarts, which a refusal says.
    cleaned_later: std::sync::atomic::AtomicBool,
    /// The host directory with the lock and the active mark
    /// ([`mesh_bridge::lock::active_mark_path`]; another directory in
    /// tests); `None`: the mark is never written.
    dir: Option<Arc<HostDir>>,
    #[cfg(target_os = "linux")]
    routing: Routing,
}

/// The host lock of this process, and who relies on it.
#[derive(Default)]
struct Held {
    lock: Option<HostLock>,
    /// A network of this process has, or is about to install, a bridge.
    bridges: bool,
    /// How many subnet routers rely on it: one per running router
    /// ([`RouterTicket`]), reserved by [`Bridging::routers`]. The lock goes
    /// when the last router and the last bridge are gone.
    routers: usize,
}

/// Lets go of what an apply took for its bridges when the apply is dropped
/// before it finished (the management API's request timeout): the lock a
/// blocking task takes after that goes back by the task itself
/// ([`Bridging::take_bridge_lock_waiting_unless`]).
struct ApplyGuard {
    bridging: Arc<Bridging>,
    cancelled: Arc<AtomicBool>,
    committed: bool,
}

impl ApplyGuard {
    fn new(bridging: &Arc<Bridging>) -> Self {
        Self {
            bridging: Arc::clone(bridging),
            cancelled: Arc::new(AtomicBool::new(false)),
            committed: false,
        }
    }
}

impl Drop for ApplyGuard {
    fn drop(&mut self) {
        if !self.committed {
            // Set before the release: a task that takes the lock after it
            // sees the flag and lets go itself.
            self.cancelled.store(true, Ordering::SeqCst);
            self.bridging.release_bridge_lock();
        }
    }
}

/// The one attempt of the subnet routers to take the host lock, made when
/// the first network needs one.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct Routing {
    state: Mutex<RoutingState>,
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct RoutingState {
    /// The one attempt this process makes while the lock is held. The lock
    /// itself is in [`Bridging::held`]; when the last router and bridge let
    /// it go, a successful outcome is forgotten so that the next router
    /// takes the lock (and cleans up) afresh. A refusal stays for the life
    /// of the process.
    outcome: Option<Result<(), RouterRefusal>>,
}

/// Why this process has no subnet router.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
enum RouterRefusal {
    /// Another process holds the host lock, or the host directory is not
    /// fit; the reason.
    LockHeld(String),
    /// Something else failed; nothing is left installed.
    Failed(String),
}

#[cfg(target_os = "linux")]
impl std::fmt::Display for RouterRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LockHeld(detail) => write!(
                f,
                "cannot take the host lock ({detail}), so no subnet is routed or advertised"
            ),
            Self::Failed(detail) => f.write_str(detail),
        }
    }
}

impl Bridging {
    /// No bridges, and nothing touched on the host.
    #[cfg(test)]
    fn off() -> Self {
        Self::with_host(Arc::new(SystemHost))
    }

    fn with_host(host: Arc<dyn BridgeHost>) -> Self {
        Self {
            forwarding: Forwarding::new(host.clone()),
            host,
            bridges: false,
            held: Mutex::new(Held::default()),
            lock_denied: Mutex::new(None),
            lock_held: false,
            lock_detail: None,
            cleanup_failed: Mutex::new(None),
            cleaned_later: std::sync::atomic::AtomicBool::new(false),
            dir: None,
            #[cfg(target_os = "linux")]
            routing: Routing::default(),
        }
    }

    /// The bridges of this node program.
    ///
    /// Off unless the operator left them on (`enabled`): then nothing on
    /// the host is touched, unless the host-wide mark says some node
    /// program may have left bridge tables. Those are removed under the
    /// host lock whatever `enabled` says, so that a left table cannot
    /// bridge an interface of the same name this program brings up; when
    /// the lock is held elsewhere nothing is removed and nothing is raised:
    /// a mark with the lock held by a live process is that process's own.
    ///
    /// On (spec §15.12 item 9 and the recheck of #357, Y1, Y2): the start-up
    /// cleanup first, when the mark is there, under the lock; then the
    /// nftables probe, which loads and deletes its own table in one
    /// transaction and so needs no lock. The lock is released again: a
    /// process that has no network with an `external_bridge` holds no lock,
    /// so that a subnet router of another node program on the same host
    /// keeps it ([`Bridging::take_bridge_lock`] takes it when a bridge is
    /// installed). The capability is listed when the probe passed and the
    /// host directory is fit to hold the lock; a lock another process holds
    /// at that moment is no reason to withhold it, since the networks that
    /// carry a bridge are refused then and the others are not touched.
    ///
    /// The lock of the cleanup is tried once; start-up never waits for a
    /// lock. A failed cleanup raises
    /// `external_bridge_cleanup_failed` and keeps the mark, with the tracked
    /// connections still to be deleted in it.
    ///
    /// The same lock also guards the Linux subnet routers' tables (#379),
    /// which take it later, on their own terms ([`Bridging::routers`]).
    ///
    /// `dir` is the host directory with the lock and the mark
    /// ([`HostDir::host`] in production). One that is not fit (missing and
    /// this process not root, a link, writable by others, owned by someone
    /// else) counts as a lock that cannot be taken, with the reason as the
    /// alert detail of the networks that carry a bridge.
    fn start(enabled: bool, host: Arc<dyn BridgeHost>, dir: Arc<HostDir>) -> Self {
        let mut bridging = Self::with_host(host);
        let left = dir.has_mark() || mesh_bridge::legacy_apply::may_need_recovery(&dir);
        bridging.dir = Some(dir.clone());
        // Forwarding clears its record in the mark once it gave forwarding
        // back, so that a later cleanup does not write 0 over a value the
        // operator set meanwhile.
        bridging.forwarding = Forwarding::with_mark(bridging.host.clone(), Some(dir.clone()));
        if !enabled && !left {
            return bridging;
        }
        let mut cleaning = None;
        if left {
            // One try, no waiting: every holder of the lock cleans up on
            // taking it and keeps the mark only while it holds the lock, so
            // a mark with the lock held by another live process is that
            // process's own (a subnet router of `anixops-mesh run`). Nothing
            // is cleaned up then, nothing is alerted; the process that owns
            // the mark cleans it, and a bridge of this process cleans up on
            // taking the lock later ([`Bridging::take_bridge_lock`]).
            match HostLock::acquire(&dir) {
                Ok(lock) => cleaning = Some(lock),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => {
                    // The host directory is not fit to hold the lock.
                    bridging.lock_held = mesh_bridge::hostdir::cannot_take(&error);
                    if bridging.lock_held {
                        bridging.lock_detail = Some(error.to_string());
                    }
                    // macOS and Windows have no external bridge; nothing to say.
                    if error.kind() != io::ErrorKind::Unsupported {
                        eprintln!("mesh: bridge tables may be left on this host: {error}");
                    }
                    return bridging;
                }
            }
            if cleaning.is_some() {
                if let Err(error) = bridging.cleanup() {
                    eprintln!("mesh: external bridge unavailable: start-up cleanup: {error}");
                    bridging.cleanup_failed = Mutex::new(Some(error.to_string()));
                    return bridging;
                }
            }
        }
        if !enabled {
            // The lock goes again: the routers take it when they need it.
            return bridging;
        }
        // Is the host directory fit to hold the lock? Without a cleanup
        // that held it, try once, without waiting, and let go at once.
        if cleaning.is_none() {
            match HostLock::acquire(&dir) {
                Ok(lock) => cleaning = Some(lock),
                // Held by another node program: bridges are refused while
                // it is, the capability is not withheld for that.
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                // macOS and Windows have no external bridge; nothing to say.
                Err(error) if error.kind() == io::ErrorKind::Unsupported => return bridging,
                Err(error) => {
                    // Not root, no host directory, a link, ...: no bridge can
                    // be installed here. Said once, here, and only the
                    // networks that carry a bridge show it.
                    eprintln!("mesh: external bridge not offered: {error}");
                    *lock(&bridging.lock_denied) = Some(error.to_string());
                    return bridging;
                }
            }
        }
        if let Err(error) = mesh_bridge::probe(bridging.host.as_ref()) {
            if error.kind() == io::ErrorKind::NotFound {
                eprintln!("mesh: external bridge not offered: nft was not found");
            } else {
                eprintln!("mesh: external bridge not offered: nftables probe: {error}");
            }
            return bridging;
        }
        // `HostLock` releases the lock on drop on Linux; it has no drop glue
        // elsewhere, where the lock is never taken.
        #[allow(clippy::drop_non_drop)]
        drop(cleaning);
        bridging.bridges = true;
        bridging
    }

    /// This process may bridge: the operator left bridges on and the probe
    /// went through. Not the same as holding the lock, which is taken
    /// while a bridge is installed ([`Bridging::take_bridge_lock`]) or a
    /// subnet router relies on it.
    fn available(&self) -> bool {
        self.bridges
    }

    /// This process holds the host lock, for bridges or for a router.
    fn holds_lock(&self) -> bool {
        lock(&self.held).lock.is_some()
    }

    /// Takes the host lock for a network that carries an
    /// `external_bridge`, with one try and no waiting (the install path
    /// waits first, [`Bridging::take_bridge_lock_waiting`]), when this
    /// process does not hold it yet; the lock a router holds is shared. With
    /// the lock new to this process, a mark that is there is cleaned up
    /// first: no bridge of this process exists, so what it names is left
    /// by another node program. The `start_refused` detail when it cannot;
    /// the refusal is also kept for the status of the networks that carry
    /// a bridge ([`Bridging::denied`]). Blocks: call it off the async
    /// threads where it matters.
    fn take_bridge_lock(&self) -> Result<(), String> {
        self.take_bridge_lock_within(1)
    }

    /// [`Bridging::take_bridge_lock`] that waits for a holder about to let
    /// go (another process in its start-up cleanup, a subnet router that
    /// is starting): up to [`BRIDGE_LOCK_ATTEMPTS`] tries,
    /// [`mesh_bridge::lock::LOCK_RETRY`] apart, only while the lock is busy,
    /// about one second at most. Sleeps: call it off the async threads.
    fn take_bridge_lock_waiting(&self) -> Result<(), String> {
        self.take_bridge_lock_within(BRIDGE_LOCK_ATTEMPTS)
    }

    /// [`Bridging::take_bridge_lock_waiting`] for an apply that may be
    /// cancelled meanwhile (the management API's request timeout drops it):
    /// when `cancelled` is set by the time the lock is taken, the task lets
    /// it go again itself, since the apply that would have settled it is
    /// gone ([`ApplyGuard`]).
    fn take_bridge_lock_waiting_unless(&self, cancelled: &AtomicBool) -> Result<(), String> {
        let result = self.take_bridge_lock_waiting();
        if cancelled.load(Ordering::SeqCst) {
            self.release_bridge_lock();
        }
        result
    }

    fn take_bridge_lock_within(&self, attempts: u32) -> Result<(), String> {
        {
            let mut held = lock(&self.held);
            if held.lock.is_some() {
                // The lock is kept after a failed cleanup
                // ([`Bridging::release_unused`]): try again before a bridge
                // is put over what may be left.
                if lock(&self.cleanup_failed).is_some() {
                    if let Err(error) = self.cleanup() {
                        *lock(&self.cleanup_failed) = Some(error.to_string());
                        return Err("external_bridge_cleanup_failed".to_owned());
                    }
                    *lock(&self.cleanup_failed) = None;
                }
                held.bridges = true;
                *lock(&self.lock_denied) = None;
                return Ok(());
            }
        }
        let Some(dir) = self.dir.as_deref() else {
            return Err("external_bridge_unsupported".to_owned());
        };
        // The wait is not under `held`: the routers and the status take it.
        let mut attempt = 1;
        let acquired = loop {
            match HostLock::acquire(dir) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock && attempt < attempts => {
                    attempt += 1;
                    std::thread::sleep(mesh_bridge::lock::LOCK_RETRY);
                }
                result => break result,
            }
        };
        // The routing state first, as everywhere ([`Bridging::settle`]).
        #[cfg(target_os = "linux")]
        let mut routing = lock(&self.routing.state);
        let mut held = lock(&self.held);
        let taken = match acquired {
            Ok(taken) => taken,
            Err(error) if mesh_bridge::hostdir::cannot_take(&error) => {
                *lock(&self.lock_denied) = Some(error.to_string());
                return Err("external_bridge_lock_held".to_owned());
            }
            Err(error) => {
                return Err(format!(
                    "{ALERT_APPLY_FAILED}: {}: {error}",
                    dir.lock_path().display()
                ))
            }
        };
        if dir.has_mark() || mesh_bridge::legacy_apply::may_need_recovery(dir) {
            if let Err(error) = self.cleanup() {
                eprintln!("mesh: external bridge unavailable: cleanup: {error}");
                *lock(&self.cleanup_failed) = Some(error.to_string());
                return Err("external_bridge_cleanup_failed".to_owned());
            }
            *lock(&self.cleanup_failed) = None;
        }
        *lock(&self.lock_denied) = None;
        held.lock = Some(taken);
        held.bridges = true;
        // A router refused because another program held the lock: this
        // process holds it now, so the next router shares it instead of
        // staying refused until the restart.
        #[cfg(target_os = "linux")]
        if matches!(routing.outcome, Some(Err(RouterRefusal::LockHeld(_)))) {
            routing.outcome = None;
        }
        Ok(())
    }

    /// No network carries a bridge any more: lets go of the host lock,
    /// unless a subnet router still relies on it (the router's own end
    /// does it then, [`Bridging::router_gone`]). The mark and the tables of
    /// the bridges that went are cleaned up first, as the lock holder.
    fn release_bridge_lock(&self) {
        self.settle(|held| held.bridges = false);
    }

    /// A subnet router that reserved the lock ([`Bridging::routers`]) is
    /// gone, its table removed: the last user lets the lock go.
    #[cfg(target_os = "linux")]
    fn router_gone(&self) {
        self.settle(|held| held.routers = held.routers.saturating_sub(1));
    }

    /// Changes who relies on the lock and, when nobody does, cleans up the
    /// mark and gives the lock back. The routing state is taken before
    /// `held`, as [`Bridging::routers`] does; a lock that goes also
    /// forgets the router outcome that said it was held.
    #[cfg(target_os = "linux")]
    fn settle(&self, change: impl FnOnce(&mut Held)) {
        let mut state = lock(&self.routing.state);
        let mut held = lock(&self.held);
        change(&mut held);
        self.release_unused(&mut held);
        if held.lock.is_none() && matches!(state.outcome, Some(Ok(()))) {
            state.outcome = None;
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn settle(&self, change: impl FnOnce(&mut Held)) {
        let mut held = lock(&self.held);
        change(&mut held);
        self.release_unused(&mut held);
    }

    /// With no bridge and no router left, removes what the mark names and
    /// lets the lock go.
    fn release_unused(&self, held: &mut Held) {
        if held.bridges || held.routers > 0 || held.lock.is_none() {
            return;
        }
        let marked = self
            .dir
            .as_ref()
            .is_some_and(|dir| dir.has_mark() || mesh_bridge::legacy_apply::may_need_recovery(dir));
        if marked {
            if let Err(error) = self.cleanup() {
                // Rules may be left: the lock and the mark stay with this
                // process, so that no other node program takes the lock and
                // trusts a clean host. The alert says so
                // (`external_bridge_cleanup_failed`); the next release or
                // the next bridge retries the cleanup, and so does the
                // restart (the mark is still there, the lock goes with the
                // process).
                eprintln!("mesh: bridge cleanup: {error}");
                *lock(&self.cleanup_failed) = Some(error.to_string());
                return;
            }
            *lock(&self.cleanup_failed) = None;
        }
        held.lock = None;
    }

    /// Why the last attempt to take the lock for a bridge failed, if it did.
    fn denied(&self) -> Option<String> {
        lock(&self.lock_denied).clone()
    }

    /// Linux: makes sure this process may install a subnet router and
    /// reserves the host lock for it until [`Bridging::router_gone`]
    /// ([`RouterTicket`]). The first call decides for as long as the lock
    /// is held (a refusal: for the life of the process). Shares the lock the
    /// bridges hold at that moment; the lock then stays while a router
    /// runs. Otherwise takes it
    /// ([`mesh_bridge::lock::acquire_waiting`]), cleans
    /// up what an earlier process left, as the lock holder (no bridge of
    /// this process exists, since it did not hold the lock), and probes
    /// nftables. Blocks: call it off the async threads.
    ///
    /// A process that cannot take the lock because a `run` node (or another
    /// node program) holds it stays without routers, `LockHeld`, until it
    /// restarts: trying again at every network could take the lock between
    /// two networks of one apply and clean up under the first one's tables.
    #[cfg(target_os = "linux")]
    fn routers(&self) -> Result<(), RouterRefusal> {
        let mut state = lock(&self.routing.state);
        let outcome = match &state.outcome {
            Some(outcome) => outcome.clone(),
            None => {
                let outcome = self.take_routing_lock();
                state.outcome = Some(outcome.clone());
                outcome
            }
        };
        if outcome.is_ok() {
            // Under the routing state: a release cannot slip in between.
            lock(&self.held).routers += 1;
        }
        outcome
    }

    /// [`Bridging::routers`] without the cache.
    #[cfg(target_os = "linux")]
    fn take_routing_lock(&self) -> Result<(), RouterRefusal> {
        let mut held = lock(&self.held);
        if held.lock.is_some() {
            // A bridge holds it (cleaned up when it took it): share it.
            return Ok(());
        }
        let Some(dir) = self.dir.as_deref() else {
            return Err(RouterRefusal::Failed(
                "the host lock and the active mark are not set up".to_owned(),
            ));
        };
        let taken = match mesh_bridge::lock::acquire_waiting(dir) {
            Ok(taken) => taken,
            Err(error) if mesh_bridge::hostdir::cannot_take(&error) => {
                return Err(RouterRefusal::LockHeld(error.to_string()))
            }
            Err(error) => {
                return Err(RouterRefusal::Failed(format!(
                    "{}: {error}",
                    dir.lock_path().display()
                )))
            }
        };
        let failed =
            |context: &str, error: io::Error| RouterRefusal::Failed(format!("{context}: {error}"));
        let (count, _) = crate::forward_linux::clean_host(self.host.as_ref(), dir)
            .map_err(|error| failed("start-up cleanup", error))?;
        if count > 0 {
            eprintln!("mesh: removed {count} bridge or router table(s)");
        }
        // The mark and the tables an earlier run left are gone: what the
        // failed start-up cleanup could not remove, this one did, so the
        // alert goes (bridges stay off until the process restarts).
        if lock(&self.cleanup_failed).take().is_some() {
            self.cleaned_later
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        mesh_bridge::probe(self.host.as_ref()).map_err(|error| failed("nftables probe", error))?;
        held.lock = Some(taken);
        Ok(())
    }

    /// Merges what a bridge or router is about to need into the mark
    /// before it is installed: that the tables may be on the host, and
    /// whether IPv4 forwarding was off while `subnets` have an IPv4 one
    /// (Linux, [`crate::forward_linux::mark_merge`]). What the mark holds
    /// stays.
    fn mark_active(&self, subnets: &[IpNet]) -> io::Result<()> {
        let Some(dir) = &self.dir else {
            return Ok(());
        };
        #[cfg(target_os = "linux")]
        {
            crate::forward_linux::mark_merge(self.host.as_ref(), dir, subnets)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = subnets;
            mesh_bridge::mark::touch(dir)
        }
    }

    /// Removes every bridge table on the host and the tracked connections
    /// the mark lists, then the mark ([`mesh_bridge::mark::cleanup`]).
    /// When something is left, the mark stays, with the connections still
    /// to be deleted written into it. An unreadable mark does not keep the
    /// tables: they go, and the mark stays with the error, since its
    /// connections are not known.
    fn cleanup(&self) -> io::Result<()> {
        let count = match &self.dir {
            Some(dir) => {
                let recovered = mesh_bridge::legacy_apply::recover(self.host.as_ref(), dir)?;
                mesh_bridge::mark::cleanup(self.host.as_ref(), dir)? + usize::from(recovered)
            }
            None => mesh_bridge::cleanup_marked(self.host.as_ref(), &[])
                .map_err(|failure| failure.error)?,
        };
        if count > 0 {
            eprintln!("mesh: removed {count} bridge table(s)");
        }
        Ok(())
    }
}

impl Drop for Inner {
    /// At exit the networks go first (each bridge and each router removes
    /// its own table), then the cleanup runs once more (spec §15.12 item 9),
    /// when a bridge or router was installed: this process holds the host
    /// lock and the mark is there.
    fn drop(&mut self) {
        lock(&self.networks).clear();
        let marked =
            self.bridging.dir.as_ref().is_some_and(|dir| {
                dir.has_mark() || mesh_bridge::legacy_apply::may_need_recovery(dir)
            });
        if self.bridging.holds_lock() && marked {
            if let Err(error) = self.bridging.cleanup() {
                eprintln!("mesh: bridge cleanup at exit: {error}");
            }
        }
    }
}

struct Instance {
    tag: String,
    settings: MeshSettings,
    /// The network's static public key; `None` when it could not be read.
    /// Listed in `static_keys` in the secure mode only.
    public: Option<[u8; 32]>,
    state: State,
}

enum State {
    /// A managed network whose native key list lacks this node; the
    /// detail is `empty` or `self_missing`.
    Waiting(&'static str),
    /// The network could not start.
    Refused(FailureCode, String),
    Running(Box<Running>),
}

struct Running {
    interface: String,
    #[cfg(target_os = "linux")]
    forwarding_interface: Option<outbound_mesh::legacy_forwarding::Interface>,
    #[cfg(target_os = "linux")]
    migration_updates: Option<Arc<tokio::sync::Mutex<outbound_mesh::driver::MigrationRouteSender>>>,
    #[cfg(target_os = "linux")]
    legacy_witness: Option<outbound_mesh::driver::LegacyWitnessHandle>,
    /// Dropping or sending stops the network.
    stop: Option<oneshot::Sender<()>>,
    native_keys: watch::Sender<Option<Vec<[u8; 32]>>>,
    dns: watch::Sender<DnsSettings>,
    paths: watch::Sender<Vec<CustomPath>>,
    host_groups: watch::Sender<HostGroupUpdate>,
    /// The subnet route overrides, handed to the running driver.
    route_overrides: watch::Sender<Vec<IpNet>>,
    snapshot: watch::Receiver<Snapshot>,
    /// Why the network stopped on its own, once it has.
    exit: Arc<Mutex<Option<String>>>,
    task: JoinHandle<()>,
    /// The network's external bridge, when it has one.
    bridge: Option<Bridge>,
    started: Instant,
    /// What the host side withdrew at start (advertised subnets the
    /// machine does not carry); its alert follows the host groups
    /// ([`HostAlerts::alert`]).
    host_alerts: HostAlerts,
    /// The host changes, undone by `stop_running` after the task ends.
    host: Arc<HostHold>,
    /// The subnets and group ranges the host side set up forwarding for. A
    /// change of what the node carries restarts the network
    /// ([`same_but_hot`]), so this is what [`withheld_groups`] judges by.
    host_carried: Vec<IpNet>,
    /// The group ranges the driver has as withheld now.
    withheld: Vec<IpNet>,
    /// Those of them the host side listed in `host_alerts` at start (not
    /// on Windows: that node leaves all of them to [`group_alert`]).
    withheld_listed: Vec<IpNet>,
    /// The alert for the other withheld ranges ([`update_groups`]).
    group_alert: Option<Alert>,
}

impl ManagedMesh {
    /// Opens the state directory `dir`, creating it and the instance ID
    /// when they are missing. External bridges stay off.
    pub fn open(dir: impl Into<PathBuf>) -> io::Result<Self> {
        Self::open_with_options(dir, false)
    }

    /// [`ManagedMesh::open`], with external bridges (spec §15.12) when
    /// `external_bridge` is set: the operator's `mesh_external_bridge`.
    pub fn open_with_options(dir: impl Into<PathBuf>, external_bridge: bool) -> io::Result<Self> {
        Self::open_with(dir, |_| {
            Bridging::start(
                external_bridge,
                Arc::new(SystemHost),
                Arc::new(HostDir::host()),
            )
        })
    }

    fn open_with(
        dir: impl Into<PathBuf>,
        bridging: impl FnOnce(&Path) -> Bridging,
    ) -> io::Result<Self> {
        let dir = dir.into();
        create_private_dir(&dir)?;
        create_private_dir(&dir.join("keys"))?;
        create_private_dir(&dir.join("overrides"))?;
        let instance_id = instance_id(&dir.join("instance_id"))?;
        let bridging = bridging(&dir);
        Ok(Self {
            inner: Arc::new(Inner {
                region: Mutex::new(RegionRuntime::new(&dir)),
                dir,
                instance_id,
                networks: Mutex::new(Vec::new()),
                hubs: Mutex::new(BTreeMap::new()),
                backbone: Mutex::new(None),
                backbone_enabled: AtomicBool::new(false),
                paths_enabled: AtomicBool::new(false),
                regions_enabled: AtomicBool::new(false),
                host_groups_enabled: AtomicBool::new(false),
                #[cfg(target_os = "linux")]
                legacy_forwarding: Mutex::default(),
                #[cfg(target_os = "linux")]
                legacy_forwarding_enabled: AtomicBool::new(false),
                bridging: Arc::new(bridging),
                applying: tokio::sync::Mutex::new(()),
                previous: Mutex::new(None),
                routes: HostRoutes::default(),
            }),
        })
    }

    /// This device's instance ID.
    pub fn instance_id(&self) -> &str {
        &self.inner.instance_id
    }

    /// Turns the inter-region backbone on or off (the operator's
    /// `mesh_backbone`; off when not called). Off, `mesh_backbone` is not
    /// listed and an `apply` with a backbone is refused as invalid
    /// ([`BACKBONE_DISABLED`]), so the node never becomes a border node.
    /// Set before the first `apply`.
    pub fn with_backbone(self, enabled: bool) -> Self {
        self.inner.backbone_enabled.store(enabled, Ordering::SeqCst);
        self
    }

    fn backbone_enabled(&self) -> bool {
        self.inner.backbone_enabled.load(Ordering::SeqCst)
    }

    /// Turns custom paths on or off (the operator's `mesh_paths`; off when
    /// not called). Off, `mesh_paths` is not listed and an `apply` whose
    /// networks carry `routing.paths` is refused as invalid
    /// ([`PATHS_DISABLED`]); the running networks stay as they are. Set
    /// before the first `apply`.
    pub fn with_paths(self, enabled: bool) -> Self {
        self.inner.paths_enabled.store(enabled, Ordering::SeqCst);
        self
    }

    fn paths_enabled(&self) -> bool {
        self.inner.paths_enabled.load(Ordering::SeqCst)
    }

    /// Turns regions on or off (the operator's `mesh_regions`; off when not
    /// called). Off, `mesh_region_probe` is not listed, a region handed
    /// over is dropped (no measurement, no probe responder) and the status
    /// has no `region_probe`. Set before the first `apply`.
    pub fn with_regions(self, enabled: bool) -> Self {
        self.inner.regions_enabled.store(enabled, Ordering::SeqCst);
        self
    }

    fn regions_enabled(&self) -> bool {
        self.inner.regions_enabled.load(Ordering::SeqCst)
    }

    /// Turns host groups on or off (the operator's `mesh_host_groups`; off
    /// when not called). Off, `mesh_host_groups` is not listed and an
    /// `apply` whose networks carry a non-empty `host_groups` is refused as
    /// invalid ([`HOST_GROUPS_DISABLED`]); the running networks stay as
    /// they are. Set before the first `apply`.
    pub fn with_host_groups(self, enabled: bool) -> Self {
        self.inner
            .host_groups_enabled
            .store(enabled, Ordering::SeqCst);
        self
    }

    /// Enables the Linux migration endpoint on a node intentionally serving
    /// as a migration bridge. Host and route qualification is still required
    /// for every published direction.
    #[cfg(target_os = "linux")]
    pub fn with_legacy_forwarding(self, enabled: bool) -> Self {
        self.inner
            .legacy_forwarding_enabled
            .store(enabled, Ordering::SeqCst);
        self
    }

    fn legacy_forwarding_available(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.inner.legacy_forwarding_enabled.load(Ordering::SeqCst)
                && !lock(&self.inner.legacy_forwarding).faulted()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    fn host_groups_enabled(&self) -> bool {
        self.inner.host_groups_enabled.load(Ordering::SeqCst)
    }
}

/// A file name for `network`: a digest of its name.
fn file_stem(network: &str) -> String {
    let digest = Sha256::digest(network.as_bytes());
    digest[..16].iter().map(|b| format!("{b:02x}")).collect()
}

/// The overrides file: the subnets routed through the mesh.
#[derive(serde::Serialize, serde::Deserialize, Default)]
struct OverridesFile {
    mesh: Vec<String>,
}

impl Inner {
    fn key_path(&self, network: &str) -> PathBuf {
        self.dir
            .join("keys")
            .join(format!("{}.key", file_stem(network)))
    }

    fn overrides_path(&self, network: &str) -> PathBuf {
        self.dir
            .join("overrides")
            .join(format!("{}.json", file_stem(network)))
    }

    /// The subnets `network` routes through the mesh against the overlap
    /// rule; none when there is no file. An unreadable file counts as none,
    /// which is the safe default (spec §15.4), and is reported.
    fn route_overrides(&self, network: &str) -> Vec<IpNet> {
        let path = self.overrides_path(network);
        let text = match std::fs::read(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Vec::new(),
            Err(error) => {
                eprintln!("mesh: subnet route overrides of a network not read: {error}");
                return Vec::new();
            }
        };
        match serde_json::from_slice::<OverridesFile>(&text) {
            Ok(file) => file
                .mesh
                .iter()
                .filter_map(|text| IpNet::parse(text))
                .map(|net| net.trunc())
                .take(MAX_ROUTE_OVERRIDES)
                .collect(),
            Err(_) => {
                eprintln!("mesh: subnet route overrides of a network not understood");
                Vec::new()
            }
        }
    }

    /// Writes `network`'s overrides whole: a temporary file renamed over
    /// the old one, readable by the owner only.
    fn save_route_overrides(&self, network: &str, subnets: &[IpNet]) -> io::Result<()> {
        use std::io::Write;
        let path = self.overrides_path(network);
        let file = OverridesFile {
            mesh: subnets.iter().map(ToString::to_string).collect(),
        };
        let body = serde_json::to_vec(&file).map_err(io::Error::other)?;
        let mut temporary = path.clone().into_os_string();
        temporary.push(format!(".{}.tmp", std::process::id()));
        let temporary = PathBuf::from(temporary);
        let written = (|| {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create(true).truncate(true);
            // On Windows the file takes the access list of the state
            // directory.
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut out = options.open(&temporary)?;
            // A file left by an earlier attempt keeps its mode on open.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                out.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            }
            out.write_all(&body)?;
            out.sync_all()?;
            std::fs::rename(&temporary, &path)
        })();
        if written.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        written
    }

    /// Saves one override for the network `tag` and hands the list to its
    /// driver when it runs.
    fn set_subnet_route(
        &self,
        tag: &str,
        subnet: IpNet,
        route: SubnetRoute,
    ) -> Result<(), OverrideError> {
        let networks = lock(&self.networks);
        let instance = networks
            .iter()
            .find(|instance| instance.tag == tag)
            .ok_or(OverrideError::UnknownNetwork)?;
        let name = &instance.settings.network_name;
        let mut subnets = self.route_overrides(name);
        let subnet = subnet.trunc();
        match route {
            SubnetRoute::Mesh if subnets.contains(&subnet) => return Ok(()),
            SubnetRoute::Mesh if subnets.len() >= MAX_ROUTE_OVERRIDES => {
                return Err(OverrideError::Invalid(format!(
                    "at most {MAX_ROUTE_OVERRIDES} subnets per network may be routed through the mesh"
                )))
            }
            SubnetRoute::Mesh => subnets.push(subnet),
            SubnetRoute::Local if !subnets.contains(&subnet) => return Ok(()),
            SubnetRoute::Local => subnets.retain(|net| *net != subnet),
        }
        self.save_route_overrides(name, &subnets)
            .map_err(|error| OverrideError::Failed(format!("saving the override: {error}")))?;
        if let State::Running(running) = &instance.state {
            running.route_overrides.send_replace(subnets);
        }
        Ok(())
    }

    fn static_key(&self, settings: &MeshSettings) -> Result<KeyPair, Failure> {
        match &settings.private_key {
            Some(private) => Ok(KeyPair::from_private_ref(private)),
            None => serve::static_key(&self.key_path(&settings.network_name)),
        }
    }

    /// Takes the running networks for a replacement; until
    /// [`Inner::finish`] the status still describes them.
    fn take_for_replace(&self) -> Vec<Instance> {
        let mut networks = lock(&self.networks);
        let mut previous = lock(&self.previous);
        if previous.is_none() {
            *previous = Some(self.describe(&networks));
        }
        std::mem::take(&mut *networks)
    }

    fn finish(&self, networks: Vec<Instance>) {
        let bridged = networks.iter().any(|instance| {
            matches!(&instance.state, State::Running(running) if running.bridge.is_some())
        });
        *lock(&self.networks) = networks;
        if !bridged {
            // No network bridges any more: the host lock goes, so that
            // another node program's subnet router can have it.
            self.bridging.release_bridge_lock();
        }
        *lock(&self.previous) = None;
    }

    fn status(&self) -> ManagedStatus {
        if let Some(previous) = lock(&self.previous).clone() {
            return previous;
        }
        self.describe(&lock(&self.networks))
    }

    async fn replace(
        &self,
        wanted: Vec<ManagedNetwork>,
        backbone: Option<ManagedBackbone>,
    ) -> ManagedStatus {
        // The status keeps describing the backbone being replaced too
        // (`replace_networks` clears it when done).
        {
            let networks = lock(&self.networks);
            *lock(&self.previous) = Some(self.describe(&networks));
        }
        // The backbone first: one that stays keeps running through the
        // network changes, the others stop before their network does.
        let current_backbone = lock(&self.backbone).take();
        let kept_backbone = match current_backbone {
            Some(mut running) => {
                if backbone.as_ref().is_some_and(|next| running.keep(next)) {
                    Some(running)
                } else {
                    let hub = lock(&self.hubs).get(&running.tag).cloned();
                    running.stop(hub.as_deref()).await;
                    None
                }
            }
            None => None,
        };
        let backbone = if kept_backbone.is_some() {
            None
        } else {
            backbone
        };
        let tags: Vec<String> = wanted.iter().map(|network| network.tag.clone()).collect();
        // With the backbone off no network gets a hub, so no driver is
        // handed a border side at all (#401 audit L1).
        if self.backbone_enabled.load(Ordering::SeqCst) {
            let mut hubs = lock(&self.hubs);
            for tag in &tags {
                hubs.entry(tag.clone()).or_insert_with(Hub::new);
            }
        }
        let mut status = self.replace_networks(wanted).await;
        {
            let mut hubs = lock(&self.hubs);
            hubs.retain(|tag, hub| {
                let stays = tags.contains(tag);
                if !stays {
                    hub.withdraw();
                }
                stays
            });
        }
        let started = backbone.map(|backbone| {
            let tag = format!(
                "{}{}",
                outbound_mesh::status::TAG_PREFIX,
                backbone.settings.region
            );
            // The management API checked that the region network is in the
            // request, so its hub exists.
            let hub = lock(&self.hubs).get(&tag).cloned().unwrap_or_else(Hub::new);
            BorderInstance::start(backbone, &hub)
        });
        *lock(&self.backbone) = kept_backbone.or(started);
        status.backbone = lock(&self.backbone).as_ref().map(BorderInstance::status);
        status
    }

    async fn replace_networks(&self, wanted: Vec<ManagedNetwork>) -> ManagedStatus {
        // Should the replacement fail midway, the status stops describing
        // networks that are gone.
        struct Finished<'a>(&'a Inner);
        impl Drop for Finished<'_> {
            fn drop(&mut self) {
                *lock(&self.0.previous) = None;
            }
        }
        let _finished = Finished(self);
        let mut apply = ApplyGuard::new(&self.bridging);
        let mut current: Vec<Instance> = self.take_for_replace();
        let mut next: Vec<Option<Instance>> = Vec::with_capacity(wanted.len());
        let mut starts = Vec::new();
        let mut stopping = Vec::new();
        for (index, mut network) in wanted.into_iter().enumerate() {
            // Tells the node which host groups it is a gateway of.
            network.settings.instance_id = Some(self.instance_id.clone());
            let previous = current
                .iter()
                .position(|instance| instance.tag == network.tag)
                .map(|at| current.remove(at));
            let previous = previous.map(|mut instance| {
                network
                    .settings
                    .retain_address_allocations_from(&instance.settings);
                let kept = keep(&mut instance, &network.settings);
                (instance, kept)
            });
            match previous {
                Some((instance, true)) => next.push(Some(instance)),
                Some((instance, false)) => {
                    stopping.push(instance);
                    next.push(None);
                    starts.push((index, network));
                }
                None => {
                    next.push(None);
                    starts.push((index, network));
                }
            }
        }
        // Whatever leaves or restarts stops first, so that its ports and
        // interface name are free for the networks that start.
        // In parallel: each may wait after withdrawing its advertisements
        // (spec §15.7 rule 6).
        stopping.append(&mut current);
        for instance in &stopping {
            if let Some(hub) = lock(&self.hubs).get(&instance.tag) {
                hub.publish_region(RegionView::default());
            }
        }
        let stops: Vec<_> = stopping
            .into_iter()
            .map(|instance| tokio::spawn(stop(instance)))
            .collect();
        for handle in stops {
            let _ = handle.await;
        }
        let mut taken: Vec<String> = next
            .iter()
            .flatten()
            .filter_map(|instance| match &instance.state {
                State::Running(running) => Some(running.interface.clone()),
                _ => None,
            })
            .collect();
        // The virtual subnets in use: no two networks share one (spec
        // §15.4), or packets for one would go into the other.
        let mut occupied: Vec<IpNet> = next
            .iter()
            .flatten()
            .filter(|instance| matches!(instance.state, State::Running(_)))
            .flat_map(|instance| virtual_subnets(&instance.settings))
            .collect();
        for (index, network) in starts {
            let instance = self
                .start(network, &mut taken, &occupied, &apply.cancelled)
                .await;
            if let State::Running(_) = instance.state {
                occupied.extend(virtual_subnets(&instance.settings));
            }
            next[index] = Some(instance);
        }
        let networks: Vec<Instance> = next.into_iter().flatten().collect();
        let status = self.describe(&networks);
        // `finish` settles the lock from here on; nothing is awaited between.
        apply.committed = true;
        self.finish(networks);
        status
    }

    async fn start(
        &self,
        network: ManagedNetwork,
        taken: &mut Vec<String>,
        occupied: &[IpNet],
        cancelled: &Arc<AtomicBool>,
    ) -> Instance {
        let ManagedNetwork { tag, settings } = network;
        let key = match self.static_key(&settings) {
            Ok(key) => key,
            Err(failure) => {
                return Instance {
                    tag,
                    settings,
                    public: None,
                    state: State::Refused(FailureCode::StartRefused, failure.detail().to_owned()),
                }
            }
        };
        let public = key.public();
        let instance = |settings, state| Instance {
            tag: tag.clone(),
            settings,
            public: Some(public),
            state,
        };
        if settings.waits_for_native_keys(&public) {
            let detail = waiting_detail(&settings);
            return instance(settings, State::Waiting(detail));
        }
        if let Some((code, detail)) = clash(&settings, occupied) {
            return instance(settings, State::Refused(code, detail));
        }
        let overrides = self.route_overrides(&settings.network_name);
        let hub = lock(&self.hubs).get(&tag).cloned();
        match launch(&settings, key, taken, self, &tag, hub, overrides).await {
            Ok(mut running) => {
                if let Some(section) = &settings.external_bridge {
                    // A busy lock is usually brief (another process in its
                    // start-up cleanup, a router starting): wait for it off
                    // the async threads, so the network does not stay
                    // refused until the next PUT. A refusal is then final
                    // for this apply, and `bridge_up` reports it.
                    if self.bridging.available() && !self.bridging.holds_lock() {
                        let bridging = Arc::clone(&self.bridging);
                        let cancelled = Arc::clone(cancelled);
                        let _ = tokio::task::spawn_blocking(move || {
                            bridging.take_bridge_lock_waiting_unless(&cancelled)
                        })
                        .await;
                    }
                    if let Err(detail) = self.bridge_up(&mut running, section, &settings) {
                        stop_running(running).await;
                        return instance(
                            settings,
                            State::Refused(FailureCode::StartRefused, detail),
                        );
                    }
                }
                taken.push(running.interface.clone());
                instance(settings, State::Running(Box::new(running)))
            }
            Err((code, detail)) => instance(settings, State::Refused(code, detail)),
        }
    }

    /// Installs the bridge of a network that just started; the detail of
    /// the `start_refused` failure when it cannot.
    fn bridge_up(
        &self,
        running: &mut Running,
        section: &ExternalBridge,
        settings: &MeshSettings,
    ) -> Result<(), String> {
        if !self.bridging.available() {
            return Err(
                if self.bridging.lock_held || self.bridging.denied().is_some() {
                    "external_bridge_lock_held".to_owned()
                } else if lock(&self.bridging.cleanup_failed).is_some() {
                    "external_bridge_cleanup_failed".to_owned()
                } else if self
                    .bridging
                    .cleaned_later
                    .load(std::sync::atomic::Ordering::Relaxed)
                {
                    "external_bridge_unsupported: the start-up cleanup failed and a later one succeeded; restart the node program to bridge".to_owned()
                } else {
                    "external_bridge_unsupported".to_owned()
                },
            );
        }
        // The host lock is taken now, for the networks that carry a bridge
        // only, and released when none does.
        self.bridging.take_bridge_lock()?;
        self.bridging
            .mark_active(section.routes())
            .map_err(|error| {
                format!(
                    "{ALERT_APPLY_FAILED}: {}: {error}",
                    mesh_bridge::lock::active_mark_path().display()
                )
            })?;
        let mut bridge = Bridge::new(
            self.bridging.host.clone(),
            self.bridging.forwarding.clone(),
            &running.interface,
        )
        .map_err(|error| error.reason().to_owned())?;
        bridge
            .apply(
                section,
                &settings.virtual_subnets(),
                &settings.local_addresses(),
            )
            .map_err(|error| bridge_failure(&error))?;
        running.bridge = Some(bridge);
        Ok(())
    }

    fn describe(&self, networks: &[Instance]) -> ManagedStatus {
        let lock_held = self.bridging.lock_held;
        let lock_detail = self.bridging.lock_detail.as_deref().unwrap_or_default();
        let cleanup_failed = lock(&self.bridging.cleanup_failed)
            .as_deref()
            .map(cleanup_failed_alert);
        // The lock a bridge could not take: only the networks that carry an
        // `external_bridge` show it; the others never needed it.
        let denied = self.bridging.denied();
        ManagedStatus {
            instance_id: self.instance_id.clone(),
            networks: networks
                .iter()
                .map(|instance| {
                    let mut status = network_status(instance);
                    if lock_held {
                        // Unknown here: another process may bridge for it.
                        status.external_bridge = None;
                        status.alerts.push(lock_held_alert(lock_detail));
                    }
                    if let (Some(detail), Some(_)) = (&denied, &instance.settings.external_bridge) {
                        // Unknown here: another process may bridge for it.
                        status.external_bridge = None;
                        status.alerts.push(lock_held_alert(detail));
                    }
                    if let Some(alert) = &cleanup_failed {
                        // Unknown too: left rules may still bridge.
                        status.external_bridge = None;
                        status.alerts.push(alert.clone());
                    }
                    status
                })
                .collect(),
            static_keys: networks
                .iter()
                .filter(|instance| instance.settings.security.has_forward_secrecy())
                .filter_map(|instance| {
                    instance.public.map(|public| NetworkStaticKey {
                        network: instance.settings.network_name.clone(),
                        static_key: encode_key(&public),
                    })
                })
                .collect(),
            backbone: lock(&self.backbone).as_ref().map(BorderInstance::status),
            alerts: lock_held
                .then(|| lock_held_alert(lock_detail))
                .into_iter()
                .chain(cleanup_failed)
                .collect(),
            region_probe: if self.regions_enabled.load(Ordering::SeqCst) {
                lock(&self.region).status()
            } else {
                None
            },
        }
    }
}

fn cleanup_failed_alert(error: &str) -> Alert {
    Alert {
        code: AlertCode::ExternalBridgeCleanupFailed,
        address: None,
        peer: String::new(),
        detail: error.to_owned(),
    }
}

/// `detail`: why the lock cannot be taken (who holds it, or what is wrong
/// with the host directory); the lock's path when not known.
fn lock_held_alert(detail: &str) -> Alert {
    Alert {
        code: AlertCode::ExternalBridgeLockHeld,
        address: None,
        peer: String::new(),
        detail: if detail.is_empty() {
            mesh_bridge::lock::lock_path().display().to_string()
        } else {
            detail.to_owned()
        },
    }
}

/// The `start_refused` detail of a bridge that could not be installed:
/// the reason code, then nft's or the kernel's words.
fn bridge_failure(error: &BridgeApplyError) -> String {
    match error {
        BridgeApplyError::Invalid(error) => error.reason().to_owned(),
        BridgeApplyError::Host(error) => format!("{ALERT_APPLY_FAILED}: {error}"),
    }
}

impl ManagedMesh {
    /// Runs on a task of its own, so that a caller that goes away midway
    /// does not leave the networks half replaced; the task, not the
    /// caller, holds the turn, so replacements never overlap.
    fn apply_managed_configuration(
        &self,
        mut networks: Vec<ManagedNetwork>,
        backbone: Option<ManagedBackbone>,
        pairs: Vec<outbound_mesh::legacy_forwarding::wire::DecodedPair>,
    ) -> BoxFuture<'_, Result<ManagedStatus, ApplyError>> {
        if !pairs.is_empty() && !self.legacy_forwarding_available() {
            return Box::pin(async {
                Err(ApplyError::Invalid(
                    "legacy_forwarding_disabled: forwarding is unavailable on this node".into(),
                ))
            });
        }
        if backbone.is_some() && !self.backbone_enabled() {
            return Box::pin(async { Err(backbone_disabled()) });
        }
        if !self.host_groups_enabled() {
            if let Some(index) = networks
                .iter()
                .position(|network| !network.settings.host_groups.is_empty())
            {
                return Box::pin(async move { Err(host_groups_disabled(index)) });
            }
        }
        if !self.paths_enabled() {
            if let Some(field) = networks
                .iter()
                .find_map(|network| waypoint_field(&network.settings))
            {
                return Box::pin(async move { Err(paths_disabled(field)) });
            }
        }
        // Field 5 of route information holds `subnets.advertise` and the
        // group ranges this node is a gateway of together: refused as a
        // whole, before anything starts or changes.
        for (index, network) in networks.iter_mut().enumerate() {
            network.settings.instance_id = Some(self.instance_id().to_owned());
            if let Err(message) = network.settings.check_advertised_total() {
                let tag = network.tag.clone();
                return Box::pin(async move {
                    Err(ApplyError::Invalid(format!(
                        "{SUBNETS_OVER_LIMIT}: networks[{index}] ({tag}): {message}"
                    )))
                });
            }
        }
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            tokio::spawn(async move {
                let _turn = inner.applying.lock().await;
                #[cfg(target_os = "linux")]
                let prepared = {
                    let state = lock(&inner.legacy_forwarding);
                    if !pairs.is_empty() && state.faulted() {
                        return Err(ApplyError::Failed(
                            "migration host policy needs recovery".into(),
                        ));
                    }
                    state.prepare(&networks, pairs)?
                };
                #[cfg(not(target_os = "linux"))]
                drop(pairs);
                #[cfg(target_os = "linux")]
                let mesh = ManagedMesh {
                    inner: inner.clone(),
                };
                #[cfg(target_os = "linux")]
                {
                    if let Err(error) = mesh.retire_legacy_forwarding().await {
                        lock(&inner.legacy_forwarding).fault();
                        return Err(ApplyError::Failed(error.to_string()));
                    }
                    lock(&inner.legacy_forwarding).suspend();
                }
                let status = inner.replace(networks, backbone).await;
                #[cfg(target_os = "linux")]
                {
                    if let Err(error) = mesh.clear_stopped_migration_guards().await {
                        lock(&inner.legacy_forwarding).fault();
                        return Err(ApplyError::Failed(error.to_string()));
                    }
                    lock(&inner.legacy_forwarding).commit(prepared);
                    mesh.watch_legacy_forwarding();
                }
                Ok(status)
            })
            .await
            .map_err(|error| {
                ApplyError::Failed(if error.is_panic() {
                    "mesh apply stopped unexpectedly".to_owned()
                } else {
                    format!("mesh apply: {error}")
                })
            })?
        })
    }
}

impl MeshControl for ManagedMesh {
    fn features(&self) -> Vec<&'static str> {
        let mut features = match (self.inner.bridging.available(), self.backbone_enabled()) {
            (true, true) => FEATURES_WITH_BRIDGE_AND_BACKBONE,
            (true, false) => FEATURES_WITH_BRIDGE,
            (false, true) => FEATURES_WITH_BACKBONE,
            (false, false) => FEATURES,
        }
        .to_vec();
        if self.host_groups_enabled() {
            features.push(HOST_GROUPS_FEATURE);
        }
        if self.regions_enabled() {
            features.push(REGION_PROBE_FEATURE);
            features.push(REGION_REQUEST_FEATURE);
        }
        if self.paths_enabled() {
            features.push(PATHS_FEATURE);
        }
        if self.legacy_forwarding_available() {
            features.push(outbound_mesh::legacy_forwarding::wire::FEATURE);
        }
        features
    }

    /// Waits for a replacement in progress, so that the network is found
    /// under its tag.
    fn set_subnet_route(
        &self,
        tag: String,
        subnet: IpNet,
        route: SubnetRoute,
    ) -> BoxFuture<'_, Result<(), OverrideError>> {
        Box::pin(async move {
            let _turn = self.inner.applying.lock().await;
            self.inner.set_subnet_route(&tag, subnet, route)
        })
    }

    /// While networks are being replaced: the status from before.
    fn status(&self) -> ManagedStatus {
        self.inner.status()
    }

    fn apply(
        &self,
        networks: Vec<ManagedNetwork>,
        backbone: Option<ManagedBackbone>,
    ) -> BoxFuture<'_, Result<ManagedStatus, ApplyError>> {
        self.apply_managed_configuration(networks, backbone, Vec::new())
    }

    fn apply_with_legacy_forwarding(
        &self,
        networks: Vec<ManagedNetwork>,
        backbone: Option<ManagedBackbone>,
        pairs: Vec<outbound_mesh::legacy_forwarding::wire::DecodedPair>,
    ) -> BoxFuture<'_, Result<ManagedStatus, ApplyError>> {
        self.apply_managed_configuration(networks, backbone, pairs)
    }

    /// Off (`mesh_regions`), the region is dropped: the management API
    /// refuses it first, this keeps a caller that skips that check from
    /// starting the measurement or the probe responder.
    fn set_region(&self, region: Option<RegionSection>) -> BoxFuture<'_, ()> {
        let region = if self.regions_enabled() { region } else { None };
        lock(&self.inner.region).set(region);
        Box::pin(async {})
    }
}

/// Nothing of the request is applied: the running networks stay as they
/// are.
fn backbone_disabled() -> ApplyError {
    ApplyError::Invalid(format!(
        "{BACKBONE_DISABLED}: backbone: this node does not run a backbone (mesh_backbone is off in the node configuration)"
    ))
}

/// Nothing of the request is applied: the running networks stay as they
/// are.
fn host_groups_disabled(index: usize) -> ApplyError {
    ApplyError::Invalid(format!(
        "{HOST_GROUPS_DISABLED}: networks[{index}].host_groups: this node does not apply host groups (mesh_host_groups is off in the node configuration)"
    ))
}

/// Nothing of the request is applied: the running networks stay as they
/// are.
fn paths_disabled(field: &str) -> ApplyError {
    ApplyError::Invalid(format!(
        "{PATHS_DISABLED}: {field}: this node does not apply custom paths (mesh_paths is off in the node configuration)"
    ))
}

/// The field that would open the waypoint code (spec §17.2): a custom path,
/// or relaying as a waypoint for others.
fn waypoint_field(settings: &MeshSettings) -> Option<&'static str> {
    if !settings.paths.is_empty() {
        Some("routing.paths")
    } else if settings.waypoint_relay {
        Some("node.waypoint_relay")
    } else {
        None
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Whether `instance` can go on under `settings` without a restart: the
/// same settings, or, while it runs, the same but for the native key
/// list, the `dns` section, the custom paths and the host groups, which
/// are handed to the running driver, and the display-only settings.
/// A network that failed to start is tried again. `false` means the
/// instance is to be stopped.
fn keep(instance: &mut Instance, settings: &MeshSettings) -> bool {
    let same = instance.settings == *settings;
    let mut next = settings.clone();
    let update = match &mut instance.state {
        State::Waiting(_) => same || labels_only(&instance.settings, settings),
        State::Refused(..) => false,
        State::Running(running) if !running_ok(running) => false,
        State::Running(running) => {
            if same {
                true
            } else if same_but_hot(&instance.settings, settings)
                && instance
                    .public
                    .is_some_and(|public| !settings.waits_for_native_keys(&public))
            {
                if instance.settings.native_keys != settings.native_keys {
                    let _ = running.native_keys.send(settings.native_keys.clone());
                }
                if instance.settings.dns != settings.dns {
                    let _ = running.dns.send(settings.dns.clone());
                }
                if instance.settings.paths != settings.paths {
                    let _ = running.paths.send(settings.paths.clone());
                }
                if instance.settings.host_groups != settings.host_groups {
                    update_groups(running, settings, true);
                }
                true
            } else if same_but_bridge_allow(&instance.settings, settings) {
                // Only the allow list moved: the bridge takes it without a
                // restart. If it fails, the old rules and status stay with
                // an alert, and the old list is kept so that the next PUT
                // tries again.
                if let (Some(bridge), Some(section)) =
                    (running.bridge.as_mut(), settings.external_bridge.as_ref())
                {
                    if bridge
                        .apply(
                            section,
                            &settings.virtual_subnets(),
                            &settings.local_addresses(),
                        )
                        .is_err()
                    {
                        next.external_bridge = instance.settings.external_bridge.clone();
                    }
                    true
                } else {
                    false
                }
            } else {
                false
            }
        }
    };
    if update {
        instance.settings = next;
    }
    update
}

/// Whether a waiting network takes new display settings without being stopped.
fn labels_only(old: &MeshSettings, new: &MeshSettings) -> bool {
    let mut old = old.clone();
    old.copy_display_settings_from(new);
    old == *new
}

/// Whether `new` differs from `old` only in the bridge's allow list (and
/// the display labels): the same interface and routes, so the advertisement
/// does not move.
fn same_but_bridge_allow(old: &MeshSettings, new: &MeshSettings) -> bool {
    match (&old.external_bridge, &new.external_bridge) {
        (Some(before), Some(after))
            if before.interface() == after.interface() && before.routes() == after.routes() =>
        {
            let mut old = old.clone();
            old.external_bridge.clone_from(&new.external_bridge);
            old.copy_display_settings_from(new);
            old == *new
        }
        _ => false,
    }
}

fn running_ok(running: &Running) -> bool {
    !running.task.is_finished()
}

/// Whether `new` differs from `old` only in what a running network takes
/// without a restart: the native key list, the `dns` section, the custom
/// paths, the host groups (as long as the subnets this node carries, the
/// ranges it is a gateway of among them, stay), and the display-only settings.
fn same_but_hot(old: &MeshSettings, new: &MeshSettings) -> bool {
    // The host changes (the router's table, forwarding) are made at start
    // for the subnets carried then (gateway groups among them), so a change
    // of those restarts the network.
    if old.carried_subnets() != new.carried_subnets() {
        return false;
    }
    let mut old = old.clone();
    old.native_keys.clone_from(&new.native_keys);
    old.copy_display_settings_from(new);
    old.dns.clone_from(&new.dns);
    old.paths.clone_from(&new.paths);
    old.host_groups.clone_from(&new.host_groups);
    old == *new
}

fn waiting_detail(settings: &MeshSettings) -> &'static str {
    match &settings.native_keys {
        Some(keys) if !keys.is_empty() => "self_missing",
        _ => "empty",
    }
}

/// The virtual subnets of a network.
fn virtual_subnets(settings: &MeshSettings) -> Vec<IpNet> {
    std::iter::once(settings.address)
        .chain(settings.address_v6)
        .collect()
}

/// Why a network cannot start next to the running ones whose virtual
/// subnets are `occupied`: the same virtual address (`address_in_use`), or
/// overlapping subnets (`route_overlap`, the subnet as detail).
fn clash(settings: &MeshSettings, occupied: &[IpNet]) -> Option<(FailureCode, String)> {
    for own in virtual_subnets(settings) {
        for other in occupied {
            if other.address() == own.address() {
                return Some((FailureCode::AddressInUse, own.address().to_string()));
            }
            if other.trunc().overlaps(&own.trunc()) {
                return Some((FailureCode::RouteOverlap, own.trunc().to_string()));
            }
        }
    }
    None
}

async fn stop(instance: Instance) {
    if let State::Running(running) = instance.state {
        stop_running(*running).await;
    }
}

async fn stop_running(mut running: Running) {
    // The node withdraws its advertisement and keeps forwarding for the
    // wait that follows (spec §15.7 rule 6), so the bridge, whose routes are
    // part of that advertisement, goes only once the node has stopped.
    if let Some(stop) = running.stop.take() {
        let _ = stop.send(());
    }
    if tokio::time::timeout(STOP_TIMEOUT, &mut running.task)
        .await
        .is_err()
    {
        // Cutting the task off drops the serving, which aborts the
        // driver and frees its sockets and routes; wait for that.
        running.task.abort();
        let _ = (&mut running.task).await;
    }
    if let Some(mut bridge) = running.bridge.take() {
        // On failure the bridge's drop tries once more, and the next
        // start-up cleanup clears what is left.
        if let Err(error) = bridge.remove() {
            eprintln!(
                "mesh: removing the bridge of {}: {error}",
                running.interface
            );
        }
    }
    // After the task and the bridge, however the task ended: the host is
    // back before the network counts as stopped and anything starts in its
    // place.
    running.host.shutdown().await;
}

/// Binds, creates the interface and starts the driver of one network.
async fn launch(
    settings: &MeshSettings,
    key: KeyPair,
    taken: &[String],
    inner: &Inner,
    tag: &str,
    hub: Option<Arc<Hub>>,
    overrides: Vec<IpNet>,
) -> Result<Running, (FailureCode, String)> {
    let (address, address_v6) = tun::addresses(
        settings.address.address(),
        settings.address.prefix(),
        settings
            .address_v6
            .map(|address| (address.address(), address.prefix())),
    )
    .ok_or_else(|| {
        (
            FailureCode::StartRefused,
            "virtual address families are wrong".to_owned(),
        )
    })?;
    let interface = (0..)
        .map(|n| format!("{INTERFACE_PREFIX}{n}"))
        .find(|name| !taken.contains(name))
        .unwrap_or_default();
    let listeners = Listeners::bind(settings)
        .await
        .map_err(|error| refusal("listen", &error, FailureCode::PortInUse))?;
    #[cfg(target_os = "linux")]
    let device = Tun::create_managed(&interface, address, address_v6, settings.mtu);
    #[cfg(not(target_os = "linux"))]
    let device = Tun::create(&interface, address, address_v6, settings.mtu);
    let device = device.map_err(|error| {
        refusal(
            &format!("interface {interface}"),
            &error,
            FailureCode::TunInUse,
        )
    })?;

    let name = device.name().to_owned();
    #[cfg(target_os = "linux")]
    let forwarding_interface = forwarding_interface(&device);
    #[cfg(target_os = "linux")]
    let (migration_updates, migration_routes) = if forwarding_interface.is_some() {
        let (send, receive) = tokio::sync::mpsc::channel(1);
        (
            Some(Arc::new(tokio::sync::Mutex::new(
                outbound_mesh::driver::MigrationRouteSender::new(send),
            ))),
            Some(receive),
        )
    } else {
        (None, None)
    };
    #[cfg(not(target_os = "linux"))]
    let migration_routes = None;
    #[cfg(target_os = "linux")]
    let (legacy_witness, witness_server) = if forwarding_interface.is_some()
        && settings.role == outbound_mesh::config::Role::Full
        && settings.relay
    {
        let (handle, server) = outbound_mesh::driver::LegacyWitnessServer::channel();
        (Some(handle), Some(server))
    } else {
        (None, None)
    };
    #[cfg(not(target_os = "linux"))]
    let witness_server = None;
    // Ours from now on, so that the host side does not count it as another
    // program's interface; held until the network ends.
    let own = crate::host_routes::claim_own_interface(&name);
    let (forwarder, host_alerts, served) =
        host_side(settings, &name, &listeners, &inner.bridging).await;
    // What the host side left of the advertised subnets and group ranges,
    // for the group changes to come.
    let host_carried = served.carried_subnets();
    let withheld = served.withheld_groups.clone();
    // The host side lists them in its alert already (not on Windows: it
    // leaves all of them to the network's own alert).
    let withheld_listed = host_alerts.groups.clone();
    let group_alert = group_alert(&withheld, &withheld_listed);
    let (stop, stopped) = oneshot::channel::<()>();
    let (native_keys, keys) = watch::channel(settings.native_keys.clone());
    let (dns, dns_settings) = watch::channel(settings.dns.clone());
    let (paths, path_list) = watch::channel(settings.paths.clone());
    // The policy never changes while the network runs (a new configuration
    // restarts it); the sender only keeps the receiver open.
    let (policy_keep, route_policy) = watch::channel(settings.route_policy);
    let (host_groups, groups) = watch::channel(HostGroupUpdate {
        groups: served.host_groups.clone(),
        withheld: served.withheld_groups.clone(),
    });
    let (route_overrides, overrides) = watch::channel(overrides);
    let (snapshots, snapshot) = watch::channel(Snapshot::default());
    let exit = Arc::new(Mutex::new(None));
    let exit_of_task = Arc::clone(&exit);
    // The driver gets the advertised subnets the machine carries; the
    // instance keeps the requested settings, so that a later apply compares
    // against what was asked for.
    let settings = served;
    let virtual_subnets = settings.virtual_subnets();
    let held = Arc::new(HostHold::new(&settings.network_name, forwarder));
    let held_by_driver = Arc::clone(&held);
    let held_by_task = Arc::clone(&held);
    let host = (inner.routes.clone(), tag.to_owned());
    let task = tokio::spawn(async move {
        let _own = own;
        let _policy_keep = policy_keep;
        let until = async {
            let _ = stopped.await;
        };
        let border = hub.as_ref().map(|hub| hub.driver_side());
        let observed = settings.clone();
        // On a task of its own, so that a panic is seen and reported.
        let serving = tokio::spawn(serve::serve_with(
            settings,
            key,
            listeners,
            device,
            until,
            serve::Updates {
                native_keys: keys,
                dns: dns_settings,
                paths: path_list,
                route_policy,
                host_groups: groups,
                route_overrides: overrides,
                migration_routes,
                legacy_witness: witness_server,
            },
            border,
            Some(host),
            move |next, _| {
                if let Some(hub) = &hub {
                    hub.publish_region(RegionView::of(&observed, next));
                }
                if let Some(forwarder) = lock(&held_by_driver.guard).as_mut() {
                    let mut sources = virtual_subnets.clone();
                    sources.extend(next.system_routes.iter().copied());
                    if let Err(error) = forwarder.set_sources(&sources) {
                        eprintln!("mesh: host forwarding: {error}");
                    }
                }
                snapshots.send_replace(next.clone());
            },
        ));
        let _cut_off_together = AbortOnDrop(serving.abort_handle());
        let exit = match serving.await {
            Ok(Ok(())) => None,
            Ok(Err(failure)) => Some(failure.detail().to_owned()),
            // The panic message is not shown: it may carry anything.
            Err(error) if error.is_panic() => Some("the network stopped unexpectedly".to_owned()),
            Err(error) => Some(error.to_string()),
        };
        // A network that ended on its own puts the host back now; a stopped
        // one is finished by `stop_running`, which waits for this too.
        held_by_task.begin_shutdown();
        if exit.is_some() {
            *lock(&exit_of_task) = exit;
        }
    });
    Ok(Running {
        interface: name,
        #[cfg(target_os = "linux")]
        forwarding_interface,
        #[cfg(target_os = "linux")]
        migration_updates,
        #[cfg(target_os = "linux")]
        legacy_witness,
        stop: Some(stop),
        native_keys,
        dns,
        paths,
        host_groups,
        route_overrides,
        snapshot,
        exit,
        task,
        bridge: None,
        started: Instant::now(),
        host_alerts,
        host: held,
        host_carried,
        withheld,
        withheld_listed,
        group_alert,
    })
}

/// An R30 observer may use the open device's exact lifetime, never the
/// interface name alone. Failing to observe the identity leaves ordinary
/// networking available but cannot authorize a migration route.
#[cfg(target_os = "linux")]
fn forwarding_interface(device: &Tun) -> Option<outbound_mesh::legacy_forwarding::Interface> {
    use std::num::NonZeroU64;
    use std::os::unix::fs::MetadataExt;
    use std::sync::atomic::AtomicU64;

    static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);
    let namespace = NonZeroU64::new(std::fs::metadata("/proc/thread-self/ns/net").ok()?.ino())?;
    let ifindex = device.forwarding_ifindex()?;
    let mut current = NEXT_GENERATION.load(Ordering::Relaxed);
    let generation = loop {
        let next = current.checked_add(1)?;
        match NEXT_GENERATION.compare_exchange_weak(
            current,
            next,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(value) => break NonZeroU64::new(value)?,
            Err(actual) => current = actual,
        }
    };
    Some(outbound_mesh::legacy_forwarding::Interface {
        namespace,
        ifindex,
        generation,
    })
}

/// The host changes of one running network, and their undoing once begun.
struct HostHold {
    /// The network's name, for the log and [`UNDOING`].
    network: String,
    guard: Mutex<HostGuard>,
    undoing: Mutex<Option<JoinHandle<()>>>,
}

impl HostHold {
    fn new(network: &str, guard: HostGuard) -> Self {
        Self {
            network: network.to_owned(),
            guard: Mutex::new(guard),
            undoing: Mutex::new(None),
        }
    }

    /// Starts undoing the changes on a blocking thread, once; the driver
    /// sees no guard from then on. Runs to the end even when the task that
    /// started it is cut off. Until it has, the network is listed in
    /// [`UNDOING`] and a new start of it makes no host changes.
    fn begin_shutdown(&self) {
        let Some(guard) = lock(&self.guard).take() else {
            return;
        };
        let network = self.network.clone();
        lock(&UNDOING).push(network.clone());
        let undoing = tokio::task::spawn_blocking(move || {
            for warning in guard.shutdown() {
                eprintln!("mesh: {network}: host changes: {warning}");
            }
            let mut undoing = lock(&UNDOING);
            if let Some(at) = undoing.iter().position(|name| *name == network) {
                undoing.swap_remove(at);
            }
        });
        *lock(&self.undoing) = Some(undoing);
    }

    /// Undoes the changes and waits until they are undone, so that a
    /// network started next (the same network again, among others) finds
    /// the host as it was: same pf anchor, firewall rule and NAT names.
    /// Waits [`UNDO_TIMEOUT`] at most, so that a system tool that hangs
    /// does not stop the device from handling anything else.
    async fn shutdown(&self) {
        self.begin_shutdown();
        let undoing = lock(&self.undoing).take();
        if let Some(undoing) = undoing {
            if tokio::time::timeout(UNDO_TIMEOUT, undoing).await.is_err() {
                eprintln!(
                    "mesh: {}: host changes still being undone after {} s; the network starts again without host changes until they are",
                    self.network,
                    UNDO_TIMEOUT.as_secs()
                );
            }
        }
    }
}

/// How long stopping a network waits for its host changes to be undone.
const UNDO_TIMEOUT: Duration = Duration::from_secs(30);

/// Networks whose host changes are still being undone.
static UNDOING: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// The guard of a network's host changes, held while it runs.
type HostGuard = Option<Box<dyn serve::HostForwarder>>;

/// What the host side withdrew at start, kept to make its alert again
/// whenever the host groups change.
#[derive(Debug, Default)]
struct HostAlerts {
    /// Advertised subnets the machine does not carry.
    plain: Vec<IpNet>,
    /// Group ranges the host side lists with them (Linux and macOS;
    /// Windows leaves its ranges to [`group_alert`]).
    groups: Vec<IpNet>,
    forwarding: (&'static str, Option<String>),
    lock_held: bool,
}

impl HostAlerts {
    /// `withdrawn`: all it withdrew; `groups`: those of them that are group
    /// ranges.
    fn new(withdrawn: &[IpNet], groups: &[IpNet], report: &serve::HostReport) -> Self {
        // A Windows node cannot carry a group range at all: its alert
        // says so and follows the groups ([`group_alert`]).
        Self {
            plain: withdrawn
                .iter()
                .filter(|range| !groups.contains(range))
                .copied()
                .collect(),
            groups: withdrawn
                .iter()
                .filter(|range| groups.contains(range) && !cfg!(windows))
                .copied()
                .collect(),
            forwarding: report.forwarding.clone(),
            lock_held: report.lock_held,
        }
    }

    /// The alert now: the subnets, and the group ranges that are still
    /// withheld (`withheld`). A range taken out of the host groups after
    /// start is no longer listed.
    fn alert(&self, withheld: &[IpNet]) -> Option<Alert> {
        let ranges: Vec<IpNet> = self
            .plain
            .iter()
            .chain(self.groups.iter().filter(|range| withheld.contains(range)))
            .copied()
            .collect();
        let report = serve::HostReport {
            forwarding: self.forwarding.clone(),
            lock_held: self.lock_held,
            ..Default::default()
        };
        withdrawn_alert(&ranges, &report)
    }
}

/// The alert for the group ranges this node is a gateway of but does not
/// carry, less those the host side already listed at start (`listed`, in
/// [`withdrawn_alert`]).
fn group_alert(withheld: &[IpNet], listed: &[IpNet]) -> Option<Alert> {
    let new: Vec<IpNet> = withheld
        .iter()
        .filter(|cidr| !listed.contains(cidr))
        .copied()
        .collect();
    if new.is_empty() {
        return None;
    }
    let why = withheld_why(cfg!(windows));
    Some(Alert {
        code: AlertCode::AdvertiseWithdrawn,
        address: None,
        peer: String::new(),
        detail: format!("{}: {why}", serve::join_subnets(&new)),
    })
}

/// Why a node withholds group ranges, by platform.
fn withheld_why(windows: bool) -> &'static str {
    if windows {
        serve::WINDOWS_GROUPS_WITHHELD
    } else {
        "forwarding was set up without them when the network started; this node carries them only after the network restarts and the host setup succeeds"
    }
}

/// Hands the instance's host groups to the running driver with the ranges
/// this machine does not carry now, and updates the alert. `force`: also
/// when the withheld ranges did not change (the groups did).
fn update_groups(running: &mut Running, settings: &MeshSettings, force: bool) {
    let withheld = withheld_groups(settings, &running.host_carried);
    if !force && withheld == running.withheld {
        return;
    }
    if withheld != running.withheld {
        log_withheld(&settings.network_name, &withheld);
    }
    running.group_alert = group_alert(&withheld, &running.withheld_listed);
    running.withheld.clone_from(&withheld);
    let _ = running.host_groups.send(HostGroupUpdate {
        groups: settings.host_groups.clone(),
        withheld,
    });
}

/// Logs the withheld group ranges, if any, on the standard error.
fn log_withheld(network: &str, withheld: &[IpNet]) {
    if !withheld.is_empty() {
        eprintln!(
            "mesh: {network}: advertise_withdrawn: not a gateway for {}, this machine does not carry them",
            serve::join_subnets(withheld)
        );
    }
}

/// The host side of a network (requirement R10), as for `anixops-mesh
/// run`: puts back what an earlier run left, allows inbound traffic to a
/// listening full node (Windows), switches forwarding on and translates
/// (macOS, Windows) or routes (Linux) towards the advertised subnets.
/// Advertised subnets the machine does not carry are left out of the
/// settings the driver gets and raise an alert. Runs off the async threads:
/// the system tools it calls take a while.
async fn host_side(
    settings: &MeshSettings,
    interface: &str,
    listeners: &Listeners,
    bridging: &Arc<Bridging>,
) -> (HostGuard, HostAlerts, MeshSettings) {
    let mut ports: Vec<u16> = match listeners.local_addrs() {
        Ok(addresses) => addresses
            .iter()
            .map(|(_, address)| address.port())
            .collect(),
        Err(error) => {
            eprintln!("mesh: listen ports: {error}");
            Vec::new()
        }
    };
    ports.sort_unstable();
    ports.dedup();
    // Only a network that needs host changes takes them: on Windows the
    // first one holds the host lock for the life of the process, which
    // would keep the client on this machine from making its own; on Linux
    // the first one takes the host lock for its routers.
    let inbound = cfg!(windows) && settings.role == outbound_mesh::Role::Full && !ports.is_empty();
    if !inbound && !serve::forwards(settings) {
        return (None, HostAlerts::default(), settings.clone());
    }
    // Windows, only host group ranges and nothing to allow inbound: there is
    // nothing to change, so the host lock is not taken (the ranges are
    // withheld below).
    let idle = !serve::needs_host_changes(settings, inbound);
    if !idle {
        if let Some((alerts, served)) = undoing_side(settings) {
            return (None, alerts, served);
        }
    }
    let given = settings.clone();
    let interface = interface.to_owned();
    let bridging = Arc::clone(bridging);
    let done = if idle {
        // No host change and no lock for the life of the process, but what
        // an earlier run left is still put back (the lock only for that).
        tokio::task::spawn_blocking(move || {
            let mut report = serve::HostReport {
                forwarding: ("not_needed", None),
                ..Default::default()
            };
            let _ = serve::recover_host_idle(&mut report);
            (serve::HostSide::none(), report)
        })
        .await
    } else {
        tokio::task::spawn_blocking(move || {
            let mut report = serve::HostReport::default();
            let side = host_changes(&bridging, &given, &interface, &ports, &mut report);
            (side, report)
        })
        .await
    };
    let (side, report) = match done {
        Ok(done) => done,
        // Nothing is held: the guards were dropped with the task.
        Err(_) => (
            serve::HostSide {
                forwarder: None,
                carried: Vec::new(),
            },
            serve::HostReport {
                forwarding: (
                    "off",
                    Some("the host changes stopped unexpectedly".to_owned()),
                ),
                ..Default::default()
            },
        ),
    };
    let network = &settings.network_name;
    for (kind, detail) in &report.warnings {
        eprintln!("mesh: {network}: {kind}: {detail}");
    }
    let mut served = settings.clone();
    let mut alerts = HostAlerts::default();
    if serve::forwards(settings) {
        let (state, detail) = &report.forwarding;
        eprintln!(
            "mesh: {network}: ip_forwarding {state}{}",
            detail
                .as_deref()
                .map(|d| format!(": {d}"))
                .unwrap_or_default()
        );
        let withdrawn = serve::withdraw_uncarried(&mut served, &side.carried);
        alerts = HostAlerts::new(&withdrawn, &served.withheld_groups, &report);
    }
    (side.forwarder, alerts, served)
}

/// macOS and Windows: puts back what an earlier run left (once per
/// process) and starts the host changes as `run` does
/// ([`serve::start_host`]).
#[cfg(not(target_os = "linux"))]
fn host_changes(
    _bridging: &Arc<Bridging>,
    settings: &MeshSettings,
    interface: &str,
    ports: &[u16],
    report: &mut serve::HostReport,
) -> serve::HostSide {
    let recovery = serve::recover_host_once(report);
    serve::start_host(settings, &recovery, interface, ports, report)
}

/// Linux: routes the virtual subnets to the advertised subnets a LAN
/// interface of this machine is on ([`serve::linux_wanted`]), through a
/// router table under the host lock this process holds
/// ([`Bridging::routers`]), the same table, mark and forwarding switch
/// `run` uses. A process that cannot hold the lock, or whose rules fail,
/// advertises nothing.
#[cfg(target_os = "linux")]
fn host_changes(
    bridging: &Arc<Bridging>,
    settings: &MeshSettings,
    interface: &str,
    _ports: &[u16],
    report: &mut serve::HostReport,
) -> serve::HostSide {
    let Some(wanted) = serve::linux_wanted(settings, interface, report) else {
        return serve::HostSide {
            forwarder: None,
            carried: Vec::new(),
        };
    };
    route_side(bridging, settings, interface, &wanted, report)
}

/// [`host_changes`] for the subnets a LAN interface is on (`wanted`): the
/// router and the subnets it carries, or nothing and why in `report`.
#[cfg(target_os = "linux")]
fn route_side(
    bridging: &Arc<Bridging>,
    settings: &MeshSettings,
    interface: &str,
    wanted: &[IpNet],
    report: &mut serve::HostReport,
) -> serve::HostSide {
    match route_subnets(bridging, settings, interface, wanted) {
        Ok((guard, routed)) => {
            for alert in guard.router.alerts() {
                report.warnings.push((alert.code, alert.detail));
            }
            report.forwarding = (if routed.is_empty() { "off" } else { "on" }, None);
            serve::HostSide {
                forwarder: Some(Box::new(guard)),
                carried: routed,
            }
        }
        Err(refusal) => {
            if matches!(refusal, RouterRefusal::LockHeld(_)) {
                report.lock_held = true;
            }
            report.forwarding = ("off", Some(refusal.to_string()));
            serve::HostSide {
                forwarder: None,
                carried: Vec::new(),
            }
        }
    }
}

/// Installs the router of `interface` for `wanted` and returns it with the
/// subnets now routed. The mark is merged first, so that a
/// crash leaves the original forwarding value on record.
#[cfg(target_os = "linux")]
fn route_subnets(
    bridging: &Arc<Bridging>,
    settings: &MeshSettings,
    interface: &str,
    wanted: &[IpNet],
) -> Result<(RouterGuard, Vec<IpNet>), RouterRefusal> {
    let failed = |context: &str, error: &dyn std::fmt::Display| {
        RouterRefusal::Failed(format!("{context}: {error}"))
    };
    bridging.routers()?;
    // From here the lock is reserved for this router until the ticket goes,
    // on every way out.
    let ticket = RouterTicket(Arc::clone(bridging));
    let Some(dir) = bridging.dir.clone() else {
        return Err(RouterRefusal::Failed("no active mark".to_owned()));
    };
    crate::forward_linux::mark_merge(bridging.host.as_ref(), &dir, wanted).map_err(|error| {
        failed(
            &mesh_bridge::lock::active_mark_path().display().to_string(),
            &error,
        )
    })?;
    let mut router = mesh_bridge::Router::new(
        bridging.host.clone(),
        bridging.forwarding.clone(),
        interface,
    )
    .map_err(|error| failed("router", &error))?;
    // The router translates the virtual subnets only, as `run` does; the
    // host group ranges are forwarded but not masqueraded (spec §15.7
    // rule 3).
    let routed = router
        .apply(
            &settings.virtual_subnets(),
            wanted,
            &serve::group_ranges(settings),
        )
        .map_err(|error| failed("routing rules", &error))?;
    let guard = RouterGuard {
        router,
        dir,
        _ticket: ticket,
    };
    Ok((guard, routed))
}

/// The reservation of the host lock by one subnet router
/// ([`Bridging::routers`]). Dropping it, after the router's table is gone,
/// lets the last user release the lock and clean up the mark.
#[cfg(target_os = "linux")]
struct RouterTicket(Arc<Bridging>);

#[cfg(target_os = "linux")]
impl Drop for RouterTicket {
    fn drop(&mut self) {
        self.0.router_gone();
    }
}

/// The router of one running network. Its table goes with it; the lock and
/// the mark stay while another router or a bridge runs, and go with the
/// last one ([`RouterTicket`]).
#[cfg(target_os = "linux")]
struct RouterGuard {
    router: mesh_bridge::Router,
    dir: Arc<HostDir>,
    /// Declared last: dropped after the router, so the lock outlives its
    /// table, however the guard ends.
    _ticket: RouterTicket,
}

#[cfg(target_os = "linux")]
impl serve::HostForwarder for RouterGuard {
    /// The router translates the virtual subnets only (routes into the
    /// mesh from other nodes need a route back), so this changes nothing.
    fn set_sources(&mut self, _sources: &[IpNet]) -> io::Result<()> {
        Ok(())
    }

    /// Removes the router's table and gives forwarding back when it was the
    /// last holder. What the router could not delete goes into the mark, so
    /// that the cleanup at exit, or the next start, finishes it.
    fn shutdown(mut self: Box<Self>) -> Vec<String> {
        let mut warnings = Vec::new();
        if let Err(error) = self.router.remove() {
            warnings.push(format!("routing rules: {error}"));
            if let Err(error) =
                crate::forward_linux::keep_pending(&self.dir, &self.router.pending())
            {
                warnings.push(format!("pending connections: {error}"));
            }
        }
        warnings
    }
}

/// A network whose host changes of the last run are still being undone
/// makes none: no guard, every advertised subnet withdrawn (with an alert).
/// `None` when the network is not being undone.
fn undoing_side(settings: &MeshSettings) -> Option<(HostAlerts, MeshSettings)> {
    if !lock(&UNDOING).contains(&settings.network_name) {
        return None;
    }
    let detail = "the host changes of this network's last run are still being undone";
    eprintln!("mesh: {}: {detail}", settings.network_name);
    let mut served = settings.clone();
    let withdrawn = serve::withdraw_uncarried(&mut served, &[]);
    let report = serve::HostReport {
        forwarding: ("off", Some(detail.to_owned())),
        ..Default::default()
    };
    let alerts = HostAlerts::new(&withdrawn, &served.withheld_groups, &report);
    Some((alerts, served))
}

/// The alert for advertised subnets the machine does not carry: lists them
/// and, when forwarding is off as a whole, why.
fn withdrawn_alert(withdrawn: &[IpNet], report: &serve::HostReport) -> Option<Alert> {
    if withdrawn.is_empty() {
        return None;
    }
    let list = serve::join_subnets(withdrawn);
    let detail = match &report.forwarding {
        ("off", Some(reason)) => format!("{list}: {reason}"),
        _ => format!("{list}: this machine does not carry them"),
    };
    Some(Alert {
        code: if report.lock_held {
            AlertCode::SubnetRouterLockHeld
        } else {
            AlertCode::AdvertiseWithdrawn
        },
        address: None,
        peer: String::new(),
        detail,
    })
}

/// The host group ranges this node is a gateway of but the machine does not
/// carry (requirement R10, spec §15.7): the node acts as no gateway for
/// them, so that the other gateway takes over. A range the host side did
/// not set up forwarding for (`host_carried`) is not carried until the
/// network starts again.
fn withheld_groups(settings: &MeshSettings, host_carried: &[IpNet]) -> Vec<IpNet> {
    settings
        .gateway_groups()
        .into_iter()
        .map(|(group, _)| group.cidr)
        .filter(|cidr| !host_carried.contains(cidr))
        .collect()
}

/// A start failure: `busy` when the resource is taken.
fn refusal(what: &str, error: &io::Error, busy: FailureCode) -> (FailureCode, String) {
    let code = match error.kind() {
        io::ErrorKind::AddrInUse | io::ErrorKind::ResourceBusy => busy,
        io::ErrorKind::PermissionDenied => FailureCode::PermissionDenied,
        #[cfg(unix)]
        _ if error.raw_os_error() == Some(libc::EBUSY) => busy,
        #[cfg(unix)]
        _ if error.raw_os_error() == Some(libc::EPERM) => FailureCode::PermissionDenied,
        _ => FailureCode::StartRefused,
    };
    (code, format!("{what}: {error}"))
}

fn network_status(instance: &Instance) -> ManagedNetworkStatus {
    fn failure(code: FailureCode, detail: &str) -> Option<NetworkFailure> {
        Some(NetworkFailure {
            code,
            detail: detail.to_owned(),
        })
    }
    fn start_refused(detail: &str) -> Alert {
        Alert {
            code: AlertCode::StartRefused,
            address: None,
            peer: String::new(),
            detail: detail.to_owned(),
        }
    }
    let mut status = ManagedNetworkStatus::stopped(instance.tag.clone(), "");
    // Skipped entries are known from the configuration alone, also while
    // the network waits or was refused.
    if instance.settings.dns.enabled {
        status.refused_names = instance.settings.dns.refused.clone();
    }
    status.forward_secrecy = instance.settings.security.has_forward_secrecy();
    match &instance.state {
        State::Waiting(detail) => {
            status.error = "native_keys_pending".to_owned();
            status.failure = failure(FailureCode::NativeKeysPending, detail);
        }
        State::Refused(code, detail) => {
            status.error.clone_from(detail);
            status.failure = failure(*code, detail);
            status.alerts.push(start_refused(detail));
            // Nothing of a bridge stays for a network that did not start.
            status.external_bridge = Some(None);
        }
        State::Running(running) => {
            if let Some(exit) = lock(&running.exit).clone() {
                status.error.clone_from(&exit);
                status.failure = failure(FailureCode::StartRefused, &exit);
                status.alerts.push(start_refused(&exit));
            } else if running.task.is_finished() {
                status.error = "stopped".to_owned();
            } else {
                let snapshot = running.snapshot.borrow();
                fill_running(
                    &mut status,
                    &instance.settings,
                    &snapshot,
                    running.started.elapsed(),
                    &running.withheld,
                );
                status
                    .alerts
                    .extend(running.host_alerts.alert(&running.withheld));
                status.alerts.extend(running.group_alert.iter().cloned());
            }
            // The rules stay until the network is stopped or replaced.
            bridge_status(&mut status, running.bridge.as_ref());
        }
    }
    status
}

/// `externalBridge` and the bridge's alerts of a started network: `null`
/// without a bridge.
fn bridge_status(status: &mut ManagedNetworkStatus, bridge: Option<&Bridge>) {
    let Some(bridge) = bridge else {
        status.external_bridge = Some(None);
        return;
    };
    status.external_bridge = Some(bridge.status().map(|applied| ExternalBridgeStatus {
        allow_digest: applied.allow_digest.clone(),
        allow_count: applied.allow_count,
        routes_digest: applied.routes_digest.clone(),
        applied_at: applied.applied_at.clone(),
    }));
    for alert in bridge.alerts() {
        let code = match alert.code {
            ALERT_APPLY_FAILED => AlertCode::ExternalBridgeApplyFailed,
            ALERT_IPV6_FORWARDING_OFF => AlertCode::ExternalBridgeIpv6ForwardingOff,
            _ => continue,
        };
        status.alerts.push(Alert {
            code,
            address: None,
            peer: String::new(),
            detail: alert.detail,
        });
    }
}

/// The status of a running network from its driver's snapshot, `up` after
/// it started.
fn fill_running(
    status: &mut ManagedNetworkStatus,
    settings: &MeshSettings,
    snapshot: &Snapshot,
    up: Duration,
    withheld: &[IpNet],
) {
    status.running = true;
    status.address = Some(settings.address);
    // Names only while they are on (spec §15.9.2 item 8).
    if let Some(names) = snapshot.names.as_ref().filter(|names| names.enabled()) {
        status.names = names.entries().to_vec();
        status.refused_names = names.refused().to_vec();
    }
    let address_of = |peer: u32| -> Option<IpAddr> {
        snapshot
            .members
            .iter()
            .find(|member| member.peer_id == peer)
            .and_then(|member| member.addresses.first().copied())
    };
    status.peers = snapshot
        .members
        .iter()
        .filter_map(|member| {
            Some(ManagedPeer {
                address: *member.addresses.first()?,
                subnets: member.subnets.clone(),
                via: member
                    .via
                    .iter()
                    .filter_map(|&relay| address_of(relay))
                    .collect(),
                hops: member.hops,
                latency_ms: member.latency_ms,
                forward_secrecy: status.forward_secrecy,
                path_state: member.path_state,
                unreachable: member.unreachable,
            })
        })
        .collect();
    status.paths = snapshot
        .paths
        .iter()
        .map(|path| ManagedPath {
            id: path.id.clone(),
            target: match path.target {
                PathTarget::Peer(address) => ManagedPathTarget::Peer(address),
                PathTarget::Subnet(net) => ManagedPathTarget::Subnet(net.to_string()),
            },
            via: path.via.clone(),
            state: path.state,
            unreachable: path.unreachable,
            reason: path.reason.map(Reason::as_str),
        })
        .collect();
    // One reason, the more pressing first: a refusal (handshake that did
    // not complete, or unencrypted traffic) while no peer is up, then no
    // configured peer reached, then a refused member. Unencrypted traffic
    // with a neighbour is an alert below (docs/architecture/mesh-status.md).
    let unreachable =
        !settings.peers.is_empty() && snapshot.neighbours.is_empty() && up >= UNREACHABLE_AFTER;
    status.failure = if let Some(info) = snapshot.join_refusal() {
        Some(NetworkFailure::refused(info))
    } else if unreachable {
        Some(NetworkFailure {
            code: FailureCode::UnreachablePeers,
            detail: settings.peers.len().to_string(),
        })
    } else {
        snapshot.not_native.map(|peer| NetworkFailure {
            code: FailureCode::PeerNotNative,
            detail: peer.to_string(),
        })
    };
    status.rejected_advertisements = snapshot.rejected_advertisements;
    status.overlaps.clone_from(&snapshot.overlaps);
    status.alerts = snapshot
        .address_conflicts
        .iter()
        .map(|&(peer_id, address)| {
            let member = snapshot
                .members
                .binary_search_by_key(&peer_id, |member| member.peer_id)
                .ok()
                .map(|index| &snapshot.members[index]);
            let detail = member
                .and_then(|member| member.hostname.as_deref())
                .filter(|hostname| !hostname.is_empty())
                .map(|hostname| format!("node_id={peer_id}, hostname={}", hostname.escape_debug()))
                .unwrap_or_else(|| format!("node_id={peer_id}"));
            Alert {
                code: AlertCode::AddressConflict,
                address: Some(address),
                peer: member
                    .filter(|member| member.instance != "00000000-0000-0000-0000-000000000000")
                    .map(|member| member.instance.clone())
                    .unwrap_or_default(),
                detail,
            }
        })
        .chain(snapshot.foreign_overlaps.iter().map(|subnet| Alert {
            code: AlertCode::ForeignRouteOverlap,
            address: None,
            peer: String::new(),
            detail: subnet.to_string(),
        }))
        .collect();
    if let Some(evidence) = &settings.address_allocations {
        let now = SystemTime::now();
        status.alerts.extend(
            status
                .peers
                .iter()
                .filter(|peer| evidence.allocated(peer.address, now) == Some(false))
                .map(|peer| Alert {
                    code: AlertCode::AddressUnmanaged,
                    address: Some(peer.address),
                    peer: String::new(),
                    detail: String::new(),
                }),
        );
    }
    // The panel's resolver address is this node's own: it is not
    // intercepted (spec §15.9.2 item 8).
    if snapshot
        .names
        .as_ref()
        .is_some_and(|names| names.resolver_conflict())
    {
        status.alerts.push(Alert {
            code: AlertCode::ResolverAddressConflict,
            address: settings.dns.resolver_address,
            peer: String::new(),
            detail: String::new(),
        });
    }
    if let Some(left_out) = snapshot
        .names
        .as_ref()
        .map(|names| names.reverse_zones_truncated())
        .filter(|&left_out| left_out > 0)
    {
        status.alerts.push(Alert {
            code: AlertCode::ReverseZonesTruncated,
            address: None,
            peer: String::new(),
            detail: left_out.to_string(),
        });
    }
    // The groups this node serves: `settings` is the instance's, whose
    // `withheld_groups` is empty, so every group shows.
    status.host_groups = settings
        .gateway_groups()
        .into_iter()
        .map(|(group, role)| HostGroupState {
            cidr: group.cidr,
            role: match role {
                GatewayRole::Gateway => "gateway",
                GatewayRole::Backup => "backup",
            },
            advertising: snapshot.advertising.contains(&group.cidr),
            withheld: withheld.contains(&group.cidr),
        })
        .collect();
    if snapshot.left_out_subnets > 0 {
        status.alerts.push(Alert {
            code: AlertCode::SubnetsLeftOut,
            address: None,
            peer: String::new(),
            detail: format!(
                "{} advertised prefixes are not sent: route information has no room left for them",
                snapshot.left_out_subnets
            ),
        });
    }
    // Unencrypted traffic dropped while a neighbour is up: the network
    // works, so it is an alert and not `network.failure`
    // (docs/architecture/mesh-status.md).
    if let Some(info) = snapshot.unencrypted_refusal() {
        status.alerts.push(Alert {
            code: AlertCode::UnencryptedRefused,
            address: None,
            peer: String::new(),
            detail: info
                .remote
                .map(|address| address.to_string())
                .unwrap_or_default(),
        });
    }
    for peer in &snapshot.refused_key_changes {
        status.alerts.push(Alert {
            code: AlertCode::PeerKeyChanged,
            address: address_of(*peer),
            peer: String::new(),
            detail: peer.to_string(),
        });
    }
    if snapshot.counters.oversize_rpc > 0 {
        status.alerts.push(Alert {
            code: AlertCode::RpcOversize,
            address: None,
            peer: String::new(),
            detail: snapshot.counters.oversize_rpc.to_string(),
        });
    }
    if snapshot.system_routes_truncated > 0 {
        status.alerts.push(Alert {
            code: AlertCode::SystemRoutesTruncated,
            address: None,
            peer: String::new(),
            detail: snapshot.system_routes_truncated.to_string(),
        });
    }
    let counters = &snapshot.counters;
    let oversize = |detail: String| Alert {
        code: AlertCode::SyncOversize,
        address: None,
        peer: String::new(),
        detail,
    };
    if let Some((peer, bytes)) = snapshot.sync_oversize.received {
        status.alerts.push(oversize(format!(
            "received: route sync of at least {bytes} bytes from neighbour {peer} over the \
             8 MiB limit ({} received over the limit)",
            counters.oversize_calls
        )));
    }
    if !snapshot.sync_oversize.undelivered.is_empty() {
        let peers: Vec<String> = snapshot
            .sync_oversize
            .undelivered
            .iter()
            .map(ToString::to_string)
            .collect();
        status.alerts.push(oversize(format!(
            "undelivered: connection graph not taken by node {} within 120 s, sync session \
             closed; may also come from the link or the neighbour ({} sessions closed, {} \
             error answers)",
            peers.join(", "),
            counters.graph_timeouts,
            counters.sync_errors
        )));
    }
    if counters.refused_at_capacity > 0 || counters.refused_over_budget > 0 {
        status.alerts.push(oversize(format!(
            "capacity: node table full ({} entries) or information budget (16 MiB) reached; \
             {} refused or evicted at the table limit, {} refused over the budget",
            outbound_mesh::route::sync::MAX_NODES,
            counters.refused_at_capacity,
            counters.refused_over_budget
        )));
    }
    if counters.cut_graphs > 0 {
        status.alerts.push(oversize(format!(
            "cut: connection graph sent without its farthest rows {} times, past the graph \
             limits or halved for delivery; the rows left out are sent again",
            counters.cut_graphs
        )));
    }
}

/// Creates `dir` readable by the owner only. On Windows it takes the access
/// list of the state directory, which is open to SYSTEM and the
/// administrators only (`docs/deploy/mesh-device.md`).
fn create_private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        builder
    };
    #[cfg(not(unix))]
    let builder = std::fs::DirBuilder::new();
    match builder.create(dir) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => Err(error),
        _ => Ok(()),
    }
}

/// Whether `id` is an instance ID as the management API gives it:
/// `^[0-9A-Za-z][0-9A-Za-z-]{0,63}$`.
pub fn valid_instance_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

/// Reads the instance ID at `path`, or makes one: 32 lowercase hex digits
/// from the system's randomness, written next to a temporary file and
/// renamed into place.
fn instance_id(path: &Path) -> io::Result<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let id = text.trim();
            if valid_instance_id(id) {
                return Ok(id.to_owned());
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: not an instance ID", path.display()),
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| io::Error::other("no system randomness"))?;
    let id: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let temporary = path.with_extension("tmp");
    // Readable by the owner only, whatever the umask (on Windows the file
    // takes the access list of the state directory).
    {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        // A file left by an earlier attempt keeps its mode on open.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(format!("{id}\n").as_bytes())?;
        file.sync_all()?;
    }
    std::fs::rename(&temporary, path)?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use mesh_bridge::lock::LOCK_RETRY;
    use outbound_mesh::config::HostGroup;
    use outbound_mesh::driver::Member;
    use outbound_mesh::node::SyncOversize;
    use outbound_mesh::paths::PathStatus;
    use outbound_mesh::{IpNet, MeshConfig};
    use serde_json::json;

    /// A managed network of the secure mode, without a native key list.
    fn network_config() -> serde_json::Value {
        json!({
            "config_version": 1,
            "network": {"name": "office", "secret": "s3cret"},
            "node": {"address": "10.150.0.5/16", "role": "full"},
            "peers": [{"server": "203.0.113.10", "port": 11010}],
        })
    }

    fn settings() -> MeshSettings {
        serde_json::from_value::<MeshConfig>(network_config())
            .unwrap()
            .validate()
            .unwrap()
    }

    /// Without the host's bridge lock, probe or cleanup.
    fn open(dir: &Path) -> io::Result<ManagedMesh> {
        ManagedMesh::open_with(dir, |_| Bridging::off())
    }

    /// A network that did not start, whose settings carry an
    /// `external_bridge` (Linux only, like [`bridged`]).
    #[cfg(target_os = "linux")]
    fn refused_with_bridge(tag: &str) -> Instance {
        Instance {
            tag: tag.into(),
            settings: bridged(&[]),
            public: None,
            state: State::Refused(FailureCode::StartRefused, "refused".into()),
        }
    }

    #[cfg(target_os = "linux")]
    fn refused_without_bridge(tag: &str) -> Instance {
        Instance {
            tag: tag.into(),
            settings: settings(),
            public: None,
            state: State::Refused(FailureCode::StartRefused, "refused".into()),
        }
    }

    // A bridge passes the config checks on Linux only.
    #[cfg(target_os = "linux")]
    fn bridged(allow: &[&str]) -> MeshSettings {
        let config = json!({
            "config_version": 1,
            "network": {"name": "office", "secret": "s3cret"},
            "node": {"address": "10.150.0.5/16", "role": "full"},
            "peers": [{"server": "203.0.113.10", "port": 11010}],
            "external_bridge": {
                "interface": "ext0",
                "routes": ["100.100.0.5"],
                "allow": allow,
            },
        });
        serde_json::from_value::<MeshConfig>(config)
            .unwrap()
            .validate()
            .unwrap()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn only_an_allow_list_change_keeps_a_bridge_running() {
        let before = bridged(&["10.150.0.2/32"]);
        let after = bridged(&["10.150.0.3/32"]);
        assert!(same_but_bridge_allow(&before, &after));
        let mut both = after.clone();
        both.external_routes = vec![outbound_mesh::config::ExternalRoute {
            cidr: outbound_mesh::IpNet::parse("100.100.0.0/16").unwrap(),
            bridge: "bridge-1".into(),
            name: None,
        }];
        assert!(same_but_bridge_allow(&before, &both));
        let mut routes = after.clone();
        let mut config = json!({
            "config_version": 1,
            "network": {"name": "office", "secret": "s3cret"},
            "node": {"address": "10.150.0.5/16", "role": "full"},
            "peers": [{"server": "203.0.113.10", "port": 11010}],
            "external_bridge": {"interface": "ext0", "routes": ["100.100.0.6"]},
        });
        routes.external_bridge = serde_json::from_value::<MeshConfig>(config.take())
            .unwrap()
            .validate()
            .unwrap()
            .external_bridge;
        assert!(!same_but_bridge_allow(&before, &routes));
        assert!(!same_but_bridge_allow(&settings(), &after));
        let mut mtu = after.clone();
        mtu.mtu -= 10;
        assert!(!same_but_bridge_allow(&before, &mtu));
    }

    #[test]
    fn a_network_without_a_bridge_reports_null() {
        let mut status = ManagedNetworkStatus::stopped("mesh-cn", "");
        bridge_status(&mut status, None);
        assert_eq!(status.external_bridge, Some(None));
        assert!(status.alerts.is_empty());
    }

    /// Counts every call that would reach nftables, sysctl or conntrack.
    #[derive(Default)]
    struct CountingHost {
        calls: std::sync::atomic::AtomicUsize,
    }

    impl CountingHost {
        fn calls(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn count(&self) {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl BridgeHost for CountingHost {
        fn nft(&self, _args: &[&str], _stdin: Option<&str>) -> io::Result<String> {
            self.count();
            Ok(r#"{"nftables": []}"#.to_owned())
        }
        fn read_sysctl(&self, _path: &str) -> io::Result<String> {
            self.count();
            Ok("0".to_owned())
        }
        fn write_sysctl(&self, _path: &str, _value: &str) -> io::Result<()> {
            self.count();
            Ok(())
        }
        fn conntrack_flows(&self) -> io::Result<Vec<mesh_bridge::conntrack::Flow>> {
            self.count();
            Ok(Vec::new())
        }
        fn conntrack_delete(&self, _flows: &[&mesh_bridge::conntrack::Flow]) -> io::Result<()> {
            self.count();
            Ok(())
        }
    }

    /// Opens `dir` with the bridges `enabled` on `host`; the host directory
    /// (lock and mark) sits beside `dir`.
    fn open_on(dir: &Path, enabled: bool, host: &Arc<CountingHost>) -> ManagedMesh {
        let host: Arc<dyn BridgeHost> = host.clone();
        let host_dir = Arc::new(host_of(dir));
        ManagedMesh::open_with(dir, move |_| Bridging::start(enabled, host, host_dir))
            .expect("open")
    }

    /// The host directory beside `dir`: private (0700), made when missing.
    fn host_path(dir: &Path) -> PathBuf {
        let path = dir.with_extension("host");
        // `mut` is only needed to set the mode, which is Unix only.
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        let _ = builder.create(&path);
        path
    }

    /// A handle on the host directory beside `dir`; each is its own open
    /// file for the lock, like another process.
    fn host_of(dir: &Path) -> HostDir {
        HostDir::at(host_path(dir))
    }

    /// The new active mark beside `dir`; only the Linux tests look at it.
    #[cfg(target_os = "linux")]
    fn mark_of(dir: &Path) -> PathBuf {
        host_path(dir).join("bridge-active")
    }

    fn remove_beside(dir: &Path) {
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir.with_extension("host"));
    }

    #[tokio::test]
    async fn bridges_off_and_unmarked_never_reach_the_host() {
        use node_runtime::{default_registry, Node};

        let dir = temp_dir("bridge-off");
        remove_beside(&dir);
        let host = Arc::new(CountingHost::default());
        let mesh = Arc::new(open_on(&dir, false, &host));
        let node = Node::new(default_registry(), false).with_mesh(mesh.clone());
        let assert_unavailable = || {
            assert_eq!(mesh.features(), FEATURES);
            let features = node.features();
            assert!(features.contains(&"mesh"));
            assert!(!features.contains(&mesh_bridge::FEATURE));
            assert_eq!(host.calls(), 0);
        };
        assert_unavailable();

        // Exercise the management parser and real mesh replacement. This
        // network waits for native keys; it needs neither a socket nor a TUN.
        let mut network = network_config();
        network["tag"] = json!("mesh-cn");
        let body = serde_json::to_vec(&json!({ "networks": [network] })).unwrap();
        let status = node.apply_mesh(&body).await.unwrap();
        assert_eq!(status.networks.len(), 1);
        assert_eq!(status.networks[0].tag, "mesh-cn");
        assert!(!status.networks[0].running);
        assert!(status.alerts.is_empty());
        assert_unavailable();

        let cleared = node.apply_mesh(br#"{"networks":[]}"#).await.unwrap();
        assert!(cleared.networks.is_empty());
        assert_unavailable();
        drop(node);
        drop(mesh);
        assert_eq!(host.calls(), 0);
        // Not even the host lock file was created in the private host directory.
        assert!(!dir.with_extension("host").join("host.lock").exists());
        remove_beside(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_mark_left_behind_is_cleared_once_even_with_bridges_off() {
        let dir = temp_dir("bridge-mark");
        remove_beside(&dir);
        std::fs::write(mark_of(&dir), "").unwrap();
        let host = Arc::new(CountingHost::default());
        let mesh = open_on(&dir, false, &host);
        // `nft -j list tables`, which lists none of ours.
        assert_eq!(host.calls(), 1);
        assert!(!mark_of(&dir).exists());
        assert_eq!(mesh.features(), FEATURES);
        assert!(mesh.status().alerts.is_empty());
        drop(mesh);
        let again = open_on(&dir, false, &host);
        drop(again);
        assert_eq!(host.calls(), 1);
        remove_beside(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_host_directory_that_is_not_fit_counts_as_a_lock_that_cannot_be_taken() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("bridge-bad-hostdir");
        remove_beside(&dir);
        let path = host_path(&dir);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o777)).unwrap();
        let host = Arc::new(CountingHost::default());
        let mesh = open_on(&dir, true, &host);
        assert_eq!(host.calls(), 0, "nothing is touched without the lock");
        assert_eq!(mesh.features(), FEATURES);
        // No bridge was asked for: no alert, node-wide or on a network.
        let status = mesh.status();
        assert!(status.alerts.is_empty());
        // A network that carries a bridge says why; one that does not, not.
        let status = mesh.inner.describe(&[
            refused_with_bridge("with"),
            refused_without_bridge("without"),
        ]);
        assert!(status.alerts.is_empty());
        let with = &status.networks[0];
        assert_eq!(with.external_bridge, None);
        let alert = with
            .alerts
            .iter()
            .find(|alert| alert.code == AlertCode::ExternalBridgeLockHeld)
            .expect("the network that carries a bridge is told");
        assert!(alert.detail.contains("writable"), "{}", alert.detail);
        let without = &status.networks[1];
        assert_eq!(without.external_bridge, Some(None));
        assert!(without
            .alerts
            .iter()
            .all(|alert| alert.code != AlertCode::ExternalBridgeLockHeld));
        // A bridge is refused with the reason.
        assert_eq!(
            mesh.inner.bridging.take_bridge_lock().unwrap_err(),
            "external_bridge_lock_held"
        );
        // A router refuses the same way, with the reason.
        assert!(matches!(
            mesh.inner.bridging.routers(),
            Err(RouterRefusal::LockHeld(detail)) if detail.contains("writable")
        ));
        drop(mesh);
        remove_beside(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_mark_stays_while_another_process_holds_the_lock() {
        let dir = temp_dir("bridge-held");
        remove_beside(&dir);
        std::fs::write(mark_of(&dir), "").unwrap();
        let other = HostLock::acquire(&host_of(&dir)).unwrap();
        let host = Arc::new(CountingHost::default());
        let mesh = open_on(&dir, false, &host);
        assert_eq!(host.calls(), 0);
        assert!(mark_of(&dir).exists());
        // The mark is the holder's own while it holds the lock (recheck of
        // #559, N-1): not crash residue, so nothing is alerted.
        assert!(mesh.status().alerts.is_empty());
        assert_eq!(mesh.features(), FEATURES);
        drop(mesh);
        assert_eq!(host.calls(), 0);
        assert!(mark_of(&dir).exists());
        drop(other);
        remove_beside(&dir);
    }

    /// A host with one left bridge table (until it is deleted) whose
    /// tracked connections may fail to go.
    #[cfg(target_os = "linux")]
    #[derive(Default)]
    struct LeftTableHost {
        deleted: std::sync::atomic::AtomicBool,
        fail_conntrack: std::sync::atomic::AtomicBool,
        conntrack_reads: std::sync::atomic::AtomicUsize,
        /// Listing the table fails.
        fail_list: std::sync::atomic::AtomicBool,
    }

    #[cfg(target_os = "linux")]
    impl BridgeHost for LeftTableHost {
        fn nft(&self, args: &[&str], stdin: Option<&str>) -> io::Result<String> {
            use std::sync::atomic::Ordering::SeqCst;
            if args == ["-j", "list", "tables"] {
                return Ok(if self.deleted.load(SeqCst) {
                    r#"{"nftables": []}"#.to_owned()
                } else {
                    r#"{"nftables": [{"table": {"family": "inet", "name": "anixops_bridge_6130", "handle": 1}}]}"#.to_owned()
                });
            }
            if args == ["-j", "list", "table", "inet", "anixops_bridge_6130"] {
                if self.fail_list.load(SeqCst) {
                    return Err(io::Error::other("nft exited with 1: list failed"));
                }
                return Ok(r#"{"nftables": [{"set": {"name": "allow_v4", "elem": ["10.150.0.2"]}}, {"set": {"name": "routes_v4", "elem": ["100.64.0.5"]}}]}"#.to_owned());
            }
            if stdin.is_some_and(|script| script.contains("delete table inet anixops_bridge_6130"))
            {
                self.deleted.store(true, SeqCst);
            }
            Ok(String::new())
        }
        fn read_sysctl(&self, _path: &str) -> io::Result<String> {
            Ok("0".to_owned())
        }
        fn write_sysctl(&self, _path: &str, _value: &str) -> io::Result<()> {
            Ok(())
        }
        fn conntrack_flows(&self) -> io::Result<Vec<mesh_bridge::conntrack::Flow>> {
            use std::sync::atomic::Ordering::SeqCst;
            self.conntrack_reads.fetch_add(1, SeqCst);
            if self.fail_conntrack.load(SeqCst) {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            Ok(Vec::new())
        }
        fn conntrack_delete(&self, _flows: &[&mesh_bridge::conntrack::Flow]) -> io::Result<()> {
            Ok(())
        }
    }

    #[cfg(target_os = "linux")]
    fn open_left(dir: &Path, host: &Arc<LeftTableHost>) -> ManagedMesh {
        let host: Arc<dyn BridgeHost> = host.clone();
        let host_dir = Arc::new(host_of(dir));
        ManagedMesh::open_with(dir, move |_| Bridging::start(false, host, host_dir)).expect("open")
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_failed_cleanup_is_an_alert_and_the_mark_keeps_what_is_left() {
        use std::sync::atomic::Ordering::SeqCst;
        let dir = temp_dir("bridge-cleanup-failed");
        remove_beside(&dir);
        std::fs::write(mark_of(&dir), "").unwrap();
        let host = Arc::new(LeftTableHost::default());
        host.fail_conntrack.store(true, SeqCst);
        let mesh = open_left(&dir, &host);
        // The table went; its connections did not, so the mark stays and
        // lists them.
        assert!(host.deleted.load(SeqCst));
        assert!(mark_of(&dir).exists());
        assert_eq!(
            mesh_bridge::mark::read(&host_of(&dir)).unwrap().pending,
            vec![(
                vec![IpNet::parse("10.150.0.2/32").unwrap()],
                vec![IpNet::parse("100.64.0.5/32").unwrap()],
            )]
        );
        let status = mesh.status();
        assert_eq!(status.alerts.len(), 1);
        assert_eq!(
            status.alerts[0].code,
            AlertCode::ExternalBridgeCleanupFailed
        );
        assert!(status.alerts[0].detail.starts_with("conntrack:"));
        assert_eq!(mesh.features(), FEATURES);
        drop(mesh);

        // The next start deletes them although no table is left, then
        // removes the mark.
        host.fail_conntrack.store(false, SeqCst);
        let reads = host.conntrack_reads.load(SeqCst);
        let mesh = open_left(&dir, &host);
        assert_eq!(host.conntrack_reads.load(SeqCst), reads + 1);
        assert!(!mark_of(&dir).exists());
        assert!(mesh.status().alerts.is_empty());
        drop(mesh);
        remove_beside(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unread_table_lists_keep_the_mark_until_it_is_removed_by_hand() {
        use std::sync::atomic::Ordering::SeqCst;
        let dir = temp_dir("bridge-lists-lost");
        remove_beside(&dir);
        std::fs::write(mark_of(&dir), "").unwrap();
        let host = Arc::new(LeftTableHost::default());
        host.fail_list.store(true, SeqCst);
        // a: the table goes, the mark stays with `lost`, the alert is up.
        let mesh = open_left(&dir, &host);
        assert!(host.deleted.load(SeqCst));
        assert!(mark_of(&dir).exists());
        let content = mesh_bridge::mark::read(&host_of(&dir)).unwrap();
        assert!(content.pending.is_empty());
        let lost = content.lost;
        assert!(lost.as_deref().is_some_and(|l| l.contains("list failed")));
        let status = mesh.status();
        assert_eq!(
            status.alerts[0].code,
            AlertCode::ExternalBridgeCleanupFailed
        );
        drop(mesh);

        // b: no table is left, yet the cleanup still errs and keeps `lost`.
        host.fail_list.store(false, SeqCst);
        let mesh = open_left(&dir, &host);
        assert!(mark_of(&dir).exists());
        let again = mesh_bridge::mark::read(&host_of(&dir)).unwrap();
        assert!(again.pending.is_empty());
        assert_eq!(again.lost, lost);
        let status = mesh.status();
        assert_eq!(
            status.alerts[0].code,
            AlertCode::ExternalBridgeCleanupFailed
        );
        assert!(status.alerts[0].detail.contains("removed by hand"));
        drop(mesh);

        // c: once the operator removes the mark, the cleanup succeeds.
        std::fs::remove_file(mark_of(&dir)).unwrap();
        let mesh = open_left(&dir, &host);
        assert!(!mark_of(&dir).exists());
        assert!(mesh.status().alerts.is_empty());
        drop(mesh);
        remove_beside(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_mark_from_an_older_version_without_lost_still_parses() {
        let dir = temp_dir("bridge-mark-older");
        remove_beside(&dir);
        std::fs::write(
            mark_of(&dir),
            r#"{"pending":[{"sources":["10.150.0.2/32"],"destinations":["100.64.0.5/32"]}]}"#,
        )
        .unwrap();
        let content = mesh_bridge::mark::read(&host_of(&dir)).unwrap();
        assert_eq!(content.pending.len(), 1);
        assert_eq!(content.lost, None);
        mesh_bridge::mark::write(&host_of(&dir), &content).unwrap();
        assert!(!std::fs::read_to_string(mark_of(&dir))
            .unwrap()
            .contains("lost"));
        remove_beside(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_unreadable_mark_still_clears_the_tables_and_stays() {
        use std::sync::atomic::Ordering::SeqCst;
        let dir = temp_dir("bridge-mark-garbled");
        remove_beside(&dir);
        std::fs::write(mark_of(&dir), "not the mark").unwrap();
        let host = Arc::new(LeftTableHost::default());
        let mesh = open_left(&dir, &host);
        assert!(host.deleted.load(SeqCst));
        assert_eq!(std::fs::read(mark_of(&dir)).unwrap(), b"not the mark");
        let status = mesh.status();
        assert_eq!(
            status.alerts[0].code,
            AlertCode::ExternalBridgeCleanupFailed
        );
        drop(mesh);
        remove_beside(&dir);
    }

    /// What a subnet router of another node program does while it runs: it
    /// holds the host lock and keeps the mark. (A mark with a free lock is
    /// crash residue and is cleaned up: the tests above and
    /// `bridges_on_probe_but_clear_only_after_a_mark`.)
    #[cfg(target_os = "linux")]
    fn hold_lock_with_mark(dir: &Path) -> HostLock {
        let held = HostLock::acquire(&host_of(dir)).unwrap();
        std::fs::write(mark_of(dir), "").unwrap();
        held
    }

    /// The mark of a live lock holder is its own, not crash residue: no
    /// wait, no cleanup, no alert (recheck of #559, N-1).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_mark_under_a_lock_held_by_a_live_program_is_left_alone() {
        for enabled in [false, true] {
            let dir = temp_dir("bridge-mark-held");
            remove_beside(&dir);
            let other = hold_lock_with_mark(&dir);
            let host = Arc::new(CountingHost::default());
            let started = Instant::now();
            let mesh = open_on(&dir, enabled, &host);
            assert!(started.elapsed() < LOCK_RETRY, "start-up does not wait");
            assert!(mark_of(&dir).exists(), "the holder's mark stays");
            // Cleanup would have called nft once more than the probe did.
            assert_eq!(host.calls(), usize::from(enabled));
            assert_eq!(
                mesh.features(),
                if enabled {
                    FEATURES_WITH_BRIDGE
                } else {
                    FEATURES
                }
            );
            assert!(mesh.status().alerts.is_empty(), "no node-wide alert");
            let status = mesh.inner.describe(&[refused_without_bridge("plain")]);
            assert!(status.alerts.is_empty());
            assert_eq!(status.networks[0].external_bridge, Some(None));
            // The network's own `start_refused` stays; no lock alert joins it.
            assert!(status.networks[0]
                .alerts
                .iter()
                .all(|alert| alert.code != AlertCode::ExternalBridgeLockHeld));
            if enabled {
                // A bridge of this process is refused while the router holds
                // the lock, and only then is a network told.
                assert_eq!(
                    mesh.inner.bridging.take_bridge_lock().unwrap_err(),
                    "external_bridge_lock_held"
                );
                // The router goes: this process takes the lock, cleans up
                // the mark it finds, and bridges.
                drop(other);
                mesh.inner.bridging.take_bridge_lock().expect("free now");
                assert!(!mark_of(&dir).exists());
            } else {
                drop(other);
            }
            drop(mesh);
            remove_beside(&dir);
        }
    }

    /// A mark with a free lock is what a crash leaves: cleaned up under
    /// the lock, which goes again.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_mark_with_a_free_lock_is_cleaned_up_at_start() {
        let dir = temp_dir("bridge-mark-free");
        remove_beside(&dir);
        std::fs::write(mark_of(&dir), "").unwrap();
        let host = Arc::new(CountingHost::default());
        let mesh = open_on(&dir, true, &host);
        assert!(!mark_of(&dir).exists());
        // The cleanup, then the probe.
        assert_eq!(host.calls(), 2);
        assert_eq!(mesh.features(), FEATURES_WITH_BRIDGE);
        assert!(mesh.status().alerts.is_empty());
        assert!(!mesh.inner.bridging.holds_lock());
        drop(HostLock::acquire(&host_of(&dir)).expect("the lock went again"));
        drop(mesh);
        remove_beside(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bridges_on_probe_but_clear_only_after_a_mark() {
        let dir = temp_dir("bridge-on");
        remove_beside(&dir);
        let host = Arc::new(CountingHost::default());
        let mesh = open_on(&dir, true, &host);
        // The probe only: no mark, no cleanup.
        assert_eq!(host.calls(), 1);
        assert_eq!(mesh.features(), FEATURES_WITH_BRIDGE);
        // The capability does not hold the host lock: another node program
        // (a subnet router of `anixops-mesh run`) can take it.
        assert!(!mesh.inner.bridging.holds_lock());
        drop(HostLock::acquire(&host_of(&dir)).expect("the lock is free while the node runs"));
        assert!(mesh.status().alerts.is_empty());
        drop(mesh);
        assert_eq!(host.calls(), 1);
        // With the mark: the cleanup, then the probe; the mark goes.
        std::fs::write(mark_of(&dir), "").unwrap();
        let mesh = open_on(&dir, true, &host);
        assert_eq!(host.calls(), 3);
        assert!(!mark_of(&dir).exists());
        assert_eq!(mesh.features(), FEATURES_WITH_BRIDGE);
        assert!(!mesh.inner.bridging.holds_lock());
        drop(mesh);
        assert_eq!(host.calls(), 3);
        remove_beside(&dir);
    }

    /// Default switches, no network that carries a bridge, and the lock held
    /// by a subnet router of another node program: the node starts, lists
    /// the capability, raises nothing, and leaves the router its lock.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_lock_held_by_another_program_leaves_the_capability_and_raises_nothing() {
        let dir = temp_dir("bridge-on-busy");
        remove_beside(&dir);
        let other = HostLock::acquire(&host_of(&dir)).unwrap();
        let host = Arc::new(CountingHost::default());
        let started = Instant::now();
        let mesh = open_on(&dir, true, &host);
        assert!(started.elapsed() < LOCK_RETRY, "start-up does not wait");
        assert_eq!(mesh.features(), FEATURES_WITH_BRIDGE);
        let status = mesh.inner.describe(&[refused_without_bridge("plain")]);
        assert!(status.alerts.is_empty());
        assert!(status.networks[0]
            .alerts
            .iter()
            .all(|alert| { alert.code != AlertCode::ExternalBridgeLockHeld }));
        assert_eq!(status.networks[0].external_bridge, Some(None));
        // The first network that carries a bridge is refused, fail closed,
        // and says so; the host was not touched for it.
        let calls = host.calls();
        assert_eq!(
            mesh.inner.bridging.take_bridge_lock().unwrap_err(),
            "external_bridge_lock_held"
        );
        assert_eq!(host.calls(), calls);
        let status = mesh.inner.describe(&[
            refused_with_bridge("bridged"),
            refused_without_bridge("plain"),
        ]);
        assert!(status.alerts.is_empty(), "no node-wide alert");
        assert_eq!(status.networks[0].external_bridge, None);
        assert!(status.networks[0]
            .alerts
            .iter()
            .any(|alert| alert.code == AlertCode::ExternalBridgeLockHeld));
        assert_eq!(status.networks[1].external_bridge, Some(None));
        assert!(status.networks[1]
            .alerts
            .iter()
            .all(|alert| alert.code != AlertCode::ExternalBridgeLockHeld));
        // Once the other program lets go, the next attempt succeeds and the
        // alert goes.
        drop(other);
        mesh.inner.bridging.take_bridge_lock().expect("free now");
        assert!(mesh.inner.bridging.holds_lock());
        let status = mesh.inner.describe(&[refused_with_bridge("bridged")]);
        assert!(status.networks[0]
            .alerts
            .iter()
            .all(|alert| alert.code != AlertCode::ExternalBridgeLockHeld));
        drop(mesh);
        remove_beside(&dir);
    }

    /// A lock another program lets go of within the wait is taken; one it
    /// keeps is refused after about a second, not longer.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_install_path_waits_a_little_for_a_busy_lock() {
        let dir = temp_dir("bridge-lock-wait");
        remove_beside(&dir);
        let host = Arc::new(CountingHost::default());
        let mesh = open_on(&dir, true, &host);
        let other = HostLock::acquire(&host_of(&dir)).unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(LOCK_RETRY + LOCK_RETRY / 2);
            drop(other);
        });
        mesh.inner
            .bridging
            .take_bridge_lock_waiting()
            .expect("the holder let go within the wait");
        release.join().unwrap();
        assert!(mesh.inner.bridging.holds_lock());
        mesh.inner.bridging.release_bridge_lock();
        // A holder that stays: refused, fail closed, after the bound.
        let other = HostLock::acquire(&host_of(&dir)).unwrap();
        let started = Instant::now();
        assert_eq!(
            mesh.inner.bridging.take_bridge_lock_waiting().unwrap_err(),
            "external_bridge_lock_held"
        );
        let waited = started.elapsed();
        assert!(waited >= LOCK_RETRY * 4, "waited {waited:?}");
        // The bound is the retry budget (at most BRIDGE_LOCK_ATTEMPTS - 1
        // pauses of LOCK_RETRY, about a second) plus 2 s of slack for a
        // loaded runner that stretches the sleeps.
        let bound = LOCK_RETRY * (BRIDGE_LOCK_ATTEMPTS - 1) + Duration::from_secs(2);
        assert!(waited < bound, "waited {waited:?}, bound {bound:?}");
        assert!(!mesh.inner.bridging.holds_lock());
        drop(other);
        drop(mesh);
        remove_beside(&dir);
    }

    /// An apply dropped before it finished (the request timeout) gives back
    /// the lock it took; a blocking task that takes it later does too
    /// (recheck of #559, N-2).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_cancelled_apply_does_not_keep_the_lock() {
        let dir = temp_dir("bridge-apply-cancelled");
        remove_beside(&dir);
        let host = Arc::new(CountingHost::default());
        let mesh = open_on(&dir, true, &host);
        let bridging = Arc::clone(&mesh.inner.bridging);
        // Dropped after the lock was taken.
        let guard = ApplyGuard::new(&bridging);
        bridging.take_bridge_lock().expect("free");
        assert!(bridging.holds_lock());
        drop(guard);
        assert!(!bridging.holds_lock());
        drop(HostLock::acquire(&host_of(&dir)).expect("free for another program"));
        // Dropped before the blocking task took it: the task lets go itself.
        let guard = ApplyGuard::new(&bridging);
        let cancelled = Arc::clone(&guard.cancelled);
        drop(guard);
        assert!(cancelled.load(Ordering::SeqCst));
        bridging
            .take_bridge_lock_waiting_unless(&cancelled)
            .expect("taken, then given back");
        assert!(!bridging.holds_lock());
        drop(HostLock::acquire(&host_of(&dir)).expect("free for another program"));
        // An apply that finished keeps what it took.
        let mut guard = ApplyGuard::new(&bridging);
        bridging
            .take_bridge_lock_waiting_unless(&guard.cancelled)
            .expect("free");
        guard.committed = true;
        drop(guard);
        assert!(bridging.holds_lock());
        bridging.release_bridge_lock();
        assert!(!bridging.holds_lock());
        drop(mesh);
        remove_beside(&dir);
    }

    /// A cleanup that fails when the lock is given back keeps the lock and
    /// the mark, says so, and is retried (recheck of #559, N-3).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_failed_cleanup_at_release_keeps_the_lock_and_alerts() {
        use std::sync::atomic::Ordering::SeqCst;
        let dir = temp_dir("bridge-release-failed");
        remove_beside(&dir);
        let host = Arc::new(LeftTableHost::default());
        let mesh = open_left(&dir, &host);
        let bridging = Arc::clone(&mesh.inner.bridging);
        bridging.take_bridge_lock().expect("free, no mark");
        std::fs::write(mark_of(&dir), "").unwrap();
        host.fail_conntrack.store(true, SeqCst);
        bridging.release_bridge_lock();
        assert!(bridging.holds_lock(), "the lock stays with the leftovers");
        assert!(mark_of(&dir).exists());
        assert_eq!(
            HostLock::acquire(&host_of(&dir)).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let status = mesh.status();
        assert_eq!(
            status.alerts[0].code,
            AlertCode::ExternalBridgeCleanupFailed
        );
        // A new bridge does not go over what may be left.
        assert_eq!(
            bridging.take_bridge_lock().unwrap_err(),
            "external_bridge_cleanup_failed"
        );
        // The retry that succeeds lets go and clears the alert.
        host.fail_conntrack.store(false, SeqCst);
        bridging.release_bridge_lock();
        assert!(!bridging.holds_lock());
        assert!(!mark_of(&dir).exists());
        assert!(mesh.status().alerts.is_empty());
        drop(mesh);
        remove_beside(&dir);
    }

    /// A router refused because another program held the lock is allowed
    /// once this process holds it for a bridge (recheck of #559, N-4).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_router_refused_for_a_lock_is_let_in_once_this_process_holds_it() {
        let dir = temp_dir("bridge-router-refusal-reset");
        remove_beside(&dir);
        let host = Arc::new(CountingHost::default());
        let mesh = open_on(&dir, true, &host);
        let bridging = Arc::clone(&mesh.inner.bridging);
        let other = HostLock::acquire(&host_of(&dir)).unwrap();
        assert!(matches!(
            bridging.routers(),
            Err(RouterRefusal::LockHeld(_))
        ));
        drop(other);
        // Still refused: the refusal holds while this process has no lock.
        assert!(matches!(
            bridging.routers(),
            Err(RouterRefusal::LockHeld(_))
        ));
        bridging.take_bridge_lock().expect("free now");
        bridging.routers().expect("the lock is this process's now");
        bridging.router_gone();
        bridging.release_bridge_lock();
        assert!(!bridging.holds_lock());
        drop(mesh);
        remove_beside(&dir);
    }

    /// The lock is taken for the networks that carry a bridge and let go of
    /// when none does; routers keep it.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_bridge_lock_is_held_only_while_a_bridge_needs_it() {
        let dir = temp_dir("bridge-lock-lifetime");
        remove_beside(&dir);
        let host = Arc::new(CountingHost::default());
        let mesh = open_on(&dir, true, &host);
        let bridging = Arc::clone(&mesh.inner.bridging);
        assert!(!bridging.holds_lock());
        // Nothing to release before something was taken.
        bridging.release_bridge_lock();
        bridging.take_bridge_lock().expect("free");
        assert!(bridging.holds_lock());
        // Another node program cannot take it meanwhile.
        assert_eq!(
            HostLock::acquire(&host_of(&dir)).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        // The second network of the same apply shares it.
        bridging.take_bridge_lock().expect("held already");
        bridging.release_bridge_lock();
        assert!(!bridging.holds_lock());
        drop(HostLock::acquire(&host_of(&dir)).expect("released"));
        assert!(bridging.available());
        // A mark another node program left is cleaned up when the lock is
        // taken, before any bridge is installed.
        std::fs::write(mark_of(&dir), "").unwrap();
        bridging.take_bridge_lock().expect("free");
        assert!(!mark_of(&dir).exists());
        bridging.release_bridge_lock();
        // Routers keep what they rely on.
        bridging.take_bridge_lock().expect("free");
        bridging.routers().expect("shared");
        bridging.release_bridge_lock();
        assert!(bridging.holds_lock());
        drop(bridging);
        drop(mesh);
        drop(HostLock::acquire(&host_of(&dir)).expect("released at exit"));
        remove_beside(&dir);
    }

    #[cfg(target_os = "linux")]
    fn lan(text: &str) -> IpNet {
        IpNet::parse(text).unwrap()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_router_lock_is_taken_and_cleaned_under_once_when_a_network_needs_it() {
        let dir = temp_dir("router-lock");
        remove_beside(&dir);
        let host = Arc::new(CountingHost::default());
        let mesh = open_on(&dir, false, &host);
        // Bridges off and no mark: nothing is taken until a network needs it.
        assert_eq!(host.calls(), 0);
        assert!(!mesh.inner.bridging.holds_lock());
        let bridging = Arc::clone(&mesh.inner.bridging);
        bridging.routers().expect("the lock is free");
        // `nft -j list tables` for the cleanup, then the probe.
        assert_eq!(host.calls(), 2);
        assert!(bridging.holds_lock());
        let second = HostLock::acquire(&host_of(&dir)).unwrap_err();
        assert_eq!(second.kind(), io::ErrorKind::WouldBlock);
        // Once per process: the second network cleans nothing again.
        bridging.routers().expect("kept");
        assert_eq!(host.calls(), 2);
        // The lock does not make the bridges available.
        assert!(!bridging.available());
        assert_eq!(mesh.features(), FEATURES);
        drop(bridging);
        drop(mesh);
        // Nothing was marked: no cleanup at exit, and the lock is released.
        assert_eq!(host.calls(), 2);
        drop(HostLock::acquire(&host_of(&dir)).unwrap());
        remove_beside(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_routers_share_the_lock_the_bridges_hold() {
        let dir = temp_dir("router-bridge-lock");
        remove_beside(&dir);
        let host = Arc::new(CountingHost::default());
        let mesh = open_on(&dir, true, &host);
        assert_eq!(host.calls(), 1);
        // A bridge took the lock (and cleaned up when it did): the router
        // takes no second lock and makes no calls.
        mesh.inner.bridging.take_bridge_lock().expect("free");
        mesh.inner.bridging.routers().expect("shared");
        assert_eq!(host.calls(), 1);
        assert_eq!(mesh.features(), FEATURES_WITH_BRIDGE);
        drop(mesh);
        remove_beside(&dir);
    }

    /// A subnet router holds the lock (a `run` node does the same): a
    /// default-switches node that has no network with a bridge neither
    /// takes it nor waits for it, and the router stays.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_default_node_without_bridges_leaves_a_co_located_router_its_lock() {
        let dir = temp_dir("router-colocated");
        remove_beside(&dir);
        let router = HostLock::acquire(&host_of(&dir)).unwrap();
        let host = Arc::new(CountingHost::default());
        let started = Instant::now();
        let mesh = open_on(&dir, true, &host);
        mesh.inner.bridging.release_bridge_lock();
        assert!(started.elapsed() < LOCK_RETRY);
        assert!(!mesh.inner.bridging.holds_lock());
        // The router still has the lock: nobody else can take it.
        assert_eq!(
            HostLock::acquire(&host_of(&dir)).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(mesh);
        assert_eq!(
            HostLock::acquire(&host_of(&dir)).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(router);
        remove_beside(&dir);
    }

    /// A co-located router and a node program with the default switches in
    /// the other order: the node starts first, the router takes the lock.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_router_of_another_program_can_start_after_a_default_node() {
        let dir = temp_dir("router-after-node");
        remove_beside(&dir);
        let host = Arc::new(CountingHost::default());
        let mesh = open_on(&dir, true, &host);
        let router = HostLock::acquire(&host_of(&dir)).expect("the node holds no lock");
        drop(router);
        drop(mesh);
        remove_beside(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_lock_held_elsewhere_withdraws_every_advertised_subnet() {
        let dir = temp_dir("router-held");
        remove_beside(&dir);
        let other = HostLock::acquire(&host_of(&dir)).unwrap();
        let host = Arc::new(CountingHost::default());
        let mesh = open_on(&dir, false, &host);
        let settings = gateway(false, &["192.168.10.0/24", "192.168.20.0/24"]);
        let mut report = serve::HostReport::default();
        let side = route_side(
            &mesh.inner.bridging,
            &settings,
            "anixmesh-0",
            &[lan("192.168.10.0/24"), lan("192.168.20.0/24")],
            &mut report,
        );
        assert!(side.forwarder.is_none());
        assert!(side.carried.is_empty());
        assert!(report.lock_held);
        assert_eq!(report.forwarding.0, "off");
        let mut served = settings.clone();
        let withdrawn = serve::withdraw_uncarried(&mut served, &side.carried);
        assert!(served.advertise_subnets.is_empty());
        let alert = withdrawn_alert(&withdrawn, &report).expect("an alert");
        assert_eq!(alert.code, AlertCode::SubnetRouterLockHeld);
        assert!(alert.detail.contains("192.168.10.0/24"));
        assert!(alert.detail.contains("192.168.20.0/24"));
        // The host was never touched, and the refusal is kept: a second
        // network does not wait for the lock again.
        assert_eq!(host.calls(), 0);
        let started = Instant::now();
        assert!(matches!(
            mesh.inner.bridging.routers(),
            Err(RouterRefusal::LockHeld(_))
        ));
        assert!(started.elapsed() < LOCK_RETRY);
        drop(other);
        drop(mesh);
        remove_beside(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_router_is_marked_first_and_leaves_the_mark_to_the_cleanup_at_exit() {
        let dir = temp_dir("router-mark");
        remove_beside(&dir);
        let host = Arc::new(CountingHost::default());
        let mesh = open_on(&dir, false, &host);
        let settings = gateway(false, &["192.168.10.0/24"]);
        let mut report = serve::HostReport::default();
        let side = route_side(
            &mesh.inner.bridging,
            &settings,
            "anixmesh-0",
            &[lan("192.168.10.0/24")],
            &mut report,
        );
        assert_eq!(side.carried, vec![lan("192.168.10.0/24")]);
        assert_eq!(report.forwarding.0, "on");
        assert!(!report.lock_held);
        // An IPv4-only router raises no IPv6 alert.
        assert!(report
            .warnings
            .iter()
            .all(|(kind, _)| *kind != mesh_bridge::router::ALERT_IPV6_FORWARDING_OFF));
        assert!(report.warnings.is_empty());
        // Forwarding read 0: the mark says so before the router switched it
        // on.
        let content = mesh_bridge::mark::read(&host_of(&dir)).unwrap();
        assert!(content.ipv4_forward_was_off);
        // The mark and the lock stay while the router runs.
        assert!(mesh.inner.bridging.holds_lock());
        // The last router that stops removes its table, and with nothing
        // left that relies on the host the mark goes, forwarding is put
        // back and the lock is released (it used to stay until exit).
        let guard = side.forwarder.expect("a router");
        assert!(guard.shutdown().is_empty());
        assert!(!mark_of(&dir).exists());
        assert!(!mesh.inner.bridging.holds_lock());
        drop(HostLock::acquire(&host_of(&dir)).expect("released with the last router"));
        drop(mesh);
        assert!(!mark_of(&dir).exists());
        remove_beside(&dir);
    }

    /// Routes `lan` through `route_side` on `bridging` and returns the guard.
    #[cfg(target_os = "linux")]
    fn start_router(bridging: &Arc<Bridging>) -> Box<dyn serve::HostForwarder> {
        let settings = gateway(false, &["192.168.10.0/24"]);
        let mut report = serve::HostReport::default();
        let side = route_side(
            bridging,
            &settings,
            "anixmesh-0",
            &[lan("192.168.10.0/24")],
            &mut report,
        );
        assert_eq!(side.carried, vec![lan("192.168.10.0/24")]);
        side.forwarder.expect("a router")
    }

    /// A network with a bridge also runs a router. When it goes, the bridge
    /// is removed first and the router with it: the mark goes and the lock
    /// is released, and a bridge added later takes the lock afresh.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_bridge_and_router_network_that_goes_releases_mark_and_lock() {
        let dir = temp_dir("bridge-router-release");
        remove_beside(&dir);
        let host = Arc::new(CountingHost::default());
        let mesh = open_on(&dir, true, &host);
        let bridging = Arc::clone(&mesh.inner.bridging);
        bridging.take_bridge_lock().expect("free");
        bridging.mark_active(&[]).expect("marked");
        let router = start_router(&bridging);
        assert!(mark_of(&dir).exists());
        // The router of the network stops first; the bridge still counts.
        router_guard_shutdown(router);
        // The bridge still counts: nothing is released.
        assert!(bridging.holds_lock());
        assert!(mark_of(&dir).exists());
        bridging.release_bridge_lock();
        assert!(!bridging.holds_lock());
        assert!(!mark_of(&dir).exists());
        drop(HostLock::acquire(&host_of(&dir)).expect("released"));
        // A bridge added later takes the lock again.
        bridging.take_bridge_lock().expect("re-acquired");
        assert!(bridging.holds_lock());
        assert_eq!(
            HostLock::acquire(&host_of(&dir)).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        bridging.release_bridge_lock();
        assert!(!bridging.holds_lock());
        drop(bridging);
        drop(mesh);
        remove_beside(&dir);
    }

    #[cfg(target_os = "linux")]
    fn router_guard_shutdown(guard: Box<dyn serve::HostForwarder>) {
        assert!(guard.shutdown().is_empty());
    }

    /// A router-only network that goes releases the lock, and a router that
    /// comes later takes it again (and cleans up under it again).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_router_only_network_that_goes_releases_the_lock_and_a_later_one_retakes_it() {
        let dir = temp_dir("router-only-release");
        remove_beside(&dir);
        let host = Arc::new(CountingHost::default());
        let mesh = open_on(&dir, false, &host);
        let bridging = Arc::clone(&mesh.inner.bridging);
        let router = start_router(&bridging);
        assert!(bridging.holds_lock());
        assert!(mark_of(&dir).exists());
        router_guard_shutdown(router);
        assert!(!bridging.holds_lock());
        assert!(!mark_of(&dir).exists());
        drop(HostLock::acquire(&host_of(&dir)).expect("released"));
        // Another node program may take the lock meanwhile; once it lets
        // go, the next router takes it again.
        let calls = host.calls();
        let router = start_router(&bridging);
        assert!(bridging.holds_lock());
        assert!(
            host.calls() > calls,
            "the lock was taken and cleaned under again"
        );
        router_guard_shutdown(router);
        assert!(!bridging.holds_lock());
        drop(bridging);
        drop(mesh);
        remove_beside(&dir);
    }

    /// Two routers share the lock; the lock goes with the last one.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_lock_stays_while_any_router_runs() {
        let dir = temp_dir("two-routers");
        remove_beside(&dir);
        let host = Arc::new(CountingHost::default());
        let mesh = open_on(&dir, false, &host);
        let bridging = Arc::clone(&mesh.inner.bridging);
        let first = start_router(&bridging);
        let second = start_router(&bridging);
        router_guard_shutdown(first);
        assert!(bridging.holds_lock());
        assert!(mark_of(&dir).exists());
        router_guard_shutdown(second);
        assert!(!bridging.holds_lock());
        assert!(!mark_of(&dir).exists());
        drop(bridging);
        drop(mesh);
        remove_beside(&dir);
    }

    /// A router that still runs keeps the lock and the mark when the bridge
    /// goes: the mark also records what the router's table and forwarding
    /// need, and a cleanup would remove the router's table under it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_running_router_keeps_the_lock_and_mark_when_the_bridge_goes() {
        let dir = temp_dir("router-outlives-bridge");
        remove_beside(&dir);
        let host = Arc::new(CountingHost::default());
        let mesh = open_on(&dir, true, &host);
        let bridging = Arc::clone(&mesh.inner.bridging);
        bridging.take_bridge_lock().expect("free");
        let router = start_router(&bridging);
        bridging.release_bridge_lock();
        assert!(bridging.holds_lock());
        assert!(mark_of(&dir).exists());
        assert_eq!(
            HostLock::acquire(&host_of(&dir)).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        router_guard_shutdown(router);
        assert!(!bridging.holds_lock());
        assert!(!mark_of(&dir).exists());
        drop(bridging);
        drop(mesh);
        remove_beside(&dir);
    }

    /// A host with chosen forwarding switches that records every nft script.
    #[cfg(target_os = "linux")]
    struct RecordingHost {
        sysctl: Mutex<BTreeMap<String, String>>,
        scripts: Mutex<Vec<String>>,
    }

    #[cfg(target_os = "linux")]
    impl RecordingHost {
        fn new(v4: &str, v6: &str) -> Arc<Self> {
            let mut sysctl = BTreeMap::new();
            sysctl.insert(mesh_bridge::apply::IPV4_FORWARD.to_owned(), v4.to_owned());
            sysctl.insert(mesh_bridge::apply::IPV6_FORWARD.to_owned(), v6.to_owned());
            Arc::new(Self {
                sysctl: Mutex::new(sysctl),
                scripts: Mutex::new(Vec::new()),
            })
        }
    }

    #[cfg(target_os = "linux")]
    impl BridgeHost for RecordingHost {
        fn nft(&self, args: &[&str], stdin: Option<&str>) -> io::Result<String> {
            if let (["-f", "-"], Some(script)) = (args, stdin) {
                self.scripts.lock().unwrap().push(script.to_owned());
            }
            Ok(r#"{"nftables": []}"#.to_owned())
        }
        fn read_sysctl(&self, path: &str) -> io::Result<String> {
            Ok(self
                .sysctl
                .lock()
                .unwrap()
                .get(path)
                .cloned()
                .unwrap_or_else(|| "0".to_owned()))
        }
        fn write_sysctl(&self, path: &str, value: &str) -> io::Result<()> {
            self.sysctl
                .lock()
                .unwrap()
                .insert(path.to_owned(), value.to_owned());
            Ok(())
        }
        fn conntrack_flows(&self) -> io::Result<Vec<mesh_bridge::conntrack::Flow>> {
            Ok(Vec::new())
        }
        fn conntrack_delete(&self, _flows: &[&mesh_bridge::conntrack::Flow]) -> io::Result<()> {
            Ok(())
        }
    }

    /// A full node, the gateway of one IPv4 and one IPv6 host group.
    #[cfg(target_os = "linux")]
    fn dual_group_gateway() -> MeshSettings {
        let config = json!({
            "config_version": 1,
            "network": {"name": "office", "secret": "s3cret"},
            "node": {"address": "10.150.0.5/16", "role": "full", "instance_id": "gw-a"},
            "peers": [{"server": "203.0.113.10", "port": 11010}],
            "host_groups": [
                {"cidr": "10.127.1.0/24", "gateway": "gw-a"},
                {"cidr": "fd10:127::/64", "gateway": "gw-a"},
            ],
        });
        serde_json::from_value::<MeshConfig>(config)
            .unwrap()
            .validate()
            .unwrap()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_ipv6_group_is_withheld_without_ipv6_forwarding_and_the_ipv4_group_is_not_translated() {
        // IPv4 forwarding off and already on: both leave IPv6 out.
        for v4 in ["0", "1"] {
            let dir = temp_dir(&format!("router-v6-group-{v4}"));
            remove_beside(&dir);
            let host = RecordingHost::new(v4, "0");
            let mesh = {
                let host: Arc<dyn BridgeHost> = host.clone();
                let host_dir = Arc::new(host_of(&dir));
                ManagedMesh::open_with(&dir, move |_| Bridging::start(false, host, host_dir))
                    .expect("open")
            };
            let settings = dual_group_gateway();
            let (v4_group, v6_group) = (lan("10.127.1.0/24"), lan("fd10:127::/64"));
            let mut report = serve::HostReport::default();
            let side = route_side(
                &mesh.inner.bridging,
                &settings,
                "anixmesh-0",
                &[v4_group, v6_group],
                &mut report,
            );
            // 1. Only the IPv4 group is carried.
            assert_eq!(side.carried, vec![v4_group]);
            assert_eq!(report.forwarding.0, "on");
            // 3. The IPv6 range is reported as left out.
            assert!(report.warnings.iter().any(|(kind, detail)| {
                *kind == mesh_bridge::router::ALERT_IPV6_FORWARDING_OFF
                    && detail.contains("fd10:127::/64")
            }));
            // 2. The IPv6 group is withheld, and the alert lists it.
            let mut served = settings.clone();
            let withdrawn = serve::withdraw_uncarried(&mut served, &side.carried);
            assert_eq!(served.withheld_groups, vec![v6_group]);
            assert_eq!(withdrawn, vec![v6_group]);
            let alerts = HostAlerts::new(&withdrawn, &served.withheld_groups, &report);
            let alert = alerts.alert(&served.withheld_groups).expect("an alert");
            assert_eq!(alert.code, AlertCode::AdvertiseWithdrawn);
            assert!(alert.detail.contains("fd10:127::/64"));
            assert!(!alert.detail.contains("10.127.1.0/24"));
            // 4. The IPv4 group is forwarded (routes_v4) but not
            // masqueraded (nat_v4); the IPv6 one is in no set.
            let script = host
                .scripts
                .lock()
                .unwrap()
                .last()
                .cloned()
                .expect("a script");
            let set_of = |name: &str| {
                let start = script.find(&format!("set {name} ")).unwrap();
                script[start..].split('}').next().unwrap().to_owned()
            };
            assert!(set_of("routes_v4").contains("10.127.1.0/24"));
            assert!(!set_of("nat_v4").contains("10.127.1.0/24"));
            assert!(!script.contains("fd10:127::/64"));
            // Forwarding was handed back only as it was found.
            let guard = side.forwarder.expect("a router");
            assert!(guard.shutdown().is_empty());
            drop(mesh);
            assert_eq!(
                host.sysctl.lock().unwrap()[mesh_bridge::apply::IPV4_FORWARD],
                v4
            );
            remove_beside(&dir);
        }
    }

    #[tokio::test]
    async fn a_held_bridge_lock_is_a_node_alert_and_hides_the_capability() {
        let dir = temp_dir("lock");
        let bridging = Bridging {
            lock_held: true,
            ..Bridging::off()
        };
        let mesh = ManagedMesh::open_with(&dir, |_| bridging).expect("open");
        assert_eq!(mesh.features(), FEATURES);
        // Also with no network at all.
        let status = mesh.status();
        assert!(status.networks.is_empty());
        assert_eq!(status.alerts.len(), 1);
        assert_eq!(status.alerts[0].code, AlertCode::ExternalBridgeLockHeld);
        let status = mesh
            .apply(
                vec![ManagedNetwork {
                    tag: "mesh-cn".into(),
                    settings: settings(),
                }],
                None,
            )
            .await
            .unwrap();
        let network = &status.networks[0];
        assert_eq!(network.external_bridge, None);
        assert!(network
            .alerts
            .iter()
            .any(|alert| alert.code == AlertCode::ExternalBridgeLockHeld));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A full node with the instance ID `gw-a`, with or without a host
    /// group it is the gateway of, and advertising `advertise`.
    fn gateway(group: bool, advertise: &[&str]) -> MeshSettings {
        let mut config = json!({
            "config_version": 1,
            "network": {"name": "office", "secret": "s3cret"},
            "node": {"address": "10.150.0.5/16", "role": "full", "instance_id": "gw-a"},
            "peers": [{"server": "203.0.113.10", "port": 11010}],
            "subnets": {"advertise": advertise},
        });
        if group {
            config["host_groups"] = json!([{"cidr": "10.127.1.0/24", "gateway": "gw-a"}]);
        }
        serde_json::from_value::<MeshConfig>(config)
            .unwrap()
            .validate()
            .unwrap()
    }

    #[test]
    fn a_change_of_carried_subnets_restarts_the_network() {
        let before = gateway(false, &[]);
        let after = gateway(true, &[]);
        assert_ne!(before.carried_subnets(), after.carried_subnets());
        // The host changes are made at start for the subnets carried then,
        // so a change of those restarts the network, on every system.
        assert!(!same_but_hot(&before, &after));
        let advertised = gateway(false, &["192.168.10.0/24"]);
        assert!(!same_but_hot(&before, &advertised));
        // Nothing else changed: hot.
        assert!(same_but_hot(&after, &after));
        // Host groups that leave what the node carries alone stay hot.
        let mut other = after.clone();
        other.host_groups[0].backup_gateway = Some("gw-b".into());
        assert_eq!(other.carried_subnets(), after.carried_subnets());
        assert!(same_but_hot(&after, &other));
    }

    #[test]
    fn a_network_still_being_undone_gets_no_guard_and_advertises_nothing() {
        let mut settings = gateway(false, &["192.168.10.0/24", "192.168.20.0/24"]);
        settings.network_name = format!("undoing-test-{}", std::process::id());
        // Not being undone: nothing to do.
        assert!(undoing_side(&settings).is_none());
        lock(&UNDOING).push(settings.network_name.clone());
        let result = undoing_side(&settings);
        lock(&UNDOING).retain(|name| *name != settings.network_name);
        let (alerts, served) = result.expect("the network is being undone");
        assert!(served.advertise_subnets.is_empty());
        let alert = alerts.alert(&[]).expect("an alert");
        assert_eq!(alert.code, AlertCode::AdvertiseWithdrawn);
        assert!(alert.detail.contains("192.168.10.0/24"));
        assert!(alert.detail.contains("192.168.20.0/24"));
        assert!(alert.detail.contains("still being undone"));
        // Only the advertised subnets are withdrawn, the rest is kept.
        assert_eq!(served.address, settings.address);
    }

    #[test]
    fn subnets_the_machine_does_not_carry_raise_one_alert() {
        let net = |text: &str| IpNet::parse(text).unwrap();
        let mut report = serve::HostReport {
            forwarding: ("on", None),
            ..Default::default()
        };
        assert!(withdrawn_alert(&[], &report).is_none());
        let withdrawn = [net("192.168.1.0/24"), net("fd00:1::/64")];
        let alert = withdrawn_alert(&withdrawn, &report).unwrap();
        assert_eq!(alert.code, AlertCode::AdvertiseWithdrawn);
        assert_eq!(
            alert.detail,
            "192.168.1.0/24, fd00:1::/64: this machine does not carry them"
        );
        report.forwarding = ("off", Some("pf is off".to_owned()));
        let alert = withdrawn_alert(&withdrawn[..1], &report).unwrap();
        assert_eq!(alert.detail, "192.168.1.0/24: pf is off");
        report.lock_held = true;
        let alert = withdrawn_alert(&withdrawn[..1], &report).unwrap();
        assert_eq!(alert.code, AlertCode::SubnetRouterLockHeld);
    }

    #[test]
    fn without_bridging_the_capability_is_not_listed() {
        let dir = temp_dir("features");
        let mesh = open(&dir).expect("open");
        assert_eq!(mesh.features(), FEATURES);
        assert!(!FEATURES.contains(&mesh_bridge::FEATURE));
        assert!(FEATURES_WITH_BRIDGE.contains(&mesh_bridge::FEATURE));
        // Bridging adds its feature and drops none.
        assert!(FEATURES.iter().all(|f| FEATURES_WITH_BRIDGE.contains(f)));
        assert!(!FEATURES_WITH_BRIDGE.contains(&PATHS_FEATURE));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mesh-managed-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[tokio::test]
    async fn a_subnet_route_override_is_saved_and_withdrawn() {
        let dir = temp_dir("overrides");
        let mesh = open(&dir).expect("open");
        let net = |text: &str| IpNet::parse(text).unwrap();
        // No network under the tag.
        assert_eq!(
            mesh.set_subnet_route("mesh-cn".into(), net("192.168.10.0/24"), SubnetRoute::Mesh)
                .await,
            Err(OverrideError::UnknownNetwork)
        );
        lock(&mesh.inner.networks).push(Instance {
            tag: "mesh-cn".into(),
            settings: settings(),
            public: None,
            state: State::Waiting("empty"),
        });
        // Saved as a network address, once; read back after a restart.
        for _ in 0..2 {
            mesh.set_subnet_route("mesh-cn".into(), net("192.168.10.7/24"), SubnetRoute::Mesh)
                .await
                .unwrap();
        }
        let again = open(&dir).expect("open again");
        assert_eq!(
            again.inner.route_overrides("office"),
            [net("192.168.10.0/24")]
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(mesh.inner.overrides_path("office"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Withdrawn: the overlap rule applies again.
        mesh.set_subnet_route("mesh-cn".into(), net("192.168.10.0/24"), SubnetRoute::Local)
            .await
            .unwrap();
        assert!(mesh.inner.route_overrides("office").is_empty());
        // A file that cannot be understood counts as none.
        std::fs::write(mesh.inner.overrides_path("office"), b"{").unwrap();
        assert!(mesh.inner.route_overrides("office").is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_running_network_gets_its_overrides_at_once() {
        let dir = temp_dir("overrides-running");
        let mesh = open(&dir).expect("open");
        let net = |text: &str| IpNet::parse(text).unwrap();
        let (stop, _stopped) = oneshot::channel();
        let (native_keys, _keys) = watch::channel(None);
        let (dns, _dns) = watch::channel(DnsSettings::default());
        let (paths, _paths) = watch::channel(Vec::new());
        let (host_groups, _groups) = watch::channel(HostGroupUpdate::default());
        let (route_overrides, mut overrides) = watch::channel(Vec::new());
        let (_snapshots, snapshot) = watch::channel(Snapshot::default());
        lock(&mesh.inner.networks).push(Instance {
            tag: "mesh-cn".into(),
            settings: settings(),
            public: None,
            state: State::Running(Box::new(Running {
                interface: "anixmesh-0".into(),
                #[cfg(target_os = "linux")]
                forwarding_interface: None,
                #[cfg(target_os = "linux")]
                migration_updates: None,
                #[cfg(target_os = "linux")]
                legacy_witness: None,
                stop: Some(stop),
                native_keys,
                dns,
                paths,
                host_groups,
                route_overrides,
                snapshot,
                exit: Arc::new(Mutex::new(None)),
                task: tokio::spawn(async {}),
                bridge: None,
                started: Instant::now(),
                host_alerts: HostAlerts::default(),
                host: Arc::new(HostHold::new("office", None)),
                host_carried: Vec::new(),
                withheld: Vec::new(),
                withheld_listed: Vec::new(),
                group_alert: None,
            })),
        });
        mesh.set_subnet_route("mesh-cn".into(), net("192.168.10.0/24"), SubnetRoute::Mesh)
            .await
            .unwrap();
        assert!(overrides.has_changed().unwrap());
        assert_eq!(*overrides.borrow_and_update(), [net("192.168.10.0/24")]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn group_alert_lists_only_ranges_not_listed_at_start() {
        let a = IpNet::parse("10.127.1.0/24").unwrap();
        let b = IpNet::parse("10.127.2.0/24").unwrap();
        assert!(group_alert(&[], &[]).is_none());
        assert!(group_alert(&[a], &[a]).is_none());
        let alert = group_alert(&[a, b], &[a]).expect("b is new");
        assert_eq!(alert.code, AlertCode::AdvertiseWithdrawn);
        assert!(alert.detail.starts_with(&serve::join_subnets(&[b])));
        assert!(!alert.detail.contains(&serve::join_subnets(&[a])));
    }

    #[tokio::test]
    async fn update_groups_withholds_ranges_the_host_side_did_not_set_up() {
        let a = IpNet::parse("10.127.1.0/24").unwrap();
        let b = IpNet::parse("10.127.2.0/24").unwrap();
        let mut settings = settings();
        settings.instance_id = Some("gw-a".into());
        settings.host_groups = [a, b]
            .into_iter()
            .map(|cidr| HostGroup {
                cidr,
                gateway: "gw-a".into(),
                backup_gateway: None,
            })
            .collect();
        let (stop, _stopped) = oneshot::channel();
        let (native_keys, _keys) = watch::channel(None);
        let (dns, _dns) = watch::channel(DnsSettings::default());
        let (paths, _paths) = watch::channel(Vec::new());
        let (host_groups, mut groups_rx) = watch::channel(HostGroupUpdate::default());
        let (route_overrides, _overrides) = watch::channel(Vec::new());
        let (_snapshots, snapshot) = watch::channel(Snapshot::default());
        let mut running = Running {
            interface: "anixmesh-0".into(),
            #[cfg(target_os = "linux")]
            forwarding_interface: None,
            #[cfg(target_os = "linux")]
            migration_updates: None,
            #[cfg(target_os = "linux")]
            legacy_witness: None,
            stop: Some(stop),
            native_keys,
            dns,
            paths,
            host_groups,
            route_overrides,
            snapshot,
            exit: Arc::new(Mutex::new(None)),
            task: tokio::spawn(async {}),
            bridge: None,
            started: Instant::now(),
            host_alerts: HostAlerts::default(),
            host: Arc::new(HostHold::new("office", None)),
            host_carried: vec![a],
            withheld: Vec::new(),
            withheld_listed: Vec::new(),
            group_alert: None,
        };
        update_groups(&mut running, &settings, false);
        assert_eq!(running.withheld, vec![b]);
        let alert = running.group_alert.as_ref().expect("an alert");
        assert!(alert.detail.contains(&serve::join_subnets(&[b])));
        assert!(groups_rx.has_changed().unwrap());
        assert_eq!(groups_rx.borrow_and_update().withheld, vec![b]);
        // Nothing is sent again when the result is the same.
        update_groups(&mut running, &settings, false);
        assert!(!groups_rx.has_changed().unwrap());
        update_groups(&mut running, &settings, true);
        assert!(groups_rx.has_changed().unwrap());
        let alert = running.group_alert.as_ref().expect("b is still not listed");
        assert_eq!(alert.code, AlertCode::AdvertiseWithdrawn);
        assert!(alert.detail.contains(&serve::join_subnets(&[b])));
        // Ranges the host side listed at start are withheld, but not alerted.
        running.withheld_listed = vec![b];
        update_groups(&mut running, &settings, true);
        assert_eq!(running.withheld, vec![b]);
        assert!(running.group_alert.is_none());
    }

    #[test]
    fn host_alerts_list_only_the_ranges_that_are_still_groups() {
        let a = IpNet::parse("10.127.1.0/24").unwrap();
        let b = IpNet::parse("10.127.2.0/24").unwrap();
        let lan = IpNet::parse("192.168.10.0/24").unwrap();
        let alerts = HostAlerts {
            plain: vec![lan],
            groups: vec![a, b],
            forwarding: ("on", None),
            lock_held: false,
        };
        let detail = alerts.alert(&[a, b]).expect("an alert").detail;
        assert!(detail.contains("192.168.10.0/24"), "{detail}");
        assert!(detail.contains("10.127.1.0/24") && detail.contains("10.127.2.0/24"));
        // `a` was taken out of the host groups: it is not named any more.
        let detail = alerts.alert(&[b]).expect("an alert").detail;
        assert!(detail.contains("10.127.2.0/24") && !detail.contains("10.127.1.0/24"));
        let detail = alerts.alert(&[]).expect("the subnet is left").detail;
        assert_eq!(detail, "192.168.10.0/24: this machine does not carry them");
        let only_groups = HostAlerts {
            plain: Vec::new(),
            groups: vec![a],
            forwarding: ("on", None),
            lock_held: false,
        };
        assert!(only_groups.alert(&[]).is_none());
    }

    #[test]
    fn the_reason_for_withheld_ranges_names_the_platform() {
        assert!(withheld_why(true).contains("without address translation"));
        assert!(withheld_why(true).contains("needs a gateway on another platform"));
        assert!(withheld_why(false).contains("restarts"));
    }

    #[tokio::test]
    async fn the_host_side_alerts_follow_the_host_group_updates() {
        let a = IpNet::parse("10.127.1.0/24").unwrap();
        let b = IpNet::parse("10.127.2.0/24").unwrap();
        let c = IpNet::parse("10.127.3.0/24").unwrap();
        let groups = |cidrs: &[IpNet]| -> Vec<HostGroup> {
            cidrs
                .iter()
                .map(|cidr| HostGroup {
                    cidr: *cidr,
                    gateway: "gw-a".into(),
                    backup_gateway: None,
                })
                .collect()
        };
        let mut settings = settings();
        settings.instance_id = Some("gw-a".into());
        settings.host_groups = groups(&[a, b]);
        let (stop, _stopped) = oneshot::channel();
        let (native_keys, _keys) = watch::channel(None);
        let (dns, _dns) = watch::channel(DnsSettings::default());
        let (paths, _paths) = watch::channel(Vec::new());
        let (host_groups, _groups_rx) = watch::channel(HostGroupUpdate::default());
        let (route_overrides, _overrides) = watch::channel(Vec::new());
        let (_snapshots, snapshot) = watch::channel(Snapshot::default());
        // The host side set up forwarding for nothing and listed both
        // ranges at start (as on Linux and macOS).
        let mut running = Running {
            interface: "anixmesh-0".into(),
            #[cfg(target_os = "linux")]
            forwarding_interface: None,
            #[cfg(target_os = "linux")]
            migration_updates: None,
            #[cfg(target_os = "linux")]
            legacy_witness: None,
            stop: Some(stop),
            native_keys,
            dns,
            paths,
            host_groups,
            route_overrides,
            snapshot,
            exit: Arc::new(Mutex::new(None)),
            task: tokio::spawn(async {}),
            bridge: None,
            started: Instant::now(),
            host_alerts: HostAlerts {
                plain: Vec::new(),
                groups: vec![a, b],
                forwarding: ("on", None),
                lock_held: false,
            },
            host: Arc::new(HostHold::new("office", None)),
            host_carried: Vec::new(),
            withheld: vec![a, b],
            withheld_listed: vec![a, b],
            group_alert: None,
        };
        let shown = |running: &Running| running.host_alerts.alert(&running.withheld);
        assert!(shown(&running).unwrap().detail.contains("10.127.1.0/24"));
        // `a` leaves the host groups, `c` joins them.
        settings.host_groups = groups(&[b, c]);
        update_groups(&mut running, &settings, true);
        assert_eq!(running.withheld, vec![b, c]);
        let detail = shown(&running).expect("b is still listed").detail;
        assert!(detail.contains("10.127.2.0/24"), "{detail}");
        assert!(!detail.contains("10.127.1.0/24"), "{detail}");
        let detail = running
            .group_alert
            .as_ref()
            .expect("c is new")
            .detail
            .clone();
        assert!(detail.starts_with("10.127.3.0/24"), "{detail}");
        // Every range leaves the groups: no alert is left.
        settings.host_groups = Vec::new();
        update_groups(&mut running, &settings, true);
        assert!(running.withheld.is_empty());
        assert!(shown(&running).is_none());
        assert!(running.group_alert.is_none());
    }

    #[test]
    fn the_instance_id_is_made_once_and_kept() {
        let dir = temp_dir("id");
        let first = open(&dir).expect("open");
        assert!(valid_instance_id(first.instance_id()));
        assert_eq!(first.instance_id().len(), 32);
        let again = open(&dir).expect("open again");
        assert_eq!(first.instance_id(), again.instance_id());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("instance_id"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::write(dir.join("instance_id"), "-bad").unwrap();
        assert!(open(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn instance_ids_follow_the_contract() {
        for id in ["a", "0f3c", "node-1", &"a".repeat(64)] {
            assert!(valid_instance_id(id), "{id}");
        }
        for id in ["", "-a", "a_b", "a b", &"a".repeat(65)] {
            assert!(!valid_instance_id(id), "{id}");
        }
    }

    #[test]
    fn keys_are_kept_per_network_name() {
        let dir = temp_dir("keys");
        let mesh = open(&dir).expect("open");
        let office = settings();
        let first = mesh.inner.static_key(&office).unwrap().public();
        assert_eq!(mesh.inner.static_key(&office).unwrap().public(), first);
        let mut other = office.clone();
        other.network_name = "lab".into();
        assert_ne!(mesh.inner.static_key(&other).unwrap().public(), first);
        let path = mesh.inner.key_path("office");
        assert!(path.starts_with(dir.join("keys")));
        assert!(!path.to_string_lossy().contains("office"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_managed_network_off_its_list_waits_and_lists_its_key() {
        let dir = temp_dir("wait");
        let mesh = open(&dir).expect("open");
        let waiting = settings();
        let status = mesh
            .apply(
                vec![ManagedNetwork {
                    tag: "mesh-cn".into(),
                    settings: waiting,
                }],
                None,
            )
            .await
            .unwrap();
        let network = &status.networks[0];
        assert!(!network.running);
        assert_eq!(
            network.failure,
            Some(NetworkFailure {
                code: FailureCode::NativeKeysPending,
                detail: "empty".into()
            })
        );
        assert_eq!(status.static_keys.len(), 1);
        assert_eq!(status.static_keys[0].network, "office");
        assert_eq!(status.instance_id, mesh.instance_id());
        assert_eq!(mesh.status(), status);

        assert_eq!(status.backbone, None);

        let stopped = mesh.apply(Vec::new(), None).await.unwrap();
        assert!(stopped.networks.is_empty() && stopped.static_keys.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn backbone(kind: &str) -> ManagedBackbone {
        let config = json!({
            "id": 11,
            "region": "cn",
            "members": [
                { "id": 11, "region": "cn", "link": { "kind": kind } },
                { "id": 21, "region": "ap", "link": { "kind": kind, "params": { "key": "SECRET-VALUE" } } }
            ]
        });
        let config: outbound_mesh::backbone::BackboneConfig =
            serde_json::from_value(config).unwrap();
        ManagedBackbone {
            settings: config.validate().unwrap(),
            links: config.links(),
        }
    }

    #[tokio::test]
    async fn a_backbone_without_its_link_kind_reports_why_and_the_network_stays() {
        let dir = temp_dir("backbone");
        let mesh = open(&dir).expect("open").with_backbone(true);
        assert_eq!(mesh.features(), FEATURES_WITH_BACKBONE);
        let network = || ManagedNetwork {
            tag: "mesh-cn".into(),
            settings: settings(),
        };
        let status = mesh
            .apply(vec![network()], Some(backbone("not-registered")))
            .await
            .unwrap();
        assert_eq!(status.networks.len(), 1);
        let backbone_status = status.backbone.clone().expect("backbone status");
        assert!(!backbone_status.running);
        assert_eq!(backbone_status.status.id, 11);
        assert_eq!(backbone_status.status.region, "cn");
        let failure = backbone_status.failure.expect("failure");
        assert_eq!(failure.code, "backbone_kind_unavailable");
        assert_eq!(failure.detail, "backbone.members[0].link.kind");
        let text = serde_json::to_string(&status).unwrap();
        assert!(!text.contains("SECRET-VALUE"), "{text}");
        assert_eq!(mesh.status(), status);

        // Without the section the backbone goes; the network stays.
        let status = mesh.apply(vec![network()], None).await.unwrap();
        assert_eq!(status.backbone, None);
        assert_eq!(status.networks.len(), 1);
        let _ = mesh.apply(Vec::new(), None).await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn the_backbone_is_off_unless_the_operator_turns_it_on() {
        let dir = temp_dir("backbone-off");
        let mesh = open(&dir).expect("open");
        assert_eq!(mesh.features(), FEATURES);
        assert!(!mesh.features().contains(&BACKBONE_FEATURE));
        let network = || ManagedNetwork {
            tag: "mesh-cn".into(),
            settings: settings(),
        };
        let before = mesh.apply(vec![network()], None).await.unwrap();
        assert_eq!(before.backbone, None);

        // Refused as a whole: nothing of the request is applied, the
        // running network stays, no backbone starts and no hub carries
        // another region's prefixes.
        let refused = mesh
            .apply(Vec::new(), Some(backbone("not-registered")))
            .await
            .unwrap_err();
        match refused {
            ApplyError::Invalid(message) => {
                assert!(message.starts_with(BACKBONE_DISABLED), "{message}");
                assert!(!message.contains("SECRET-VALUE"), "{message}");
            }
            ApplyError::Failed(message) => panic!("not invalid: {message}"),
        }
        assert_eq!(mesh.status(), before);
        assert!(lock(&mesh.inner.backbone).is_none());
        // No hub at all: no driver was handed a border side.
        assert!(lock(&mesh.inner.hubs).is_empty());
        let _ = mesh.apply(Vec::new(), None).await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn custom_paths_are_off_unless_the_operator_turns_them_on() {
        let dir = temp_dir("paths-off");
        let mesh = open(&dir).expect("open");
        assert!(!mesh.features().contains(&PATHS_FEATURE));
        let plain = || ManagedNetwork {
            tag: "mesh-cn".into(),
            settings: settings(),
        };
        let routed = || {
            let mut settings = settings();
            settings.paths = vec![CustomPath {
                target: PathTarget::Peer("10.150.0.7".parse().unwrap()),
                via: vec!["10.150.0.3".parse().unwrap()],
            }];
            ManagedNetwork {
                tag: "mesh-cn".into(),
                settings,
            }
        };
        let before = mesh.apply(vec![plain()], None).await.unwrap();
        // Refused as a whole: the running network stays as it was and
        // takes no path.
        match mesh.apply(vec![routed()], None).await.unwrap_err() {
            ApplyError::Invalid(message) => {
                assert!(message.starts_with(PATHS_DISABLED), "{message}");
            }
            ApplyError::Failed(message) => panic!("not invalid: {message}"),
        }
        assert_eq!(mesh.status(), before);
        assert!(lock(&mesh.inner.networks)
            .iter()
            .all(|instance| instance.settings.paths.is_empty()));
        // Relaying as a waypoint opens the same code: refused too.
        let mut relaying = plain();
        relaying.settings.waypoint_relay = true;
        match mesh.apply(vec![relaying], None).await.unwrap_err() {
            ApplyError::Invalid(message) => {
                assert!(
                    message.starts_with(&format!("{PATHS_DISABLED}: node.waypoint_relay")),
                    "{message}"
                );
            }
            ApplyError::Failed(message) => panic!("not invalid: {message}"),
        }
        assert_eq!(mesh.status(), before);
        assert!(lock(&mesh.inner.networks)
            .iter()
            .all(|instance| !instance.settings.waypoint_relay));
        let _ = mesh.apply(Vec::new(), None).await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        // Turned on, it is listed and the paths are taken.
        let dir = temp_dir("paths-on");
        let mesh = open(&dir).expect("open").with_paths(true);
        assert_eq!(mesh.features().last(), Some(&PATHS_FEATURE));
        let status = mesh.apply(vec![routed()], None).await.unwrap();
        assert_eq!(status.networks.len(), 1);
        assert!(lock(&mesh.inner.networks)
            .iter()
            .all(|instance| instance.settings.paths.len() == 1));
        let _ = mesh.apply(Vec::new(), None).await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn every_feature_list_holds_the_base_and_the_backbone_only_when_on() {
        for list in [
            FEATURES,
            FEATURES_WITH_BRIDGE,
            FEATURES_WITH_BACKBONE,
            FEATURES_WITH_BRIDGE_AND_BACKBONE,
        ] {
            for feature in FEATURES {
                assert!(list.contains(feature), "{list:?} lacks {feature}");
            }
        }
        assert!(!FEATURES.contains(&BACKBONE_FEATURE));
        assert!(!FEATURES_WITH_BRIDGE.contains(&BACKBONE_FEATURE));
        assert!(FEATURES_WITH_BACKBONE.contains(&BACKBONE_FEATURE));
        assert!(FEATURES_WITH_BRIDGE_AND_BACKBONE.contains(&BACKBONE_FEATURE));
        assert!(FEATURES_WITH_BRIDGE_AND_BACKBONE.contains(&mesh_bridge::FEATURE));
        assert!(!FEATURES_WITH_BACKBONE.contains(&mesh_bridge::FEATURE));
        for list in [
            FEATURES,
            FEATURES_WITH_BRIDGE,
            FEATURES_WITH_BACKBONE,
            FEATURES_WITH_BRIDGE_AND_BACKBONE,
        ] {
            assert!(!list.contains(&PATHS_FEATURE), "{list:?}");
            assert!(!list.contains(&REGION_PROBE_FEATURE), "{list:?}");
            assert!(!list.contains(&REGION_REQUEST_FEATURE), "{list:?}");
            assert!(!list.contains(&HOST_GROUPS_FEATURE), "{list:?}");
        }
    }

    /// Default capabilities of a managed node and of the device mode.
    const DEFAULT_FEATURES: &[&str] = &[
        "mesh",
        "mesh_dns",
        "mesh_resolver_address",
        "mesh_native_keys",
        "mesh_address_allocations",
    ];

    #[test]
    fn every_switch_at_its_default_declares_the_default_features_only() {
        assert_eq!(FEATURES, DEFAULT_FEATURES);
        let dir = temp_dir("defaults");
        let mesh = open(&dir).expect("open");
        assert_eq!(mesh.features(), DEFAULT_FEATURES);
        let mesh = mesh
            .with_backbone(false)
            .with_paths(false)
            .with_regions(false)
            .with_host_groups(false);
        assert_eq!(mesh.features(), DEFAULT_FEATURES);
        let _ = std::fs::remove_dir_all(&dir);
        // The public constructor, with the external bridge at its default.
        let dir = temp_dir("defaults-public");
        let mesh = ManagedMesh::open(&dir).expect("open");
        assert_eq!(mesh.features(), DEFAULT_FEATURES);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn host_groups_are_off_unless_the_operator_turns_them_on() {
        let plain = || ManagedNetwork {
            tag: "mesh-cn".into(),
            settings: settings(),
        };
        let grouped = || {
            let mut settings = settings();
            settings.host_groups = vec![HostGroup {
                cidr: outbound_mesh::IpNet::parse("10.127.1.0/24").unwrap(),
                gateway: "gw-a".into(),
                backup_gateway: Some("gw-b".into()),
            }];
            ManagedNetwork {
                tag: "mesh-cn".into(),
                settings,
            }
        };
        let dir = temp_dir("host-groups-off");
        let mesh = open(&dir).expect("open");
        assert!(!mesh.features().contains(&HOST_GROUPS_FEATURE));
        let before = mesh.apply(vec![plain()], None).await.unwrap();
        // Refused as a whole: the running network stays as it was and
        // takes no group, so no group range reaches its routes or its DNS
        // answers and reverse zones (built from `settings.host_groups`).
        match mesh
            .apply(vec![plain(), grouped()], None)
            .await
            .unwrap_err()
        {
            ApplyError::Invalid(message) => {
                assert!(
                    message
                        .starts_with(&format!("{HOST_GROUPS_DISABLED}: networks[1].host_groups")),
                    "{message}"
                );
            }
            ApplyError::Failed(message) => panic!("not invalid: {message}"),
        }
        assert_eq!(mesh.status(), before);
        assert!(lock(&mesh.inner.networks)
            .iter()
            .all(|instance| instance.settings.host_groups.is_empty()));
        // An empty list is no group: taken.
        let mut empty = plain();
        empty.settings.host_groups = Vec::new();
        assert!(mesh.apply(vec![empty], None).await.is_ok());
        let _ = mesh.apply(Vec::new(), None).await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        // Turned on, it is listed and the groups are taken.
        let dir = temp_dir("host-groups-on");
        let mesh = open(&dir).expect("open").with_host_groups(true);
        assert!(mesh.features().contains(&HOST_GROUPS_FEATURE));
        let status = mesh.apply(vec![grouped()], None).await.unwrap();
        assert_eq!(status.networks.len(), 1);
        assert!(lock(&mesh.inner.networks).iter().all(|instance| instance
            .settings
            .host_groups
            .len()
            == 1));
        let _ = mesh.apply(Vec::new(), None).await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn too_many_advertised_prefixes_refuse_the_whole_apply() {
        let dir = temp_dir("advertised-total");
        let mesh = open(&dir).expect("open").with_host_groups(true);
        let wanted = |tag: &str, advertised: usize| {
            let mut settings = settings();
            settings.advertise_subnets = (0..advertised)
                .map(|n| outbound_mesh::IpNet::parse(&format!("192.168.{n}.0/24")).unwrap())
                .collect();
            settings.host_groups = (0..7)
                .map(|n| HostGroup {
                    cidr: outbound_mesh::IpNet::parse(&format!("10.127.{n}.0/24")).unwrap(),
                    gateway: mesh.instance_id().to_owned(),
                    backup_gateway: None,
                })
                .collect();
            ManagedNetwork {
                tag: tag.into(),
                settings,
            }
        };
        // 249 + 7 = 256 is the most field 5 holds: taken.
        let before = mesh
            .apply(vec![wanted("mesh-cn", 249)], None)
            .await
            .unwrap();
        let running = lock(&mesh.inner.networks).len();
        assert_eq!(running, 1);
        // The second network is over the limit: refused as a whole, naming
        // it, and the running set stays as it was.
        match mesh
            .apply(vec![wanted("mesh-cn", 249), wanted("mesh-us", 250)], None)
            .await
            .unwrap_err()
        {
            ApplyError::Invalid(message) => assert!(
                message.starts_with(&format!(
                    "{SUBNETS_OVER_LIMIT}: networks[1] (mesh-us): mesh subnets.advertise (with external_bridge.routes) and the host group"
                )),
                "{message}"
            ),
            ApplyError::Failed(message) => panic!("not invalid: {message}"),
        }
        assert_eq!(mesh.status(), before);
        assert_eq!(lock(&mesh.inner.networks).len(), running);
        let _ = mesh.apply(Vec::new(), None).await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_groups_and_the_left_out_alert_are_in_the_status() {
        let net = |text: &str| IpNet::parse(text).unwrap();
        let mut base = gateway(false, &[]);
        base.host_groups = vec![
            HostGroup {
                cidr: net("10.127.1.0/24"),
                gateway: "gw-a".into(),
                backup_gateway: None,
            },
            HostGroup {
                cidr: net("10.127.2.0/24"),
                gateway: "gw-b".into(),
                backup_gateway: Some("gw-a".into()),
            },
            HostGroup {
                cidr: net("10.127.3.0/24"),
                gateway: "gw-b".into(),
                backup_gateway: None,
            },
        ];
        let snapshot = Snapshot {
            advertising: vec![net("10.127.1.0/24")],
            left_out_subnets: 3,
            ..Snapshot::default()
        };
        let mut status = ManagedNetworkStatus::stopped("mesh-cn", "");
        fill_running(
            &mut status,
            &base,
            &snapshot,
            Duration::ZERO,
            &[net("10.127.2.0/24")],
        );
        assert_eq!(
            status.host_groups,
            vec![
                HostGroupState {
                    cidr: net("10.127.1.0/24"),
                    role: "gateway",
                    advertising: true,
                    withheld: false,
                },
                HostGroupState {
                    cidr: net("10.127.2.0/24"),
                    role: "backup",
                    advertising: false,
                    withheld: true,
                },
            ]
        );
        let json = serde_json::to_value(&status).unwrap();
        assert_eq!(json["hostGroups"][1]["cidr"], "10.127.2.0/24");
        assert_eq!(json["hostGroups"][1]["role"], "backup");
        let alert = status
            .alerts
            .iter()
            .find(|alert| alert.code == AlertCode::SubnetsLeftOut)
            .expect("alert");
        assert!(alert
            .detail
            .starts_with("3 advertised prefixes are not sent"));
        // Nothing left out and no group: neither shows.
        let mut plain = ManagedNetworkStatus::stopped("mesh-cn", "");
        fill_running(
            &mut plain,
            &settings(),
            &Snapshot::default(),
            Duration::ZERO,
            &[],
        );
        assert!(plain.alerts.is_empty());
        assert!(serde_json::to_value(&plain)
            .unwrap()
            .get("hostGroups")
            .is_none());
    }

    #[tokio::test]
    async fn regions_are_off_unless_the_operator_turns_them_on() {
        let section = || {
            let value = json!({
                "current": "cn",
                "basis": "admin",
                "directory": { "version": 1, "preferred": null, "regions": [] }
            });
            RegionSection::from_value(&value, &["mesh-cn"])
                .expect("valid")
                .expect("not null")
        };
        let dir = temp_dir("regions-off");
        let mesh = open(&dir).expect("open");
        assert!(!mesh.features().contains(&REGION_PROBE_FEATURE));
        assert!(!mesh.features().contains(&REGION_REQUEST_FEATURE));
        mesh.set_region(Some(section())).await;
        assert!(lock(&mesh.inner.region).status().is_none());
        assert_eq!(mesh.status().region_probe, None);
        let _ = std::fs::remove_dir_all(&dir);

        let dir = temp_dir("regions-on");
        let mesh = open(&dir).expect("open").with_regions(true);
        assert!(mesh.features().contains(&REGION_PROBE_FEATURE));
        assert!(mesh.features().contains(&REGION_REQUEST_FEATURE));
        mesh.set_region(Some(section())).await;
        assert!(mesh.status().region_probe.is_some());
        mesh.set_region(None).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_native_key_dns_and_host_group_changes_keep_a_network_running() {
        let base = settings();
        let mut listed = base.clone();
        listed.native_keys = Some(vec![[1; 32], [2; 32]]);
        assert!(same_but_hot(&base, &listed));
        let mut named = listed.clone();
        named.dns.enabled = true;
        named.dns.resolver_address = Some("10.150.255.254".parse().unwrap());
        assert!(same_but_hot(&base, &named));
        let mut grouped = listed.clone();
        grouped.host_groups = vec![HostGroup {
            cidr: outbound_mesh::IpNet::parse("10.127.1.0/24").unwrap(),
            gateway: "gw-a".into(),
            backup_gateway: Some("gw-b".into()),
        }];
        assert!(same_but_hot(&base, &grouped));
        let mut routed = listed.clone();
        routed.paths = vec![CustomPath {
            target: PathTarget::Peer("10.150.0.7".parse().unwrap()),
            via: vec!["10.150.0.3".parse().unwrap()],
        }];
        assert!(same_but_hot(&base, &routed));
        let mut labelled = listed.clone();
        labelled.external_routes = vec![outbound_mesh::config::ExternalRoute {
            cidr: outbound_mesh::IpNet::parse("100.100.0.0/16").unwrap(),
            bridge: "bridge-1".into(),
            name: None,
        }];
        assert!(same_but_hot(&base, &labelled));
        let mut moved = listed.clone();
        moved.mtu -= 10;
        assert!(!same_but_hot(&base, &moved));
        let mut only_labels = base.clone();
        only_labels.external_routes = labelled.external_routes.clone();
        assert!(labels_only(&base, &only_labels));
        assert!(!labels_only(&base, &moved));
        let mut renamed = grouped.clone();
        renamed.instance_id = Some("other".into());
        assert!(!same_but_hot(&grouped, &renamed));
        assert_eq!(waiting_detail(&base), "empty");
        assert_eq!(waiting_detail(&listed), "self_missing");
    }

    #[test]
    fn a_running_status_lists_names_and_skipped_entries_only_while_on() {
        use outbound_mesh::dns::{DnsConfig, NameSource, Names, NetworkView};
        let base = settings();
        let subnets = base.virtual_subnets();
        let build = |enabled: bool| {
            let config: DnsConfig = serde_json::from_value(serde_json::json!({
                "enabled": enabled,
                "names": [
                    { "name": "web.cn", "address": "10.150.0.7" },
                    { "name": "far.cn", "address": "8.8.8.8" },
                ],
            }))
            .unwrap();
            let dns = config.validate(&subnets).unwrap();
            let names = Names::build(
                &dns,
                &NetworkView {
                    virtual_subnets: &subnets,
                    host_groups: &[],
                    local_addresses: &[],
                    own_hostname: None,
                    members: &[],
                },
            );
            Snapshot {
                names: Some(Arc::new(names)),
                ..Snapshot::default()
            }
        };
        let mut status = ManagedNetworkStatus::stopped("mesh-cn", "");
        fill_running(&mut status, &base, &build(true), Duration::ZERO, &[]);
        assert_eq!(status.names.len(), 1);
        assert_eq!(status.names[0].name, "web.cn");
        assert_eq!(status.names[0].source, NameSource::Panel);
        assert_eq!(status.refused_names.len(), 1);
        assert_eq!(status.refused_names[0].name, "far.cn");
        let json = serde_json::to_value(&status).unwrap();
        assert_eq!(json["names"][0]["source"], "panel");
        assert_eq!(json["refusedNames"][0]["reason"], "not_intranet");

        let mut off = ManagedNetworkStatus::stopped("mesh-cn", "");
        fill_running(&mut off, &base, &build(false), Duration::ZERO, &[]);
        assert!(off.names.is_empty() && off.refused_names.is_empty());
        let json = serde_json::to_value(&off).unwrap();
        assert!(json.get("names").is_none() && json.get("refusedNames").is_none());
    }

    #[test]
    fn address_alerts_follow_fresh_explicit_negatives_without_restarting_the_network() {
        use std::time::UNIX_EPOCH;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let with_evidence = |valid_until| {
            serde_json::from_value::<MeshConfig>(json!({
                "config_version": 1,
                "network": {"name": "office", "secret": "s3cret", "kind": "managed"},
                "node": {"address": "10.150.0.5/16", "role": "full"},
                "peers": [{"server": "203.0.113.10", "port": 11010}],
                "address_allocations": {
                    "subnet": "10.150.0.0/16",
                    "valid_until": valid_until,
                    "entries": [{"address": "10.150.0.8", "allocated": false}],
                },
            }))
            .unwrap()
            .validate()
            .unwrap()
        };
        let fresh = with_evidence(now + 120);
        let expired_on_arrival = with_evidence(now - 1);
        let out_of_window = with_evidence(now + 300);
        let absent = settings();
        for (before, after) in [
            (&fresh, &expired_on_arrival),
            (&fresh, &out_of_window),
            (&fresh, &absent),
            (&absent, &fresh),
        ] {
            assert!(labels_only(before, after));
            assert!(same_but_hot(before, after));
        }

        let unallocated = "10.150.0.8".parse().unwrap();
        let snapshot = Snapshot {
            members: vec![
                Member {
                    addresses: vec![unallocated],
                    ..Member::default()
                },
                Member {
                    addresses: vec!["10.150.0.9".parse().unwrap()],
                    ..Member::default()
                },
            ],
            ..Snapshot::default()
        };
        let read = |settings: &MeshSettings| {
            let mut status = ManagedNetworkStatus::stopped("mesh-cn", "");
            fill_running(&mut status, settings, &snapshot, Duration::ZERO, &[]);
            status.alerts
        };
        let alerts = read(&fresh);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].code, AlertCode::AddressUnmanaged);
        assert_eq!(alerts[0].address, Some(unallocated));
        assert!(read(&expired_on_arrival).is_empty());
        assert!(read(&out_of_window).is_empty());
        assert!(read(&absent).is_empty());
    }

    #[test]
    fn a_running_status_names_members_by_address() {
        let base = settings();
        let member = |peer_id, address: &str, via: Vec<u32>, hops| Member {
            peer_id,
            addresses: vec![address.parse().unwrap()],
            subnets: Vec::new(),
            via,
            hops,
            latency_ms: (hops == 1).then_some(7),
            path_state: "auto",
            unreachable: None,
            ..Member::default()
        };
        let snapshot = Snapshot {
            members: vec![
                member(3, "10.150.0.3", Vec::new(), 1),
                Member {
                    path_state: "fallback",
                    unreachable: Some("10.150.0.3".parse().unwrap()),
                    instance: "88398d47-03ef-483b-99c7-ed264b8df880".into(),
                    hostname: Some("gateway\nwest".into()),
                    ..member(9, "10.150.0.9", vec![3], 2)
                },
                Member {
                    addresses: Vec::new(),
                    instance: "00000000-0000-0000-0000-000000000000".into(),
                    hostname: Some("unknown-instance".into()),
                    ..member(12, "10.150.0.12", Vec::new(), 1)
                },
            ],
            not_native: Some(44),
            rejected_advertisements: 2,
            overlaps: vec![IpNet::parse("192.168.1.0/24").unwrap()],
            foreign_overlaps: vec![IpNet::parse("192.168.1.0/24").unwrap()],
            address_conflicts: vec![
                (9, "10.150.0.5".parse().unwrap()),
                (12, "10.150.0.5".parse().unwrap()),
            ],
            paths: vec![
                PathStatus {
                    id: "peer:10.150.0.9".into(),
                    target: PathTarget::Peer("10.150.0.9".parse().unwrap()),
                    via: vec!["10.150.0.3".parse().unwrap()],
                    state: "fallback",
                    reason: Some(Reason::NoEcho),
                    unreachable: Some("10.150.0.3".parse().unwrap()),
                },
                PathStatus {
                    id: "subnet:192.168.20.0/24".into(),
                    target: PathTarget::Subnet(IpNet::parse("192.168.20.0/24").unwrap()),
                    via: vec!["10.150.0.3".parse().unwrap()],
                    state: "active",
                    reason: None,
                    unreachable: None,
                },
            ],
            system_routes_truncated: 3,
            sync_oversize: SyncOversize {
                received: Some((9, 8_400_000)),
                undelivered: Vec::new(),
            },
            ..Snapshot::default()
        };
        let mut status = ManagedNetworkStatus::stopped("mesh-cn", "");
        fill_running(&mut status, &base, &snapshot, Duration::ZERO, &[]);
        assert!(status.running);
        assert_eq!(status.address, Some(base.address));
        assert_eq!(status.peers.len(), 2);
        assert_eq!(
            status.peers[1].via,
            ["10.150.0.3".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(status.peers[0].latency_ms, Some(7));
        assert_eq!(status.peers[1].latency_ms, None);
        assert_eq!(status.failure.as_ref().unwrap().detail, "44");
        assert_eq!(status.rejected_advertisements, 2);
        assert_eq!(status.alerts[0].code, AlertCode::AddressConflict);
        assert_eq!(
            status.alerts[0].peer,
            "88398d47-03ef-483b-99c7-ed264b8df880"
        );
        assert_eq!(
            status.alerts[0].detail,
            r"node_id=9, hostname=gateway\nwest"
        );
        assert_eq!(status.alerts[1].code, AlertCode::AddressConflict);
        assert!(status.alerts[1].peer.is_empty());
        assert_eq!(
            status.alerts[1].detail,
            "node_id=12, hostname=unknown-instance"
        );
        assert_eq!(status.peers[0].path_state, "auto");
        assert_eq!(status.peers[1].path_state, "fallback");
        assert_eq!(
            status.peers[1].unreachable,
            Some("10.150.0.3".parse::<IpAddr>().unwrap())
        );
        assert_eq!(status.paths.len(), 2);
        assert_eq!(status.paths[0].id, "peer:10.150.0.9");
        assert_eq!(
            status.paths[0].target,
            ManagedPathTarget::Peer("10.150.0.9".parse().unwrap())
        );
        assert_eq!(status.paths[0].reason, Some("no_echo"));
        assert_eq!(
            status.paths[1].target,
            ManagedPathTarget::Subnet("192.168.20.0/24".into())
        );
        assert_eq!(status.paths[1].state, "active");
        assert_eq!(status.paths[1].reason, None);
        assert_eq!(status.alerts[2].code, AlertCode::ForeignRouteOverlap);
        assert_eq!(status.alerts[2].detail, "192.168.1.0/24");
        assert_eq!(status.alerts[3].code, AlertCode::SystemRoutesTruncated);
        assert_eq!(status.alerts[3].detail, "3");
        assert_eq!(status.alerts[4].code, AlertCode::SyncOversize);
        assert!(status.alerts[4].detail.contains("8400000"));
        assert!(status.alerts[4].detail.starts_with("received:"));
        assert!(status.alerts[4].detail.contains("neighbour 9"));

        let missing_member = Snapshot {
            address_conflicts: vec![(77, "10.150.0.5".parse().unwrap())],
            ..Snapshot::default()
        };
        fill_running(&mut status, &base, &missing_member, Duration::ZERO, &[]);
        assert_eq!(status.alerts[0].code, AlertCode::AddressConflict);
        assert!(status.alerts[0].peer.is_empty());
        assert_eq!(status.alerts[0].detail, "node_id=77");

        // Each kind keeps its own alert; every neighbour closed is named.
        let mut both = Snapshot {
            sync_oversize: SyncOversize {
                received: Some((9, 8_400_000)),
                undelivered: vec![4, 6],
            },
            ..Snapshot::default()
        };
        both.counters.cut_graphs = 2;
        let mut status = ManagedNetworkStatus::stopped("mesh-cn", "");
        fill_running(&mut status, &base, &both, Duration::ZERO, &[]);
        assert_eq!(status.alerts.len(), 3);
        assert!(status
            .alerts
            .iter()
            .all(|alert| alert.code == AlertCode::SyncOversize));
        assert!(status.alerts[0].detail.starts_with("received:"));
        assert!(status.alerts[1].detail.starts_with("undelivered:"));
        assert!(status.alerts[1].detail.contains("node 4, 6"));
        assert!(status.alerts[2].detail.starts_with("cut:"));

        let mut full = Snapshot::default();
        full.counters.refused_at_capacity = 3;
        let mut status = ManagedNetworkStatus::stopped("mesh-cn", "");
        fill_running(&mut status, &base, &full, Duration::ZERO, &[]);
        assert_eq!(status.alerts.len(), 1);
        assert_eq!(status.alerts[0].code, AlertCode::SyncOversize);
        assert!(status.alerts[0].detail.starts_with("capacity:"));
        assert!(status.alerts[0].detail.contains("3 refused"));
    }

    #[test]
    fn no_peer_reached_comes_before_a_refused_member() {
        let base = settings();
        let snapshot = Snapshot {
            not_native: Some(44),
            ..Snapshot::default()
        };
        let failure = |up, snapshot: &Snapshot| {
            let mut status = ManagedNetworkStatus::stopped("mesh-cn", "");
            fill_running(&mut status, &base, snapshot, up, &[]);
            status.failure.map(|failure| failure.code)
        };
        // Just started: not yet unreachable.
        assert_eq!(
            failure(Duration::from_secs(1), &snapshot),
            Some(FailureCode::PeerNotNative)
        );
        assert_eq!(
            failure(UNREACHABLE_AFTER, &snapshot),
            Some(FailureCode::UnreachablePeers)
        );
        let connected = Snapshot {
            neighbours: vec![3],
            ..snapshot
        };
        assert_eq!(
            failure(UNREACHABLE_AFTER, &connected),
            Some(FailureCode::PeerNotNative)
        );
        let quiet = Snapshot {
            neighbours: vec![3],
            ..Snapshot::default()
        };
        assert_eq!(failure(UNREACHABLE_AFTER, &quiet), None);
    }

    #[test]
    fn a_refused_handshake_comes_before_no_peer_reached() {
        use outbound_mesh::link::Refusal;
        use outbound_mesh::node::RefusalInfo;
        let base = settings();
        let refusal = |kind, remote: Option<&str>| {
            Some(RefusalInfo {
                kind,
                remote: remote.map(|text| text.parse().unwrap()),
            })
        };
        let failure = |up, snapshot: &Snapshot| {
            let mut status = ManagedNetworkStatus::stopped("mesh-cn", "");
            fill_running(&mut status, &base, snapshot, up, &[]);
            status.failure
        };
        let refused = Snapshot {
            refusal: refusal(Refusal::SecurityMismatch, Some("192.0.2.5:40000")),
            not_native: Some(44),
            ..Snapshot::default()
        };
        // At once, not only after `unreachable_peers` would apply, and
        // ahead of both it and `peer_not_native`.
        for up in [Duration::from_secs(1), UNREACHABLE_AFTER] {
            let failure = failure(up, &refused).expect("a failure");
            assert_eq!(failure.code, FailureCode::SecurityMismatch);
            assert_eq!(failure.detail, "192.0.2.5:40000");
        }
        for (kind, code) in [
            (Refusal::SecretMismatch, FailureCode::SecretMismatch),
            (Refusal::HandshakeRefused, FailureCode::HandshakeRefused),
        ] {
            let snapshot = Snapshot {
                refusal: refusal(kind, None),
                ..Snapshot::default()
            };
            let failure = failure(Duration::ZERO, &snapshot).expect("a failure");
            assert_eq!(failure.code, code);
            assert_eq!(failure.detail, "");
        }
        // A network with a neighbour works: the refusal is only a warning.
        let connected = Snapshot {
            neighbours: vec![3],
            ..refused.clone()
        };
        assert_eq!(
            failure(UNREACHABLE_AFTER, &connected).map(|failure| failure.code),
            Some(FailureCode::PeerNotNative)
        );
        // Unencrypted traffic with a neighbour is not a failure: the
        // network works, so it is an alert.
        let unencrypted = Snapshot {
            neighbours: vec![3],
            refusal: refusal(Refusal::UnencryptedRefused, Some("192.0.2.6:1")),
            ..Snapshot::default()
        };
        let mut status = ManagedNetworkStatus::stopped("mesh-cn", "");
        fill_running(&mut status, &base, &unencrypted, UNREACHABLE_AFTER, &[]);
        assert_eq!(status.failure, None);
        let alerts: Vec<_> = status
            .alerts
            .iter()
            .filter(|alert| alert.code == AlertCode::UnencryptedRefused)
            .collect();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].detail, "192.0.2.6:1");
        assert_eq!(alerts[0].address, None);
        assert_eq!(alerts[0].peer, "");
        // The other failures are untouched by it.
        let both = Snapshot {
            not_native: Some(44),
            ..unencrypted.clone()
        };
        assert_eq!(
            failure(UNREACHABLE_AFTER, &both).map(|failure| failure.code),
            Some(FailureCode::PeerNotNative)
        );
        // Without a neighbour it is the failure, as the other refusals are,
        // and not an alert.
        let alone = Snapshot {
            neighbours: Vec::new(),
            ..unencrypted.clone()
        };
        let mut status = ManagedNetworkStatus::stopped("mesh-cn", "");
        fill_running(&mut status, &base, &alone, Duration::ZERO, &[]);
        let failure = status.failure.expect("a failure");
        assert_eq!(failure.code, FailureCode::UnencryptedRefused);
        assert_eq!(failure.detail, "192.0.2.6:1");
        assert!(status
            .alerts
            .iter()
            .all(|alert| alert.code != AlertCode::UnencryptedRefused));
        // No record (expired): neither.
        let expired = Snapshot {
            refusal: None,
            ..unencrypted
        };
        let mut status = ManagedNetworkStatus::stopped("mesh-cn", "");
        fill_running(&mut status, &base, &expired, UNREACHABLE_AFTER, &[]);
        assert_eq!(status.failure, None);
        assert!(status.alerts.is_empty());
    }

    #[test]
    fn networks_may_not_share_a_virtual_subnet_or_address() {
        let base = settings();
        let net = |text: &str| IpNet::parse(text).unwrap();
        assert_eq!(clash(&base, &[net("10.151.0.1/16")]), None);
        assert_eq!(
            clash(&base, &[net("10.150.9.1/24")]),
            Some((FailureCode::RouteOverlap, "10.150.0.0/16".to_owned()))
        );
        assert_eq!(
            clash(&base, &[net("10.150.0.5/24")]),
            Some((FailureCode::AddressInUse, "10.150.0.5".to_owned()))
        );
    }

    fn waiting(tag: &str, name: &str) -> ManagedNetwork {
        let mut settings = settings();
        settings.network_name = name.into();
        ManagedNetwork {
            tag: tag.into(),
            settings,
        }
    }

    #[tokio::test]
    async fn the_status_keeps_the_old_networks_while_they_are_replaced() {
        let dir = temp_dir("previous");
        let mesh = open(&dir).expect("open");
        let before = mesh
            .apply(vec![waiting("mesh-cn", "office")], None)
            .await
            .unwrap();
        let taken = mesh.inner.take_for_replace();
        assert_eq!(mesh.status(), before);
        mesh.inner.finish(Vec::new());
        assert!(mesh.status().networks.is_empty());
        mesh.inner.finish(taken);
        assert_eq!(mesh.status(), before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_replacement_keeps_its_turn_after_the_caller_gives_up() {
        let dir = temp_dir("turn");
        let mesh = open(&dir).expect("open");
        let held = mesh.inner.applying.lock().await;
        // The caller gives up: its replacement still waits for its turn.
        let gave_up = tokio::time::timeout(
            Duration::from_millis(50),
            mesh.apply(vec![waiting("mesh-cn", "office")], None),
        )
        .await;
        assert!(gave_up.is_err());
        assert!(mesh.status().networks.is_empty());
        drop(held);
        // The next one runs after it, never beside it.
        let after = mesh
            .apply(vec![waiting("mesh-hk", "lab")], None)
            .await
            .unwrap();
        assert_eq!(after.networks.len(), 1);
        assert_eq!(after.networks[0].tag, "mesh-hk");
        assert_eq!(mesh.status(), after);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
