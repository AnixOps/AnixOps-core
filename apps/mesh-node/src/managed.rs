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
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mesh_bridge::apply::ALERT_APPLY_FAILED;
use mesh_bridge::{ApplyError as BridgeApplyError, Bridge, HostDir, SystemHost};
use outbound_mesh::address_allocations::FEATURE as ADDRESS_ALLOCATIONS_FEATURE;
use outbound_mesh::bridge::ExternalBridge;
use outbound_mesh::config::{encode_key, CustomPath, HostGroupUpdate};
use outbound_mesh::dns::DnsSettings;
use outbound_mesh::driver::{Listeners, Snapshot};
use outbound_mesh::secure::noise::KeyPair;
use outbound_mesh::status::{
    Alert, AlertCode, ApplyError, BoxFuture, FailureCode, ManagedBackbone, ManagedNetwork,
    ManagedStatus, MeshControl, NetworkStaticKey, OverrideError, SubnetRoute, MAX_ROUTE_OVERRIDES,
};
use outbound_mesh::{IpNet, MeshSettings};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

use self::bridging::ApplyGuard;
use self::bridging::Bridging;
use self::host::group_alert;
use self::host::host_side;
use self::host::update_groups;
use self::host::HostAlerts;
use self::host::HostHold;
use self::report::network_status;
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

mod bridging;
mod host;
mod report;

#[cfg(test)]
mod tests;
