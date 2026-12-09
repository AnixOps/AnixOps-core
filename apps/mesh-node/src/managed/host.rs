//! The host changes of one running network (bridges, subnet routes, host groups), their alerts and their undoing.

#[cfg(target_os = "linux")]
use super::bridging::RouterRefusal;
use super::*;

/// The host changes of one running network, and their undoing once begun.
pub(super) struct HostHold {
    /// The network's name, for the log and [`UNDOING`].
    pub(super) network: String,
    pub(super) guard: Mutex<HostGuard>,
    pub(super) undoing: Mutex<Option<JoinHandle<()>>>,
}

impl HostHold {
    pub(super) fn new(network: &str, guard: HostGuard) -> Self {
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
    pub(super) fn begin_shutdown(&self) {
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
    pub(super) async fn shutdown(&self) {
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
pub(super) static UNDOING: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// The guard of a network's host changes, held while it runs.
type HostGuard = Option<Box<dyn serve::HostForwarder>>;

/// What the host side withdrew at start, kept to make its alert again
/// whenever the host groups change.
#[derive(Debug, Default)]
pub(super) struct HostAlerts {
    /// Advertised subnets the machine does not carry.
    pub(super) plain: Vec<IpNet>,
    /// Group ranges the host side lists with them (Linux and macOS;
    /// Windows leaves its ranges to [`group_alert`]).
    pub(super) groups: Vec<IpNet>,
    pub(super) forwarding: (&'static str, Option<String>),
    pub(super) lock_held: bool,
}

impl HostAlerts {
    /// `withdrawn`: all it withdrew; `groups`: those of them that are group
    /// ranges.
    pub(super) fn new(withdrawn: &[IpNet], groups: &[IpNet], report: &serve::HostReport) -> Self {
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
    pub(super) fn alert(&self, withheld: &[IpNet]) -> Option<Alert> {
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
pub(super) fn group_alert(withheld: &[IpNet], listed: &[IpNet]) -> Option<Alert> {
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
pub(super) fn withheld_why(windows: bool) -> &'static str {
    if windows {
        serve::WINDOWS_GROUPS_WITHHELD
    } else {
        "forwarding was set up without them when the network started; this node carries them only after the network restarts and the host setup succeeds"
    }
}

/// Hands the instance's host groups to the running driver with the ranges
/// this machine does not carry now, and updates the alert. `force`: also
/// when the withheld ranges did not change (the groups did).
pub(super) fn update_groups(running: &mut Running, settings: &MeshSettings, force: bool) {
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
pub(super) async fn host_side(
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
pub(super) fn route_side(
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
pub(super) struct RouterTicket(pub(super) Arc<Bridging>);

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
pub(super) struct RouterGuard {
    pub(super) router: mesh_bridge::Router,
    pub(super) dir: Arc<HostDir>,
    /// Declared last: dropped after the router, so the lock outlives its
    /// table, however the guard ends.
    pub(super) _ticket: RouterTicket,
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
pub(super) fn undoing_side(settings: &MeshSettings) -> Option<(HostAlerts, MeshSettings)> {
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
pub(super) fn withdrawn_alert(withdrawn: &[IpNet], report: &serve::HostReport) -> Option<Alert> {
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
pub(super) fn withheld_groups(settings: &MeshSettings, host_carried: &[IpNet]) -> Vec<IpNet> {
    settings
        .gateway_groups()
        .into_iter()
        .map(|(group, _)| group.cidr)
        .filter(|cidr| !host_carried.contains(cidr))
        .collect()
}
