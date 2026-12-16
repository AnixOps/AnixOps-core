mod hot_updates;
mod subnets;

#[cfg(target_os = "linux")]
use super::bridging::RouterRefusal;
#[cfg(target_os = "linux")]
use super::host::route_side;
use super::host::{undoing_side, withdrawn_alert, withheld_why, UNDOING};
use super::report::{bridge_status, fill_running};
use super::subnets::clash;
use super::*;
#[cfg(target_os = "linux")]
use mesh_bridge::lock::LOCK_RETRY;
use mesh_bridge::Host as BridgeHost;
#[cfg(target_os = "linux")]
use mesh_bridge::HostLock;
use outbound_mesh::config::{HostGroup, PathTarget};
use outbound_mesh::driver::Member;
use outbound_mesh::node::SyncOversize;
use outbound_mesh::paths::{DestinationState, PathStatus};
use outbound_mesh::status::{
    HostGroupState, ManagedNetworkStatus, ManagedPathTarget, NetworkFailure,
};
use outbound_mesh::waypoint::Reason;
use outbound_mesh::{IpNet, MeshConfig};
use serde_json::json;
use std::net::IpAddr;
use std::time::SystemTime;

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
    ManagedMesh::open_with(dir, move |_| Bridging::start(enabled, host, host_dir)).expect("open")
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
        if stdin.is_some_and(|script| script.contains("delete table inet anixops_bridge_6130")) {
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
    let (instance, mut overrides) = hot_updates::running_instance("mesh-cn", settings());
    lock(&mesh.inner.networks).push(instance);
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
        waypoint: WaypointSender::new(Default::default()),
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
        waypoint: WaypointSender::new(Default::default()),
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
    let config: outbound_mesh::backbone::BackboneConfig = serde_json::from_value(config).unwrap();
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
    assert!(!mesh.features().contains(&BIDIRECTIONAL_FEATURE));
    let plain = || ManagedNetwork {
        tag: "mesh-cn".into(),
        settings: settings(),
    };
    let routed = || {
        let mut settings = settings();
        settings.paths = vec![CustomPath {
            bidirectional: false,
            target: PathTarget::Peer("10.150.0.7".parse().unwrap()),
            via: vec!["10.150.0.3".parse().unwrap()],
        }];
        ManagedNetwork {
            tag: "mesh-cn".into(),
            settings,
        }
    };
    let before = mesh.apply(vec![plain()], None).await.unwrap();
    let mut changed = routed();
    changed.settings.paths[0].bidirectional = true;
    let mut waypoint = plain();
    waypoint.settings.bidirectional_waypoint.enabled = true;
    for network in [changed, waypoint] {
        let error = mesh.apply(vec![network], None).await.unwrap_err();
        assert!(matches!(error, ApplyError::Invalid(code) if code == BIDIRECTIONAL_UNSUPPORTED));
    }
    let error = mesh.apply(vec![routed()], None).await.unwrap_err();
    assert!(matches!(error, ApplyError::Invalid(code) if code.starts_with(PATHS_DISABLED)));
    assert_eq!(mesh.status(), before);
    assert!(lock(&mesh.inner.networks)
        .iter()
        .all(|instance| instance.settings.paths.is_empty()));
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

    let dir = temp_dir("paths-on");
    let mesh = open(&dir).expect("open").with_paths(true);
    assert!(mesh.features().contains(&PATHS_FEATURE));
    assert!(mesh.features().contains(&BIDIRECTIONAL_FEATURE));
    let status = mesh.apply(vec![routed()], None).await.unwrap();
    assert_eq!(status.networks.len(), 1);
    let original = routed().settings.paths;
    assert_eq!(lock(&mesh.inner.networks)[0].settings.paths, original);
    let mut network = routed();
    network.settings.paths[0].bidirectional = true;
    let status = mesh.apply(vec![network], None).await.unwrap();
    assert_eq!(status.networks.len(), 1);
    assert!(lock(&mesh.inner.networks)[0].settings.paths[0].bidirectional);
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
        assert!(!list.contains(&BIDIRECTIONAL_FEATURE), "{list:?}");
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
                message.starts_with(&format!("{HOST_GROUPS_DISABLED}: networks[1].host_groups")),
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
    assert!(lock(&mesh.inner.networks)
        .iter()
        .all(|instance| instance.settings.host_groups.len() == 1));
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
        bidirectional: false,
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
                authenticated_static_key: Some(outbound_mesh::driver::MemberStaticKey([4; 32])),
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
        // 10.150.0.x 是本测试的虚拟网段夹具（与上面的成员地址一致，不是真实地址），
        // 路径状态须与成员地址对应，所以沿用而不改用文档保留网段。
        paths: vec![
            PathStatus {
                bidirectional: true,
                id: "peer:10.150.0.9".into(),
                target: PathTarget::Peer("10.150.0.9".parse().unwrap()),
                via: vec!["10.150.0.3".parse().unwrap()],
                state: "fallback",
                reason: Some(Reason::NoEcho),
                unreachable: Some("10.150.0.3".parse().unwrap()),
                destinations: Some(vec![DestinationState {
                    gateway: Some("10.150.0.9".parse().unwrap()),
                    state: "fallback",
                    reason: Some(Reason::BidirectionalCapacity),
                    unreachable: Some("10.150.0.3".parse().unwrap()),
                    count: 2,
                }]),
            },
            PathStatus {
                bidirectional: false,
                id: "subnet:192.168.20.0/24".into(),
                target: PathTarget::Subnet(IpNet::parse("192.168.20.0/24").unwrap()),
                via: vec!["10.150.0.3".parse().unwrap()],
                state: "active",
                reason: None,
                unreachable: None,
                destinations: None,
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
    let report = serde_json::to_string(&status).unwrap();
    assert!(!report.contains("authenticatedStaticKey"));
    assert!(!report.contains(&encode_key(&[4; 32])));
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
    assert!(status.paths[0].bidirectional);
    assert!(!status.paths[1].bidirectional);
    assert_eq!(status.paths[0].id, "peer:10.150.0.9");
    assert_eq!(
        status.paths[0].target,
        ManagedPathTarget::Peer("10.150.0.9".parse().unwrap())
    );
    assert_eq!(status.paths[0].reason, Some("no_echo"));
    let destinations = status.paths[0].destination_states.as_ref().unwrap();
    assert_eq!(destinations.len(), 1);
    assert_eq!(destinations[0].state, "fallback");
    assert_eq!(destinations[0].reason, Some("bidirectional_capacity"));
    assert_eq!(destinations[0].count, 2);
    assert!(status.paths[1].destination_states.is_none());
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
