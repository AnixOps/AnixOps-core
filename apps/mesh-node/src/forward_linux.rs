//! Host side of a Linux full node (requirement R10;
//! `docs/architecture/mesh-module.md`, Linux host changes).
//!
//! The node routes its network's virtual subnet to the advertised subnets
//! this machine carries through a `mesh_bridge::router` table, under the
//! host-wide lock it shares with the external bridge, waiting for it as the
//! bridge does. Holding the lock, it first cleans up what a crash left: with
//! the active mark present, [`mesh_bridge::mark::cleanup`] (tables, the
//! tracked connections the mark lists, and IPv4 forwarding when the mark
//! says it was off); without it, every bridge and router table. Then it
//! records whether IPv4 forwarding is off in the mark, before anything
//! switches it on, and installs its own table.
//!
//! At exit it removes the router table and runs the mark cleanup again.
//! Tracked connections the router could not delete go into the mark first,
//! so that neither this cleanup nor the next start loses them. A node that
//! cannot take the lock changes nothing and advertises nothing
//! ([`LOCK_HELD_ALERT`]).

use std::io;
use std::sync::Arc;

use mesh_bridge::apply::IPV4_FORWARD;
use mesh_bridge::lock::active_mark_path;
use mesh_bridge::router::LOCK_HELD_ALERT;
use mesh_bridge::{
    BridgeAlert, FlowLists, Forwarding, Host, HostDir, HostLock, Router, SystemHost,
};
use outbound_mesh::IpNet;

/// The router of one running node and the lock it holds.
pub struct LinuxRouter {
    router: Option<Router>,
    host: Arc<dyn Host>,
    dir: Arc<HostDir>,
    _lock: HostLock,
}

/// Why no router runs.
#[derive(Debug)]
pub enum Refused {
    /// Another process holds the host-wide lock, or the host directory is
    /// not fit (spec §15.12 item 9); the reason, which is the alert detail.
    LockHeld(String),
    /// Something else failed; nothing is left installed.
    Failed(io::Error),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LockHeld(detail) => write!(
                f,
                "cannot take the host lock ({detail}), so no subnet is routed or advertised"
            ),
            Self::Failed(error) => write!(f, "{error}"),
        }
    }
}

impl LinuxRouter {
    /// Takes the lock, removes what earlier runs left, and routes
    /// `sources` (the virtual subnets) to `subnets` (those a LAN interface
    /// of this machine is on) through `interface`. `untranslated` are the
    /// ranges among `subnets` that are forwarded without address
    /// translation (host group ranges, spec §15.7 rule 3); the rest are
    /// masqueraded. Returns the router, the subnets to advertise and its
    /// alerts.
    pub fn start(
        interface: &str,
        sources: &[IpNet],
        subnets: &[IpNet],
        untranslated: &[IpNet],
    ) -> Result<(Self, Vec<IpNet>, Vec<BridgeAlert>), Refused> {
        let dir = Arc::new(HostDir::host());
        let lock = match mesh_bridge::lock::acquire_waiting(&dir) {
            Ok(lock) => lock,
            Err(error) if mesh_bridge::hostdir::cannot_take(&error) => {
                return Err(Refused::LockHeld(error.to_string()))
            }
            Err(error) => return Err(Refused::Failed(error)),
        };
        Self::start_with(lock, dir, interface, sources, subnets, untranslated)
    }

    /// [`LinuxRouter::start`] for a process that holds the lock in `dir`
    /// already (a second `acquire` in the same process is refused, since
    /// `flock` locks belong to the open file).
    pub fn start_with(
        lock: HostLock,
        dir: Arc<HostDir>,
        interface: &str,
        sources: &[IpNet],
        subnets: &[IpNet],
        untranslated: &[IpNet],
    ) -> Result<(Self, Vec<IpNet>, Vec<BridgeAlert>), Refused> {
        let host: Arc<dyn Host> = Arc::new(SystemHost);
        let failed = |context: &str, error: io::Error| {
            Refused::Failed(io::Error::new(error.kind(), format!("{context}: {error}")))
        };
        // As the lock holder, this node removes what a crashed run may have
        // left, and puts forwarding back when the mark recorded it.
        let (count, _) =
            clean_host(host.as_ref(), &dir).map_err(|error| failed("start-up cleanup", error))?;
        if count > 0 {
            eprintln!("mesh: removed {count} bridge or router table(s)");
        }
        mesh_bridge::probe(host.as_ref()).map_err(|error| failed("nftables probe", error))?;
        mark_merge(host.as_ref(), &dir, subnets)
            .map_err(|error| failed(&active_mark_path().display().to_string(), error))?;
        // From here the mark is on the host, so `this` cleans up on every
        // way out, including a router that cannot be built.
        let mut this = Self {
            router: None,
            host: host.clone(),
            dir: dir.clone(),
            _lock: lock,
        };
        // Forwarding clears the record in the mark once it gave it back.
        let forwarding = Forwarding::with_mark(host.clone(), Some(dir));
        let mut router = Router::new(host, forwarding, interface).map_err(|error| {
            Refused::Failed(io::Error::new(
                io::ErrorKind::InvalidInput,
                error.to_string(),
            ))
        })?;
        match router.apply(sources, subnets, untranslated) {
            Ok(routed) => {
                let alerts = router.alerts();
                this.router = Some(router);
                Ok((this, routed, alerts))
            }
            Err(error) => {
                // Dropping the router removes whatever it installed, then
                // dropping `this` removes the tables and the mark.
                drop(router);
                drop(this);
                Err(failed("routing rules", error))
            }
        }
    }

    /// Removes the router table, gives forwarding back, and cleans up with
    /// the mark: every table of ours, the tracked connections still to be
    /// deleted, forwarding when the mark recorded it off, then the mark.
    /// Returns problems as warnings; after one, the mark stays and the next
    /// start finishes the job.
    pub fn shutdown(&mut self) -> Vec<String> {
        let mut warnings = Vec::new();
        if let Some(mut router) = self.router.take() {
            if let Err(error) = router.remove() {
                warnings.push(format!("routing rules: {error}"));
                // The router keeps these in memory only, and the cleanup
                // below deletes the mark, so they go into the mark first.
                if let Err(error) = keep_pending(&self.dir, &router.pending()) {
                    warnings.push(format!("pending connections: {error}"));
                }
            }
            // The router, and with it its forwarding guard, goes before the
            // cleanup. The guard writes 0 when it switched forwarding on and
            // then clears the record in the mark; when that write failed the
            // record stays and the cleanup tries again.
        }
        if let Err(error) = mesh_bridge::mark::cleanup(self.host.as_ref(), &self.dir) {
            warnings.push(format!("cleanup: {error}"));
        }
        warnings
    }
}

impl Drop for LinuxRouter {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

/// Cleans up what an earlier run may have left, as the lock holder.
///
/// When the mark is there, [`mesh_bridge::mark::cleanup`]: it also deletes
/// the tracked connections and restores IPv4 forwarding that the mark
/// records, and a host without `nft` is an error since tables may still be
/// in the kernel. Without the mark nothing of ours was marked active, so
/// every bridge and router table is removed as before
/// ([`mesh_bridge::cleanup_all`]), and a host without `nft` is clean.
/// Returns how many tables went and whether the mark was there.
pub(crate) fn clean_host(host: &dyn Host, dir: &HostDir) -> io::Result<(usize, bool)> {
    let recovered = usize::from(mesh_bridge::legacy_apply::recover(host, dir)?);
    if dir.has_mark() {
        mesh_bridge::mark::cleanup(host, dir).map(|count| (count + recovered, true))
    } else {
        mesh_bridge::cleanup_all(host).map(|count| (count + recovered, false))
    }
}

/// Makes the active mark say that our tables may be on the host, and
/// records in it that IPv4 forwarding was off when something is about to
/// switch it on ([`records_forwarding`] for `subnets`, the IPv4 ones a router
/// or bridge will carry). This runs before anything switches forwarding on,
/// so that a crash leaves the original value on record: without it a later
/// start would take the 1 the crash left for the original and keep
/// forwarding on forever.
///
/// The mark is merged, not replaced, because several networks of one process
/// share it: what it holds stays (the connections still to be deleted), a
/// missing mark counts as an empty one, and the flag is never cleared here,
/// since the value read now may be the 1 an earlier network set. An
/// unreadable mark is an error: writing over it would lose what it records.
pub(crate) fn mark_merge(host: &dyn Host, dir: &HostDir, subnets: &[IpNet]) -> io::Result<()> {
    let forwarding = host
        .read_sysctl(IPV4_FORWARD)
        .map_err(|error| io::Error::new(error.kind(), format!("{IPV4_FORWARD}: {error}")))?;
    let off = records_forwarding(subnets, &forwarding);
    // Read, change and write under the process-wide update lock, so that a
    // network stopping at the same time cannot lose this change or the other
    // way round. A mark that is there and needs no change is not written.
    mesh_bridge::mark::update(dir, |content| {
        content.ipv4_forward_was_off |= off;
    })
}

/// Whether the mark records that IPv4 forwarding was off: only when it is
/// off (`forwarding`, the sysctl's text) and the router will switch it on,
/// which it does exactly when it routes an IPv4 subnet (`Router::apply`
/// routes every IPv4 subnet it is given). A node that routes IPv6 only never
/// touches IPv4 forwarding, so its cleanup must not write 0 over a value an
/// operator set while it ran (#491 recheck, M-N1).
pub(crate) fn records_forwarding(subnets: &[IpNet], forwarding: &str) -> bool {
    forwarding.trim() == "0" && subnets.iter().any(IpNet::is_ipv4)
}

/// Adds `pending` to the mark's tracked connections still to be deleted,
/// without duplicates; the rest of the mark stays. A missing mark counts as
/// an empty one. An unreadable mark is left alone, since writing over it
/// would lose what it records.
pub(crate) fn keep_pending(dir: &HostDir, pending: &[FlowLists]) -> io::Result<()> {
    if pending.is_empty() {
        return Ok(());
    }
    mesh_bridge::mark::update(dir, |content| {
        for lists in pending {
            if !content.pending.contains(lists) {
                content.pending.push(lists.clone());
            }
        }
    })
}

/// The alert of a node that cannot take the lock; `detail` says why: who
/// holds it, or what is wrong with the host directory.
pub fn lock_held_alert(detail: &str) -> BridgeAlert {
    BridgeAlert {
        code: LOCK_HELD_ALERT,
        detail: detail.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(text: &str) -> IpNet {
        IpNet::parse(text).unwrap()
    }

    /// A host whose IPv4 forwarding reads `forwarding`; nothing else is
    /// called by the mark.
    struct SysctlHost {
        forwarding: &'static str,
    }

    impl Host for SysctlHost {
        fn nft(&self, _args: &[&str], _stdin: Option<&str>) -> io::Result<String> {
            Ok(String::new())
        }
        fn read_sysctl(&self, _path: &str) -> io::Result<String> {
            Ok(self.forwarding.to_owned())
        }
        fn write_sysctl(&self, _path: &str, _value: &str) -> io::Result<()> {
            Ok(())
        }
        fn conntrack_flows(&self) -> io::Result<Vec<mesh_bridge::conntrack::Flow>> {
            Ok(Vec::new())
        }
        fn conntrack_delete(&self, _flows: &[&mesh_bridge::conntrack::Flow]) -> io::Result<()> {
            Ok(())
        }
    }

    /// A host directory in a fresh private temp directory.
    fn mark_path(name: &str) -> HostDir {
        use std::os::unix::fs::DirBuilderExt;
        let path = std::env::temp_dir().join(format!(
            "mesh-node-forward-linux-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        HostDir::at(path)
    }

    fn mark_file(dir: &HostDir) -> std::path::PathBuf {
        dir.mark_path()
    }

    #[test]
    fn the_mark_records_forwarding_off_for_ipv4_only() {
        let off = SysctlHost { forwarding: "0\n" };
        let on = SysctlHost { forwarding: "1\n" };
        let v4 = [net("192.168.1.0/24")];
        let v6 = [net("fd10::/64")];
        // IPv6 only, or forwarding already on: the mark is made, without
        // the flag.
        for (host, subnets) in [(&off, &v6[..]), (&on, &v4[..])] {
            let mark = mark_path("plain");
            mark_merge(host, &mark, subnets).unwrap();
            assert_eq!(
                mesh_bridge::mark::read(&mark).unwrap(),
                mesh_bridge::mark::MarkContent::default()
            );
            std::fs::remove_dir_all(mark.path()).unwrap();
        }
        // IPv4 with forwarding off: the flag.
        let mark = mark_path("flag");
        mark_merge(&off, &mark, &v4).unwrap();
        assert!(mesh_bridge::mark::read(&mark).unwrap().ipv4_forward_was_off);
        std::fs::remove_dir_all(mark.path()).unwrap();
    }

    #[test]
    fn the_mark_merge_keeps_what_the_mark_holds_and_never_clears_the_flag() {
        let off = SysctlHost { forwarding: "0" };
        let on = SysctlHost { forwarding: "1" };
        let v4 = [net("192.168.1.0/24")];
        let mark = mark_path("merge");
        let lists = (vec![net("10.150.0.0/16")], vec![net("192.168.1.0/24")]);
        // A mark with connections still to be deleted, and no flag.
        keep_pending(&mark, std::slice::from_ref(&lists)).unwrap();
        mark_merge(&off, &mark, &v4).unwrap();
        let content = mesh_bridge::mark::read(&mark).unwrap();
        assert!(content.ipv4_forward_was_off);
        assert_eq!(content.pending, vec![lists.clone()]);
        // The next network finds forwarding on, because the first switched
        // it on: the flag stays.
        mark_merge(&on, &mark, &v4).unwrap();
        let content = mesh_bridge::mark::read(&mark).unwrap();
        assert!(content.ipv4_forward_was_off);
        assert_eq!(content.pending, vec![lists]);
        std::fs::remove_dir_all(mark.path()).unwrap();
    }

    #[test]
    fn an_unreadable_mark_is_not_written_over() {
        let off = SysctlHost { forwarding: "0" };
        let mark = mark_path("garbled");
        std::fs::write(mark_file(&mark), "not the mark").unwrap();
        assert!(mark_merge(&off, &mark, &[net("192.168.1.0/24")]).is_err());
        assert_eq!(std::fs::read(mark_file(&mark)).unwrap(), b"not the mark");
        std::fs::remove_dir_all(mark.path()).unwrap();
    }

    #[test]
    fn forwarding_is_recorded_only_when_the_router_switches_it_on() {
        let v4 = [net("192.168.1.0/24")];
        let v6 = [net("fd10::/64")];
        let both = [net("192.168.1.0/24"), net("fd10::/64")];
        assert!(records_forwarding(&v4, "0\n"));
        assert!(records_forwarding(&both, "0"));
        // IPv6 only: IPv4 forwarding is never switched on, so nothing is
        // recorded and the cleanup leaves it alone.
        assert!(!records_forwarding(&v6, "0\n"));
        assert!(!records_forwarding(&[], "0"));
        // Already on: the router does not switch it, nothing to put back.
        assert!(!records_forwarding(&v4, "1\n"));
    }
}
