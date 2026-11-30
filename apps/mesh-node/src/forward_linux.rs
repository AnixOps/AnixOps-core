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
use std::path::Path;
use std::sync::Arc;

use mesh_bridge::apply::IPV4_FORWARD;
use mesh_bridge::lock::{ACTIVE_MARK_PATH, LOCK_PATH};
use mesh_bridge::mark::MarkContent;
use mesh_bridge::router::LOCK_HELD_ALERT;
use mesh_bridge::{BridgeAlert, FlowLists, Forwarding, Host, HostLock, Router, SystemHost};
use outbound_mesh::IpNet;

/// The router of one running node and the lock it holds.
pub struct LinuxRouter {
    router: Option<Router>,
    host: Arc<dyn Host>,
    mark: &'static Path,
    _lock: HostLock,
}

/// Why no router runs.
#[derive(Debug)]
pub enum Refused {
    /// Another process holds the host-wide lock.
    LockHeld,
    /// Something else failed; nothing is left installed.
    Failed(io::Error),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LockHeld => write!(
                f,
                "another node program holds {LOCK_PATH}, so no subnet is routed or advertised"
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
        let lock = match mesh_bridge::lock::acquire_waiting(LOCK_PATH) {
            Ok(lock) => lock,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                return Err(Refused::LockHeld)
            }
            Err(error) => return Err(Refused::Failed(error)),
        };
        Self::start_with(lock, interface, sources, subnets, untranslated)
    }

    /// [`LinuxRouter::start`] for a process that holds the lock already
    /// (a second `acquire` in the same process is refused, since `flock`
    /// locks belong to the open file).
    pub fn start_with(
        lock: HostLock,
        interface: &str,
        sources: &[IpNet],
        subnets: &[IpNet],
        untranslated: &[IpNet],
    ) -> Result<(Self, Vec<IpNet>, Vec<BridgeAlert>), Refused> {
        let host: Arc<dyn Host> = Arc::new(SystemHost);
        let failed = |context: &str, error: io::Error| {
            Refused::Failed(io::Error::new(error.kind(), format!("{context}: {error}")))
        };
        let mark = Path::new(ACTIVE_MARK_PATH);
        // As the lock holder, this node removes what a crashed run may have
        // left, and puts forwarding back when the mark recorded it.
        let (count, _) =
            clean_host(host.as_ref(), mark).map_err(|error| failed("start-up cleanup", error))?;
        if count > 0 {
            eprintln!("mesh: removed {count} bridge or router table(s)");
        }
        mesh_bridge::probe(host.as_ref()).map_err(|error| failed("nftables probe", error))?;
        mark_active(host.as_ref(), mark, subnets)
            .map_err(|error| failed(ACTIVE_MARK_PATH, error))?;
        // From here the mark is on the host, so `this` cleans up on every
        // way out, including a router that cannot be built.
        let mut this = Self {
            router: None,
            host: host.clone(),
            mark,
            _lock: lock,
        };
        let forwarding = Forwarding::new(host.clone());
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
                if let Err(error) = keep_pending(self.mark, &router.pending()) {
                    warnings.push(format!("pending connections: {error}"));
                }
            }
            // The router, and with it its forwarding guard, goes before the
            // cleanup. The guard writes 0 when it switched forwarding on;
            // the cleanup writes it again when the mark says so, which does
            // no harm.
        }
        if let Err(error) = mesh_bridge::mark::cleanup(self.host.as_ref(), self.mark) {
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
pub(crate) fn clean_host(host: &dyn Host, mark: &Path) -> io::Result<(usize, bool)> {
    if std::fs::symlink_metadata(mark).is_ok() {
        mesh_bridge::mark::cleanup(host, mark).map(|count| (count, true))
    } else {
        mesh_bridge::cleanup_all(host).map(|count| (count, false))
    }
}

/// Writes the mark that tells node programs our tables may be on the host,
/// and records in it that IPv4 forwarding was off when the router is about
/// to switch it on ([`records_forwarding`]). This runs before anything
/// switches forwarding on, so that a crash leaves the original value on
/// record: without it a later start would take the 1 the crash left for the
/// original and keep forwarding on forever.
fn mark_active(host: &dyn Host, mark: &Path, subnets: &[IpNet]) -> io::Result<()> {
    let forwarding = host
        .read_sysctl(IPV4_FORWARD)
        .map_err(|error| io::Error::new(error.kind(), format!("{IPV4_FORWARD}: {error}")))?;
    if records_forwarding(subnets, &forwarding) {
        mesh_bridge::mark::write(
            mark,
            &MarkContent {
                pending: Vec::new(),
                ipv4_forward_was_off: true,
                lost: None,
            },
        )
    } else {
        mesh_bridge::mark::touch(mark)
    }
}

/// Whether the mark records that IPv4 forwarding was off: only when it is
/// off (`forwarding`, the sysctl's text) and the router will switch it on,
/// which it does exactly when it routes an IPv4 subnet (`Router::apply`
/// routes every IPv4 subnet it is given). A node that routes IPv6 only never
/// touches IPv4 forwarding, so its cleanup must not write 0 over a value an
/// operator set while it ran (#491 recheck, M-N1).
fn records_forwarding(subnets: &[IpNet], forwarding: &str) -> bool {
    forwarding.trim() == "0" && subnets.iter().any(IpNet::is_ipv4)
}

/// Adds `pending` to the mark's tracked connections still to be deleted,
/// without duplicates; the rest of the mark stays. A missing mark counts as
/// an empty one. An unreadable mark is left alone, since writing over it
/// would lose what it records.
fn keep_pending(mark: &Path, pending: &[FlowLists]) -> io::Result<()> {
    if pending.is_empty() {
        return Ok(());
    }
    let mut content = match mesh_bridge::mark::read(mark) {
        Ok(content) => content,
        Err(error) if error.kind() == io::ErrorKind::NotFound => MarkContent::default(),
        Err(error) => return Err(error),
    };
    for lists in pending {
        if !content.pending.contains(lists) {
            content.pending.push(lists.clone());
        }
    }
    mesh_bridge::mark::write(mark, &content)
}

/// The alert of a node that cannot take the lock.
pub fn lock_held_alert() -> BridgeAlert {
    BridgeAlert {
        code: LOCK_HELD_ALERT,
        detail: LOCK_PATH.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(text: &str) -> IpNet {
        IpNet::parse(text).unwrap()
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
