//! Host side of a Linux full node (requirement R10;
//! `docs/architecture/mesh-module.md`, Linux host changes).
//!
//! The node routes its network's virtual subnet to the advertised subnets
//! this machine carries through a `mesh_bridge::router` table, under the
//! host-wide lock it shares with the external bridge. Holding the lock, it
//! first removes every bridge and router table left on the host (a crash
//! leaves them), then installs its own; at exit it removes them again. A
//! node that cannot take the lock changes nothing and advertises nothing
//! ([`LOCK_HELD_ALERT`]).

use std::io;
use std::path::Path;
use std::sync::Arc;

use mesh_bridge::lock::{ACTIVE_MARK_PATH, LOCK_PATH};
use mesh_bridge::router::LOCK_HELD_ALERT;
use mesh_bridge::{BridgeAlert, Forwarding, Host, HostLock, Router, SystemHost};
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
    /// of this machine is on) through `interface`. Returns the router, the
    /// subnets to advertise and its alerts.
    pub fn start(
        interface: &str,
        sources: &[IpNet],
        subnets: &[IpNet],
    ) -> Result<(Self, Vec<IpNet>, Vec<BridgeAlert>), Refused> {
        let lock = match HostLock::acquire() {
            Ok(lock) => lock,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                return Err(Refused::LockHeld)
            }
            Err(error) => return Err(Refused::Failed(error)),
        };
        Self::start_with(lock, interface, sources, subnets)
    }

    /// [`LinuxRouter::start`] for a process that holds the lock already
    /// (a second `acquire` in the same process is refused, since `flock`
    /// locks belong to the open file).
    pub fn start_with(
        lock: HostLock,
        interface: &str,
        sources: &[IpNet],
        subnets: &[IpNet],
    ) -> Result<(Self, Vec<IpNet>, Vec<BridgeAlert>), Refused> {
        let host: Arc<dyn Host> = Arc::new(SystemHost);
        let failed = |context: &str, error: io::Error| {
            Refused::Failed(io::Error::new(error.kind(), format!("{context}: {error}")))
        };
        // As the lock holder, this node removes every table a crashed run
        // may have left, bridge and router tables alike.
        cleanup(host.as_ref(), Path::new(ACTIVE_MARK_PATH))
            .map_err(|error| failed("start-up cleanup", error))?;
        mesh_bridge::probe(host.as_ref()).map_err(|error| failed("nftables probe", error))?;
        mark_active(Path::new(ACTIVE_MARK_PATH))
            .map_err(|error| failed(ACTIVE_MARK_PATH, error))?;
        let forwarding = Forwarding::new(host.clone());
        let mut router = Router::new(host.clone(), forwarding, interface).map_err(|error| {
            Refused::Failed(io::Error::new(
                io::ErrorKind::InvalidInput,
                error.to_string(),
            ))
        })?;
        let mut this = Self {
            router: None,
            host,
            mark: Path::new(ACTIVE_MARK_PATH),
            _lock: lock,
        };
        match router.apply(sources, subnets) {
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

    /// Removes the router table, gives forwarding back, and removes every
    /// table of ours with the mark. Returns problems as warnings.
    pub fn shutdown(&mut self) -> Vec<String> {
        let mut warnings = Vec::new();
        if let Some(mut router) = self.router.take() {
            if let Err(error) = router.remove() {
                warnings.push(format!("routing rules: {error}"));
            }
        }
        if let Err(error) = cleanup(self.host.as_ref(), self.mark) {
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

/// Removes every bridge and router table, then the mark.
fn cleanup(host: &dyn Host, mark: &Path) -> io::Result<()> {
    let count = mesh_bridge::cleanup_all(host)?;
    if count > 0 {
        eprintln!("mesh: removed {count} bridge or router table(s)");
    }
    match std::fs::remove_file(mark) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Writes the mark that tells node programs our tables may be on the host.
fn mark_active(mark: &Path) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(mark)
        .and_then(|file| file.sync_all())
}

/// The alert of a node that cannot take the lock.
pub fn lock_held_alert() -> BridgeAlert {
    BridgeAlert {
        code: LOCK_HELD_ALERT,
        detail: LOCK_PATH.to_owned(),
    }
}
