//! The host side of external bridges and subnet routers: the host lock, forwarding switch and active mark, and the bridge and router state built on them.

use super::*;
use mesh_bridge::Forwarding;
use mesh_bridge::Host as BridgeHost;
use mesh_bridge::HostLock;

/// The host side of external bridges and, on Linux, of the subnet routers:
/// both go through the one host, forwarding switch, lock and mark.
pub(super) struct Bridging {
    pub(super) host: Arc<dyn BridgeHost>,
    pub(super) forwarding: Arc<Forwarding>,
    /// The operator left bridges on and nftables took the probe: this
    /// process may bridge ([`Bridging::available`]). Only then is the
    /// capability listed. It does not mean the host lock is held: that is
    /// taken only while a network carries an `external_bridge`
    /// ([`Bridging::take_bridge_lock`]).
    pub(super) bridges: bool,
    /// The host lock, shared by the bridges and the routers of this
    /// process. Held only while one of them needs it.
    pub(super) held: Mutex<Held>,
    /// The last attempt to take the lock for a bridge failed (another
    /// process holds it, or the host directory is not fit); why. Only the
    /// networks that carry an `external_bridge` show it.
    pub(super) lock_denied: Mutex<Option<String>>,
    /// The host directory is not fit to hold the lock, found at the start-up
    /// cleanup of a left mark (spec §15.12 item 9). A node-wide alert. A lock
    /// another live process holds is not this: the mark is then that
    /// process's, and nothing is alerted.
    pub(super) lock_held: bool,
    /// Why, when `lock_held`: the alert detail.
    pub(super) lock_detail: Option<String>,
    /// The start-up cleanup under the mark failed; the error. Bridge rules
    /// may be left, so the mark stays (`external_bridge_cleanup_failed`).
    /// Linux: a subnet router's cleanup that then succeeds, as the lock
    /// holder, resets it ([`Bridging::take_routing_lock`]).
    pub(super) cleanup_failed: Mutex<Option<String>>,
    /// That reset happened: the host is clean now, but the bridges stay off
    /// until the process restarts, which a refusal says.
    pub(super) cleaned_later: std::sync::atomic::AtomicBool,
    /// The host directory with the lock and the active mark
    /// ([`mesh_bridge::lock::active_mark_path`]; another directory in
    /// tests); `None`: the mark is never written.
    pub(super) dir: Option<Arc<HostDir>>,
    #[cfg(target_os = "linux")]
    pub(super) routing: Routing,
}

/// The host lock of this process, and who relies on it.
#[derive(Default)]
pub(super) struct Held {
    pub(super) lock: Option<HostLock>,
    /// A network of this process has, or is about to install, a bridge.
    pub(super) bridges: bool,
    /// How many subnet routers rely on it: one per running router
    /// ([`RouterTicket`]), reserved by [`Bridging::routers`]. The lock goes
    /// when the last router and the last bridge are gone.
    pub(super) routers: usize,
}

/// Lets go of what an apply took for its bridges when the apply is dropped
/// before it finished (the management API's request timeout): the lock a
/// blocking task takes after that goes back by the task itself
/// ([`Bridging::take_bridge_lock_waiting_unless`]).
pub(super) struct ApplyGuard {
    pub(super) bridging: Arc<Bridging>,
    pub(super) cancelled: Arc<AtomicBool>,
    pub(super) committed: bool,
}

impl ApplyGuard {
    pub(super) fn new(bridging: &Arc<Bridging>) -> Self {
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
pub(super) struct Routing {
    pub(super) state: Mutex<RoutingState>,
}

#[cfg(target_os = "linux")]
#[derive(Default)]
pub(super) struct RoutingState {
    /// The one attempt this process makes while the lock is held. The lock
    /// itself is in [`Bridging::held`]; when the last router and bridge let
    /// it go, a successful outcome is forgotten so that the next router
    /// takes the lock (and cleans up) afresh. A refusal stays for the life
    /// of the process.
    pub(super) outcome: Option<Result<(), RouterRefusal>>,
}

/// Why this process has no subnet router.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
pub(super) enum RouterRefusal {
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
    pub(super) fn off() -> Self {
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
    pub(super) fn start(enabled: bool, host: Arc<dyn BridgeHost>, dir: Arc<HostDir>) -> Self {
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
    pub(super) fn available(&self) -> bool {
        self.bridges
    }

    /// This process holds the host lock, for bridges or for a router.
    pub(super) fn holds_lock(&self) -> bool {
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
    pub(super) fn take_bridge_lock(&self) -> Result<(), String> {
        self.take_bridge_lock_within(1)
    }

    /// [`Bridging::take_bridge_lock`] that waits for a holder about to let
    /// go (another process in its start-up cleanup, a subnet router that
    /// is starting): up to [`BRIDGE_LOCK_ATTEMPTS`] tries,
    /// [`mesh_bridge::lock::LOCK_RETRY`] apart, only while the lock is busy,
    /// about one second at most. Sleeps: call it off the async threads.
    pub(super) fn take_bridge_lock_waiting(&self) -> Result<(), String> {
        self.take_bridge_lock_within(BRIDGE_LOCK_ATTEMPTS)
    }

    /// [`Bridging::take_bridge_lock_waiting`] for an apply that may be
    /// cancelled meanwhile (the management API's request timeout drops it):
    /// when `cancelled` is set by the time the lock is taken, the task lets
    /// it go again itself, since the apply that would have settled it is
    /// gone ([`ApplyGuard`]).
    pub(super) fn take_bridge_lock_waiting_unless(
        &self,
        cancelled: &AtomicBool,
    ) -> Result<(), String> {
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
    pub(super) fn release_bridge_lock(&self) {
        self.settle(|held| held.bridges = false);
    }

    /// A subnet router that reserved the lock ([`Bridging::routers`]) is
    /// gone, its table removed: the last user lets the lock go.
    #[cfg(target_os = "linux")]
    pub(super) fn router_gone(&self) {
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
    pub(super) fn denied(&self) -> Option<String> {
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
    pub(super) fn routers(&self) -> Result<(), RouterRefusal> {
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
    pub(super) fn mark_active(&self, subnets: &[IpNet]) -> io::Result<()> {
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
    pub(super) fn cleanup(&self) -> io::Result<()> {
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
