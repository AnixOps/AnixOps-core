//! The prefixes ordinary outbounds must not reach: those a still-live tunnel
//! may have installed (they only grow), and those of a staged candidate the
//! host has not confirmed yet (lifted by `mesh_confirm` and `mesh_abort`).

use std::io;
use std::net::IpAddr;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use engine_outbound::{BoxFuture, BoxStream, TargetAddr, TcpOutbound, UdpFlow};
use outbound_mesh::{IpNet, TYPE_NAME};

use super::staged::{Stage, Verdict};
use crate::routing::{mesh_route_info, MeshRoute, RouteInfo};

thread_local! {
    /// Capture tables whose read guard this thread holds inside
    /// `guard_ordinary`, with the view that guard has of each.
    static HELD: std::cell::RefCell<Vec<(usize, CapturedMeshRoutes)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Retained by a native tunnel across successive runtimes. Ordinary runtimes
/// create a fresh capture so a definitively stopped tunnel leaves no policy.
#[derive(Clone, Default)]
pub(crate) struct TunnelRouteCapture(Arc<RwLock<CapturedMeshRoutes>>);

impl TunnelRouteCapture {
    fn read(&self) -> RwLockReadGuard<'_, CapturedMeshRoutes> {
        self.0
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(super) fn write(&self) -> RwLockWriteGuard<'_, CapturedMeshRoutes> {
        self.0
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[cfg(test)]
    pub(crate) fn remember_for_test(&self, routes: &[IpNet]) {
        assert!(self.write().remember(routes));
    }

    /// Whether a new reader gets the table now (no writer holds or awaits it).
    #[cfg(test)]
    pub(super) fn readable_for_test(&self) -> bool {
        self.0.try_read().is_ok()
    }

    /// The identity of this table for the re-entrancy marker.
    fn key(&self) -> usize {
        Arc::as_ptr(&self.0) as usize
    }

    /// The table as the read guard this thread already holds sees it, if any.
    fn held_by_this_thread(&self) -> Option<CapturedMeshRoutes> {
        let key = self.key();
        HELD.with(|held| {
            held.borrow()
                .iter()
                .rev()
                .find(|(held_key, _)| *held_key == key)
                .map(|(_, snapshot)| snapshot.clone())
        })
    }

    fn view<R>(&self, look: impl FnOnce(&CapturedMeshRoutes) -> R) -> R {
        // Inside `guard_ordinary` on this thread the read guard is already
        // held, so a second `read()` could block behind a waiting writer that
        // in turn waits for the outer guard. Use what the outer guard sees.
        match self.held_by_this_thread() {
            Some(snapshot) => look(&snapshot),
            None => look(&self.read()),
        }
    }

    pub(crate) fn protects(&self, address: IpAddr) -> bool {
        self.view(|captured| captured.contains(address))
    }

    /// What the staged mode says about an address the mesh engine routes.
    pub(super) fn verdict(&self, address: IpAddr) -> Verdict {
        self.view(|captured| captured.stage.verdict(address.to_canonical()))
    }

    /// Fence the nonblocking I/O operation itself, running it while the
    /// capture table's read lock is held, so a route published concurrently
    /// waits until the operation returns and is checked by the next one.
    ///
    /// Re-entrance: the operation is a synchronous poll that may check the
    /// fence again (a queued write's own fence, `protects`, the route
    /// closure) on this same thread. Taking a second read lock then could
    /// block behind a writer queued after the outer guard, which waits for
    /// the outer guard, which waits for the nested read: a deadlock. So the
    /// outer call records the table it holds in a thread-local marker, and a
    /// nested check on this thread reuses the outer guard's view instead of
    /// calling `read()` again. Writers stay blocked until the outer guard
    /// drops, so that view is exactly what a second read would return.
    ///
    /// No `.await` is ever inside this scope: `operation` is one synchronous
    /// poll and the guard and marker are dropped when it returns (also on
    /// unwind). Another task on this thread can only run after this poll
    /// returned to the executor, by which time the marker is gone; so a
    /// std lock guard never lives across a suspension point, and the marker
    /// can never be seen by an unrelated task. The caller must never wait
    /// for progress inside `operation`.
    pub(crate) fn guard_ordinary(&self, address: IpAddr, operation: &mut dyn FnMut()) -> bool {
        if let Some(snapshot) = self.held_by_this_thread() {
            if snapshot.contains(address) {
                return false;
            }
            operation();
            return true;
        }
        let captured = self.read();
        if captured.contains(address) {
            return false;
        }
        struct Marker;
        impl Drop for Marker {
            fn drop(&mut self) {
                HELD.with(|held| {
                    held.borrow_mut().pop();
                });
            }
        }
        HELD.with(|held| held.borrow_mut().push((self.key(), captured.clone())));
        let _marker = Marker;
        operation();
        true
    }

    /// The refusal for a flow to a captured address, or to an address or
    /// intranet name of an unconfirmed candidate.
    pub(crate) fn withdrawn_flow(
        &self,
        target: &TargetAddr,
    ) -> Option<(RouteInfo, Arc<dyn TcpOutbound>)> {
        let reason = self.view(|captured| match target {
            TargetAddr::Ip(address) => {
                let address = address.ip().to_canonical();
                if captured.stage.holds(address) {
                    Some(CANDIDATE)
                } else {
                    captured.contains(address).then_some(WITHDRAWN)
                }
            }
            TargetAddr::Domain(name, _) => captured.stage.holds_domain(name).then_some(CANDIDATE),
        })?;
        Some((
            mesh_route_info(reason.tag.to_owned()),
            Arc::new(reason) as Arc<dyn TcpOutbound>,
        ))
    }
}

const MAX_CAPTURED_MESH_ROUTES: usize = 4096;

/// Adds the ranges of `routes` that `list` does not cover yet; `false`,
/// leaving `list` as it was, when it would grow past the limit.
pub(super) fn absorb(list: &mut Vec<IpNet>, routes: &[IpNet]) -> bool {
    let mut next = list.clone();
    for range in routes {
        if next.iter().any(|existing| existing.covers(range)) {
            continue;
        }
        next.retain(|existing| !range.covers(existing));
        next.push(*range);
    }
    if next.len() > MAX_CAPTURED_MESH_ROUTES {
        return false;
    }
    *list = next;
    true
}

#[derive(Default, Clone)]
pub(super) struct CapturedMeshRoutes {
    routes: Arc<Vec<IpNet>>,
    stage: Arc<Stage>,
}

impl CapturedMeshRoutes {
    pub(super) fn remember(&mut self, routes: &[IpNet]) -> bool {
        routes.is_empty() || absorb(Arc::make_mut(&mut self.routes), routes)
    }

    /// [`Self::remember`] for the routes of a publication: in staged mode
    /// the host installs only the confirmed ones.
    pub(super) fn capture_published(&mut self, routes: &[IpNet]) -> bool {
        let admitted = self.stage.admitted(routes);
        self.remember(&admitted)
    }

    pub(super) fn stage_mut(&mut self) -> &mut Stage {
        Arc::make_mut(&mut self.stage)
    }

    fn contains(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        self.routes.iter().any(|net| net.contains(address)) || self.stage.holds(address)
    }
}

/// Why a flow is refused instead of leaving by an ordinary outbound.
#[derive(Clone, Copy)]
pub(super) struct Refusal {
    tag: &'static str,
    detail: &'static str,
}

pub(super) const WITHDRAWN: Refusal = Refusal {
    tag: "mesh-withdrawn",
    detail: "captured mesh route was withdrawn",
};

pub(super) const CANDIDATE: Refusal = Refusal {
    tag: "mesh-candidate",
    detail: "mesh route awaits confirmation",
};

pub(super) fn blocked(reason: Refusal) -> MeshRoute {
    MeshRoute::Managed(reason.tag.to_owned(), Arc::new(reason))
}

impl Refusal {
    fn error(self) -> io::Error {
        io::Error::new(io::ErrorKind::NotConnected, self.detail)
    }
}

impl TcpOutbound for Refusal {
    fn protocol(&self) -> &'static str {
        TYPE_NAME
    }

    fn connect<'a>(&'a self, _target: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxStream>> {
        Box::pin(async { Err(self.error()) })
    }

    fn open_udp<'a>(&'a self, _target: &'a TargetAddr) -> BoxFuture<'a, io::Result<UdpFlow>> {
        Box::pin(async { Err(self.error()) })
    }
}
