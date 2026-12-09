//! The embedded engine's side of the mesh engine (`mesh-status.md`,
//! 隧道生命周期): each runtime builds its `"type": "mesh"` outbounds bound to
//! the process's [`EngineSlot`], commits the networks of its profile once
//! its tunnel runs, and holds the mesh engine until it stops. A new profile
//! takes the engine over within the grace period, so networks whose
//! settings did not change keep their sessions; `mesh_engine_stop` lets go
//! at once when the user closes the VPN.
//!
//! Delay tests and checkups build their outbounds from the default registry,
//! whose mesh factory is detached: their mesh outbounds answer
//! `unsupported` and never start or replace a network.
//!
//! The `mesh_*` commands of `mesh-status.md` reach the engine through any
//! runtime's control channel ([`outbound_mesh::outbound::control`]).
//! `mesh_save_network` and `mesh_join` start the engine when none runs; the
//! runtime that answered them then holds it until it stops, so that a
//! network saved while only the proxy runs keeps running.

use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

use engine_outbound::registry::OutboundRegistry;
use engine_outbound::{BoxFuture, BoxStream, TargetAddr, TcpOutbound, UdpFlow};
use outbound_mesh::dns::message::Transport;
use outbound_mesh::outbound::control;
use outbound_mesh::outbound::engine::{EngineHold, EngineSlot, MeshEngine, GRACE};
use outbound_mesh::outbound::MeshFactory;
use outbound_mesh::{IpNet, MeshSettings, TYPE_NAME};
use serde_json::{json, Value};

use crate::config::OutboundConfig;
use crate::connections::MeshDns;
use crate::routing::{mesh_route_info, MeshRoute, RouteInfo, RoutedOutbound};
use crate::{RuntimeError, RuntimeErrorCode};

/// The mesh engine of this process.
static SLOT: EngineSlot = EngineSlot::new(GRACE);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// One runtime's link to the mesh engine.
#[derive(Default)]
pub(crate) struct MeshBinding {
    /// The settings of every mesh outbound the runtime's profile built.
    built: Arc<Mutex<Vec<MeshSettings>>>,
    /// Held from the tunnel's start to its stop.
    hold: Mutex<Option<EngineHold>>,
    /// Set once the runtime stopped: no command makes it hold the engine
    /// again, so that a host that stopped the tunnel but keeps the runtime
    /// cannot keep the mesh running with the VPN closed.
    stopped: AtomicBool,
    /// The runtime's tunnel answers the intranet names ([`Self::dns`]).
    answers_dns: AtomicBool,
    /// Prefixes a still-live tunnel may have installed from a status reply.
    captured: TunnelRouteCapture,
}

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

    fn write(&self) -> RwLockWriteGuard<'_, CapturedMeshRoutes> {
        self.0
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[cfg(test)]
    pub(crate) fn remember_for_test(&self, routes: &[IpNet]) {
        assert!(self.write().remember(routes));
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

    pub(crate) fn protects(&self, address: IpAddr) -> bool {
        // Inside `guard_ordinary` on this thread the read guard is already
        // held, so a second `read()` could block behind a waiting writer that
        // in turn waits for the outer guard. Use what the outer guard sees.
        match self.held_by_this_thread() {
            Some(snapshot) => snapshot.contains(address),
            None => self.read().contains(address),
        }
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

    pub(crate) fn withdrawn_flow(
        &self,
        target: &TargetAddr,
    ) -> Option<(RouteInfo, Arc<dyn TcpOutbound>)> {
        let TargetAddr::Ip(address) = target else {
            return None;
        };
        self.protects(address.ip()).then(|| {
            (
                mesh_route_info("mesh-withdrawn".to_owned()),
                Arc::new(WithdrawnMeshRoute) as Arc<dyn TcpOutbound>,
            )
        })
    }
}

const MAX_CAPTURED_MESH_ROUTES: usize = 4096;

#[derive(Default, Clone)]
struct CapturedMeshRoutes(Arc<Vec<IpNet>>);

impl CapturedMeshRoutes {
    fn remember(&mut self, routes: &[IpNet]) -> bool {
        if routes.is_empty() {
            return true;
        }
        let mut next = self.0.as_ref().clone();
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
        self.0 = Arc::new(next);
        true
    }

    fn contains(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        self.0.iter().any(|net| net.contains(address))
    }
}

struct WithdrawnMeshRoute;

impl TcpOutbound for WithdrawnMeshRoute {
    fn protocol(&self) -> &'static str {
        TYPE_NAME
    }

    fn connect<'a>(&'a self, _target: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxStream>> {
        Box::pin(async { Err(withdrawn_mesh_route()) })
    }

    fn open_udp<'a>(&'a self, _target: &'a TargetAddr) -> BoxFuture<'a, io::Result<UdpFlow>> {
        Box::pin(async { Err(withdrawn_mesh_route()) })
    }
}

fn withdrawn_mesh_route() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "captured mesh route was withdrawn",
    )
}

/// The registry of an engine a runtime looked up for a command.
struct Engine(Arc<MeshEngine>);

impl std::ops::Deref for Engine {
    type Target = outbound_mesh::outbound::registry::Registry;

    fn deref(&self) -> &Self::Target {
        self.0.registry()
    }
}

impl MeshBinding {
    pub(crate) fn with_capture(captured: TunnelRouteCapture) -> Self {
        Self {
            captured,
            ..Self::default()
        }
    }

    pub(crate) fn capture(&self) -> TunnelRouteCapture {
        self.captured.clone()
    }

    /// `registry` with its mesh factory bound to the engine, when it has
    /// one: a registry without mesh support stays without it.
    pub(crate) fn bind(&self, registry: &OutboundRegistry) -> OutboundRegistry {
        let mut bound = registry.clone();
        if bound.contains(TYPE_NAME) {
            bound.register(Arc::new(MeshFactory::bound(&SLOT, self.built.clone())));
        }
        bound
    }

    /// Commits the profile's networks, after the tunnel started: the
    /// profile is adopted only then. A profile without mesh outbounds
    /// stops the networks of the previous one (unless saved with
    /// `mesh_save_network`) without holding the engine.
    ///
    /// Only the runtime of the profile the user runs may call it: a
    /// runtime started for anything else in the same process (a
    /// diagnostic, say) would stop every network that profile did not
    /// list, and saved networks that carry another device ID than its
    /// own (saved networks without an ID keep running). Today only the
    /// iOS bridge creates runtimes, one per profile.
    pub(crate) fn commit(&self) -> Result<(), RuntimeError> {
        // The tunnel runs (again): a runtime started after a stop may hold
        // the engine once more.
        self.stopped.store(false, Ordering::SeqCst);
        let networks = lock(&self.built).clone();
        // A profile without mesh outbounds, `allow_mesh: false` among them,
        // commits the empty list: unsaved networks of an earlier profile
        // stop.
        if networks.is_empty() {
            if let Some(engine) = SLOT.current() {
                engine
                    .registry()
                    .commit(Vec::new())
                    .map_err(profile_conflict)?;
            }
            return Ok(());
        }
        let mut hold_guard = lock(&self.hold);
        if hold_guard.is_none() {
            // Without a thread for the engine the mesh outbounds report
            // that it is not running; the tunnel runs regardless.
            *hold_guard = SLOT.acquire().ok();
        }
        if let Some(hold) = &*hold_guard {
            let engine = hold.engine();
            if let Err(error) = engine.registry().commit(networks) {
                hold_guard.take();
                return Err(profile_conflict(error));
            }
            // The tunnel started: this machine's networks are read again.
            if !start_readers(engine) {
                engine.reread_local_networks();
            }
        }
        Ok(())
    }

    /// Lets go of the engine when the tunnel stops: it stops after the
    /// grace period unless another profile takes it over.
    pub(crate) fn release(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        lock(&self.hold).take();
    }

    /// Sends the flows to every address a joined mesh network routes
    /// (its `tunnel.routes`) to that network's node of `outbounds`, ahead
    /// of the rules and of every mode. Managed networks resolve directly
    /// from the registry. Other networks require a node in the profile.
    pub(crate) fn route(
        &self,
        routed: &RoutedOutbound,
        outbounds: &BTreeMap<String, OutboundConfig>,
    ) {
        let tags = mesh_tags(outbounds);
        let captured = self.captured.clone();
        routed.set_resolved_mesh_routes(Arc::new(move |address: IpAddr| {
            let route = SLOT
                .current()
                .and_then(|engine| engine.registry().route_for(address));
            match route {
                Some((network, Some(node))) => Some(MeshRoute::Managed(network, Arc::new(node))),
                _ if captured.protects(address) => Some(MeshRoute::Managed(
                    "mesh-withdrawn".to_owned(),
                    Arc::new(WithdrawnMeshRoute),
                )),
                Some((network, None)) => tags.get(&network).cloned().map(MeshRoute::Profile),
                None => None,
            }
        }));
    }

    /// The tunnel's answers to queries for the intranet names of every
    /// running network of the engine (`tunnel.dns`, spec §15.9.2 item 8),
    /// when `allowed` (the config's `allow_mesh`): every domain the
    /// snapshot lists in `tunnel.dns.matchDomains` is answered there, whether
    /// or not the profile has a node for its network, so that no such query
    /// leaves the device. Connections to the addresses still go by
    /// `tunnel.routes` and the rules. A runtime whose tunnel takes no such
    /// answers (a WireGuard tunnel) reports `tunnel.dns` as `null`.
    pub(crate) fn dns(&self, allowed: bool) -> Option<MeshDns> {
        if !allowed {
            return None;
        }
        self.answers_dns.store(true, Ordering::SeqCst);
        Some(Arc::new(|message: &[u8]| {
            SLOT.current()?
                .registry()
                .answer_dns(message, Transport::Udp)
        }))
    }

    /// Reads this machine's interface networks again for the mesh
    /// networks (spec §15.4), on the mesh engine's thread: an advertised
    /// subnet that overlaps one is not routed into the mesh. The engine
    /// also reads them every 30 seconds (every 5 until a read succeeds);
    /// the client's network change asks for a read at once.
    fn refresh_local_networks(&self) {
        if let Some(engine) = SLOT.current() {
            engine.reread_local_networks();
        }
    }

    /// Answers a `mesh_*` request; `None` for any other request.
    ///
    /// `{"cmd": "mesh_engine_stop"}`: the user closed the VPN; lets go of
    /// the engine and stops it at once unless another runtime holds it
    /// (`stopped` says whether it stopped).
    pub(crate) fn control(
        &self,
        request: &[u8],
        managed_routing: bool,
    ) -> Option<Result<Vec<u8>, RuntimeError>> {
        // The client reports a network change: the interface networks are
        // read again, and the request goes on to the engine's own handler.
        // Cheap test before parsing: both commands end in `_network`; a
        // name written with JSON escapes is not recognised, and the
        // periodic read catches up with the change.
        if crate::control::names(request, b"_network")
            && matches!(
                crate::control::command_name(request).as_deref(),
                Some("set_network" | "reset_network")
            )
        {
            self.refresh_local_networks();
            return None;
        }
        // Cheap test before parsing: every mesh command names itself.
        if !crate::control::names(request, b"mesh_") {
            return None;
        }
        let name = crate::control::command_name(request)?;
        if name == "mesh_engine_stop" {
            if let Some(hold) = lock(&self.hold).take() {
                hold.close();
            }
            let stopped = SLOT.current().is_none();
            return Some(encode(&json!({"ok": true, "stopped": stopped})));
        }
        if !managed_routing
            && matches!(
                name.as_str(),
                "mesh_managed_generation" | "mesh_apply_managed_generation"
            )
        {
            return Some(encode(&json!({
                "ok": false,
                "error": {"code": "unsupported", "detail": "managed generation requires a running routed mesh tunnel"}
            })));
        }
        let request = control::parse(request)?;
        // The engine is looked up once the arguments are checked: a
        // malformed `mesh_save_network` starts nothing.
        // Capture must precede registry locks, including when ordinary
        // outbounds consult the mesh while polling their underlying I/O.
        let mut captured = matches!(
            name.as_str(),
            "mesh_status" | "mesh_apply_managed_generation"
        )
        .then(|| self.captured.write());
        let answer = control::answer_with_managed_routes(
            request,
            |starts| {
                if !starts {
                    return SLOT.current().map(Engine);
                }
                // The engine this runtime held stopped meanwhile (the user
                // closed the VPN through another runtime): start a new one,
                // once.
                let engine = match self.engine() {
                    Some(engine) if engine.is_stopped() => {
                        lock(&self.hold).take();
                        self.engine()
                    }
                    engine => engine,
                };
                engine.map(Engine)
            },
            |routes| {
                if !routes.is_empty() && !managed_routing {
                    return Err(control::ManagedRouteCaptureError::UnroutedTunnel);
                }
                captured
                    .as_mut()
                    .expect("route commands hold the capture writer")
                    .remember(routes)
                    .then_some(())
                    .ok_or(control::ManagedRouteCaptureError::HistoryFull)
            },
        );
        Some(encode(&self.without_unanswered_dns(answer)))
    }

    /// `answer` with `tunnel.dns` set to `null` when the runtime's tunnel
    /// does not answer the intranet names: a client must not send their
    /// queries to a tunnel that would pass them on.
    fn without_unanswered_dns(&self, mut answer: Value) -> Value {
        if !self.answers_dns.load(Ordering::SeqCst) {
            if let Some(tunnel) = answer.get_mut("tunnel").and_then(Value::as_object_mut) {
                tunnel.insert("dns".to_owned(), Value::Null);
            }
        }
        answer
    }

    /// The running engine, started and held by this runtime when none runs
    /// or this runtime does not hold it yet; `None` when it cannot start or
    /// the runtime stopped.
    fn engine(&self) -> Option<Arc<MeshEngine>> {
        if self.stopped.load(Ordering::SeqCst) {
            return None;
        }
        let mut hold = lock(&self.hold);
        if hold.is_none() {
            *hold = SLOT.acquire().ok();
        }
        let engine = hold.as_ref().map(|hold| hold.engine().clone())?;
        // A network saved while only the proxy runs needs them too.
        start_readers(&engine);
        Some(engine)
    }
}

/// Starts the two reads of this machine, once each: its interfaces'
/// networks and the routes of its other interfaces (spec §15.4). Whether
/// this call started them.
fn start_readers(engine: &Arc<MeshEngine>) -> bool {
    let started = engine.read_local_networks(Arc::new(local_networks));
    // Only Windows reads other interfaces' routes (the other platforms'
    // node programs read them with their own tools).
    #[cfg(windows)]
    engine.read_host_sources(Arc::new(crate::mesh_host::read_host_sources));
    started
}

fn profile_conflict(error: outbound_mesh::outbound::registry::RegistryError) -> RuntimeError {
    RuntimeError::new(RuntimeErrorCode::InvalidArgument, error.answer().1)
}

/// The node id of each mesh network in `outbounds`, by `network.name`;
/// the first id wins when two nodes name one network.
fn mesh_tags(outbounds: &BTreeMap<String, OutboundConfig>) -> BTreeMap<String, String> {
    let mut tags = BTreeMap::new();
    for (id, outbound) in outbounds {
        if outbound.kind != TYPE_NAME || outbound.via.is_some() {
            continue;
        }
        let name = outbound
            .settings
            .get("network")
            .and_then(|network| network.get("name"))
            .and_then(Value::as_str);
        if let Some(name) = name {
            tags.entry(name.to_string()).or_insert_with(|| id.clone());
        }
    }
    tags
}

/// The networks of this machine's interfaces but loopback and the tunnel's
/// own, with their prefix lengths; `None` when they cannot be read, so that
/// no advertised subnet is routed into the mesh until a read succeeds (spec
/// §15.4). The tunnel's interface is the one that carries any of `own`, the
/// mesh networks' virtual addresses: until the client has given it those
/// addresses, its other address ranges count as this machine's (an
/// advertised subnet overlapping them stays local; `mesh-status.md`). A
/// network wider than /8 or /7 (such as a missing or empty mask) is left
/// out.
#[cfg(any(
    target_os = "ios",
    target_os = "macos",
    target_os = "linux",
    target_os = "android"
))]
fn local_networks(own: &[IpAddr]) -> Option<Vec<IpNet>> {
    use std::ffi::CStr;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn prefix_of(mask: &[u8]) -> u8 {
        let ones: u32 = mask.iter().map(|byte| byte.count_ones()).sum();
        u8::try_from(ones).unwrap_or(u8::MAX)
    }

    /// `N` bytes of a socket address from getifaddrs, from byte `offset`
    /// on. Apple systems may hand out a mask shorter than its family's
    /// address: the bytes past its `sa_len` read as zero.
    fn bytes<const N: usize>(address: *const libc::sockaddr, offset: usize) -> [u8; N] {
        let mut out = [0u8; N];
        // SAFETY: a socket address from getifaddrs is valid for its length
        // (`sa_len` on Apple systems, its family's size elsewhere), which
        // the caller picked `offset + N` within.
        unsafe {
            #[cfg(any(target_os = "ios", target_os = "macos"))]
            let length = usize::from((*address).sa_len);
            #[cfg(not(any(target_os = "ios", target_os = "macos")))]
            let length = offset + N;
            if length > offset {
                std::ptr::copy_nonoverlapping(
                    address.cast::<u8>().add(offset),
                    out.as_mut_ptr(),
                    (length - offset).min(N),
                );
            }
        }
        out
    }

    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `head` with a list freed below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return None;
    }
    // Every address of an interface that is up, but loopback, with the
    // interface's name.
    let mut found: Vec<(String, IpAddr, u8)> = Vec::new();
    let mut cursor = head;
    while !cursor.is_null() {
        // SAFETY: `cursor` points into the list getifaddrs returned.
        let entry = unsafe { &*cursor };
        cursor = entry.ifa_next;
        if entry.ifa_addr.is_null() || entry.ifa_netmask.is_null() || entry.ifa_name.is_null() {
            continue;
        }
        if entry.ifa_flags & (libc::IFF_LOOPBACK as libc::c_uint) != 0
            || entry.ifa_flags & (libc::IFF_UP as libc::c_uint) == 0
        {
            continue;
        }
        // SAFETY: a non-null name from getifaddrs is a C string.
        let name = unsafe { CStr::from_ptr(entry.ifa_name) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: a non-null address from getifaddrs.
        let family = libc::c_int::from(unsafe { (*entry.ifa_addr).sa_family });
        // The IPv4 address sits at byte 4 of `sockaddr_in`, the IPv6 one at
        // byte 8 of `sockaddr_in6`.
        let address = match family {
            libc::AF_INET => Some((
                IpAddr::V4(Ipv4Addr::from(bytes::<4>(entry.ifa_addr, 4))),
                prefix_of(&bytes::<4>(entry.ifa_netmask, 4)),
            )),
            libc::AF_INET6 => {
                let mut address = bytes::<16>(entry.ifa_addr, 8);
                // Apple kernels keep the scope of a link-local address in
                // bytes 2 and 3.
                if address[0] == 0xfe && address[1] & 0xc0 == 0x80 {
                    address[2] = 0;
                    address[3] = 0;
                }
                Some((
                    IpAddr::V6(Ipv6Addr::from(address)),
                    prefix_of(&bytes::<16>(entry.ifa_netmask, 8)),
                ))
            }
            _ => None,
        };
        found.extend(address.map(|(address, prefix)| (name, address, prefix)));
    }
    // SAFETY: `head` came from getifaddrs and is freed once.
    unsafe { libc::freeifaddrs(head) };
    Some(interface_networks(found, own))
}

/// The networks of `found` (interface name, address, prefix length) but
/// those of an interface that carries any of `own`, and those wider than
/// /8 (IPv4) or /7 (IPv6). A physical interface that carries one of the
/// mesh addresses (an address conflict) is left out whole, like the
/// tunnel's.
#[cfg(any(
    target_os = "ios",
    target_os = "macos",
    target_os = "linux",
    target_os = "android",
    windows
))]
fn interface_networks(found: Vec<(String, IpAddr, u8)>, own: &[IpAddr]) -> Vec<IpNet> {
    let tunnel: std::collections::BTreeSet<&str> = found
        .iter()
        .filter(|(_, address, _)| own.contains(address))
        .map(|(name, _, _)| name.as_str())
        .collect();
    found
        .iter()
        .filter(|(name, address, prefix)| {
            // Wider than /8 or /7 (a default route split in halves or
            // quarters, an empty mask): not a network of this machine
            // (spec §15.4 leaves out prefixes shorter than /8 and /7).
            let widest = if address.is_ipv4() { 8 } else { 7 };
            *prefix >= widest && !tunnel.contains(name.as_str())
        })
        .filter_map(|(_, address, prefix)| IpNet::new(*address, *prefix))
        .collect()
}

/// Windows: every unicast address of `GetUnicastIpAddressTable` with its
/// on-link prefix length, keyed by interface index (the adapter's name
/// stands for it), then the same rules as the other platforms: loopback
/// addresses and addresses not usable yet (a tentative or invalid one, as
/// on a disconnected adapter) are left out, the tunnel's adapter is the
/// one that carries any of `own`, and wider networks go. `None` when the
/// table cannot be read.
#[cfg(windows)]
fn local_networks(own: &[IpAddr]) -> Option<Vec<IpNet>> {
    use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_TABLE,
    };
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: the function fills `table`, freed below.
    let code = unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut table) };
    if code == ERROR_NOT_FOUND {
        // No unicast address at all: a successful, empty read.
        return Some(Vec::new());
    }
    if code != NO_ERROR || table.is_null() {
        return None;
    }
    // SAFETY: the call returned a valid table of `NumEntries` rows, which
    // stay valid until `FreeMibTable` below.
    let found: Vec<(String, IpAddr, u8)> = unsafe {
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        rows.iter()
            .filter_map(|row| {
                let dad: i32 = row.DadState;
                windows_entry(
                    row.InterfaceIndex,
                    sockaddr_ip(&row.Address)?,
                    row.OnLinkPrefixLength,
                    dad,
                )
            })
            .collect()
    };
    // SAFETY: `table` came from `GetUnicastIpAddressTable`, freed once.
    unsafe { FreeMibTable(table.cast()) };
    Some(interface_networks(found, own))
}

/// The address of a Windows socket address, `None` for a family other than
/// IPv4 and IPv6.
#[cfg(windows)]
<<<<<<< HEAD
pub(crate) fn sockaddr_ip(
=======
fn sockaddr_ip(
>>>>>>> origin/main
    sockaddr: &windows_sys::Win32::Networking::WinSock::SOCKADDR_INET,
) -> Option<IpAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    // SAFETY: the family tells which member of the union is valid.
    unsafe {
        match sockaddr.si_family {
            AF_INET => Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                sockaddr.Ipv4.sin_addr.S_un.S_addr,
            )))),
            AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(sockaddr.Ipv6.sin6_addr.u.Byte))),
            _ => None,
        }
    }
}

/// One row of the unicast address table as an entry for
/// `interface_networks` (the interface index as its name), `None` for a
/// loopback address or one whose duplicate-address state is neither
/// preferred nor deprecated (`NL_DAD_STATE` 4 and 3: the others are
/// tentative, invalid or duplicate, as on an adapter without a link).
#[cfg(windows)]
<<<<<<< HEAD
pub(crate) fn windows_entry(
=======
fn windows_entry(
>>>>>>> origin/main
    interface_index: u32,
    address: IpAddr,
    prefix: u8,
    dad_state: i32,
) -> Option<(String, IpAddr, u8)> {
    const DEPRECATED: i32 = 3;
    const PREFERRED: i32 = 4;
    if address.is_loopback() || !matches!(dad_state, DEPRECATED | PREFERRED) {
        return None;
    }
    Some((interface_index.to_string(), address, prefix))
}

#[cfg(not(any(
    target_os = "ios",
    target_os = "macos",
    target_os = "linux",
    target_os = "android",
    windows
)))]
fn local_networks(_own: &[IpAddr]) -> Option<Vec<IpNet>> {
    None
}

fn encode(answer: &Value) -> Result<Vec<u8>, RuntimeError> {
    serde_json::to_vec(answer).map_err(|_| {
        RuntimeError::new(
            RuntimeErrorCode::InternalError,
            "mesh answer could not be encoded",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connections::OrdinaryRouteGuard;
    use engine_outbound::TcpDialer;
    use std::task::Poll;

    fn outbound_settings(address: &str) -> engine_outbound::registry::Settings {
        json!({
            "config_version": 1,
            "network": {"name": "embedded-office", "secret": "s3cr3t", "kind": "legacy"},
            "node": {"address": address, "role": "access"},
            "peers": [{"server": "127.0.0.1", "port": 1}],
        })
        .as_object()
        .unwrap()
        .clone()
    }

    fn ordinary_guard(capture: &TunnelRouteCapture, ip: IpAddr) -> OrdinaryRouteGuard {
        let capture = capture.clone();
        OrdinaryRouteGuard::with_fence(engine_outbound::write_fence::WriteFence::new(
            move |operation| capture.guard_ordinary(ip, operation),
        ))
    }

    #[test]
    fn nested_fence_checks_inside_a_poll_do_not_deadlock_with_a_pending_writer() {
        use std::sync::mpsc;
        use std::time::Duration;

        let capture = TunnelRouteCapture::default();
        let address: IpAddr = "10.9.0.5".parse().unwrap();
        let (done_tx, done_rx) = mpsc::channel();
        let (writer_tx, writer_rx) = mpsc::channel();
        let worker_capture = capture.clone();
        std::thread::spawn(move || {
            let guard = ordinary_guard(&worker_capture, address);
            let probe = worker_capture.clone();
            let result = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(guard.run(async {
                    // A writer queues behind the outer read guard.
                    let writer = probe.clone();
                    let writer_tx = writer_tx.clone();
                    std::thread::spawn(move || {
                        writer.remember_for_test(&[IpNet::parse("10.9.0.0/24").unwrap()]);
                        let _ = writer_tx.send(());
                    });
                    // Wait (bounded) until the writer is queued: a plain
                    // read can no longer be taken. Where the platform lets
                    // readers pass a queued writer, this just times out.
                    let deadline = std::time::Instant::now() + Duration::from_secs(2);
                    while probe.0.try_read().is_ok() && std::time::Instant::now() < deadline {
                        std::thread::yield_now();
                    }
                    // Nested checks on this thread while the writer waits.
                    let nested_protects = probe.protects(address);
                    let nested_fence = guard.poll(|| Poll::Ready(Ok(()))).is_ready();
                    let nested_again = ordinary_guard(&probe, address)
                        .poll(|| Poll::Ready(Ok(())))
                        .is_ready();
                    Ok((nested_protects, nested_fence, nested_again))
                }));
            let _ = done_tx.send(result.unwrap());
        });
        let (protects, fence, again) = done_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("nested checks inside a poll deadlocked behind a pending writer");
        // The writer waited for the poll and saw nothing of it.
        assert!(!protects);
        assert!(fence && again);
        writer_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the writer never got the table after the poll");
        assert!(capture.protects(address));
    }

    #[tokio::test]
    async fn a_capture_published_before_the_poll_refuses_the_destination() {
        let capture = TunnelRouteCapture::default();
        let address: IpAddr = "10.9.0.5".parse().unwrap();
        let guard = ordinary_guard(&capture, address);
        capture.remember_for_test(&[IpNet::parse("10.9.0.0/24").unwrap()]);
        let polled = std::sync::atomic::AtomicBool::new(false);
        let error = guard
            .run(async {
                polled.store(true, std::sync::atomic::Ordering::Relaxed);
                Ok(())
            })
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert!(!polled.load(std::sync::atomic::Ordering::Relaxed));
    }

    #[test]
    fn the_fence_is_evaluated_again_on_every_poll() {
        use std::future::Future;
        use std::task::{Context, Waker};

        let capture = TunnelRouteCapture::default();
        let address: IpAddr = "10.9.0.5".parse().unwrap();
        let guard = ordinary_guard(&capture, address);
        let polls = std::sync::atomic::AtomicUsize::new(0);
        let nested_ready = std::sync::atomic::AtomicBool::new(false);
        let mut future = Box::pin(guard.run(std::future::poll_fn(|_cx| {
            let first = polls.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0;
            if first {
                // A nested check inside the poll still goes through the fence.
                nested_ready.store(
                    guard.poll(|| Poll::Ready(Ok(()))).is_ready(),
                    std::sync::atomic::Ordering::Relaxed,
                );
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            }
        })));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(future.as_mut().poll(&mut cx).is_pending());
        assert!(nested_ready.load(std::sync::atomic::Ordering::Relaxed));
        // Published between two polls: the next poll must be refused and the
        // inner future must not run again.
        capture.remember_for_test(&[IpNet::parse("10.9.0.0/24").unwrap()]);
        let Poll::Ready(Err(error)) = future.as_mut().poll(&mut cx) else {
            panic!("the second poll must be refused");
        };
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(polls.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[test]
    fn a_mesh_command_longer_than_the_limit_goes_on_to_the_other_handlers() {
        // Refused for its length there; the engine is never looked up.
        let head = r#"{"cmd":"mesh_status","pad":""#;
        let length = crate::control::MAX_RELOAD_REQUEST_LEN + 1;
        let request = format!("{head}{}\"}}", "x".repeat(length - head.len() - 2));
        assert_eq!(request.len(), length);
        assert!(MeshBinding::default()
            .control(request.as_bytes(), false)
            .is_none());
    }

    #[test]
    fn only_a_runtime_whose_tunnel_answers_the_names_reports_them() {
        let status = || {
            json!({
                "statusVersion": 1,
                "tunnel": {
                    "routes": [],
                    "routesVersion": 2,
                    "dns": {"servers": ["198.18.0.2", "fd00::53"], "matchDomains": ["mesh.internal"]},
                },
            })
        };
        // Without `allow_mesh` no answers, and none reported.
        let binding = MeshBinding::default();
        assert!(binding.dns(false).is_none());
        let reported = binding.without_unanswered_dns(status());
        assert_eq!(reported["tunnel"]["dns"], Value::Null);
        assert_eq!(reported["tunnel"]["routesVersion"], 2);
        // A tunnel that takes the answers reports them as they are.
        let binding = MeshBinding::default();
        let dns = binding.dns(true).expect("answers with allow_mesh");
        assert_eq!(binding.without_unanswered_dns(status()), status());
        // Other answers are left alone.
        let other = json!({"ok": true});
        assert_eq!(
            MeshBinding::default().without_unanswered_dns(other.clone()),
            other
        );
        // Without a running engine nothing is answered.
        if SLOT.current().is_none() {
            assert_eq!(
                dns(&[0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1]),
                None
            );
        }
    }

    #[test]
    fn native_runtime_replacement_keeps_a_live_tunnels_withdrawn_routes() {
        use crate::{EmbeddedRuntime, Engine};

        let config =
            br#"{"schema_version":1,"profile_id":"proxy-only","outbound":{"type":"direct"}}"#;
        let early = EmbeddedRuntime::from_json(config).unwrap();
        let next = EmbeddedRuntime::replacing(config, &early).unwrap();
        // The platform is allowed to read a final route publication while the
        // replacement is being built. Both handles use the same capture.
        assert!(early
            .mesh
            .captured
            .write()
            .remember(&[IpNet::parse("127.0.0.1/32").unwrap()]));
        drop(early);

        let fresh = EmbeddedRuntime::from_json(config).unwrap();
        let dispatcher = |runtime: &EmbeddedRuntime| match &runtime.engine {
            Engine::Stack(dispatcher) => dispatcher.clone(),
            #[cfg(feature = "wireguard")]
            Engine::WireGuard(..) => panic!("direct configs use the stack dispatcher"),
        };
        let replacement = dispatcher(&next);
        let fresh = dispatcher(&fresh);
        let destination = TargetAddr::Ip("127.0.0.1:9".parse().unwrap());
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let tcp = replacement.connect_flow(&destination, None).await;
                assert_eq!(tcp.err().unwrap().kind(), io::ErrorKind::NotConnected);
                let udp = replacement.open_udp_flow(&destination, None).await;
                assert_eq!(udp.err().unwrap().kind(), io::ErrorKind::NotConnected);
                assert!(fresh.open_udp_flow(&destination, None).await.is_ok());
            });
    }

    #[tokio::test]
    async fn publishing_a_prefix_fences_pending_ordinary_io_at_its_original_destination() {
        use crate::connections::Dispatcher;
        use engine_outbound::{sniff::HttpRequestHead, DatagramRecv, DatagramSend, RequestRouter};
        use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
        use tokio::sync::mpsc;

        struct OrdinaryOutbound {
            peers: Mutex<Vec<DuplexStream>>,
            sends: mpsc::Sender<Vec<u8>>,
        }

        struct SendDatagram(mpsc::Sender<Vec<u8>>);

        impl DatagramSend for SendDatagram {
            fn send<'a>(&'a mut self, payload: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
                Box::pin(async move {
                    self.0
                        .send(payload.to_vec())
                        .await
                        .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
                })
            }
        }

        struct NoReply;

        impl DatagramRecv for NoReply {
            fn recv(&mut self) -> BoxFuture<'_, io::Result<Vec<u8>>> {
                Box::pin(std::future::pending())
            }
        }

        impl TcpOutbound for OrdinaryOutbound {
            fn protocol(&self) -> &'static str {
                "test-ordinary"
            }

            fn connect<'a>(
                &'a self,
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, io::Result<BoxStream>> {
                Box::pin(async {
                    let (flow, peer) = tokio::io::duplex(1);
                    lock(&self.peers).push(peer);
                    Ok(Box::new(flow) as BoxStream)
                })
            }

            fn open_udp<'a>(
                &'a self,
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, io::Result<UdpFlow>> {
                Box::pin(async {
                    Ok(UdpFlow::new(
                        Box::new(SendDatagram(self.sends.clone())),
                        Box::new(NoReply),
                    ))
                })
            }
        }

        let (sends, mut datagrams) = mpsc::channel(1);
        let outbound = Arc::new(OrdinaryOutbound {
            peers: Mutex::default(),
            sends,
        });
        let capture = TunnelRouteCapture::default();
        let dispatcher =
            Dispatcher::single(outbound.clone()).with_mesh_route_capture(capture.clone());
        let managed = "10.82.0.3:443".parse::<std::net::SocketAddr>().unwrap();
        let target = TargetAddr::Ip(managed);
        let unrelated = TargetAddr::Ip("10.85.0.3:443".parse().unwrap());
        let hosted = dispatcher.with_tunnel_request(
            "test.invalid",
            None,
            crate::routing::FlowSource::default(),
            managed.ip(),
        );
        let mut tcp = dispatcher.connect_flow(&target, None).await.unwrap();
        let mut intercepted = hosted
            .connect(&TargetAddr::Domain("intercepted.invalid".into(), 443))
            .await
            .unwrap();
        let mut other_tcp = dispatcher.connect_flow(&unrelated, None).await.unwrap();
        let mut peers = std::mem::take(&mut *lock(&outbound.peers));
        let mut other_peer = peers.pop().unwrap();
        let mut intercept_peer = peers.pop().unwrap();
        let mut peer = peers.pop().unwrap();

        tcp.write_all(b"a").await.unwrap();
        intercepted.write_all(b"b").await.unwrap();
        let mut udp = dispatcher.open_udp_flow(&target, None).await.unwrap();
        let mut other_udp = dispatcher.open_udp_flow(&unrelated, None).await.unwrap();
        udp.send.send(b"first").await.unwrap();

        let mut tcp_waiting = Box::pin(tcp.write_all(b"X"));
        let mut mitm_waiting = Box::pin(intercepted.write_all(b"Y"));
        let mut udp_waiting = udp.send.send(b"must not escape");
        assert!(futures::poll!(&mut tcp_waiting).is_pending());
        assert!(futures::poll!(&mut mitm_waiting).is_pending());
        assert!(futures::poll!(&mut udp_waiting).is_pending());

        assert!(capture
            .write()
            .remember(&[IpNet::parse("10.82.0.0/24").unwrap()]));
        assert_eq!(peer.read_u8().await.unwrap(), b'a');
        assert_eq!(intercept_peer.read_u8().await.unwrap(), b'b');
        assert_eq!(datagrams.recv().await.unwrap().as_slice(), b"first");
        for error in [
            tcp_waiting.await.unwrap_err(),
            mitm_waiting.await.unwrap_err(),
            udp_waiting.await.unwrap_err(),
        ] {
            assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        }
        let alternate = TargetAddr::Domain("intercepted.invalid".into(), 443);
        let head = HttpRequestHead::default();
        assert_eq!(
            hosted
                .request_route(&alternate, Some(&head))
                .await
                .as_deref(),
            Some("REJECT")
        );
        let requested = hosted.connect_request(&alternate, &head).await;
        assert_eq!(
            requested.err().unwrap().kind(),
            io::ErrorKind::ConnectionAborted
        );
        let hosted_udp = hosted.open_udp(&alternate).await;
        assert_eq!(
            hosted_udp.err().unwrap().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert!(lock(&outbound.peers).is_empty());
        assert!(datagrams.try_recv().is_err());
        drop(tcp);
        drop(intercepted);
        let mut remainder = Vec::new();
        peer.read_to_end(&mut remainder).await.unwrap();
        intercept_peer.read_to_end(&mut remainder).await.unwrap();
        assert!(remainder.is_empty());
        other_tcp.write_all(b"o").await.unwrap();
        assert_eq!(other_peer.read_u8().await.unwrap(), b'o');
        other_udp.send.send(b"unrelated").await.unwrap();
        assert_eq!(datagrams.recv().await.unwrap().as_slice(), b"unrelated");
    }

    #[test]
    fn mesh_nodes_are_found_by_network_name() {
        let outbounds: BTreeMap<String, OutboundConfig> = serde_json::from_value(json!({
            "mesh-b": {"type": "mesh", "network": {"name": "office"}},
            "mesh-a": {"type": "mesh", "network": {"name": "office"}},
            "mesh-c": {"type": "mesh", "network": {"name": "lab"}},
            "chained": {"type": "mesh", "network": {"name": "home"}, "via": "proxy"},
            "proxy": {"type": "socks", "network": {"name": "home"}},
        }))
        .unwrap();
        let tags = mesh_tags(&outbounds);
        assert_eq!(
            tags,
            BTreeMap::from([
                ("lab".to_string(), "mesh-c".to_string()),
                ("office".to_string(), "mesh-a".to_string()),
            ])
        );
    }

    #[cfg(any(
        target_os = "ios",
        target_os = "macos",
        target_os = "linux",
        target_os = "android",
        windows
    ))]
    #[test]
    fn the_tunnels_interface_and_empty_masks_are_left_out() {
        let found = |name: &str, address: &str, prefix: u8| {
            (name.to_owned(), address.parse::<IpAddr>().unwrap(), prefix)
        };
        let networks = super::interface_networks(
            vec![
                found("en0", "192.168.1.20", 24),
                found("en0", "fe80::1", 64),
                // The tunnel: it carries a mesh address, so its other
                // ranges go too.
                found("utun4", "10.157.0.2", 24),
                found("utun4", "fd00:4e43::1", 64),
                found("utun4", "172.19.0.1", 30),
                // An empty mask (an Apple `sa_len` of 0).
                found("en1", "10.0.0.5", 0),
                found("en1", "10.0.0.5", 7),
                found("en1", "fd00::5", 6),
                found("en2", "10.0.0.6", 8),
            ],
            &["10.157.0.2".parse().unwrap()],
        );
        assert_eq!(
            networks,
            [
                IpNet::new("192.168.1.20".parse().unwrap(), 24).unwrap(),
                IpNet::new("fe80::1".parse().unwrap(), 64).unwrap(),
                IpNet::new("10.0.0.6".parse().unwrap(), 8).unwrap(),
            ]
        );
        // Real interfaces can be read here.
        assert!(super::local_networks(&[]).is_some());
    }

    #[cfg(windows)]
    #[test]
    fn windows_rows_keep_usable_non_loopback_addresses() {
        let entry =
            |address: &str, dad: i32| super::windows_entry(12, address.parse().unwrap(), 24, dad);
        assert_eq!(
            entry("192.168.1.20", 4),
            Some(("12".to_owned(), "192.168.1.20".parse().unwrap(), 24))
        );
        assert!(entry("fe80::1", 3).is_some());
        assert!(entry("127.0.0.1", 4).is_none());
        assert!(entry("::1", 4).is_none());
        // Tentative and invalid: an adapter without a link.
        assert!(entry("169.254.3.4", 1).is_none());
        assert!(entry("10.0.0.5", 0).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn windows_socket_addresses_become_ip_addresses() {
        use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET};

        // SAFETY: an all-zero `SOCKADDR_INET` is valid for every member.
        let mut v4: SOCKADDR_INET = unsafe { std::mem::zeroed() };
        // Writing a union field is safe; only reading one needs `unsafe`.
        v4.Ipv4.sin_family = AF_INET;
        v4.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes([192, 168, 1, 20]);
        assert_eq!(
            super::sockaddr_ip(&v4),
            Some("192.168.1.20".parse::<IpAddr>().unwrap())
        );
        // SAFETY: as above.
        let mut v6: SOCKADDR_INET = unsafe { std::mem::zeroed() };
        v6.Ipv6.sin6_family = AF_INET6;
        v6.Ipv6.sin6_addr.u.Byte = [0xfd, 0, 0x4e, 0x43, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(
            super::sockaddr_ip(&v6),
            Some("fd00:4e43::1".parse::<IpAddr>().unwrap())
        );
        // SAFETY: as above.
        let unspec: SOCKADDR_INET = unsafe { std::mem::zeroed() };
        assert_eq!(super::sockaddr_ip(&unspec), None);
    }

    /// One test for the process's engine slot, so that no other test
    /// shares it.
    #[test]
    fn a_profile_commits_its_networks_and_closing_the_vpn_stops_them() {
        // The default registry (delay tests, checkups) builds nothing that
        // reaches a network, and starts nothing.
        let detached = crate::protocols::default_registry();
        let _ = detached
            .build(
                TYPE_NAME,
                &outbound_settings("10.160.0.2/24"),
                Arc::new(TcpDialer),
            )
            .unwrap();
        assert!(SLOT.current().is_none());

        let first = MeshBinding::default();
        let registry = first.bind(&detached);
        registry
            .build(
                TYPE_NAME,
                &outbound_settings("10.160.0.2/24"),
                Arc::new(TcpDialer),
            )
            .unwrap();
        // Built, not adopted.
        assert!(SLOT.current().is_none());
        first.commit().unwrap();
        let engine = SLOT.current().expect("the engine runs");
        // A network change asks the engine for a read of this machine's
        // networks and goes on to the engine's own handler.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while engine.local_reads() == 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let before = engine.local_reads();
        assert!(before > 0, "the tunnel's start reads them");
        assert!(first
            .control(br#"{"cmd":"set_network","type":"wifi"}"#, false)
            .is_none());
        while engine.local_reads() == before && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(
            engine.local_reads() > before,
            "set_network reads them again"
        );
        // The profile's mesh node takes the network's addresses ahead of
        // the rules; other addresses stay with the rules.
        let spec = config_core::routing::RoutingSpec {
            rules: vec![
                "USER-AGENT,example*,REJECT".to_string(),
                "FINAL,DIRECT".to_string(),
            ],
            groups: Vec::new(),
        };
        let direct: Arc<dyn engine_outbound::TcpOutbound> =
            Arc::new(crate::direct::DirectOutbound::new(Arc::new(TcpDialer)));
        let routed = Arc::new(
            RoutedOutbound::new(
                &spec,
                direct.clone(),
                BTreeMap::from([("mesh-office".to_string(), direct)]),
            )
            .unwrap(),
        );
        let outbounds: BTreeMap<String, OutboundConfig> = serde_json::from_value(json!({
            "mesh-office": {"type": "mesh", "network": {"name": "embedded-office"}},
        }))
        .unwrap();
        first.route(&routed, &outbounds);
        let inside = engine_outbound::TargetAddr::Ip("10.160.0.9:22".parse().unwrap());
        let (route, _) = routed.mesh_flow(&inside).expect("routed to the mesh");
        assert_eq!(route.rule, crate::routing::MESH_RULE);
        assert_eq!(route.outbound, "mesh-office");
        let outside = engine_outbound::TargetAddr::Ip("192.0.2.1:22".parse().unwrap());
        assert!(routed.mesh_flow(&outside).is_none());
        let instance = engine.registry().networks()[0]
            .instance
            .clone()
            .expect("the network runs");

        // Managed networks route even with no matching profile outbound.
        let managed = |request: Value, supported| -> Value {
            let result = first
                .control(request.to_string().as_bytes(), supported)
                .unwrap()
                .unwrap();
            serde_json::from_slice(&result).unwrap()
        };
        let read_generation = json!({"cmd":"mesh_managed_generation"});
        assert_eq!(
            managed(read_generation.clone(), false)["error"]["code"],
            "unsupported"
        );
        let generation = managed(read_generation, true);
        let apply = |request_id: &str, networks: Value, retire| {
            managed(
                json!({
                    "cmd": "mesh_apply_managed_generation",
                    "epoch": generation["epoch"],
                    "owner": "device-session",
                    "expected_revision": if retire { 1 } else { 0 },
                    "request_id": request_id,
                    "networks": networks,
                    "retire": retire,
                }),
                true,
            )
        };
        let network = json!({
            "id": "managed-net-1",
            "config": {
                "config_version": 1,
                "network": {
                    "name": "managed-office",
                    "secret": "s3cr3t",
                    "native_keys": [],
                },
                "node": {
                    "address": "10.173.0.2/24",
                    "role": "access",
                    "private_key": outbound_mesh::config::encode_key(&[9; 32]),
                    "instance_id": "device-1",
                },
                "peers": [{"server": "127.0.0.1", "port": 1}],
            },
        });
        assert_eq!(
            apply("add", json!([network]), false),
            json!({"ok": true, "revision": 1})
        );
        let denied_status = managed(json!({"cmd":"mesh_status"}), false);
        assert_eq!(denied_status["error"]["code"], "unsupported");
        assert!(denied_status.get("tunnel").is_none());
        let inside_managed = TargetAddr::Ip("10.173.0.9:443".parse().unwrap());
        let (flow, outbound) = routed.mesh_flow(&inside_managed).unwrap();
        assert_eq!(flow.outbound, "managed-office");
        assert_eq!(outbound.protocol(), TYPE_NAME);
        // Pretend the platform still has the last status reply installed.
        // The registry test verifies that published advertisements, as
        // well as virtual subnets, are included in this capture set.
        let advertised = IpNet::parse("172.16.80.0/24").unwrap();
        assert!(first.captured.write().remember(&[advertised]));
        assert_eq!(
            apply("retire", json!([]), true),
            json!({"ok": true, "revision": 2})
        );
        assert_eq!(
            routed.mesh_flow(&inside_managed).unwrap().0.outbound,
            "mesh-withdrawn"
        );
        let still_captured = TargetAddr::Ip("172.16.80.5:443".parse().unwrap());
        let (blocked, outbound) = routed.mesh_flow(&still_captured).unwrap();
        assert_eq!(blocked.rule, crate::routing::MESH_RULE);
        assert_eq!(blocked.outbound, "mesh-withdrawn");
        assert_eq!(outbound.protocol(), TYPE_NAME);
        assert!(routed.mesh_flow(&outside).is_none());

        use crate::connections::{Dispatcher, FlowOrigin, Mode};

        let dispatcher = Dispatcher::routed(routed.clone()).with_redirects(
            config_core::redirect::RedirectTable::parse(&["IP-CIDR,172.16.80.0/24,127.0.0.1:9"])
                .unwrap(),
        );
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                for mode in [Mode::Rule, Mode::Direct] {
                    dispatcher.set_mode(mode);
                    let tcp = dispatcher.connect_flow(&still_captured, None).await;
                    assert_eq!(tcp.err().unwrap().kind(), io::ErrorKind::NotConnected);
                    let udp = dispatcher.open_udp_flow(&still_captured, None).await;
                    assert_eq!(udp.err().unwrap().kind(), io::ErrorKind::NotConnected);
                }
                dispatcher.set_mode(Mode::Rule);
                assert_eq!(
                    dispatcher
                        .request_route(&still_captured, None, FlowOrigin::default(), None)
                        .await
                        .as_deref(),
                    Some("mesh-withdrawn")
                );
            });

        // The next profile keeps the network as it is, whichever runtime
        // stops first.
        let second = MeshBinding::default();
        second
            .bind(&detached)
            .build(
                TYPE_NAME,
                &outbound_settings("10.160.0.2/24"),
                Arc::new(TcpDialer),
            )
            .unwrap();
        first.release();
        second.commit().unwrap();
        // A stopped runtime does not hold the engine again.
        let refused: Value = serde_json::from_slice(
            &first
                .control(
                    json!({"cmd": "mesh_join", "network": "embedded-office"})
                        .to_string()
                        .as_bytes(),
                    false,
                )
                .expect("a mesh command")
                .unwrap(),
        )
        .unwrap();
        assert_eq!(refused["error"]["code"], "engine_unavailable");
        assert!(lock(&first.hold).is_none());
        assert!(first.control(br#"["mesh_engine_stop"]"#, false).is_none());
        assert!(!instance.is_retired());
        assert!(Arc::ptr_eq(
            &instance,
            engine.registry().networks()[0].instance.as_ref().unwrap()
        ));

        // A request for another command is not the mesh's.
        assert!(second.control(br#"{"cmd":"traffic"}"#, false).is_none());

        // The mesh commands reach the engine through any runtime.
        let ask = |binding: &MeshBinding, request: Value| -> Value {
            let answer = binding
                .control(request.to_string().as_bytes(), false)
                .expect("a mesh command")
                .unwrap();
            serde_json::from_slice(&answer).unwrap()
        };
        let status = ask(&first, json!({"cmd": "mesh_status"}));
        assert_eq!(status["network"]["id"], "embedded-office");
        let left = ask(
            &first,
            json!({"cmd": "mesh_leave", "network": "embedded-office"}),
        );
        assert_eq!(left, json!({"ok": true}));
        assert!(instance.is_retired());
        // A later profile does not join it again.
        second.commit().unwrap();
        let status = ask(&second, json!({"cmd": "mesh_status"}));
        assert_eq!(status["network"]["state"], "not_joined");
        let joined = ask(
            &second,
            json!({"cmd": "mesh_join", "network": "embedded-office"}),
        );
        assert_eq!(joined, json!({"ok": true}));
        let instance = engine.registry().networks()[0]
            .instance
            .clone()
            .expect("the network runs again");
        // The 0.5 commands change the running network without a restart.
        let path = json!([{"to_peer": "10.160.0.7", "via": ["10.160.0.3"]}]);
        let set = ask(
            &second,
            json!({"cmd": "mesh_set_paths", "network": "embedded-office", "paths": path}),
        );
        assert_eq!(set, json!({"ok": true}));
        let set = ask(
            &second,
            json!({"cmd": "mesh_set_policy", "network": "embedded-office", "policy": "latency"}),
        );
        assert_eq!(set, json!({"ok": true}));
        assert!(!instance.is_retired());
        assert_eq!(instance.paths().len(), 1);
        assert_eq!(instance.route_policy(), outbound_mesh::RoutePolicy::Latency);
        let status = ask(&second, json!({"cmd": "mesh_status"}));
        assert_eq!(status["network"]["routingPolicy"], "latency");
        let refused = ask(
            &second,
            json!({"cmd": "mesh_set_paths", "network": "embedded-office", "paths": [{"to_peer": "10.160.0.7", "via": []}]}),
        );
        assert_eq!(refused["error"]["code"], "invalid_argument");
        assert_eq!(instance.paths().len(), 1);
        let unknown = ask(
            &second,
            json!({"cmd": "mesh_set_policy", "network": "x", "policy": "hops"}),
        );
        assert_eq!(unknown["error"]["code"], "not_found");
        // Others of the table stay unsupported.
        let unsupported = ask(&second, json!({"cmd": "mesh_set_relay", "network": "x"}));
        assert_eq!(unsupported["error"]["code"], "unsupported");

        // A profile whose networks name different device IDs is refused
        // when built; building does not look at the running networks.
        let mut other = outbound_settings("10.161.0.2/24");
        other.insert(
            "network".into(),
            json!({"name": "lab", "secret": "s3cr3t", "kind": "legacy"}),
        );
        other.insert(
            "node".into(),
            json!({"address": "10.161.0.2/24", "role": "access", "instance_id": "device-2"}),
        );
        let third = MeshBinding::default();
        let registry = third.bind(&detached);
        assert!(registry
            .build(TYPE_NAME, &other, Arc::new(TcpDialer))
            .is_ok());
        assert!(registry
            .build(
                TYPE_NAME,
                &outbound_settings("10.160.0.2/24"),
                Arc::new(TcpDialer)
            )
            .is_err());
        lock(&third.built).clear();
        // The user closes the VPN: the engine stops at once.
        let answer = second
            .control(br#"{"cmd":"mesh_engine_stop"}"#, false)
            .unwrap();
        let answer: Value = serde_json::from_slice(&answer.unwrap()).unwrap();
        assert_eq!(answer, json!({"ok": true, "stopped": true}));
        assert!(engine.is_stopped());
        assert!(instance.is_retired());
        assert!(SLOT.current().is_none());
        assert_eq!(
            routed.mesh_flow(&still_captured).unwrap().0.outbound,
            "mesh-withdrawn"
        );

        // Saving a network starts the engine; the runtime that answered
        // holds it until it lets go.
        let status = ask(&third, json!({"cmd": "mesh_status"}));
        assert_eq!(status["networks"], json!([]));
        assert!(SLOT.current().is_none());
        let saved = ask(
            &third,
            json!({"cmd": "mesh_save_network", "config": Value::Object(outbound_settings("10.160.0.2/24"))}),
        );
        assert_eq!(saved, json!({"ok": true}));
        let engine = SLOT.current().expect("saving started the engine");
        let answer = ask(&third, json!({"cmd": "mesh_engine_stop"}));
        assert_eq!(answer, json!({"ok": true, "stopped": true}));
        assert!(engine.is_stopped());

        // A malformed config is refused before the engine is looked at:
        // it starts nothing, and a stopped runtime refuses it alike.
        let mut bad = outbound_settings("10.160.0.2/24");
        bad.insert(
            "node".into(),
            json!({"address": "not an address", "role": "access"}),
        );
        let save_bad = json!({"cmd": "mesh_save_network", "config": Value::Object(bad)});
        for binding in [&third, &first] {
            let refused = ask(binding, save_bad.clone());
            assert_eq!(refused["error"]["code"], "invalid_argument");
            assert!(SLOT.current().is_none());
        }

        // The new profile starts before the old one stops: the network
        // keeps running.
        let fourth = MeshBinding::default();
        let fifth = MeshBinding::default();
        for binding in [&fourth, &fifth] {
            binding
                .bind(&detached)
                .build(
                    TYPE_NAME,
                    &outbound_settings("10.160.0.2/24"),
                    Arc::new(TcpDialer),
                )
                .unwrap();
        }
        fourth.commit().unwrap();
        let engine = SLOT.current().expect("the engine runs");
        let instance = engine.registry().networks()[0]
            .instance
            .clone()
            .expect("the network runs");
        fifth.commit().unwrap();
        fourth.release();
        assert!(!instance.is_retired());
        assert!(Arc::ptr_eq(
            &instance,
            engine.registry().networks()[0].instance.as_ref().unwrap()
        ));

        // A profile without mesh outbounds stops the networks it does not
        // list, without holding the engine.
        let proxy_only = MeshBinding::default();
        proxy_only.commit().unwrap();
        assert!(instance.is_retired());
        assert!(engine.registry().networks().is_empty());
        assert!(lock(&proxy_only.hold).is_none());
        assert!(!engine.is_stopped());

        // A runtime whose tunnel starts again after a stop holds the
        // engine again, and its commands may start networks.
        fourth.commit().unwrap();
        assert!(lock(&fourth.hold).is_some());
        let left = ask(
            &fourth,
            json!({"cmd": "mesh_leave", "network": "embedded-office"}),
        );
        assert_eq!(left, json!({"ok": true}));
        let joined = ask(
            &fourth,
            json!({"cmd": "mesh_join", "network": "embedded-office"}),
        );
        assert_eq!(joined, json!({"ok": true}));
        // Another runtime still holds the engine: closing one does not
        // stop it; closing the last does.
        let answer = ask(&fourth, json!({"cmd": "mesh_engine_stop"}));
        assert_eq!(answer, json!({"ok": true, "stopped": false}));
        let answer = ask(&fifth, json!({"cmd": "mesh_engine_stop"}));
        assert_eq!(answer, json!({"ok": true, "stopped": true}));
        assert!(engine.is_stopped());
    }
}
