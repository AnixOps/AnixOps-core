//! Mesh next to the local proxy inbound (1.4 coexistence, slice C2;
//! `docs/architecture/mesh-module.md#三种模式的切换`).
//!
//! When only a local-proxy inbound exists, the host additionally owns an
//! adapter that carries nothing but the mesh's routes, the mesh DNS for the
//! mesh suffixes and the inbound firewall. This module is the engine-side
//! lifecycle of that adapter: the order of host operations, the validation
//! that keeps the adapter away from the default route and from ordinary DNS,
//! the switch between TUN, mesh-only, local-proxy and local-proxy-plus-mesh
//! modes, and the fallback when an operation fails. What the operations do on
//! Windows, Linux and macOS is behind [`AdapterHost`] (slices C3 and C4).
//!
//! Nothing here touches the proxy listener, so proxy traffic does not depend
//! on whether the adapter is up. A failed adapter never falls back to the
//! default route or to ordinary DNS: the mesh scope stays blocked.

use std::net::IpAddr;

use outbound_mesh::IpNet;

/// Fixed fault codes of the capability answer (`mesh_adapter.error_code`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultCode {
    PermissionDenied,
    AdapterUnavailable,
    FirewallFailed,
    RouteFailed,
    DnsFailed,
    PolicyOverride,
    /// The mesh scope could not be blocked (or unblocked): the host state
    /// differs from what the controller wanted.
    BlockFailed,
}

impl FaultCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PermissionDenied => "permission_denied",
            Self::AdapterUnavailable => "adapter_unavailable",
            Self::FirewallFailed => "firewall_failed",
            Self::RouteFailed => "route_failed",
            Self::DnsFailed => "dns_failed",
            Self::PolicyOverride => "policy_override",
            Self::BlockFailed => "block_failed",
        }
    }
}

/// How the host runs the adapter. Each call is idempotent and carries no
/// system error text, only a [`FaultCode`].
pub trait AdapterHost {
    /// Creates the adapter for `generation`, with no routes and no DNS.
    fn open(&mut self, generation: u64) -> Result<(), FaultCode>;
    /// Installs the inbound firewall: new inbound and forwarded traffic on
    /// the adapter is dropped, return traffic of local connections passes.
    fn apply_firewall(&mut self) -> Result<(), FaultCode>;
    /// Replaces the routes on the adapter.
    fn set_routes(&mut self, routes: &[IpNet]) -> Result<(), FaultCode>;
    /// Replaces the split DNS (`suffixes` empty removes it).
    fn set_dns(&mut self, servers: &[IpAddr], suffixes: &[String]) -> Result<(), FaultCode>;
    /// Removes the adapter with everything installed on it. It must not
    /// remove the scope block.
    fn close(&mut self, generation: u64);
    /// Drops or rejects traffic to the mesh ranges and the mesh DNS suffixes
    /// on every interface, independent of the adapter's lifetime. Repeated
    /// calls widen the block to the union of the scopes given.
    fn block_scope(&mut self, scope: &MeshScope) -> Result<(), FaultCode>;
    /// Removes the scope block. On failure the block counts as still in place.
    fn unblock_scope(&mut self) -> Result<(), FaultCode>;
}

/// What the mesh may claim: the ranges of the committed and candidate
/// networks and their DNS suffixes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MeshScope {
    pub ranges: Vec<IpNet>,
    pub suffixes: Vec<String>,
}

/// What the adapter is asked to carry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdapterPlan {
    pub routes: Vec<IpNet>,
    pub dns_servers: Vec<IpAddr>,
    pub dns_suffixes: Vec<String>,
}

/// Why a plan was refused before the host was touched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    /// A route that is a default route or a split of it.
    DefaultRoute,
    /// A route or DNS server outside the mesh ranges.
    OutsideMeshRange,
    /// An empty, root or non-mesh DNS suffix.
    OutsideMeshSuffix,
}

impl AdapterPlan {
    /// Routes must be mesh ranges (never a default route or its splits),
    /// DNS servers must be reachable through them, and only mesh suffixes
    /// (or their subdomains) may be resolved by the mesh DNS.
    pub fn validate(&self, scope: &MeshScope) -> Result<(), PlanError> {
        let inside = |net: &IpNet| {
            scope
                .ranges
                .iter()
                .any(|range| range.contains(net.network()) && net.prefix() >= range.prefix())
        };
        for route in &self.routes {
            let floor = if route.is_ipv4() { 8 } else { 7 };
            if route.prefix() < floor {
                return Err(PlanError::DefaultRoute);
            }
            if !inside(route) {
                return Err(PlanError::OutsideMeshRange);
            }
        }
        if !self
            .dns_servers
            .iter()
            .all(|server| inside(&IpNet::host(*server)))
        {
            return Err(PlanError::OutsideMeshRange);
        }
        let suffix_ok = |suffix: &str| {
            let suffix = suffix.trim_end_matches('.').to_ascii_lowercase();
            !suffix.is_empty()
                && scope.suffixes.iter().any(|allowed| {
                    let allowed = allowed.trim_end_matches('.').to_ascii_lowercase();
                    !allowed.is_empty()
                        && (suffix == allowed || suffix.ends_with(&format!(".{allowed}")))
                })
        };
        if !self.dns_suffixes.iter().all(|suffix| suffix_ok(suffix)) {
            return Err(PlanError::OutsideMeshSuffix);
        }
        Ok(())
    }
}

/// Where the user's traffic enters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Whole-device tunnel; mesh prefixes are split inside it.
    Tun,
    /// No proxy listener; the mesh-only adapter alone.
    MeshOnly,
    /// Proxy listener, no mesh.
    LocalProxy,
    /// Proxy listener plus the mesh-only adapter.
    LocalProxyMesh,
}

impl Mode {
    fn owns_adapter(self) -> bool {
        matches!(self, Self::MeshOnly | Self::LocalProxyMesh)
    }
}

/// The adapter as the capability answer reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdapterState {
    Idle,
    Ready,
    Failed(FaultCode),
}

/// What a switch did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwitchOutcome {
    /// The mode now in effect. A failed adapter leaves a local-proxy mode on
    /// the proxy alone; it never becomes `Tun`.
    pub effective: Mode,
    /// The mesh engine kept its sessions: a switch never stops it.
    pub engine_retained: bool,
    /// The adapter of the old mode was reused, not reopened.
    pub adapter_reused: bool,
    pub generation: u64,
    pub fault: Option<FaultCode>,
}

/// Drives the adapter through the modes. The mesh engine is owned elsewhere
/// and is never stopped here, so unchanged networks keep their sessions.
pub struct AdapterController<H: AdapterHost> {
    host: H,
    mode: Mode,
    generation: u64,
    open: bool,
    confirmed: Option<AdapterPlan>,
    state: AdapterState,
    /// The host really blocks the mesh scope: set only after `block_scope`
    /// succeeded, cleared only after `unblock_scope` succeeded.
    blocked: bool,
    /// Ranges and suffixes to block on failure. A switch replaces it, a
    /// successful update resets it to the confirmed scope, a rolled-back
    /// update keeps the union with the candidate.
    scope: MeshScope,
    /// The scope the host was last told to block (or was found blocking).
    blocked_scope: Option<MeshScope>,
    /// The fault behind `Failed(BlockFailed)`, when a block could not be set.
    cause: Option<FaultCode>,
}

impl<H: AdapterHost> AdapterController<H> {
    pub fn new(host: H) -> Self {
        Self {
            host,
            mode: Mode::LocalProxy,
            generation: 0,
            open: false,
            confirmed: None,
            state: AdapterState::Idle,
            blocked: false,
            scope: MeshScope::default(),
            blocked_scope: None,
            cause: None,
        }
    }

    /// Starts with a block the host found left over from an earlier run (a
    /// crash with the block in place). The block is reported as already in
    /// place, so nothing leaks before the mesh is ready; it is lifted only by
    /// the normal rules: a successful apply, [`Self::tun_took_over`] or
    /// [`Self::shutdown`].
    pub fn with_existing_block(host: H, scope: MeshScope) -> Self {
        let mut controller = Self::new(host);
        controller.blocked = true;
        controller.blocked_scope = Some(scope.clone());
        controller.scope = scope;
        controller
    }

    pub fn state(&self) -> AdapterState {
        self.state
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The fault that led to `Failed(BlockFailed)`, if any.
    pub fn cause(&self) -> Option<FaultCode> {
        self.cause
    }

    /// The host blocks the mesh scope on every interface. Set after a failure
    /// once `block_scope` succeeded (or adopted with
    /// [`Self::with_existing_block`]); lifted only by a successful retry,
    /// `tun_took_over` or `shutdown`, never by the failure itself.
    pub fn blocked(&self) -> bool {
        self.blocked
    }

    pub fn host(&self) -> &H {
        &self.host
    }

    /// Switches to `mode`. `plan` is what the adapter carries (ignored by
    /// modes without one); an invalid plan is refused before any host call.
    pub fn switch(
        &mut self,
        mode: Mode,
        plan: &AdapterPlan,
        scope: &MeshScope,
    ) -> Result<SwitchOutcome, PlanError> {
        if mode.owns_adapter() {
            plan.validate(scope)?;
            self.scope = scope.clone();
        }
        let was = self.mode;
        // Mesh-only and local-proxy-plus-mesh share one adapter: only the
        // proxy listener is added or removed, sessions and adapter stay.
        let reuse = self.open
            && !matches!(self.state, AdapterState::Failed(_))
            && was.owns_adapter()
            && mode.owns_adapter();
        let kept = self.open && !reuse && !self.release();
        self.mode = mode;
        let mut outcome = SwitchOutcome {
            effective: mode,
            engine_retained: true,
            adapter_reused: reuse,
            generation: self.generation,
            fault: None,
        };
        if kept {
            // The block could not be put in place, so the adapter stays as
            // the only guard: state and cause are unchanged and nothing is
            // reopened.
            outcome.fault = Some(FaultCode::BlockFailed);
            if mode.owns_adapter() {
                outcome.effective = match mode {
                    Mode::MeshOnly => Mode::MeshOnly,
                    _ => Mode::LocalProxy,
                };
            }
            return Ok(outcome);
        }
        if !mode.owns_adapter() {
            // Left for TUN or plain proxy: the adapter is released. A failed
            // state and an existing block are not lifted (only a retry,
            // `tun_took_over` or `shutdown` does).
            if !matches!(self.state, AdapterState::Failed(_)) {
                self.state = AdapterState::Idle;
                self.cause = None;
            }
            return Ok(outcome);
        }
        if let Err(code) = self.bring_up(plan, reuse) {
            outcome.fault = Some(code);
            outcome.effective = match mode {
                Mode::MeshOnly => Mode::MeshOnly,
                _ => Mode::LocalProxy,
            };
        }
        outcome.generation = self.generation;
        Ok(outcome)
    }

    /// Replaces what the running adapter carries (a peer announced a wider
    /// range, a network joined). Failure restores the confirmed plan; the
    /// state stays `Ready` when that works, and the fault is returned as the
    /// candidate's. When the confirmed plan cannot be restored the adapter
    /// fails as a whole.
    pub fn update(&mut self, plan: &AdapterPlan, scope: &MeshScope) -> Result<(), UpdateError> {
        plan.validate(scope).map_err(UpdateError::Plan)?;
        if !self.open || matches!(self.state, AdapterState::Failed(_)) {
            return Err(UpdateError::NotRunning);
        }
        // A failure below must block the candidate's ranges too. On success
        // the scope is reset to the confirmed one; after a rollback the union
        // stays, because the candidate may have been partly installed.
        for range in &scope.ranges {
            if !self.scope.ranges.contains(range) {
                self.scope.ranges.push(*range);
            }
        }
        for suffix in &scope.suffixes {
            if !self.scope.suffixes.contains(suffix) {
                self.scope.suffixes.push(suffix.clone());
            }
        }
        match self.apply(plan) {
            Ok(()) => {
                self.confirmed = Some(plan.clone());
                self.scope = scope.clone();
                Ok(())
            }
            Err(code) => {
                let previous = self.confirmed.clone().unwrap_or_default();
                if self.apply(&previous).is_err() {
                    self.fail(code);
                }
                Err(UpdateError::Host(code))
            }
        }
    }

    /// The user intentionally stops the mesh (all networks left, mesh off, or
    /// the host quits): release the adapter and lift the scope block. This is
    /// the only place a block is lifted without a successful retry. When the
    /// block cannot be lifted it stays (`blocked()` remains true).
    pub fn shutdown(&mut self) -> Result<(), FaultCode> {
        if !self.release() {
            // No block could be set: the adapter stays as the only guard.
            self.mode = Mode::LocalProxy;
            return Err(FaultCode::BlockFailed);
        }
        self.mode = Mode::LocalProxy;
        if self.blocked {
            if let Err(code) = self.host.unblock_scope() {
                self.state = AdapterState::Failed(FaultCode::BlockFailed);
                self.cause = Some(code);
                return Err(code);
            }
            self.blocked = false;
            self.blocked_scope = None;
        }
        self.state = AdapterState::Idle;
        self.cause = None;
        Ok(())
    }

    /// The full TUN confirmed that its own mesh routes, firewall and DNS are
    /// installed: lift the scope block that was kept while switching to
    /// [`Mode::Tun`]. Refused (host untouched, block stays) in any other
    /// mode. Failure semantics as in [`Self::shutdown`]: when the block
    /// cannot be lifted it stays and the state is `Failed(BlockFailed)`.
    pub fn tun_took_over(&mut self) -> Result<(), FaultCode> {
        if self.mode != Mode::Tun || !self.release() {
            return Err(FaultCode::BlockFailed);
        }
        if self.blocked {
            if let Err(code) = self.host.unblock_scope() {
                self.state = AdapterState::Failed(FaultCode::BlockFailed);
                self.cause = Some(code);
                return Err(code);
            }
            self.blocked = false;
            self.blocked_scope = None;
        }
        self.state = AdapterState::Idle;
        self.cause = None;
        Ok(())
    }

    fn bring_up(&mut self, plan: &AdapterPlan, reuse: bool) -> Result<(), FaultCode> {
        if !reuse {
            self.generation += 1;
            if let Err(code) = self.host.open(self.generation) {
                self.fail(code);
                return Err(code);
            }
            self.open = true;
            // Protection first: nothing is routed before the firewall.
            if let Err(code) = self.host.apply_firewall() {
                self.fail(code);
                return Err(code);
            }
        }
        match self.apply(plan) {
            Ok(()) => {
                self.confirmed = Some(plan.clone());
                // Firewall, routes and DNS are all installed: only now may
                // the block go.
                if self.blocked {
                    if let Err(code) = self.host.unblock_scope() {
                        self.state = AdapterState::Failed(FaultCode::BlockFailed);
                        self.cause = Some(code);
                        return Err(FaultCode::BlockFailed);
                    }
                    self.blocked = false;
                    self.blocked_scope = None;
                }
                self.cause = None;
                self.state = AdapterState::Ready;
                Ok(())
            }
            Err(code) => {
                self.fail(code);
                Err(code)
            }
        }
    }

    fn apply(&mut self, plan: &AdapterPlan) -> Result<(), FaultCode> {
        self.host.set_routes(&plan.routes)?;
        self.host.set_dns(&plan.dns_servers, &plan.dns_suffixes)
    }

    /// The adapter cannot be kept: remove it, keep the scope blocked and
    /// report the fault. The proxy listener is not involved.
    /// The block goes in before the adapter is closed. If it cannot be set
    /// the adapter is kept (its firewall still guards) and the state says so.
    fn fail(&mut self, code: FaultCode) {
        if self.ensure_blocked().is_err() {
            self.cause = Some(code);
            self.state = AdapterState::Failed(FaultCode::BlockFailed);
            return;
        }
        self.release();
        self.cause = None;
        self.state = AdapterState::Failed(code);
    }

    fn ensure_blocked(&mut self) -> Result<(), FaultCode> {
        if !self.blocked || self.blocked_scope.as_ref() != Some(&self.scope) {
            self.host.block_scope(&self.scope)?;
            self.blocked = true;
            self.blocked_scope = Some(self.scope.clone());
        }
        Ok(())
    }

    /// Closes the adapter. Returns `false` and keeps it open when it is the
    /// only guard: after a failed block no close happens until the block is
    /// in place.
    fn release(&mut self) -> bool {
        if self.open {
            if self.state == AdapterState::Failed(FaultCode::BlockFailed) && !self.blocked {
                // Retry the block before the adapter's protection goes away.
                if self.ensure_blocked().is_err() {
                    return false;
                }
                let cause = self.cause.take().unwrap_or(FaultCode::BlockFailed);
                self.state = AdapterState::Failed(cause);
            }
            self.host.close(self.generation);
            self.open = false;
        }
        self.confirmed = None;
        true
    }
}

/// Why [`AdapterController::update`] did not apply a plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateError {
    Plan(PlanError),
    NotRunning,
    /// The host refused; the confirmed plan is still (or again) in place
    /// unless the adapter state became `Failed`.
    Host(FaultCode),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fake {
        calls: Vec<String>,
        fail_at: Option<(&'static str, FaultCode)>,
        fail_once: bool,
        /// Makes `block_scope` fail (kept apart from `fail_at`).
        block_fault: Option<FaultCode>,
        /// The adapter exists (open and not yet closed).
        adapter: bool,
        /// Host-level block, independent of the adapter.
        blocked: bool,
        /// Snapshot of the block state at each `close`.
        blocked_at_close: Vec<bool>,
        /// The controller is in a failed state: a `close` without a host
        /// block is a leak and is recorded in `violations`.
        expect_guard: bool,
        violations: Vec<String>,
    }

    impl Fake {
        /// Record the call, then apply the configured fault for `name`.
        fn step(&mut self, name: &'static str) -> Result<(), FaultCode> {
            self.calls.push(name.to_owned());
            self.fault(name)
        }

        /// Apply the configured fault for `name` without recording a call
        /// (routes and DNS record their own `name:count` entry).
        fn fault(&mut self, name: &'static str) -> Result<(), FaultCode> {
            match self.fail_at {
                Some((at, code)) if at == name => {
                    if self.fail_once {
                        self.fail_at = None;
                    }
                    Err(code)
                }
                _ => Ok(()),
            }
        }
    }

    impl AdapterHost for Fake {
        fn open(&mut self, _: u64) -> Result<(), FaultCode> {
            let result = self.step("open");
            self.adapter = result.is_ok();
            result
        }
        fn apply_firewall(&mut self) -> Result<(), FaultCode> {
            self.step("firewall")
        }
        fn set_routes(&mut self, routes: &[IpNet]) -> Result<(), FaultCode> {
            self.calls.push(format!("routes:{}", routes.len()));
            self.fault("routes")
        }
        fn set_dns(&mut self, _: &[IpAddr], suffixes: &[String]) -> Result<(), FaultCode> {
            self.calls.push(format!("dns:{}", suffixes.len()));
            self.fault("dns")
        }
        fn close(&mut self, _: u64) {
            self.calls.push("close".to_owned());
            self.adapter = false;
            self.blocked_at_close.push(self.blocked);
            if self.expect_guard && !self.blocked {
                self.violations.push("close without block".to_owned());
            }
        }
        fn block_scope(&mut self, scope: &MeshScope) -> Result<(), FaultCode> {
            self.calls.push(format!("block:{}", scope.ranges.len()));
            if let Some(code) = self.block_fault {
                return Err(code);
            }
            self.blocked = true;
            Ok(())
        }
        fn unblock_scope(&mut self) -> Result<(), FaultCode> {
            self.calls.push("unblock".to_owned());
            self.fault("unblock")?;
            self.blocked = false;
            Ok(())
        }
    }

    fn net(text: &str) -> IpNet {
        IpNet::parse(text).unwrap()
    }

    fn scope() -> MeshScope {
        MeshScope {
            ranges: vec![net("198.51.100.0/24"), net("2001:db8:1::/48")],
            suffixes: vec!["orchard.mesh".to_owned()],
        }
    }

    fn plan() -> AdapterPlan {
        AdapterPlan {
            routes: vec![net("198.51.100.0/24"), net("2001:db8:1::/64")],
            dns_servers: vec!["198.51.100.53".parse().unwrap()],
            dns_suffixes: vec!["orchard.mesh".to_owned(), "a.orchard.mesh.".to_owned()],
        }
    }

    fn controller(fail_at: Option<(&'static str, FaultCode)>) -> AdapterController<Fake> {
        AdapterController::new(Fake {
            fail_at,
            ..Fake::default()
        })
    }

    #[test]
    fn firewall_is_applied_before_routes_and_dns() {
        let mut c = controller(None);
        let out = c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
        assert_eq!(out.effective, Mode::LocalProxyMesh);
        assert_eq!(c.state(), AdapterState::Ready);
        assert_eq!(c.host().calls, ["open", "firewall", "routes:2", "dns:2"]);
        assert!(!c.blocked());
    }

    #[test]
    fn routes_never_include_a_default_route_or_leave_mesh_ranges() {
        for route in ["0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1", "::/0", "::/1"] {
            let mut bad = plan();
            bad.routes.push(net(route));
            let mut c = controller(None);
            assert_eq!(
                c.switch(Mode::LocalProxyMesh, &bad, &scope()),
                Err(PlanError::DefaultRoute),
                "{route}"
            );
            assert!(c.host().calls.is_empty(), "host untouched for {route}");
        }
        for route in ["203.0.113.0/24", "198.51.0.0/16", "2001:db8:2::/64"] {
            let mut bad = plan();
            bad.routes = vec![net(route)];
            let mut c = controller(None);
            assert_eq!(
                c.switch(Mode::LocalProxyMesh, &bad, &scope()),
                Err(PlanError::OutsideMeshRange),
                "{route}"
            );
        }
        let mut bad = plan();
        bad.dns_servers = vec!["203.0.113.53".parse().unwrap()];
        assert_eq!(bad.validate(&scope()), Err(PlanError::OutsideMeshRange));
    }

    #[test]
    fn dns_is_limited_to_mesh_suffixes() {
        for suffix in ["", ".", "com", "orchard.mesh.example", "evilorchard.mesh"] {
            let mut bad = plan();
            bad.dns_suffixes = vec![suffix.to_owned()];
            assert_eq!(
                bad.validate(&scope()),
                Err(PlanError::OutsideMeshSuffix),
                "{suffix:?}"
            );
        }
        let mut upper = plan();
        upper.dns_suffixes = vec!["B.Orchard.MESH".to_owned()];
        assert_eq!(upper.validate(&scope()), Ok(()));
        let mut none = plan();
        none.dns_suffixes.clear();
        assert_eq!(none.validate(&scope()), Ok(()));
    }

    #[test]
    fn each_start_failure_falls_back_to_the_proxy_and_stays_blocked() {
        for (step, code) in [
            ("open", FaultCode::PermissionDenied),
            ("firewall", FaultCode::FirewallFailed),
            ("routes", FaultCode::RouteFailed),
            ("dns", FaultCode::PolicyOverride),
        ] {
            let mut c = controller(Some((step, code)));
            let out = c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
            assert_eq!(out.effective, Mode::LocalProxy, "{step}");
            assert_eq!(out.fault, Some(code));
            assert_eq!(c.state(), AdapterState::Failed(code));
            assert!(c.blocked(), "scope stays blocked after {step}");
            assert!(out.engine_retained);
            let closed = c.host().calls.last().map(String::as_str) == Some("close");
            assert_eq!(closed, step != "open", "{step}");
            assert!(c.host().blocked, "host block in place after {step}");
            if step != "dns" && step != "routes" {
                assert!(!c.host().calls.iter().any(|call| call.starts_with("routes")));
            }
        }
    }

    #[test]
    fn a_retry_after_failure_clears_the_fault() {
        let mut c = controller(Some(("routes", FaultCode::RouteFailed)));
        c.host.fail_once = true;
        c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
        assert!(c.blocked());
        let out = c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
        assert_eq!(out.fault, None);
        assert_eq!(c.state(), AdapterState::Ready);
        assert!(!c.blocked());
    }

    #[test]
    fn proxy_and_mesh_only_share_the_adapter_and_the_sessions() {
        let mut c = controller(None);
        c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
        let before = c.host().calls.len();
        let out = c.switch(Mode::MeshOnly, &plan(), &scope()).unwrap();
        assert!(out.adapter_reused && out.engine_retained);
        assert_eq!(out.generation, 1);
        let out = c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
        assert!(out.adapter_reused);
        assert!(!c.host().calls[before..]
            .iter()
            .any(|call| call == "close" || call == "open"));
    }

    #[test]
    fn tun_and_proxy_modes_hand_the_adapter_over_with_a_new_generation() {
        let mut c = controller(None);
        c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
        let out = c.switch(Mode::Tun, &plan(), &scope()).unwrap();
        assert_eq!(out.effective, Mode::Tun);
        assert!(out.engine_retained && !out.adapter_reused);
        assert_eq!(c.state(), AdapterState::Idle);
        assert_eq!(c.host().calls.last().unwrap(), "close");
        let out = c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
        assert_eq!(out.generation, 2);
        c.switch(Mode::LocalProxy, &plan(), &scope()).unwrap();
        assert_eq!(c.state(), AdapterState::Idle);
        assert_eq!(c.generation(), 2);
    }

    #[test]
    fn a_failed_update_restores_the_confirmed_plan() {
        let mut c = controller(None);
        c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
        c.host.fail_at = Some(("dns", FaultCode::DnsFailed));
        c.host.fail_once = true;
        let mut wider = plan();
        wider.routes.push(net("198.51.100.128/25"));
        assert_eq!(
            c.update(&wider, &scope()),
            Err(UpdateError::Host(FaultCode::DnsFailed))
        );
        assert_eq!(c.state(), AdapterState::Ready);
        assert!(!c.blocked());
        assert_eq!(c.update(&wider, &scope()), Ok(()));
    }

    #[test]
    fn an_update_that_cannot_be_rolled_back_fails_the_adapter() {
        let mut c = controller(None);
        c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
        c.host.fail_at = Some(("routes", FaultCode::RouteFailed));
        assert_eq!(
            c.update(&plan(), &scope()),
            Err(UpdateError::Host(FaultCode::RouteFailed))
        );
        assert_eq!(c.state(), AdapterState::Failed(FaultCode::RouteFailed));
        assert!(c.blocked());
        assert_eq!(c.update(&plan(), &scope()), Err(UpdateError::NotRunning));
    }

    fn position(calls: &[String], name: &str) -> usize {
        calls.iter().position(|c| c.starts_with(name)).unwrap()
    }

    #[test]
    fn failure_blocks_before_close_and_the_block_outlives_the_adapter() {
        for (step, code) in [
            ("open", FaultCode::PermissionDenied),
            ("firewall", FaultCode::FirewallFailed),
            ("routes", FaultCode::RouteFailed),
            ("dns", FaultCode::DnsFailed),
        ] {
            let mut c = controller(Some((step, code)));
            c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
            let calls = &c.host().calls;
            assert!(c.blocked() && c.host().blocked, "{step}");
            assert!(!c.host().adapter, "{step}: adapter closed");
            if step != "open" {
                assert!(
                    position(calls, "block") < position(calls, "close"),
                    "{step}"
                );
            }
            assert!(c.host().blocked_at_close.iter().all(|b| *b), "{step}");
            assert!(!calls.iter().any(|call| call == "unblock"), "{step}");
        }
    }

    #[test]
    fn unblock_comes_only_after_firewall_routes_and_dns_on_a_retry() {
        let mut c = controller(Some(("dns", FaultCode::DnsFailed)));
        c.host.fail_once = true;
        c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
        let start = c.host().calls.len();
        c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
        assert_eq!(
            c.host().calls[start..],
            ["open", "firewall", "routes:2", "dns:2", "unblock"]
        );
        assert!(!c.blocked() && !c.host().blocked);
        assert_eq!(c.state(), AdapterState::Ready);
        // A retry that fails again never unblocks.
        let mut c = controller(Some(("routes", FaultCode::RouteFailed)));
        c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
        c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
        assert!(!c.host().calls.iter().any(|call| call == "unblock"));
        assert!(c.host().blocked);
    }

    #[test]
    fn only_a_user_stop_lifts_the_block_not_a_mode_switch() {
        let mut c = controller(Some(("firewall", FaultCode::FirewallFailed)));
        c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
        for mode in [Mode::LocalProxy, Mode::Tun] {
            c.switch(mode, &plan(), &scope()).unwrap();
            assert!(c.blocked() && c.host().blocked, "{mode:?}");
            assert_eq!(c.state(), AdapterState::Failed(FaultCode::FirewallFailed));
        }
        assert_eq!(c.shutdown(), Ok(()));
        assert!(!c.blocked() && !c.host().blocked);
        assert_eq!(c.state(), AdapterState::Idle);
        // A healthy adapter has no block to lift.
        let mut c = controller(None);
        c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
        c.switch(Mode::LocalProxy, &plan(), &scope()).unwrap();
        assert!(!c.host().calls.iter().any(|call| call.starts_with("block")));
        assert_eq!(c.shutdown(), Ok(()));
        assert!(!c.host().calls.iter().any(|call| call == "unblock"));
    }

    #[test]
    fn a_failed_unblock_on_stop_keeps_the_block() {
        let mut c = controller(Some(("routes", FaultCode::RouteFailed)));
        c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
        c.host.fail_at = Some(("unblock", FaultCode::BlockFailed));
        assert_eq!(c.shutdown(), Err(FaultCode::BlockFailed));
        assert!(c.blocked() && c.host().blocked);
        assert_eq!(c.state(), AdapterState::Failed(FaultCode::BlockFailed));
    }

    #[test]
    fn a_failed_block_is_its_own_state_and_keeps_the_adapter() {
        let mut c = controller(Some(("routes", FaultCode::RouteFailed)));
        c.host.block_fault = Some(FaultCode::BlockFailed);
        let out = c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
        assert_eq!(c.state(), AdapterState::Failed(FaultCode::BlockFailed));
        assert_eq!(c.cause(), Some(FaultCode::RouteFailed));
        assert!(!c.blocked() && !c.host().blocked, "no pretend block");
        assert!(c.host().adapter, "adapter kept as the only guard");
        assert!(!c.host().calls.iter().any(|call| call == "close"));
        assert_eq!(out.effective, Mode::LocalProxy);
        assert_eq!(FaultCode::BlockFailed.as_str(), "block_failed");
        // The adapter is not trusted again: updates are refused.
        assert_eq!(c.update(&plan(), &scope()), Err(UpdateError::NotRunning));
    }

    #[test]
    fn a_failed_block_is_retried_before_the_adapter_is_closed() {
        let mut c = controller(Some(("firewall", FaultCode::FirewallFailed)));
        c.host.block_fault = Some(FaultCode::BlockFailed);
        c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
        c.host.block_fault = None;
        c.host.calls.clear();
        c.switch(Mode::LocalProxy, &plan(), &scope()).unwrap();
        let calls = &c.host().calls;
        assert!(position(calls, "block") < position(calls, "close"));
        assert!(c.blocked() && c.host().blocked);
    }

    #[test]
    fn update_failure_blocks_the_candidate_range_as_well() {
        let mut c = controller(None);
        c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
        c.host.fail_at = Some(("routes", FaultCode::RouteFailed));
        let mut wider = scope();
        wider.ranges.push(net("198.51.100.0/25"));
        assert!(c.update(&plan(), &wider).is_err());
        assert!(c.host().calls.iter().any(|call| call == "block:3"));
    }

    #[test]
    fn a_successful_rollback_keeps_the_semantics_without_a_block() {
        let mut c = controller(None);
        c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
        c.host.fail_at = Some(("dns", FaultCode::DnsFailed));
        c.host.fail_once = true;
        let mut wider = plan();
        wider.routes.push(net("198.51.100.128/25"));
        assert!(c.update(&wider, &scope()).is_err());
        assert!(!c.blocked() && !c.host().blocked && c.host().adapter);
        assert!(!c
            .host()
            .calls
            .iter()
            .any(|call| call.starts_with("block") || call == "unblock" || call == "close"));
    }

    #[test]
    fn a_failed_block_never_lets_any_path_close_the_adapter() {
        for path in 0..7 {
            let mut c = controller(Some(("routes", FaultCode::RouteFailed)));
            c.host.block_fault = Some(FaultCode::BlockFailed);
            c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
            assert_eq!(c.state(), AdapterState::Failed(FaultCode::BlockFailed));
            c.host.expect_guard = true;
            let switches = [
                Mode::LocalProxy,
                Mode::Tun,
                Mode::LocalProxyMesh,
                Mode::MeshOnly,
            ];
            if let Some(mode) = switches.get(path) {
                let out = c.switch(*mode, &plan(), &scope()).unwrap();
                assert_eq!(out.fault, Some(FaultCode::BlockFailed), "path {path}");
            } else if path == 4 {
                let err = c.update(&plan(), &scope());
                assert_eq!(err, Err(UpdateError::NotRunning));
            } else if path == 5 {
                assert_eq!(c.shutdown(), Err(FaultCode::BlockFailed));
            } else {
                c.switch(Mode::Tun, &plan(), &scope()).unwrap();
                assert_eq!(c.tun_took_over(), Err(FaultCode::BlockFailed));
            }
            assert!(c.host().violations.is_empty(), "path {path}");
            assert!(c.host().adapter && !c.host().blocked, "path {path}");
            assert_eq!(c.state(), AdapterState::Failed(FaultCode::BlockFailed));
            assert_eq!(c.cause(), Some(FaultCode::RouteFailed), "path {path}");
            // Once the block can be set the adapter goes, behind the block.
            c.host.block_fault = None;
            assert_eq!(c.shutdown(), Ok(()), "path {path}");
            assert!(c.host().violations.is_empty() && !c.host().adapter);
            assert!(!c.blocked() && !c.host().blocked);
        }
    }

    #[test]
    fn tun_took_over_lifts_the_kept_block() {
        let mut c = controller(Some(("firewall", FaultCode::FirewallFailed)));
        c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
        c.switch(Mode::Tun, &plan(), &scope()).unwrap();
        assert!(c.blocked() && c.host().blocked, "kept until the hand-over");
        assert_eq!(c.tun_took_over(), Ok(()));
        assert!(!c.blocked() && !c.host().blocked);
        assert_eq!(c.state(), AdapterState::Idle);
        assert_eq!(c.cause(), None);
    }

    #[test]
    fn tun_took_over_is_refused_outside_tun_and_keeps_the_block() {
        for mode in [Mode::LocalProxy, Mode::LocalProxyMesh, Mode::MeshOnly] {
            let mut c = controller(Some(("firewall", FaultCode::FirewallFailed)));
            c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
            c.switch(mode, &plan(), &scope()).unwrap();
            assert_eq!(c.tun_took_over(), Err(FaultCode::BlockFailed), "{mode:?}");
            assert!(c.blocked() && c.host().blocked, "{mode:?}");
            assert!(!c.host().calls.iter().any(|call| call == "unblock"));
        }
    }

    #[test]
    fn a_failed_unblock_on_tun_hand_over_keeps_the_block() {
        let mut c = controller(Some(("firewall", FaultCode::FirewallFailed)));
        c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
        c.switch(Mode::Tun, &plan(), &scope()).unwrap();
        c.host.fail_at = Some(("unblock", FaultCode::BlockFailed));
        assert_eq!(c.tun_took_over(), Err(FaultCode::BlockFailed));
        assert!(c.blocked() && c.host().blocked);
        assert_eq!(c.state(), AdapterState::Failed(FaultCode::BlockFailed));
        assert_eq!(c.cause(), Some(FaultCode::BlockFailed));
        c.host.fail_at = None;
        assert_eq!(c.tun_took_over(), Ok(()));
        assert!(!c.blocked() && !c.host().blocked);
    }

    #[test]
    fn an_adopted_block_is_lifted_only_by_a_successful_apply() {
        let host = Fake {
            blocked: true,
            ..Fake::default()
        };
        let mut c = AdapterController::with_existing_block(host, scope());
        assert!(c.blocked());
        assert_eq!(c.state(), AdapterState::Idle);
        c.switch(Mode::LocalProxy, &plan(), &scope()).unwrap();
        assert!(c.blocked() && c.host().blocked, "plain proxy keeps it");
        c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
        assert!(!c.blocked() && !c.host().blocked);
        assert_eq!(c.state(), AdapterState::Ready);
        // A failure keeps the adopted block and never lifts it.
        let host = Fake {
            blocked: true,
            fail_at: Some(("routes", FaultCode::RouteFailed)),
            ..Fake::default()
        };
        let mut c = AdapterController::with_existing_block(host, scope());
        c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
        assert!(c.blocked() && c.host().blocked);
        assert_eq!(c.state(), AdapterState::Failed(FaultCode::RouteFailed));
        assert!(!c.host().calls.iter().any(|call| call == "unblock"));
        assert!(c.host().blocked_at_close.iter().all(|b| *b));
    }

    #[test]
    fn a_successful_update_resets_the_scope_to_the_confirmed_one() {
        let mut c = controller(None);
        c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
        let mut wider = scope();
        wider.ranges.push(net("198.51.100.0/25"));
        // A rolled-back update keeps the union with the candidate.
        c.host.fail_at = Some(("dns", FaultCode::DnsFailed));
        c.host.fail_once = true;
        assert!(c.update(&plan(), &wider).is_err());
        // A successful one resets it to the confirmed scope.
        assert_eq!(c.update(&plan(), &scope()), Ok(()));
        // The rollback fails too, so the controller has to block.
        c.host.fail_at = Some(("routes", FaultCode::RouteFailed));
        c.host.fail_once = false;
        assert!(c.update(&plan(), &scope()).is_err());
        let calls = &c.host().calls;
        assert!(calls.iter().any(|call| call == "block:2"));
        assert!(!calls.iter().any(|call| call == "block:3"));
    }

    #[cfg(feature = "local-proxy")]
    #[test]
    fn the_capability_answer_follows_the_adapter() {
        let mut c = controller(Some(("firewall", FaultCode::FirewallFailed)));
        c.switch(Mode::LocalProxyMesh, &plan(), &scope()).unwrap();
        let AdapterState::Failed(code) = c.state() else {
            panic!("adapter should have failed");
        };
        let host = crate::LocalProxyMeshCapabilities {
            authorized: true,
            stageable_sections: &[],
            state: "failed",
            failure: Some(crate::MeshFailure {
                code: code.as_str(),
                adapter_wide: true,
            }),
            mesh_features: &[],
            mesh_commands: &[],
        };
        let answer = crate::feature_control_with_mesh_adapter(
            br#"{"cmd":"capabilities","include_mesh_adapter":true}"#,
            false,
            false,
            Some(&host),
        )
        .unwrap()
        .unwrap();
        let answer: serde_json::Value = serde_json::from_slice(&answer).unwrap();
        assert_eq!(answer["capabilities"]["mesh"], false);
        assert_eq!(
            answer["capabilities"]["mesh_adapter"]["error_code"],
            "firewall_failed"
        );
    }
}
