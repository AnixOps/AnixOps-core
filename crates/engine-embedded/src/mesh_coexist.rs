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
    /// Removes the adapter with everything installed on it.
    fn close(&mut self, generation: u64);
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
    /// The mesh scope stays blocked after a failure until a retry succeeds.
    blocked: bool,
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
        }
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

    /// The confirmed mesh scope is cut off from the physical path: set after
    /// a failure, kept until the adapter is ready again or the scope is left.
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
        }
        let was = self.mode;
        // Mesh-only and local-proxy-plus-mesh share one adapter: only the
        // proxy listener is added or removed, sessions and adapter stay.
        let reuse = self.open && was.owns_adapter() && mode.owns_adapter();
        if self.open && !reuse {
            self.release();
        }
        self.mode = mode;
        let mut outcome = SwitchOutcome {
            effective: mode,
            engine_retained: true,
            adapter_reused: reuse,
            generation: self.generation,
            fault: None,
        };
        if !mode.owns_adapter() {
            // Left for TUN or plain proxy: the new entry takes over the
            // prefixes, so the block ends with the adapter.
            self.blocked = false;
            self.state = AdapterState::Idle;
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
        if !self.open {
            return Err(UpdateError::NotRunning);
        }
        match self.apply(plan) {
            Ok(()) => {
                self.confirmed = Some(plan.clone());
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

    /// Stops using the adapter (all mesh networks left, or the host quits).
    pub fn shutdown(&mut self) {
        self.release();
        self.blocked = false;
        self.state = AdapterState::Idle;
        self.mode = Mode::LocalProxy;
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
                self.blocked = false;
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
    fn fail(&mut self, code: FaultCode) {
        self.release();
        self.blocked = true;
        self.state = AdapterState::Failed(code);
    }

    fn release(&mut self) {
        if self.open {
            self.host.close(self.generation);
            self.open = false;
        }
        self.confirmed = None;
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
            self.step("open")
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
