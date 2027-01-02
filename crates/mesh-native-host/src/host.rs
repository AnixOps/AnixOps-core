//! Construction of a [`Host`] and what the integration calls on it.

use std::collections::{BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;

use mesh_native_core::MonoMs;
use mesh_native_graph::{restore, Capabilities, Certificate, Enrollment, GraphError, Role};
use mesh_native_node::nat::{LocalSources, Nat, NatConfig, Net};
use mesh_native_node::routing::{Router, RouterConfig};
use mesh_native_node::{
    Env, Event, GraphDirectory, LocalIdentity, Manager, NodeConfig, Output, RelayConfig,
    RelayService, SendError, Spread, SpreadConfig, SpreadReport,
};

use crate::graph::{spread_env, Trust};
use crate::platform::{Bridge, Keys};
use crate::rotation::Staged;
use crate::{Platform, Store, StoreError, Stored};

/// The `border` bit of a certificate role (§2.3).
const BORDER_ROLE: u8 = 0x04;

/// Platform budgets of the parts. The host sets `probe_events`,
/// `relay_handoff` and, on an access node, the routing `transit` switch itself.
#[derive(Clone, Copy)]
pub struct HostConfig {
    pub node: NodeConfig,
    pub router: RouterConfig,
    pub relay: RelayConfig,
    pub spread: SpreadConfig,
    /// The wall clock was synchronized within the last 24 hours (§11.4).
    pub clock_reliable: bool,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            node: NodeConfig::default(),
            router: RouterConfig::DESKTOP,
            relay: RelayConfig::DESKTOP,
            spread: SpreadConfig::default(),
            clock_reliable: false,
        }
    }
}

#[derive(Debug)]
pub enum HostError {
    /// The certificate cannot be read, or names another node or network.
    Identity,
    /// The new certificate has another role: open a new host for it.
    RoleChanged,
    /// The configuration is invalid.
    Config,
    Graph(GraphError),
    Store(StoreError),
}

/// What the integration must do after a call, in order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HostOutput {
    /// Traffic for the carriers: never [`Output::Event`].
    Carrier(Output),
    /// An event no part took. [`Event::Packet`] has passed the address checks
    /// of §4.5 points 1 to 5; forwarding it includes lowering its TTL.
    Event(Event),
    /// Fetch the current graph, call [`Host::apply_graph`] and then
    /// [`Host::refresh_done`].
    RefreshGraph,
    /// Fetch the manifest and the member page listing `node`.
    RefreshPage {
        node: u32,
    },
    Report(SpreadReport),
    /// The staged certificate of this generation is now in use.
    IdentitySwitched {
        generation: u32,
    },
    /// A record could not be stored.
    StoreFailed,
}

/// One network's node. See the crate documentation for the calling rules. Keys
/// are borrowed, as by the manager: identities must outlive the host.
pub struct Host<'key, S> {
    pub(crate) manager: Manager<'key, GraphDirectory>,
    pub(crate) nat: Nat,
    pub(crate) router: Router<Bridge>,
    pub(crate) spread: Spread,
    pub(crate) relay: RelayService,
    pub(crate) trust: Trust,
    pub(crate) identity: &'key LocalIdentity,
    pub(crate) staged: Option<Staged<'key>>,
    pub(crate) keys: Arc<Keys>,
    /// Link sessions the spreading layer knows of.
    pub(crate) links: BTreeSet<u32>,
    pub(crate) store: S,
    pub(crate) outputs: VecDeque<HostOutput>,
    /// The integration's own excluded prefixes and on-link prefixes (§8.2).
    pub(crate) excluded: Vec<Net>,
    pub(crate) on_link: Vec<Net>,
}

/// What this node's certificate says about itself.
struct Own {
    role: Role,
    caps: Capabilities,
    sign_pub: [u8; 32],
}

fn own(identity: &LocalIdentity) -> Result<Own, HostError> {
    let certificate =
        Certificate::decode(&identity.current.certificate).map_err(|_| HostError::Identity)?;
    let fields = certificate.fields();
    if fields.node_id != identity.node_id.get() || fields.network_id != identity.network_id {
        return Err(HostError::Identity);
    }
    Ok(Own {
        role: fields.role,
        caps: fields.caps,
        sign_pub: fields.sign_pub,
    })
}

fn open_directory(
    enrollment: &Enrollment,
    stored: &Stored,
    now: MonoMs,
) -> Result<GraphDirectory, HostError> {
    let pages: Vec<&[u8]> = stored.pages.iter().map(Vec::as_slice).collect();
    let snapshot =
        restore(enrollment, &stored.state, &stored.manifest, &pages).map_err(HostError::Graph)?;
    let mut directory = GraphDirectory::new(snapshot, now);
    // Before the first session: a restart must not lift a restriction.
    directory.set_pending(&stored.pending);
    Ok(directory)
}

impl<'key, S: Store> Host<'key, S> {
    /// Opens the node on its stored graph, which may have expired (§11.4
    /// point 5). After enrollment, get `stored` from [`crate::first_graph`].
    pub fn open(
        identity: &'key LocalIdentity,
        enrollment: Enrollment,
        stored: Stored,
        config: HostConfig,
        platform: Arc<dyn Platform>,
        store: S,
        env: &mut Env<'_>,
    ) -> Result<Self, HostError> {
        let own = own(identity)?;
        let directory = open_directory(&enrollment, &stored, env.now)?;
        let relay = RelayService::new(identity.node_id.get(), own.role, config.relay);
        let mut node = config.node;
        node.probe_events = true;
        node.relay_handoff = relay.enabled();
        let manager = Manager::new(identity, directory, node, Some(stored.replay), env)
            .ok_or(HostError::Config)?;
        let keys = Arc::new(Keys::default());
        keys.set_own(own.sign_pub);
        let bridge = Bridge {
            platform,
            keys: Arc::clone(&keys),
        };
        let nat_config = NatConfig {
            profile: node.probe,
            reflect_service: own.caps.contains(Capabilities::REFLECT),
            region_responder: own.role.bits() & BORDER_ROLE != 0,
            low_power: own.caps.contains(Capabilities::LOW_POWER),
        };
        let nat = Nat::new(nat_config, Box::new(bridge.clone()), &manager, env);
        let mut routing = config.router;
        routing.transit &= own.role != Role::Access;
        let router = Router::new(identity.node_id.get(), own.role, routing, bridge);
        let mut host = Self {
            manager,
            nat,
            router,
            spread: Spread::new(config.spread, stored.pending),
            relay,
            trust: Trust {
                enrollment,
                state: stored.state,
                clock_reliable: config.clock_reliable,
            },
            identity,
            staged: None,
            keys,
            links: BTreeSet::new(),
            store,
            outputs: VecDeque::new(),
            excluded: Vec::new(),
            on_link: Vec::new(),
        };
        host.load_directory();
        let pages: Vec<&[u8]> = stored.pages.iter().map(Vec::as_slice).collect();
        let mut spreading = spread_env(&host.trust, host.manager.directory(), env);
        host.spread
            .adopted(&mut spreading, &stored.manifest, &pages);
        host.drive(env);
        Ok(host)
    }

    pub fn poll_output(&mut self) -> Option<HostOutput> {
        self.outputs.pop_front()
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    /// The session manager, for counters and queries.
    pub fn manager(&self) -> &Manager<'key, GraphDirectory> {
        &self.manager
    }

    /// Runs one manager operation, such as the TCP carrier's calls, then
    /// handles what it produced.
    pub fn with_manager<T>(
        &mut self,
        env: &mut Env<'_>,
        operation: impl FnOnce(&mut Manager<'key, GraphDirectory>, &mut Env<'_>) -> T,
    ) -> T {
        let result = operation(&mut self.manager, env);
        self.drive(env);
        result
    }

    /// One datagram of the UDP carrier, probes included.
    pub fn handle_datagram(&mut self, env: &mut Env<'_>, from: SocketAddr, datagram: &[u8]) {
        self.nat
            .handle_datagram(&mut self.manager, env, from, datagram);
        self.drive(env);
    }

    /// Sends one IP packet to `node`.
    pub fn send(&mut self, env: &mut Env<'_>, node: u32, packet: &[u8]) -> Result<(), SendError> {
        self.with_manager(env, |manager, env| manager.send(env, node, packet))
    }

    /// Asks for a session with `node` without waiting for traffic.
    pub fn connect(&mut self, env: &mut Env<'_>, node: u32) -> bool {
        self.with_manager(env, |manager, env| manager.connect(env, node))
    }

    /// A locally configured endpoint, preferred over the registered ones.
    pub fn set_endpoint(&mut self, env: &mut Env<'_>, node: u32, endpoint: SocketAddr) {
        self.manager.directory_mut().set_endpoint(node, endpoint);
        self.directory_changed(env);
        self.drive(env);
    }

    /// The interface addresses and listening ports (§8.2).
    pub fn set_local_sources(&mut self, env: &mut Env<'_>, sources: LocalSources) {
        self.nat.set_local(sources);
        self.drive(env);
    }

    /// The prefixes of this machine nothing may be probed in, beside the
    /// graph's, and the on-link prefixes of the physical interfaces.
    pub fn set_filter(&mut self, env: &mut Env<'_>, excluded: Vec<Net>, on_link: Vec<Net>) {
        self.excluded = excluded;
        self.on_link = on_link;
        self.load_directory();
        self.drive(env);
    }

    /// The network changed, as from Wi-Fi to cellular.
    pub fn network_changed(&mut self, env: &mut Env<'_>) {
        self.nat.network_changed(env);
        self.drive(env);
    }

    pub fn set_clock_reliable(&mut self, reliable: bool) {
        self.trust.clock_reliable = reliable;
    }

    /// A [`HostOutput::RefreshGraph`] has ended. `answered` is false when the
    /// control plane could not be reached.
    pub fn refresh_done(&mut self, env: &mut Env<'_>, answered: bool) {
        let mut spreading = spread_env(&self.trust, self.manager.directory(), env);
        self.spread.refresh_done(&mut spreading, answered);
        self.drive(env);
    }

    /// A renewed or rotated identity of this node. It takes over as §2.6 says:
    /// `CERT_SWITCH_DELAY` after the graph lists it, or at once when the
    /// certificate in use is revoked. Sessions continue. During a static key
    /// rotation the caller puts the old key in `previous`.
    pub fn stage_identity(
        &mut self,
        env: &mut Env<'_>,
        identity: &'key LocalIdentity,
    ) -> Result<(), HostError> {
        let next = own(identity)?;
        if identity.node_id != self.identity.node_id
            || identity.network_id != self.identity.network_id
        {
            return Err(HostError::Identity);
        }
        if next.role != own(self.identity)?.role {
            return Err(HostError::RoleChanged);
        }
        self.staged = Some(Staged::new(identity));
        self.observe_rotation(env);
        self.drive(env);
        Ok(())
    }

    /// Reads the graph for the staged identity and switches when it is due.
    pub(crate) fn observe_rotation(&mut self, env: &mut Env<'_>) {
        let Some(staged) = self.staged.as_mut() else {
            return;
        };
        let directory = self.manager.directory();
        let unix = env.wall.0.as_secs();
        staged.observe(self.identity, directory.snapshot(), env.now, unix);
        self.switch_if_due(env);
    }

    pub(crate) fn switch_if_due(&mut self, env: &mut Env<'_>) {
        let due = self.staged.as_ref().and_then(Staged::due);
        if due.is_none_or(|at| at > env.now) {
            return;
        }
        let Some(staged) = self.staged.take() else {
            return;
        };
        let identity = staged.identity;
        let (Ok(next), Ok(certificate)) = (
            own(identity),
            Certificate::decode(&identity.current.certificate),
        ) else {
            return;
        };
        if !self.manager.set_identity(env, identity) {
            return;
        }
        self.identity = identity;
        self.keys.set_own(next.sign_pub);
        // Keys derived from the old static key are stale.
        self.nat.directory_changed(&self.manager);
        let generation = certificate.fields().generation;
        self.outputs
            .push_back(HostOutput::IdentitySwitched { generation });
    }

    pub(crate) fn store_failed(&mut self) {
        self.outputs.push_back(HostOutput::StoreFailed);
    }
}
