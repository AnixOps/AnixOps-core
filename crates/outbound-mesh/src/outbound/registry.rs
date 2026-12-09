//! The networks of one [`MeshEngine`](super::engine::MeshEngine): which
//! settings the engine adopted for each network, its running instance, and
//! what the user did to it (`mesh_leave`, `mesh_save_network`, a subnet
//! route override, a local `dns` override).
//!
//! Building an outbound never changes the registry: a delay test, a checkup
//! or a draft profile builds outbounds without stopping a running network.
//! Only [`Registry::commit`], once the engine adopted a profile, and the
//! `mesh_*` commands change it. Every instance runs its driver on the
//! engine's own runtime, never on the caller's.

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak};

use ring::rand::{SecureRandom, SystemRandom};
use tokio::runtime::Handle;
use tokio::sync::watch;

use super::host::{self, HostSource};
use super::name_book::{NameBook, Place};
use super::same_but_labels;
use super::stack::{Failure, Instance};
use crate::claims::HostRoutes;
use crate::config::{valid_instance_id, NetworkKind, PathConfig, Role};
use crate::dns::message::Transport;
use crate::dns::DnsSettings;
use crate::secure::noise::KeyPair;
use crate::{CustomPath, IpNet, MeshSettings, RoutePolicy};

/// One network the engine knows.
struct Network {
    /// The settings adopted last, from a profile or `mesh_save_network`,
    /// whichever came later.
    settings: MeshSettings,
    /// The running instance; `None` while the network is left or could
    /// not start.
    instance: Option<Arc<Instance>>,
    /// Why the network could not start, when it could not.
    failure: Option<Failure>,
    /// Cleared by `mesh_leave`, set by `mesh_join`. A profile adopted again
    /// does not join a network the user left.
    joined: bool,
    /// Kept by `mesh_save_network` although no profile lists it.
    saved: bool,
    /// Stable control-plane ID when this row belongs to the managed owner.
    managed_id: Option<String>,
    /// Subnets the user routes through the mesh although they overlap a
    /// network of this machine (`mesh_set_subnet_route`).
    route_overrides: Vec<IpNet>,
    /// The order the network was added to the engine in: its place among
    /// the name lists ([`NameBook`]), kept by every instance of it.
    order: u64,
    /// The owner of this network's configured and published DNS scope.
    name_generation: Option<u64>,
    /// The local `dns` override in force for this network
    /// (`mesh_set_dns`), whether set for it or for every network.
    dns_override: Option<DnsOverride>,
    /// The local list of custom paths in force for this network
    /// (`mesh_set_paths`), already validated against its settings.
    paths_override: Option<Vec<CustomPath>>,
    /// The local route policy in force for this network
    /// (`mesh_set_policy`).
    policy_override: Option<RoutePolicy>,
    /// The instance's name in the shared [`HostRoutes`]: one per instance,
    /// so that a replaced instance cannot release its successor's claim.
    owner: String,
}

impl Network {
    /// The `dns` settings in force: the configured section with the local
    /// override applied.
    fn dns(&self) -> DnsSettings {
        match &self.dns_override {
            Some(dns) => dns.apply(&self.settings.dns),
            None => self.settings.dns.clone(),
        }
    }

    /// The custom paths in force: the local override, else the settings'.
    fn paths(&self) -> Vec<CustomPath> {
        self.paths_override
            .clone()
            .unwrap_or_else(|| self.settings.paths.clone())
    }

    /// The route policy in force: the local override, else the settings'.
    fn route_policy(&self) -> RoutePolicy {
        self.policy_override.unwrap_or(self.settings.route_policy)
    }

    fn name_place(&self) -> Place {
        Place::new(self.settings.kind == NetworkKind::Managed, self.order)
    }

    fn dns_scope(&self, dns: &DnsSettings) -> Option<crate::dns::QueryScope> {
        dns.enabled.then(|| {
            crate::dns::QueryScope::new(
                &dns.suffix,
                self.settings
                    .virtual_subnets()
                    .into_iter()
                    .chain(self.settings.host_groups.iter().map(|group| group.cidr)),
            )
        })
    }

    /// Retires the instance, if any, and frees what it held in `claims` at
    /// once: its addresses go back to the rules.
    fn stop(&mut self, claims: &HostRoutes, names: &NameBook) {
        if let Some(generation) = self.name_generation.take() {
            names.remove(self.name_place(), generation);
        }
        if let Some(instance) = self.instance.take() {
            instance.retire();
            claims.release(&self.owner);
        }
    }
}

#[derive(Default)]
struct Inner {
    networks: BTreeMap<String, Network>,
    managed: ManagedState,
    /// Static keys made for networks configured without
    /// `node.private_key` (`legacy` only), one per network for as long as
    /// the registry knows the network: a restart of the network keeps its
    /// key (spec §8.1).
    keys: BTreeMap<String, KeyPair>,
    /// The engine stopped; nothing starts any more.
    closed: bool,
    /// The last `mesh_set_dns` without a network: every network added
    /// later starts with it too.
    dns_all: Option<DnsOverride>,
    /// The order the next network added gets.
    next_order: u64,
    /// The `tunnel.routes` and `tunnel.dns.matchDomains` last reported,
    /// and their `routesVersion`.
    routes: (Vec<IpNet>, Vec<String>, u64),
}

/// A local override of a network's `dns` section (`mesh_set_dns`): kept
/// on this device only, ahead of the network config, and forgotten when
/// the engine stops.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsOverride {
    pub enabled: bool,
    /// Already checked with [`crate::dns::normalize_suffix`]; `None`
    /// keeps the configured suffix.
    pub suffix: Option<String>,
}

impl DnsOverride {
    /// `dns` with this override applied.
    pub fn apply(&self, dns: &DnsSettings) -> DnsSettings {
        let mut dns = dns.clone();
        dns.enabled = self.enabled;
        if let Some(suffix) = &self.suffix {
            dns.suffix = suffix.clone();
        }
        dns
    }
}

/// What [`Registry::network`] reports about one network.
#[derive(Clone)]
pub struct NetworkState {
    /// The `dns` section is the one in force, `mesh_set_dns` applied.
    pub settings: MeshSettings,
    pub joined: bool,
    /// Kept by `mesh_save_network`.
    pub saved: bool,
    pub instance: Option<Arc<Instance>>,
    pub failure: Option<Failure>,
    /// `mesh_set_subnet_route` overrides.
    pub route_overrides: Vec<IpNet>,
    /// Owned by `mesh_apply_managed_generation`.
    pub device_managed: bool,
}

/// Why a command could not change the registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryError {
    /// No network of that name.
    NotFound,
    /// The engine stopped.
    Closed,
    /// `mesh_save_network` of a `managed` network without
    /// `node.private_key` (`mesh-module.md`): refused, not stored.
    PrivateKeyRequired,
    /// `node.instance_id` differs from that of another network: one device
    /// has one instance ID (`mesh-module.md`).
    InstanceIdMismatch,
    /// `mesh_set_subnet_route` beyond [`MAX_ROUTE_OVERRIDES`].
    TooManyOverrides,
    /// `mesh_set_paths` with a list the network's rules refuse: the
    /// reason, as the configuration gives it.
    InvalidPaths(&'static str),
    ManagedOwnerConflict,
    ManagedRevisionConflict,
    InvalidManagedInventory,
    ManagedUnroutedTunnel,
    ManagedRouteHistoryFull,
    NativeKeysRequired,
}

/// Most `mesh_set_subnet_route` overrides kept for one network.
pub const MAX_ROUTE_OVERRIDES: usize = 256;

impl RegistryError {
    /// The `error.code` and `error.detail` of a refused command
    /// (`mesh-status.md`, 命令).
    pub fn answer(self) -> (&'static str, &'static str) {
        match self {
            Self::NotFound => ("not_found", "no saved mesh network of that name"),
            Self::Closed => ("engine_unavailable", "the mesh engine is not running"),
            Self::PrivateKeyRequired => (
                "invalid_argument",
                "private_key_required: a managed network needs node.private_key",
            ),
            Self::InstanceIdMismatch => (
                "invalid_argument",
                "node.instance_id differs from that of another mesh network",
            ),
            Self::ManagedOwnerConflict => (
                "managed_owner_conflict",
                "a mesh owner or network conflicts with the managed inventory",
            ),
            Self::ManagedRevisionConflict => (
                "managed_revision_conflict",
                "the managed inventory epoch, revision or request does not match",
            ),
            Self::InvalidManagedInventory => (
                "invalid_argument",
                "invalid managed access network inventory",
            ),
            Self::NativeKeysRequired => (
                "invalid_argument",
                "managed inventory requires network.native_keys",
            ),
            Self::ManagedUnroutedTunnel => (
                "unsupported",
                "managed routes require a running routed mesh tunnel",
            ),
            Self::ManagedRouteHistoryFull => {
                ("resource_exhausted", "managed tunnel route history is full")
            }
            Self::InvalidPaths(reason) => ("invalid_argument", reason),
            Self::TooManyOverrides => (
                "invalid_argument",
                "the network already has 256 subnet route overrides",
            ),
        }
    }
}

/// Commit takes this gate first, then the registry and leaf locks.
/// Followers hold a shared guard through a publish round, acquiring it
/// before borrowing watches, and release it before waiting on watches.
#[derive(Default)]
pub(super) struct Publication(RwLock<()>);

impl Publication {
    pub(super) fn read(&self) -> RwLockReadGuard<'_, ()> {
        self.0
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write(&self) -> RwLockWriteGuard<'_, ()> {
        self.0
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[derive(Default)]
struct ManagedState {
    epoch: Option<String>,
    owner: Option<String>,
    revision: u64,
    receipt: Option<Receipt>,
}

struct Receipt {
    epoch: String,
    owner: String,
    request_id: String,
    expected_revision: u64,
    retire: bool,
}

pub(super) const MAX_MANAGED_NETWORKS: usize = 256;

pub(super) struct ManagedApply {
    pub epoch: String,
    pub owner: String,
    pub request_id: String,
    pub expected_revision: u64,
    pub retire: bool,
    pub networks: Vec<(String, MeshSettings)>,
}

impl ManagedApply {
    pub(super) fn validate(&self) -> Result<(), RegistryError> {
        let mut ids = HashSet::new();
        let mut names = HashSet::new();
        if !valid_instance_id(&self.owner)
            || !valid_instance_id(&self.request_id)
            || self.epoch.len() != 32
            || !self.epoch.bytes().all(|byte| byte.is_ascii_hexdigit())
            || self.networks.len() > MAX_MANAGED_NETWORKS
            || (self.retire && !self.networks.is_empty())
        {
            return Err(RegistryError::InvalidManagedInventory);
        }
        for (id, settings) in &self.networks {
            if !valid_instance_id(id)
                || !ids.insert(id)
                || !names.insert(&settings.network_name)
                || settings.kind != NetworkKind::Managed
                || settings.role != Role::Access
            {
                return Err(RegistryError::InvalidManagedInventory);
            }
            if !settings
                .instance_id
                .as_deref()
                .is_some_and(valid_instance_id)
            {
                return Err(RegistryError::InstanceIdMismatch);
            }
            if settings.private_key.is_none() {
                return Err(RegistryError::PrivateKeyRequired);
            }
            // A supplied list may omit the local key during enrollment.
            // The ordinary driver reports NativeKeysPending in that case.
            if settings.native_keys.is_none() {
                return Err(RegistryError::NativeKeysRequired);
            }
        }
        if let Some((_, first)) = self.networks.first() {
            if self
                .networks
                .iter()
                .any(|(_, settings)| settings.instance_id != first.instance_id)
            {
                return Err(RegistryError::InstanceIdMismatch);
            }
        }
        Ok(())
    }
}

fn managed_epoch() -> Result<String, RegistryError> {
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| RegistryError::Closed)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

pub struct Registry {
    runtime: Handle,
    inner: Mutex<Inner>,
    publication: Arc<Publication>,
    /// What each running network routes, shared by all (spec §15.4, 同一
    /// 进程中的多个网络): flows are routed by it ([`Self::network_for`]).
    claims: HostRoutes,
    /// The networks of this machine's interfaces; `None` until read once.
    machine: watch::Sender<Option<Vec<IpNet>>>,
    /// What the other interfaces of this machine carry, read apart from
    /// `machine`: their routes count as this machine's networks, and the
    /// whole list names the cause of a subnet kept local.
    foreign: watch::Sender<Vec<HostSource>>,
    /// Numbers the instances' owners in [`Self::claims`].
    owners: AtomicU64,
    /// The intranet names of the running networks, for the engine's split
    /// DNS (spec §15.9.2 item 8).
    names: NameBook,
}

impl Registry {
    /// An empty registry whose networks run on `runtime`.
    pub fn new(runtime: Handle) -> Self {
        let publication = Arc::new(Publication::default());
        Self {
            runtime,
            publication: publication.clone(),
            inner: Mutex::new(Inner::default()),
            claims: HostRoutes::reclaiming(),
            machine: watch::channel(None).0,
            foreign: watch::channel(Vec::new()).0,
            owners: AtomicU64::new(0),
            names: NameBook::for_registry(publication),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Adopts the mesh networks of a profile the engine took on. A network
    /// whose settings did not change keeps running with its sessions; a
    /// changed one is replaced; one the profile no longer lists stops,
    /// unless `mesh_save_network` kept it. A network the user left stays
    /// left. Rejects a profile that collides with managed ownership.
    /// Ordinary startup failures are reported on the affected network.
    pub fn commit(&self, profile: Vec<MeshSettings>) -> Result<(), RegistryError> {
        let _write = self.publication.write();
        let mut inner = self.lock();
        if inner.closed {
            return Err(RegistryError::Closed);
        }
        if profile.iter().any(|settings| {
            is_managed(&inner, &settings.network_name)
                || inner.networks.values().any(|network| {
                    network.managed_id.is_some()
                        && (different_instance_id(settings, network)
                            || overlapping_virtual(settings, network))
                })
        }) {
            return Err(RegistryError::ManagedOwnerConflict);
        }
        let profile_id = profile
            .first()
            .and_then(|settings| settings.instance_id.clone());
        if let Some(id) = profile_id.as_deref() {
            // A profile can also restart a saved network it does not list.
            // Check those implicit additions before adopting any settings.
            let restores_overlap = inner.networks.iter().any(|(name, row)| {
                row.saved
                    && row.joined
                    && row.failure == Some(Failure::InstanceIdChanged)
                    && row.settings.instance_id.as_deref() == Some(id)
                    && !profile
                        .iter()
                        .any(|settings| &settings.network_name == name)
                    && overlapping_managed(&inner, &row.settings)
            });
            if restores_overlap {
                return Err(RegistryError::ManagedOwnerConflict);
            }
        }
        let mut listed: Vec<String> = Vec::new();
        for settings in profile {
            // The same network twice in one profile: the first counts, so
            // that the second does not replace it at once.
            if listed.contains(&settings.network_name) {
                continue;
            }
            listed.push(settings.network_name.clone());
            self.put(&mut inner, settings, false, None);
        }
        // The profile names this device's instance ID: a saved network the
        // profile does not list and that carries another one (saved before
        // the client changed it) stops, not run under a second identity,
        // and reports `instance_id_changed` until `mesh_save_network` gives
        // it the current ID or a profile names its ID again. A profile
        // without an ID leaves every saved network as it is, and a saved
        // network without an ID is left as it is by every profile.
        if let Some(id) = profile_id {
            let Inner { networks, keys, .. } = &mut *inner;
            for (name, network) in networks.iter_mut() {
                if network.managed_id.is_some()
                    || !network.saved
                    || listed.contains(name)
                    || !network.joined
                {
                    continue;
                }
                // A network without an ID runs under none of the device's:
                // it conflicts with no profile, as with `mesh_join`.
                let Some(own) = network.settings.instance_id.as_deref() else {
                    continue;
                };
                if own != id {
                    network.failure = Some(Failure::InstanceIdChanged);
                    network.stop(&self.claims, &self.names);
                } else if network.failure == Some(Failure::InstanceIdChanged) {
                    self.start(keys, network);
                }
            }
        }
        let gone: Vec<String> = inner
            .networks
            .iter()
            .filter(|(name, network)| {
                network.managed_id.is_none() && !network.saved && !listed.contains(name)
            })
            .map(|(name, _)| name.clone())
            .collect();
        for name in gone {
            // Its key stays: the network may come back in a later profile
            // and should keep its identity (spec §8.1).
            if let Some(mut network) = inner.networks.remove(&name) {
                network.stop(&self.claims, &self.names);
            }
        }
        Ok(())
    }

    /// `mesh_save_network`: adopts `settings` as a profile would, and keeps
    /// the network although later profiles do not list it.
    pub fn save(&self, settings: MeshSettings) -> Result<(), RegistryError> {
        let _write = self.publication.write();
        let mut inner = self.lock();
        if inner.closed {
            return Err(RegistryError::Closed);
        }
        if is_managed(&inner, &settings.network_name) {
            return Err(RegistryError::ManagedOwnerConflict);
        }
        if settings.kind == NetworkKind::Managed && settings.private_key.is_none() {
            return Err(RegistryError::PrivateKeyRequired);
        }
        if overlapping_managed(&inner, &settings) {
            return Err(RegistryError::ManagedOwnerConflict);
        }
        if conflicting_instance_id(&inner, &settings) {
            return Err(RegistryError::InstanceIdMismatch);
        }
        self.put(&mut inner, settings, true, None);
        Ok(())
    }

    /// Opens or reads the managed publisher's epoch, even before enrollment.
    pub(super) fn managed_generation(&self) -> Result<(String, u64), RegistryError> {
        let mut inner = self.lock();
        if inner.closed {
            return Err(RegistryError::Closed);
        }
        if inner.managed.epoch.is_none() {
            inner.managed.epoch = Some(managed_epoch()?);
        }
        Ok((inner.managed.epoch.clone().unwrap(), inner.managed.revision))
    }

    /// Replaces exactly the managed owner's inventory, after validating the
    /// entire request and all conflicts with the current registry.
    #[cfg(test)]
    pub(super) fn apply_managed(&self, apply: ManagedApply) -> Result<u64, RegistryError> {
        self.apply_managed_capturing(apply, |_| Ok(()))
    }

    pub(super) fn apply_managed_capturing(
        &self,
        apply: ManagedApply,
        capture: impl FnOnce(&[IpNet]) -> Result<(), RegistryError>,
    ) -> Result<u64, RegistryError> {
        apply.validate()?;
        let _write = self.publication.write();
        let mut inner = self.lock();
        if inner.closed {
            return Err(RegistryError::Closed);
        }
        let managed = &inner.managed;
        if let Some(last) = &managed.receipt {
            if last.epoch == apply.epoch
                && last.owner == apply.owner
                && last.request_id == apply.request_id
            {
                let same = last.expected_revision == apply.expected_revision
                    && last.retire == apply.retire
                    && inner
                        .networks
                        .values()
                        .filter(|row| row.managed_id.is_some())
                        .count()
                        == apply.networks.len()
                    && apply.networks.iter().all(|(id, settings)| {
                        inner
                            .networks
                            .get(&settings.network_name)
                            .is_some_and(|row| {
                                row.managed_id.as_ref() == Some(id) && row.settings == *settings
                            })
                    });
                return same
                    .then_some(managed.revision)
                    .ok_or(RegistryError::ManagedRevisionConflict);
            }
        }
        if managed.epoch.as_ref() != Some(&apply.epoch)
            || managed.revision != apply.expected_revision
        {
            return Err(RegistryError::ManagedRevisionConflict);
        }
        if managed
            .owner
            .as_ref()
            .is_some_and(|owner| owner != &apply.owner)
        {
            return Err(RegistryError::ManagedOwnerConflict);
        }
        let revision = managed
            .revision
            .checked_add(1)
            .ok_or(RegistryError::ManagedRevisionConflict)?;
        for (id, settings) in &apply.networks {
            if inner
                .networks
                .get(&settings.network_name)
                .is_some_and(|row| row.managed_id.as_ref() != Some(id))
            {
                return Err(RegistryError::ManagedOwnerConflict);
            }
            if inner
                .networks
                .values()
                .any(|row| row.managed_id.is_none() && overlapping_virtual(settings, row))
            {
                return Err(RegistryError::ManagedOwnerConflict);
            }
        }
        if let Some((_, first)) = apply.networks.first() {
            if inner
                .networks
                .values()
                .any(|row| row.managed_id.is_none() && different_instance_id(first, row))
            {
                return Err(RegistryError::InstanceIdMismatch);
            }
        }
        let next_epoch = if apply.retire {
            Some(managed_epoch()?)
        } else {
            None
        };
        let wanted: HashSet<_> = apply
            .networks
            .iter()
            .map(|(_, settings)| &settings.network_name)
            .collect();
        let omitted: Vec<_> = inner
            .networks
            .iter()
            .filter(|(name, row)| row.managed_id.is_some() && !wanted.contains(*name))
            .map(|(name, _)| name.clone())
            .collect();
        let ranges: Vec<_> = apply
            .networks
            .iter()
            .flat_map(|(_, settings)| settings.virtual_subnets())
            .collect();
        capture(&ranges)?;
        for (id, settings) in apply.networks {
            self.put(&mut inner, settings, false, Some(id));
        }
        for name in omitted {
            remove(&mut inner, &self.claims, &self.names, &name);
        }
        let managed = &mut inner.managed;
        managed.revision = revision;
        managed.owner = (!apply.retire).then(|| apply.owner.clone());
        if let Some(epoch) = next_epoch {
            managed.epoch = Some(epoch);
        }
        managed.receipt = Some(Receipt {
            epoch: apply.epoch,
            owner: apply.owner,
            request_id: apply.request_id,
            expected_revision: apply.expected_revision,
            retire: apply.retire,
        });
        Ok(revision)
    }

    /// The `routesVersion` of `routes` and the split DNS `domains`
    /// (snapshot `tunnel`): 1 for the first reported, one more whenever
    /// either changes, so that the client applies its tunnel settings
    /// (routes and DNS match domains) again.
    pub fn routes_version(&self, routes: &[IpNet], domains: &[String]) -> u64 {
        let mut inner = self.lock();
        let (last, last_domains, version) = &mut inner.routes;
        if *version == 0 || last.as_slice() != routes || last_domains.as_slice() != domains {
            *last = routes.to_vec();
            *last_domains = domains.to_vec();
            *version += 1;
        }
        *version
    }

    /// `mesh_join`: starts a network the user left, or one that could not
    /// start before.
    pub fn join(&self, name: &str) -> Result<(), RegistryError> {
        let _write = self.publication.write();
        let mut inner = self.lock();
        if inner.closed {
            return Err(RegistryError::Closed);
        }
        if is_managed(&inner, name) {
            return Err(RegistryError::ManagedOwnerConflict);
        }
        let settings = &inner
            .networks
            .get(name)
            .ok_or(RegistryError::NotFound)?
            .settings;
        if overlapping_managed(&inner, settings) {
            return Err(RegistryError::ManagedOwnerConflict);
        }
        if conflicting_instance_id(&inner, settings) {
            return Err(RegistryError::InstanceIdMismatch);
        }
        let inner = &mut *inner;
        let network = inner
            .networks
            .get_mut(name)
            .ok_or(RegistryError::NotFound)?;
        network.joined = true;
        let running = network
            .instance
            .as_ref()
            .is_some_and(|instance| !instance.is_retired());
        if !running {
            self.start(&mut inner.keys, network);
        }
        Ok(())
    }

    /// `mesh_leave`: stops the network and keeps it stopped until
    /// `mesh_join`, however often a profile lists it again.
    pub fn leave(&self, name: &str) -> Result<(), RegistryError> {
        let _write = self.publication.write();
        let mut inner = self.lock();
        if inner.closed {
            return Err(RegistryError::Closed);
        }
        if is_managed(&inner, name) {
            return Err(RegistryError::ManagedOwnerConflict);
        }
        let network = inner
            .networks
            .get_mut(name)
            .ok_or(RegistryError::NotFound)?;
        network.joined = false;
        network.failure = None;
        network.stop(&self.claims, &self.names);
        Ok(())
    }

    /// `mesh_remove_network`: stops the network and forgets it, its key
    /// included.
    pub fn remove(&self, name: &str) -> Result<(), RegistryError> {
        let _write = self.publication.write();
        let mut inner = self.lock();
        if inner.closed {
            return Err(RegistryError::Closed);
        }
        if is_managed(&inner, name) {
            return Err(RegistryError::ManagedOwnerConflict);
        }
        if !inner.networks.contains_key(name) {
            return Err(RegistryError::NotFound);
        }
        remove(&mut inner, &self.claims, &self.names, name);
        Ok(())
    }

    /// `mesh_set_subnet_route`: the subnets of `name` routed through the
    /// mesh although they overlap a network of this machine.
    /// `mesh` adds `cidr` to the overrides of `name`, otherwise removes
    /// it; read and written under one lock, at most
    /// [`MAX_ROUTE_OVERRIDES`] per network.
    pub fn set_route_override(
        &self,
        name: &str,
        cidr: IpNet,
        mesh: bool,
    ) -> Result<(), RegistryError> {
        let _write = self.publication.write();
        let mut inner = self.lock();
        if inner.closed {
            return Err(RegistryError::Closed);
        }
        if is_managed(&inner, name) {
            return Err(RegistryError::ManagedOwnerConflict);
        }
        let network = inner
            .networks
            .get_mut(name)
            .ok_or(RegistryError::NotFound)?;
        let mut overrides = network.route_overrides.clone();
        overrides.retain(|net| *net != cidr);
        if mesh {
            if overrides.len() >= MAX_ROUTE_OVERRIDES {
                return Err(RegistryError::TooManyOverrides);
            }
            overrides.push(cidr);
        }
        if let Some(instance) = &network.instance {
            instance.set_route_overrides(overrides.clone());
        }
        network.route_overrides = overrides;
        Ok(())
    }

    /// `mesh_set_dns`: the local `dns` override of `name`, or of every
    /// network for `None` (which replaces the overrides set for single
    /// networks, and applies to networks added later). A running network
    /// takes it without a restart.
    pub fn set_dns(&self, name: Option<&str>, dns: DnsOverride) -> Result<(), RegistryError> {
        let _write = self.publication.write();
        let mut inner = self.lock();
        if inner.closed {
            return Err(RegistryError::Closed);
        }
        let networks: Vec<&mut Network> = match name {
            Some(name) if is_managed(&inner, name) => {
                return Err(RegistryError::ManagedOwnerConflict)
            }
            Some(name) => vec![inner
                .networks
                .get_mut(name)
                .ok_or(RegistryError::NotFound)?],
            None => inner
                .networks
                .values_mut()
                .filter(|row| row.managed_id.is_none())
                .collect(),
        };
        for network in networks {
            network.dns_override = Some(dns.clone());
            let dns = network.dns();
            if let Some(generation) = network.name_generation {
                self.names
                    .set_scope(network.name_place(), generation, network.dns_scope(&dns));
            }
            if let Some(instance) = &network.instance {
                instance.set_dns(dns);
            }
        }
        if name.is_none() {
            inner.dns_all = Some(dns);
        }
        Ok(())
    }

    /// `mesh_set_paths`: the local list of custom paths of `name`, checked
    /// against its settings with the rules of `routing.paths` (virtual
    /// subnets, host groups, limits). A list the rules refuse changes
    /// nothing. An empty list means no custom paths. A running network
    /// takes the list without a restart (spec §17.2.8). Kept while the
    /// engine runs and the network is known, like the `mesh_set_dns`
    /// override.
    pub fn set_paths(&self, name: &str, paths: Vec<PathConfig>) -> Result<(), RegistryError> {
        let _write = self.publication.write();
        let mut inner = self.lock();
        if inner.closed {
            return Err(RegistryError::Closed);
        }
        if is_managed(&inner, name) {
            return Err(RegistryError::ManagedOwnerConflict);
        }
        let network = inner
            .networks
            .get_mut(name)
            .ok_or(RegistryError::NotFound)?;
        let paths = crate::config::validate_paths(paths, &network.settings)
            .map_err(RegistryError::InvalidPaths)?;
        if let Some(instance) = &network.instance {
            instance.set_paths(paths.clone());
        }
        network.paths_override = Some(paths);
        Ok(())
    }

    /// `mesh_set_policy`: the local route policy of `name`. A running
    /// network takes it without a restart.
    pub fn set_route_policy(&self, name: &str, policy: RoutePolicy) -> Result<(), RegistryError> {
        let _write = self.publication.write();
        let mut inner = self.lock();
        if inner.closed {
            return Err(RegistryError::Closed);
        }
        if is_managed(&inner, name) {
            return Err(RegistryError::ManagedOwnerConflict);
        }
        let network = inner
            .networks
            .get_mut(name)
            .ok_or(RegistryError::NotFound)?;
        if let Some(instance) = &network.instance {
            instance.set_route_policy(policy);
        }
        network.policy_override = Some(policy);
        Ok(())
    }

    /// The joined network that routes `address`: the most specific of
    /// every joined network's virtual subnets, running or not, and the
    /// advertised subnets each running network holds (spec §15.4: a
    /// subnet goes to one network only). An address of a network whose
    /// driver does not run thus still goes to that network, and fails
    /// there, rather than on to the rules. The embedded engine sends such
    /// flows to that network ahead of the profile's rules
    /// (`mesh-status.md`).
    pub fn network_for(&self, address: IpAddr) -> Option<String> {
        let _read = self.publication.read();
        self.network_for_locked(address)
    }

    fn network_for_locked(&self, address: IpAddr) -> Option<String> {
        let owner = self.claims.lookup(address)?;
        Some(network_of(&owner).to_owned())
    }

    /// Resolves a route and captures its managed outbound in one publication.
    /// Profile routes have a name and use the profile's outbound table.
    pub fn route_for(&self, address: IpAddr) -> Option<(String, Option<super::MeshOutbound>)> {
        let _read = self.publication.read();
        let name = self.network_for_locked(address)?;
        let inner = self.lock();
        let row = inner.networks.get(&name)?;
        let outbound = row.managed_id.as_ref().map(|_| super::MeshOutbound {
            instance: row
                .instance
                .as_ref()
                .expect("managed route has an instance")
                .clone(),
            names: Some(self.names.clone()),
        });
        Some((name, outbound))
    }

    pub(super) fn published(&self) -> RwLockReadGuard<'_, ()> {
        self.publication.read()
    }

    pub(super) fn dns_domains_locked(&self) -> Vec<String> {
        self.names.match_domains_locked()
    }

    /// Answers `message` when it asks for an intranet name of a running
    /// network (spec §15.9.2 item 8, the engine's split DNS): every domain
    /// of [`Self::dns_domains`] is answered here. `None` leaves it to the
    /// other resolvers. A network whose names are off answers nothing.
    pub fn answer_dns(&self, message: &[u8], transport: Transport) -> Option<Vec<u8>> {
        self.names.answer(message, transport)
    }

    /// The intranet names of the running networks.
    pub fn names(&self) -> &NameBook {
        &self.names
    }

    /// `tunnel.dns.matchDomains`: the suffixes and reverse zones of the
    /// running networks whose names are on, without repeats; empty when
    /// there are none.
    pub fn dns_domains(&self) -> Vec<String> {
        self.names.match_domains()
    }

    /// `tunnel.routes`: every joined network's virtual subnets, then the
    /// advertised subnets it holds, in network order and without repeats.
    pub fn tunnel_routes(&self) -> Vec<IpNet> {
        self.tunnel_routes_with_managed().0
    }

    pub(super) fn tunnel_routes_with_managed(&self) -> (Vec<IpNet>, Vec<IpNet>) {
        let inner = self.lock();
        let mut seen = HashSet::new();
        let mut routes = Vec::new();
        let mut managed = Vec::new();
        for network in inner.networks.values() {
            let live = network.joined
                && network
                    .instance
                    .as_ref()
                    .is_some_and(|instance| !instance.is_retired());
            if !live {
                continue;
            }
            let subnets = network.settings.virtual_subnets();
            for net in subnets.into_iter().chain(self.claims.held(&network.owner)) {
                if network.managed_id.is_some() {
                    managed.push(net);
                }
                if seen.insert(net) {
                    routes.push(net);
                }
            }
        }
        (routes, managed)
    }

    /// The virtual addresses of every network: the tunnel interface that
    /// carries one is this engine's own (spec §15.4).
    pub fn own_addresses(&self) -> Vec<IpAddr> {
        self.lock()
            .networks
            .values()
            .flat_map(|network| network.settings.local_addresses())
            .collect()
    }

    /// The networks of this machine's interfaces read last; `None` before
    /// the first read.
    pub fn local_networks(&self) -> Option<Vec<IpNet>> {
        self.machine.borrow().clone()
    }

    /// The networks of this machine's interfaces, read again. A read that
    /// failed is not reported: the last networks stay (spec §15.4).
    pub fn set_local_networks(&self, networks: Vec<IpNet>) {
        self.machine.send_if_modified(|current| {
            let changed = current.as_ref() != Some(&networks);
            if changed {
                *current = Some(networks);
            }
            changed
        });
    }

    /// What the other interfaces of this machine carry, read last (empty
    /// before the first read or where it is not read).
    pub fn host_sources(&self) -> Vec<HostSource> {
        self.foreign.borrow().clone()
    }

    /// The sources of the other interfaces, read again. A read that failed
    /// is not reported: the last ones stay. Their routes are treated like
    /// the interface networks (spec §15.4, 与其他组网软件共存).
    pub fn set_host_sources(&self, sources: Vec<HostSource>) {
        self.foreign.send_if_modified(|current| {
            let changed = *current != sources;
            if changed {
                *current = sources;
            }
            changed
        });
    }

    /// The running instance of `name` for an outbound built with
    /// `settings`. Looked up and taken under one lock, so that a commit
    /// cannot hand out an instance it is replacing. An outbound of a draft
    /// profile, whose settings the engine did not adopt, gets no instance
    /// and starts nothing.
    pub fn instance(&self, name: &str, settings: &MeshSettings) -> io::Result<Arc<Instance>> {
        let inner = self.lock();
        if inner.closed {
            return Err(Failure::Stopped.error());
        }
        let network = inner
            .networks
            .get(name)
            .filter(|network| same_but_labels(&network.settings, settings))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "mesh network is not in the adopted profile",
                )
            })?;
        if !network.joined {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "mesh network was left",
            ));
        }
        match &network.instance {
            Some(instance) => Ok(instance.clone()),
            None => Err(network.failure.unwrap_or(Failure::Stopped).error()),
        }
    }

    /// The state of every network, by name. The settings leave out the
    /// private key.
    pub fn networks(&self) -> Vec<NetworkState> {
        self.lock()
            .networks
            .values_mut()
            .map(|network| {
                let mut settings = without_private_key(&mut network.settings);
                settings.dns = network.dns();
                settings.paths = network.paths();
                settings.route_policy = network.route_policy();
                NetworkState {
                    settings,
                    joined: network.joined,
                    saved: network.saved,
                    instance: network.instance.clone(),
                    failure: network.failure,
                    route_overrides: network.route_overrides.clone(),
                    device_managed: network.managed_id.is_some(),
                }
            })
            .collect()
    }

    /// Stops every network for good and forgets them; later commits and
    /// commands change nothing.
    pub fn shutdown(&self) {
        let _write = self.publication.write();
        let mut inner = self.lock();
        inner.closed = true;
        for (_, mut network) in std::mem::take(&mut inner.networks) {
            network.stop(&self.claims, &self.names);
        }
        inner.keys.clear();
        inner.dns_all = None;
    }

    /// Adopts `settings` for its network (the later writer wins) and starts
    /// it if it is joined and changed.
    fn put(
        &self,
        inner: &mut Inner,
        mut settings: MeshSettings,
        saved: bool,
        managed_id: Option<String>,
    ) {
        let name = settings.network_name.clone();
        let Inner {
            networks,
            keys,
            dns_all,
            next_order,
            ..
        } = inner;
        match networks.get_mut(&name) {
            Some(network) => {
                network.saved |= saved;
                settings.retain_address_allocations_from(&network.settings);
                // A new configured value for the paths or the policy
                // replaces the local override; the same value keeps it.
                let paths_changed = network.settings.paths != settings.paths;
                let policy_changed = network.settings.route_policy != settings.route_policy;
                // A network stopped for its device ID starts again once a
                // profile or `mesh_save_network` adopts it as it is. The
                // snapshot reads display-only settings from here.
                // Changing them, the paths or the policy alone keeps the
                // running network, which takes the latter two hot.
                if same_but_labels(&network.settings, &settings)
                    && network.failure != Some(Failure::InstanceIdChanged)
                {
                    network.settings.copy_display_settings_from(&settings);
                    network.settings.paths.clone_from(&settings.paths);
                    network.settings.route_policy = settings.route_policy;
                    if paths_changed {
                        network.paths_override = None;
                    }
                    if policy_changed {
                        network.policy_override = None;
                    }
                    if let Some(instance) = &network.instance {
                        instance.set_paths(network.paths());
                        instance.set_route_policy(network.route_policy());
                    }
                    return;
                }
                // The old instance gives way once the new one has joined
                // the claims, so that its addresses never fall to the
                // rules in between.
                let old = network.instance.take();
                let old_owner = std::mem::take(&mut network.owner);
                let old_generation = network.name_generation.take();
                // A new key in the settings replaces the one made before.
                if settings.private_key.is_some() {
                    keys.remove(&name);
                }
                network.settings = settings;
                // The local paths stay while the configured list is
                // unchanged and the new settings still accept them; the
                // local policy stays while the configured policy is
                // unchanged.
                if paths_changed
                    || network
                        .paths_override
                        .as_ref()
                        .is_some_and(|paths| !crate::config::paths_fit(paths, &network.settings))
                {
                    network.paths_override = None;
                }
                if policy_changed {
                    network.policy_override = None;
                }
                network.failure = None;
                if network.joined {
                    self.start(keys, network);
                }
                if let Some(generation) = old_generation {
                    self.names.remove(network.name_place(), generation);
                }
                if let Some(old) = old {
                    old.retire();
                    self.claims.release(&old_owner);
                }
            }
            None => {
                let mut network = Network {
                    settings,
                    instance: None,
                    failure: None,
                    joined: true,
                    saved,
                    dns_override: if managed_id.is_none() {
                        dns_all.clone()
                    } else {
                        None
                    },
                    paths_override: None,
                    policy_override: None,
                    managed_id,
                    route_overrides: Vec::new(),
                    order: *next_order,
                    name_generation: None,
                    owner: String::new(),
                };
                *next_order += 1;
                self.start(keys, &mut network);
                networks.insert(name, network);
            }
        }
    }

    /// Starts `network` on the engine's runtime with its static key.
    fn start(&self, keys: &mut BTreeMap<String, KeyPair>, network: &mut Network) {
        let settings = &network.settings;
        let key = match &settings.private_key {
            Some(private) => KeyPair::from_private_ref(private),
            None if settings.kind == NetworkKind::Managed => {
                network.failure = Some(Failure::PrivateKeyRequired);
                return;
            }
            None => match keys.get(&settings.network_name) {
                Some(key) => key.clone(),
                None => match KeyPair::generate(&SystemRandom::new()) {
                    Ok(key) => {
                        keys.insert(settings.network_name.clone(), key.clone());
                        key
                    }
                    Err(_) => {
                        network.failure = Some(Failure::Stopped);
                        return;
                    }
                },
            },
        };
        let instance = Instance::with_key(settings.clone(), key, Some(self.runtime.clone()));
        // Its virtual subnets are routed to it at once, and no other
        // network may claim them.
        let order = self.owners.fetch_add(1, Ordering::Relaxed);
        let owner = format!("{order}/{}", settings.network_name);
        self.claims.join(
            &owner,
            settings.kind == NetworkKind::Managed,
            &settings.virtual_subnets(),
        );
        instance.set_route_overrides(network.route_overrides.clone());
        let dns = network.dns();
        let scope = network.dns_scope(&dns);
        instance.set_dns(dns);
        instance.set_paths(network.paths());
        instance.set_route_policy(network.route_policy());
        instance.start();
        let place = network.name_place();
        self.names.register(place, order, instance.state().0, scope);
        network.name_generation = Some(order);
        self.runtime.spawn(follow_claims(
            Arc::downgrade(&instance),
            owner.clone(),
            self.claims.clone(),
            self.machine.subscribe(),
            self.foreign.subscribe(),
            self.publication.clone(),
            Published {
                book: self.names.clone(),
                place,
                instance: order,
            },
        ));
        network.failure = None;
        network.instance = Some(instance);
        network.owner = owner;
    }
}

/// The network name of an owner in [`HostRoutes`] (`<number>/<name>`).
fn network_of(owner: &str) -> &str {
    owner.split_once('/').map_or(owner, |(_, name)| name)
}

/// Releases an owner's claims, and takes its names out of the book,
/// however its task ends.
struct Release {
    publication: Arc<Publication>,
    claims: HostRoutes,
    owner: String,
    names: Published,
}

impl Drop for Release {
    fn drop(&mut self) {
        let _read = self.publication.read();
        self.claims.release(&self.owner);
        self.names
            .book
            .remove(self.names.place, self.names.instance);
    }
}

/// Where an instance publishes its names: its network's place in the
/// book, and its own number there.
#[derive(Clone)]
struct Published {
    book: NameBook,
    place: Place,
    instance: u64,
}

/// Keeps one instance's part of the shared claims current until it
/// retires: it claims the advertised subnets its driver routes while it
/// runs, and it sees as this machine's networks the interfaces' networks
/// and whatever the other networks hold, so that its driver refuses those
/// as local (spec §15.4). Runs again whenever its driver's snapshot, its
/// state, the others' claims or the interfaces' networks change; a change
/// it caused itself settles at once.
async fn follow_claims(
    instance: Weak<Instance>,
    owner: String,
    claims: HostRoutes,
    mut machine: watch::Receiver<Option<Vec<IpNet>>>,
    mut foreign: watch::Receiver<Vec<HostSource>>,
    publication: Arc<Publication>,
    names: Published,
) {
    let _release = Release {
        publication: publication.clone(),
        claims: claims.clone(),
        owner: owner.clone(),
        names: names.clone(),
    };
    let (mut snapshots, mut changes) = match instance.upgrade() {
        Some(instance) => (instance.snapshot(), instance.changes()),
        None => return,
    };
    let mut others = claims.subscribe();
    // What the last round claimed with, so that a snapshot that changed
    // something else (most do: counters, latencies) claims nothing anew.
    let mut last_wanted: Option<Vec<IpNet>> = None;
    // The shared claims or this machine's networks changed since the
    // instance was last told its local networks.
    let mut look = true;
    loop {
        {
            let _read = publication.read();
            let Some(instance) = instance.upgrade() else {
                return;
            };
            if instance.is_retired() {
                return;
            }
            // Nothing is claimed before this machine's networks were read,
            // nor while no driver runs.
            let running = instance.state().0;
            let wanted = {
                let snapshot = snapshots.borrow_and_update();
                names
                    .book
                    .publish(names.place, names.instance, running, snapshot.names.clone());
                let routes: &[IpNet] = if running && snapshot.local_networks_read {
                    &snapshot.system_routes
                } else {
                    &[]
                };
                (last_wanted.as_deref() != Some(routes)).then(|| routes.to_vec())
            };
            if look || wanted.is_some() {
                // A change of the others' claims not handled yet still
                // calls for a new look at them, after this claim.
                look |= others.has_changed().unwrap_or(false);
                others.mark_unchanged();
                let wanted = wanted.unwrap_or_else(|| last_wanted.clone().unwrap_or_default());
                claims.claim(&owner, &wanted);
                last_wanted = Some(wanted);
            }
            if look {
                let local = machine.borrow_and_update().clone().map(|mut networks| {
                    networks.extend(claims.others(&owner));
                    networks
                });
                instance.set_local_networks(local);
                instance.set_foreign_routes(host::routes(&foreign.borrow_and_update()));
                look = false;
            }
        }
        tokio::select! {
            changed = snapshots.changed() => if changed.is_err() { return },
            changed = changes.changed() => if changed.is_err() { return },
            _ = others.changed() => look = true,
            _ = machine.changed() => look = true,
            _ = foreign.changed() => look = true,
        }
    }
}

fn is_managed(inner: &Inner, name: &str) -> bool {
    inner
        .networks
        .get(name)
        .is_some_and(|row| row.managed_id.is_some())
}

fn overlapping_managed(inner: &Inner, settings: &MeshSettings) -> bool {
    inner
        .networks
        .values()
        .any(|network| network.managed_id.is_some() && overlapping_virtual(settings, network))
}

fn overlapping_virtual(settings: &MeshSettings, network: &Network) -> bool {
    network.instance.is_some()
        && settings.virtual_subnets().iter().any(|subnet| {
            network
                .settings
                .virtual_subnets()
                .iter()
                .any(|other| subnet.overlaps(other))
        })
}

/// Left networks and networks without an explicit device identity do not
/// constrain the identity of a newly adopted network.
fn different_instance_id(settings: &MeshSettings, network: &Network) -> bool {
    network
        .instance
        .as_ref()
        .is_some_and(|instance| !instance.is_retired())
        && settings
            .instance_id
            .as_ref()
            .zip(network.settings.instance_id.as_ref())
            .is_some_and(|(wanted, current)| wanted != current)
}

/// Whether another network that has an instance now carries another
/// device ID than `settings`. A network that is left, or stopped for its
/// ID, does not count: it runs under no identity. A network configured
/// without an ID, of either kind, conflicts with none: the node then has
/// a random one for that network only.
fn conflicting_instance_id(inner: &Inner, settings: &MeshSettings) -> bool {
    inner.networks.iter().any(|(name, network)| {
        *name != settings.network_name && different_instance_id(settings, network)
    })
}

/// A copy of `settings` without the private key, which is never copied:
/// its box is set aside while the rest is cloned, then put back.
fn without_private_key(settings: &mut MeshSettings) -> MeshSettings {
    let key = settings.private_key.take();
    let copy = settings.clone();
    settings.private_key = key;
    copy
}

fn remove(inner: &mut Inner, claims: &HostRoutes, names: &NameBook, name: &str) {
    if let Some(mut network) = inner.networks.remove(name) {
        network.stop(claims, names);
    }
    inner.keys.remove(name);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MeshConfig;
    use serde_json::json;

    fn settings(name: &str, address: &str, kind: &str) -> MeshSettings {
        let config: MeshConfig = serde_json::from_value(json!({
            "config_version": 1,
            "network": {"name": name, "secret": "s3cr3t", "kind": kind},
            "node": {"address": address, "role": "access"},
            "peers": [{"server": "127.0.0.1", "port": 1}],
        }))
        .unwrap();
        config.validate().unwrap()
    }

    /// A runtime that is never driven: drivers spawned on it never run, so
    /// the tests open no socket.
    fn registry() -> (tokio::runtime::Runtime, Registry) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let registry = Registry::new(runtime.handle().clone());
        (runtime, registry)
    }

    fn found(registry: &Registry, settings: &MeshSettings) -> Arc<Instance> {
        registry
            .instance(&settings.network_name, settings)
            .expect("the network runs")
    }

    fn with_id(name: &str, address: &str, id: &str) -> MeshSettings {
        let mut settings = settings(name, address, "legacy");
        settings.instance_id = Some(id.into());
        settings
    }

    fn state(registry: &Registry, name: &str) -> NetworkState {
        registry
            .networks()
            .into_iter()
            .find(|network| network.settings.network_name == name)
            .expect("the registry knows the network")
    }

    #[test]
    fn platform_route_capture_includes_managed_advertisements_before_replacement() {
        use super::super::control;
        let (_runtime, registry) = registry();
        let mut managed = settings("managed", "10.147.0.2/24", "managed");
        managed.instance_id = Some("device-1".into());
        managed.private_key = Some(Box::new(zeroize::Zeroizing::new([7; 32])));
        managed.native_keys = Some(Vec::new());
        let (epoch, _) = registry.managed_generation().unwrap();
        let apply = |revision, request_id: &str, settings: MeshSettings| {
            registry
                .apply_managed(ManagedApply {
                    epoch: epoch.clone(),
                    expected_revision: revision,
                    owner: "owner".into(),
                    request_id: request_id.into(),
                    retire: false,
                    networks: vec![("managed-id".into(), settings)],
                })
                .unwrap();
        };
        apply(0, "initial", managed.clone());
        let advertised = IpNet::parse("172.16.80.0/24").unwrap();
        {
            let inner = registry.lock();
            let owner = &inner.networks.get("managed").unwrap().owner;
            assert_eq!(
                registry.claims.claim(owner, &[advertised]),
                vec![advertised]
            );
        }
        let destination = "172.16.80.5".parse().unwrap();
        assert!(registry.route_for(destination).unwrap().1.is_some());

        let mut installed = Vec::new();
        let status = control::answer_with_managed_routes(
            control::parse(br#"{"cmd":"mesh_status"}"#).unwrap(),
            |_| Some(&registry),
            |managed| {
                installed.extend_from_slice(managed);
                Ok(())
            },
        );
        assert_eq!(
            status["tunnel"]["routes"],
            json!(["10.147.0.0/24", "172.16.80.0/24"])
        );
        assert!(installed.contains(&advertised));

        managed.address = IpNet::parse("10.149.0.2/24").unwrap();
        apply(1, "replace", managed);
        assert!(registry.route_for(destination).is_none());
        assert!(installed.iter().any(|prefix| prefix.contains(destination)));
    }

    #[test]
    fn a_profile_cannot_restore_a_saved_network_over_a_managed_range() {
        let (_runtime, registry) = registry();
        let saved = with_id("saved", "10.147.0.2/24", "device-1");
        registry.save(saved.clone()).unwrap();
        let previous = with_id("prior-profile", "10.148.0.2/24", "device-2");
        registry.commit(vec![previous.clone()]).unwrap();
        assert_eq!(
            state(&registry, "saved").failure,
            Some(Failure::InstanceIdChanged)
        );
        registry.commit(Vec::new()).unwrap();

        let mut managed = settings("managed", "10.147.0.3/24", "managed");
        managed.instance_id = Some("device-1".into());
        managed.private_key = Some(Box::new(zeroize::Zeroizing::new([7; 32])));
        managed.native_keys = Some(Vec::new());
        let (epoch, expected_revision) = registry.managed_generation().unwrap();
        registry
            .apply_managed(ManagedApply {
                epoch,
                expected_revision,
                owner: "owner".into(),
                request_id: "first".into(),
                retire: false,
                networks: vec![("managed-id".into(), managed)],
            })
            .unwrap();

        let restores_saved = with_id("new-profile", "10.149.0.2/24", "device-1");
        assert_eq!(
            registry.commit(vec![restores_saved]),
            Err(RegistryError::ManagedOwnerConflict)
        );
        assert_eq!(
            state(&registry, "saved").failure,
            Some(Failure::InstanceIdChanged)
        );
        assert!(!registry
            .networks()
            .iter()
            .any(|row| row.settings.network_name == "new-profile"));
        assert_eq!(
            registry
                .network_for("10.147.0.4".parse().unwrap())
                .as_deref(),
            Some("managed")
        );
    }

    #[test]
    fn a_profile_with_a_new_device_id_stops_saved_networks_of_the_old_one() {
        let (_runtime, registry) = registry();
        let mut saved = with_id("lab", "10.147.0.2/24", "device-1");
        let home = with_id("home", "10.147.1.2/24", "device-1");
        registry.save(saved.clone()).unwrap();
        registry.save(home.clone()).unwrap();
        let old = found(&registry, &saved);
        let old_home = found(&registry, &home);
        let office = with_id("office", "10.146.0.2/24", "device-2");
        registry.commit(vec![office.clone()]).unwrap();
        // Both kept, neither run under a second identity, and told apart
        // from a network the user left.
        assert!(old.is_retired() && old_home.is_retired());
        for name in ["lab", "home"] {
            let network = state(&registry, name);
            assert!(network.joined && network.instance.is_none());
            assert_eq!(network.failure, Some(Failure::InstanceIdChanged));
        }
        assert_eq!(Failure::InstanceIdChanged.code(), "instance_id_changed");
        assert!(registry.instance("lab", &saved).is_err());
        found(&registry, &office);
        // Joining it as it is would run a second identity.
        assert_eq!(registry.join("lab"), Err(RegistryError::InstanceIdMismatch));
        // Saved again with the current ID, it runs.
        saved.instance_id = Some("device-2".into());
        registry.save(saved.clone()).unwrap();
        found(&registry, &saved);
        registry.join("lab").unwrap();
        // A saved network of the same ID is not touched by a commit.
        let lab = found(&registry, &saved);
        registry.commit(vec![office]).unwrap();
        assert!(!lab.is_retired());
        // A profile of the old ID again: the network of that ID runs again,
        // the other one stops.
        registry
            .commit(vec![with_id("office", "10.146.0.2/24", "device-1")])
            .unwrap();
        found(&registry, &home);
        assert!(lab.is_retired());
        assert_eq!(
            state(&registry, "lab").failure,
            Some(Failure::InstanceIdChanged)
        );
    }

    #[test]
    fn a_profile_listing_a_stopped_network_as_it_is_starts_it() {
        let (_runtime, registry) = registry();
        let lab = with_id("lab", "10.147.0.2/24", "device-1");
        registry.save(lab.clone()).unwrap();
        registry
            .commit(vec![with_id("office", "10.146.0.2/24", "device-2")])
            .unwrap();
        assert!(registry.instance("lab", &lab).is_err());
        registry.commit(vec![lab.clone()]).unwrap();
        found(&registry, &lab);
    }

    #[test]
    fn a_profile_without_a_device_id_leaves_saved_networks_running() {
        let (_runtime, registry) = registry();
        let lab = with_id("lab", "10.147.0.2/24", "device-1");
        registry.save(lab.clone()).unwrap();
        let running = found(&registry, &lab);
        registry
            .commit(vec![settings("office", "10.146.0.2/24", "legacy")])
            .unwrap();
        assert!(!running.is_retired());
        registry.commit(Vec::new()).unwrap();
        assert!(!running.is_retired());
    }

    #[test]
    fn a_network_without_a_device_id_conflicts_with_none() {
        let (_runtime, registry) = registry();
        let lab = with_id("lab", "10.147.0.2/24", "device-1");
        registry.save(lab.clone()).unwrap();
        let office = settings("office", "10.146.0.2/24", "legacy");
        registry.commit(vec![office.clone()]).unwrap();
        found(&registry, &lab);
        found(&registry, &office);
        // Both run: commands on either, and a new network of either kind,
        // are not refused for the ID.
        registry.join("lab").unwrap();
        registry.join("office").unwrap();
        registry
            .save(settings("home", "10.147.1.2/24", "legacy"))
            .unwrap();
        registry
            .save(with_id("garage", "10.147.2.2/24", "device-1"))
            .unwrap();
        assert_eq!(
            registry.save(with_id("shed", "10.147.3.2/24", "device-2")),
            Err(RegistryError::InstanceIdMismatch)
        );
    }

    #[test]
    fn a_saved_network_without_a_device_id_keeps_running_under_any_profile() {
        let (_runtime, registry) = registry();
        let home = settings("home", "10.147.1.2/24", "legacy");
        registry.save(home.clone()).unwrap();
        let running = found(&registry, &home);
        registry
            .commit(vec![with_id("office", "10.146.0.2/24", "device-2")])
            .unwrap();
        assert!(!running.is_retired());
        assert_eq!(state(&registry, "home").failure, None);
        registry
            .commit(vec![with_id("office", "10.146.0.2/24", "device-3")])
            .unwrap();
        assert!(Arc::ptr_eq(&running, &found(&registry, &home)));
    }

    #[test]
    fn only_running_networks_count_for_the_device_id() {
        let (_runtime, registry) = registry();
        let lab = with_id("lab", "10.147.0.2/24", "device-1");
        registry.save(lab.clone()).unwrap();
        registry.leave("lab").unwrap();
        // A left network runs under no identity: another ID is taken.
        let home = with_id("home", "10.147.1.2/24", "device-2");
        registry.save(home.clone()).unwrap();
        found(&registry, &home);
        // Joining the left one now would run two identities.
        assert_eq!(registry.join("lab"), Err(RegistryError::InstanceIdMismatch));
        assert!(!state(&registry, "lab").joined);
        registry.leave("home").unwrap();
        registry.join("lab").unwrap();
        found(&registry, &lab);
    }

    #[test]
    fn an_address_is_routed_to_the_joined_network_that_holds_it() {
        let (_runtime, registry) = registry();
        let office = settings("office", "10.157.0.2/24", "legacy");
        let lab = settings("lab", "10.157.0.130/25", "legacy");
        let address = |text: &str| text.parse::<IpAddr>().unwrap();
        assert_eq!(registry.network_for(address("10.157.0.9")), None);
        registry.commit(vec![office.clone(), lab.clone()]).unwrap();
        assert_eq!(
            registry.network_for(address("10.157.0.9")).as_deref(),
            Some("office")
        );
        // The more specific route wins.
        assert_eq!(
            registry.network_for(address("10.157.0.200")).as_deref(),
            Some("lab")
        );
        assert_eq!(registry.network_for(address("10.158.0.1")), None);
        assert_eq!(registry.network_for(address("fd00::1")), None);
        // The drivers never run here: a joined network's virtual subnet is
        // routed to it all the same, and fails there rather than going on
        // to the rules. A left network routes nothing.
        registry.leave("lab").unwrap();
        assert_eq!(
            registry.network_for(address("10.157.0.200")).as_deref(),
            Some("office")
        );
        registry.leave("office").unwrap();
        assert_eq!(registry.network_for(address("10.157.0.9")), None);
    }

    #[test]
    fn a_network_keeps_its_place_among_the_names_when_it_starts_again() {
        let (_runtime, registry) = registry();
        registry
            .commit(vec![
                settings("office", "10.157.0.2/24", "legacy"),
                settings("lab", "10.158.0.2/24", "legacy"),
            ])
            .unwrap();
        let order = |name: &str| registry.lock().networks[name].order;
        assert_eq!((order("office"), order("lab")), (0, 1));
        // Changed settings start a new instance; so do a leave and a join.
        registry
            .commit(vec![
                settings("office", "10.157.0.3/24", "legacy"),
                settings("lab", "10.158.0.2/24", "legacy"),
            ])
            .unwrap();
        registry.leave("lab").unwrap();
        registry.join("lab").unwrap();
        assert_eq!((order("office"), order("lab")), (0, 1));
        // A network added later comes after them.
        registry
            .save(settings("branch", "10.159.0.2/24", "legacy"))
            .unwrap();
        assert_eq!(order("branch"), 2);
    }

    #[test]
    fn a_running_network_publishes_its_names_until_it_retires() {
        use crate::dns::{DnsSettings, Names, NetworkView};
        use crate::driver::Snapshot;
        use crate::secure::noise::KeyPair;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let claims = HostRoutes::reclaiming();
        let publication = Arc::new(Publication::default());
        let (machine, _) = watch::channel(None);
        let (foreign, _) = watch::channel(Vec::new());
        let book = NameBook::default();
        let settings = settings("office", "10.157.0.2/24", "legacy");
        let key = KeyPair::generate(&SystemRandom::new()).unwrap();
        let instance = Instance::with_key(settings.clone(), key, None);
        claims.join("3/office", false, &settings.virtual_subnets());
        runtime.spawn(follow_claims(
            Arc::downgrade(&instance),
            "3/office".to_owned(),
            claims.clone(),
            machine.subscribe(),
            foreign.subscribe(),
            publication.clone(),
            Published {
                book: book.clone(),
                place: Place::new(false, 0),
                instance: 3,
            },
        ));
        let settle = || {
            runtime.block_on(async {
                for _ in 0..20 {
                    tokio::task::yield_now().await;
                }
            })
        };
        let names = Arc::new(Names::build(
            &DnsSettings {
                enabled: true,
                suffix: "office.internal".to_owned(),
                ..DnsSettings::default()
            },
            &NetworkView {
                virtual_subnets: &settings.virtual_subnets(),
                host_groups: &[],
                local_addresses: &settings.local_addresses(),
                own_hostname: None,
                members: &[],
            },
        ));
        book.register(
            Place::new(false, 0),
            3,
            false,
            Some(names.query_scope().clone()),
        );
        settle();
        // Not running: no names.
        assert!(book.match_domains().is_empty());
        instance.pretend(Snapshot {
            names: Some(names),
            ..Snapshot::default()
        });
        settle();
        assert_eq!(book.match_domains()[0], "office.internal");
        instance.retire();
        settle();
        assert!(book.match_domains().is_empty());
    }

    #[test]
    fn the_configured_dns_scope_follows_the_joined_network() {
        let (_runtime, registry) = registry();
        let mut office = with_id("office", "10.157.0.2/24", "device-1");
        office.dns.enabled = true;
        office.dns.suffix = "office.internal".into();
        registry.save(office.clone()).unwrap();
        assert_eq!(registry.dns_domains()[0], "office.internal");
        assert_eq!(
            registry.names().lookup("printer.office.internal"),
            Some(Vec::new())
        );

        let dns = |enabled| DnsOverride {
            enabled,
            suffix: None,
        };
        registry.set_dns(Some("office"), dns(false)).unwrap();
        assert!(registry.dns_domains().is_empty());
        assert_eq!(registry.names().lookup("printer.office.internal"), None);
        registry.set_dns(Some("office"), dns(true)).unwrap();
        assert_eq!(registry.dns_domains()[0], "office.internal");

        registry.leave("office").unwrap();
        assert!(registry.dns_domains().is_empty());
        registry.join("office").unwrap();
        assert_eq!(registry.dns_domains()[0], "office.internal");
        registry
            .commit(vec![with_id("other", "10.158.0.2/24", "device-2")])
            .unwrap();
        assert!(registry.dns_domains().is_empty());

        office.instance_id = Some("device-2".into());
        registry.save(office).unwrap();
        assert_eq!(registry.dns_domains()[0], "office.internal");
        registry.remove("office").unwrap();
        assert!(registry.dns_domains().is_empty());
    }

    #[test]
    fn a_refused_start_releases_the_configured_dns_scope() {
        let (_runtime, registry) = registry();
        let mut office = settings("office", "10.157.0.2/24", "legacy");
        office.dns.enabled = true;
        office.dns.suffix = "office.internal".into();
        registry.commit(vec![office.clone()]).unwrap();
        assert_eq!(registry.dns_domains()[0], "office.internal");
        office.kind = NetworkKind::Managed;
        registry.commit(vec![office]).unwrap();
        assert_eq!(
            state(&registry, "office").failure,
            Some(Failure::PrivateKeyRequired)
        );
        assert!(registry.dns_domains().is_empty());
    }

    #[test]
    fn networks_split_advertised_subnets_and_see_the_others_as_local() {
        use crate::driver::Snapshot;
        use crate::secure::noise::KeyPair;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let claims = HostRoutes::reclaiming();
        let publication = Arc::new(Publication::default());
        let (machine, _) = watch::channel(None);
        let (foreign, _) = watch::channel(Vec::new());
        let net = |text: &str| IpNet::parse(text).unwrap();
        let address = |text: &str| text.parse::<IpAddr>().unwrap();
        let make = |name: &str, address: &str, kind: &str| {
            let settings = settings(name, address, kind);
            let key = KeyPair::generate(&SystemRandom::new()).unwrap();
            let instance = Instance::with_key(settings.clone(), key, None);
            claims.join(
                name,
                settings.kind == NetworkKind::Managed,
                &settings.virtual_subnets(),
            );
            runtime.spawn(follow_claims(
                Arc::downgrade(&instance),
                name.to_owned(),
                claims.clone(),
                machine.subscribe(),
                foreign.subscribe(),
                publication.clone(),
                Published {
                    book: NameBook::default(),
                    place: Place::new(false, 0),
                    instance: 0,
                },
            ));
            instance
        };
        let settle = || {
            runtime.block_on(async {
                for _ in 0..20 {
                    tokio::task::yield_now().await;
                }
            })
        };
        let routes = |subnets: &[&str]| Snapshot {
            system_routes: subnets.iter().map(|text| net(text)).collect(),
            local_networks_read: true,
            ..Snapshot::default()
        };
        let office = make("office", "10.157.0.2/24", "legacy");
        let lab = make("lab", "10.160.0.2/24", "legacy");
        settle();
        // Not running: nothing is claimed; this machine's networks are
        // not read yet.
        assert_eq!(office.local_networks(), None);
        assert_eq!(
            claims.lookup(address("10.157.0.9")).as_deref(),
            Some("office")
        );
        machine.send_replace(Some(vec![net("192.168.1.0/24")]));
        office.pretend(routes(&["192.168.10.0/24"]));
        settle();
        assert_eq!(claims.held("office"), [net("192.168.10.0/24")]);
        // The first to claim keeps it; the other sees it as local.
        lab.pretend(routes(&["192.168.10.0/24", "172.16.8.0/24"]));
        settle();
        assert_eq!(claims.held("lab"), [net("172.16.8.0/24")]);
        let local = lab.local_networks().unwrap();
        assert!(local.contains(&net("192.168.1.0/24")));
        assert!(local.contains(&net("192.168.10.0/24")));
        assert!(local.contains(&net("10.157.0.0/24")));
        assert_eq!(
            claims.lookup(address("192.168.10.5")).as_deref(),
            Some("office")
        );
        assert_eq!(claims.lookup(address("172.16.8.5")).as_deref(), Some("lab"));
        // A network that is dropped frees its range; a managed one takes a
        // subnet from a legacy one.
        let gone = make("gone", "10.170.0.2/24", "legacy");
        settle();
        assert_eq!(
            claims.lookup(address("10.170.0.9")).as_deref(),
            Some("gone")
        );
        drop(gone);
        settle();
        assert_eq!(claims.lookup(address("10.170.0.9")), None);
        let hq = {
            let settings = settings("hq", "10.170.0.2/24", "legacy");
            let key = KeyPair::generate(&SystemRandom::new()).unwrap();
            let instance = Instance::with_key(settings.clone(), key, None);
            claims.join("hq", true, &settings.virtual_subnets());
            runtime.spawn(follow_claims(
                Arc::downgrade(&instance),
                "hq".to_owned(),
                claims.clone(),
                machine.subscribe(),
                foreign.subscribe(),
                publication.clone(),
                Published {
                    book: NameBook::default(),
                    place: Place::new(false, 0),
                    instance: 0,
                },
            ));
            instance
        };
        settle();
        assert_eq!(claims.lookup(address("10.170.0.9")).as_deref(), Some("hq"));
        hq.pretend(routes(&["192.168.10.0/24"]));
        settle();
        assert_eq!(claims.held("hq"), [net("192.168.10.0/24")]);
        assert!(claims.held("office").is_empty());
        assert!(office
            .local_networks()
            .unwrap()
            .contains(&net("192.168.10.0/24")));
        assert_eq!(
            claims.lookup(address("192.168.10.5")).as_deref(),
            Some("hq")
        );
        // A retired network frees its addresses.
        lab.retire();
        settle();
        assert_eq!(claims.lookup(address("172.16.8.5")), None);
        assert_eq!(claims.lookup(address("10.160.0.9")), None);
        // A subnet freed in the same round as a new snapshot that claims
        // nothing new: the network still looks again at the others, and
        // no longer sees the freed subnet as local.
        office.retire();
        let keeper = make("keeper", "10.190.0.2/24", "legacy");
        keeper.pretend(routes(&["172.16.9.0/24"]));
        let branch = make("branch", "10.180.0.2/24", "legacy");
        settle();
        assert!(branch
            .local_networks()
            .unwrap()
            .contains(&net("192.168.10.0/24")));
        branch.pretend(routes(&["172.16.9.0/24"]));
        // Released at once, as `Network::stop` does, before branch's task
        // runs again.
        hq.retire();
        claims.release("hq");
        settle();
        assert!(claims.held("branch").is_empty());
        assert!(!branch
            .local_networks()
            .unwrap()
            .contains(&net("192.168.10.0/24")));
    }

    #[test]
    fn the_routes_version_changes_only_with_the_routes_and_domains() {
        let (_runtime, registry) = registry();
        let a = [IpNet::parse("10.146.0.0/24").unwrap()];
        let b = [
            IpNet::parse("10.146.0.0/24").unwrap(),
            IpNet::parse("192.168.10.0/24").unwrap(),
        ];
        let domains = ["office.internal".to_string()];
        assert_eq!(registry.routes_version(&[], &[]), 1);
        assert_eq!(registry.routes_version(&[], &[]), 1);
        assert_eq!(registry.routes_version(&a, &[]), 2);
        assert_eq!(registry.routes_version(&a, &[]), 2);
        assert_eq!(registry.routes_version(&b, &[]), 3);
        assert_eq!(registry.routes_version(&a, &[]), 4);
        assert_eq!(registry.routes_version(&a, &domains), 5);
        assert_eq!(registry.routes_version(&a, &domains), 5);
        assert_eq!(registry.routes_version(&a, &[]), 6);
    }

    #[test]
    fn the_same_settings_keep_the_running_network() {
        let (_runtime, registry) = registry();
        let office = settings("office", "10.146.0.2/24", "legacy");
        registry.commit(vec![office.clone()]).unwrap();
        let first = found(&registry, &office);
        registry.commit(vec![office.clone()]).unwrap();
        assert!(Arc::ptr_eq(&first, &found(&registry, &office)));
        assert!(!first.is_retired());
    }

    #[test]
    fn new_external_route_labels_keep_the_running_network() {
        let (_runtime, registry) = registry();
        let office = settings("office", "10.146.1.2/24", "legacy");
        registry.commit(vec![office.clone()]).unwrap();
        let first = found(&registry, &office);
        let mut labelled = office.clone();
        labelled.external_routes = vec![crate::config::ExternalRoute {
            cidr: IpNet::parse("100.100.0.0/16").unwrap(),
            bridge: "bridge-1".into(),
            name: Some("外部网络".into()),
        }];
        registry.commit(vec![labelled.clone()]).unwrap();
        // The same instance serves the new labels, and the snapshot reads
        // them from the network's settings.
        assert!(Arc::ptr_eq(&first, &found(&registry, &labelled)));
        assert!(!first.is_retired());
        assert_eq!(
            state(&registry, "office").settings.external_routes,
            labelled.external_routes
        );
        // Any other change still builds the network again.
        let mut moved = labelled.clone();
        moved.mtu -= 1;
        registry.commit(vec![moved.clone()]).unwrap();
        assert!(first.is_retired());
        assert!(!Arc::ptr_eq(&first, &found(&registry, &moved)));
    }

    #[test]
    fn outbounds_of_the_old_labels_keep_their_network_after_a_save() {
        let (_runtime, registry) = registry();
        let a = settings("office", "10.146.2.2/24", "legacy");
        registry.commit(vec![a.clone()]).unwrap();
        let first = found(&registry, &a);
        let mut b = a.clone();
        b.external_routes = vec![crate::config::ExternalRoute {
            cidr: IpNet::parse("100.100.0.0/16").unwrap(),
            bridge: "bridge-1".into(),
            name: None,
        }];
        registry.save(b.clone()).unwrap();
        // Outbounds of the profile as it was adopted still connect, and so
        // do those built with the saved labels.
        assert!(Arc::ptr_eq(
            &first,
            &registry.instance("office", &a).unwrap()
        ));
        assert!(Arc::ptr_eq(
            &first,
            &registry.instance("office", &b).unwrap()
        ));
        assert!(!first.is_retired());
    }

    #[test]
    fn new_region_info_keeps_the_running_network() {
        let (_runtime, registry) = registry();
        let office = settings("office", "10.146.2.2/24", "legacy");
        registry.commit(vec![office.clone()]).unwrap();
        let first = found(&registry, &office);
        let mut labelled = office.clone();
        labelled.region_info = Some(crate::config::RegionInfo {
            code: "eu".into(),
            directory: vec![crate::config::RegionEntry {
                code: "ap".into(),
                subnet: IpNet::parse("10.150.0.0/16").unwrap(),
            }],
            border_addresses: vec!["10.146.2.1".parse().unwrap()],
        });
        registry.commit(vec![labelled.clone()]).unwrap();
        assert!(Arc::ptr_eq(&first, &found(&registry, &labelled)));
        assert!(!first.is_retired());
        assert_eq!(
            state(&registry, "office").settings.region_info,
            labelled.region_info
        );
        // Any other change still builds the network again.
        let mut moved = labelled.clone();
        moved.mtu -= 1;
        registry.commit(vec![moved.clone()]).unwrap();
        assert!(first.is_retired());
    }

    #[test]
    fn refreshing_or_omitting_address_evidence_keeps_the_running_network_and_routes() {
        use crate::address_allocations::AddressAllocationsConfig;
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        let (_runtime, registry) = registry();
        let mut office = settings("office", "10.146.2.2/24", "managed");
        let key = Box::new(zeroize::Zeroizing::new([7; 32]));
        office.native_keys = Some(vec![KeyPair::from_private_ref(&key).public()]);
        office.private_key = Some(key);
        let at = |seconds| UNIX_EPOCH + Duration::from_secs(seconds);
        let with_evidence = |now: SystemTime| {
            let section: AddressAllocationsConfig = serde_json::from_value(json!({
                "subnet": "10.146.2.0/24",
                "valid_until": 700,
                "entries": [{"address": "10.146.2.2", "allocated": true}],
            }))
            .unwrap();
            let mut settings = office.clone();
            settings.address_allocations = Some(Arc::new(
                section
                    .validate(settings.kind, settings.address, now)
                    .unwrap(),
            ));
            settings
        };
        registry.commit(vec![office.clone()]).unwrap();
        let first = found(&registry, &office);
        let routes = registry.tunnel_routes();
        let accepted = with_evidence(at(600));
        for settings in [
            accepted.clone(),
            with_evidence(at(610)),
            with_evidence(at(701)),
        ] {
            registry.commit(vec![settings.clone()]).unwrap();
            assert!(Arc::ptr_eq(&first, &found(&registry, &settings)));
            assert!(!first.is_retired());
            assert_eq!(registry.tunnel_routes(), routes);
            let reported = state(&registry, "office").settings;
            assert!(Arc::ptr_eq(
                reported.address_allocations.as_ref().unwrap(),
                accepted.address_allocations.as_ref().unwrap(),
            ));
        }
        let evidence = accepted.address_allocations.as_ref().unwrap();
        assert_eq!(evidence.allocated(office.address.address(), at(701)), None);
        assert_eq!(evidence.allocated(office.address.address(), at(699)), None);
        registry.commit(vec![office.clone()]).unwrap();
        assert!(Arc::ptr_eq(&first, &found(&registry, &office)));
        assert_eq!(registry.tunnel_routes(), routes);
        assert!(state(&registry, "office")
            .settings
            .address_allocations
            .is_none());
    }

    #[test]
    fn changed_settings_replace_the_network_and_keep_its_key() {
        let (_runtime, registry) = registry();
        let old = settings("office", "10.147.0.2/24", "legacy");
        let new = settings("office", "10.147.0.3/24", "legacy");
        registry.commit(vec![old.clone()]).unwrap();
        let first = found(&registry, &old);
        registry.commit(vec![new.clone()]).unwrap();
        let second = found(&registry, &new);
        assert!(first.is_retired());
        assert_eq!(first.state(), (false, Some(Failure::Replaced)));
        // The same network keeps its key across the restart (spec §8.1).
        assert_eq!(first.static_public_key(), second.static_public_key());
        // An outbound still built with the old settings gets nothing.
        assert!(registry.instance("office", &old).is_err());
    }

    #[test]
    fn building_a_draft_starts_nothing() {
        let (_runtime, registry) = registry();
        let office = settings("office", "10.148.0.2/24", "legacy");
        registry.commit(vec![office.clone()]).unwrap();
        let running = found(&registry, &office);
        let draft = settings("office", "10.148.0.9/24", "legacy");
        let error = registry
            .instance("office", &draft)
            .err()
            .expect("a draft gets no instance");
        assert_eq!(error.kind(), io::ErrorKind::NotConnected);
        assert!(!running.is_retired());
        assert!(registry.instance("elsewhere", &draft).is_err());
    }

    #[test]
    fn a_network_the_profile_drops_stops_unless_saved() {
        let (_runtime, registry) = registry();
        let office = settings("office", "10.149.0.2/24", "legacy");
        let home = settings("home", "10.150.0.2/24", "legacy");
        registry.commit(vec![office.clone()]).unwrap();
        registry.save(home.clone()).unwrap();
        let first = found(&registry, &office);
        registry.commit(Vec::new()).unwrap();
        assert!(first.is_retired());
        assert!(registry.instance("office", &office).is_err());
        // Kept by mesh_save_network.
        assert!(registry.instance("home", &home).is_ok());
        // A network that comes back keeps its key.
        registry.commit(vec![office.clone()]).unwrap();
        assert_eq!(
            first.static_public_key(),
            found(&registry, &office).static_public_key()
        );
        // Removed with mesh_remove_network, it gets a new one.
        registry.remove("office").unwrap();
        registry.commit(vec![office.clone()]).unwrap();
        assert_ne!(
            first.static_public_key(),
            found(&registry, &office).static_public_key()
        );
    }

    #[test]
    fn the_first_of_two_networks_with_one_name_counts() {
        let (_runtime, registry) = registry();
        let first = settings("office", "10.155.0.2/24", "legacy");
        let second = settings("office", "10.155.0.3/24", "legacy");
        registry
            .commit(vec![first.clone(), second.clone()])
            .unwrap();
        let running = found(&registry, &first);
        assert!(!running.is_retired());
        assert!(registry.instance("office", &second).is_err());
    }

    #[test]
    fn a_left_network_stays_left_until_joined() {
        let (_runtime, registry) = registry();
        let office = settings("office", "10.151.0.2/24", "legacy");
        registry.commit(vec![office.clone()]).unwrap();
        let first = found(&registry, &office);
        registry.leave("office").unwrap();
        assert!(first.is_retired());
        registry.commit(vec![office.clone()]).unwrap();
        assert!(registry.instance("office", &office).is_err());
        assert!(!registry.networks()[0].joined);
        registry.join("office").unwrap();
        let again = found(&registry, &office);
        assert_eq!(first.static_public_key(), again.static_public_key());
        assert_eq!(registry.leave("other"), Err(RegistryError::NotFound));
    }

    #[test]
    fn the_later_writer_wins() {
        let (_runtime, registry) = registry();
        let profile = settings("office", "10.152.0.2/24", "legacy");
        let saved = settings("office", "10.152.0.3/24", "legacy");
        registry.commit(vec![profile.clone()]).unwrap();
        registry.save(saved.clone()).unwrap();
        assert!(registry.instance("office", &profile).is_err());
        assert!(registry.instance("office", &saved).is_ok());
        registry.commit(vec![profile.clone()]).unwrap();
        assert!(registry.instance("office", &profile).is_ok());
        assert!(registry.instance("office", &saved).is_err());
    }

    #[test]
    fn a_managed_network_without_its_key_does_not_start() {
        let (_runtime, registry) = registry();
        let office = settings("office", "10.153.0.2/24", "managed");
        registry.commit(vec![office.clone()]).unwrap();
        let state = &registry.networks()[0];
        assert!(state.instance.is_none());
        assert_eq!(state.failure, Some(Failure::PrivateKeyRequired));
        assert_eq!(Failure::PrivateKeyRequired.code(), "private_key_required");
        assert!(registry.instance("office", &office).is_err());
        // mesh_save_network refuses it outright.
        let other = settings("other", "10.153.1.2/24", "managed");
        assert_eq!(registry.save(other), Err(RegistryError::PrivateKeyRequired));
        assert_eq!(registry.networks().len(), 1);
    }

    #[test]
    fn the_reported_settings_leave_out_the_private_key() {
        let (_runtime, registry) = registry();
        let mut office = settings("office", "10.156.0.2/24", "legacy");
        office.private_key = Some(Box::new(zeroize::Zeroizing::new([7; 32])));
        registry.commit(vec![office.clone()]).unwrap();
        assert!(registry.networks()[0].settings.private_key.is_none());
        assert!(registry.instance("office", &office).is_ok());
    }

    #[test]
    fn a_shut_down_registry_stops_everything() {
        let (_runtime, registry) = registry();
        let office = settings("office", "10.154.0.2/24", "legacy");
        registry.commit(vec![office.clone()]).unwrap();
        let first = found(&registry, &office);
        registry.shutdown();
        assert!(first.is_retired());
        assert!(registry.networks().is_empty());
        assert_eq!(registry.commit(vec![office]), Err(RegistryError::Closed));
        assert!(registry.networks().is_empty());
        assert_eq!(registry.join("office"), Err(RegistryError::Closed));
    }
}
