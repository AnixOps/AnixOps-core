use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;

use mesh_bridge::apply::ForwardingGuard;
use mesh_bridge::legacy_apply::{self, PendingReplacement};
use mesh_bridge::legacy_rules;
use outbound_mesh::legacy_forwarding::wire::{Authority, DecodedPair};
use outbound_mesh::legacy_forwarding::{Interface, Network, NetworkOrigin, RoutePlan};
use outbound_mesh::status::{ApplyError, ManagedNetwork};
use outbound_mesh::IpNet;
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};

use super::legacy_host::HostPolicy;
use super::legacy_observation::{LiveObservation, MigrationAdvertisement};
use super::{lock, Bridging, ManagedMesh};

/// Access is serialized with the managed configuration replacement task.
/// A prepared generation is accepted only after retiring the preceding
/// host and driver state and applying its accompanying network settings.
#[derive(Default)]
pub(super) struct MigrationState {
    last: u64,
    current: Option<AcceptedAuthority>,
    observation: u64,
    installed: Option<Arc<InstalledMigration>>,
    protected: Option<Arc<HostPolicy>>,
    watching: bool,
    faulted: bool,
}

#[derive(Clone)]
struct AcceptedAuthority {
    generation: NonZeroU64,
    authority: Arc<Authority>,
}

pub(super) struct PreparedAuthority {
    generation: NonZeroU64,
    authority: Option<Arc<Authority>>,
}

struct InstalledMigration {
    policy: Arc<HostPolicy>,
    observation: Arc<LiveObservation>,
    table: [u8; 32],
    _forwarding: ForwardingGuard,
}

impl MigrationState {
    pub(super) fn faulted(&self) -> bool {
        self.faulted
    }

    pub(super) fn suspend(&mut self) {
        self.current = None;
    }

    pub(super) fn fault(&mut self) {
        self.suspend();
        self.faulted = true;
    }

    /// Nonempty pairs come only from the authenticated management path.
    /// Agent has already bound their exact network items to the same Control
    /// configuration. Retained local network tags cannot supply a pair.
    pub(super) fn prepare(
        &self,
        networks: &[ManagedNetwork],
        pairs: Vec<DecodedPair>,
    ) -> Result<PreparedAuthority, ApplyError> {
        if self
            .current
            .as_ref()
            .is_some_and(|current| current.authority.plan().ordinary_conflict(networks))
        {
            return Err(ApplyError::Invalid(
                "legacy_forwarding: replacement reintroduces an ordinary advertisement for a migration grant".into(),
            ));
        }
        let generation = self
            .last
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or_else(|| {
                ApplyError::Failed("migration configuration generation exhausted".into())
            })?;
        let authority = if pairs.is_empty() {
            None
        } else {
            let sources: Vec<_> = networks
                .iter()
                .map(|network| Network {
                    network,
                    origin: if network.tag.starts_with("mesh-legacy-local") {
                        NetworkOrigin::RetainedLocal
                    } else {
                        NetworkOrigin::Control
                    },
                })
                .collect();
            let authority = Authority::bind(generation, true, &sources, pairs)
                .map_err(|error| ApplyError::Invalid(format!("legacy_forwarding: {error:?}")))?;
            Some(Arc::new(authority))
        };
        Ok(PreparedAuthority {
            generation,
            authority,
        })
    }

    pub(super) fn commit(&mut self, next: PreparedAuthority) {
        debug_assert_eq!(self.last.checked_add(1), Some(next.generation.get()));
        self.last = next.generation.get();
        self.current = next.authority.map(|authority| AcceptedAuthority {
            generation: next.generation,
            authority,
        });
    }

    fn next_observation(&mut self) -> io::Result<NonZeroU64> {
        let next = self
            .observation
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or_else(|| io::Error::other("migration observation generation exhausted"))?;
        self.observation = next.get();
        Ok(next)
    }
}

impl ManagedMesh {
    /// Finish the active generation before its network handles can be
    /// taken by the replacement. A terminating driver has no live routes
    /// to acknowledge, but its former ingress remains protected here.
    pub(super) async fn retire_legacy_forwarding(&self) -> io::Result<()> {
        let installed = lock(&self.inner.legacy_forwarding).installed.clone();
        let Some(installed) = installed else {
            return Ok(());
        };
        let blocked = Arc::new(installed.policy.retirement());
        let bridge = self.inner.bridging.clone();
        let pending = match install(bridge.clone(), blocked.clone(), false).await {
            Ok((pending, _)) => pending,
            Err(error) => {
                for update in &installed.policy.advertisements {
                    self.abort_migration_interface(&update.tag, update.interface);
                }
                return Err(error);
            }
        };
        let withdraw = installed
            .policy
            .advertisements
            .iter()
            .filter(|update| {
                self.legacy_advertisement_interface_running(&update.tag, update.interface)
            })
            .map(|update| MigrationAdvertisement {
                tag: update.tag.clone(),
                interface: update.interface,
                prefixes: Vec::new(),
            })
            .collect::<Vec<_>>();
        self.finalize_legacy_advertisements(
            pending,
            &withdraw,
            &[],
            || std::future::ready(true),
            move || deny(bridge.as_ref(), &blocked),
        )
        .await
        .map_err(io::Error::other)?;
        let mut state = lock(&self.inner.legacy_forwarding);
        // Peers can still send packets using a withdrawn route. Retain the
        // exact old covers until those interface generations have ended.
        state.protected = Some(installed.policy.clone());
        state.installed = None;
        Ok(())
    }

    pub(super) async fn clear_stopped_migration_guards(&self) -> io::Result<()> {
        let protected = lock(&self.inner.legacy_forwarding).protected.clone();
        if let Some(protected) = protected {
            if protected
                .cover_ingresses()
                .any(|interface| self.legacy_interface_running(interface))
            {
                return Ok(());
            }
            recover_host(self.inner.bridging.clone()).await?;
            lock(&self.inner.legacy_forwarding).protected = None;
        }
        Ok(())
    }

    pub(super) fn watch_legacy_forwarding(&self) {
        let mut state = lock(&self.inner.legacy_forwarding);
        if state.watching || state.current.is_none() || state.faulted {
            return;
        }
        state.watching = true;
        let owner = Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            while let Some(inner) = owner.upgrade() {
                {
                    let mesh = ManagedMesh {
                        inner: inner.clone(),
                    };
                    let _turn = inner.applying.lock().await;
                    let accepted = lock(&inner.legacy_forwarding).current.clone();
                    let Some(accepted) = accepted else {
                        lock(&inner.legacy_forwarding).watching = false;
                        break;
                    };
                    if let Err(error) = mesh.reconcile_legacy_forwarding(&accepted).await {
                        let mut state = lock(&inner.legacy_forwarding);
                        state.fault();
                        state.watching = false;
                        eprintln!("mesh: migration forwarding stopped: {error}");
                        break;
                    }
                }
                drop(inner);
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
    }

    async fn reconcile_legacy_forwarding(&self, accepted: &AcceptedAuthority) -> io::Result<()> {
        let bridge = self.inner.bridging.clone();
        let installed = lock(&self.inner.legacy_forwarding).installed.clone();
        if let Some(installed) = installed {
            if self
                .legacy_observation_current(&accepted.authority, &installed.observation)
                .await
                && verify(bridge.clone(), installed.policy.clone())
                    .await
                    .is_ok_and(|table| table == installed.table)
            {
                return Ok(());
            }
            self.retire_legacy_forwarding().await?;
        }
        self.clear_stopped_migration_guards().await?;
        let protected = lock(&self.inner.legacy_forwarding).protected.clone();
        blocking({
            let bridge = bridge.clone();
            move || {
                bridge
                    .routers()
                    .map_err(|error| io::Error::other(error.to_string()))
            }
        })
        .await?;
        let observation = lock(&self.inner.legacy_forwarding).next_observation()?;
        let Some(bootstrap) = self
            .observe_legacy_routes(
                &accepted.authority,
                accepted.generation,
                observation,
                &BTreeSet::new(),
            )
            .await
        else {
            return Ok(());
        };
        let guards = paired_guards(&accepted.authority, &bootstrap);
        if guards.is_empty() || !bootstrap.host_unchanged() {
            return Ok(());
        }
        let verified = guards.keys().copied().collect();
        let guard_policy = Arc::new(HostPolicy::guard_only(
            bootstrap.snapshot.namespace,
            &interface_names(&bootstrap),
            &guards,
            protected.as_deref(),
        )?);
        let (pending, _) = install(bridge.clone(), guard_policy, true).await?;
        finish(pending).await?;

        if let Some(installed) = self
            .activate_observed_legacy_forwarding(accepted, &bootstrap, &verified, protected.clone())
            .await?
        {
            lock(&self.inner.legacy_forwarding).installed = Some(Arc::new(installed));
        } else if protected.is_none() {
            recover_host(bridge).await?;
        }
        Ok(())
    }

    async fn activate_observed_legacy_forwarding(
        &self,
        accepted: &AcceptedAuthority,
        bootstrap: &LiveObservation,
        verified: &BTreeSet<(Interface, Interface)>,
        protected: Option<Arc<HostPolicy>>,
    ) -> io::Result<Option<InstalledMigration>> {
        let generation = lock(&self.inner.legacy_forwarding).next_observation()?;
        let Some(observation) = self
            .observe_legacy_routes(
                &accepted.authority,
                accepted.generation,
                generation,
                verified,
            )
            .await
        else {
            return Ok(None);
        };
        if !bootstrap.host_unchanged()
            || bootstrap.interfaces != observation.interfaces
            || bootstrap.local_delivery != observation.local_delivery
        {
            return Ok(None);
        }
        let plan = accepted
            .authority
            .plan()
            .effective(&observation.snapshot, &RoutePlan::default());
        if plan.forwarding_directions().is_empty() {
            return Ok(None);
        }
        let bridge = self.inner.bridging.clone();
        // The installed guard-only table already denies unauthorised
        // paths before opening the system IPv4 forwarding switch.
        let forwarding = blocking({
            let bridge = bridge.clone();
            move || bridge.forwarding.hold()
        })
        .await?;
        let generation = lock(&self.inner.legacy_forwarding).next_observation()?;
        let Some(current) = self
            .observe_legacy_routes(
                &accepted.authority,
                accepted.generation,
                generation,
                verified,
            )
            .await
        else {
            return Ok(None);
        };
        if current.interfaces != observation.interfaces
            || current.local_delivery != observation.local_delivery
        {
            return Ok(None);
        }
        let observation = Arc::new(current);
        let plan = accepted
            .authority
            .plan()
            .effective(&observation.snapshot, &RoutePlan::default());
        let policy = Arc::new(HostPolicy::compile(
            observation.snapshot.namespace,
            &plan,
            &accepted.authority,
            &interface_names(&observation),
            &paired_guards(&accepted.authority, &observation),
            protected.as_deref(),
            new_migration_owner,
        )?);
        if policy.advertisements.is_empty()
            || !self
                .legacy_observation_current(&accepted.authority, &observation)
                .await
        {
            return Ok(None);
        }
        let blocked = policy.retirement();
        let (pending, Some(table)) = (match install(bridge.clone(), policy.clone(), true).await {
            Ok(installed) => installed,
            Err(error) => {
                let bridge = bridge.clone();
                if let Err(denial) = blocking(move || deny(bridge.as_ref(), &blocked)).await {
                    for update in &policy.advertisements {
                        self.abort_migration_interface(&update.tag, update.interface);
                    }
                    return Err(io::Error::other(format!(
                        "migration installation failed ({error}); guard could not be installed ({denial})"
                    )));
                }
                return Err(error);
            }
        }) else {
            return Err(io::Error::other("migration table was not read back"));
        };
        self.finalize_legacy_advertisements(
            pending,
            &[],
            &policy.advertisements,
            {
                let inner = self.inner.clone();
                let authority = accepted.authority.clone();
                let observation = observation.clone();
                let bridge = bridge.clone();
                let policy = policy.clone();
                move || {
                    let mesh = ManagedMesh {
                        inner: inner.clone(),
                    };
                    let authority = authority.clone();
                    let observation = observation.clone();
                    let bridge = bridge.clone();
                    let policy = policy.clone();
                    async move {
                        mesh.legacy_observation_current(&authority, &observation)
                            .await
                            && verify(bridge, policy)
                                .await
                                .is_ok_and(|current| current == table)
                    }
                }
            },
            {
                let bridge = bridge.clone();
                move || deny(bridge.as_ref(), &blocked)
            },
        )
        .await
        .map_err(io::Error::other)?;
        Ok(Some(InstalledMigration {
            policy,
            observation,
            table,
            _forwarding: forwarding,
        }))
    }
}

fn interface_names(observation: &LiveObservation) -> BTreeMap<Interface, String> {
    observation
        .interfaces
        .values()
        .map(|lane| (lane.interface, lane.name.clone()))
        .collect()
}

fn paired_guards(
    authority: &Authority,
    observation: &LiveObservation,
) -> BTreeMap<(Interface, Interface), Vec<IpNet>> {
    let mut guards = BTreeMap::new();
    for pair in authority.plan().pairs() {
        let interface = |tag: &String| observation.interfaces.get(tag).map(|lane| lane.interface);
        let (Some(home), Some(old)) = (interface(&pair.managed_tag), interface(&pair.legacy_tag))
        else {
            continue;
        };
        for (ingress, egress) in [(home, old), (old, home)] {
            if let Some(prefixes) = observation
                .local_delivery
                .get(&egress)
                .filter(|rows| !rows.is_empty())
            {
                guards.insert((ingress, egress), prefixes.clone());
            }
        }
    }
    guards
}

async fn install(
    bridge: Arc<Bridging>,
    policy: Arc<HostPolicy>,
    verify_input: bool,
) -> io::Result<(PendingReplacement, Option<[u8; 32]>)> {
    blocking(move || {
        let dir = bridge
            .dir
            .as_ref()
            .filter(|_| bridge.holds_lock())
            .ok_or_else(|| io::Error::other("migration host lock is not held"))?;
        let directions = policy.directions();
        let pending = legacy_apply::install(
            bridge.host.clone(),
            dir.clone(),
            &directions,
            policy.journal()?,
        )?;
        let table = verify_input
            .then(|| table_fingerprint(bridge.as_ref(), &directions))
            .transpose()?;
        Ok((pending, table))
    })
    .await
}

async fn verify(bridge: Arc<Bridging>, policy: Arc<HostPolicy>) -> io::Result<[u8; 32]> {
    blocking(move || table_fingerprint(bridge.as_ref(), &policy.directions())).await
}

fn table_fingerprint(
    bridge: &Bridging,
    directions: &[legacy_rules::Direction<'_>],
) -> io::Result<[u8; 32]> {
    let table = legacy_rules::verify_local_delivery_guards(bridge.host.as_ref(), directions)?;
    Ok(Sha256::digest(table.as_bytes()).into())
}

async fn finish(pending: PendingReplacement) -> io::Result<()> {
    blocking(move || pending.finish()).await
}

async fn recover_host(bridge: Arc<Bridging>) -> io::Result<()> {
    blocking(move || {
        let dir = bridge
            .dir
            .as_ref()
            .filter(|_| bridge.holds_lock())
            .ok_or_else(|| io::Error::other("migration host lock is not held"))?;
        legacy_apply::recover(bridge.host.as_ref(), dir).map(|_| ())
    })
    .await
}

async fn blocking<T: Send + 'static>(
    run: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    tokio::task::spawn_blocking(run)
        .await
        .map_err(io::Error::other)?
}

fn deny(bridge: &Bridging, policy: &HostPolicy) -> io::Result<()> {
    if !bridge.holds_lock() {
        return Err(io::Error::other("migration host lock is not held"));
    }
    let script = legacy_rules::replacement(&policy.directions())?;
    bridge.host.nft(&["-f", "-"], Some(&script)).map(|_| ())
}

fn new_migration_owner() -> io::Result<NonZeroU64> {
    let mut bytes = [0; 8];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| io::Error::other("cannot generate migration owner"))?;
    NonZeroU64::new(u64::from_ne_bytes(bytes))
        .ok_or_else(|| io::Error::other("empty migration owner"))
}
