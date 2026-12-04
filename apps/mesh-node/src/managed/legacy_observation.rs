//! Correlate accepted migration authority with live drivers and the Linux FIB.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::num::NonZeroU64;
use std::time::Duration;

use outbound_mesh::claims::ClaimSnapshot;
use outbound_mesh::config::{NetworkKind, Role};
use outbound_mesh::driver::{LegacyWitness, LegacyWitnessHandle, ManagedWitness};
use outbound_mesh::legacy_forwarding::wire::{Authority, ManagedGatewayGrant};
use outbound_mesh::legacy_forwarding::{
    ActiveNetwork, Interface, RouteClass, RouteOrigin, RouteProof, RouteSnapshot,
};
use outbound_mesh::IpNet;

use super::{lock, ManagedMesh, State};
use crate::host_routes::{
    host_links, legacy_fib, paired_local_delivery, selected_routes, ActiveFibClaim, FamilyFib,
    FibFence,
};

#[derive(PartialEq, Eq)]
pub(super) struct LiveInterface {
    pub interface: Interface,
    pub name: String,
    addresses: Vec<(IpAddr, u8)>,
    other_advertisements: usize,
}

#[derive(PartialEq, Eq)]
enum Selection {
    Legacy(LegacyWitness),
    Managed(ManagedWitness),
}

/// The owner retains this fence through policy verification and publication.
pub(super) struct LiveObservation {
    pub snapshot: RouteSnapshot,
    pub interfaces: BTreeMap<String, LiveInterface>,
    /// Suppress these exact egress-local rows only once protection is verified
    /// on the matching ingress. Rows remain blockers in an unverified snapshot.
    pub local_delivery: BTreeMap<Interface, Vec<IpNet>>,
    claim_revision: u64,
    selections: BTreeMap<String, Selection>,
    ipv4: Option<FamilyFib>,
    ipv6: Option<FamilyFib>,
    verified_input: BTreeSet<(Interface, Interface)>,
    fence: FibFence,
}

impl LiveObservation {
    pub(super) fn host_unchanged(&self) -> bool {
        self.fence.unchanged()
    }
}

#[allow(dead_code)]
pub(super) struct MigrationAdvertisement {
    pub tag: String,
    pub interface: Interface,
    pub prefixes: Vec<IpNet>,
}

impl ManagedMesh {
    /// Use only the Authority retained by the current serialized managed
    /// lifecycle. Input protection must be read back for each generation
    /// named in `verified_input`; an empty set leaves local delivery blocked.
    #[allow(dead_code)]
    pub(super) async fn observe_legacy_routes(
        &self,
        authority: &Authority,
        generation: NonZeroU64,
        observation_generation: NonZeroU64,
        verified_input: &BTreeSet<(Interface, Interface)>,
    ) -> Option<LiveObservation> {
        if authority.plan().generation() != generation {
            return None;
        }
        let fence = FibFence::open().ok()?;
        let namespace = fence.namespace;
        let interfaces = self.migration_lanes(authority, namespace)?;
        let claims = self.inner.routes.claim_snapshot();
        let selections = self
            .migration_selections(authority, &interfaces, &claims)
            .await?;
        let mut active_claims = migration_claims(authority, &interfaces, &claims, &selections);
        for claim in active_claims
            .iter_mut()
            .filter(|claim| claim.paired_address.is_some())
        {
            claim.input_policy_verified = authority
                .plan()
                .pairs()
                .iter()
                .filter_map(|pair| {
                    let home = interfaces.get(&pair.managed_tag)?;
                    let old = interfaces.get(&pair.legacy_tag)?;
                    if claim.proof.owner == home.interface {
                        Some(old.interface)
                    } else if claim.proof.owner == old.interface {
                        Some(home.interface)
                    } else {
                        None
                    }
                })
                .all(|ingress| verified_input.contains(&(ingress, claim.proof.owner)));
        }
        let owned = active_claims
            .iter()
            .map(|claim| (claim.prefix, claim.proof.owner.ifindex))
            .collect::<Vec<_>>();
        let (fence, ipv4, ipv6, ipv6_forwarding_verified, present) =
            tokio::task::spawn_blocking(move || {
                let links = host_links().ok()?;
                let present = crate::tun::local_interfaces(|_| false).ok()?;
                let fib = legacy_fib(&owned);
                let ipv6_forwarding =
                    std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/forwarding")
                        .is_ok_and(|value| value.trim() == "1");
                Some((
                    fence,
                    fib.ipv4.ok(),
                    fib.ipv6.ok(),
                    ipv6_forwarding,
                    (links, present),
                ))
            })
            .await
            .ok()??;
        let (links, addresses) = present;
        for lane in interfaces.values() {
            if !links
                .get(&lane.interface.ifindex.get())
                .is_some_and(|link| link.name == lane.name && link.is_virtual)
                || !lane.addresses.iter().all(|&(address, prefix)| {
                    addresses.iter().any(|(name, actual, bits)| {
                        *name == lane.name && *actual == address && *bits == prefix
                    })
                })
            {
                return None;
            }
        }
        if self
            .migration_selections(authority, &interfaces, &claims)
            .await?
            != selections
            || self.migration_lanes(authority, namespace)? != interfaces
            || self.inner.routes.claim_snapshot().revision != claims.revision
            || !fence.unchanged()
        {
            return None;
        }
        let ipv4 = ipv4.filter(|fib| fib.namespace == namespace);
        let ipv6 = ipv6.filter(|fib| fib.namespace == namespace);
        let mut selected = Vec::new();
        let mut local_delivery = BTreeMap::<_, Vec<_>>::new();
        for fib in ipv4.iter().chain(&ipv6) {
            selected.extend(selected_routes(fib, &active_claims));
            for claim in &active_claims {
                local_delivery
                    .entry(claim.proof.owner)
                    .or_default()
                    .extend(paired_local_delivery(fib, claim));
            }
        }
        for prefixes in local_delivery.values_mut() {
            prefixes.sort_unstable();
            prefixes.dedup();
        }
        let active = interfaces
            .iter()
            .map(|(tag, lane)| {
                let ready = |ipv4| {
                    active_claims.iter().any(|claim| {
                        claim.proof.owner == lane.interface
                            && claim.paired_address.is_some()
                            && claim.prefix.is_ipv4() == ipv4
                            && selected.iter().any(|route| {
                                route.prefix == claim.prefix
                                    && route.origin == RouteOrigin::Proven(claim.proof)
                            })
                    })
                };
                (
                    tag.clone(),
                    ActiveNetwork {
                        interface: lane.interface,
                        ipv4_ready: ready(true),
                        ipv6_ready: ready(false),
                        other_advertisements: lane.other_advertisements,
                    },
                )
            })
            .collect();
        Some(LiveObservation {
            snapshot: RouteSnapshot {
                configuration_generation: generation,
                observation_generation,
                namespace,
                ipv4_routes_complete: ipv4.is_some(),
                ipv6_routes_complete: ipv6.is_some(),
                ipv6_forwarding_verified,
                active,
                selected,
            },
            interfaces,
            local_delivery,
            claim_revision: claims.revision,
            selections,
            ipv4,
            ipv6,
            verified_input: verified_input.clone(),
            fence,
        })
    }

    /// Re-read the complete FIB and live driver witnesses. Rechecking the
    /// epoch of the original capture also detects intervening host changes.
    #[allow(dead_code)]
    pub(super) async fn legacy_observation_current(
        &self,
        authority: &Authority,
        observation: &LiveObservation,
    ) -> bool {
        if !observation.host_unchanged() {
            return false;
        }
        let Some(current) = self
            .observe_legacy_routes(
                authority,
                observation.snapshot.configuration_generation,
                observation.snapshot.observation_generation,
                &observation.verified_input,
            )
            .await
        else {
            return false;
        };
        current.snapshot == observation.snapshot
            && current.interfaces == observation.interfaces
            && current.local_delivery == observation.local_delivery
            && current.claim_revision == observation.claim_revision
            && current.selections == observation.selections
            && current.ipv4 == observation.ipv4
            && current.ipv6 == observation.ipv6
            && current.host_unchanged()
            && observation.host_unchanged()
    }

    fn migration_lanes(
        &self,
        authority: &Authority,
        namespace: NonZeroU64,
    ) -> Option<BTreeMap<String, LiveInterface>> {
        let networks = lock(&self.inner.networks);
        let mut interfaces = BTreeMap::new();
        let mut indices = BTreeSet::new();
        for pair in authority.plan().pairs() {
            for (tag, kind) in [
                (&pair.managed_tag, NetworkKind::Managed),
                (&pair.legacy_tag, NetworkKind::Legacy),
            ] {
                if interfaces.contains_key(tag) {
                    continue;
                }
                let Some(instance) = networks.iter().find(|instance| instance.tag == *tag) else {
                    continue;
                };
                let State::Running(running) = &instance.state else {
                    continue;
                };
                let snapshot = running.snapshot.borrow();
                if instance.settings.kind != kind
                    || instance.settings.role != Role::Full
                    || !instance.settings.relay
                    || !instance.settings.paths.is_empty()
                    || !snapshot.paths.is_empty()
                    || !super::running_ok(running)
                    || running.migration_updates.is_none()
                    || snapshot.withdrawing
                    || !snapshot.local_networks_read
                    || snapshot.system_routes_truncated != 0
                    || !snapshot.address_conflicts.is_empty()
                    || (kind == NetworkKind::Managed && snapshot.waiting_for_native_keys)
                {
                    continue;
                }
                let Some(interface) = running.forwarding_interface else {
                    continue;
                };
                if interface.namespace != namespace || !indices.insert(interface.ifindex) {
                    return None;
                }
                interfaces.insert(
                    tag.clone(),
                    LiveInterface {
                        interface,
                        name: running.interface.clone(),
                        addresses: std::iter::once(instance.settings.address)
                            .chain(instance.settings.address_v6)
                            .map(|address| (address.address(), address.prefix()))
                            .collect(),
                        other_advertisements: snapshot.other_advertisements,
                    },
                );
            }
        }
        Some(interfaces)
    }

    async fn migration_selections(
        &self,
        authority: &Authority,
        interfaces: &BTreeMap<String, LiveInterface>,
        claims: &ClaimSnapshot,
    ) -> Option<BTreeMap<String, Selection>> {
        let mut requests = BTreeMap::<&str, (NetworkKind, BTreeSet<IpNet>)>::new();
        for pair in authority.plan().pairs() {
            if !interfaces.contains_key(&pair.managed_tag)
                || !interfaces.contains_key(&pair.legacy_tag)
            {
                continue;
            }
            let route_claims = |tag: &str| {
                claims
                    .owners
                    .get(tag)
                    .into_iter()
                    .flat_map(|owner| &owner.routes)
            };
            requests
                .entry(&pair.legacy_tag)
                .or_insert_with(|| (NetworkKind::Legacy, BTreeSet::new()))
                .1
                .extend(route_claims(&pair.legacy_tag).copied().filter(|route| {
                    pair.to_managed.iter().any(|grant| {
                        grant.class == RouteClass::LegacyBusiness && grant.prefix.overlaps(route)
                    })
                }));
            requests
                .entry(&pair.managed_tag)
                .or_insert_with(|| (NetworkKind::Managed, BTreeSet::new()))
                .1
                .extend(
                    authority
                        .managed_gateways(&pair.managed_tag, &pair.legacy_tag)
                        .iter()
                        .map(|gateway| gateway.prefix)
                        .filter(|prefix| {
                            route_claims(&pair.managed_tag).any(|route| *route == *prefix)
                        }),
                );
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut selections = BTreeMap::new();
            for (tag, (kind, prefixes)) in requests {
                if prefixes.is_empty() {
                    continue;
                }
                let interface = interfaces.get(tag)?.interface;
                let witness = self.subnet_witness(tag, interface, kind)?;
                let prefixes = prefixes.into_iter().collect();
                let selection = match kind {
                    NetworkKind::Legacy => witness.observe(prefixes).await.map(Selection::Legacy),
                    NetworkKind::Managed => witness
                        .observe_managed(prefixes)
                        .await
                        .map(Selection::Managed),
                };
                if let Some(selection) = selection {
                    selections.insert(tag.to_owned(), selection);
                }
            }
            Some(selections)
        })
        .await
        .ok()?
    }
    /// Runs only after installing host protection for every retiring prefix.
    /// The owned caller task retains both the host lock and the managed apply
    /// lock across this operation. A failed commit first attempts to deny the
    /// affected paths at the host, then withdraws their migration routes.
    /// A driver with uncertain state and no host denial is stopped.
    #[allow(dead_code)]
    pub(super) async fn finalize_legacy_advertisements<F>(
        &self,
        pending: mesh_bridge::legacy_apply::PendingReplacement,
        withdraw: &[MigrationAdvertisement],
        publish: &[MigrationAdvertisement],
        mut current: impl FnMut() -> F + Send,
        deny: impl FnOnce() -> std::io::Result<()> + Send + 'static,
    ) -> Result<(), String>
    where
        F: std::future::Future<Output = bool> + Send,
    {
        let result = async {
            for update in withdraw {
                self.set_legacy_advertisements(
                    &update.tag,
                    update.interface,
                    update.prefixes.clone(),
                )
                .await
                .map_err(str::to_owned)?;
            }
            tokio::task::spawn_blocking(move || pending.finish())
                .await
                .map_err(|error| format!("migration host update stopped: {error}"))?
                .map_err(|error| error.to_string())?;
            for update in publish {
                if !current().await {
                    return Err("migration route evidence changed before advertisement".to_owned());
                }
                self.set_legacy_advertisements(
                    &update.tag,
                    update.interface,
                    update.prefixes.clone(),
                )
                .await
                .map_err(str::to_owned)?;
            }
            if !publish.is_empty() && !current().await {
                return Err("migration route evidence changed after advertisement".to_owned());
            }
            Ok(())
        }
        .await;
        if result.is_err() {
            let blocked = matches!(tokio::task::spawn_blocking(deny).await, Ok(Ok(())));
            let affected: BTreeSet<_> = withdraw
                .iter()
                .chain(publish)
                .map(|update| (update.tag.as_str(), update.interface))
                .collect();
            for (tag, interface) in affected {
                if !blocked
                    || self
                        .set_legacy_advertisements(tag, interface, Vec::new())
                        .await
                        .is_err()
                {
                    self.abort_migration_interface(tag, interface);
                }
            }
        }
        result
    }

    pub(super) fn abort_migration_interface(&self, tag: &str, interface: Interface) {
        let networks = lock(&self.inner.networks);
        for instance in networks.iter().filter(|instance| instance.tag == tag) {
            if let State::Running(running) = &instance.state {
                if running.forwarding_interface == Some(interface) {
                    running.task.abort();
                }
            }
        }
    }

    pub(super) fn legacy_advertisement_interface_running(
        &self,
        tag: &str,
        interface: Interface,
    ) -> bool {
        lock(&self.inner.networks)
            .iter()
            .filter(|instance| instance.tag == tag)
            .any(|instance| match &instance.state {
                State::Running(running) => {
                    running.forwarding_interface == Some(interface) && !running.task.is_finished()
                }
                _ => false,
            })
    }

    pub(super) fn legacy_interface_running(&self, interface: Interface) -> bool {
        lock(&self.inner.networks).iter().any(|instance| {
            matches!(&instance.state, State::Running(running)
                if running.forwarding_interface == Some(interface) && !running.task.is_finished())
        })
    }

    /// Replaces the complete advertised migration set of one current
    /// interface generation. The caller serializes this with managed
    /// configuration replacement and installs host protection first.
    /// A dropped acknowledgment leaves the driver state uncertain.
    #[allow(dead_code)]
    pub(super) async fn set_legacy_advertisements(
        &self,
        tag: &str,
        interface: Interface,
        prefixes: Vec<IpNet>,
    ) -> Result<(), &'static str> {
        let find_current = || {
            let networks = lock(&self.inner.networks);
            let instance = networks.iter().find(|instance| instance.tag == tag)?;
            let State::Running(running) = &instance.state else {
                return None;
            };
            (running.forwarding_interface == Some(interface) && super::running_ok(running))
                .then_some(running.migration_updates.as_ref()?)
                .cloned()
        };
        let updates = find_current().ok_or("migration interface is no longer current")?;
        let result = tokio::time::timeout(Duration::from_secs(2), async {
            updates.lock().await.replace(prefixes).await
        })
        .await
        .map_err(|_| "migration advertisement acknowledgment timed out")?;
        result?;
        if find_current().is_some_and(|current| std::sync::Arc::ptr_eq(&current, &updates)) {
            Ok(())
        } else {
            Err("migration interface was replaced during advertisement update")
        }
    }

    fn subnet_witness(
        &self,
        tag: &str,
        interface: Interface,
        kind: NetworkKind,
    ) -> Option<LegacyWitnessHandle> {
        let networks = lock(&self.inner.networks);
        let instance = networks.iter().find(|instance| instance.tag == tag)?;
        let State::Running(running) = &instance.state else {
            return None;
        };
        if running.forwarding_interface != Some(interface)
            || !super::running_ok(running)
            || instance.settings.kind != kind
        {
            return None;
        }
        running.legacy_witness.clone()
    }
}

fn migration_claims(
    authority: &Authority,
    interfaces: &BTreeMap<String, LiveInterface>,
    claims: &ClaimSnapshot,
    selections: &BTreeMap<String, Selection>,
) -> Vec<ActiveFibClaim> {
    let mut active = BTreeMap::new();
    let mut managed_proofs = BTreeMap::<_, BTreeSet<&str>>::new();
    for pair in authority.plan().pairs() {
        let (Some(home), Some(old)) = (
            interfaces.get(&pair.managed_tag),
            interfaces.get(&pair.legacy_tag),
        ) else {
            continue;
        };
        for (tag, lane, class, grants) in [
            (
                &pair.managed_tag,
                home,
                RouteClass::HomeVirtual,
                &pair.to_legacy,
            ),
            (
                &pair.legacy_tag,
                old,
                RouteClass::LegacyVirtual,
                &pair.to_managed,
            ),
        ] {
            for &(host, bits) in &lane.addresses {
                let Some(address) = IpNet::new(host, bits) else {
                    continue;
                };
                let prefix = address.trunc();
                if grants
                    .iter()
                    .any(|grant| grant.class == class && grant.prefix == prefix)
                    && exact_claim(claims, tag, prefix, true)
                {
                    let proof = RouteProof {
                        owner: lane.interface,
                        class,
                        selection_generation: lane.interface.generation,
                    };
                    active.insert((prefix, proof), Some(address));
                }
            }
        }
        if let Some(Selection::Legacy(witness)) = selections.get(&pair.legacy_tag) {
            if let Some(selection_generation) = NonZeroU64::new(witness.revision) {
                for path in &witness.paths {
                    if pair.to_managed.iter().any(|grant| {
                        grant.class == RouteClass::LegacyBusiness
                            && grant.prefix.overlaps(&path.prefix)
                    }) && exact_claim(claims, &pair.legacy_tag, path.prefix, false)
                    {
                        let proof = RouteProof {
                            owner: old.interface,
                            class: RouteClass::LegacyBusiness,
                            selection_generation,
                        };
                        active.insert((path.prefix, proof), None);
                    }
                }
            }
        }
        let generation = authority.plan().generation();
        let Some(identity) = authority.identity(generation, &pair.managed_tag, &pair.legacy_tag)
        else {
            continue;
        };
        if let Some(Selection::Managed(witness)) = selections.get(&pair.managed_tag) {
            if let Some(selection_generation) = NonZeroU64::new(witness.revision) {
                for gateway in authority.managed_gateways(&pair.managed_tag, &pair.legacy_tag) {
                    let Some(path) = witness
                        .paths
                        .iter()
                        .find(|path| path.path.prefix == gateway.prefix)
                    else {
                        continue;
                    };
                    if !exact_claim(claims, &pair.managed_tag, gateway.prefix, false) {
                        continue;
                    }
                    let grant = ManagedGatewayGrant {
                        configuration_generation: generation,
                        pair: identity,
                        allocation: gateway.allocation,
                        prefix: gateway.prefix,
                        admitted_gateway_key: gateway.key,
                    };
                    if let Some(proof) = authority.prove_gateway(
                        &pair.managed_tag,
                        &pair.legacy_tag,
                        &grant,
                        path,
                        home.interface,
                        selection_generation,
                    ) {
                        managed_proofs
                            .entry((gateway.prefix, proof))
                            .or_default()
                            .insert(&pair.legacy_tag);
                    }
                }
            }
        }
    }
    for ((prefix, proof), proven_pairs) in managed_proofs {
        // A selected Linux route is shared among pairs. Every pair whose
        // grant could use it needs its own Control binding to this gateway.
        if authority.plan().pairs().iter().all(|pair| {
            let can_use = interfaces
                .get(&pair.managed_tag)
                .is_some_and(|lane| lane.interface == proof.owner)
                && interfaces.contains_key(&pair.legacy_tag)
                && pair
                    .to_legacy
                    .iter()
                    .any(|grant| grant.class == proof.class && grant.prefix.covers(&prefix));
            !can_use || proven_pairs.contains(pair.legacy_tag.as_str())
        }) {
            active.insert((prefix, proof), None);
        }
    }
    active
        .into_iter()
        .map(|((prefix, proof), paired_address)| ActiveFibClaim {
            prefix,
            proof,
            paired_address,
            input_policy_verified: false,
        })
        .collect()
}

fn exact_claim(claims: &ClaimSnapshot, tag: &str, prefix: IpNet, virtual_route: bool) -> bool {
    claims.owners.get(tag).is_some_and(|owner| {
        let (expected, other) = if virtual_route {
            (&owner.virtual_ranges, &owner.routes)
        } else {
            (&owner.routes, &owner.virtual_ranges)
        };
        expected.contains(&prefix) && !other.iter().any(|row| row.overlaps(&prefix))
    }) && !claims.owners.iter().any(|(owner, other)| {
        owner != tag
            && other
                .routes
                .iter()
                .chain(&other.virtual_ranges)
                .any(|row| row.overlaps(&prefix))
    })
}
