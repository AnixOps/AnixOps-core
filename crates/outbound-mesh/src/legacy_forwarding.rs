//! Checked inputs and effective route planning for a Linux migration bridge.
//!
//! This module does not install rules or publish routes. An authenticated
//! configuration consumer supplies the network origins and grants. A separate
//! host/mesh observer must prove current selected routes before using the plan.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::{NonZeroU32, NonZeroU64};

use crate::config::{MeshSettings, NetworkKind, Role, MAX_SUBNETS};
use crate::net::IpNet;
use crate::node::MAX_SYSTEM_ROUTES;
use crate::routes::MAX_SUBNETS_PER_PEER;
use crate::scope::is_intranet_network;
use crate::status::{valid_tag, ManagedNetwork, MAX_MANAGED_NETWORKS};

pub mod wire;

/// The channel that supplied an already-validated network in the same PUT.
/// The caller must preserve this trust distinction independently of its tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkOrigin {
    Control,
    RetainedLocal,
}

pub struct Network<'a> {
    pub network: &'a ManagedNetwork,
    pub origin: NetworkOrigin,
}

fn ordinary_advertises(settings: &MeshSettings, prefix: IpNet) -> bool {
    settings
        .advertise_subnets
        .iter()
        .copied()
        .chain(settings.host_groups.iter().map(|group| group.cidr))
        .any(|ordinary| ordinary.overlaps(&prefix))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RouteClass {
    LegacyVirtual,
    LegacyBusiness,
    HomeVirtual,
    RemoteRegion,
    HostGroup,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant {
    pub prefix: IpNet,
    pub class: RouteClass,
}

/// Authorization for one named pair. A prefix list limits the destinations
/// that the opposite network may offer. A grant alone proves no reachability.
/// Before constructing this runtime value, the authenticated adapter must
/// bind the selected bridge, stable network IDs and grants to these tags
/// for the same accepted configuration generation.
pub struct PairGrant {
    pub managed_tag: String,
    pub legacy_tag: String,
    pub to_managed: Vec<Grant>,
    pub to_legacy: Vec<Grant>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidationError {
    Version,
    Platform,
    Network,
    Pair,
    Prefix,
    Overlap,
    OrdinaryAdvertisement,
    Capacity,
}

pub struct CheckedPlan {
    generation: NonZeroU64,
    pairs: Vec<PairGrant>,
}

impl CheckedPlan {
    pub fn generation(&self) -> NonZeroU64 {
        self.generation
    }

    pub fn pairs(&self) -> &[PairGrant] {
        &self.pairs
    }

    /// An ordinary replacement must not restore advertised ranges that are
    /// still reserved by the old plan while its withdrawal is in flight.
    pub fn ordinary_conflict(&self, networks: &[ManagedNetwork]) -> bool {
        self.pairs.iter().any(|pair| {
            [
                (&pair.managed_tag, &pair.to_managed),
                (&pair.legacy_tag, &pair.to_legacy),
            ]
            .into_iter()
            .any(|(tag, grants)| {
                networks
                    .iter()
                    .filter(|network| &network.tag == tag)
                    .any(|network| {
                        grants
                            .iter()
                            .any(|grant| ordinary_advertises(&network.settings, grant.prefix))
                    })
            })
        })
    }

    /// The configuration generation belongs to this entire authorized set.
    /// It must advance when the adapter accepts new authority, even if it
    /// will reuse existing interfaces. An empty pair list withdraws all grants.
    pub fn check(
        generation: NonZeroU64,
        version: u32,
        linux: bool,
        networks: &[Network<'_>],
        pairs: Vec<PairGrant>,
    ) -> Result<Self, ValidationError> {
        use ValidationError::*;

        if version != 1 {
            return Err(Version);
        }
        if !linux && !pairs.is_empty() {
            return Err(Platform);
        }
        if networks.len() > MAX_MANAGED_NETWORKS || pairs.len() >= MAX_MANAGED_NETWORKS {
            return Err(Capacity);
        }
        Self::check_grants(networks.iter().map(|source| source.network), &pairs)?;
        for pair in &pairs {
            for tag in [&pair.managed_tag, &pair.legacy_tag] {
                if !networks.iter().any(|source| {
                    source.network.tag == *tag && source.origin == NetworkOrigin::Control
                }) {
                    return Err(Pair);
                }
            }
        }
        Ok(Self { generation, pairs })
    }

    // Structural checks alone cannot manufacture Control provenance.
    fn check_grants<'a>(
        networks: impl IntoIterator<Item = &'a ManagedNetwork>,
        pairs: impl IntoIterator<Item = &'a PairGrant>,
    ) -> Result<(), ValidationError> {
        use ValidationError::*;

        let mut by_tag = BTreeMap::new();
        for network in networks {
            let tag = network.tag.as_str();
            if !valid_tag(tag) || by_tag.insert(tag, network).is_some() {
                return Err(Network);
            }
        }
        let virtual_ranges: Vec<_> = by_tag
            .values()
            .flat_map(|&network| {
                network
                    .settings
                    .virtual_subnets()
                    .into_iter()
                    .map(move |prefix| (network, prefix))
            })
            .collect();
        let mut legacy_tags = BTreeSet::new();
        let mut legacy_grants = Vec::new();
        let mut managed_grants = Vec::new();
        let mut totals = BTreeMap::new();
        for pair in pairs {
            let managed = by_tag.get(pair.managed_tag.as_str()).ok_or(Pair)?;
            let legacy = by_tag.get(pair.legacy_tag.as_str()).ok_or(Pair)?;
            let home = &managed.settings;
            let old = &legacy.settings;
            let home_ranges = home.virtual_subnets();
            let old_ranges = old.virtual_subnets();
            if pair.managed_tag == pair.legacy_tag
                || !legacy_tags.insert(&pair.legacy_tag)
                || home.kind != NetworkKind::Managed
                || old.kind != NetworkKind::Legacy
                || home.role != Role::Full
                || old.role != Role::Full
                || !home.relay
                || !old.relay
                || !home.security.has_forward_secrecy()
                || !home
                    .native_keys
                    .as_ref()
                    .is_some_and(|keys| !keys.is_empty())
                || home_ranges
                    .iter()
                    .any(|home| old_ranges.iter().any(|old| home.overlaps(old)))
            {
                return Err(Pair);
            }
            for (tag, settings, grants, direction) in [
                (
                    &pair.managed_tag,
                    home,
                    &pair.to_managed,
                    Direction::ToManaged,
                ),
                (&pair.legacy_tag, old, &pair.to_legacy, Direction::ToLegacy),
            ] {
                let total = totals.entry(tag).or_insert(0);
                *total += grants.len();
                if *total > MAX_SUBNETS {
                    return Err(Capacity);
                }
                for (index, grant) in grants.iter().enumerate() {
                    let prefix = grant.prefix;
                    if prefix.address() != prefix.network()
                        || !is_intranet_network(&prefix)
                        || !match (direction, grant.class) {
                            (Direction::ToManaged, RouteClass::LegacyVirtual) => {
                                old_ranges.contains(&prefix)
                            }
                            (Direction::ToLegacy, RouteClass::HomeVirtual) => {
                                home_ranges.contains(&prefix)
                            }
                            (Direction::ToManaged, RouteClass::LegacyBusiness)
                            | (
                                Direction::ToLegacy,
                                RouteClass::RemoteRegion | RouteClass::HostGroup,
                            ) => true,
                            _ => false,
                        }
                    {
                        return Err(Prefix);
                    }
                    // Ordinary and external-bridge routes are published by
                    // the driver independently of migration host rules.
                    // Reserve both wider and narrower overlaps on this side.
                    // Group failover may activate a configured group later.
                    if ordinary_advertises(settings, prefix) {
                        return Err(OrdinaryAdvertisement);
                    }
                    if grants[..index]
                        .iter()
                        .any(|other| other.prefix.overlaps(&prefix))
                        || virtual_ranges.iter().any(|(network, configured)| {
                            configured.overlaps(&prefix)
                                && !match grant.class {
                                    RouteClass::LegacyVirtual => network.tag == pair.legacy_tag,
                                    RouteClass::HomeVirtual => network.tag == pair.managed_tag,
                                    RouteClass::RemoteRegion => {
                                        network.tag != pair.managed_tag
                                            && network.settings.kind == NetworkKind::Managed
                                            && prefix == *configured
                                    }
                                    _ => false,
                                }
                        })
                    {
                        return Err(Overlap);
                    }
                    let (same, opposite) = match direction {
                        Direction::ToManaged => (&mut legacy_grants, &managed_grants),
                        Direction::ToLegacy => (&mut managed_grants, &legacy_grants),
                    };
                    if opposite.iter().any(|other: &IpNet| other.overlaps(&prefix))
                        || (direction == Direction::ToManaged
                            && same.iter().any(|other: &IpNet| other.overlaps(&prefix)))
                    {
                        return Err(Overlap);
                    }
                    same.push(prefix);
                }
            }
            let offers_ipv6 = pair
                .to_managed
                .iter()
                .chain(&pair.to_legacy)
                .any(|grant| !grant.prefix.is_ipv4());
            for ipv4 in [true, false] {
                if (ipv4 || offers_ipv6)
                    && (!pair.to_managed.iter().any(|grant| {
                        grant.class == RouteClass::LegacyVirtual && grant.prefix.is_ipv4() == ipv4
                    }) || !pair.to_legacy.iter().any(|grant| {
                        grant.class == RouteClass::HomeVirtual && grant.prefix.is_ipv4() == ipv4
                    }))
                {
                    return Err(Prefix);
                }
            }
        }
        Ok(())
    }

    /// Compute forwarding and announcement candidates from one complete
    /// observation. Loss or generation mismatch yields withdrawal on the
    /// corresponding next delta. Actual rules must be verified before
    /// announcing any of these routes.
    pub fn effective(&self, snapshot: &RouteSnapshot, previous: &RoutePlan) -> RoutePlan {
        if previous
            .configuration_generation
            .is_some_and(|generation| generation > self.generation)
            || (previous.configuration_generation == Some(self.generation)
                && (snapshot.configuration_generation != self.generation
                    || previous
                        .observation_generation
                        .is_some_and(|generation| generation >= snapshot.observation_generation)))
        {
            return previous.clone();
        }
        let mut plan = RoutePlan {
            configuration_generation: Some(self.generation),
            ..RoutePlan::default()
        };
        if snapshot.configuration_generation != self.generation {
            return plan;
        }
        plan.observation_generation = Some(snapshot.observation_generation);
        if snapshot.selected.len() > MAX_SYSTEM_ROUTES
            || snapshot.active.len() > MAX_MANAGED_NETWORKS
        {
            return plan;
        }
        let mut interfaces = BTreeSet::new();
        if snapshot.active.values().any(|network| {
            network.interface.namespace != snapshot.namespace
                || !interfaces.insert(network.interface.ifindex)
        }) {
            return plan;
        }
        let mut selected = BTreeMap::new();
        for route in &snapshot.selected {
            let origin = if is_intranet_network(&route.prefix) {
                route.origin
            } else {
                RouteOrigin::Blocked
            };
            selected
                .entry(route.prefix.trunc())
                .and_modify(|existing| {
                    if *existing != origin {
                        *existing = RouteOrigin::Blocked;
                    }
                })
                .or_insert(origin);
        }
        let mut totals = BTreeMap::new();
        for pair in &self.pairs {
            let (Some(managed), Some(legacy)) = (
                snapshot.active.get(&pair.managed_tag),
                snapshot.active.get(&pair.legacy_tag),
            ) else {
                continue;
            };
            for (direction, ingress_tag, ingress, egress, grants) in [
                (
                    Direction::ToManaged,
                    &pair.managed_tag,
                    managed,
                    legacy,
                    &pair.to_managed,
                ),
                (
                    Direction::ToLegacy,
                    &pair.legacy_tag,
                    legacy,
                    managed,
                    &pair.to_legacy,
                ),
            ] {
                if plan.over_capacity.contains(ingress_tag) {
                    continue;
                }
                let remaining = MAX_SUBNETS_PER_PEER.saturating_sub(ingress.other_advertisements);
                let mut exceeded = false;
                'selected: for (&observed, &origin) in &selected {
                    let RouteOrigin::Proven(proof) = origin else {
                        continue;
                    };
                    let family_ready = if observed.is_ipv4() {
                        snapshot.ipv4_routes_complete && ingress.ipv4_ready && egress.ipv4_ready
                    } else {
                        snapshot.ipv6_routes_complete
                            && snapshot.ipv6_forwarding_verified
                            && ingress.ipv6_ready
                            && egress.ipv6_ready
                    };
                    if proof.owner != egress.interface || !family_ready {
                        continue;
                    }
                    for grant in grants.iter().filter(|grant| grant.class == proof.class) {
                        let prefix = if grant.prefix.covers(&observed) {
                            observed
                        } else if proof.class == RouteClass::LegacyBusiness
                            && observed.covers(&grant.prefix)
                        {
                            grant.prefix
                        } else {
                            continue;
                        };
                        if shadowed(&selected, observed, prefix, origin) {
                            continue;
                        }
                        let route = EffectiveRoute {
                            configuration_generation: self.generation,
                            managed_tag: pair.managed_tag.clone(),
                            legacy_tag: pair.legacy_tag.clone(),
                            direction,
                            ingress: ingress.interface,
                            prefix,
                            proof,
                        };
                        if plan.routes.insert(route) {
                            let total = totals.entry(ingress_tag).or_insert(0);
                            *total += 1;
                            if *total > remaining {
                                exceeded = true;
                                break 'selected;
                            }
                        }
                    }
                }
                if exceeded {
                    plan.over_capacity.insert(ingress_tag.clone());
                    plan.routes
                        .retain(|route| route.ingress != ingress.interface);
                }
            }
        }
        plan
    }
}

/// Whether a different route wins anywhere within `prefix`. No complement
/// is synthesized: separately proved children are checked independently.
fn shadowed(
    selected: &BTreeMap<IpNet, RouteOrigin>,
    observed: IpNet,
    prefix: IpNet,
    origin: RouteOrigin,
) -> bool {
    for length in observed.prefix() + 1..prefix.prefix() {
        let ancestor = IpNet::new(prefix.network(), length)
            .expect("same family")
            .trunc();
        if selected
            .get(&ancestor)
            .is_some_and(|other| *other != origin)
        {
            return true;
        }
    }
    let length = u32::from(prefix.prefix());
    let last: IpAddr = match prefix.network() {
        IpAddr::V4(first) => {
            Ipv4Addr::from(u32::from(first) | u32::MAX.checked_shr(length).unwrap_or(0)).into()
        }
        IpAddr::V6(first) => {
            Ipv6Addr::from(u128::from(first) | u128::MAX.checked_shr(length).unwrap_or(0)).into()
        }
    };
    selected
        .range(prefix..=IpNet::host(last))
        .any(|(_, other)| *other != origin)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Direction {
    ToManaged,
    ToLegacy,
}

/// Runtime identity of a live TUN in this process. The installer must use
/// a fresh generation on replacement even if the tag and ifindex are reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Interface {
    pub namespace: NonZeroU64,
    pub ifindex: NonZeroU32,
    pub generation: NonZeroU64,
}

/// A checked next hop under the selected output interface. The observer
/// changes `selection_generation` on route loss or a change of next hop,
/// including a remote-region route or a host-group gateway takeover.
/// A directly attached group gateway needs a different, explicitly proven
/// output path. This slice accepts only proofs through the paired TUN.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RouteProof {
    pub owner: Interface,
    pub class: RouteClass,
    pub selection_generation: NonZeroU64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteOrigin {
    Proven(RouteProof),
    /// Foreign VPN, unrelated mesh, policy diversion or unproven selection.
    Blocked,
}

#[derive(PartialEq, Eq)]
pub struct SelectedRoute {
    pub prefix: IpNet,
    pub origin: RouteOrigin,
}

#[derive(PartialEq, Eq)]
pub struct ActiveNetwork {
    pub interface: Interface,
    pub ipv4_ready: bool,
    pub ipv6_ready: bool,
    /// Existing plain, group and backbone announcements using the same budget.
    pub other_advertisements: usize,
}

/// The observer must supply one atomic, effective route view including all
/// competing routes. Mark a family incomplete if policy cannot be represented
/// by the selected prefixes or anything was truncated. Control reachability
/// does not affect a previously accepted configuration or its local routes.
#[derive(PartialEq, Eq)]
pub struct RouteSnapshot {
    pub configuration_generation: NonZeroU64,
    /// Advances for each complete observation or loss notification, captured
    /// by the observer before any deferred callback is queued.
    pub observation_generation: NonZeroU64,
    pub namespace: NonZeroU64,
    pub ipv4_routes_complete: bool,
    pub ipv6_routes_complete: bool,
    /// Host IPv6 forwarding must already be enabled by the operator.
    /// Unknown and disabled both leave IPv6 routes unproved.
    pub ipv6_forwarding_verified: bool,
    pub active: BTreeMap<String, ActiveNetwork>,
    pub selected: Vec<SelectedRoute>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct EffectiveRoute {
    pub configuration_generation: NonZeroU64,
    pub managed_tag: String,
    pub legacy_tag: String,
    pub direction: Direction,
    pub ingress: Interface,
    pub prefix: IpNet,
    pub proof: RouteProof,
}

#[derive(Clone, Default)]
pub struct RoutePlan {
    configuration_generation: Option<NonZeroU64>,
    observation_generation: Option<NonZeroU64>,
    pub routes: BTreeSet<EffectiveRoute>,
    pub over_capacity: BTreeSet<String>,
}

pub struct RouteChanges {
    /// Disallow and withdraw these proofs before installing replacements.
    pub withdraw: Vec<EffectiveRoute>,
    pub add: Vec<EffectiveRoute>,
}

/// One installable direction of an address-family pair. A destination is
/// usable as a source for the reverse direction only while the reverse
/// itself has verified virtual reachability. The installer still must
/// confirm the complete pair on the host before publishing its routes.
pub struct ForwardingDirection {
    pub managed_tag: String,
    pub legacy_tag: String,
    pub direction: Direction,
    pub ingress: Interface,
    pub egress: Interface,
    pub sources: Vec<IpNet>,
    pub destinations: Vec<IpNet>,
    pub translated: Vec<IpNet>,
}

impl RoutePlan {
    pub fn changes_since(&self, previous: &Self) -> RouteChanges {
        RouteChanges {
            withdraw: previous.routes.difference(&self.routes).cloned().collect(),
            add: self.routes.difference(&previous.routes).cloned().collect(),
        }
    }

    /// Produce matching source and destination sets from the same observed
    /// generation. If either virtual direction is lost, both directions
    /// of that family are withheld. Other families and pairs are independent.
    pub fn forwarding_directions(&self) -> Vec<ForwardingDirection> {
        let mut pairs = BTreeMap::<_, (Vec<_>, Vec<_>)>::new();
        for route in &self.routes {
            if Some(route.configuration_generation) != self.configuration_generation {
                continue;
            }
            let pair = pairs
                .entry((
                    &route.managed_tag,
                    &route.legacy_tag,
                    route.prefix.is_ipv4(),
                ))
                .or_default();
            match route.direction {
                Direction::ToManaged => pair.0.push(route),
                Direction::ToLegacy => pair.1.push(route),
            }
        }
        let mut directions = Vec::new();
        for ((managed_tag, legacy_tag, _), (to_managed, to_legacy)) in pairs {
            let old = to_managed
                .iter()
                .find(|route| route.proof.class == RouteClass::LegacyVirtual);
            let home = to_legacy
                .iter()
                .find(|route| route.proof.class == RouteClass::HomeVirtual);
            let (Some(old), Some(home)) = (old, home) else {
                continue;
            };
            if old.ingress != home.proof.owner
                || home.ingress != old.proof.owner
                || old.ingress.namespace != home.ingress.namespace
                || old.ingress == home.ingress
                || to_managed
                    .iter()
                    .any(|route| route.ingress != old.ingress || route.proof.owner != home.ingress)
                || to_legacy
                    .iter()
                    .any(|route| route.ingress != home.ingress || route.proof.owner != old.ingress)
            {
                continue;
            }
            for (base, forward, reverse) in [
                (old, &to_managed, &to_legacy),
                (home, &to_legacy, &to_managed),
            ] {
                let prefixes = |routes: &[&EffectiveRoute]| {
                    routes
                        .iter()
                        .map(|route| route.prefix)
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect()
                };
                let translated_routes: Vec<_> = forward
                    .iter()
                    .copied()
                    .filter(|route| route.proof.class == RouteClass::LegacyBusiness)
                    .collect();
                directions.push(ForwardingDirection {
                    managed_tag: managed_tag.clone(),
                    legacy_tag: legacy_tag.clone(),
                    direction: base.direction,
                    ingress: base.ingress,
                    egress: base.proof.owner,
                    sources: prefixes(reverse),
                    destinations: prefixes(forward),
                    translated: prefixes(&translated_routes),
                });
            }
        }
        directions
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::MeshConfig;

    const HOME: &str = "mesh-eu";
    const OLD: &str = "mesh-old";

    fn generation(value: u64) -> NonZeroU64 {
        NonZeroU64::new(value).unwrap()
    }

    fn prefix(value: &str) -> IpNet {
        IpNet::parse(value).unwrap()
    }

    fn network(tag: &str, kind: &str, address: &str) -> ManagedNetwork {
        let config: MeshConfig = serde_json::from_value(json!({
            "config_version": 1,
            "network": {
                "name": tag,
                "secret": "fixture",
                "kind": kind,
                "secure_mode": kind == "managed",
                "native_keys": (kind == "managed").then_some(["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]),
            },
            "node": {"address": address, "role": "full", "listen": [{"transport": "tcp"}]},
            "peers": [],
        }))
        .unwrap();
        ManagedNetwork {
            tag: tag.into(),
            settings: config.validate().unwrap(),
        }
    }

    fn source(network: &ManagedNetwork) -> Network<'_> {
        Network {
            network,
            origin: NetworkOrigin::Control,
        }
    }

    fn grant(cidr: &str, class: RouteClass) -> Grant {
        Grant {
            prefix: prefix(cidr),
            class,
        }
    }

    fn pair() -> PairGrant {
        PairGrant {
            managed_tag: HOME.into(),
            legacy_tag: OLD.into(),
            to_managed: vec![
                grant("10.80.0.0/24", RouteClass::LegacyVirtual),
                grant("192.168.24.0/24", RouteClass::LegacyBusiness),
            ],
            to_legacy: vec![
                grant("10.81.0.0/24", RouteClass::HomeVirtual),
                grant("10.82.0.0/16", RouteClass::RemoteRegion),
                grant("172.22.0.0/16", RouteClass::HostGroup),
            ],
        }
    }

    fn checked(generation_number: u64) -> CheckedPlan {
        let home = network(HOME, "managed", "10.81.0.5/24");
        let old = network(OLD, "legacy", "10.80.0.5/24");
        CheckedPlan::check(
            generation(generation_number),
            1,
            true,
            &[source(&home), source(&old)],
            vec![pair()],
        )
        .unwrap()
    }

    #[test]
    fn ordinary_routes_cannot_advertise_the_migration_scope_on_the_same_network() {
        let mut home = network(HOME, "managed", "10.81.0.5/24");
        let mut old = network(OLD, "legacy", "10.80.0.5/24");
        home.settings.advertise_subnets = vec![prefix("10.82.0.0/16"), prefix("172.30.1.0/24")];
        old.settings.advertise_subnets = vec![prefix("172.28.1.0/24")];
        fn check(
            home: &ManagedNetwork,
            old: &ManagedNetwork,
        ) -> Result<CheckedPlan, ValidationError> {
            CheckedPlan::check(
                generation(1),
                1,
                true,
                &[source(home), source(old)],
                vec![pair()],
            )
        }
        assert!(check(&home, &old).is_ok());

        for incoming in ["192.168.24.0/24", "192.168.24.0/25", "192.168.24.0/23"] {
            home.settings.advertise_subnets.push(prefix(incoming));
            assert!(matches!(
                check(&home, &old),
                Err(ValidationError::OrdinaryAdvertisement)
            ));
            let _ = home.settings.advertise_subnets.pop();
        }
        old.settings.advertise_subnets.push(prefix("172.22.4.0/24"));
        assert!(matches!(
            check(&home, &old),
            Err(ValidationError::OrdinaryAdvertisement)
        ));
        let _ = old.settings.advertise_subnets.pop();

        home.settings.host_groups.push(crate::config::HostGroup {
            cidr: prefix("192.168.24.16/28"),
            gateway: "gateway-a".into(),
            backup_gateway: Some("gateway-b".into()),
        });
        assert!(matches!(
            check(&home, &old),
            Err(ValidationError::OrdinaryAdvertisement)
        ));
    }

    #[test]
    fn host_pair_identity_follows_checked_origin_and_configuration_generation() {
        let home = network(HOME, "managed", "10.81.0.5/24");
        let old = network(OLD, "legacy", "10.80.0.5/24");
        let decoded = |bridge| wire::DecodedPair {
            bridge_id: wire::BridgeId(generation(bridge)),
            managed_id: wire::RegionId(generation(4)),
            legacy_id: wire::LegacyId(generation(7)),
            grant: pair(),
            managed_gateways: Vec::new(),
            digest: [0x42; 32],
        };
        let retained = Network {
            network: &old,
            origin: NetworkOrigin::RetainedLocal,
        };
        assert!(matches!(
            wire::Authority::bind(
                generation(1),
                true,
                &[source(&home), retained],
                vec![decoded(9)]
            ),
            Err(ValidationError::Pair)
        ));
        let networks = [source(&home), source(&old)];
        let accepted =
            wire::Authority::bind(generation(1), true, &networks, vec![decoded(9)]).unwrap();
        let next =
            wire::Authority::bind(generation(2), true, &networks, vec![decoded(10)]).unwrap();
        assert!(next.identity(generation(1), HOME, OLD).is_none());
        let old_identity = accepted.identity(generation(1), HOME, OLD).unwrap();
        let next_identity = next.identity(generation(2), HOME, OLD).unwrap();
        assert_ne!(old_identity.bridge_id, next_identity.bridge_id);
        assert_eq!(old_identity.managed_id, next_identity.managed_id);
        assert_eq!(old_identity.legacy_id, next_identity.legacy_id);
    }

    #[test]
    fn managed_destination_requires_an_authorized_authenticated_gateway() {
        use crate::node::{LegacySubnetPath, ManagedEndSession, ManagedSubnetPath};
        use crate::routes::PeerId;
        use crate::secure::session::Namespace;

        let mut home = network(HOME, "managed", "10.81.0.5/24");
        home.settings.native_keys = Some(vec![[5; 32]]);
        let old = network(OLD, "legacy", "10.80.0.5/24");
        let authority = wire::Authority::bind(
            generation(1),
            true,
            &[source(&home), source(&old)],
            vec![wire::DecodedPair {
                bridge_id: wire::BridgeId(generation(9)),
                managed_id: wire::RegionId(generation(4)),
                legacy_id: wire::LegacyId(generation(7)),
                grant: pair(),
                managed_gateways: vec![
                    wire::ManagedGateway {
                        allocation: wire::ManagedAllocation::HostGroup(generation(6)),
                        prefix: prefix("172.22.3.0/24"),
                        key: [5; 32],
                    },
                    wire::ManagedGateway {
                        allocation: wire::ManagedAllocation::RemoteRegion(wire::RegionId(
                            generation(12),
                        )),
                        prefix: prefix("10.82.0.0/16"),
                        key: [5; 32],
                    },
                ],
                digest: [0x42; 32],
            }],
        )
        .unwrap();
        let mut grant = wire::ManagedGatewayGrant {
            configuration_generation: generation(1),
            pair: authority.identity(generation(1), HOME, OLD).unwrap(),
            allocation: wire::ManagedAllocation::HostGroup(generation(6)),
            prefix: prefix("172.22.3.0/24"),
            admitted_gateway_key: [5; 32],
        };
        let mut witness = ManagedSubnetPath {
            path: LegacySubnetPath {
                prefix: grant.prefix,
                advertiser: PeerId(5),
                hops: 1,
                connection: 8,
                next_hop: PeerId(5),
            },
            claimed_instance: "display-only".to_owned(),
            announced_admitted_key: [5; 32],
            next_hop_admitted_key: [5; 32],
            end_session: Some(ManagedEndSession {
                namespace: Namespace::Direct,
                peer_static: [5; 32],
                generation: 1,
            }),
        };
        let prove = |grant: &wire::ManagedGatewayGrant, witness: &ManagedSubnetPath| {
            authority.prove_gateway(HOME, OLD, grant, witness, interface(2, 3), generation(4))
        };
        assert_eq!(
            prove(&grant, &witness).unwrap().class,
            RouteClass::HostGroup
        );
        grant.admitted_gateway_key = [6; 32];
        witness.announced_admitted_key = [6; 32];
        witness.next_hop_admitted_key = [6; 32];
        witness.end_session.as_mut().unwrap().peer_static = [6; 32];
        assert!(prove(&grant, &witness).is_none());
        grant.admitted_gateway_key = [5; 32];
        witness.announced_admitted_key = [5; 32];
        witness.next_hop_admitted_key = [5; 32];
        witness.end_session.as_mut().unwrap().peer_static = [5; 32];
        witness.next_hop_admitted_key = [8; 32];
        assert!(prove(&grant, &witness).is_none());
        witness.next_hop_admitted_key = [5; 32];
        witness.path.next_hop = PeerId(8);
        assert!(prove(&grant, &witness).is_none());
        witness.end_session = None;
        assert!(prove(&grant, &witness).is_none());
        witness.end_session = Some(ManagedEndSession {
            namespace: Namespace::Relay,
            peer_static: [8; 32],
            generation: 2,
        });
        assert!(prove(&grant, &witness).is_none());
        witness.end_session.as_mut().unwrap().peer_static = [5; 32];
        assert_eq!(
            prove(&grant, &witness).unwrap().class,
            RouteClass::HostGroup
        );
        grant.configuration_generation = generation(9);
        assert!(prove(&grant, &witness).is_none());
        grant.configuration_generation = generation(1);
        grant.allocation = wire::ManagedAllocation::RemoteRegion(wire::RegionId(generation(12)));
        assert!(prove(&grant, &witness).is_none());
        grant.prefix = prefix("10.82.0.0/16");
        witness.path.prefix = grant.prefix;
        assert_eq!(
            prove(&grant, &witness).unwrap().class,
            RouteClass::RemoteRegion
        );
    }

    fn interface(index: u32, epoch: u64) -> Interface {
        Interface {
            namespace: generation(1),
            ifindex: NonZeroU32::new(index).unwrap(),
            generation: generation(epoch),
        }
    }

    fn snapshot() -> RouteSnapshot {
        let active = |interface| ActiveNetwork {
            interface,
            ipv4_ready: true,
            ipv6_ready: true,
            other_advertisements: 0,
        };
        RouteSnapshot {
            configuration_generation: generation(1),
            observation_generation: generation(1),
            namespace: generation(1),
            ipv4_routes_complete: true,
            ipv6_routes_complete: true,
            ipv6_forwarding_verified: false,
            active: BTreeMap::from([
                (HOME.to_owned(), active(interface(2, 1))),
                (OLD.to_owned(), active(interface(3, 1))),
            ]),
            selected: Vec::new(),
        }
    }

    fn route(cidr: &str, index: u32, class: RouteClass, epoch: u64) -> SelectedRoute {
        SelectedRoute {
            prefix: prefix(cidr),
            origin: RouteOrigin::Proven(RouteProof {
                owner: interface(index, 1),
                class,
                selection_generation: generation(epoch),
            }),
        }
    }

    fn blocked(cidr: &str) -> SelectedRoute {
        SelectedRoute {
            prefix: prefix(cidr),
            origin: RouteOrigin::Blocked,
        }
    }

    fn prefixes(plan: &RoutePlan, direction: Direction) -> BTreeSet<IpNet> {
        plan.routes
            .iter()
            .filter(|route| route.direction == direction)
            .map(|route| route.prefix)
            .collect()
    }

    #[test]
    fn proves_virtual_business_remote_and_group_routes_without_widening() {
        use RouteClass::*;

        let mut live = snapshot();
        live.selected = vec![
            route("10.80.0.0/24", 3, LegacyVirtual, 1),
            route("192.168.0.0/16", 3, LegacyBusiness, 2),
            route("10.81.0.0/24", 2, HomeVirtual, 3),
            route("10.82.7.0/24", 2, RemoteRegion, 4),
            route("172.22.3.0/24", 2, HostGroup, 5),
            route("172.22.4.0/24", 2, RemoteRegion, 6), // Wrong class for the grant.
            route("172.22.6.0/24", 3, HostGroup, 7),    // Wrong egress.
            route("10.88.0.0/16", 2, RemoteRegion, 8),  // Outside every grant.
        ];
        let plan = checked(1).effective(&live, &RoutePlan::default());
        assert_eq!(
            prefixes(&plan, Direction::ToManaged),
            BTreeSet::from([prefix("10.80.0.0/24"), prefix("192.168.24.0/24")])
        );
        assert_eq!(
            prefixes(&plan, Direction::ToLegacy),
            BTreeSet::from([
                prefix("10.81.0.0/24"),
                prefix("10.82.7.0/24"),
                prefix("172.22.3.0/24")
            ])
        );
        let directions = plan.forwarding_directions();
        assert_eq!(directions.len(), 2);
        let to_managed = &directions[0];
        let to_legacy = &directions[1];
        assert_eq!(to_managed.direction, Direction::ToManaged);
        assert_eq!(to_legacy.direction, Direction::ToLegacy);
        assert_eq!(to_managed.ingress, to_legacy.egress);
        assert_eq!(to_legacy.ingress, to_managed.egress);
        assert_eq!(to_managed.destinations, to_legacy.sources);
        assert_eq!(to_legacy.destinations, to_managed.sources);
        assert_eq!(to_managed.translated, vec![prefix("192.168.24.0/24")]);
        assert!(to_legacy.translated.is_empty());

        live.selected
            .retain(|route| route.prefix != prefix("10.81.0.0/24"));
        live.observation_generation = generation(2);
        let after = checked(1).effective(&live, &plan);
        assert!(!after.routes.is_empty());
        assert!(after.forwarding_directions().is_empty());
    }

    #[test]
    fn preserves_exact_children_when_a_foreign_or_ambiguous_route_blocks_a_parent() {
        use RouteClass::*;

        let mut live = snapshot();
        live.selected = vec![
            route("192.168.0.0/16", 3, LegacyBusiness, 1),
            blocked("192.168.16.0/20"), // Between the proof and the grant.
            route("192.168.24.64/26", 3, LegacyBusiness, 2),
            blocked("192.168.24.64/26"), // Ambiguous equal-length decision.
            route("192.168.24.128/26", 3, LegacyBusiness, 3),
            route("172.22.1.0/24", 2, HostGroup, 4),
            blocked("172.22.1.2/32"), // No synthesized complements.
            route("172.22.1.128/25", 2, HostGroup, 5),
            route("0.0.0.0/0", 2, RemoteRegion, 6), // Defaults never prove anything.
        ];
        let plan = checked(1).effective(&live, &RoutePlan::default());
        assert_eq!(
            prefixes(&plan, Direction::ToManaged),
            BTreeSet::from([prefix("192.168.24.128/26")])
        );
        assert_eq!(
            prefixes(&plan, Direction::ToLegacy),
            BTreeSet::from([prefix("172.22.1.128/25")])
        );
    }

    #[test]
    fn loss_is_directional_and_old_observations_cannot_restore_a_withdrawn_route() {
        let grants = checked(1);
        let mut original = snapshot();
        original.selected = vec![
            route("10.80.0.0/24", 3, RouteClass::LegacyVirtual, 1),
            route("10.81.0.0/24", 2, RouteClass::HomeVirtual, 2),
            route("172.22.3.0/24", 2, RouteClass::HostGroup, 3),
        ];
        let first = grants.effective(&original, &RoutePlan::default());
        let mut changed = snapshot();
        changed.observation_generation = generation(2);
        changed.selected = vec![
            route("10.80.0.0/24", 3, RouteClass::LegacyVirtual, 1),
            route("172.22.3.0/24", 2, RouteClass::HostGroup, 4), // New active gateway.
        ];
        let next = grants.effective(&changed, &first);
        let delta = next.changes_since(&first);
        assert_eq!(delta.withdraw.len(), 2);
        assert!(delta
            .withdraw
            .iter()
            .all(|route| route.direction == Direction::ToLegacy));
        assert_eq!(delta.add[0].proof.selection_generation, generation(4));
        assert_eq!(delta.add.len(), 1);
        let stale = grants.effective(&original, &next);
        assert_eq!(stale.routes, next.routes);

        changed.observation_generation = generation(3);
        changed.active.get_mut(OLD).unwrap().interface = interface(3, 2);
        let restarted = grants.effective(&changed, &next);
        assert!(prefixes(&restarted, Direction::ToManaged).is_empty());
        assert_eq!(restarted.routes.len(), 1);
        assert_eq!(
            restarted.routes.iter().next().unwrap().ingress,
            interface(3, 2)
        );
        changed.observation_generation = generation(4);
        changed.active.remove(OLD);
        let stopped = grants.effective(&changed, &restarted);
        assert_eq!(stopped.changes_since(&restarted).withdraw.len(), 1);
        let replacement_config = checked(2).effective(&original, &stopped);
        assert!(replacement_config.routes.is_empty());
        assert!(grants
            .effective(&original, &replacement_config)
            .routes
            .is_empty());
    }

    #[test]
    fn capacity_loss_is_per_ingress_and_incomplete_observations_withdraw_everything() {
        let grants = checked(1);
        let mut live = snapshot();
        live.selected = vec![
            route("10.80.0.0/24", 3, RouteClass::LegacyVirtual, 1),
            route("10.81.0.0/24", 2, RouteClass::HomeVirtual, 2),
        ];
        let first = grants.effective(&live, &RoutePlan::default());
        live.observation_generation = generation(2);
        live.active.get_mut(HOME).unwrap().other_advertisements = MAX_SUBNETS_PER_PEER;
        let full = grants.effective(&live, &first);
        assert_eq!(full.over_capacity, BTreeSet::from([HOME.to_owned()]));
        assert_eq!(
            full.changes_since(&first).withdraw[0].direction,
            Direction::ToManaged
        );
        assert_eq!(full.routes.len(), 1);
        live.observation_generation = generation(3);
        live.ipv4_routes_complete = false;
        assert_eq!(
            grants
                .effective(&live, &full)
                .changes_since(&full)
                .withdraw
                .len(),
            1
        );
    }

    #[test]
    fn ipv6_requires_verified_forwarding_and_path_evidence_without_disabling_ipv4() {
        use RouteClass::*;

        let mut home = network(HOME, "managed", "10.81.0.5/24");
        home.settings.address_v6 = Some(prefix("fd81::5/64"));
        let mut old = network(OLD, "legacy", "10.80.0.5/24");
        old.settings.address_v6 = Some(prefix("fd80::5/64"));
        let mut pair = pair();
        pair.to_managed.push(grant("fd80::/64", LegacyVirtual));
        pair.to_legacy.extend([
            grant("fd81::/64", HomeVirtual),
            grant("fd82:1234::/48", RemoteRegion),
            grant("fd83:1234::/48", HostGroup),
        ]);
        let checked = CheckedPlan::check(
            generation(1),
            1,
            true,
            &[source(&home), source(&old)],
            vec![pair],
        )
        .unwrap();
        let mut live = snapshot();
        live.selected = vec![
            route("10.80.0.0/24", 3, LegacyVirtual, 1),
            route("fd80::/64", 3, LegacyVirtual, 2),
            route("fd81::/64", 2, HomeVirtual, 3),
            route("fd82:1234:0:1::/64", 2, RemoteRegion, 4),
            route("fd83:1234:0:1::/64", 2, HostGroup, 5),
            blocked("fd83:1234:0:1::bad/128"),
        ];
        let unavailable = checked.effective(&live, &RoutePlan::default());
        assert_eq!(unavailable.routes.len(), 1);
        live.observation_generation = generation(2);
        live.ipv6_forwarding_verified = true;
        let dual = checked.effective(&live, &unavailable);
        assert_eq!(
            prefixes(&dual, Direction::ToManaged),
            BTreeSet::from([prefix("10.80.0.0/24"), prefix("fd80::/64")])
        );
        assert_eq!(
            prefixes(&dual, Direction::ToLegacy),
            BTreeSet::from([prefix("fd81::/64"), prefix("fd82:1234:0:1::/64")])
        );
        live.observation_generation = generation(3);
        live.active.get_mut(OLD).unwrap().ipv6_ready = false;
        let lost = checked.effective(&live, &dual);
        let changes = lost.changes_since(&dual);
        assert_eq!(changes.withdraw.len(), 3);
        assert!(changes.withdraw.iter().all(|route| !route.prefix.is_ipv4()));
        assert_eq!(lost.routes.len(), 1);
    }

    #[test]
    fn requires_valid_panel_pairs_and_disjoint_legacy_networks() {
        use ValidationError::{Overlap, Pair, Platform, Prefix, Version};

        let home = network(HOME, "managed", "10.81.0.5/24");
        let mut old = network(OLD, "legacy", "10.80.0.5/24");
        let second = network("mesh-other", "legacy", "10.79.0.5/24");
        let check = |networks: &[Network<'_>], pairs| {
            CheckedPlan::check(generation(1), 1, true, networks, pairs)
        };
        let sources = [source(&home), source(&old), source(&second)];
        let mut other = pair();
        other.legacy_tag = second.tag.clone();
        other.to_managed = vec![grant("10.79.0.0/24", RouteClass::LegacyVirtual)];
        assert!(check(&sources, vec![pair(), other]).is_ok());
        assert!(matches!(check(&sources, vec![pair(), pair()]), Err(Pair)));

        let mut local = source(&old);
        local.origin = NetworkOrigin::RetainedLocal;
        assert!(matches!(
            check(&[source(&home), local], vec![pair()]),
            Err(Pair)
        ));
        let mut bad = pair();
        bad.to_managed
            .push(grant("10.82.7.0/24", RouteClass::LegacyBusiness));
        assert!(matches!(check(&sources, vec![bad]), Err(Overlap)));
        let mut bad = pair();
        bad.to_legacy
            .push(grant("10.88.0.7/16", RouteClass::RemoteRegion));
        assert!(matches!(check(&sources, vec![bad]), Err(Prefix)));
        let mut bad = pair();
        bad.to_managed
            .retain(|grant| grant.class != RouteClass::LegacyVirtual);
        assert!(matches!(check(&sources, vec![bad]), Err(Prefix)));
        let mut bad = pair();
        bad.to_legacy
            .push(grant("fd83:1234::/48", RouteClass::HostGroup));
        assert!(matches!(check(&sources, vec![bad]), Err(Prefix)));
        assert!(matches!(
            CheckedPlan::check(generation(1), 2, true, &sources, vec![pair()]),
            Err(Version)
        ));
        assert!(matches!(
            CheckedPlan::check(generation(1), 1, false, &sources, vec![pair()]),
            Err(Platform)
        ));
        old.settings.relay = false;
        assert!(matches!(
            check(&[source(&home), source(&old)], vec![pair()]),
            Err(Pair)
        ));
        old.settings.relay = true;
        old.settings.role = Role::Access;
        assert!(matches!(
            check(&[source(&home), source(&old)], vec![pair()]),
            Err(Pair)
        ));
    }
}
