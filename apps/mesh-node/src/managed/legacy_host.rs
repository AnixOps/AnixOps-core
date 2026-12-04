//! Lower exact selected migration routes into one owned Linux host transaction.
//! The caller holds the host lock and proves the link and local-delivery
//! identities. Driver advertisements are candidates until the host commits.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::num::NonZeroU64;

use mesh_bridge::legacy_ownership::{self, Family, Journal, OwnerRecord, Scope};
use mesh_bridge::legacy_rules;
use outbound_mesh::legacy_forwarding::wire::{Authority, PairIdentity};
use outbound_mesh::legacy_forwarding::{Direction, EffectiveRoute, Interface, RoutePlan};
use outbound_mesh::IpNet;

use super::legacy_observation::MigrationAdvertisement;

type Path = (Interface, Interface);

#[derive(Default)]
struct PathPolicy {
    sources: Vec<IpNet>,
    destinations: Vec<IpNet>,
    translated: Vec<IpNet>,
    local_delivery: Vec<IpNet>,
    protected: Vec<IpNet>,
    nat: [Option<Translation>; 2],
}

struct Translation {
    identity: PairIdentity,
    // Both directions of one family contribute to the exact source ×
    // destination policy. A change in either invalidates this owner.
    proofs: Vec<EffectiveRoute>,
    record: OwnerRecord,
}

pub(super) struct HostPolicy {
    namespace: NonZeroU64,
    names: BTreeMap<Interface, String>,
    paths: BTreeMap<Path, PathPolicy>,
    pub advertisements: Vec<MigrationAdvertisement>,
}

impl HostPolicy {
    /// Install only verified local-delivery guards and covers from the
    /// previously committed policy. Empty guard entries can represent a
    /// qualified path with no relevant local-table entries.
    pub fn guard_only(
        namespace: NonZeroU64,
        names: &BTreeMap<Interface, String>,
        guards: &BTreeMap<Path, Vec<IpNet>>,
        previous: Option<&Self>,
    ) -> io::Result<Self> {
        let mut policy = previous.map_or_else(
            || Self {
                namespace,
                names: BTreeMap::new(),
                paths: BTreeMap::new(),
                advertisements: Vec::new(),
            },
            Self::retirement,
        );
        if policy.namespace != namespace {
            return Err(invalid("migration policies belong to different namespaces"));
        }
        for (&(ingress, egress), local) in guards {
            for interface in [ingress, egress] {
                let name = names
                    .get(&interface)
                    .filter(|_| interface.namespace == namespace)
                    .ok_or_else(|| invalid("missing exact migration interface"))?;
                let previous = policy.names.insert(interface, name.clone());
                if previous.is_some_and(|previous| previous != *name) {
                    return Err(invalid("migration interface name changed"));
                }
            }
            let path = policy.paths.entry((ingress, egress)).or_default();
            extend_exact(&mut path.local_delivery, local);
        }
        policy.validate()?;
        Ok(policy)
    }

    pub fn compile(
        namespace: NonZeroU64,
        plan: &RoutePlan,
        authority: &Authority,
        names: &BTreeMap<Interface, String>,
        guards: &BTreeMap<Path, Vec<IpNet>>,
        previous: Option<&Self>,
        mut next_owner: impl FnMut() -> io::Result<NonZeroU64>,
    ) -> io::Result<Self> {
        let mut policy = Self::guard_only(namespace, names, guards, previous)?;
        let mut prefixes = BTreeMap::<_, Vec<_>>::new();
        let mut proofs_by_family = BTreeMap::<_, Vec<_>>::new();
        for route in &plan.routes {
            proofs_by_family
                .entry((
                    &route.managed_tag,
                    &route.legacy_tag,
                    route.prefix.is_ipv4(),
                ))
                .or_default()
                .push(route);
        }
        let previous_owners: BTreeSet<_> = previous
            .into_iter()
            .flat_map(|previous| previous.paths.values())
            .flat_map(|path| path.nat.iter().flatten().map(|nat| nat.record.owner))
            .collect();

        for direction in plan.forwarding_directions() {
            let key = (direction.ingress, direction.egress);
            if !guards.contains_key(&key) {
                return Err(invalid("migration local delivery was not qualified"));
            }
            let path = policy.paths.get_mut(&key).expect("qualified guard path");
            let ipv4 = direction.destinations[0].is_ipv4();
            let index = usize::from(!ipv4);
            let proofs = &proofs_by_family[&(&direction.managed_tag, &direction.legacy_tag, ipv4)];
            let generation = proofs[0].configuration_generation;
            let pair = authority
                .identity(generation, &direction.managed_tag, &direction.legacy_tag)
                .filter(|_| {
                    proofs
                        .iter()
                        .all(|route| route.configuration_generation == generation)
                })
                .ok_or_else(|| invalid("missing authority for migration route generation"))?;
            let (tag, owner_direction) = match direction.direction {
                Direction::ToManaged => (
                    direction.managed_tag.clone(),
                    legacy_ownership::Direction::ToManaged,
                ),
                Direction::ToLegacy => (
                    direction.legacy_tag.clone(),
                    legacy_ownership::Direction::ToLegacy,
                ),
            };

            if path
                .destinations
                .iter()
                .any(|prefix| prefix.is_ipv4() == ipv4)
            {
                return Err(invalid(
                    "multiple migration policies for one path and family",
                ));
            }
            if !direction.translated.is_empty() {
                let proofs: Vec<_> = proofs.iter().map(|route| (**route).clone()).collect();
                let scope = Scope {
                    bridge_id: pair.bridge_id.0,
                    managed_id: pair.managed_id.0,
                    legacy_id: pair.legacy_id.0,
                    managed_tag: direction.managed_tag,
                    legacy_tag: direction.legacy_tag,
                    direction: owner_direction,
                    family: if ipv4 { Family::Ipv4 } else { Family::Ipv6 },
                };
                let existing = previous
                    .and_then(|previous| previous.paths.get(&key))
                    .and_then(|previous| previous.nat[index].as_ref())
                    .filter(|existing| {
                        existing.identity == pair
                            && existing.proofs == proofs
                            && existing.record.scope == scope
                            && existing.record.sources == direction.sources
                            && existing.record.translated_destinations == direction.translated
                            && existing.record.terminal_destinations == direction.destinations
                    });
                let owner = match existing {
                    Some(existing) => existing.record.owner,
                    None => {
                        let owner = next_owner()?;
                        if previous_owners.contains(&owner) {
                            return Err(invalid("migration owner was already reserved"));
                        }
                        owner
                    }
                };
                path.nat[index] = Some(Translation {
                    identity: pair,
                    proofs,
                    record: OwnerRecord {
                        owner,
                        scope,
                        sources: direction.sources.clone(),
                        translated_destinations: direction.translated.clone(),
                        terminal_destinations: direction.destinations.clone(),
                    },
                });
            }

            extend_exact(&mut path.sources, &direction.sources);
            extend_exact(&mut path.destinations, &direction.destinations);
            extend_exact(&mut path.translated, &direction.translated);
            extend_exact(
                prefixes.entry((tag, direction.ingress)).or_default(),
                &direction.destinations,
            );
        }
        for ((ingress, egress), path) in &policy.paths {
            if policy
                .paths
                .iter()
                .any(|((other_ingress, other_egress), other)| {
                    ingress == other_ingress
                        && egress != other_egress
                        && path
                            .protected
                            .iter()
                            .any(|old| other.destinations.iter().any(|new| old.overlaps(new)))
                })
            {
                return Err(invalid("retiring route overlaps another migration path"));
            }
        }
        policy.advertisements = prefixes
            .into_iter()
            .map(|((tag, interface), prefixes)| MigrationAdvertisement {
                tag,
                interface,
                prefixes,
            })
            .collect();
        policy.validate()?;
        Ok(policy)
    }

    /// Preserve local delivery and exact covers while withdrawing the
    /// previously published driver routes. Install with an empty desired
    /// journal, then finish the replacement after withdrawal is acknowledged.
    pub fn retirement(&self) -> Self {
        let paths = self
            .paths
            .iter()
            .map(|(&key, path)| {
                let mut protected = path.protected.clone();
                extend_exact(&mut protected, &path.destinations);
                (
                    key,
                    PathPolicy {
                        local_delivery: path.local_delivery.clone(),
                        protected,
                        ..PathPolicy::default()
                    },
                )
            })
            .collect();
        Self {
            namespace: self.namespace,
            names: self.names.clone(),
            paths,
            advertisements: Vec::new(),
        }
    }

    /// Include inherited covers even if this policy did not publish the
    /// corresponding routes itself.
    pub(super) fn cover_ingresses(&self) -> impl Iterator<Item = Interface> + '_ {
        self.paths
            .iter()
            .filter(|(_, path)| !path.protected.is_empty() || !path.destinations.is_empty())
            .map(|((ingress, _), _)| *ingress)
    }

    pub fn directions(&self) -> Vec<legacy_rules::Direction<'_>> {
        let link = |interface: &Interface| legacy_rules::Link {
            index: interface.ifindex,
            name: &self.names[interface],
        };
        self.paths
            .iter()
            .map(|((ingress, egress), path)| legacy_rules::Direction {
                ingress: link(ingress),
                egress: link(egress),
                sources: &path.sources,
                destinations: &path.destinations,
                protected: &path.protected,
                local_delivery: &path.local_delivery,
                translated: &path.translated,
                nat_v4: path.nat[0].as_ref().map(|nat| nat.record.owner),
                nat_v6: path.nat[1].as_ref().map(|nat| nat.record.owner),
            })
            .collect()
    }

    pub fn journal(&self) -> io::Result<Journal> {
        let owners = self
            .paths
            .values()
            .flat_map(|path| path.nat.iter().flatten().map(|nat| nat.record.clone()))
            .collect();
        Journal::new(self.namespace, owners)
    }

    fn validate(&self) -> io::Result<()> {
        let mut ifindices = BTreeSet::new();
        if self
            .names
            .keys()
            .any(|link| !ifindices.insert(link.ifindex))
        {
            return Err(invalid("conflicting migration interface generations"));
        }
        legacy_rules::replacement(&self.directions())?;
        self.journal()?;
        Ok(())
    }
}

fn extend_exact(target: &mut Vec<IpNet>, prefixes: &[IpNet]) {
    target.extend_from_slice(prefixes);
    target.sort_unstable();
    target.dedup();
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(all(test, target_endian = "little"))]
mod tests {
    use std::num::NonZeroU32;

    use outbound_mesh::legacy_forwarding::wire::{BridgeId, DecodedPair, LegacyId, RegionId};
    use outbound_mesh::legacy_forwarding::{
        ActiveNetwork, Grant, Network, NetworkOrigin, PairGrant, RouteClass, RouteOrigin,
        RouteProof, RouteSnapshot, SelectedRoute,
    };
    use outbound_mesh::status::ManagedNetwork;
    use outbound_mesh::MeshConfig;
    use serde_json::json;

    use super::*;

    const HOME: &str = "mesh-home";
    const LEGACY: &str = "mesh-legacy";

    fn id(number: u64) -> NonZeroU64 {
        NonZeroU64::new(number).unwrap()
    }

    fn prefix(cidr: &str) -> IpNet {
        IpNet::parse(cidr).unwrap()
    }

    fn network(tag: &str, kind: &str, ipv4: &str, ipv6: &str) -> ManagedNetwork {
        let config: MeshConfig = serde_json::from_value(json!({
            "config_version": 1,
            "network": {
                "name": tag,
                "secret": "fixture",
                "kind": kind,
                "secure_mode": kind == "managed",
                "native_keys": (kind == "managed").then_some(["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]),
            },
            "node": { "address": ipv4, "address_v6": ipv6, "role": "full", "listen": [{ "transport": "tcp" }] },
            "peers": [],
        }))
        .unwrap();
        ManagedNetwork {
            tag: tag.to_owned(),
            settings: config.validate().unwrap(),
        }
    }

    #[test]
    fn lowers_only_installable_families_and_retires_exact_owners_and_covers() {
        use RouteClass::*;

        let managed = network(HOME, "managed", "10.81.0.5/24", "fd81::5/64");
        let legacy = network(LEGACY, "legacy", "10.80.0.5/24", "fd80::5/64");
        let interface = |index| Interface {
            namespace: id(1),
            ifindex: NonZeroU32::new(index).unwrap(),
            generation: id(1),
        };
        let home = interface(2);
        let old = interface(3);
        let routes = [
            ("10.81.0.0/24", HomeVirtual, home),
            ("fd81::/64", HomeVirtual, home),
            ("10.80.0.0/24", LegacyVirtual, old),
            ("fd80::/64", LegacyVirtual, old),
            ("192.168.24.0/24", LegacyBusiness, old),
            ("fd90::/64", LegacyBusiness, old),
        ];
        let grants = |owner| {
            routes
                .iter()
                .filter(|(_, _, link)| *link == owner)
                .map(|(cidr, class, _)| Grant {
                    prefix: prefix(cidr),
                    class: *class,
                })
                .collect()
        };
        let authority = Authority::bind(
            id(1),
            true,
            &[&managed, &legacy].map(|network| Network {
                network,
                origin: NetworkOrigin::Control,
            }),
            vec![DecodedPair {
                bridge_id: BridgeId(id(7)),
                managed_id: RegionId(id(8)),
                legacy_id: LegacyId(id(9)),
                digest: [0x42; 32],
                managed_gateways: Vec::new(),
                grant: PairGrant {
                    managed_tag: HOME.to_owned(),
                    legacy_tag: LEGACY.to_owned(),
                    to_managed: grants(old),
                    to_legacy: grants(home),
                },
            }],
        )
        .unwrap();
        let mut snapshot = RouteSnapshot {
            configuration_generation: id(1),
            observation_generation: id(1),
            namespace: id(1),
            ipv4_routes_complete: true,
            ipv6_routes_complete: true,
            ipv6_forwarding_verified: true,
            active: [(HOME, home), (LEGACY, old)]
                .into_iter()
                .map(|(tag, interface)| {
                    (
                        tag.to_owned(),
                        ActiveNetwork {
                            interface,
                            ipv4_ready: true,
                            ipv6_ready: true,
                            other_advertisements: 0,
                        },
                    )
                })
                .collect(),
            selected: routes
                .into_iter()
                .map(|(cidr, class, owner)| SelectedRoute {
                    prefix: prefix(cidr),
                    origin: RouteOrigin::Proven(RouteProof {
                        owner,
                        class,
                        selection_generation: id(1),
                    }),
                })
                .collect(),
        };
        let names = BTreeMap::from([(home, "mesh0".to_owned()), (old, "mesh1".to_owned())]);
        let guards = BTreeMap::from([
            (
                (home, old),
                vec![prefix("10.80.0.5/32"), prefix("fd80::5/128")],
            ),
            (
                (old, home),
                vec![prefix("10.81.0.5/32"), prefix("fd81::5/128")],
            ),
        ]);
        let plan = authority.plan().effective(&snapshot, &RoutePlan::default());
        let mut owners = (42..).map(id);
        let initial = HostPolicy::compile(id(1), &plan, &authority, &names, &guards, None, || {
            Ok(owners.next().unwrap())
        })
        .unwrap();
        let directions = initial.directions();
        assert_eq!(directions.len(), 2);
        assert_eq!(directions[0].ingress.index, home.ifindex);
        assert_eq!(directions[0].egress.index, old.ifindex);
        assert_ne!(directions[0].nat_v4, directions[0].nat_v6);
        assert!(directions[0].nat_v4.is_some() && directions[0].nat_v6.is_some());
        assert_eq!(directions[1].nat_v4, None);
        assert_eq!(directions[1].nat_v6, None);
        assert_eq!(initial.journal().unwrap().records().len(), 2);
        assert_eq!(initial.advertisements.len(), 2);
        assert_eq!(initial.advertisements[0].tag, HOME);
        assert_eq!(initial.advertisements[0].interface, home);
        assert_eq!(initial.advertisements[0].prefixes.len(), 4);

        snapshot.observation_generation = id(2);
        snapshot
            .selected
            .retain(|route| route.prefix != prefix("fd81::/64"));
        let plan = authority.plan().effective(&snapshot, &plan);
        let replacement = HostPolicy::compile(
            id(1),
            &plan,
            &authority,
            &names,
            &guards,
            Some(&initial),
            || panic!("the unchanged IPv4 owner should be reused"),
        )
        .unwrap();
        let next = replacement.directions();
        assert_eq!(next[0].nat_v4, directions[0].nat_v4);
        assert_eq!(next[0].nat_v6, None);
        assert!(next[0].destinations.iter().all(IpNet::is_ipv4));
        assert!(next[0].protected.contains(&prefix("fd90::/64")));
        assert!(next[1].protected.contains(&prefix("fd81::/64")));
        assert_eq!(next[0].local_delivery, guards[&(home, old)]);
        assert!(replacement
            .advertisements
            .iter()
            .all(|route| { route.prefixes.iter().all(IpNet::is_ipv4) }));

        let retiring = replacement.retirement();
        assert!(retiring.advertisements.is_empty());
        assert!(retiring.journal().unwrap().records().is_empty());
        for direction in retiring.directions() {
            assert!(direction.sources.is_empty());
            assert!(direction.destinations.is_empty());
            assert!(direction.translated.is_empty());
            assert!(!direction.protected.is_empty());
            assert!(!direction.local_delivery.is_empty());
        }
    }
}
