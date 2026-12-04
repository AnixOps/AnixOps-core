//! The v1 forwarding declaration in a complete managed mesh request.
//!
//! The digest binds canonical desired values. Only the authenticated
//! management adapter can establish endpoint origin and an accepted config
//! generation; these decoded pairs cannot activate forwarding.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::num::NonZeroU64;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use ring::digest::{Context, SHA256};
use serde::Deserialize;

use super::{CheckedPlan, Grant, Interface, PairGrant, RouteClass, RouteProof, ValidationError};
use crate::node::ManagedSubnetPath;
use crate::scope::is_intranet_network;
use crate::secure::session::Namespace;
use crate::status::{valid_tag, ManagedNetwork};
use crate::IpNet;

const VERSION: u32 = 1;
/// Listed only when the managed runtime can enforce and revoke this contract.
pub const FEATURE: &str = "mesh_legacy_forwarding_v1";
const DIGEST_DOMAIN: &str = FEATURE;
pub const MAX_BYTES: usize = 64 * 1024;
const MAX_PAIRS: usize = 32;
const MAX_GRANTS: usize = 256;
const MAX_GATEWAYS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct BridgeId(pub NonZeroU64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RegionId(pub NonZeroU64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct LegacyId(pub NonZeroU64);

/// Explicit network declarations from the same full request. This is a
/// syntax and settings check, independent of trusted Control provenance.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DeclaredKind {
    ManagedSecure,
    Legacy,
}

pub struct DecodedPair {
    pub bridge_id: BridgeId,
    pub managed_id: RegionId,
    pub legacy_id: LegacyId,
    pub grant: PairGrant,
    pub managed_gateways: Vec<ManagedGateway>,
    pub digest: [u8; 32],
}

/// Stable identities for one exact accepted pair, for the forwarding owner
/// and journal. A new control generation is tracked independently of the
/// digest: unchanged ranges may conceal changes to the selected gateway.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairIdentity {
    pub bridge_id: BridgeId,
    pub managed_id: RegionId,
    pub legacy_id: LegacyId,
    pub digest: [u8; 32],
}

/// The control-supplied plan and its stable identities. Constructing an
/// authority requires origins from the authenticated caller, not from the
/// JSON tags or the routing observation.
pub struct Authority {
    plan: CheckedPlan,
    identities: BTreeMap<String, BTreeMap<String, PairIdentity>>,
    gateways: BTreeMap<String, BTreeMap<String, Vec<ManagedGateway>>>,
}

/// The Control record authorizing an exact managed destination. A host-group
/// supernet or a peer's claimed membership is insufficient to construct it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ManagedAllocation {
    RemoteRegion(RegionId),
    HostGroup(NonZeroU64),
}

/// Exact Control-registered destination and the key on the paired managed
/// network. No session or host forwarding is implied by this declaration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManagedGateway {
    pub allocation: ManagedAllocation,
    pub prefix: IpNet,
    pub key: [u8; 32],
}

/// A registered destination and gateway from the same accepted Control
/// configuration as the pair. The gateway must own the admitted static key.
pub struct ManagedGatewayGrant {
    pub configuration_generation: NonZeroU64,
    pub pair: PairIdentity,
    pub allocation: ManagedAllocation,
    pub prefix: IpNet,
    pub admitted_gateway_key: [u8; 32],
}

impl Authority {
    pub fn bind(
        generation: NonZeroU64,
        linux: bool,
        networks: &[super::Network<'_>],
        pairs: Vec<DecodedPair>,
    ) -> Result<Self, ValidationError> {
        let mut identities = BTreeMap::<String, BTreeMap<String, PairIdentity>>::new();
        let mut bridges = BTreeSet::new();
        let mut legacies = BTreeSet::new();
        let mut regions_by_tag = BTreeMap::new();
        let mut tags_by_region = BTreeMap::new();
        let mut grants = Vec::with_capacity(pairs.len());
        let mut gateways = BTreeMap::<String, BTreeMap<String, Vec<ManagedGateway>>>::new();
        if pairs
            .iter()
            .map(|pair| pair.managed_gateways.len())
            .sum::<usize>()
            > MAX_GATEWAYS
        {
            return Err(ValidationError::Capacity);
        }
        for pair in pairs {
            let id = PairIdentity {
                bridge_id: pair.bridge_id,
                managed_id: pair.managed_id,
                legacy_id: pair.legacy_id,
                digest: pair.digest,
            };
            let managed_tag = &pair.grant.managed_tag;
            let legacy_tag = &pair.grant.legacy_tag;
            let home = networks
                .iter()
                .find(|network| network.network.tag == *managed_tag)
                .ok_or(ValidationError::Pair)?;
            validate_gateways(
                &pair.managed_gateways,
                id.managed_id,
                &pair.grant,
                &home.network.settings,
            )
            .map_err(|_| ValidationError::Pair)?;
            if !bridges.insert(id.bridge_id)
                || !legacies.insert(id.legacy_id)
                || regions_by_tag
                    .insert(managed_tag.clone(), id.managed_id)
                    .is_some_and(|previous| previous != id.managed_id)
                || tags_by_region
                    .insert(id.managed_id, managed_tag.clone())
                    .is_some_and(|previous| previous != *managed_tag)
            {
                return Err(ValidationError::Pair);
            }
            identities
                .entry(managed_tag.clone())
                .or_default()
                .insert(legacy_tag.clone(), id);
            gateways
                .entry(managed_tag.clone())
                .or_default()
                .insert(legacy_tag.clone(), pair.managed_gateways);
            grants.push(pair.grant);
        }
        let plan = CheckedPlan::check(generation, VERSION, linux, networks, grants)?;
        Ok(Self {
            plan,
            identities,
            gateways,
        })
    }

    /// Resolve host journal identity only for a direction from the current
    /// authority. Reusing a tag alone never establishes a relation.
    pub fn identity(
        &self,
        generation: NonZeroU64,
        managed_tag: &str,
        legacy_tag: &str,
    ) -> Option<PairIdentity> {
        if generation != self.plan.generation {
            return None;
        }
        self.identities.get(managed_tag)?.get(legacy_tag).copied()
    }

    pub fn plan(&self) -> &CheckedPlan {
        &self.plan
    }

    /// Exact registered destinations for this pair of the accepted plan.
    pub fn managed_gateways(&self, managed_tag: &str, legacy_tag: &str) -> &[ManagedGateway] {
        self.gateways
            .get(managed_tag)
            .and_then(|pairs| pairs.get(legacy_tag))
            .map_or(&[], Vec::as_slice)
    }

    /// Bind an established encrypted session with the registered gateway
    /// to an exact allocated destination. The caller independently verifies
    /// the Linux FIB and local interface generation. Relaying does not
    /// substitute the adjacent transport key for the destination's key.
    pub fn prove_gateway(
        &self,
        managed_tag: &str,
        legacy_tag: &str,
        grant: &ManagedGatewayGrant,
        selected: &ManagedSubnetPath,
        owner: Interface,
        selection_generation: NonZeroU64,
    ) -> Option<RouteProof> {
        let session = selected.end_session?;
        let direct = selected.path.advertiser == selected.path.next_hop;
        let namespace = if direct {
            Namespace::Direct
        } else {
            Namespace::Relay
        };
        if self.identity(grant.configuration_generation, managed_tag, legacy_tag)? != grant.pair
            || grant.prefix.address() != grant.prefix.network()
            || !self
                .gateways
                .get(managed_tag)?
                .get(legacy_tag)?
                .contains(&ManagedGateway {
                    allocation: grant.allocation,
                    prefix: grant.prefix,
                    key: grant.admitted_gateway_key,
                })
            || selected.path.prefix != grant.prefix
            || session.namespace != namespace
            || session.peer_static != grant.admitted_gateway_key
            || selected.announced_admitted_key != grant.admitted_gateway_key
            || (direct && selected.next_hop_admitted_key != grant.admitted_gateway_key)
        {
            return None;
        }
        let class = match grant.allocation {
            ManagedAllocation::RemoteRegion(id) if id != grant.pair.managed_id => {
                RouteClass::RemoteRegion
            }
            ManagedAllocation::HostGroup(_) => RouteClass::HostGroup,
            ManagedAllocation::RemoteRegion(_) => return None,
        };
        let pair = self
            .plan
            .pairs
            .iter()
            .find(|pair| pair.managed_tag == managed_tag && pair.legacy_tag == legacy_tag)?;
        if !pair.to_legacy.iter().any(|allowed| {
            allowed.class == class
                && if class == RouteClass::RemoteRegion {
                    allowed.prefix == grant.prefix
                } else {
                    allowed.prefix.covers(&grant.prefix)
                }
        }) {
            return None;
        }
        Some(RouteProof {
            owner,
            class,
            selection_generation,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    version: u32,
    pairs: Vec<Pair>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    bridge_id: String,
    managed: Endpoint,
    legacy: Endpoint,
    to_managed: Vec<Row>,
    to_legacy: Vec<Row>,
    #[serde(default)]
    managed_gateways: Vec<GatewayRow>,
    digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GatewayRow {
    kind: GatewayKind,
    id: String,
    cidr: String,
    key: String,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum GatewayKind {
    RemoteRegion,
    HostGroup,
}

impl GatewayKind {
    fn name(self) -> &'static str {
        match self {
            Self::RemoteRegion => "remote_region",
            Self::HostGroup => "host_group",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Endpoint {
    id: String,
    tag: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    class: Class,
    cidr: String,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Class {
    LegacyVirtual,
    LegacySubnet,
    Region,
    HostGroupSupernet,
}

impl Class {
    fn name(self) -> &'static str {
        match self {
            Self::LegacyVirtual => "legacy_virtual",
            Self::LegacySubnet => "legacy_subnet",
            Self::Region => "region",
            Self::HostGroupSupernet => "host_group_supernet",
        }
    }
}

/// Decode one bounded, non-null section. The complete PUT handles null and
/// omission as an empty replacement. Errors name a rule without echoing
/// any received values.
pub fn decode(
    raw: &str,
    networks: &[ManagedNetwork],
    declared: &BTreeMap<String, DeclaredKind>,
) -> Result<Vec<DecodedPair>, &'static str> {
    if raw.len() > MAX_BYTES {
        return Err("section exceeds 64 KiB");
    }
    let body: Body =
        serde_json::from_str(raw).map_err(|_| "invalid object, field value or repeated key")?;
    if body.version != VERSION {
        return Err("unsupported version");
    }
    if body.pairs.len() > MAX_PAIRS
        || body
            .pairs
            .iter()
            .map(|pair| pair.to_managed.len() + pair.to_legacy.len())
            .sum::<usize>()
            > MAX_GRANTS
        || body
            .pairs
            .iter()
            .any(|pair| pair.managed_gateways.len() > MAX_GATEWAYS)
        || body
            .pairs
            .iter()
            .map(|pair| pair.managed_gateways.len())
            .sum::<usize>()
            > MAX_GATEWAYS
    {
        return Err("section exceeds 32 pairs, 256 grants or 256 gateways");
    }
    let mut bridges = BTreeSet::new();
    let mut legacies = BTreeSet::new();
    let mut region_tags = BTreeMap::new();
    let mut region_ids = BTreeMap::new();
    let mut pairs = Vec::with_capacity(body.pairs.len());
    for pair in &body.pairs {
        let bridge_id = BridgeId(typed_id(&pair.bridge_id, "bridge-")?);
        let managed_id = RegionId(typed_id(&pair.managed.id, "region-")?);
        let legacy_id = LegacyId(typed_id(&pair.legacy.id, "legacy-")?);
        let managed_tag = pair.managed.tag.as_str();
        let legacy_tag = pair.legacy.tag.as_str();
        if !valid_tag(managed_tag)
            || !valid_tag(legacy_tag)
            || managed_tag == legacy_tag
            || declared.get(managed_tag) != Some(&DeclaredKind::ManagedSecure)
            || declared.get(legacy_tag) != Some(&DeclaredKind::Legacy)
        {
            return Err("each pair must name an explicit secure managed and legacy network");
        }
        if !bridges.insert(bridge_id)
            || !legacies.insert(legacy_id)
            || region_tags
                .insert(managed_id, managed_tag)
                .is_some_and(|tag| tag != managed_tag)
            || region_ids
                .insert(managed_tag, managed_id)
                .is_some_and(|id| id != managed_id)
        {
            return Err("repeated bridge or legacy identity, or ambiguous managed identity");
        }
        let home = networks
            .iter()
            .find(|network| network.tag == managed_tag)
            .ok_or("managed tag is missing from the complete replacement")?;
        let home_ranges = home.settings.virtual_subnets();
        let to_managed = grants(&pair.to_managed, true, &home_ranges)?;
        let to_legacy = grants(&pair.to_legacy, false, &home_ranges)?;
        let grant = PairGrant {
            managed_tag: managed_tag.to_owned(),
            legacy_tag: legacy_tag.to_owned(),
            to_managed,
            to_legacy,
        };
        let managed_gateways = gateway_rows(&pair.managed_gateways)?;
        validate_gateways(&managed_gateways, managed_id, &grant, &home.settings)?;
        let digest = canonical_digest(pair);
        if !hex_matches(&pair.digest, &digest) {
            return Err("pair digest must match the canonical declared values");
        }
        pairs.push(DecodedPair {
            bridge_id,
            managed_id,
            legacy_id,
            grant,
            managed_gateways,
            digest,
        });
    }
    CheckedPlan::check_grants(networks, pairs.iter().map(|pair| &pair.grant)).map_err(|error| {
        match error {
            ValidationError::Prefix => "each authorized family needs both exact virtual grants",
            ValidationError::Overlap => "overlapping grants or virtual networks",
            ValidationError::OrdinaryAdvertisement => {
                "an ordinary advertisement overlaps a migration grant on the same network"
            }
            ValidationError::Capacity => "grants exceed the per-network route limit",
            _ => "ineligible full relay pair or repeated legacy network",
        }
    })?;
    pairs.sort_by_key(|pair| (pair.managed_id, pair.legacy_id, pair.bridge_id));
    Ok(pairs)
}

fn typed_id(value: &str, kind: &str) -> Result<NonZeroU64, &'static str> {
    let number = value.strip_prefix(kind).ok_or("invalid typed identity")?;
    if !matches!(number.as_bytes().first(), Some(b'1'..=b'9'))
        || !number.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err("invalid typed identity");
    }
    number.parse().map_err(|_| "invalid typed identity")
}

fn gateway_rows(rows: &[GatewayRow]) -> Result<Vec<ManagedGateway>, &'static str> {
    rows.iter()
        .map(|row| {
            let allocation = match row.kind {
                GatewayKind::RemoteRegion => {
                    ManagedAllocation::RemoteRegion(RegionId(typed_id(&row.id, "region-")?))
                }
                GatewayKind::HostGroup => {
                    ManagedAllocation::HostGroup(typed_id(&row.id, "group-")?)
                }
            };
            let prefix = IpNet::parse(&row.cidr)
                .filter(|net| {
                    net.prefix() > 0 && is_intranet_network(net) && net.to_string() == row.cidr
                })
                .ok_or("gateway must use a canonical intranet CIDR")?;
            let decoded = STANDARD
                .decode(&row.key)
                .map_err(|_| "invalid gateway key")?;
            let key: [u8; 32] = decoded.try_into().map_err(|_| "invalid gateway key")?;
            if key == [0; 32] || STANDARD.encode(key) != row.key {
                return Err("invalid gateway key");
            }
            Ok(ManagedGateway {
                allocation,
                prefix,
                key,
            })
        })
        .collect()
}

fn validate_gateways(
    gateways: &[ManagedGateway],
    managed_id: RegionId,
    grant: &PairGrant,
    home: &crate::MeshSettings,
) -> Result<(), &'static str> {
    if gateways.len() > MAX_GATEWAYS {
        return Err("too many managed gateways");
    }
    let mut rows = BTreeSet::new();
    let mut prefixes = BTreeMap::new();
    for gateway in gateways {
        if gateway.key == [0; 32]
            || !home
                .native_keys
                .as_ref()
                .is_some_and(|keys| keys.contains(&gateway.key))
            || gateway.prefix.address() != gateway.prefix.network()
            || gateway.prefix.prefix() == 0
            || !is_intranet_network(&gateway.prefix)
            || !rows.insert((gateway.allocation, gateway.prefix, gateway.key))
            || prefixes
                .insert(gateway.allocation, gateway.prefix)
                .is_some_and(|prefix| prefix != gateway.prefix)
        {
            return Err("invalid, repeated or ambiguous managed gateway");
        }
        let authorized = match gateway.allocation {
            ManagedAllocation::RemoteRegion(id) if id != managed_id => grant
                .to_legacy
                .iter()
                .any(|row| row.class == RouteClass::RemoteRegion && row.prefix == gateway.prefix),
            ManagedAllocation::HostGroup(_) => grant.to_legacy.iter().any(|row| {
                row.class == RouteClass::HostGroup && row.prefix.covers(&gateway.prefix)
            }),
            _ => false,
        };
        if !authorized {
            return Err("gateway allocation is not covered by an authorized destination");
        }
    }
    Ok(())
}

fn grants(rows: &[Row], to_managed: bool, home: &[IpNet]) -> Result<Vec<Grant>, &'static str> {
    let mut host_groups = BTreeSet::new();
    let mut grants = Vec::with_capacity(rows.len());
    for row in rows {
        let prefix = IpNet::parse(&row.cidr)
            .filter(|net| {
                net.prefix() > 0 && is_intranet_network(net) && net.to_string() == row.cidr
            })
            .ok_or("grant must use a canonical intranet CIDR")?;
        let class = match (to_managed, row.class) {
            (true, Class::LegacyVirtual) => RouteClass::LegacyVirtual,
            (true, Class::LegacySubnet) => RouteClass::LegacyBusiness,
            (false, Class::Region) if home.contains(&prefix) => RouteClass::HomeVirtual,
            (false, Class::Region) => RouteClass::RemoteRegion,
            (false, Class::HostGroupSupernet) if host_groups.insert(prefix.is_ipv4()) => {
                RouteClass::HostGroup
            }
            (false, Class::HostGroupSupernet) => {
                return Err("repeated host-group supernet for one family")
            }
            _ => return Err("class is not permitted in its direction"),
        };
        grants.push(Grant { prefix, class });
    }
    Ok(grants)
}

fn canonical_digest(pair: &Pair) -> [u8; 32] {
    let mut record = String::new();
    writeln!(record, "{DIGEST_DOMAIN}").expect("write to string");
    writeln!(
        record,
        "pair\t{}\t{}\t{}\t{}\t{}",
        pair.bridge_id, pair.managed.id, pair.managed.tag, pair.legacy.id, pair.legacy.tag,
    )
    .expect("write to string");
    for (direction, rows) in [
        ("to_managed", &pair.to_managed),
        ("to_legacy", &pair.to_legacy),
    ] {
        let mut ordered: Vec<_> = rows
            .iter()
            .map(|row| (row.class.name(), row.cidr.as_str()))
            .collect();
        ordered.sort_unstable();
        for (class, cidr) in ordered {
            writeln!(record, "{direction}\t{class}\t{cidr}").expect("write to string");
        }
    }
    let mut gateways: Vec<_> = pair
        .managed_gateways
        .iter()
        .map(|row| {
            (
                row.kind.name(),
                row.id.as_str(),
                row.cidr.as_str(),
                row.key.as_str(),
            )
        })
        .collect();
    gateways.sort_unstable();
    for (kind, id, cidr, key) in gateways {
        writeln!(record, "managed_gateway\t{kind}\t{id}\t{cidr}\t{key}").expect("write to string");
    }
    let mut digest = Context::new(&SHA256);
    digest.update(record.as_bytes());
    digest.finish().as_ref().try_into().expect("SHA-256 length")
}

fn hex_matches(received: &str, bytes: &[u8; 32]) -> bool {
    const HEX: &[u8] = b"0123456789abcdef";
    let (digits, remainder) = received.as_bytes().as_chunks::<2>();
    remainder.is_empty()
        && digits.len() == bytes.len()
        && digits.iter().zip(bytes).all(|(hex, &byte)| {
            hex[0] == HEX[(byte >> 4) as usize] && hex[1] == HEX[(byte & 15) as usize]
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn vectors() -> Value {
        serde_json::from_str(include_str!(
            "../../tests/fixtures/r30-managed-gateways-v1.json"
        ))
        .unwrap()
    }

    fn request(value: &Value) -> Result<Vec<DecodedPair>, &'static str> {
        let mut networks = Vec::new();
        let mut declared = BTreeMap::new();
        for (index, value) in value["networks"].as_array().unwrap().iter().enumerate() {
            let mut config = value.clone();
            let tag = config
                .as_object_mut()
                .unwrap()
                .remove("tag")
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned();
            let settings = serde_json::from_value::<crate::MeshConfig>(config)
                .unwrap()
                .validate()
                .unwrap();
            declared.insert(
                tag.clone(),
                if index == 0 {
                    DeclaredKind::ManagedSecure
                } else {
                    DeclaredKind::Legacy
                },
            );
            networks.push(ManagedNetwork { tag, settings });
        }
        decode(
            &value["legacy_forwarding"].to_string(),
            &networks,
            &declared,
        )
    }

    #[test]
    fn shared_gateway_vectors_preserve_old_digest_and_bind_exact_rows() {
        for vector in vectors()["vectors"].as_array().unwrap() {
            let pair = request(&vector["request"]).unwrap();
            let rows = vector["request"]["legacy_forwarding"]["pairs"][0]["managed_gateways"]
                .as_array()
                .map_or(0, Vec::len);
            assert_eq!(pair[0].managed_gateways.len(), rows, "{}", vector["name"]);
        }
        let mut original = vectors()["vectors"][3]["request"].clone();
        original["legacy_forwarding"]["pairs"][0]["managed_gateways"]
            .as_array_mut()
            .unwrap()
            .reverse();
        assert!(request(&original).is_ok());
        let mut empty = vectors()["vectors"][0]["request"].clone();
        empty["legacy_forwarding"]["pairs"][0]["managed_gateways"] = json!([]);
        assert!(request(&empty).is_ok());
    }

    #[test]
    fn rejects_unregistered_ambiguous_noncanonical_and_out_of_scope_gateways() {
        let base = vectors()["vectors"][3]["request"].clone();
        let invalid_rows = [
            json!({"kind":"remote_region","id":"region-05","cidr":"10.151.0.0/16","key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}),
            json!({"kind":"remote_region","id":"region-4","cidr":"10.151.0.0/16","key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}),
            json!({"kind":"remote_region","id":"region-5","cidr":"10.151.0.1/16","key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}),
            json!({"kind":"remote_region","id":"region-5","cidr":"10.151.0.0/16","key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}),
            json!({"kind":"remote_region","id":"region-5","cidr":"10.151.0.0/16","key":"BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ="}),
            json!({"kind":"host_group","id":"group-12","cidr":"10.128.2.0/24","key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="}),
            json!({"kind":"host_group","id":"group-12","cidr":"10.127.2.0/24","key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=","extra":1}),
        ];
        for row in invalid_rows {
            let mut value = base.clone();
            value["legacy_forwarding"]["pairs"][0]["managed_gateways"] = json!([row]);
            assert!(request(&value).is_err());
        }
        let mut duplicate = base.clone();
        let rows = duplicate["legacy_forwarding"]["pairs"][0]["managed_gateways"]
            .as_array_mut()
            .unwrap();
        rows.push(rows[0].clone());
        assert!(request(&duplicate).is_err());
        let mut ambiguous = base.clone();
        let rows = ambiguous["legacy_forwarding"]["pairs"][0]["managed_gateways"]
            .as_array_mut()
            .unwrap();
        let mut second = rows[1].clone();
        second["cidr"] = json!("10.127.3.0/24");
        rows.push(second);
        assert!(request(&ambiguous).is_err());
        let mut oversized = base;
        let row = oversized["legacy_forwarding"]["pairs"][0]["managed_gateways"][0].clone();
        oversized["legacy_forwarding"]["pairs"][0]["managed_gateways"] = json!(vec![row; 257]);
        assert!(request(&oversized).is_err());
        let repeated = r#"{"kind":"remote_region","id":"region-5","id":"region-5","cidr":"10.151.0.0/16","key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}"#;
        assert!(serde_json::from_str::<GatewayRow>(repeated).is_err());
    }
}
