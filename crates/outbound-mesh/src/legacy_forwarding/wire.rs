//! The v1 forwarding declaration in a complete managed mesh request.
//!
//! The digest binds canonical desired values. Only the authenticated
//! management adapter can establish endpoint origin and an accepted config
//! generation; these decoded pairs cannot activate forwarding.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::num::NonZeroU64;

use ring::digest::{Context, SHA256};
use serde::Deserialize;

use super::{CheckedPlan, Grant, PairGrant, RouteClass, ValidationError};
use crate::scope::is_intranet_network;
use crate::status::{valid_tag, ManagedNetwork};
use crate::IpNet;

const VERSION: u32 = 1;
/// Listed only when the managed runtime can enforce and revoke this contract.
pub const FEATURE: &str = "mesh_legacy_forwarding_v1";
const DIGEST_DOMAIN: &str = FEATURE;
pub const MAX_BYTES: usize = 64 * 1024;
const MAX_PAIRS: usize = 32;
const MAX_GRANTS: usize = 256;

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
    pub digest: [u8; 32],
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
    digest: String,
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
    {
        return Err("section exceeds 32 pairs or 256 grants");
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
        let home = home.settings.virtual_subnets();
        let to_managed = grants(&pair.to_managed, true, &home)?;
        let to_legacy = grants(&pair.to_legacy, false, &home)?;
        let digest = canonical_digest(pair);
        if !hex_matches(&pair.digest, &digest) {
            return Err("pair digest must match the canonical declared values");
        }
        pairs.push(DecodedPair {
            bridge_id,
            managed_id,
            legacy_id,
            grant: PairGrant {
                managed_tag: managed_tag.to_owned(),
                legacy_tag: legacy_tag.to_owned(),
                to_managed,
                to_legacy,
            },
            digest,
        });
    }
    CheckedPlan::check_grants(networks, pairs.iter().map(|pair| &pair.grant)).map_err(|error| {
        match error {
            ValidationError::Prefix => "each authorized family needs both exact virtual grants",
            ValidationError::Overlap => "overlapping grants or virtual networks",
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
