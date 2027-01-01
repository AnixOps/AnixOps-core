//! Records of page kinds 3 and 5 to 10 (§11.2).

use crate::signatures::valid_x25519_key;
use crate::wire::Reader;
use crate::{Ed25519PublicKey, GraphError, Prefix};

/// Revocation identity. The derived order is the wire order: node entries by
/// `(node_id, min_generation)`, then static key hashes by bytes.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum RevocationKey {
    Node { node_id: u32, min_generation: u32 },
    StaticKey([u8; 16]),
}

impl RevocationKey {
    /// The full item encoding used by pages and by `rs_digest`.
    pub(crate) fn encode(&self, since: u64, out: &mut Vec<u8>) {
        match self {
            Self::Node {
                node_id,
                min_generation,
            } => {
                out.push(0);
                out.extend_from_slice(&node_id.to_le_bytes());
                out.extend_from_slice(&min_generation.to_le_bytes());
            }
            Self::StaticKey(hash) => {
                out.push(1);
                out.extend_from_slice(hash);
            }
        }
        out.extend_from_slice(&since.to_le_bytes());
    }
}

pub(crate) fn decode_revocation(body: &mut Reader<'_>) -> Result<(RevocationKey, u64), GraphError> {
    let key = match body.u8()? {
        0 => RevocationKey::Node {
            node_id: body.u32()?,
            min_generation: body.u32()?,
        },
        1 => RevocationKey::StaticKey(body.array()?),
        _ => return Err(GraphError::Record),
    };
    Ok((key, body.u64()?))
}

pub(crate) fn decode_suspension(body: &mut Reader<'_>) -> Result<(u32, u64), GraphError> {
    Ok((body.u32()?, body.u64()?))
}

pub(crate) struct CaKeyRecord {
    pub(crate) key_id: u8,
    pub(crate) public: [u8; 32],
    pub(crate) key: Ed25519PublicKey,
    pub(crate) not_after: u64,
}

/// The CA page body repeats the record count in one byte.
pub(crate) fn decode_ca_keys(
    body: &mut Reader<'_>,
    count: u16,
) -> Result<Vec<CaKeyRecord>, GraphError> {
    let inner = body.u8()?;
    if !(1..=2).contains(&inner) || u16::from(inner) != count {
        return Err(GraphError::Record);
    }
    let mut keys: Vec<CaKeyRecord> = Vec::with_capacity(2);
    for _ in 0..inner {
        let key_id = body.u8()?;
        let public: [u8; 32] = body.array()?;
        let not_after = body.u64()?;
        let key = Ed25519PublicKey::from_bytes(&public).map_err(|_| GraphError::Record)?;
        if keys
            .iter()
            .any(|other| other.key_id == key_id || other.public == public)
        {
            return Err(GraphError::Order);
        }
        keys.push(CaKeyRecord {
            key_id,
            public,
            key,
            not_after,
        });
    }
    Ok(keys)
}

/// A renewal (`rotation == None`) or rotation entry.
pub(crate) struct TransitionRecord {
    pub(crate) node_id: u32,
    pub(crate) prev_cert_hash: [u8; 32],
    /// Previous static and signing keys of a rotation.
    pub(crate) rotation: Option<([u8; 32], [u8; 32])>,
}

pub(crate) fn decode_transition(
    body: &mut Reader<'_>,
    rotation: bool,
) -> Result<TransitionRecord, GraphError> {
    let node_id = body.u32()?;
    let tkind = body.u8()?;
    if node_id == 0 || tkind != u8::from(rotation) {
        return Err(GraphError::Record);
    }
    let prev_cert_hash = body.array()?;
    let rotation = if rotation {
        let static_pub = body.array()?;
        let sign_pub = body.array()?;
        if !valid_x25519_key(&static_pub) || Ed25519PublicKey::from_bytes(&sign_pub).is_err() {
            return Err(GraphError::Record);
        }
        Some((static_pub, sign_pub))
    } else {
        None
    };
    Ok(TransitionRecord {
        node_id,
        prev_cert_hash,
        rotation,
    })
}

/// A relay hint. Relay eligibility still comes from the certificate role.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Relay {
    pub node_id: u32,
    pub region: String,
}

pub(crate) fn decode_relay(body: &mut Reader<'_>) -> Result<Relay, GraphError> {
    let node_id = body.u32()?;
    let region = body.region()?;
    if node_id == 0 {
        return Err(GraphError::Record);
    }
    Ok(Relay { node_id, region })
}

/// An administrator-assigned name behind a gateway or subnet router.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NameEntry {
    pub owner_node: u32,
    pub address: Prefix,
    pub label: String,
}

pub(crate) fn decode_name(body: &mut Reader<'_>) -> Result<NameEntry, GraphError> {
    let owner_node = body.u32()?;
    let address = body.prefix()?;
    let label = body.label()?;
    let host_length = if address.family() == 4 { 32 } else { 128 };
    if owner_node == 0 || address.prefix_len() != host_length || label.is_empty() {
        return Err(GraphError::Record);
    }
    Ok(NameEntry {
        owner_node,
        address,
        label,
    })
}
