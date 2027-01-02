//! CandidateSet, control message 0x30 (§8.4).

use std::collections::BTreeMap;
use std::net::SocketAddr;

use mesh_native_graph::Ed25519PublicKey;

use super::wire::{address, array, put_address, ADDRESS_LEN};

pub const CANDIDATE_SET: u8 = 0x30;
pub const MAX_CANDIDATES: usize = 16;
pub const DEFAULT_TTL_SECS: u32 = 120;
const MIN_TTL_SECS: u32 = 10;
const MAX_TTL_SECS: u32 = 600;
const HEADER: usize = 18;
const ITEM: usize = 1 + ADDRESS_LEN;
const SIGNATURE: usize = 64;
const DOMAIN: &[u8] = b"mesh-native/1 cand\0";
const FUTURE_SECS: u64 = 60;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CandidateKind {
    Ipv6 = 1,
    Mapped = 2,
    Lan = 3,
    Reflexive = 4,
    Predicted = 5,
}

impl CandidateKind {
    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Ipv6),
            2 => Some(Self::Mapped),
            3 => Some(Self::Lan),
            4 => Some(Self::Reflexive),
            5 => Some(Self::Predicted),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate {
    pub kind: CandidateKind,
    pub address: SocketAddr,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateSet {
    pub node_id: u32,
    pub seq: u64,
    pub ttl_secs: u32,
    pub candidates: Vec<Candidate>,
}

/// Why a candidate set was not taken.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SetRejection {
    Malformed,
    Publisher,
    Signature,
    Sequence,
    Time,
}

fn signed_message(network_id: &[u8; 16], body: &[u8]) -> Vec<u8> {
    [DOMAIN, network_id, body].concat()
}

impl CandidateSet {
    /// `sign` is the publisher's Ed25519 key. `None` for more than sixteen
    /// candidates or a lifetime outside 10 to 600 seconds.
    pub fn encode(
        &self,
        network_id: &[u8; 16],
        sign: impl FnOnce(&[u8]) -> [u8; 64],
    ) -> Option<Vec<u8>> {
        if self.candidates.len() > MAX_CANDIDATES
            || !(MIN_TTL_SECS..=MAX_TTL_SECS).contains(&self.ttl_secs)
        {
            return None;
        }
        let mut body = vec![CANDIDATE_SET];
        body.extend_from_slice(&self.node_id.to_le_bytes());
        body.extend_from_slice(&self.seq.to_le_bytes());
        body.extend_from_slice(&self.ttl_secs.to_le_bytes());
        body.push(self.candidates.len() as u8);
        for candidate in &self.candidates {
            body.push(candidate.kind as u8);
            put_address(&mut body, candidate.address);
        }
        let signature = sign(&signed_message(network_id, &body));
        body.extend_from_slice(&signature);
        Some(body)
    }

    /// The form only. [`CandidateStore::accept`] checks everything else.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.first() != Some(&CANDIDATE_SET) {
            return None;
        }
        let count = usize::from(*bytes.get(HEADER - 1)?);
        if count > MAX_CANDIDATES || bytes.len() != HEADER + count * ITEM + SIGNATURE {
            return None;
        }
        let ttl_secs = u32::from_le_bytes(array(bytes, 13)?);
        if !(MIN_TTL_SECS..=MAX_TTL_SECS).contains(&ttl_secs) {
            return None;
        }
        let candidates = bytes[HEADER..HEADER + count * ITEM]
            .as_chunks::<ITEM>()
            .0
            .iter()
            .map(|item| {
                Some(Candidate {
                    kind: CandidateKind::from_byte(item[0])?,
                    address: address(&item[1..])?,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            node_id: u32::from_le_bytes(array(bytes, 1)?),
            seq: u64::from_le_bytes(array(bytes, 5)?),
            ttl_secs,
            candidates,
        })
    }
}

/// The accepted sets of one network.
#[derive(Default)]
pub struct CandidateStore {
    /// The newest sequence number seen per publisher.
    seen: BTreeMap<u32, u64>,
}

impl CandidateStore {
    /// `keys` are the publisher's `sign_pub` and, during a rotation, its
    /// previous one; empty for a node that is not a member or is revoked.
    pub fn accept(
        &mut self,
        bytes: &[u8],
        network_id: &[u8; 16],
        now_ms: u64,
        keys: &[[u8; 32]],
    ) -> Result<CandidateSet, SetRejection> {
        let set = CandidateSet::parse(bytes).ok_or(SetRejection::Malformed)?;
        if keys.is_empty() {
            return Err(SetRejection::Publisher);
        }
        let now = now_ms / 1000;
        let made = set.seq / 1000;
        if made > now + FUTURE_SECS || now > made + u64::from(set.ttl_secs) + FUTURE_SECS {
            return Err(SetRejection::Time);
        }
        if self
            .seen
            .get(&set.node_id)
            .is_some_and(|&seq| set.seq <= seq)
        {
            return Err(SetRejection::Sequence);
        }
        let split = bytes.len() - SIGNATURE;
        let signature: [u8; 64] = array(bytes, split).ok_or(SetRejection::Malformed)?;
        let message = signed_message(network_id, &bytes[..split]);
        let signed = keys.iter().any(|key| {
            Ed25519PublicKey::from_bytes(key)
                .is_ok_and(|key| key.verify(&message, &signature).is_ok())
        });
        if !signed {
            return Err(SetRejection::Signature);
        }
        self.seen.insert(set.node_id, set.seq);
        Ok(set)
    }
}
