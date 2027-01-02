//! Originator signed announcements, kinds 3 and 4 (§10.3).

use blake2::{Blake2s256, Digest};
use mesh_native_graph::{Ed25519PublicKey, Prefix};

use super::wire::Reader;

const ADV_DOMAIN: &[u8] = b"mesh-native/1 advdigest\0";
const NODE_DOMAIN: &[u8] = b"mesh-native/1 route-node\0";
const SUMMARY_DOMAIN: &[u8] = b"mesh-native/1 route-sum\0";

/// This node's Ed25519 signing key (§2.1), held by the host, which may keep it
/// in a system key store.
pub trait RouteSigner {
    fn sign(&self, message: &[u8]) -> [u8; 64];
}

/// What an announcement speaks about.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Subject {
    /// The originator itself, with the digest of its advertised prefixes.
    Node { adv_digest: [u8; 16] },
    /// A summary prefix the originator reaches.
    Summary(Prefix),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Announcement {
    pub origin: u32,
    pub seqno: u16,
    /// When it was signed, Unix seconds.
    pub ts: u32,
    pub subject: Subject,
    pub signature: [u8; 64],
}

/// `adv_digest` over the enabled advertised prefixes, in the record's order.
pub fn advertise_digest(prefixes: &[Prefix]) -> [u8; 16] {
    let mut hash = Blake2s256::new();
    hash.update(ADV_DOMAIN);
    // A member record holds at most twelve.
    hash.update([prefixes.len() as u8]);
    for prefix in prefixes {
        hash.update(prefix.encode());
    }
    let digest: [u8; 32] = hash.finalize().into();
    let mut short = [0; 16];
    short.copy_from_slice(&digest[..16]);
    short
}

impl Announcement {
    pub fn sign(
        network_id: &[u8; 16],
        origin: u32,
        (seqno, ts): (u16, u32),
        subject: Subject,
        signer: &impl RouteSigner,
    ) -> Self {
        let mut announcement = Self {
            origin,
            seqno,
            ts,
            subject,
            signature: [0; 64],
        };
        announcement.signature = signer.sign(&announcement.signed_bytes(network_id));
        announcement
    }

    /// The bytes the signature covers.
    pub fn signed_bytes(&self, network_id: &[u8; 16]) -> Vec<u8> {
        let domain = match self.subject {
            Subject::Node { .. } => NODE_DOMAIN,
            Subject::Summary(_) => SUMMARY_DOMAIN,
        };
        let mut bytes = Vec::with_capacity(96);
        bytes.extend_from_slice(domain);
        bytes.extend_from_slice(network_id);
        bytes.extend_from_slice(&self.origin.to_le_bytes());
        if let Subject::Summary(prefix) = self.subject {
            bytes.extend_from_slice(&prefix.encode());
        }
        bytes.extend_from_slice(&self.seqno.to_le_bytes());
        bytes.extend_from_slice(&self.ts.to_le_bytes());
        if let Subject::Node { adv_digest } = self.subject {
            bytes.extend_from_slice(&adv_digest);
        }
        bytes
    }

    /// Strict Ed25519 under the rules of §2.2.
    pub fn verify(&self, network_id: &[u8; 16], sign_pub: &[u8; 32]) -> bool {
        Ed25519PublicKey::from_bytes(sign_pub).is_ok_and(|key| {
            key.verify(&self.signed_bytes(network_id), &self.signature)
                .is_ok()
        })
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        match self.subject {
            Subject::Node { .. } => out.push(3),
            Subject::Summary(_) => out.push(4),
        }
        out.extend_from_slice(&self.origin.to_le_bytes());
        if let Subject::Summary(prefix) = self.subject {
            out.extend_from_slice(&prefix.encode());
        }
        out.extend_from_slice(&self.seqno.to_le_bytes());
        out.extend_from_slice(&self.ts.to_le_bytes());
        if let Subject::Node { adv_digest } = self.subject {
            out.extend_from_slice(&adv_digest);
        }
        out.extend_from_slice(&self.signature);
    }

    /// The part after the `kind` byte, 3 or 4.
    pub(super) fn decode(kind: u8, reader: &mut Reader<'_>) -> Option<Self> {
        let origin = reader.u32()?;
        let prefix = match kind {
            4 => Some(reader.prefix()?),
            _ => None,
        };
        let seqno = reader.u16()?;
        let ts = reader.u32()?;
        let subject = match prefix {
            Some(prefix) => Subject::Summary(prefix),
            None => Subject::Node {
                adv_digest: reader.array()?,
            },
        };
        Some(Self {
            origin,
            seqno,
            ts,
            subject,
            signature: reader.array()?,
        })
    }
}
