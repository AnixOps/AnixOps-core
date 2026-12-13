//! Read-only view supplied by P2. All lookups are from one immutable snapshot.
use crate::{Capabilities, Certificate, CertificateHashes, Ed25519PublicKey, Prefix, Role};
use subtle::{Choice, ConstantTimeEq};

/// Seconds since the Unix epoch; elapsed time is measured since adopting this graph.
/// Pass zero elapsed seconds on hosts without a monotonic clock (§2.5).
pub fn effective_now(wall: u64, issued_at: u64, elapsed: u64) -> u64 {
    wall.max(issued_at.saturating_add(elapsed))
}

pub fn certificate_valid_at(certificate: &Certificate, now: u64) -> bool {
    let f = certificate.fields();
    (f.not_before.saturating_sub(300)..=f.not_after.saturating_add(300)).contains(&now)
}

/// Start renewal once strictly less than half the original validity remains (§2.6).
pub fn renewal_due(certificate: &Certificate, now: u64) -> bool {
    let f = certificate.fields();
    let remaining = f.not_after.saturating_sub(now);
    remaining.saturating_mul(2) < f.not_after - f.not_before
}

/// Delay counted from adoption of the graph listing the new certificate.
/// An immediately applicable generation revocation overrides the delay.
pub fn certificate_switch_delay(old: &Certificate, adoption_time: u64, min_generation: u32) -> u64 {
    if generation_revoked(old.fields().generation, min_generation) {
        return 0;
    }
    (old.fields().not_after.saturating_sub(adoption_time) / 4).min(1800)
}

fn generation_revoked(generation: u32, minimum: u32) -> bool {
    minimum == u32::MAX || generation < minimum
}

/// A validly encoded, pinned CA key from the adopted network's CA page.
pub struct CertificateAuthority {
    pub key: Ed25519PublicKey,
    pub not_after: u64,
}

/// The authorization-relevant projection of a native member on a verified page.
/// Graph parsing enforces the page shape and rejects duplicate identifiers.
pub struct Member {
    pub node_id: u32,
    pub enabled: bool,
    pub hashes: CertificateHashes,
    pub static_pub: [u8; 32],
    pub sign_pub: [u8; 32],
    pub role: Role,
    pub caps: Capabilities,
    pub vaddr4: [u8; 4],
    pub vaddr6: [u8; 16],
    pub enabled_advertise: Vec<Prefix>,
}

/// Node-scoped generation revocation (§2.7). `u32::MAX` revokes the whole node.
#[derive(Clone, Copy)]
pub struct GenerationRevocation {
    pub node_id: u32,
    pub min_generation: u32,
}

/// Restrictions from one source. P2 can index generation entries by node ID
/// and expose revoked static key prefixes without copying them at each lookup.
#[derive(Default, Clone, Copy)]
pub struct Restrictions<'a> {
    pub suspended: bool,
    pub generation_revocations: &'a [GenerationRevocation],
    pub revoked_static_keys: &'a [[u8; 16]],
}

impl Restrictions<'_> {
    /// Folds every supplied entry for this node into the strongest generation threshold.
    pub fn minimum_generation(&self, node_id: u32) -> u32 {
        self.generation_revocations
            .iter()
            .filter(|entry| entry.node_id == node_id)
            .map(|entry| entry.min_generation)
            .max()
            .unwrap_or_default()
    }

    pub fn revokes(&self, node_id: u32, generation: u32, static_key_hash: &[u8; 16]) -> bool {
        let revoked_key = self
            .revoked_static_keys
            .iter()
            .fold(Choice::from(0), |found, hash| {
                found | hash.ct_eq(static_key_hash)
            });
        generation_revoked(generation, self.minimum_generation(node_id)) | bool::from(revoked_key)
    }
}

/// Verification P2 completed for the page carrying the old keys. P2 may mark
/// a rotation RootSigned only after binding the page to the pinned root's digest.
#[derive(Clone, Copy)]
pub enum PageAuthority {
    CaSigned,
    RootSigned,
}

pub enum TransitionKind {
    Renewal,
    Rotation {
        prev_static_pub: [u8; 32],
        prev_sign_pub: [u8; 32],
        authority: PageAuthority,
    },
}

pub struct Transition {
    pub node_id: u32,
    pub prev_cert_hash: [u8; 32],
    pub kind: TransitionKind,
}

/// Trusted local input. Return only native records from the verified adopted
/// graph. Root configuration comes from enrollment. Restrictions additionally
/// include separately verified pending revocations/suspensions (§11.7).
pub trait VerifiedGraph {
    fn network_id(&self) -> &[u8; 16];
    fn requires_root(&self) -> bool;
    fn ca(&self, id: u8) -> Option<&CertificateAuthority>;
    fn member(&self, node_id: u32) -> Option<&Member>;
    /// Adopted and pending restrictions for this node, respectively. Generation
    /// entries can be restricted to this node's bounded slice. Key revocations
    /// apply network-wide, across all nodes and generations.
    fn restrictions(&self, node_id: u32) -> (Restrictions<'_>, Restrictions<'_>);
    /// At most four entries from the adopted renewal and rotation pages.
    fn transitions(&self, node_id: u32) -> &[Transition];
}
