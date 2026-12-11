//! §3.8 decision shared by both handshake roles.
use crate::{
    certificate_valid_at, Capabilities, Certificate, Ed25519PublicKey, Member, PageAuthority,
    Prefix, Role, SigningKeyCache, Transition, TransitionKind, VerifiedGraph,
};
use mesh_native_core::authorization::{AuthorizationDecision, PeerAuthorization, PeerIdentity};
use std::convert::Infallible;
use subtle::ConstantTimeEq;

/// Locally observable only. The core receives the same Reject for every reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    CertificateEncoding,
    CertificateSignature,
    Network,
    Validity,
    NoiseStaticKey,
    MemberMissing,
    Suspended,
    Revoked,
    CertificateBinding,
    AdvertisedPrefix,
    PeerIdentity,
}

/// The graph-backed authorization granted to the session. The certified groups
/// and source prefixes are bound to the adopted member by its auth_hash.
pub struct PeerPermissions {
    pub node_id: u32,
    /// Retained for §2.7 session re-evaluation on graph or pending-set updates.
    pub generation: u32,
    pub static_key_hash: [u8; 16],
    pub certificate_not_after: u64,
    pub role: Role,
    pub caps: Capabilities,
    pub groups: Vec<u16>,
    pub allowed_src: Vec<Prefix>,
    pub enabled_advertise: Vec<Prefix>,
    pub vaddr4: [u8; 4],
    pub vaddr6: [u8; 16],
}

/// Callback for mesh_native_core::authorization::authorize_peer. Reuse the
/// signing-key cache across calls and supply §2.5 effective time and a local diagnostic sink.
pub fn authorize_peer(
    cache: &SigningKeyCache,
    graph: &impl VerifiedGraph,
    now: u64,
    request: PeerAuthorization<'_>,
    record_rejection: impl FnOnce(RejectReason),
) -> Result<AuthorizationDecision<PeerPermissions>, Infallible> {
    Ok(match check(cache, graph, now, request) {
        Ok(parameters) => AuthorizationDecision::Accept(parameters),
        Err(reason) => {
            record_rejection(reason);
            AuthorizationDecision::Reject
        }
    })
}

fn check(
    cache: &SigningKeyCache,
    graph: &impl VerifiedGraph,
    now: u64,
    request: PeerAuthorization<'_>,
) -> Result<PeerPermissions, RejectReason> {
    let certificate = Certificate::decode_with_signing_key(request.certificate, |bytes| {
        cache.admit(bytes, Ed25519PublicKey::from_bytes)
    })
    .map_err(|_| RejectReason::CertificateEncoding)?;
    certificate
        .verify_signature(|id| {
            graph
                .ca(id)
                .filter(|ca| now <= ca.not_after)
                .map(|ca| &ca.key)
        })
        .map_err(|_| RejectReason::CertificateSignature)?;
    let f = certificate.fields();
    if !(bool::from(f.network_id.ct_eq(request.network_id))
        && bool::from(f.network_id.ct_eq(graph.network_id())))
    {
        return Err(RejectReason::Network);
    }
    if !certificate_valid_at(&certificate, now) {
        return Err(RejectReason::Validity);
    }
    if !bool::from(f.static_pub.ct_eq(request.static_public)) {
        return Err(RejectReason::NoiseStaticKey);
    }
    let key_hash = certificate.static_key_hash();
    let member = active_member(graph, f.node_id, f.generation, &key_hash)?;
    bind_member(graph, &certificate, member)?;
    let (PeerIdentity::Initiator { node_id } | PeerIdentity::Responder { node_id }) =
        request.identity;
    if node_id.get() != f.node_id {
        return Err(RejectReason::PeerIdentity);
    }
    cache.remember(*certificate.signing_key());
    Ok(PeerPermissions {
        node_id: member.node_id,
        generation: f.generation,
        static_key_hash: key_hash,
        certificate_not_after: f.not_after,
        role: member.role,
        caps: member.caps,
        groups: f.groups.clone(),
        allowed_src: f.allowed_src.clone(),
        enabled_advertise: member.enabled_advertise.clone(),
        vaddr4: member.vaddr4,
        vaddr6: member.vaddr6,
    })
}

/// Recheck §3.8 step 4 against the latest snapshot for the same network.
pub fn active_member<'a>(
    graph: &'a impl VerifiedGraph,
    node_id: u32,
    generation: u32,
    static_key_hash: &[u8; 16],
) -> Result<&'a Member, RejectReason> {
    let member = graph
        .member(node_id)
        .filter(|rec| rec.node_id == node_id)
        .ok_or(RejectReason::MemberMissing)?;
    let (adopted, pending) = graph.restrictions(node_id);
    if !member.enabled || adopted.suspended || pending.suspended {
        return Err(RejectReason::Suspended);
    }
    if adopted.revokes(node_id, generation, static_key_hash)
        | pending.revokes(node_id, generation, static_key_hash)
    {
        return Err(RejectReason::Revoked);
    }
    Ok(member)
}

fn bind_member(
    graph: &impl VerifiedGraph,
    certificate: &Certificate,
    member: &Member,
) -> Result<(), RejectReason> {
    let f = certificate.fields();
    let hashes = certificate.hashes();
    if !bool::from(
        hashes.auth_hash.ct_eq(&member.hashes.auth_hash)
            & f.vaddr4.ct_eq(&member.vaddr4)
            & f.vaddr6.ct_eq(&member.vaddr6),
    ) || f.role.bits() != member.role.bits()
        || f.caps.bits() != member.caps.bits()
    {
        return Err(RejectReason::CertificateBinding);
    }
    let same_core = bool::from(hashes.core_hash.ct_eq(&member.hashes.core_hash));
    let same_keys =
        bool::from(f.static_pub.ct_eq(&member.static_pub) & f.sign_pub.ct_eq(&member.sign_pub));
    let current = bool::from(hashes.cert_hash.ct_eq(&member.hashes.cert_hash));
    let bound = if current {
        same_core && same_keys
    } else {
        graph.transitions(f.node_id).iter().any(|entry| {
            entry.node_id == f.node_id
                && bool::from(entry.prev_cert_hash.ct_eq(&hashes.cert_hash))
                && transition_matches(
                    certificate,
                    entry,
                    same_core,
                    same_keys,
                    graph.requires_root(),
                )
        })
    };
    if !bound {
        return Err(RejectReason::CertificateBinding);
    }
    if !member.enabled_advertise.iter().all(|prefix| {
        f.advertise
            .iter()
            .any(|certified| certified.contains(prefix))
    }) {
        return Err(RejectReason::AdvertisedPrefix);
    }
    Ok(())
}

fn transition_matches(
    certificate: &Certificate,
    entry: &Transition,
    same_core: bool,
    same_keys: bool,
    requires_root: bool,
) -> bool {
    match &entry.kind {
        TransitionKind::Renewal => same_core && same_keys,
        TransitionKind::Rotation {
            prev_static_pub,
            prev_sign_pub,
            authority,
        } => {
            let f = certificate.fields();
            !same_core
                && (!requires_root || matches!(authority, PageAuthority::RootSigned))
                && bool::from(f.static_pub.ct_eq(prev_static_pub) & f.sign_pub.ct_eq(prev_sign_pub))
        }
    }
}
