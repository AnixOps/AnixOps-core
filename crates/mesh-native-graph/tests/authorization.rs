use mesh_native_core::authorization::{
    authorize_peer as handshake, AuthorizationDecision, HandshakeDrop, PeerAuthorization,
    PeerIdentity,
};
use mesh_native_graph::*;
use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::sync::Mutex;

const NOW: u64 = 1_700_001_800;

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn row<'a>(vectors: &'a str, name: &str) -> Vec<&'a str> {
    vectors
        .lines()
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .find(|fields| fields[0] == name)
        .unwrap()
}

fn cert(name: &str) -> Certificate {
    Certificate::decode(&bytes(row(include_str!("vectors/v1.tsv"), name)[2])).unwrap()
}

#[derive(Default)]
struct Denials {
    suspended: bool,
    generations: Vec<GenerationRevocation>,
    keys: Vec<[u8; 16]>,
}

impl Denials {
    fn view(&self) -> Restrictions<'_> {
        Restrictions {
            suspended: self.suspended,
            generation_revocations: &self.generations,
            revoked_static_keys: &self.keys,
        }
    }
}

struct Graph {
    cache: SigningKeyCache,
    network: [u8; 16],
    rooted: bool,
    keys: BTreeMap<u8, CertificateAuthority>,
    member: Member,
    adopted: Denials,
    pending: Denials,
    transitions: Vec<Transition>,
}

impl Graph {
    fn new(current: &Certificate) -> Self {
        let f = current.fields();
        let keys = row(include_str!("vectors/v2.tsv"), "ca_key_selection")[2]
            .split(',')
            .map(|entry| {
                let (id, key) = entry.split_once('=').unwrap();
                (
                    id.parse().unwrap(),
                    CertificateAuthority {
                        key: Ed25519PublicKey::from_bytes(&bytes(key).try_into().unwrap()).unwrap(),
                        not_after: u64::MAX,
                    },
                )
            })
            .collect();
        Self {
            cache: SigningKeyCache::default(),
            network: f.network_id,
            rooted: true,
            keys,
            member: Member {
                node_id: f.node_id,
                enabled: true,
                hashes: current.hashes(),
                static_pub: f.static_pub,
                sign_pub: f.sign_pub,
                role: f.role,
                caps: f.caps,
                vaddr4: f.vaddr4,
                vaddr6: f.vaddr6,
                enabled_advertise: f.advertise.clone(),
            },
            adopted: Denials::default(),
            pending: Denials::default(),
            transitions: Vec::new(),
        }
    }

    fn denials(&mut self, pending: bool) -> &mut Denials {
        if pending {
            &mut self.pending
        } else {
            &mut self.adopted
        }
    }

    fn transition(&mut self, old: &Certificate, kind: TransitionKind) {
        self.transitions.push(Transition {
            node_id: old.fields().node_id,
            prev_cert_hash: old.hashes().cert_hash,
            kind,
        });
    }

    fn decision(&self, c: &Certificate) -> Result<PeerPermissions, RejectReason> {
        let mut reason = None;
        let decision =
            authorize_peer(&self.cache, self, NOW, request(c), |r| reason = Some(r)).unwrap();
        match decision {
            AuthorizationDecision::Accept(p) => {
                assert!(reason.is_none());
                Ok(p)
            }
            AuthorizationDecision::Reject => Err(reason.unwrap()),
        }
    }
}

impl VerifiedGraph for Graph {
    fn network_id(&self) -> &[u8; 16] {
        &self.network
    }
    fn requires_root(&self) -> bool {
        self.rooted
    }
    fn ca(&self, id: u8) -> Option<&CertificateAuthority> {
        self.keys.get(&id)
    }
    fn member(&self, id: u32) -> Option<&Member> {
        (self.member.node_id == id).then_some(&self.member)
    }
    fn restrictions(&self, _: u32) -> (Restrictions<'_>, Restrictions<'_>) {
        (self.adopted.view(), self.pending.view())
    }
    fn transitions(&self, _: u32) -> &[Transition] {
        &self.transitions
    }
}

fn request(c: &Certificate) -> PeerAuthorization<'_> {
    PeerAuthorization {
        network_id: &c.fields().network_id,
        static_public: &c.fields().static_pub,
        identity: PeerIdentity::Responder {
            node_id: NonZeroU32::new(c.fields().node_id).unwrap(),
        },
        certificate: c.as_bytes(),
    }
}

fn rejection(graph: &Graph, now: u64, request: PeerAuthorization<'_>, expected: RejectReason) {
    let local = Mutex::new(None);
    let result = handshake(
        request,
        |r| {
            authorize_peer(&graph.cache, graph, now, r, |reason| {
                *local.lock().unwrap() = Some(reason)
            })
        },
        |_| -> Result<(), HandshakeDrop> { panic!("rejected certificate reached completion") },
    );
    assert_eq!(result, Err(HandshakeDrop));
    assert_eq!(local.into_inner().unwrap(), Some(expected));
}

#[test]
fn both_roles_bind_a_signed_certificate_to_the_network_noise_and_selected_node() {
    let c = cert("typical");
    let g = Graph::new(&c);
    let id = NonZeroU32::new(c.fields().node_id).unwrap();
    for identity in [
        PeerIdentity::Initiator { node_id: id },
        PeerIdentity::Responder { node_id: id },
    ] {
        let mut r = request(&c);
        r.identity = identity;
        let permissions = handshake(
            r,
            |r| authorize_peer(&g.cache, &g, NOW, r, |_| panic!()),
            Ok,
        )
        .unwrap();
        assert_eq!(permissions.groups, c.fields().groups);
        assert_eq!(permissions.allowed_src, c.fields().allowed_src);
    }
    let mut r = request(&c);
    r.network_id = &[0; 16];
    rejection(&g, NOW, r, RejectReason::Network);
    let mut r = request(&c);
    r.static_public = &[0; 32];
    rejection(&g, NOW, r, RejectReason::NoiseStaticKey);
    let mut r = request(&c);
    r.identity = PeerIdentity::Responder {
        node_id: NonZeroU32::new(1).unwrap(),
    };
    rejection(&g, NOW, r, RejectReason::PeerIdentity);
    let mut r = request(&c);
    r.certificate = &[];
    rejection(&g, NOW, r, RejectReason::CertificateEncoding);
    let mut wire = c.as_bytes().to_vec();
    *wire.last_mut().unwrap() ^= 1;
    let mut r = request(&c);
    r.certificate = &wire;
    rejection(&g, NOW, r, RejectReason::CertificateSignature);
}

#[test]
fn only_pinned_current_ca_and_enabled_native_members_are_admitted() {
    let c = cert("typical");
    let mut g = Graph::new(&c);
    g.keys.get_mut(&c.fields().ca_key_id).unwrap().not_after = NOW - 1;
    rejection(&g, NOW, request(&c), RejectReason::CertificateSignature);
    g.keys.remove(&c.fields().ca_key_id);
    rejection(&g, NOW, request(&c), RejectReason::CertificateSignature);
    let mut g = Graph::new(&c);
    g.member.enabled = false;
    rejection(&g, NOW, request(&c), RejectReason::Suspended);
    g.member.node_id += 1;
    rejection(&g, NOW, request(&c), RejectReason::MemberMissing);
}

#[test]
fn restrictions_apply_to_both_current_and_transition_certificates() {
    let c = cert("typical");
    let renewed = cert("typical_renewed");
    for current in [&c, &renewed] {
        for pending in [false, true] {
            let mut g = Graph::new(current);
            g.transition(&c, TransitionKind::Renewal);
            g.denials(pending).generations.push(GenerationRevocation {
                node_id: c.fields().node_id,
                min_generation: c.fields().generation,
            });
            assert!(g.decision(&c).is_ok());
            g.denials(pending).generations[0].min_generation += 1;
            rejection(&g, NOW, request(&c), RejectReason::Revoked);
            g.denials(pending).generations.clear();
            g.denials(pending).keys.push(c.static_key_hash());
            rejection(&g, NOW, request(&c), RejectReason::Revoked);
            g.denials(pending).keys.clear();
            g.denials(pending).suspended = true;
            rejection(&g, NOW, request(&c), RejectReason::Suspended);
        }
    }
}

#[test]
fn generation_revocations_fold_only_the_matching_node_in_both_sources() {
    let c = cert("typical");
    let mut g = Graph::new(&c);
    let f = c.fields();
    let threshold = |minimum| GenerationRevocation {
        node_id: f.node_id,
        min_generation: minimum,
    };
    let unrelated = GenerationRevocation {
        node_id: f.node_id + 1,
        min_generation: u32::MAX,
    };
    for pending in [false, true] {
        g.denials(pending).generations = vec![
            unrelated,
            threshold(f.generation.saturating_sub(1)),
            threshold(f.generation),
        ];
    }
    assert!(g.decision(&c).is_ok());
    for pending in [false, true] {
        g.denials(pending)
            .generations
            .insert(2, threshold(f.generation + 1));
        rejection(&g, NOW, request(&c), RejectReason::Revoked);
        g.denials(pending).generations.remove(2);
    }
    g.pending.generations.push(threshold(u32::MAX));
    rejection(&g, NOW, request(&c), RejectReason::Revoked);
    assert!(g.pending.view().revokes(f.node_id, u32::MAX, &[0; 16]));
}

fn rotation(c: &Certificate, authority: PageAuthority) -> TransitionKind {
    TransitionKind::Rotation {
        prev_static_pub: c.fields().static_pub,
        prev_sign_pub: c.fields().sign_pub,
        authority,
    }
}

#[test]
fn rotation_requires_the_bound_old_keys_and_the_configured_page_authority() {
    let old = cert("typical");
    let rotated = cert("typical_rotated");
    let mut g = Graph::new(&rotated);
    g.transition(&old, TransitionKind::Renewal);
    rejection(&g, NOW, request(&old), RejectReason::CertificateBinding);
    g.transitions[0].kind = rotation(&old, PageAuthority::CaSigned);
    rejection(&g, NOW, request(&old), RejectReason::CertificateBinding);
    g.rooted = false;
    assert!(g.decision(&old).is_ok());
    g.rooted = true;
    g.transitions[0].kind = rotation(&old, PageAuthority::RootSigned);
    assert!(g.decision(&old).is_ok());
    for static_key in [false, true] {
        if let TransitionKind::Rotation {
            prev_sign_pub,
            prev_static_pub,
            ..
        } = &mut g.transitions[0].kind
        {
            if static_key {
                prev_static_pub[0] ^= 1;
            } else {
                prev_sign_pub[0] ^= 1;
            }
        }
        rejection(&g, NOW, request(&old), RejectReason::CertificateBinding);
        g.transitions[0].kind = rotation(&old, PageAuthority::RootSigned);
    }
    g.transitions[0].prev_cert_hash[0] ^= 1;
    rejection(&g, NOW, request(&old), RejectReason::CertificateBinding);
}

#[test]
fn single_key_rotations_accept_the_previous_and_current_certificates() {
    let old = cert("typical");
    for (name, static_rotated) in [("static_key_rotated", true), ("signing_key_rotated", false)] {
        let current = cert(name);
        assert_eq!(
            current.fields().static_pub != old.fields().static_pub,
            static_rotated
        );
        assert_eq!(
            current.fields().sign_pub == old.fields().sign_pub,
            static_rotated
        );
        let mut graph = Graph::new(&current);
        graph.transition(&old, rotation(&old, PageAuthority::RootSigned));
        assert!(graph.decision(&old).is_ok(), "{name}: previous");
        assert!(graph.decision(&current).is_ok(), "{name}: current");
    }
}

#[test]
fn rotation_binds_old_keys_to_the_transition_and_requires_a_different_core_hash() {
    let old = cert("typical");
    let current = cert("static_key_rotated");
    let mut graph = Graph::new(&current);
    graph.transition(&old, rotation(&old, PageAuthority::RootSigned));

    // Give the member record the old key copies to isolate the rotation rule
    // from the adopted key checks used by the current and renewal paths.
    graph.member.static_pub = old.fields().static_pub;
    graph.member.sign_pub = old.fields().sign_pub;
    assert!(graph.decision(&old).is_ok());

    graph.member.static_pub = current.fields().static_pub;
    graph.member.hashes.core_hash = old.hashes().core_hash;
    rejection(&graph, NOW, request(&old), RejectReason::CertificateBinding);
}

#[test]
fn renewal_cannot_resurrect_permissions_or_adopt_a_newer_certificate() {
    let old = cert("typical");
    let renewed = cert("typical_renewed");
    let changed = cert("typical_authorization_changed");
    let mut g = Graph::new(&old);
    assert!(renewed.fields().generation > old.fields().generation);
    rejection(&g, NOW, request(&renewed), RejectReason::CertificateBinding);
    g = Graph::new(&renewed);
    g.transition(&old, TransitionKind::Renewal);
    assert!(g.decision(&old).is_ok());
    g.transitions[0].kind = rotation(&old, PageAuthority::RootSigned);
    rejection(&g, NOW, request(&old), RejectReason::CertificateBinding);
    g = Graph::new(&changed);
    for kind in [
        TransitionKind::Renewal,
        rotation(&old, PageAuthority::RootSigned),
    ] {
        g.transitions.clear();
        g.transition(&old, kind);
        rejection(&g, NOW, request(&old), RejectReason::CertificateBinding);
    }
}

#[test]
fn current_record_copies_and_all_three_hashes_are_checked() {
    let c = cert("typical");
    type Corrupt = fn(&mut Member);
    let corruptions: [Corrupt; 9] = [
        |m| m.hashes.cert_hash[0] ^= 1,
        |m| m.hashes.core_hash[0] ^= 1,
        |m| m.hashes.auth_hash[0] ^= 1,
        |m| m.sign_pub[0] ^= 1,
        |m| m.static_pub[0] ^= 1,
        |m| m.vaddr4[0] ^= 1,
        |m| m.vaddr6[0] ^= 1,
        |m| m.role = Role::Relay,
        |m| m.caps = Capabilities::REFLECT,
    ];
    for corrupt in corruptions {
        let mut g = Graph::new(&c);
        g.rooted = false;
        corrupt(&mut g.member);
        rejection(&g, NOW, request(&c), RejectReason::CertificateBinding);
    }
}

#[test]
fn only_the_enabled_subprefixes_are_granted() {
    let c = cert("advertising");
    let mut g = Graph::new(&c);
    g.member.enabled_advertise.clear();
    assert!(g.decision(&c).unwrap().enabled_advertise.is_empty());
    let mut a = [0; 16];
    a[..4].copy_from_slice(&[10, 20, 4, 17]);
    let single = Prefix::new(4, 32, a).unwrap();
    g.member.enabled_advertise.push(single);
    assert_eq!(g.decision(&c).unwrap().enabled_advertise, [single]);
    a[2] += 1;
    g.member
        .enabled_advertise
        .push(Prefix::new(4, 32, a).unwrap());
    rejection(&g, NOW, request(&c), RejectReason::AdvertisedPrefix);
}

#[test]
fn time_skew_and_renewal_boundaries_use_the_effective_clock() {
    let c = cert("typical");
    let f = c.fields();
    let g = Graph::new(&c);
    assert_eq!(effective_now(50, 80, 12), 92);
    assert_eq!(effective_now(95, 80, 12), 95);
    assert_eq!(effective_now(0, u64::MAX, 12), u64::MAX);
    for inside in [f.not_before - 300, f.not_after + 300] {
        assert!(certificate_valid_at(&c, inside));
    }
    for outside in [f.not_before - 301, f.not_after + 301] {
        rejection(&g, outside, request(&c), RejectReason::Validity);
    }
    assert!(!renewal_due(&c, f.not_before));
    assert!(renewal_due(&c, f.not_after));
    assert_eq!(certificate_switch_delay(&c, f.not_after - 400, 0), 100);
    assert_eq!(certificate_switch_delay(&c, 0, 0), 1800);
    assert_eq!(certificate_switch_delay(&c, NOW, f.generation + 1), 0);
}

#[test]
fn signing_key_only_rotation_retains_the_static_key_revocation() {
    let old = cert("typical");
    let rotated = cert("signing_key_rotated");
    let mut graph = Graph::new(&rotated);
    graph.transition(&old, rotation(&old, PageAuthority::RootSigned));
    let session = graph.decision(&old).unwrap();
    assert!(graph.decision(&rotated).is_ok());
    let revoked: [u8; 16] = bytes("2589dc40aa1e63d993806c7dccf5d533")
        .try_into()
        .unwrap();
    assert_eq!(session.static_key_hash, revoked);
    graph.pending.keys.push(revoked);
    assert!(matches!(
        active_member(
            &graph,
            session.node_id,
            session.generation,
            &session.static_key_hash
        ),
        Err(RejectReason::Revoked)
    ));
    rejection(&graph, NOW, request(&rotated), RejectReason::Revoked);
}

#[test]
fn a_transition_is_scoped_to_its_node_and_the_old_certificates_expiry() {
    let old = cert("typical");
    let mut graph = Graph::new(&cert("typical_renewed"));
    graph.transition(&old, TransitionKind::Renewal);
    rejection(
        &graph,
        old.fields().not_after + 301,
        request(&old),
        RejectReason::Validity,
    );
    graph.transitions[0].node_id += 1;
    rejection(&graph, NOW, request(&old), RejectReason::CertificateBinding);
}

#[test]
fn rehandshake_with_an_admitted_key_rechecks_the_certificate_and_graph() {
    let c = cert("typical");
    let mut graph = Graph::new(&c);
    graph.member.enabled = false;
    rejection(&graph, NOW, request(&c), RejectReason::Suspended);
    assert!(graph.cache.lookup(&c.fields().sign_pub).is_none());
    graph.member.enabled = true;
    assert!(graph.decision(&c).is_ok());
    assert!(graph.cache.lookup(&c.fields().sign_pub).is_some());
    assert!(graph.decision(&c).is_ok());

    let mut forged = c.as_bytes().to_vec();
    *forged.last_mut().unwrap() ^= 1;
    let mut r = request(&c);
    r.certificate = &forged;
    rejection(&graph, NOW, r, RejectReason::CertificateSignature);
    rejection(
        &graph,
        c.fields().not_after + 301,
        request(&c),
        RejectReason::Validity,
    );

    graph.member.hashes.auth_hash[0] ^= 1;
    rejection(&graph, NOW, request(&c), RejectReason::CertificateBinding);
    graph.member.hashes.auth_hash[0] ^= 1;

    graph.pending.keys.push(c.static_key_hash());
    rejection(&graph, NOW, request(&c), RejectReason::Revoked);
    graph.pending.keys.clear();

    graph.keys.remove(&c.fields().ca_key_id);
    rejection(&graph, NOW, request(&c), RejectReason::CertificateSignature);
}
