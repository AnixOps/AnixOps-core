//! Contract tests for §§11.2 to 11.4 over the independent graph vectors (V3).

use std::collections::BTreeMap;
use std::num::NonZeroU32;

use mesh_native_core::authorization::{AuthorizationDecision, PeerAuthorization, PeerIdentity};
use mesh_native_graph::*;

const FIXTURES: &str = include_str!("vectors/graph.tsv");
const CERTIFICATES: &str = include_str!("vectors/v1.tsv");
const NOW: u64 = 1_700_001_800;
const PEER: u32 = 5;
const TARGET: u32 = 0x0102_0304;

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn array<const N: usize>(hex: &str) -> [u8; N] {
    bytes(hex).try_into().unwrap()
}

struct Step {
    case: &'static str,
    restore: bool,
    rooted: bool,
    min_version: u64,
    min_rc_version: u64,
    clock: Clock,
    expect: &'static str,
    manifest: Vec<u8>,
    pages: Vec<Vec<u8>>,
}

struct Fixtures {
    keys: BTreeMap<&'static str, &'static str>,
    steps: Vec<Step>,
}

impl Fixtures {
    fn load() -> Self {
        let mut keys = BTreeMap::new();
        let mut pages = BTreeMap::new();
        let mut steps = Vec::new();
        for line in FIXTURES.lines().filter(|line| !line.starts_with('#')) {
            let f: Vec<&str> = line.split('\t').collect();
            match f[0] {
                "K" => {
                    keys.insert(f[1], f[2]);
                }
                "P" => {
                    pages.insert(f[1], bytes(f[2]));
                }
                "S" => steps.push(Step {
                    case: f[1],
                    restore: f[2] == "restore",
                    rooted: f[3] == "1",
                    min_version: f[4].parse().unwrap(),
                    min_rc_version: f[5].parse().unwrap(),
                    clock: Clock {
                        wall: f[6].parse().unwrap(),
                        elapsed: 0,
                        reliable: f[7] == "1",
                    },
                    expect: f[8],
                    manifest: bytes(f[9]),
                    pages: f[10].split(',').map(|name| pages[name].clone()).collect(),
                }),
                other => panic!("unknown row {other}"),
            }
        }
        Self { keys, steps }
    }

    fn enrollment(&self, step: &Step) -> Enrollment {
        let root = step.rooted.then(|| {
            let key = Ed25519PublicKey::from_bytes(&array(self.keys["root"])).unwrap();
            RootPin::new(key, step.min_rc_version, 14).unwrap()
        });
        Enrollment {
            network_id: array(self.keys["network"]),
            ca_key_hash: array(self.keys["ca_hash"]),
            min_graph_version: step.min_version,
            root,
            ref_time: u64::from_le_bytes(array(self.keys["ref_time"])),
        }
    }

    fn step(&self, case: &str) -> &Step {
        self.steps.iter().find(|step| step.case == case).unwrap()
    }

    fn graph(&self, case: &str) -> Snapshot {
        let step = self.step(case);
        adopt_step(self, step, &TrustState::default()).unwrap().0
    }

    /// Adopts a case's graph with only the pages `keep` selects.
    fn partial(&self, case: &str, keep: impl Fn(u8) -> bool) -> (Snapshot, Vec<Vec<u8>>) {
        let step = self.step(case);
        let (kept, held): (Vec<_>, Vec<_>) = step.pages.iter().partition(|page| keep(page[0]));
        let kept: Vec<&[u8]> = kept.iter().map(|page| page.as_slice()).collect();
        let (graph, _) = adopt(
            &self.enrollment(step),
            &TrustState::default(),
            step.clock,
            &step.manifest,
            &kept,
        )
        .unwrap();
        (graph, held.into_iter().cloned().collect())
    }
}

fn adopt_step(
    fixtures: &Fixtures,
    step: &Step,
    state: &TrustState,
) -> Result<(Snapshot, TrustState), GraphError> {
    let enrollment = fixtures.enrollment(step);
    let pages: Vec<&[u8]> = step.pages.iter().map(Vec::as_slice).collect();
    if step.restore {
        restore(&enrollment, state, &step.manifest, &pages).map(|graph| (graph, state.clone()))
    } else {
        adopt(&enrollment, state, step.clock, &step.manifest, &pages)
    }
}

#[test]
fn every_vector_step_has_the_specified_outcome() {
    let fixtures = Fixtures::load();
    let mut states: BTreeMap<&str, TrustState> = BTreeMap::new();
    for (number, step) in fixtures.steps.iter().enumerate() {
        let state = states.entry(step.case).or_default();
        let outcome = match adopt_step(&fixtures, step, state) {
            Ok((_, next)) => {
                *state = next;
                "accept".to_owned()
            }
            Err(error) => {
                let text = format!("{error:?}");
                text.split(' ').next().unwrap().to_owned()
            }
        };
        assert_eq!(outcome, step.expect, "step {number} of {}", step.case);
    }
}

#[test]
fn revocation_rollback_reports_the_review_version_needed() {
    let fixtures = Fixtures::load();
    let mut state = TrustState::default();
    for step in fixtures.steps.iter().filter(|step| step.case == "rooted") {
        match adopt_step(&fixtures, step, &state) {
            Ok((_, next)) => state = next,
            Err(GraphError::RevocationRollback {
                missing,
                highest_since,
            }) => {
                assert_eq!((missing, highest_since), (1, 22));
                return;
            }
            Err(error) => panic!("unexpected {error:?}"),
        }
    }
    panic!("no rollback step");
}

#[test]
fn an_unloaded_page_is_unknown_until_fetched() {
    let fixtures = Fixtures::load();
    // Keep everything but member pages (kind 1).
    let (mut graph, held) = fixtures.partial("admit", |kind| kind != 1);
    for id in [PEER, TARGET] {
        match graph.lookup(id) {
            Lookup::Unknown(item) => assert_eq!(item.kind, PageKind::Members),
            _ => panic!("node {id} should be unknown"),
        }
        assert!(graph.member(id).is_none());
    }
    assert!(matches!(graph.lookup(1), Lookup::Absent));

    let first = held.iter().find(|page| page[1] == 0).unwrap();
    graph.load_page(first).unwrap();
    assert!(matches!(graph.lookup(PEER), Lookup::Present(_)));
    assert!(matches!(graph.lookup(6), Lookup::Absent));
    assert!(matches!(graph.lookup(TARGET), Lookup::Unknown(_)));

    let second = held.iter().find(|page| page[1] == 1).unwrap();
    let mut damaged = second.clone();
    *damaged.last_mut().unwrap() ^= 1;
    assert_eq!(graph.load_page(&damaged), Err(GraphError::UnlistedPage));
    graph.load_page(second).unwrap();
    graph.load_page(second).unwrap();
    assert!(graph.member(TARGET).is_some());
}

#[test]
fn an_inconsistent_listed_page_fails_closed() {
    let fixtures = Fixtures::load();
    let (mut graph, held) = fixtures.partial("suspension_without_member", |kind| kind != 1);
    for index in [0, 1] {
        let page = held.iter().find(|page| page[1] == index).unwrap();
        assert_eq!(graph.load_page(page), Err(GraphError::Consistency));
    }
    for id in [PEER, TARGET] {
        assert!(matches!(graph.lookup(id), Lookup::Absent));
        assert!(graph.member(id).is_none());
    }
}

#[test]
fn relay_and_name_order_holds_whatever_order_pages_arrive_in() {
    let fixtures = Fixtures::load();
    // Relays are kind 3 and names kind 8.
    let (mut graph, held) = fixtures.partial("lists_ascending", |kind| kind != 3 && kind != 8);
    for page in held.iter().rev() {
        graph.load_page(page).unwrap();
    }
    let relays: Vec<u32> = graph.relays().iter().map(|relay| relay.node_id).collect();
    assert_eq!(relays, [4, 5, 6]);
    let owners: Vec<u32> = graph.names().iter().map(|name| name.owner_node).collect();
    assert_eq!(owners, [5, 5, 5, 6]);

    // Each page is ascending on its own; together they are not.
    let (mut graph, held) = fixtures.partial("relay_pages_order", |kind| kind != 3);
    graph.load_page(&held[1]).unwrap();
    assert_eq!(graph.load_page(&held[0]), Err(GraphError::Order));
}

#[test]
fn only_needed_and_changed_pages_are_planned() {
    let fixtures = Fixtures::load();
    let manifest = Manifest::decode(&fixtures.step("admit").manifest).unwrap();
    let wanted = Wanted {
        members: Members::Covering(&[TARGET]),
        relays: false,
        names: false,
    };
    let plan = manifest.pages_to_fetch(wanted, |_| false);
    let members: Vec<u16> = plan
        .iter()
        .filter(|item| item.kind == PageKind::Members)
        .map(|item| item.index)
        .collect();
    assert_eq!(members, [1]);
    assert!(plan.iter().any(|item| item.kind == PageKind::CaKeys));
    assert!(!plan.iter().any(|item| item.kind == PageKind::Names));
    assert!(manifest.pages_to_fetch(wanted, |_| true).is_empty());
}

fn certificate() -> Certificate {
    let row = CERTIFICATES
        .lines()
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .find(|fields| fields[0] == "typical")
        .unwrap();
    Certificate::decode(&bytes(row[2])).unwrap()
}

fn authorize(graph: &Snapshot) -> Option<RejectReason> {
    let certificate = certificate();
    let request = PeerAuthorization {
        network_id: &certificate.fields().network_id,
        static_public: &certificate.fields().static_pub,
        identity: PeerIdentity::Responder {
            node_id: NonZeroU32::new(TARGET).unwrap(),
        },
        certificate: certificate.as_bytes(),
    };
    let mut reason = None;
    let decision = authorize_peer(&SigningKeyCache::default(), graph, NOW, request, |r| {
        reason = Some(r)
    })
    .unwrap();
    assert_eq!(
        matches!(decision, AuthorizationDecision::Accept(_)),
        reason.is_none()
    );
    reason
}

#[test]
fn adopted_graphs_drive_peer_authorization() {
    let fixtures = Fixtures::load();
    for (case, expected) in [
        ("admit", None),
        ("admit_renewal", None),
        ("admit_rotation", None),
        ("admit_revoked", Some(RejectReason::Revoked)),
        ("admit_suspended", Some(RejectReason::Suspended)),
    ] {
        assert_eq!(authorize(&fixtures.graph(case)), expected, "{case}");
    }
    let static_pub = certificate().fields().static_pub;
    // During a rotation the previous key still identifies the member.
    let rotated = fixtures.graph("admit_rotation");
    assert_eq!(rotated.node_by_static_key(&static_pub), Some(TARGET));
    let graph = fixtures.graph("admit");
    assert_eq!(graph.node_by_static_key(&static_pub), Some(TARGET));
    assert_eq!(graph.node_by_static_key(&[7; 32]), None);
    assert_eq!(graph.regions().len(), 2);
    assert_eq!(graph.access_list().rules.len(), 1);
    assert_eq!(graph.names().len(), 1);
    assert_eq!(graph.expired_for(NOW), None);
}

#[test]
fn truncation_never_panics() {
    let fixtures = Fixtures::load();
    let manifest = &fixtures.step("admit").manifest;
    for length in 0..manifest.len() {
        assert!(Manifest::decode(&manifest[..length]).is_err());
    }
}
