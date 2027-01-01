//! Propagation over a simulated network (mesh-native §§11.6 and 11.7): how fast
//! a revocation spreads, what forged and repeated messages do, and the resource
//! limits. Graphs and expected readings come from `vectors/spread_reference.py`.

use std::collections::BTreeMap;

use mesh_native_core::MonoMs;
use mesh_native_graph::{
    adopt, check_restriction_pages, check_source_manifest, page_hash, Clock, Ed25519PublicKey,
    Enrollment, GraphError, ItemKey, Manifest, PendingSet, RevocationKey, RootPin, Snapshot,
    TrustState, VerifiedGraph,
};
use mesh_native_node::{Discard, Spread, SpreadConfig, SpreadEnv, SpreadOutput};

const VECTORS: &str = include_str!("vectors/spread.tsv");
const LATENCY_MS: u64 = 50;
const STEP_MS: u64 = 50;

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn rows(kind: &str) -> impl Iterator<Item = Vec<&'static str>> + '_ {
    VECTORS
        .lines()
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .filter(move |fields| fields[0] == kind)
}

fn key(name: &str) -> Vec<u8> {
    bytes(rows("K").find(|f| f[1] == name).unwrap()[2])
}

#[derive(Clone)]
struct Signed {
    manifest: Vec<u8>,
    pages: Vec<Vec<u8>>,
    expect: &'static str,
    rooted: bool,
}

impl Signed {
    fn load(name: &str) -> Self {
        let row = rows("G").find(|f| f[1] == name).unwrap();
        Self {
            expect: row[2],
            rooted: row[3] == "1",
            manifest: bytes(row[4]),
            pages: row[5].split(',').map(bytes).collect(),
        }
    }

    fn slices(&self) -> Vec<&[u8]> {
        self.pages.iter().map(Vec::as_slice).collect()
    }

    fn hash(&self) -> [u8; 32] {
        Manifest::decode(&self.manifest).unwrap().hash()
    }
}

fn enrollment(rooted: bool) -> Enrollment {
    let root = rooted.then(|| {
        let public = Ed25519PublicKey::from_bytes(&key("root").try_into().unwrap()).unwrap();
        RootPin::new(public, 1, 14).unwrap()
    });
    Enrollment {
        network_id: key("network").try_into().unwrap(),
        ca_key_hash: key("ca_hash").try_into().unwrap(),
        min_graph_version: 1,
        root,
        ref_time: u64::from_le_bytes(key("ref_time").try_into().unwrap()),
    }
}

fn clock(now_ms: u64) -> Clock {
    let issued_now = u64::from_le_bytes(key("now").try_into().unwrap());
    Clock {
        wall: issued_now + now_ms / 1000,
        elapsed: now_ms / 1000,
        reliable: true,
    }
}

fn adopted(signed: &Signed, state: &TrustState) -> (Snapshot, TrustState) {
    let enrollment = enrollment(signed.rooted);
    adopt(
        &enrollment,
        state,
        clock(0),
        &signed.manifest,
        &signed.slices(),
    )
    .unwrap()
}

fn revoked_item() -> ItemKey {
    ItemKey::Revocation(RevocationKey::Node {
        node_id: u32::from_le_bytes(key("target").try_into().unwrap()),
        min_generation: 4,
    })
}

fn holds(pending: &PendingSet, item: ItemKey) -> bool {
    pending.iter().any(|(key, _)| key == item)
}

struct Host {
    spread: Spread,
    graph: Snapshot,
    state: TrustState,
    refreshes: usize,
}

struct Net {
    enrollment: Enrollment,
    hosts: BTreeMap<u32, Host>,
    /// Delivery time, sender, receiver, body.
    wire: Vec<(u64, u32, u32, Vec<u8>)>,
    now: u64,
    seed: u64,
    drop_notices: bool,
    /// Messages to ids without a host, kept for the test to read.
    strays: Vec<(u32, u32, Vec<u8>)>,
}

impl Net {
    /// Hosts `1..=count`, all on the base graph, linked in a line.
    fn line(count: u32) -> Self {
        let base = Signed::load("base");
        let mut net = Self {
            enrollment: enrollment(false),
            hosts: BTreeMap::new(),
            wire: Vec::new(),
            now: 0,
            seed: 7,
            drop_notices: false,
            strays: Vec::new(),
        };
        for id in 1..=count {
            let (graph, state) = adopted(&base, &TrustState::default());
            let spread = Spread::new(SpreadConfig::default(), PendingSet::default());
            let host = Host {
                spread,
                graph,
                state,
                refreshes: 0,
            };
            net.hosts.insert(id, host);
            net.call(id, |spread, env| {
                spread.adopted(env, &base.manifest, &base.slices())
            });
        }
        for id in 1..count {
            net.call(id, |spread, env| spread.link_up(env, id + 1));
            net.call(id + 1, |spread, env| spread.link_up(env, id));
        }
        net
    }

    fn call(&mut self, id: u32, act: impl FnOnce(&mut Spread, &mut SpreadEnv<'_>)) {
        let host = self.hosts.get_mut(&id).unwrap();
        let seed = &mut self.seed;
        let mut entropy = |buffer: &mut [u8]| {
            for byte in buffer {
                *seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                *byte = (*seed >> 33) as u8;
            }
        };
        let mut env = SpreadEnv {
            now: MonoMs(self.now),
            entropy: &mut entropy,
            enrollment: &self.enrollment,
            state: &host.state,
            clock: clock(self.now),
            graph: &host.graph,
        };
        act(&mut host.spread, &mut env);
        while let Some(output) = host.spread.poll_output() {
            match output {
                SpreadOutput::Send { peer, body } => {
                    if !(self.drop_notices && body[0] == 0x61) {
                        self.wire.push((self.now + LATENCY_MS, id, peer, body));
                    }
                }
                SpreadOutput::PendingChanged => host.graph.set_pending(host.spread.pending()),
                SpreadOutput::Refresh => host.refreshes += 1,
                SpreadOutput::PageRefresh { .. } | SpreadOutput::Report(_) => {}
            }
        }
    }

    /// The control plane delivers a newer graph to one host.
    fn deliver(&mut self, id: u32, name: &str) {
        let signed = Signed::load(name);
        let host = self.hosts.get_mut(&id).unwrap();
        let (mut graph, state) = adopted(&signed, &host.state);
        graph.set_pending(host.spread.pending());
        host.graph = graph;
        host.state = state;
        self.call(id, |spread, env| {
            spread.adopted(env, &signed.manifest, &signed.slices())
        });
    }

    fn run(&mut self, ms: u64) {
        let end = self.now + ms;
        while self.now < end {
            self.now += STEP_MS;
            let now = self.now;
            let (due, later): (Vec<_>, Vec<_>) = std::mem::take(&mut self.wire)
                .into_iter()
                .partition(|message| message.0 <= now);
            self.wire = later;
            for (_, from, to, body) in due {
                if self.hosts.contains_key(&to) {
                    self.call(to, |spread, env| spread.handle(env, from, &body));
                } else {
                    self.strays.push((from, to, body));
                }
            }
            let ids: Vec<u32> = self.hosts.keys().copied().collect();
            for id in ids {
                self.call(id, |spread, env| spread.tick(env));
            }
        }
    }

    fn pending(&self, id: u32) -> &PendingSet {
        self.hosts[&id].spread.pending()
    }

    fn discarded(&self, id: u32, reason: Discard) -> u64 {
        self.hosts[&id].spread.discarded(reason)
    }
}

#[test]
fn a_notice_carries_a_revocation_across_the_network_in_seconds() {
    let mut net = Net::line(4);
    net.run(6_000);
    net.deliver(1, "revoked");
    net.run(15_000);
    for id in 2..=4 {
        assert!(holds(net.pending(id), revoked_item()), "node {id}");
    }
    // The adopted graph carries it at the source, so nothing waits there.
    assert!(net.pending(1).is_empty());
    // And the session rules see it.
    let target = u32::from_le_bytes(key("target").try_into().unwrap());
    let (_, pending) = net.hosts[&4].graph.restrictions(target);
    assert_eq!(pending.minimum_generation(target), 4);
}

#[test]
fn without_notices_each_hop_takes_at_most_two_minutes() {
    let mut net = Net::line(4);
    net.drop_notices = true;
    net.run(6_000);
    net.deliver(1, "revoked");
    for hop in 1..=3 {
        net.run(120_000);
        assert!(holds(net.pending(hop + 1), revoked_item()), "hop {hop}");
    }
}

#[test]
fn only_a_complete_graph_at_least_as_new_clears_a_pending_item() {
    let mut net = Net::line(2);
    net.run(6_000);
    net.deliver(1, "revoked");
    net.run(15_000);
    assert_eq!(net.pending(2).len(), 1);
    assert_eq!(net.pending(2).highest_source(), Some(11));
    // Version 12 does not carry it but is newer than its source.
    net.deliver(2, "newer");
    assert!(net.pending(2).is_empty());
}

/// Answers node 1 as a neighbor 9 that serves `signed`, whatever it holds.
fn serve_once(net: &mut Net, signed: &Signed) {
    for _ in 0..8 {
        net.run(1_000);
        for (_, to, body) in std::mem::take(&mut net.strays) {
            if to != 9 || body[0] != 0x62 {
                continue;
            }
            let hash: [u8; 32] = body[1..33].try_into().unwrap();
            let offset = u32::from_le_bytes(body[33..37].try_into().unwrap()) as usize;
            let object = if hash == signed.hash() {
                &signed.manifest
            } else {
                let page = signed.pages.iter().find(|page| page_hash(page) == hash);
                page.unwrap()
            };
            let mut answer = vec![0x63];
            answer.extend_from_slice(&hash);
            answer.extend_from_slice(&body[33..37]);
            answer.extend_from_slice(&(object.len() as u32).to_le_bytes());
            let end = object.len().min(offset + 960);
            answer.extend_from_slice(&object[offset..end]);
            net.call(1, |spread, env| spread.handle(env, 9, &answer));
        }
    }
}

fn notice(version: u64, hash: [u8; 32]) -> Vec<u8> {
    let mut body = vec![0x61];
    body.extend_from_slice(&version.to_le_bytes());
    body.extend_from_slice(&hash);
    body
}

#[test]
fn a_mangled_signature_does_not_shut_out_the_real_manifest() {
    let mut net = Net::line(2);
    net.call(1, |spread, env| spread.link_up(env, 9));
    let forged = Signed::load("bad-signature");
    let real = Signed::load("revoked");
    assert_eq!(forged.hash(), real.hash());
    let body = notice(11, forged.hash());
    net.call(1, |spread, env| spread.handle(env, 9, &body));
    serve_once(&mut net, &forged);
    assert!(net.pending(1).is_empty());
    // The honest neighbor offers the same hash.
    net.deliver(2, "revoked");
    net.run(90_000);
    assert!(holds(net.pending(1), revoked_item()));
}

/// Manifests anyone can make: well formed, hashed correctly, signed by no one.
#[test]
fn a_neighbor_that_offers_unsigned_manifests_is_demoted() {
    let mut net = Net::line(1);
    net.call(1, |spread, env| spread.link_up(env, 9));
    for round in 1..=5 {
        let mut forged = Signed::load("revoked");
        // The lowest byte of `issued_at`.
        forged.manifest[32] ^= round;
        let body = notice(11, forged.hash());
        net.call(1, |spread, env| spread.handle(env, 9, &body));
        net.run(500);
        let asked = net
            .strays
            .iter()
            .any(|(_, _, body)| body[0] == 0x62 && body[1..33] == forged.hash());
        // Three failures demote; then one hint every five minutes is followed.
        assert_eq!(asked, round <= 4, "round {round}");
        serve_once(&mut net, &forged);
        net.run(3_000);
    }
    assert!(net.pending(1).is_empty());
}

#[test]
fn what_an_overloaded_neighbor_did_accept_is_kept() {
    let mut net = Net::line(1);
    net.call(1, |spread, env| spread.link_up(env, 9));
    let hash = [5_u8; 32];
    let chunk = |offset: u32| {
        let mut body = vec![0x63];
        body.extend_from_slice(&hash);
        body.extend_from_slice(&offset.to_le_bytes());
        body.extend_from_slice(&2_880_u32.to_le_bytes());
        body.extend_from_slice(&[0; 960]);
        body
    };
    let mut busy = vec![0x65];
    busy.extend_from_slice(&hash);
    busy.extend_from_slice(&1_920_u32.to_le_bytes());
    busy.extend_from_slice(&500_u16.to_le_bytes());
    let clue = notice(11, hash);
    net.call(1, |spread, env| spread.handle(env, 9, &clue));
    // The first chunk tells the length, and two more are asked for at once.
    let (first, second) = (chunk(0), chunk(960));
    net.call(1, |spread, env| spread.handle(env, 9, &first));
    net.run(100);
    net.strays.clear();
    // The refusal of the third overtakes the answer to the second.
    net.call(1, |spread, env| spread.handle(env, 9, &busy));
    net.call(1, |spread, env| spread.handle(env, 9, &second));
    assert_eq!(net.discarded(1, Discard::PageUnsolicited), 0);
    net.run(2_000);
    let asked: Vec<&[u8]> = net
        .strays
        .iter()
        .filter(|(_, _, body)| body[0] == 0x62)
        .map(|(_, _, body)| &body[33..37])
        .collect();
    assert_eq!(asked, [&1_920_u32.to_le_bytes()[..]]);
}

#[test]
fn forged_manifests_restrict_nothing() {
    for name in [
        "unknown-signer",
        "expired",
        "other-network",
        "since-in-future",
    ] {
        let mut net = Net::line(1);
        net.call(1, |spread, env| spread.link_up(env, 9));
        let forged = Signed::load(name);
        let body = notice(11, forged.hash());
        net.call(1, |spread, env| spread.handle(env, 9, &body));
        serve_once(&mut net, &forged);
        assert!(net.pending(1).is_empty(), "{name}");
    }
}

#[test]
fn hints_outside_the_window_or_too_often_are_ignored() {
    let mut net = Net::line(2);
    let far = notice(10 + (1 << 20) + 1, [1; 32]);
    net.call(1, |spread, env| spread.handle(env, 2, &far));
    assert_eq!(net.discarded(1, Discard::ClueWindow), 1);
    net.call(1, |spread, env| spread.handle(env, 2, &far));
    assert_eq!(net.discarded(1, Discard::NoticeRate), 1);
    net.call(1, |spread, env| spread.handle(env, 7, &far));
    let mut unsolicited = vec![0x63];
    unsolicited.extend_from_slice(&[3; 32]);
    unsolicited.extend_from_slice(&0_u32.to_le_bytes());
    unsolicited.extend_from_slice(&1_u32.to_le_bytes());
    unsolicited.push(0);
    net.call(1, |spread, env| spread.handle(env, 2, &unsolicited));
    assert_eq!(net.discarded(1, Discard::Message), 1);
    assert_eq!(net.discarded(1, Discard::PageUnsolicited), 1);
}

#[test]
fn a_flood_of_page_requests_is_bounded() {
    let mut net = Net::line(1);
    net.call(1, |spread, env| spread.link_up(env, 9));
    let hash = Signed::load("base").hash();
    let request = |offset: u32| {
        let mut body = vec![0x62];
        body.extend_from_slice(&hash);
        body.extend_from_slice(&offset.to_le_bytes());
        body
    };
    let first = request(0);
    net.call(1, |spread, env| spread.handle(env, 9, &first));
    net.call(1, |spread, env| spread.handle(env, 9, &first));
    assert_eq!(net.discarded(1, Discard::PageRepeat), 1);
    for offset in 1..200 {
        let body = request(offset);
        net.call(1, |spread, env| spread.handle(env, 9, &body));
    }
    // Twenty a second per link, whatever is asked.
    assert_eq!(net.discarded(1, Discard::PageFlood), 181);
    let sent = |kind: u8| net.wire.iter().filter(|m| m.3[0] == kind).count();
    assert!(sent(0x63) <= 20);
    assert!(sent(0x65) <= 6);
}

#[test]
fn version_hints_ask_for_one_refresh_and_a_false_one_is_not_believed() {
    let mut net = Net::line(3);
    let hint = |version: u64| {
        let mut body = vec![0x60];
        body.extend_from_slice(&version.to_le_bytes());
        body.extend_from_slice(&[0; 16]);
        body
    };
    let (near, far) = (hint(11), hint(10 + (1 << 16) + 1));
    net.call(2, |spread, env| spread.handle(env, 1, &near));
    net.call(2, |spread, env| spread.handle(env, 3, &far));
    assert_eq!(net.discarded(2, Discard::HintWindow), 1);
    net.run(31_000);
    assert_eq!(net.hosts[&2].refreshes, 1);
    // An unreachable control plane proves nothing.
    net.call(2, |spread, env| spread.refresh_done(env, false));
    net.run(60_000);
    net.call(2, |spread, env| spread.handle(env, 1, &near));
    net.run(91_000);
    assert_eq!(net.hosts[&2].refreshes, 2);
    // The refresh brought nothing newer, and reconnecting changes nothing.
    net.call(2, |spread, env| spread.refresh_done(env, true));
    net.call(2, |spread, env| spread.link_down(env, 1));
    net.call(2, |spread, env| spread.link_up(env, 1));
    net.run(60_000);
    net.call(2, |spread, env| spread.handle(env, 1, &near));
    net.run(91_000);
    assert_eq!(net.hosts[&2].refreshes, 2);
}

#[test]
fn every_manifest_vector_has_the_specified_outcome() {
    for row in rows("G") {
        let signed = Signed::load(row[1]);
        let enrollment = enrollment(signed.rooted);
        let base = Signed::load(if signed.rooted { "rooted-base" } else { "base" });
        let (graph, state) = adopted(&base, &TrustState::default());
        let outcome =
            check_source_manifest(&enrollment, &state, &graph, clock(0), &signed.manifest)
                .and_then(|manifest| {
                    let pages = signed.slices();
                    check_restriction_pages(&enrollment, &state, &graph, clock(0), manifest, &pages)
                });
        let text = match outcome {
            Ok(_) => "accept".to_owned(),
            // The adopted graphs themselves are not above the adopted version.
            Err(GraphError::Rollback) if row[1].ends_with("base") => "accept".to_owned(),
            Err(error) => format!("{error:?}"),
        };
        assert_eq!(text, signed.expect, "{}", row[1]);
    }
}

#[test]
fn the_pending_digest_matches_the_reference() {
    for row in rows("D") {
        let items = row[3].split(',').filter(|item| *item != "-").map(|item| {
            let fields: Vec<&str> = item.split(':').collect();
            let number = |at: usize| fields[at].parse::<u32>().unwrap();
            let key = match fields[0] {
                "N" => ItemKey::Revocation(RevocationKey::Node {
                    node_id: number(1),
                    min_generation: number(2),
                }),
                "K" => {
                    let digest = bytes(fields[1]).try_into().unwrap();
                    ItemKey::Revocation(RevocationKey::StaticKey(digest))
                }
                _ => ItemKey::Suspension(number(1)),
            };
            (key, fields.last().unwrap().parse::<u64>().unwrap())
        });
        let set = PendingSet::restore(items).unwrap();
        assert_eq!(set.digest().to_vec(), bytes(row[2]), "{}", row[1]);
    }
}
