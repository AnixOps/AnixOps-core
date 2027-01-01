//! The index over adopted graphs from the network graph vectors (V3).

use std::collections::BTreeMap;

use mesh_native_core::admission::{Known, Source, SourceClassifier};
use mesh_native_graph::{adopt, Clock, Enrollment, Snapshot, TrustState};
use mesh_native_node::SourceIndex;

const FIXTURES: &str = include_str!("../../mesh-native-graph/tests/vectors/graph.tsv");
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

/// Adopts an unrooted case with the pages `keep` selects; returns the others.
fn graph(case: &str, keep: impl Fn(u8) -> bool) -> (Snapshot, Vec<Vec<u8>>) {
    let mut keys = BTreeMap::new();
    let mut pages = BTreeMap::new();
    for line in FIXTURES.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        match f[0] {
            "K" => {
                keys.insert(f[1], f[2]);
            }
            "P" => {
                pages.insert(f[1], bytes(f[2]));
            }
            "S" if f[1] == case => {
                let enrollment = Enrollment {
                    network_id: array(keys["network"]),
                    ca_key_hash: array(keys["ca_hash"]),
                    min_graph_version: f[4].parse().unwrap(),
                    root: None,
                    ref_time: u64::from_le_bytes(array(keys["ref_time"])),
                };
                let clock = Clock {
                    wall: f[6].parse().unwrap(),
                    elapsed: 0,
                    reliable: f[7] == "1",
                };
                let (kept, held): (Vec<_>, Vec<_>) = f[10]
                    .split(',')
                    .map(|name| &pages[name])
                    .partition(|page| keep(page[0]));
                let kept: Vec<&[u8]> = kept.iter().map(|page| page.as_slice()).collect();
                let manifest = bytes(f[9]);
                let (graph, _) =
                    adopt(&enrollment, &TrustState::default(), clock, &manifest, &kept).unwrap();
                return (graph, held.into_iter().cloned().collect());
            }
            _ => {}
        }
    }
    panic!("no case {case}");
}

/// Both vector members register this address.
fn direct() -> Source {
    Source::Udp("10.20.0.9:51900".parse().unwrap())
}

fn forwarded(peer: u32) -> Source {
    Source::Forwarded {
        peer,
        session: 1,
        src_node: 1,
    }
}

#[test]
fn members_and_endpoints_follow_loaded_pages() {
    // Member pages are kind 1.
    let (mut snapshot, held) = graph("admit", |kind| kind != 1);
    let mut index = SourceIndex::new(0);
    index.update_graph(&snapshot);
    assert_eq!(index.classify(direct()), Known::Unknown);
    assert_eq!(index.classify(forwarded(PEER)), Known::Unknown);

    for page in held {
        snapshot.load_page(&page).unwrap();
    }
    index.update_graph(&snapshot);
    let ip = "10.20.0.9".parse().unwrap();
    assert_eq!(index.classify(direct()), Known::Shared(ip));
    assert_eq!(index.classify(forwarded(PEER)), Known::Member(PEER));
    assert_eq!(index.classify(forwarded(TARGET)), Known::Member(TARGET));
}

#[test]
fn a_suspended_member_is_not_known() {
    let (snapshot, _) = graph("admit_suspended", |_| true);
    let mut index = SourceIndex::new(0);
    index.update_graph(&snapshot);
    assert_eq!(index.classify(direct()), Known::Member(PEER));
    assert_eq!(index.classify(forwarded(TARGET)), Known::Unknown);
}
