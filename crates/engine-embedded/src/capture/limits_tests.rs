use base64::Engine as _;

use super::super::{Direction, CHUNK_PIECE_BYTES};
use super::*;
use crate::connections::Network;

fn store(connection: usize) -> CaptureStore {
    let store = CaptureStore::default();
    store.set_max_connection_bytes(connection);
    store.set(true, None);
    store
}

fn captured(store: &CaptureStore, id: u64, direction: &str) -> u64 {
    store.connection_json(id).unwrap()[direction]["captured"]
        .as_u64()
        .unwrap()
}

#[test]
fn the_default_limits_are_unchanged() {
    let store = CaptureStore::default();
    let status = store.status();
    assert_eq!(status.max_connection_bytes, MAX_DIRECTION_BYTES);
    assert_eq!(status.max_total_bytes, DEFAULT_MAX_TOTAL_BYTES);
    store.set(true, Some(MIN_TOTAL_BYTES));
    assert_eq!(store.status().max_total_bytes, MIN_TOTAL_BYTES);
    assert_eq!(store.limits.share(MIN_TOTAL_BYTES), MIN_TOTAL_BYTES / 2);
    assert_eq!(store.limits.max_chunks(), MAX_CHUNKS);
}

#[test]
fn the_connection_limit_is_clamped_and_raises_the_budget() {
    let store = CaptureStore::default();
    store.set_max_connection_bytes(1);
    assert_eq!(store.status().max_connection_bytes, MAX_DIRECTION_BYTES);
    store.set_max_connection_bytes(usize::MAX);
    let status = store.status();
    assert_eq!(status.max_connection_bytes, MAX_CONNECTION_BYTES_LIMIT);
    assert_eq!(status.max_total_bytes, 4 * MAX_CONNECTION_BYTES_LIMIT);
    // A budget below four times the limit is raised while the limit holds.
    store.set(true, Some(MIN_TOTAL_BYTES));
    assert_eq!(
        store.status().max_total_bytes,
        4 * MAX_CONNECTION_BYTES_LIMIT
    );
    store.set_max_connection_bytes(MAX_DIRECTION_BYTES);
    assert_eq!(store.status().max_total_bytes, MIN_TOTAL_BYTES);
    // A larger budget stays as asked.
    store.set(true, Some(MAX_TOTAL_BYTES_LIMIT));
    store.set_max_connection_bytes(256 * 1024);
    assert_eq!(store.status().max_total_bytes, MAX_TOTAL_BYTES_LIMIT);
}

#[test]
fn the_largest_limit_keeps_both_directions_within_the_budget() {
    let limit = MAX_CONNECTION_BYTES_LIMIT;
    let store = store(limit);
    let block = vec![7u8; 12_000];
    for id in 1..=4 {
        assert!(store.begin(id, Network::Tcp, None, "192.0.2.1:80", 1));
        for _ in 0..=limit / block.len() {
            store.record(id, Direction::Up, &block);
            store.record(id, Direction::Down, &block);
        }
        assert_eq!(captured(&store, id, "upload"), limit as u64);
        assert_eq!(captured(&store, id, "download"), limit as u64);
        let status = store.status();
        assert!(status.used_bytes <= status.max_total_bytes, "{status:?}");
        assert!(status.max_total_bytes <= MAX_TOTAL_BYTES_LIMIT);
    }
    let inner = lock(&store.inner);
    let held: usize = inner
        .connections
        .values()
        .flat_map(|connection| connection.chunks.iter())
        .map(|chunk| {
            assert!(chunk.data.capacity() <= CHUNK_PIECE_BYTES);
            chunk.data.capacity()
        })
        .sum();
    assert!(held <= MAX_TOTAL_BYTES_LIMIT, "{held}");
}

#[test]
fn a_larger_limit_keeps_more_chunks() {
    let store = store(256 * 1024);
    store.begin(1, Network::Udp, None, "192.0.2.1:53", 1);
    for _ in 0..3 * MAX_CHUNKS {
        store.record(1, Direction::Up, b"ping");
    }
    assert_eq!(captured(&store, 1, "upload"), 3 * MAX_CHUNKS as u64 * 4);
}

#[test]
fn lowering_the_limit_keeps_what_was_kept() {
    let store = store(256 * 1024);
    store.begin(1, Network::Tcp, None, "192.0.2.1:80", 1);
    store.record(1, Direction::Down, &vec![1; 128 * 1024]);
    store.set_max_connection_bytes(MAX_DIRECTION_BYTES);
    store.record(1, Direction::Down, &[2; 10]);
    assert_eq!(captured(&store, 1, "download"), 128 * 1024);
}

#[test]
fn a_large_capture_survives_saving_and_exporting() {
    let limit = MAX_CONNECTION_BYTES_LIMIT;
    let tunnel = store(limit);
    tunnel.begin(1, Network::Tcp, None, "192.0.2.1:80", 1);
    let data = (0..limit).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    tunnel.record(1, Direction::Down, &data);
    let dir = std::env::temp_dir().join(format!("anixops-capture-limits-{}", tunnel.run_session()));
    let viewer = CaptureStore::default();
    for store in [&tunnel, &viewer] {
        store
            .set_storage(dir.to_str().unwrap(), &[9; 32], None)
            .unwrap();
    }
    tunnel.save_session(None, true).unwrap();
    viewer.load_session(tunnel.run_session(), true).unwrap();
    let value = viewer.connection_json(1).unwrap();
    let kept = base64::engine::general_purpose::STANDARD
        .decode(value["chunks"][0]["data_base64"].as_str().unwrap())
        .unwrap();
    assert_eq!(kept, data);
    assert!(viewer.export_pcapng(Some(1), true).len() > limit);
    let _ = std::fs::remove_dir_all(dir);
}
