//! [`Store`] of [`NetworkState`]: the trust state and the graph it describes,
//! pending restrictions and replay state.
//!
//! The graph's bytes are in a file of their own, named by the manifest hash
//! and written before the trust state that points to it: a crash in between
//! leaves the earlier pair, and a lost graph file keeps the trust state.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use mesh_native_core::admission::replay::ResponderSnapshot;
use mesh_native_core::WallTime;
use mesh_native_graph::{ItemKey, PendingSet, RevocationKey, RootState, TrustState};
use mesh_native_host::{Kept, Store, StoreError, Stored};
use mesh_native_node::Restored;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::{any, read, write, NetworkState, StateError};

pub(super) const TRUST: &str = "trust.json";
const PENDING: &str = "pending.json";
const REPLAY: &str = "replay.json";
const INITIATORS: &str = "initiators.json";
const GRAPH: &str = "graph-";
/// The records only a running host writes, after the trust state.
pub(super) const RUNNING: [&str; 3] = [PENDING, REPLAY, INITIATORS];

/// What an earlier process stored.
pub enum Loaded {
    /// For [`mesh_native_host::Host::open`].
    Graph(Stored),
    /// No graph, or its bytes are lost: for
    /// [`mesh_native_host::first_graph`].
    NoGraph(Kept),
}

#[derive(Serialize, Deserialize)]
enum Item {
    Node(u32, u32),
    StaticKey([u8; 16]),
    Suspension(u32),
}

#[derive(Serialize, Deserialize)]
struct Root {
    rc_version: u64,
    rc_signed_at: u64,
    rc_digest: [u8; 32],
    rs_digest: [u8; 32],
    last_fresh_at: u64,
    revocations: Vec<(Item, u64)>,
    suspensions: BTreeMap<u32, u64>,
}

#[derive(Serialize, Deserialize)]
struct Trust {
    max_version: u64,
    manifest_hash: [u8; 32],
    issued_at: u64,
    max_issued_at: u64,
    ca_keys: Vec<([u8; 32], u64)>,
    root: Option<Root>,
}

type Time = (u64, u32);
type Initiators = Vec<(u32, [u8; 32], Time)>;

fn time(wall: WallTime) -> Time {
    (wall.0.as_secs(), wall.0.subsec_nanos())
}

fn wall((seconds, nanos): Time) -> WallTime {
    WallTime(Duration::new(seconds, nanos.min(999_999_999)))
}

fn revocation(key: RevocationKey) -> Item {
    match key {
        RevocationKey::Node {
            node_id,
            min_generation,
        } => Item::Node(node_id, min_generation),
        RevocationKey::StaticKey(hash) => Item::StaticKey(hash),
    }
}

/// `None` for a suspension, which is no revocation.
fn revocation_key(item: Item) -> Option<RevocationKey> {
    match item {
        Item::Node(node_id, min_generation) => Some(RevocationKey::Node {
            node_id,
            min_generation,
        }),
        Item::StaticKey(hash) => Some(RevocationKey::StaticKey(hash)),
        Item::Suspension(_) => None,
    }
}

fn encode_trust(state: &TrustState) -> Trust {
    let root = state.root.as_ref().map(|root| Root {
        rc_version: root.rc_version,
        rc_signed_at: root.rc_signed_at,
        rc_digest: root.rc_digest,
        rs_digest: root.rs_digest,
        last_fresh_at: root.last_fresh_at,
        revocations: root
            .revocations
            .iter()
            .map(|(&key, &since)| (revocation(key), since))
            .collect(),
        suspensions: root.suspensions.clone(),
    });
    Trust {
        max_version: state.max_version,
        manifest_hash: state.manifest_hash,
        issued_at: state.issued_at,
        max_issued_at: state.max_issued_at,
        ca_keys: state.ca_keys.iter().map(|(&k, &v)| (k, v)).collect(),
        root,
    }
}

fn decode_root(root: Root) -> Option<RootState> {
    let revocations = root
        .revocations
        .into_iter()
        .map(|(item, since)| Some((revocation_key(item)?, since)))
        .collect::<Option<_>>()?;
    Some(RootState {
        rc_version: root.rc_version,
        rc_signed_at: root.rc_signed_at,
        rc_digest: root.rc_digest,
        rs_digest: root.rs_digest,
        last_fresh_at: root.last_fresh_at,
        revocations,
        suspensions: root.suspensions,
    })
}

fn decode_trust(trust: Trust) -> Option<TrustState> {
    let root = match trust.root {
        Some(root) => Some(decode_root(root)?),
        None => None,
    };
    Some(TrustState {
        max_version: trust.max_version,
        manifest_hash: trust.manifest_hash,
        issued_at: trust.issued_at,
        max_issued_at: trust.max_issued_at,
        ca_keys: trust.ca_keys.into_iter().collect(),
        root,
    })
}

fn decode_pending(items: Vec<(Item, u64)>) -> Option<PendingSet> {
    PendingSet::restore(items.into_iter().map(|(item, version)| {
        let key = match item {
            Item::Suspension(node) => ItemKey::Suspension(node),
            Item::Node(node_id, min_generation) => ItemKey::Revocation(RevocationKey::Node {
                node_id,
                min_generation,
            }),
            Item::StaticKey(hash) => ItemKey::Revocation(RevocationKey::StaticKey(hash)),
        };
        (key, version)
    }))
}

fn json<T: DeserializeOwned>(dir: &Path, name: &'static str) -> Result<Option<T>, StateError> {
    read(dir, name)?
        .map(|bytes| serde_json::from_slice(&bytes).map_err(|_| StateError::Damaged(name)))
        .transpose()
}

fn save_json<T: Serialize>(dir: &Path, name: &str, value: &T) -> Result<(), StoreError> {
    let bytes = serde_json::to_vec(value).map_err(|_| StoreError)?;
    write(dir, name, &bytes).map_err(|_| StoreError)
}

fn graph_name(hash: &[u8; 32]) -> String {
    let hex: String = hash[..16].iter().map(|b| format!("{b:02x}")).collect();
    format!("{GRAPH}{hex}")
}

/// The manifest and then the pages, each behind its length.
fn frame(manifest: &[u8], pages: &[&[u8]]) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    for part in std::iter::once(&manifest).chain(pages) {
        bytes.extend_from_slice(&u32::try_from(part.len()).ok()?.to_le_bytes());
        bytes.extend_from_slice(part);
    }
    Some(bytes)
}

fn unframe(mut bytes: &[u8]) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
    let mut parts = Vec::new();
    while !bytes.is_empty() {
        let (length, rest) = bytes.split_first_chunk::<4>()?;
        let (part, rest) = rest.split_at_checked(u32::from_le_bytes(*length) as usize)?;
        parts.push(part.to_vec());
        bytes = rest;
    }
    let mut parts = parts.into_iter();
    Some((parts.next()?, parts.collect()))
}

/// Removes the graph files other than `keep`; one that stays does no harm.
fn remove_other_graphs(dir: &Path, keep: &str) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name
            .to_str()
            .is_some_and(|name| name.starts_with(GRAPH) && name != keep)
        {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

impl NetworkState {
    /// The stored trust state; the default is a node that accepted no graph.
    pub(super) fn trust_state(&self) -> Result<TrustState, StateError> {
        match json::<Trust>(&self.dir, TRUST)? {
            Some(trust) => decode_trust(trust).ok_or(StateError::Damaged(TRUST)),
            // Starting anew would let an older graph in again (§11.4 point 2).
            None if any(&self.dir, &RUNNING)? => Err(StateError::Damaged(TRUST)),
            None => Ok(TrustState::default()),
        }
    }

    /// Everything [`Store`] wrote. A damaged record is an error, except the
    /// graph's bytes, which can be fetched again.
    pub fn load(&self) -> Result<Loaded, StateError> {
        let state = self.trust_state()?;
        let pending = match json(&self.dir, PENDING)? {
            Some(items) => decode_pending(items).ok_or(StateError::Damaged(PENDING))?,
            None => PendingSet::default(),
        };
        let responder =
            json::<(Time, Time)>(&self.dir, REPLAY)?.map(|(high_water, now)| ResponderSnapshot {
                high_water: wall(high_water),
                now: wall(now),
            });
        let initiators = json::<Initiators>(&self.dir, INITIATORS)?
            .unwrap_or_default()
            .into_iter()
            .map(|(node, key, at)| (node, key, wall(at)))
            .collect();
        let replay = Restored {
            responder,
            initiators,
        };
        let graph = match state.max_version {
            0 => None,
            _ => read(&self.dir, &graph_name(&state.manifest_hash))?
                .and_then(|bytes| unframe(&bytes)),
        };
        Ok(match graph {
            Some((manifest, pages)) => Loaded::Graph(Stored {
                state,
                manifest,
                pages,
                pending,
                replay,
            }),
            None => Loaded::NoGraph(Kept {
                state,
                pending,
                replay,
            }),
        })
    }
}

impl Store for NetworkState {
    fn save_graph(
        &mut self,
        state: &TrustState,
        manifest: &[u8],
        pages: &[&[u8]],
    ) -> Result<(), StoreError> {
        let name = graph_name(&state.manifest_hash);
        let bytes = frame(manifest, pages).ok_or(StoreError)?;
        write(&self.dir, &name, &bytes).map_err(|_| StoreError)?;
        save_json(&self.dir, TRUST, &encode_trust(state))?;
        remove_other_graphs(&self.dir, &name);
        Ok(())
    }

    fn save_pending(&mut self, pending: &PendingSet) -> Result<(), StoreError> {
        let items: Vec<(Item, u64)> = pending
            .iter()
            .map(|(key, version)| {
                let item = match key {
                    ItemKey::Revocation(key) => revocation(key),
                    ItemKey::Suspension(node) => Item::Suspension(node),
                };
                (item, version)
            })
            .collect();
        save_json(&self.dir, PENDING, &items)
    }

    fn save_replay(&mut self, snapshot: ResponderSnapshot) -> Result<(), StoreError> {
        let times = (time(snapshot.high_water), time(snapshot.now));
        save_json(&self.dir, REPLAY, &times)
    }

    fn save_initiators(
        &mut self,
        timestamps: &[(u32, [u8; 32], WallTime)],
    ) -> Result<(), StoreError> {
        let held = json::<Initiators>(&self.dir, INITIATORS).map_err(|_| StoreError)?;
        let mut merged: BTreeMap<(u32, [u8; 32]), Time> = held
            .unwrap_or_default()
            .into_iter()
            .map(|(node, key, at)| ((node, key), at))
            .collect();
        // The newest snapshot wins even when it is lower: it is capped by the
        // clock, so that a clock that ran ahead does not stay in the record and
        // put every later handshake outside the peers' window (§3.7).
        for &(node, key, at) in timestamps {
            merged.insert((node, key), time(at));
        }
        let merged: Initiators = merged
            .into_iter()
            .map(|((node, key), at)| (node, key, at))
            .collect();
        save_json(&self.dir, INITIATORS, &merged)
    }
}
