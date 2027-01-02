//! Pending revocations and suspensions (§11.7 points 4 to 6): items of verified
//! manifests that no adopted graph carries yet. They only ever restrict, never
//! enter the union `U` of §2.8, and have no expiry.

use std::collections::{BTreeMap, BTreeSet};

use crate::wire::hash;
use crate::{
    GenerationRevocation, RestrictionSet, Restrictions, RevocationKey, RootState, Snapshot,
};

const DIGEST_DOMAIN: &[u8] = b"mesh-native/1 pending-set\0";

/// The comparison key of one item (§2.8 item 7). The derived order is the one
/// `pend_digest` uses: node revocations, key revocations, then suspensions.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ItemKey {
    Revocation(RevocationKey),
    Suspension(u32),
}

/// The classes that have their own limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ItemClass {
    NodeRevocation,
    KeyRevocation,
    Suspension,
}

impl ItemClass {
    pub const ALL: [Self; 3] = [Self::NodeRevocation, Self::KeyRevocation, Self::Suspension];

    /// The same limit as the graph's table of this class.
    pub fn limit(self) -> usize {
        match self {
            Self::NodeRevocation | Self::Suspension => 4096,
            Self::KeyRevocation => 1024,
        }
    }
}

impl ItemKey {
    pub fn class(&self) -> ItemClass {
        match self {
            Self::Revocation(RevocationKey::Node { .. }) => ItemClass::NodeRevocation,
            Self::Revocation(RevocationKey::StaticKey(_)) => ItemClass::KeyRevocation,
            Self::Suspension(_) => ItemClass::Suspension,
        }
    }

    /// The type byte (0, 1, or 2 for a suspension) and the value.
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Revocation(RevocationKey::Node {
                node_id,
                min_generation,
            }) => {
                out.push(0);
                out.extend_from_slice(&node_id.to_le_bytes());
                out.extend_from_slice(&min_generation.to_le_bytes());
            }
            Self::Revocation(RevocationKey::StaticKey(digest)) => {
                out.push(1);
                out.extend_from_slice(digest);
            }
            Self::Suspension(node_id) => {
                out.push(2);
                out.extend_from_slice(&node_id.to_le_bytes());
            }
        }
    }
}

/// What applying one verified manifest did.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Merge {
    /// An item was added or a source version rose.
    pub changed: bool,
    /// Classes whose new items were all refused for lack of room.
    pub full: Vec<ItemClass>,
}

/// The pending items, each with its source version: the highest signed
/// `version` of a verified manifest that carried it. The host persists them.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PendingSet {
    items: BTreeMap<ItemKey, u64>,
}

impl PendingSet {
    /// Rebuilds a persisted set. `None` if a class exceeds its limit.
    pub fn restore(items: impl IntoIterator<Item = (ItemKey, u64)>) -> Option<Self> {
        let mut set = Self::default();
        for (key, version) in items {
            let entry = set.items.entry(key).or_insert(version);
            *entry = version.max(*entry);
        }
        let fits = ItemClass::ALL
            .iter()
            .all(|&class| set.count(class) <= class.limit());
        fits.then_some(set)
    }

    pub fn iter(&self) -> impl Iterator<Item = (ItemKey, u64)> + '_ {
        self.items.iter().map(|(&key, &version)| (key, version))
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn count(&self, class: ItemClass) -> usize {
        self.items.keys().filter(|key| key.class() == class).count()
    }

    /// The version a complete graph must reach to clear every item.
    pub fn highest_source(&self) -> Option<u64> {
        self.items.values().copied().max()
    }

    /// §11.7 point 4. The caller has already checked that the manifest's
    /// version is above the adopted one.
    pub fn merge(
        &mut self,
        source: &RestrictionSet,
        adopted: &Snapshot,
        held: Option<&RootState>,
    ) -> Merge {
        let mut result = Merge::default();
        let mut added = Vec::new();
        for key in keys_of(source) {
            if carried(adopted, key) || held.is_some_and(|union| in_union(union, key)) {
                continue;
            }
            match self.items.get_mut(&key) {
                Some(version) if *version < source.version => {
                    *version = source.version;
                    result.changed = true;
                }
                Some(_) => {}
                None => added.push(key),
            }
        }
        for class in ItemClass::ALL {
            let new = added.iter().filter(|key| key.class() == class);
            let count = new.clone().count();
            if count == 0 {
                continue;
            }
            if self.count(class) + count > class.limit() {
                result.full.push(class);
                continue;
            }
            self.items.extend(new.map(|&key| (key, source.version)));
            result.changed = true;
        }
        result
    }

    /// §11.7 point 5, the only way an item leaves: a complete graph either
    /// carries it or is at least as new as its source. True if any left.
    pub fn prune(&mut self, graph: &Snapshot) -> bool {
        let version = graph.manifest().header().version;
        let before = self.items.len();
        self.items
            .retain(|&key, &mut source| !carried(graph, key) && version < source);
        before != self.items.len()
    }

    /// `pend_digest` of RevSync.
    pub fn digest(&self) -> [u8; 16] {
        let mut body = Vec::new();
        for (key, &version) in &self.items {
            key.encode(&mut body);
            body.extend_from_slice(&version.to_le_bytes());
        }
        let full = hash(&[DIGEST_DOMAIN, &body]);
        let mut digest = [0; 16];
        digest.copy_from_slice(&full[..16]);
        digest
    }

    pub(crate) fn view(&self) -> PendingView {
        let mut view = PendingView::default();
        for key in self.items.keys() {
            match *key {
                ItemKey::Revocation(RevocationKey::Node {
                    node_id,
                    min_generation,
                }) => view.generations.push(GenerationRevocation {
                    node_id,
                    min_generation,
                }),
                ItemKey::Revocation(RevocationKey::StaticKey(digest)) => view.keys.push(digest),
                ItemKey::Suspension(node_id) => {
                    view.suspended.insert(node_id);
                }
            }
        }
        view
    }
}

/// The pending items indexed the way authorization asks for them.
#[derive(Default)]
pub(crate) struct PendingView {
    suspended: BTreeSet<u32>,
    /// Ascending by node id.
    generations: Vec<GenerationRevocation>,
    keys: Vec<[u8; 16]>,
}

impl PendingView {
    pub(crate) fn restrictions(&self, node_id: u32) -> Restrictions<'_> {
        let start = self
            .generations
            .partition_point(|entry| entry.node_id < node_id);
        let end = self
            .generations
            .partition_point(|entry| entry.node_id <= node_id);
        Restrictions {
            suspended: self.suspended.contains(&node_id),
            generation_revocations: &self.generations[start..end],
            revoked_static_keys: &self.keys,
        }
    }
}

fn keys_of(source: &RestrictionSet) -> impl Iterator<Item = ItemKey> + '_ {
    let revocations = source.revocations.keys().map(|&k| ItemKey::Revocation(k));
    let suspensions = source.suspensions.keys().map(|&n| ItemKey::Suspension(n));
    revocations.chain(suspensions)
}

fn carried(graph: &Snapshot, key: ItemKey) -> bool {
    match key {
        ItemKey::Revocation(key) => graph.revocations().contains_key(&key),
        ItemKey::Suspension(node_id) => graph.suspensions().contains_key(&node_id),
    }
}

fn in_union(union: &RootState, key: ItemKey) -> bool {
    match key {
        ItemKey::Revocation(key) => union.revocations.contains_key(&key),
        ItemKey::Suspension(node_id) => union.suspensions.contains_key(&node_id),
    }
}
