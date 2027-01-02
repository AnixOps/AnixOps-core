//! The signed objects this node can serve: the adopted graph's manifest with
//! its revocation and suspension pages, and those of the last few verified
//! source manifests. Everything is keyed by the hash it is asked for by.

use std::collections::{BTreeMap, VecDeque};

use mesh_native_graph::{page_hash, Manifest};

/// Verified source manifests kept beside the adopted one.
const SOURCES: usize = 3;

type Hash = [u8; 32];

struct Entry {
    version: u64,
    hash: Hash,
    pages: Vec<Hash>,
}

#[derive(Default)]
pub(crate) struct Store {
    objects: BTreeMap<Hash, Vec<u8>>,
    adopted: Option<Entry>,
    sources: VecDeque<Entry>,
}

impl Store {
    pub fn get(&self, hash: &Hash) -> Option<&[u8]> {
        self.objects.get(hash).map(Vec::as_slice)
    }

    /// Replaces the adopted graph's objects. `pages` may hold other kinds,
    /// which are not served. `None` for bytes that are not a manifest.
    pub fn adopt(&mut self, manifest: &[u8], pages: &[&[u8]]) -> Option<(u64, Hash)> {
        let decoded = Manifest::decode(manifest).ok()?;
        let (version, hash) = (decoded.header().version, decoded.hash());
        let entry = self.insert(&decoded, manifest, pages);
        self.adopted = Some(entry);
        self.sources.retain(|source| source.version > version);
        self.collect();
        Some((version, hash))
    }

    /// Adds a verified source.
    pub fn add_source(&mut self, manifest: &[u8], pages: &[&[u8]]) {
        let Ok(decoded) = Manifest::decode(manifest) else {
            return;
        };
        let entry = self.insert(&decoded, manifest, pages);
        self.sources.retain(|source| source.hash != entry.hash);
        self.sources.push_back(entry);
        // The advertised one stays; the oldest of the others goes.
        while self.sources.len() > SOURCES {
            let top = self.top();
            let oldest = self
                .sources
                .iter()
                .position(|source| top != Some((source.version, source.hash)));
            self.sources.remove(oldest.unwrap_or(0));
        }
        self.collect();
    }

    fn insert(&mut self, decoded: &Manifest, manifest: &[u8], pages: &[&[u8]]) -> Entry {
        let hash = decoded.hash();
        self.objects.insert(hash, manifest.to_vec());
        let mut listed = Vec::new();
        for bytes in pages {
            let digest = page_hash(bytes);
            if decoded.restriction_pages().any(|item| item.hash == digest) {
                self.objects.insert(digest, bytes.to_vec());
                listed.push(digest);
            }
        }
        Entry {
            version: decoded.header().version,
            hash,
            pages: listed,
        }
    }

    fn collect(&mut self) {
        let entries = self.adopted.iter().chain(&self.sources);
        let held: Vec<Hash> = entries
            .flat_map(|entry| std::iter::once(&entry.hash).chain(&entry.pages))
            .copied()
            .collect();
        self.objects.retain(|hash, _| held.contains(hash));
    }

    /// `top_version` and `top_hash` of RevSync: the highest verified version,
    /// the smaller hash among equals.
    pub fn top(&self) -> Option<(u64, Hash)> {
        self.adopted
            .iter()
            .chain(&self.sources)
            .map(|entry| (entry.version, entry.hash))
            .max_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)))
    }
}
