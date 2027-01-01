//! Which pages to fetch (§§11.2 and 11.3): only changed and needed ones.

use std::collections::BTreeSet;

use crate::{Manifest, PageItem, PageKind};

/// Member pages a node needs.
#[derive(Clone, Copy)]
pub enum Members<'a> {
    /// Nodes that accept handshakes from any member load every page.
    All,
    /// Pages covering these node ids (itself, borders, relays, peers).
    Covering(&'a [u32]),
}

#[derive(Clone, Copy)]
pub struct Wanted<'a> {
    pub members: Members<'a>,
    pub relays: bool,
    pub names: bool,
}

impl Manifest {
    /// Pages still to be fetched: every always-loaded page plus `wanted`,
    /// minus those `cached` already holds by hash. Verification still happens
    /// in [`crate::adopt`].
    pub fn pages_to_fetch(
        &self,
        wanted: Wanted<'_>,
        cached: impl Fn(&[u8; 32]) -> bool,
    ) -> Vec<PageItem> {
        let covering: BTreeSet<u16> = match wanted.members {
            Members::All => BTreeSet::new(),
            Members::Covering(ids) => ids
                .iter()
                .filter_map(|&id| {
                    self.pages()
                        .iter()
                        .rfind(|item| item.kind == PageKind::Members && item.first_id <= id)
                        .map(|item| item.index)
                })
                .collect(),
        };
        let needed = |item: &PageItem| match item.kind {
            PageKind::Members => {
                matches!(wanted.members, Members::All) || covering.contains(&item.index)
            }
            PageKind::Relays => wanted.relays,
            PageKind::Names => wanted.names,
            _ => true,
        };
        self.pages()
            .iter()
            .filter(|item| needed(item) && !cached(&item.hash))
            .copied()
            .collect()
    }
}
