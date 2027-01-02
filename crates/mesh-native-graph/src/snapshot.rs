//! One immutable-by-content graph assembled from a manifest and its pages,
//! including the "not loaded is unknown" rules (§11.2).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::acl::{decode_rule, MAX_RULES};
use crate::cert::static_key_hash;
use crate::member_index::MemberIndex;
use crate::members::{decode_members, decode_regions};
use crate::pending::PendingView;
use crate::tables::{
    decode_ca_keys, decode_name, decode_relay, decode_revocation, decode_suspension,
    decode_transition, CaKeyRecord, TransitionRecord,
};
use crate::wire::{hash, Reader};
use crate::{
    active_member, AccessList, CertificateAuthority, GenerationRevocation, GraphError, Manifest,
    Member, MemberRecord, NameEntry, PageAuthority, PageItem, PageKind, PendingSet, Prefix, Region,
    Relay, Restrictions, RevocationKey, Transition, TransitionKind, VerifiedGraph,
};

const PAGE_DOMAIN: &[u8] = b"mesh-native/1 page\0";
const RC_PAGE_DOMAIN: &[u8] = b"mesh-native/1 rcpage\0";
const RS_DOMAIN: &[u8] = b"mesh-native/1 rsdigest\0";
const MAX_MEMBERS: usize = 4096;
const MAX_NODE_REVOCATIONS: usize = 4096;
const MAX_KEY_REVOCATIONS: usize = 1024;
const MAX_SUSPENSIONS: usize = 4096;
const MAX_ROTATIONS: usize = 1024;
const MAX_RENEWALS: usize = 4096;
const MAX_NODE_TRANSITIONS: usize = 4;
const MAX_REGIONS: usize = 32;
const MAX_RELAYS: usize = 256;
const MAX_NAMES: usize = 4096;

/// What the loaded pages say about a node.
pub enum Lookup<'a> {
    Present(&'a MemberRecord),
    /// Not listed. Handshakes must reject it.
    Absent,
    /// The covering page is not loaded: fetch it before deciding.
    Unknown(PageItem),
}

/// A verified graph. Only [`crate::adopt`] and [`crate::restore`] create one.
pub struct Snapshot {
    manifest: Manifest,
    requires_root: bool,
    cas: BTreeMap<u8, CertificateAuthority>,
    regions: Vec<Region>,
    local_subnets: Vec<Prefix>,
    access_list: AccessList,
    revocations: BTreeMap<RevocationKey, u64>,
    suspensions: BTreeMap<u32, u64>,
    generation_revocations: Vec<GenerationRevocation>,
    revoked_keys: Vec<[u8; 16]>,
    transitions: Vec<Transition>,
    members: BTreeMap<u32, MemberRecord>,
    index: MemberIndex,
    relays: Vec<Relay>,
    names: Vec<NameEntry>,
    /// Records held per loaded page index, to keep both lists in page order.
    relay_pages: BTreeMap<u16, usize>,
    name_pages: BTreeMap<u16, usize>,
    loaded: BTreeSet<(PageKind, u16)>,
    /// A listed page proved the signed graph inconsistent after adoption.
    poisoned: bool,
    /// Restrictions learned from peers and not yet in an adopted graph (§11.7).
    pending: PendingView,
}

impl fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Snapshot")
            .field("version", &self.manifest.header().version)
            .field("members_loaded", &self.members.len())
            .finish_non_exhaustive()
    }
}

/// Supplied page bytes keyed by page hash.
pub(crate) struct PageSet<'a>(BTreeMap<[u8; 32], &'a [u8]>);

impl<'a> PageSet<'a> {
    /// Rejects oversize input and pages the manifest does not list.
    pub(crate) fn new(manifest: &Manifest, pages: &[&'a [u8]]) -> Result<Self, GraphError> {
        if pages.len() > crate::MAX_PAGES {
            return Err(GraphError::SizeLimit);
        }
        let listed: BTreeSet<[u8; 32]> = manifest.pages().iter().map(|item| item.hash).collect();
        let mut set = BTreeMap::new();
        for bytes in pages {
            if bytes.len() > crate::MAX_PAGE_LEN {
                return Err(GraphError::SizeLimit);
            }
            let digest = page_hash(bytes);
            if !listed.contains(&digest) {
                return Err(GraphError::UnlistedPage);
            }
            set.insert(digest, *bytes);
        }
        Ok(Self(set))
    }

    pub(crate) fn get(&self, item: &PageItem) -> Option<&'a [u8]> {
        self.0.get(&item.hash).copied()
    }
}

/// The hash a manifest lists a page under (§11.2).
pub fn page_hash(bytes: &[u8]) -> [u8; 32] {
    hash(&[PAGE_DOMAIN, bytes])
}

/// Checks length, hash and header, and returns the record count and body.
fn open_page<'a>(item: &PageItem, bytes: &'a [u8]) -> Result<(u16, Reader<'a>), GraphError> {
    if bytes.len() != item.len as usize || page_hash(bytes) != item.hash {
        return Err(GraphError::PageHash);
    }
    let mut body = Reader::new(bytes);
    if body.u8()? != item.kind as u8 || body.u16()? != item.index {
        return Err(GraphError::PageContent);
    }
    let count = body.u16()?;
    // Only an access list page may be empty (a list with no rules).
    if count == 0 && item.kind != PageKind::AccessList {
        return Err(GraphError::PageContent);
    }
    Ok((count, body))
}

/// Inserts one page's records at its place in page order. The whole list must
/// stay strictly ascending, whatever order the pages arrive in.
fn insert_page<T>(
    list: &mut Vec<T>,
    sizes: &mut BTreeMap<u16, usize>,
    index: u16,
    added: Vec<T>,
    max: usize,
    below: impl Fn(&T, &T) -> bool,
) -> Result<(), GraphError> {
    let at: usize = sizes.range(..index).map(|(_, &size)| size).sum();
    let joined = list[..at]
        .last()
        .into_iter()
        .chain(&added)
        .chain(list.get(at));
    if !joined.clone().zip(joined.skip(1)).all(|(a, b)| below(a, b)) {
        return Err(GraphError::Order);
    }
    if list.len() + added.len() > max {
        return Err(GraphError::SizeLimit);
    }
    sizes.insert(index, added.len());
    let tail = list.split_off(at);
    list.extend(added);
    list.extend(tail);
    Ok(())
}

fn check_rc_hash(item: &PageItem, projection: &[u8]) -> Result<(), GraphError> {
    let computed = hash(&[
        RC_PAGE_DOMAIN,
        &[item.kind as u8],
        &item.index.to_le_bytes(),
        projection,
    ]);
    if item.rc_hash != Some(computed) {
        return Err(GraphError::PageContent);
    }
    Ok(())
}

/// Reads the CA page ahead of everything else so the manifest signature can be
/// verified before other pages are parsed.
pub(crate) fn read_ca_keys(
    manifest: &Manifest,
    pages: &PageSet<'_>,
) -> Result<Vec<CaKeyRecord>, GraphError> {
    let mut items = manifest
        .pages()
        .iter()
        .filter(|item| item.kind == PageKind::CaKeys);
    let (Some(item), None) = (items.next(), items.next()) else {
        return Err(GraphError::CaKey);
    };
    let bytes = pages.get(item).ok_or(GraphError::MissingPage)?;
    let (count, mut body) = open_page(item, bytes)?;
    let keys = decode_ca_keys(&mut body, count)?;
    body.finish()?;
    Ok(keys)
}

impl Snapshot {
    /// Builds a graph. Signatures and stateful rules are the caller's job.
    pub(crate) fn assemble(
        manifest: Manifest,
        requires_root: bool,
        ca_keys: Vec<CaKeyRecord>,
        pages: &PageSet<'_>,
    ) -> Result<Self, GraphError> {
        let mut graph = Self::empty(manifest, requires_root);
        for record in ca_keys {
            graph.cas.insert(
                record.key_id,
                CertificateAuthority {
                    key: record.key,
                    not_after: record.not_after,
                },
            );
        }
        let items = graph.manifest.pages().to_vec();
        let mut rules_expected = None;
        for item in items.iter().filter(|item| item.kind.always_loaded()) {
            let bytes = pages.get(item).ok_or(GraphError::MissingPage)?;
            if item.kind != PageKind::CaKeys {
                graph.load_required(item, bytes, &mut rules_expected)?;
            }
        }
        graph.finish_required(rules_expected)?;
        for item in items.iter().filter(|item| !item.kind.always_loaded()) {
            if let Some(bytes) = pages.get(item) {
                graph.load_optional(item, bytes)?;
            }
        }
        Ok(graph)
    }

    pub(crate) fn empty(manifest: Manifest, requires_root: bool) -> Self {
        Self {
            manifest,
            requires_root,
            cas: BTreeMap::new(),
            regions: Vec::new(),
            local_subnets: Vec::new(),
            access_list: AccessList::default(),
            revocations: BTreeMap::new(),
            suspensions: BTreeMap::new(),
            generation_revocations: Vec::new(),
            revoked_keys: Vec::new(),
            transitions: Vec::new(),
            members: BTreeMap::new(),
            index: MemberIndex::default(),
            relays: Vec::new(),
            names: Vec::new(),
            relay_pages: BTreeMap::new(),
            name_pages: BTreeMap::new(),
            loaded: BTreeSet::new(),
            poisoned: false,
            pending: PendingView::default(),
        }
    }

    pub(crate) fn load_required(
        &mut self,
        item: &PageItem,
        bytes: &[u8],
        rules_expected: &mut Option<u16>,
    ) -> Result<(), GraphError> {
        let (count, mut body) = open_page(item, bytes)?;
        match item.kind {
            PageKind::Directory => self.load_regions(item, &mut body, count)?,
            PageKind::AccessList => self.load_rules(&mut body, count, rules_expected)?,
            PageKind::Revocations => self.load_revocations(&mut body, count)?,
            PageKind::Suspensions => self.load_suspensions(&mut body, count)?,
            PageKind::Rotations => self.load_transitions(item, &mut body, count, true)?,
            PageKind::Renewals => self.load_transitions(item, &mut body, count, false)?,
            _ => return Err(GraphError::PageContent),
        }
        body.finish()?;
        self.loaded.insert((item.kind, item.index));
        Ok(())
    }

    fn load_regions(
        &mut self,
        item: &PageItem,
        body: &mut Reader<'_>,
        count: u16,
    ) -> Result<(), GraphError> {
        let page = decode_regions(body, count)?;
        check_rc_hash(item, &page.projection)?;
        for region in page.records {
            // Codes ascend across pages, so only network ids need a full scan.
            if self
                .regions
                .last()
                .is_some_and(|last| last.code >= region.code)
                || self
                    .regions
                    .iter()
                    .any(|other| other.network_id == region.network_id)
            {
                return Err(GraphError::Order);
            }
            if self.regions.len() == MAX_REGIONS {
                return Err(GraphError::SizeLimit);
            }
            self.regions.push(region);
        }
        Ok(())
    }

    fn load_rules(
        &mut self,
        body: &mut Reader<'_>,
        count: u16,
        expected: &mut Option<u16>,
    ) -> Result<(), GraphError> {
        if expected.is_none() {
            let default_action = body.u8()?;
            let rule_count = body.u16()?;
            if default_action > 1 || rule_count > MAX_RULES {
                return Err(GraphError::Record);
            }
            self.access_list.default_allow = default_action == 1;
            *expected = Some(rule_count);
        }
        for _ in 0..count {
            if self.access_list.rules.len() == usize::from(MAX_RULES) {
                return Err(GraphError::SizeLimit);
            }
            self.access_list.rules.push(decode_rule(body)?);
        }
        Ok(())
    }

    fn load_revocations(&mut self, body: &mut Reader<'_>, count: u16) -> Result<(), GraphError> {
        for _ in 0..count {
            let (key, since) = decode_revocation(body)?;
            if since > self.manifest.header().version {
                return Err(GraphError::Record);
            }
            if self
                .revocations
                .last_key_value()
                .is_some_and(|(last, _)| *last >= key)
            {
                return Err(GraphError::Order);
            }
            match key {
                RevocationKey::Node {
                    node_id,
                    min_generation,
                } => {
                    if self.generation_revocations.len() == MAX_NODE_REVOCATIONS {
                        return Err(GraphError::SizeLimit);
                    }
                    self.generation_revocations.push(GenerationRevocation {
                        node_id,
                        min_generation,
                    });
                }
                RevocationKey::StaticKey(digest) => {
                    if self.revoked_keys.len() == MAX_KEY_REVOCATIONS {
                        return Err(GraphError::SizeLimit);
                    }
                    self.revoked_keys.push(digest);
                }
            }
            self.revocations.insert(key, since);
        }
        Ok(())
    }

    fn load_suspensions(&mut self, body: &mut Reader<'_>, count: u16) -> Result<(), GraphError> {
        for _ in 0..count {
            let (node_id, since) = decode_suspension(body)?;
            if node_id == 0 || since > self.manifest.header().version {
                return Err(GraphError::Record);
            }
            if self
                .suspensions
                .last_key_value()
                .is_some_and(|(&last, _)| last >= node_id)
            {
                return Err(GraphError::Order);
            }
            if self.suspensions.len() == MAX_SUSPENSIONS {
                return Err(GraphError::SizeLimit);
            }
            self.suspensions.insert(node_id, since);
        }
        Ok(())
    }

    fn load_transitions(
        &mut self,
        item: &PageItem,
        body: &mut Reader<'_>,
        count: u16,
        rotation: bool,
    ) -> Result<(), GraphError> {
        let end = self.next_first_id(item);
        let mut last: Option<(u32, [u8; 32])> = None;
        for position in 0..count {
            let record = decode_transition(body, rotation)?;
            let id = (record.node_id, record.prev_cert_hash);
            if position == 0 && record.node_id != item.first_id {
                return Err(GraphError::PageContent);
            }
            // One node's entries of a kind share one page.
            if u64::from(record.node_id) >= end || last.is_some_and(|previous| previous >= id) {
                return Err(GraphError::Order);
            }
            last = Some(id);
            self.push_transition(record)?;
        }
        Ok(())
    }

    fn push_transition(&mut self, record: TransitionRecord) -> Result<(), GraphError> {
        let rotation = record.rotation.is_some();
        let same_kind = self
            .transitions
            .iter()
            .filter(|entry| matches!(entry.kind, TransitionKind::Rotation { .. }) == rotation)
            .count();
        let limit = if rotation {
            MAX_ROTATIONS
        } else {
            MAX_RENEWALS
        };
        if same_kind >= limit {
            return Err(GraphError::SizeLimit);
        }
        let kind = match record.rotation {
            Some((prev_static_pub, prev_sign_pub)) => {
                self.index
                    .reserve_previous(record.node_id, prev_static_pub, prev_sign_pub)?;
                TransitionKind::Rotation {
                    prev_static_pub,
                    prev_sign_pub,
                    authority: if self.requires_root {
                        PageAuthority::RootSigned
                    } else {
                        PageAuthority::CaSigned
                    },
                }
            }
            None => TransitionKind::Renewal,
        };
        self.transitions.push(Transition {
            node_id: record.node_id,
            prev_cert_hash: record.prev_cert_hash,
            kind,
        });
        Ok(())
    }

    /// Cross-page rules that need every always-loaded page.
    fn finish_required(&mut self, rules_expected: Option<u16>) -> Result<(), GraphError> {
        if rules_expected.is_some_and(|count| usize::from(count) != self.access_list.rules.len()) {
            return Err(GraphError::Consistency);
        }
        let network_id = self.manifest.header().network_id;
        self.local_subnets = self
            .regions
            .iter()
            .find(|region| region.network_id == network_id)
            .map(|region| region.subnets.clone())
            .ok_or(GraphError::Consistency)?;
        self.transitions.sort_by_key(|entry| entry.node_id);
        for run in self.transitions.chunk_by(|a, b| a.node_id == b.node_id) {
            if run.len() > MAX_NODE_TRANSITIONS {
                return Err(GraphError::SizeLimit);
            }
        }
        // A node below every member page is listed nowhere. Revocations may
        // outlive their member, suspensions and transitions may not.
        let first_listed = self.member_items().next().map(|item| item.first_id);
        let lowest_entry = [
            self.suspensions.keys().next().copied(),
            self.transitions.first().map(|entry| entry.node_id),
        ]
        .into_iter()
        .flatten()
        .min();
        if lowest_entry.is_some_and(|node_id| first_listed.is_none_or(|first| node_id < first)) {
            return Err(GraphError::Consistency);
        }
        Ok(())
    }

    fn load_optional(&mut self, item: &PageItem, bytes: &[u8]) -> Result<(), GraphError> {
        let (count, mut body) = open_page(item, bytes)?;
        match item.kind {
            PageKind::Members => self.load_members(item, &mut body, count)?,
            PageKind::Relays => self.load_relays(item, &mut body, count)?,
            PageKind::Names => self.load_names(item, &mut body, count)?,
            _ => return Err(GraphError::PageContent),
        }
        self.loaded.insert((item.kind, item.index));
        Ok(())
    }

    fn load_members(
        &mut self,
        item: &PageItem,
        body: &mut Reader<'_>,
        count: u16,
    ) -> Result<(), GraphError> {
        let page = decode_members(body, count)?;
        body.finish()?;
        check_rc_hash(item, &page.projection)?;
        let end = self.next_first_id(item);
        if page.records.first().map(|record| record.node_id) != Some(item.first_id)
            || page
                .records
                .last()
                .is_some_and(|record| u64::from(record.node_id) >= end)
        {
            return Err(GraphError::PageContent);
        }
        if self.members.len() + page.records.len() > MAX_MEMBERS {
            return Err(GraphError::SizeLimit);
        }
        self.check_against_tables(&page.records, u64::from(item.first_id), end)?;
        // A failure discards or poisons the whole graph, so no rollback is needed.
        self.index.add(&page.records, &self.local_subnets)?;
        for record in page.records {
            self.members.insert(record.node_id, record);
        }
        Ok(())
    }

    /// Suspension and transition entries inside a page's id range must agree
    /// with its records.
    fn check_against_tables(
        &self,
        records: &[MemberRecord],
        first: u64,
        end: u64,
    ) -> Result<(), GraphError> {
        let find = |node_id: u32| {
            records
                .binary_search_by_key(&node_id, |record| record.node_id)
                .ok()
                .map(|position| &records[position])
        };
        let in_range = |node_id: u32| (first..end).contains(&u64::from(node_id));
        if records
            .iter()
            .any(|record| record.suspended != self.suspensions.contains_key(&record.node_id))
            || self
                .suspensions
                .keys()
                .any(|&node_id| in_range(node_id) && find(node_id).is_none())
        {
            return Err(GraphError::Consistency);
        }
        for entry in self.transitions.iter().filter(|e| in_range(e.node_id)) {
            let member = find(entry.node_id)
                .and_then(|record| record.native.as_ref())
                .ok_or(GraphError::Consistency)?;
            if let TransitionKind::Rotation {
                prev_static_pub,
                prev_sign_pub,
                ..
            } = &entry.kind
            {
                if *prev_static_pub == member.static_pub && *prev_sign_pub == member.sign_pub {
                    return Err(GraphError::Consistency);
                }
            }
        }
        Ok(())
    }

    fn load_relays(
        &mut self,
        item: &PageItem,
        body: &mut Reader<'_>,
        count: u16,
    ) -> Result<(), GraphError> {
        let mut added = Vec::new();
        for _ in 0..count {
            added.push(decode_relay(body)?);
        }
        body.finish()?;
        insert_page(
            &mut self.relays,
            &mut self.relay_pages,
            item.index,
            added,
            MAX_RELAYS,
            |a, b| a.node_id < b.node_id,
        )
    }

    fn load_names(
        &mut self,
        item: &PageItem,
        body: &mut Reader<'_>,
        count: u16,
    ) -> Result<(), GraphError> {
        let mut added = Vec::new();
        for _ in 0..count {
            added.push(decode_name(body)?);
        }
        body.finish()?;
        insert_page(
            &mut self.names,
            &mut self.name_pages,
            item.index,
            added,
            MAX_NAMES,
            |a, b| (a.owner_node, a.address, &a.label) < (b.owner_node, b.address, &b.label),
        )
    }

    /// Adds an on-demand page (members, relays or names) of the adopted
    /// manifest. Unlisted or damaged bytes are refused and change nothing. Bytes
    /// matching the signed hash but breaking a graph rule reject the whole graph:
    /// every later member lookup fails closed until a new graph is adopted.
    pub fn load_page(&mut self, bytes: &[u8]) -> Result<(), GraphError> {
        if self.poisoned {
            return Err(GraphError::Consistency);
        }
        if bytes.len() > crate::MAX_PAGE_LEN {
            return Err(GraphError::SizeLimit);
        }
        let digest = page_hash(bytes);
        let item = *self
            .manifest
            .pages()
            .iter()
            .find(|item| item.hash == digest && !item.kind.always_loaded())
            .ok_or(GraphError::UnlistedPage)?;
        if self.loaded.contains(&(item.kind, item.index)) {
            return Ok(());
        }
        let result = self.load_optional(&item, bytes);
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    fn member_items(&self) -> impl Iterator<Item = &PageItem> {
        self.manifest
            .pages()
            .iter()
            .filter(|item| item.kind == PageKind::Members)
    }

    /// The exclusive upper bound of the ids a page may hold.
    fn next_first_id(&self, item: &PageItem) -> u64 {
        self.manifest
            .pages()
            .iter()
            .find(|other| other.kind == item.kind && other.index > item.index)
            .map_or(u64::MAX, |other| u64::from(other.first_id))
    }

    pub fn lookup(&self, node_id: u32) -> Lookup<'_> {
        if self.poisoned {
            return Lookup::Absent;
        }
        if let Some(record) = self.members.get(&node_id) {
            return Lookup::Present(record);
        }
        match self
            .member_items()
            .take_while(|item| item.first_id <= node_id)
            .last()
        {
            Some(item) if !self.loaded.contains(&(item.kind, item.index)) => Lookup::Unknown(*item),
            _ => Lookup::Absent,
        }
    }

    /// Finds the sender of an inbound handshake among loaded members, by its
    /// current static key or a rotation's previous one. Never triggers a fetch.
    pub fn node_by_static_key(&self, static_pub: &[u8; 32]) -> Option<u32> {
        if self.poisoned {
            return None;
        }
        self.index
            .node_by_static(static_pub)
            .filter(|node_id| self.members.contains_key(node_id))
    }

    /// Every member on a loaded page as the graph lists it, restricted ones
    /// and those of a poisoned graph included: for decisions that only
    /// restrict, such as refusing a downgrade (§13.3).
    pub fn listed_members(&self) -> impl Iterator<Item = &MemberRecord> {
        self.members.values()
    }

    /// Native members on loaded pages that the adopted graph enables and that
    /// neither a suspension, a whole-node revocation nor a static key
    /// revocation excludes. Empty once the graph is poisoned.
    pub fn active_members(&self) -> impl Iterator<Item = &MemberRecord> {
        let listed = (!self.poisoned).then_some(&self.members);
        listed
            .into_iter()
            .flat_map(BTreeMap::values)
            .filter(move |record| {
                record.native.as_ref().is_some_and(|native| {
                    let key_hash = static_key_hash(&native.static_pub);
                    // Only a whole-node revocation covers generation `u32::MAX`.
                    active_member(self, record.node_id, u32::MAX, &key_hash).is_ok()
                })
            })
    }

    /// Compatibility-only members on loaded pages that are not suspended, whose
    /// addresses a transit node carries (§§4.5, 13.5). Empty once the graph is
    /// poisoned.
    pub fn compatibility_members(&self) -> impl Iterator<Item = &MemberRecord> {
        let listed = (!self.poisoned).then_some(&self.members);
        listed
            .into_iter()
            .flat_map(BTreeMap::values)
            .filter(move |record| {
                let (_, pending) = self.restrictions(record.node_id);
                record.native.is_none() && !record.suspended && !pending.suspended
            })
    }

    /// `rs_digest` over the items written no later than `rc_version`.
    pub fn baseline_digest(&self, rc_version: u64) -> [u8; 32] {
        let network_id = &self.manifest.header().network_id;
        baseline_digest_of(network_id, rc_version, &self.revocations, &self.suspensions)
    }

    /// Replaces the pending restrictions of §11.7. They count like adopted ones
    /// in every authorization and in [`Self::active_members`].
    pub fn set_pending(&mut self, pending: &PendingSet) {
        self.pending = pending.view();
    }

    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Seconds since `valid_until`, for the "graph expired" indication (§11.4).
    pub fn expired_for(&self, now: u64) -> Option<u64> {
        now.checked_sub(self.manifest.header().valid_until)
            .filter(|&seconds| seconds > 0)
    }

    pub fn regions(&self) -> &[Region] {
        &self.regions
    }

    pub fn access_list(&self) -> &AccessList {
        &self.access_list
    }

    /// Relay hints from the loaded pages.
    pub fn relays(&self) -> &[Relay] {
        &self.relays
    }

    /// Names from the loaded pages.
    pub fn names(&self) -> &[NameEntry] {
        &self.names
    }

    pub fn revocations(&self) -> &BTreeMap<RevocationKey, u64> {
        &self.revocations
    }

    pub fn suspensions(&self) -> &BTreeMap<u32, u64> {
        &self.suspensions
    }

    /// Listed CA public keys and their expiry, for the next adoption.
    pub(crate) fn ca_keys(&self) -> BTreeMap<[u8; 32], u64> {
        self.cas
            .values()
            .map(|ca| (*ca.key.as_bytes(), ca.not_after))
            .collect()
    }
}

/// `rs_digest` over the items written no later than `rc_version` (§11.2).
pub(crate) fn baseline_digest_of(
    network_id: &[u8; 16],
    rc_version: u64,
    revocations: &BTreeMap<RevocationKey, u64>,
    suspensions: &BTreeMap<u32, u64>,
) -> [u8; 32] {
    let mut body = Vec::new();
    let baseline = revocations
        .iter()
        .filter(|&(_, &since)| since <= rc_version);
    body.extend_from_slice(&(baseline.clone().count() as u32).to_le_bytes());
    for (key, &since) in baseline {
        key.encode(since, &mut body);
    }
    let baseline = suspensions
        .iter()
        .filter(|&(_, &since)| since <= rc_version);
    body.extend_from_slice(&(baseline.clone().count() as u32).to_le_bytes());
    for (node_id, since) in baseline {
        body.extend_from_slice(&node_id.to_le_bytes());
        body.extend_from_slice(&since.to_le_bytes());
    }
    hash(&[RS_DOMAIN, network_id, &body])
}

impl VerifiedGraph for Snapshot {
    fn network_id(&self) -> &[u8; 16] {
        &self.manifest.header().network_id
    }

    fn requires_root(&self) -> bool {
        self.requires_root
    }

    fn ca(&self, id: u8) -> Option<&CertificateAuthority> {
        self.cas.get(&id)
    }

    fn member(&self, node_id: u32) -> Option<&Member> {
        match self.lookup(node_id) {
            Lookup::Present(record) => record.native.as_ref(),
            Lookup::Absent | Lookup::Unknown(_) => None,
        }
    }

    fn restrictions(&self, node_id: u32) -> (Restrictions<'_>, Restrictions<'_>) {
        let start = self
            .generation_revocations
            .partition_point(|entry| entry.node_id < node_id);
        let end = self
            .generation_revocations
            .partition_point(|entry| entry.node_id <= node_id);
        let adopted = Restrictions {
            suspended: self.suspensions.contains_key(&node_id),
            generation_revocations: &self.generation_revocations[start..end],
            revoked_static_keys: &self.revoked_keys,
        };
        (adopted, self.pending.restrictions(node_id))
    }

    fn transitions(&self, node_id: u32) -> &[Transition] {
        let start = self
            .transitions
            .partition_point(|entry| entry.node_id < node_id);
        let end = self
            .transitions
            .partition_point(|entry| entry.node_id <= node_id);
        &self.transitions[start..end]
    }
}
