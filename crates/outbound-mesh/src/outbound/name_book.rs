//! The intranet names of the networks that run in this engine, for the
//! engine's split DNS (spec §15.9.2 item 8, first entrance; requirement
//! R28) and for the names a mesh outbound connects to.
//!
//! Each running network publishes the name list its driver built
//! ([`crate::driver::Snapshot::names`]). A query is answered from the lists
//! of every network at once ([`crate::dns::answer_from`]): managed
//! networks first (as their routes come first, spec §15.4), then in the
//! order the networks were added to the engine. That order belongs to the
//! network, so that a new instance of it (changed settings, a leave and a
//! join) keeps its place. No query is ever sent to the network (spec
//! §15.9.2 item 8).

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};

use super::registry::Publication;

use crate::dns::message::Transport;
use crate::dns::{self, Names, Outcome, QueryScope};

#[cfg(feature = "mesh-native")]
mod outside;
#[cfg(feature = "mesh-native")]
pub use outside::OutsideNames;

/// Where a network's list goes in the book: managed networks first, then
/// by the order the network was added to the engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Place {
    /// `false` for a managed network, which comes first.
    not_managed: bool,
    order: u64,
}

impl Place {
    pub fn new(managed: bool, order: u64) -> Self {
        Self {
            not_managed: !managed,
            order,
        }
    }
}

/// One network's names in the book.
struct Entry {
    instance: u64,
    active: bool,
    scope: Option<Arc<QueryScope>>,
    names: Option<Arc<Names>>,
}

/// The name lists of the running networks, in their places. Shared by
/// clones.
#[derive(Clone, Default)]
pub struct NameBook {
    inner: Arc<Book>,
    publication: Option<Arc<Publication>>,
}

#[derive(Default)]
struct Book {
    entries: Mutex<BTreeMap<Place, Entry>>,
    /// The lists of [`Self::entries`] in order, rebuilt on every change,
    /// so that a query takes no lock that a change holds for long.
    table: RwLock<Arc<Table>>,
}

#[derive(Default)]
struct Table {
    names: Vec<Arc<Names>>,
    pending: Vec<Arc<QueryScope>>,
    domains: Arc<[String]>,
}

impl Book {
    fn rebuild(&self, entries: &BTreeMap<Place, Entry>, scopes_changed: bool) {
        let mut table = Table::default();
        let mut domains = Vec::new();
        let mut seen = HashSet::new();
        for entry in entries.values().filter(|entry| entry.active) {
            let Some(scope) = &entry.scope else {
                continue;
            };
            if let Some(names) = &entry.names {
                table.names.push(names.clone());
            } else {
                table.pending.push(scope.clone());
            }
            if scopes_changed {
                for domain in scope.domains() {
                    if seen.insert(domain.clone()) {
                        domains.push(domain);
                    }
                }
            }
        }
        table.domains = if scopes_changed {
            domains.into()
        } else {
            self.table().domains.clone()
        };
        *self
            .table
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Arc::new(table);
    }

    fn table(&self) -> Arc<Table> {
        self.table
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

impl NameBook {
    pub(super) fn for_registry(publication: Arc<Publication>) -> Self {
        Self {
            publication: Some(publication),
            ..Self::default()
        }
    }

    /// Publishes or clears an independent name list. A registry-owned book
    /// uses its registry's generation-tracked publishers instead.
    pub fn set(&self, place: Place, instance: u64, names: Option<Arc<Names>>) {
        if self.publication.is_some() {
            return;
        }
        let mut entries = self
            .inner
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let changed = match names.filter(|names| names.enabled()) {
            Some(names) => {
                let same = entries.get(&place).is_some_and(|entry| {
                    entry.instance == instance
                        && entry
                            .names
                            .as_ref()
                            .is_some_and(|old| Arc::ptr_eq(old, &names))
                });
                if !same {
                    entries.insert(
                        place,
                        Entry {
                            instance,
                            active: true,
                            scope: Some(Arc::new(names.query_scope().clone())),
                            names: Some(names),
                        },
                    );
                }
                !same
            }
            None => {
                entries
                    .get(&place)
                    .is_some_and(|entry| entry.instance == instance)
                    && entries.remove(&place).is_some()
            }
        };
        if changed {
            self.inner.rebuild(&entries, true);
        }
    }

    /// Registers the new owner and configured scope before the old driver
    /// retires. Only the registry can assign an owner.
    pub(super) fn register(
        &self,
        place: Place,
        instance: u64,
        active: bool,
        scope: Option<QueryScope>,
    ) {
        let mut entries = self
            .inner
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        entries.retain(|old, _| old.order != place.order);
        entries.insert(
            place,
            Entry {
                instance,
                active,
                scope: scope.map(Arc::new),
                names: None,
            },
        );
        self.inner.rebuild(&entries, true);
    }

    /// A driver can publish or clear only its own generation's records.
    /// A snapshot from before a DNS override cannot restore its old scope.
    pub(super) fn publish(
        &self,
        place: Place,
        instance: u64,
        active: bool,
        names: Option<Arc<Names>>,
    ) {
        let mut entries = self
            .inner
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(entry) = entries
            .get_mut(&place)
            .filter(|entry| entry.instance == instance)
        else {
            return;
        };
        let names = names.filter(|names| {
            active && names.enabled() && entry.scope.as_deref() == Some(names.query_scope())
        });
        let same_names = match (&entry.names, &names) {
            (Some(old), Some(new)) => Arc::ptr_eq(old, new),
            (None, None) => true,
            _ => false,
        };
        let scopes_changed = entry.active != active;
        if scopes_changed || !same_names {
            entry.active = active;
            entry.names = names;
            self.inner.rebuild(&entries, scopes_changed);
        }
    }

    pub(super) fn set_scope(&self, place: Place, instance: u64, scope: Option<QueryScope>) {
        let mut entries = self
            .inner
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(entry) = entries
            .get_mut(&place)
            .filter(|entry| entry.instance == instance)
        else {
            return;
        };
        if entry.scope.as_deref() != scope.as_ref() {
            entry.scope = scope.map(Arc::new);
            entry.names = None;
            self.inner.rebuild(&entries, true);
        }
    }

    pub(super) fn remove(&self, place: Place, instance: u64) {
        let mut entries = self
            .inner
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let previous = entries.len();
        entries.retain(|old, entry| old.order != place.order || entry.instance != instance);
        if entries.len() != previous {
            self.inner.rebuild(&entries, true);
        }
    }

    /// Answers `message` when it asks for an intranet name of a network in
    /// the book (see [`dns::answer_from`]); `None` leaves it to the other
    /// resolvers.
    pub fn answer(&self, message: &[u8], transport: Transport) -> Option<Vec<u8>> {
        let table = self.published_table();
        let lists: Vec<&Names> = table.names.iter().map(Arc::as_ref).collect();
        let pending: Vec<&QueryScope> = table.pending.iter().map(Arc::as_ref).collect();
        match dns::answer_from_scopes(&lists, &pending, message, transport) {
            Outcome::Answer(answer) => Some(answer),
            Outcome::NotOurs => None,
        }
    }

    /// The addresses of `host` when it is an intranet name of a network in
    /// the book, found or not (see [`dns::lookup`]); `None` for any other
    /// name.
    pub fn lookup(&self, host: &str) -> Option<Vec<IpAddr>> {
        let table = self.published_table();
        let lists: Vec<&Names> = table.names.iter().map(Arc::as_ref).collect();
        let pending: Vec<&QueryScope> = table.pending.iter().map(Arc::as_ref).collect();
        dns::lookup_with_scopes(&lists, &pending, host)
    }

    /// `tunnel.dns.matchDomains`: the suffixes and reverse zones of every
    /// listed network, in order and without repeats. Empty when no
    /// network has its names enabled. Every domain listed is answered by
    /// [`Self::answer`].
    pub fn match_domains(&self) -> Vec<String> {
        self.published_table().domains.to_vec()
    }

    /// Used by a caller holding the publication guard for a compound read.
    pub(super) fn match_domains_locked(&self) -> Vec<String> {
        self.inner.table().domains.to_vec()
    }

    fn published_table(&self) -> Arc<Table> {
        let _read = self.publication.as_ref().map(|gate| gate.read());
        self.inner.table()
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;
    use crate::dns::{DnsSettings, MemberNames, NetworkView};
    use crate::IpNet;

    /// A query for `name`, type A, recursion desired.
    fn query(name: &str) -> Vec<u8> {
        let mut message = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            message.push(label.len() as u8);
            message.extend_from_slice(label.as_bytes());
        }
        message.extend_from_slice(&[0, 0, 1, 0, 1]);
        message
    }

    fn rcode(answer: &[u8]) -> u8 {
        answer[3] & 0x0f
    }

    /// The A records of an answer, in order.
    fn addresses(answer: &[u8]) -> Vec<IpAddr> {
        let count = usize::from(u16::from_be_bytes([answer[6], answer[7]]));
        // Past the header and the question.
        let mut at = 12;
        while answer[at] != 0 {
            at += 1 + usize::from(answer[at]);
        }
        at += 5;
        let mut found = Vec::new();
        for _ in 0..count {
            // Compressed owner, type, class, TTL, length, data.
            let len = usize::from(u16::from_be_bytes([answer[at + 10], answer[at + 11]]));
            let data = &answer[at + 12..at + 12 + len];
            found.push(IpAddr::from(<[u8; 4]>::try_from(data).unwrap()));
            at += 12 + len;
        }
        found
    }

    fn names(
        suffix: &str,
        enabled: bool,
        subnet: &str,
        member: Option<(&str, &str)>,
    ) -> Arc<Names> {
        let settings = DnsSettings {
            enabled,
            suffix: suffix.to_owned(),
            ..DnsSettings::default()
        };
        let subnets = [IpNet::parse(subnet).unwrap()];
        let members: Vec<MemberNames> = member
            .into_iter()
            .map(|(hostname, address)| MemberNames {
                hostname: Some(hostname.to_owned()),
                addresses: vec![address.parse::<IpAddr>().unwrap()],
                subnets: Vec::new(),
            })
            .collect();
        Arc::new(Names::build(
            &settings,
            &NetworkView {
                virtual_subnets: &subnets,
                host_groups: &[],
                local_addresses: &[],
                own_hostname: None,
                members: &members,
            },
        ))
    }

    fn add(book: &NameBook, place: Place, instance: u64, names: Arc<Names>) {
        book.register(
            place,
            instance,
            true,
            names.enabled().then(|| names.query_scope().clone()),
        );
        book.publish(place, instance, true, Some(names));
    }

    #[test]
    fn a_name_is_answered_by_every_network_that_has_it() {
        let book = NameBook::default();
        assert_eq!(
            book.answer(&query("printer.office.internal"), Transport::Udp),
            None
        );
        assert!(book.match_domains().is_empty());
        // Three networks share the suffix: a legacy one added first, a
        // managed one added later, and one without the name.
        book.set(
            Place::new(false, 0),
            10,
            Some(names(
                "office.internal",
                true,
                "10.157.0.0/24",
                Some(("printer", "10.157.0.9")),
            )),
        );
        book.set(
            Place::new(false, 1),
            11,
            Some(names("office.internal", true, "10.160.0.0/24", None)),
        );
        book.set(
            Place::new(true, 2),
            12,
            Some(names(
                "office.internal",
                true,
                "10.158.0.0/24",
                Some(("printer", "10.158.0.9")),
            )),
        );
        // Every address, the managed network's first.
        let answer = book
            .answer(&query("printer.office.internal"), Transport::Udp)
            .expect("answered");
        assert_eq!(rcode(&answer), 0);
        assert_eq!(
            addresses(&answer),
            [
                "10.158.0.9".parse::<IpAddr>().unwrap(),
                "10.157.0.9".parse().unwrap()
            ]
        );
        assert_eq!(
            book.lookup("printer.office.internal"),
            Some(vec![
                "10.158.0.9".parse().unwrap(),
                "10.157.0.9".parse().unwrap()
            ])
        );
        // A name nobody has: NXDOMAIN, nothing goes on to other resolvers.
        let missing = book
            .answer(&query("scanner.office.internal"), Transport::Udp)
            .expect("answered");
        assert_eq!(rcode(&missing), 3);
        assert_eq!(book.lookup("scanner.office.internal"), Some(Vec::new()));
        // Other names are left alone.
        assert_eq!(book.answer(&query("www.example.com"), Transport::Udp), None);
        assert_eq!(book.lookup("www.example.com"), None);
        // The domains, without repeats, every network's reverse zone.
        let domains = book.match_domains();
        assert_eq!(domains[0], "office.internal");
        assert_eq!(
            domains
                .iter()
                .filter(|domain| *domain == "office.internal")
                .count(),
            1
        );
        for zone in [
            "157.10.in-addr.arpa",
            "158.10.in-addr.arpa",
            "160.10.in-addr.arpa",
        ] {
            assert!(
                domains.iter().any(|domain| domain.ends_with(zone)),
                "{zone}"
            );
        }
    }

    #[test]
    fn replacement_reserves_dns_scope_and_ignores_late_publications() {
        let book = NameBook::for_registry(Arc::new(Publication::default()));
        let printer = |address: &str| {
            names(
                "office.internal",
                true,
                "10.157.0.0/24",
                Some(("printer", address)),
            )
        };
        let place = Place::new(false, 0);
        let old_names = printer("10.157.0.9");
        add(&book, place, 1, old_names.clone());
        add(&book, Place::new(false, 1), 2, printer("10.157.0.10"));
        let prior_domains = book.match_domains();
        let successor = printer("10.157.0.11");
        let scope = successor.query_scope().clone();
        let successor_place = Place::new(true, 0);
        book.register(successor_place, 3, true, Some(scope));
        book.publish(place, 1, true, Some(old_names.clone()));
        book.publish(place, 1, false, None);
        book.remove(place, 1);
        assert_eq!(book.match_domains(), prior_domains);
        let resolution = |request: &[u8]| {
            book.answer(request, Transport::Udp)
                .map(|answer| rcode(&answer))
        };
        assert_eq!(resolution(&query("missing.office.internal")), Some(2));
        assert_eq!(resolution(&query("9.0.157.10.in-addr.arpa")), Some(2));
        let mut malformed = query("missing.office.internal");
        malformed.pop();
        assert_eq!(resolution(&malformed), Some(1));
        let mut not_implemented = query("missing.office.internal");
        not_implemented[2] |= 8;
        assert_eq!(resolution(&not_implemented), Some(4));
        assert_eq!(resolution(&query("example.com")), None);
        assert_eq!(resolution(&query("unfamiliar")), None);
        assert_eq!(resolution(&query("example.not-office.internal")), None);
        assert_eq!(book.lookup("missing.office.internal"), Some(Vec::new()));
        let resolved = book
            .answer(&query("printer.office.internal"), Transport::Udp)
            .unwrap();
        assert_eq!(
            addresses(&resolved),
            ["10.157.0.10".parse::<IpAddr>().unwrap()]
        );
        book.publish(successor_place, 3, true, Some(successor.clone()));
        assert_eq!(
            book.lookup("printer.office.internal"),
            Some(vec![
                "10.157.0.11".parse().unwrap(),
                "10.157.0.10".parse().unwrap()
            ])
        );
        assert_eq!(resolution(&query("missing.office.internal")), Some(3));
        book.remove(successor_place, 3);
        book.publish(successor_place, 3, true, Some(successor));
        book.publish(place, 1, true, Some(old_names.clone()));
        book.set(place, 1, Some(old_names));
        assert_eq!(
            book.lookup("printer.office.internal"),
            Some(vec!["10.157.0.10".parse().unwrap()])
        );
    }

    #[test]
    fn names_that_are_off_or_taken_out_answer_nothing() {
        let book = NameBook::for_registry(Arc::new(Publication::default()));
        let place = Place::new(false, 0);
        let names = names(
            "office.internal",
            true,
            "10.157.0.0/24",
            Some(("printer", "10.157.0.9")),
        );
        add(&book, place, 0, names.clone());
        book.set_scope(place, 0, None);
        book.publish(place, 0, true, Some(names.clone()));
        assert_eq!(
            book.answer(&query("printer.office.internal"), Transport::Udp),
            None
        );
        assert!(book.match_domains().is_empty());
        book.set_scope(place, 0, Some(names.query_scope().clone()));
        assert!(book
            .answer(&query("printer.office.internal"), Transport::Udp)
            .is_some());
        book.remove(place, 0);
        book.publish(place, 0, true, Some(names));
        assert_eq!(
            book.answer(&query("printer.office.internal"), Transport::Udp),
            None
        );
        assert!(book.match_domains().is_empty());
    }
}
