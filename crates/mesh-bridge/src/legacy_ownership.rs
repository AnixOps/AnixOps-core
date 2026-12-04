//! Durable host-local ownership of translated migration connections.
//!
//! Each nonzero owner names one direction and address family of an exact
//! pair and one original-source × translated-destination envelope. Different
//! records never lend prefixes to each other. Terminal destinations are
//! recorded separately for host recovery and confer no conntrack ownership.
//!
//! Callers hold the host lock and serialize journal access. Before changing
//! host rules, commit the ownership union needed to recover the old and new
//! rules. Retain each old record until its rules and tracked connections have
//! been retired. A failed write must stop any associated rule change. This
//! module only stores that information.

use std::io::{self, Read as _};
use std::num::NonZeroU64;

use outbound_mesh::scope::is_intranet_network;
use outbound_mesh::status::valid_tag;
use outbound_mesh::IpNet;
use serde::{Deserialize, Serialize};

use crate::hostdir::{Access, HostDir};

/// Independent of the external bridge's active mark.
pub const JOURNAL_NAME: &str = "legacy-forwarding-owners";
const VERSION: u32 = 1;
// Room for both sets during a replacement of up to 32 pairs, each with two
// directions and two families. Keep these limits fixed for the v1 format.
const MAX_OWNERS: usize = 256;
const MAX_PREFIXES_PER_SET: usize = 256;
const MAX_BYTES: usize = 4 << 20;

/// Direction of the original tracked flow, independent of the reply.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    ToManaged,
    ToLegacy,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    Ipv4,
    Ipv6,
}

/// The Control pair identity and the scope of a host-local owner. Tags can
/// be reused by replacement networks, so the stable IDs are also retained.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub bridge_id: NonZeroU64,
    pub managed_id: NonZeroU64,
    pub legacy_id: NonZeroU64,
    pub managed_tag: String,
    pub legacy_tag: String,
    pub direction: Direction,
    pub family: Family,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnerRecord {
    /// Locally assigned token in the reserved part of the conntrack label.
    pub owner: NonZeroU64,
    pub scope: Scope,
    pub sources: Vec<IpNet>,
    pub translated_destinations: Vec<IpNet>,
    /// Exact terminal destinations, for recovering the packet guard only.
    pub terminal_destinations: Vec<IpNet>,
}

/// Validated ownership records, sorted by owner. Older and newer owners can
/// coexist for the same pair and scope during a replacement.
#[derive(Debug, Eq, PartialEq)]
pub struct Journal {
    namespace: NonZeroU64,
    records: Vec<OwnerRecord>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredJournal {
    version: u32,
    namespace: NonZeroU64,
    records: Vec<StoredOwner>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredOwner {
    owner: NonZeroU64,
    scope: Scope,
    sources: Vec<String>,
    translated_destinations: Vec<String>,
    terminal_destinations: Vec<String>,
}

impl Journal {
    /// Validates the complete snapshot and sorts and deduplicates exact
    /// prefixes without coalescing ranges.
    pub fn new(namespace: NonZeroU64, mut records: Vec<OwnerRecord>) -> io::Result<Self> {
        if records.len() > MAX_OWNERS {
            return Err(invalid("too many migration ownership records"));
        }
        records.sort_unstable_by_key(|record| record.owner);
        if records
            .windows(2)
            .any(|pair| pair[0].owner == pair[1].owner)
        {
            return Err(invalid("repeated migration owner"));
        }
        for record in &mut records {
            if !valid_tag(&record.scope.managed_tag)
                || !valid_tag(&record.scope.legacy_tag)
                || record.scope.managed_tag == record.scope.legacy_tag
                || record.sources.is_empty()
                || record.translated_destinations.is_empty()
            {
                return Err(invalid("invalid migration ownership scope"));
            }
            for list in [
                &mut record.sources,
                &mut record.translated_destinations,
                &mut record.terminal_destinations,
            ] {
                let ipv4 = record.scope.family == Family::Ipv4;
                if list.len() > MAX_PREFIXES_PER_SET
                    || list.iter().any(|prefix| {
                        prefix.is_ipv4() != ipv4
                            || prefix.address() != prefix.network()
                            || !is_intranet_network(prefix)
                    })
                {
                    return Err(invalid("invalid migration ownership prefix set"));
                }
                list.sort_unstable();
                list.dedup();
            }
        }
        Ok(Self { namespace, records })
    }

    pub fn namespace(&self) -> NonZeroU64 {
        self.namespace
    }

    pub fn records(&self) -> &[OwnerRecord] {
        &self.records
    }

    /// Loads the committed journal. Missing state is `NotFound`; unreadable
    /// state is an error. A `.next` file is never read as authority.
    pub fn read(dir: &HostDir) -> io::Result<Self> {
        let file = dir.open_file(JOURNAL_NAME, Access::Read)?;
        let mut contents = Vec::new();
        file.take(MAX_BYTES as u64 + 1).read_to_end(&mut contents)?;
        let journal = Self::decode(&contents)?;
        if journal.namespace != network_namespace()? {
            return Err(bad_data(
                "migration journal belongs to another network namespace",
            ));
        }
        Ok(journal)
    }

    /// Atomically replaces the committed journal while the host lock is
    /// held. A retained owner cannot be redefined. The caller must remove
    /// only records proven retired, and never recycle an old owner token.
    pub fn replace(&self, dir: &HostDir) -> io::Result<()> {
        if self.namespace != network_namespace()? {
            return Err(invalid(
                "migration plan belongs to another network namespace",
            ));
        }
        match Self::read(dir) {
            Ok(previous) => {
                for record in &self.records {
                    if previous
                        .records
                        .binary_search_by_key(&record.owner, |old| old.owner)
                        .is_ok_and(|index| &previous.records[index] != record)
                    {
                        return Err(invalid("migration owner cannot be redefined"));
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        dir.replace_state_file(JOURNAL_NAME, &self.encode()?)
    }

    fn encode(&self) -> io::Result<Vec<u8>> {
        let text = |prefixes: &[IpNet]| prefixes.iter().map(ToString::to_string).collect();
        let stored = StoredJournal {
            version: VERSION,
            namespace: self.namespace,
            records: self
                .records
                .iter()
                .map(|record| StoredOwner {
                    owner: record.owner,
                    scope: record.scope.clone(),
                    sources: text(&record.sources),
                    translated_destinations: text(&record.translated_destinations),
                    terminal_destinations: text(&record.terminal_destinations),
                })
                .collect(),
        };
        let contents = serde_json::to_vec(&stored).map_err(io::Error::other)?;
        if contents.len() > MAX_BYTES {
            return Err(invalid(
                "migration ownership journal exceeds the byte limit",
            ));
        }
        Ok(contents)
    }

    fn decode(contents: &[u8]) -> io::Result<Self> {
        if contents.len() > MAX_BYTES {
            return Err(bad_data(
                "migration ownership journal exceeds the byte limit",
            ));
        }
        let stored: StoredJournal = serde_json::from_slice(contents)
            .map_err(|_| bad_data("invalid migration ownership journal"))?;
        if stored.version != VERSION {
            return Err(bad_data("unsupported migration ownership journal version"));
        }
        if stored.records.len() > MAX_OWNERS {
            return Err(bad_data("too many migration ownership records"));
        }
        let records = stored
            .records
            .into_iter()
            .map(|record| {
                Ok(OwnerRecord {
                    owner: record.owner,
                    scope: record.scope,
                    sources: decode_prefixes(&record.sources)?,
                    translated_destinations: decode_prefixes(&record.translated_destinations)?,
                    terminal_destinations: decode_prefixes(&record.terminal_destinations)?,
                })
            })
            .collect::<io::Result<_>>()?;
        Self::new(stored.namespace, records)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }
}

fn decode_prefixes(list: &[String]) -> io::Result<Vec<IpNet>> {
    if list.len() > MAX_PREFIXES_PER_SET {
        return Err(bad_data("too many migration ownership prefixes"));
    }
    list.iter()
        .map(|text| {
            IpNet::parse(text)
                .filter(|prefix| prefix.to_string() == *text)
                .ok_or_else(|| bad_data("migration ownership prefix is not canonical"))
        })
        .collect()
}

/// Linux network namespace of the thread issuing nftables and conntrack
/// operations. The host journal may be on a shared mount even when this
/// process is not in the namespace that created it.
#[cfg(target_os = "linux")]
pub fn network_namespace() -> io::Result<NonZeroU64> {
    use std::os::unix::fs::MetadataExt as _;

    let inode = std::fs::metadata("/proc/thread-self/ns/net")?.ino();
    NonZeroU64::new(inode).ok_or_else(|| bad_data("missing network namespace identity"))
}

#[cfg(not(target_os = "linux"))]
pub fn network_namespace() -> io::Result<NonZeroU64> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "migration forwarding requires Linux",
    ))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn bad_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(cidr: &str) -> IpNet {
        IpNet::parse(cidr).unwrap()
    }

    fn record(owner: u64) -> OwnerRecord {
        OwnerRecord {
            owner: NonZeroU64::new(owner).unwrap(),
            scope: Scope {
                bridge_id: NonZeroU64::new(9).unwrap(),
                managed_id: NonZeroU64::new(4).unwrap(),
                legacy_id: NonZeroU64::new(7).unwrap(),
                managed_tag: "mesh-cn".into(),
                legacy_tag: "mesh-old".into(),
                direction: Direction::ToLegacy,
                family: Family::Ipv4,
            },
            sources: vec![net("10.80.0.0/24")],
            translated_destinations: vec![net("10.151.4.0/24")],
            terminal_destinations: vec![net("10.151.0.0/16")],
        }
    }

    #[test]
    fn journal_keeps_exact_prefix_products_and_old_owners() {
        let mut old = record(1);
        old.sources
            .extend([net("10.80.0.128/25"), net("10.80.0.0/24")]);
        let mut current = record(u64::MAX);
        current.sources = vec![net("10.80.0.128/25")];
        current.translated_destinations = vec![net("10.151.5.0/24")];
        let mut ipv6 = record(2);
        ipv6.scope.family = Family::Ipv6;
        ipv6.scope.direction = Direction::ToManaged;
        ipv6.sources = vec![net("fd00:150::/48")];
        ipv6.translated_destinations = vec![net("fd00:80::/48")];
        ipv6.terminal_destinations.clear();

        let journal =
            Journal::new(NonZeroU64::MIN, vec![current.clone(), ipv6.clone(), old]).unwrap();
        let records = journal.records();
        assert_eq!(records.len(), 3);
        assert_eq!(
            records[0].sources,
            [net("10.80.0.0/24"), net("10.80.0.128/25")]
        );
        assert_eq!(records[0].translated_destinations, [net("10.151.4.0/24")]);
        assert_eq!(records[0].terminal_destinations, [net("10.151.0.0/16")]);
        assert_eq!(records[1], ipv6);
        assert_eq!(records[2], current);
        let encoded = journal.encode().unwrap();
        assert_eq!(Journal::decode(&encoded).unwrap(), journal);
        assert_eq!(
            Journal::decode(&encoded).unwrap().encode().unwrap(),
            encoded
        );
    }

    #[test]
    fn journal_rejects_ambiguous_unbounded_or_invalid_records() {
        let good = record(1);
        assert!(Journal::new(NonZeroU64::MIN, vec![good.clone(), good.clone()]).is_err());
        assert!(Journal::new(NonZeroU64::MIN, vec![good.clone(); MAX_OWNERS + 1]).is_err());

        let mut invalid = good.clone();
        invalid.sources = vec![net("10.80.0.0/24"); MAX_PREFIXES_PER_SET + 1];
        assert!(Journal::new(NonZeroU64::MIN, vec![invalid]).is_err());
        let mut invalid = good.clone();
        invalid.translated_destinations.clear();
        assert!(Journal::new(NonZeroU64::MIN, vec![invalid]).is_err());
        let mut invalid = good.clone();
        invalid.scope.legacy_tag = "../mesh-old".into();
        assert!(Journal::new(NonZeroU64::MIN, vec![invalid]).is_err());
        for cidr in ["0.0.0.0/0", "8.8.8.0/24", "10.80.0.5/24", "fd00::/48"] {
            let mut invalid = good.clone();
            invalid.sources = vec![net(cidr)];
            assert!(
                Journal::new(NonZeroU64::MIN, vec![invalid]).is_err(),
                "{cidr}"
            );
        }

        let valid = String::from_utf8(
            Journal::new(NonZeroU64::MIN, vec![good])
                .unwrap()
                .encode()
                .unwrap(),
        )
        .unwrap();
        for invalid in [
            valid.replace("\"version\":1", "\"version\":2"),
            valid.replace("\"version\":1", "\"version\":1,\"version\":1"),
            valid.replace("\"owner\":1", "\"owner\":0"),
            valid.replace("\"owner\":1", "\"owner\":1,\"unknown\":0"),
            valid.replace(
                "\"family\":\"ipv4\"",
                "\"family\":\"ipv4\",\"family\":\"ipv6\"",
            ),
            valid.replace("10.80.0.0/24", "10.80.0.0/024"),
            valid.replace("10.80.0.0/24", "::ffff:10.80.0.0/120"),
            valid + "{}",
        ] {
            assert_eq!(
                Journal::decode(invalid.as_bytes()).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        assert_eq!(
            Journal::decode(&[]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            Journal::decode(&vec![b' '; MAX_BYTES + 1])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[cfg(target_os = "linux")]
    fn with_host_dir(label: &str, run: impl FnOnce(&HostDir)) {
        use std::os::unix::fs::DirBuilderExt;

        let path =
            std::env::temp_dir().join(format!("mesh-owner-journal-{}-{label}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        let dir = HostDir::at(&path);
        let lock = crate::HostLock::acquire(&dir).unwrap();
        run(&dir);
        drop(lock);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn journal_reads_only_committed_records_and_replaces_a_stale_next_file() {
        with_host_dir("pending", |dir| {
            let previous = Journal::new(network_namespace().unwrap(), vec![record(1)]).unwrap();
            let next =
                Journal::new(network_namespace().unwrap(), vec![record(1), record(2)]).unwrap();
            let pending = dir.path().join(format!("{JOURNAL_NAME}.next"));
            std::fs::write(&pending, next.encode().unwrap()).unwrap();
            assert_eq!(
                Journal::read(dir).unwrap_err().kind(),
                io::ErrorKind::NotFound
            );
            previous.replace(dir).unwrap();
            assert!(!pending.exists());

            std::fs::write(&pending, b"partial replacement").unwrap();
            assert_eq!(Journal::read(dir).unwrap(), previous);
            std::fs::remove_file(&pending).unwrap();
            let unrelated = dir.path().join("unrelated");
            std::fs::write(&unrelated, b"unchanged").unwrap();
            std::os::unix::fs::symlink(&unrelated, &pending).unwrap();
            next.replace(dir).unwrap();
            assert_eq!(Journal::read(dir).unwrap(), next);
            assert_eq!(std::fs::read(&unrelated).unwrap(), b"unchanged");
            assert!(std::fs::symlink_metadata(&pending).is_err());
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn journal_will_not_redefine_a_retained_owner_or_hide_corrupt_state() {
        with_host_dir("owner-reuse", |dir| {
            let previous = Journal::new(network_namespace().unwrap(), vec![record(1)]).unwrap();
            previous.replace(dir).unwrap();
            let mut redefined = record(1);
            redefined.translated_destinations = vec![net("10.151.5.0/24")];
            let attempted = Journal::new(network_namespace().unwrap(), vec![redefined]).unwrap();
            assert_eq!(
                attempted.replace(dir).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(Journal::read(dir).unwrap(), previous);

            // Explicitly recording a fully retired set is different from a
            // missing or unreadable recovery journal.
            let empty = Journal::new(network_namespace().unwrap(), Vec::new()).unwrap();
            empty.replace(dir).unwrap();
            assert_eq!(Journal::read(dir).unwrap(), empty);
            dir.replace_state_file(JOURNAL_NAME, b"corrupt state")
                .unwrap();
            assert_eq!(
                empty.replace(dir).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(
                std::fs::read(dir.path().join(JOURNAL_NAME)).unwrap(),
                b"corrupt state"
            );
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn another_namespace_cannot_use_or_override_its_journal() {
        with_host_dir("namespace", |dir| {
            let current = network_namespace().unwrap();
            let another = if current == NonZeroU64::MIN {
                NonZeroU64::new(2).unwrap()
            } else {
                NonZeroU64::MIN
            };
            let foreign = Journal::new(another, vec![record(1)]).unwrap();
            assert_eq!(
                foreign.replace(dir).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            dir.replace_state_file(JOURNAL_NAME, &foreign.encode().unwrap())
                .unwrap();
            assert_eq!(
                Journal::read(dir).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert!(Journal::new(current, Vec::new())
                .unwrap()
                .replace(dir)
                .is_err());
        });
    }
}
