//! Host-side transaction for an already qualified migration plan.
//!
//! The caller holds the host lock, reserves the label field in this network
//! namespace, and rechecks its interface and route evidence before entering.
//! It must install protective drops for retiring ingress routes in the same
//! replacement and wait for the driver to withdraw those routes before
//! finalizing the replacement. No new driver advertisement can precede
//! finalization.

use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;

use crate::apply::Host;
use crate::conntrack::{select_migration_nat, AF_INET, AF_INET6};
use crate::hostdir::HostDir;
use crate::legacy_ownership::{network_namespace, Family, Journal, OwnerRecord, JOURNAL_NAME};
use crate::legacy_rules::{self, Direction};

/// Installed host rules, with the union of previous and new ownership
/// saved for recovery. The runtime retains its host lock and withdraws old
/// driver routes before calling finish.
#[must_use = "the driver withdrawal and ownership retirement are pending"]
pub struct PendingReplacement {
    host: Arc<dyn Host>,
    dir: Arc<HostDir>,
    staged: Journal,
    previous: Journal,
    desired: Journal,
}

impl PendingReplacement {
    /// Reap retired connections and commit the exact ownership set. On
    /// failure the staged journal remains as the recovery source.
    pub fn finish(self) -> io::Result<()> {
        if Journal::read(&self.dir)? != self.staged {
            return Err(invalid(
                "migration replacement no longer owns the staged journal",
            ));
        }
        let retired = self.previous.records().iter().filter(|record| {
            !self
                .desired
                .records()
                .iter()
                .any(|fresh| fresh.owner == record.owner)
        });
        reap(self.host.as_ref(), retired)?;
        self.desired.replace(&self.dir)
    }
}

/// Replaces the complete nftables table, including protection of the old
/// advertisements. The caller must withdraw those advertisements before
/// finalizing the transaction.
pub fn install(
    host: Arc<dyn Host>,
    dir: Arc<HostDir>,
    directions: &[Direction<'_>],
    next: Journal,
) -> io::Result<PendingReplacement> {
    let namespace = network_namespace()?;
    if next.namespace() != namespace {
        return Err(invalid(
            "migration plan belongs to another network namespace",
        ));
    }
    let script = legacy_rules::replacement(directions)?;
    let retained = next
        .records()
        .iter()
        .map(|record| (record.owner, record))
        .collect::<BTreeMap<_, _>>();
    let mut mapped = 0;
    for direction in directions {
        for (owner, family) in [
            (direction.nat_v4, Family::Ipv4),
            (direction.nat_v6, Family::Ipv6),
        ] {
            let Some(owner) = owner else { continue };
            let Some(record) = retained.get(&owner) else {
                return Err(invalid(
                    "migration translation is missing its ownership record",
                ));
            };
            let ipv4 = family == Family::Ipv4;
            let exact = |requested: &[outbound_mesh::IpNet], persisted: &[outbound_mesh::IpNet]| {
                requested
                    .iter()
                    .filter(|prefix| prefix.is_ipv4() == ipv4)
                    .all(|prefix| persisted.contains(prefix))
                    && persisted.iter().all(|prefix| requested.contains(prefix))
            };
            if record.scope.family != family
                || !exact(direction.sources, &record.sources)
                || !exact(direction.translated, &record.translated_destinations)
            {
                return Err(invalid(
                    "migration translation differs from its ownership record",
                ));
            }
            mapped += 1;
        }
    }
    if mapped != retained.len() {
        return Err(invalid("unused migration ownership record"));
    }

    let previous = match Journal::read(&dir) {
        Ok(previous) => previous,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Journal::new(namespace, Vec::new())?
        }
        Err(error) => return Err(error),
    };
    let mut staged = previous
        .records()
        .iter()
        .map(|record| (record.owner, record))
        .collect::<BTreeMap<_, _>>();
    let mut added = Vec::new();
    for record in next.records() {
        match staged.insert(record.owner, record) {
            Some(old) if old != record => {
                return Err(invalid("migration ownership was redefined"));
            }
            Some(_) => {}
            None => added.push(record),
        }
    }
    if !added.is_empty() {
        let flows = host.conntrack_flows()?;
        for record in added {
            if !select(&flows, record)?.is_empty() {
                return Err(invalid("migration owner already has live connections"));
            }
        }
    }
    let staged = Journal::new(namespace, staged.into_values().cloned().collect())?;
    staged.replace(&dir)?;
    host.nft(&["-f", "-"], Some(&script))?;
    Ok(PendingReplacement {
        host,
        dir,
        staged,
        previous,
        desired: next,
    })
}

/// Cleans up a prior process before any of its interface names can be
/// reused. Caller holds the host lock, and confirms that no old driver is
/// still running. A corrupt or foreign journal prevents cleanup; an
/// error leaves a readable journal in place so it can be retried.
pub fn recover(host: &dyn Host, dir: &HostDir) -> io::Result<bool> {
    if !cfg!(target_os = "linux") {
        return Ok(false);
    }
    let journal = match Journal::read(dir) {
        Ok(journal) => journal,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    let table = legacy_rules::TABLE;
    let script = format!("table inet {table}\ndelete table inet {table}\n");
    host.nft(&["-f", "-"], Some(&script))?;
    reap(host, journal.records().iter())?;
    dir.remove_file(JOURNAL_NAME)?;
    Ok(true)
}

/// Whether startup should acquire the host lock to check recovery state.
/// Presence alone conveys no authority to read or modify it.
pub fn may_need_recovery(dir: &HostDir) -> bool {
    cfg!(target_os = "linux") && std::fs::symlink_metadata(dir.path().join(JOURNAL_NAME)).is_ok()
}

fn reap<'a>(host: &dyn Host, records: impl Iterator<Item = &'a OwnerRecord>) -> io::Result<()> {
    let records: Vec<_> = records.collect();
    if records.is_empty() {
        return Ok(());
    }
    let flows = host.conntrack_flows()?;
    let mut selected = Vec::new();
    for record in &records {
        selected.extend(select(&flows, record)?);
    }
    host.conntrack_delete(&selected)?;
    // A deletion ACK can also mean the original tuple was already gone.
    // Check the retired owner is absent rather than carrying false success
    // over an observed replacement.
    if !selected.is_empty() {
        let remaining = host.conntrack_flows()?;
        for record in records {
            if !select(&remaining, record)?.is_empty() {
                return Err(io::Error::other(
                    "migration connections remain after withdrawal",
                ));
            }
        }
    }
    Ok(())
}

pub(crate) fn select<'a>(
    flows: &'a [crate::conntrack::Flow],
    record: &OwnerRecord,
) -> io::Result<Vec<&'a crate::conntrack::Flow>> {
    select_migration_nat(
        flows,
        record.owner,
        match record.scope.family {
            Family::Ipv4 => AF_INET,
            Family::Ipv6 => AF_INET6,
        },
        &record.sources,
        &record.translated_destinations,
    )
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
