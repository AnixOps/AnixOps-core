//! Host-side transaction for an already qualified migration plan.
//!
//! The caller holds the host lock, reserves the label field in this network
//! namespace, and rechecks its interface and route evidence before entering.
//! It must install protective drops for retiring ingress routes in the same
//! replacement and wait for the driver to withdraw those routes before
//! removing the drops. No driver advertisement can precede a successful
//! return from this transaction.

use std::collections::BTreeMap;
use std::io;

use crate::apply::Host;
use crate::conntrack::{select_migration_nat, AF_INET, AF_INET6};
use crate::hostdir::HostDir;
use crate::legacy_ownership::{Family, Journal, OwnerRecord};
use crate::legacy_rules::{self, Direction};

/// Replaces the complete nftables table and reaps the connection owners
/// omitted from the new plan. If a host operation fails after staging the
/// journal, recover from the committed union before reusing any interface.
pub fn replace(
    host: &dyn Host,
    dir: &HostDir,
    directions: &[Direction<'_>],
    next: &Journal,
) -> io::Result<()> {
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

    let previous = match Journal::read(dir) {
        Ok(previous) => previous,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Journal::new(Vec::new())?,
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
    Journal::new(staged.into_values().cloned().collect())?.replace(dir)?;
    host.nft(&["-f", "-"], Some(&script))?;
    let retired = previous
        .records()
        .iter()
        .filter(|record| !retained.contains_key(&record.owner));
    reap(host, retired)?;
    next.replace(dir)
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

fn select<'a>(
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
