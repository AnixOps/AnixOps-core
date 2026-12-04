//! Read-only evidence for a future legacy forwarding reconciler.
//!
//! This does not install a route or authorize an input filter. In particular,
//! accepted subnet lists do not identify the selected next hop or its class.

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use outbound_mesh::config::{NetworkKind, Role};
use outbound_mesh::legacy_forwarding::{RouteClass, RouteProof};

use super::{lock, ManagedMesh, Snapshot, State};
use crate::host_routes::ActiveFibClaim;

/// One capture must be rechecked after the host FIB and filter observation.
#[allow(dead_code)]
pub(super) struct VirtualEvidence {
    pub namespace: NonZeroU64,
    pub revision: u64,
    pub claims: Vec<ActiveFibClaim>,
    snapshots: Vec<(
        String,
        outbound_mesh::legacy_forwarding::Interface,
        Eligibility,
    )>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Eligibility {
    withdrawing: bool,
    local_networks_read: bool,
    waiting_for_native_keys: bool,
}

impl From<&Snapshot> for Eligibility {
    fn from(snapshot: &Snapshot) -> Self {
        Self {
            withdrawing: snapshot.withdrawing,
            local_networks_read: snapshot.local_networks_read,
            waiting_for_native_keys: snapshot.waiting_for_native_keys,
        }
    }
}

impl ManagedMesh {
    /// Capture only directly attached virtual lanes. No route class is
    /// inferred from a tag, a display-only region, or a peer advertisement.
    #[allow(dead_code)]
    pub(super) fn legacy_virtual_evidence(&self, namespace: NonZeroU64) -> Option<VirtualEvidence> {
        let networks = lock(&self.inner.networks);
        let before = self.inner.routes.claim_snapshot();
        let mut ifindices = BTreeSet::new();
        let mut claims = Vec::new();
        let mut snapshots = Vec::new();
        for instance in networks.iter() {
            let State::Running(running) = &instance.state else {
                continue;
            };
            if !super::running_ok(running) || running.migration_updates.is_none() {
                continue;
            }
            let Some(interface) = running.forwarding_interface else {
                continue;
            };
            if interface.namespace != namespace || !ifindices.insert(interface.ifindex) {
                return None;
            }
            let snapshot = Eligibility::from(&*running.snapshot.borrow());
            if snapshot.withdrawing
                || !snapshot.local_networks_read
                || (instance.settings.kind == NetworkKind::Managed
                    && snapshot.waiting_for_native_keys)
            {
                continue;
            }
            if instance.settings.role != Role::Full || !instance.settings.relay {
                continue;
            }
            let Some(holder) = before.owners.get(&instance.tag) else {
                continue;
            };
            let class = match instance.settings.kind {
                NetworkKind::Managed => RouteClass::HomeVirtual,
                NetworkKind::Legacy => RouteClass::LegacyVirtual,
            };
            for address in
                std::iter::once(instance.settings.address).chain(instance.settings.address_v6)
            {
                let prefix = address.trunc();
                if !holder.virtual_ranges.contains(&prefix)
                    || holder.routes.iter().any(|route| route.overlaps(&prefix))
                    || before.owners.iter().any(|(tag, other)| {
                        tag != &instance.tag
                            && other
                                .virtual_ranges
                                .iter()
                                .chain(&other.routes)
                                .any(|other| other.overlaps(&prefix))
                    })
                {
                    continue;
                }
                claims.push(ActiveFibClaim {
                    prefix,
                    proof: RouteProof {
                        owner: interface,
                        class,
                        // The virtual selection is fixed for this exact TUN
                        // lifetime; replacement has a new interface epoch.
                        selection_generation: interface.generation,
                    },
                    paired_address: Some(address),
                    // A caller must separately verify the installed policy.
                    input_policy_verified: false,
                });
            }
            snapshots.push((instance.tag.clone(), interface, snapshot));
        }
        if self.inner.routes.claim_snapshot().revision != before.revision
            || snapshots.iter().any(|(tag, interface, snapshot)| {
                !networks.iter().any(|instance| {
                    instance.tag == *tag
                        && matches!(&instance.state, State::Running(running)
                            if super::running_ok(running)
                                && running.forwarding_interface == Some(*interface)
                                && Eligibility::from(&*running.snapshot.borrow()) == *snapshot)
                })
            })
        {
            return None;
        }
        Some(VirtualEvidence {
            namespace,
            revision: before.revision,
            claims,
            snapshots,
        })
    }

    /// Discard evidence if a replacement, claim update, or driver snapshot
    /// change occurred while the caller read the host FIB or policy.
    #[allow(dead_code)]
    pub(super) fn legacy_virtual_evidence_current(&self, evidence: &VirtualEvidence) -> bool {
        let Some(current) = self.legacy_virtual_evidence(evidence.namespace) else {
            return false;
        };
        current.revision == evidence.revision
            && current.snapshots == evidence.snapshots
            && current.claims.len() == evidence.claims.len()
            && current.claims.iter().zip(&evidence.claims).all(|(a, b)| {
                a.prefix == b.prefix
                    && a.paired_address.map(|n| (n.address(), n.prefix()))
                        == b.paired_address.map(|n| (n.address(), n.prefix()))
                    && a.proof == b.proof
            })
    }
}
