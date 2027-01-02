//! When a renewed certificate takes over (§2.6 points 3 and 7).

use mesh_native_core::MonoMs;
use mesh_native_graph::{
    certificate_switch_delay, Certificate, Lookup, Snapshot, TransitionKind, VerifiedGraph,
};
use mesh_native_node::LocalIdentity;

/// The identity waiting to be used.
pub(crate) struct Staged<'key> {
    pub(crate) identity: &'key LocalIdentity,
    /// Set once the graph lists its certificate.
    due: Option<MonoMs>,
}

impl<'key> Staged<'key> {
    pub(crate) fn new(identity: &'key LocalIdentity) -> Self {
        Self {
            identity,
            due: None,
        }
    }

    pub(crate) fn due(&self) -> Option<MonoMs> {
        self.due
    }

    /// Takes a fresh copy of the same certificate without waiting anew.
    pub(crate) fn restage(&mut self, identity: &'key LocalIdentity) -> bool {
        let same = self.identity.current.certificate == identity.current.certificate;
        if same {
            self.identity = identity;
        }
        same
    }

    /// Rereads the graph. `unix` is the effective time of §2.5. A revocation of
    /// the certificate in use makes the switch due at once, whether or not the
    /// graph lists the new one yet.
    pub(crate) fn observe(
        &mut self,
        current: &LocalIdentity,
        graph: &Snapshot,
        now: MonoMs,
        unix: u64,
    ) {
        // The same certificate with other answered keys: no peer waits for it.
        if current.current.certificate == self.identity.current.certificate {
            self.due = Some(now);
            return;
        }
        let (Ok(old), Ok(new)) = (
            Certificate::decode(&current.current.certificate),
            Certificate::decode(&self.identity.current.certificate),
        ) else {
            return;
        };
        let node = current.node_id.get();
        let (adopted, pending) = graph.restrictions(node);
        let revoked = |certificate: &Certificate| {
            let generation = certificate.fields().generation;
            let key = certificate.static_key_hash();
            adopted.revokes(node, generation, &key) || pending.revokes(node, generation, &key)
        };
        if revoked(&old) && !revoked(&new) {
            self.due = Some(now);
        } else if !listed(graph, node, &new) {
            self.due = None;
        } else if self.due.is_none() {
            let delay = certificate_switch_delay(&old, unix, 0);
            self.due = Some(MonoMs(now.0.saturating_add(delay.saturating_mul(1000))));
        }
    }
}

/// Whether `identity` still answers a rotated key whose transition the graph,
/// which lists the certificate in use, no longer has (§2.6 point 4).
pub(crate) fn transition_over(identity: &LocalIdentity, graph: &Snapshot) -> bool {
    let Some(previous) = &identity.previous else {
        return false;
    };
    let (Ok(old), Ok(used)) = (
        Certificate::decode(&previous.certificate),
        Certificate::decode(&identity.current.certificate),
    ) else {
        return false;
    };
    let node = identity.node_id.get();
    let hash = old.hashes().cert_hash;
    let kept = graph.transitions(node).iter().any(|entry| {
        // A certificate that was renewed between may be the listed one.
        let same_key = matches!(&entry.kind, TransitionKind::Rotation { prev_static_pub, .. }
            if *prev_static_pub == old.fields().static_pub);
        same_key || entry.prev_cert_hash == hash
    });
    listed(graph, node, &used) && !kept
}

/// Whether the graph's record of `node` is for this certificate.
fn listed(graph: &Snapshot, node: u32, certificate: &Certificate) -> bool {
    let Lookup::Present(record) = graph.lookup(node) else {
        return false;
    };
    record
        .native
        .as_ref()
        .is_some_and(|native| native.hashes.cert_hash == certificate.hashes().cert_hash)
}
