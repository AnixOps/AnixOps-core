//! When a renewed certificate takes over (§2.6 points 3 and 7).

use mesh_native_core::MonoMs;
use mesh_native_graph::{certificate_switch_delay, Certificate, Lookup, Snapshot, VerifiedGraph};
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
