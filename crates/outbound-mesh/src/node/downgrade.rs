//! Which peers the compatibility protocol still admits: the native key list
//! (spec §8.3.1) and the members the native protocol reaches, with whom the
//! compatibility protocol would be a downgrade (`mesh-native.md` §13.3).

//!
//! The native protocol's half needs the `mesh-native` feature.

#[cfg(feature = "mesh-native")]
use std::collections::BTreeSet;
use std::time::Instant;

use crate::secure::handshake::HandshakeError;
use crate::secure::noise::LEN;
#[cfg(feature = "mesh-native")]
use crate::secure::session::Namespace;

#[cfg(feature = "mesh-native")]
use super::CloseReason;
use super::Node;

impl Node {
    #[cfg(feature = "mesh-native")]
    /// The admission interface of the native protocol: the compatibility
    /// static keys of the members that have it, as this node does (from
    /// `mesh-native-host`'s plane selection). Empty, the default, changes
    /// nothing. Direct connections and relay sessions with a key that is
    /// newly listed close at once; handshakes with it are refused from now
    /// on, whether or not a native path works.
    pub fn set_native_peers(&mut self, keys: BTreeSet<[u8; LEN]>, now: Instant) {
        self.local.native_peers = keys;
        self.downgrades.1 = None;
        let keys = &self.local.native_peers;
        let refused = self.sessions.refused_by(|key| !keys.contains(key));
        self.sessions
            .drop_pending_refused(|key| !keys.contains(key));
        for key in refused {
            let conns: Vec<_> = match key.namespace {
                Namespace::Direct => self
                    .conns
                    .iter()
                    .filter(|(_, state)| state.peer == Some(key.peer_id))
                    .map(|(&conn, _)| conn)
                    .collect(),
                Namespace::Relay => Vec::new(),
            };
            for conn in conns {
                let reason = CloseReason::Secure(HandshakeError::Downgrade(key.peer_id));
                self.close(conn, reason, now);
                self.note_downgrade(HandshakeError::Downgrade(key.peer_id));
            }
            self.sessions.invalidate(&key);
            self.relays.remove(&key.peer_id);
        }
        self.refresh_routes(now);
        self.revalidate_registrations(now);
    }

    #[cfg(feature = "mesh-native")]
    /// How many compatibility handshakes or connections were refused as
    /// downgrades, and the peer of the last one since the set last changed,
    /// for the status reason `downgrade_refused`.
    pub fn refused_downgrades(&self) -> (u64, Option<u32>) {
        self.downgrades
    }

    /// Counts `error` if it is a refused downgrade.
    #[cfg(feature = "mesh-native")]
    pub(super) fn note_downgrade(&mut self, error: HandshakeError) {
        if let HandshakeError::Downgrade(peer) = error {
            self.downgrades = (self.downgrades.0.saturating_add(1), Some(peer));
        }
    }

    #[cfg(not(feature = "mesh-native"))]
    pub(super) fn note_downgrade(&mut self, _error: HandshakeError) {}

    /// The last peer refused because its static key is off the native key
    /// list (spec §8.3.1 rule 5), for the status reason `peer_not_native`.
    /// It clears when that peer completes a handshake, when the list
    /// changes, or `NOT_NATIVE_HOLD` after the last refusal.
    pub fn last_not_native(&self) -> Option<u32> {
        self.not_native.map(|(peer, _)| peer)
    }

    pub(super) fn refused_not_native(&mut self, peer: u32, now: Instant) {
        self.not_native = Some((peer, now));
    }

    /// `peer` completed a handshake: a refusal of it is over.
    pub(super) fn admitted_peer(&mut self, peer: u32) {
        if self.not_native.is_some_and(|(refused, _)| refused == peer) {
            self.not_native = None;
        }
    }

    /// This node's static public key in the network.
    pub fn static_public(&self) -> [u8; LEN] {
        self.local.static_key.public()
    }

    /// A managed network waits while its native key list lacks this
    /// node's key (spec §8.3.1 rule 1): the driver opens no links.
    pub fn waits_for_native_keys(&self) -> bool {
        self.settings.waits_for_native_keys(&self.static_public())
    }
}
