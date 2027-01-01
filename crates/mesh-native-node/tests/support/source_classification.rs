//! Feeds the contract's evidence into the production index.

use mesh_native_core::admission::{Known, Source, SourceClassifier};
use mesh_native_node::SourceIndex;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;

/// The contract registers addresses without ports; no session uses this one.
const REGISTERED_PORT: u16 = 1;

#[derive(Default)]
pub struct EndpointEvidence<'a> {
    pub sessions: &'a [(SocketAddr, u32)],
    /// Endpoint IP, member ID and AddrPing verification status.
    pub registered: &'a [(IpAddr, u32, bool)],
    pub enabled_relay_peers: &'a [u32],
}

impl EndpointEvidence<'_> {
    fn index(&self) -> SourceIndex {
        let mut members: BTreeMap<u32, Vec<SocketAddr>> = BTreeMap::new();
        for &(_, peer) in self.sessions {
            members.entry(peer).or_default();
        }
        for &peer in self.enabled_relay_peers {
            members.entry(peer).or_default();
        }
        for &(ip, peer, _) in self.registered {
            let address = SocketAddr::new(ip, REGISTERED_PORT);
            members.entry(peer).or_default().push(address);
        }
        let mut index = SourceIndex::new(self.sessions.len());
        index.set_members(members);
        for &(ip, peer, verified) in self.registered {
            if verified {
                assert!(index.record_verified(peer, SocketAddr::new(ip, REGISTERED_PORT)));
            }
        }
        for (slot, &(address, peer)) in (1..).zip(self.sessions) {
            let slot = NonZeroU32::new(slot).unwrap();
            assert!(index.set_session(slot, peer, address));
        }
        index
    }
}

impl SourceClassifier for EndpointEvidence<'_> {
    fn classify(&self, source: Source) -> Known {
        self.index().classify(source)
    }
}
