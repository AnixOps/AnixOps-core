//! Test reference for §3.7 source classification. The Phase 2 networking crate
//! will implement the production callback using its authenticated, locally loaded
//! member, AddrPing and session indexes.

use mesh_native_core::admission::{Known, Source, SourceClassifier};
use std::net::{IpAddr, SocketAddr};

/// Endpoint-index results for this source IP and enabled members only. Supply all
/// matching sessions and registrations, including ties, from locally loaded data.
#[derive(Default)]
pub struct EndpointEvidence<'a> {
    pub sessions: &'a [(SocketAddr, u32)],
    /// Endpoint IP, member ID, and independent AddrPing verification status.
    /// An existing session at the same IP also verifies the member's ownership.
    pub registered: &'a [(IpAddr, u32, bool)],
    pub enabled_relay_peers: &'a [u32],
}

impl SourceClassifier for EndpointEvidence<'_> {
    fn classify(&self, source: Source) -> Known {
        let address = match source {
            Source::Forwarded { peer, .. } if self.enabled_relay_peers.contains(&peer) => {
                return Known::Member(peer);
            }
            Source::Forwarded { .. } => return Known::Unknown,
            Source::Udp(address) | Source::Tcp(address) | Source::Quic(address) => address,
        };
        let ip = address.ip();
        let sessions = |exact: bool| {
            self.sessions.iter().filter_map(move |&(endpoint, peer)| {
                (endpoint.ip() == ip && (!exact || endpoint == address)).then_some(peer)
            })
        };
        let registrations = |verified_only: bool| {
            self.registered
                .iter()
                .filter_map(move |&(endpoint, peer, verified)| {
                    (endpoint == ip && (!verified_only || verified)).then_some(peer)
                })
        };
        if let Some(exact) = owner(ip, sessions(true)) {
            return exact;
        }
        owner(ip, registrations(true).chain(sessions(false)))
            .or_else(|| owner(ip, registrations(false)))
            .unwrap_or(Known::Unknown)
    }
}

/// Empty evidence falls through. Conflicting owners at a given precedence share the address.
fn owner(ip: IpAddr, mut peers: impl Iterator<Item = u32>) -> Option<Known> {
    let first = peers.next()?;
    Some(if peers.all(|peer| peer == first) {
        Known::Member(first)
    } else {
        Known::Shared(ip)
    })
}
