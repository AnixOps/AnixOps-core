//! Gathering this node's own candidates (§8.2).

use std::net::{IpAddr, SocketAddr};

use mesh_native_graph::private_address;

use super::candidate_set::{Candidate, CandidateKind, MAX_CANDIDATES};
use super::filter::{global_unicast, Exclusions};

/// What the host reads from the platform.
#[derive(Clone, Debug, Default)]
pub struct LocalSources {
    /// The port of the protocol's IPv4 socket, if there is one.
    pub port4: Option<u16>,
    pub port6: Option<u16>,
    /// Addresses of physical interfaces only, stable IPv6 addresses first.
    pub interfaces: Vec<IpAddr>,
}

/// The parts of the local candidate list.
#[derive(Clone, Debug, Default)]
pub struct LocalCandidates {
    pub sources: LocalSources,
    /// External addresses from the port mapping client.
    pub mapped: Vec<SocketAddr>,
    /// Observations of reflectors, oldest first.
    pub reflexive: Vec<SocketAddr>,
}

impl LocalCandidates {
    /// At most sixteen candidates in the order of §8.2, without any address
    /// inside `excluded`, and how many were dropped for that.
    pub fn gather(&self, excluded: &Exclusions) -> (Vec<Candidate>, u64) {
        let sources = &self.sources;
        let ipv6 = sources.port6.into_iter().flat_map(|port| {
            sources
                .interfaces
                .iter()
                .filter(|ip| ip.is_ipv6() && global_unicast(**ip))
                .map(move |&ip| (CandidateKind::Ipv6, SocketAddr::new(ip, port)))
        });
        let mapped = global(&self.mapped, CandidateKind::Mapped);
        let lan = sources
            .interfaces
            .iter()
            .filter(|ip| private_address(**ip))
            .filter_map(|&ip| {
                let port = if ip.is_ipv4() {
                    sources.port4
                } else {
                    sources.port6
                };
                Some((CandidateKind::Lan, SocketAddr::new(ip, port?)))
            });
        let reflexive = global(&self.reflexive, CandidateKind::Reflexive);
        let mut out: Vec<Candidate> = Vec::new();
        let mut tunnelled = 0;
        for (kind, address) in ipv6.chain(mapped).chain(lan).chain(reflexive) {
            if excluded.covers(address.ip()) {
                tunnelled += 1;
            } else if out.len() < MAX_CANDIDATES && !out.iter().any(|held| held.address == address)
            {
                out.push(Candidate { kind, address });
            }
        }
        (out, tunnelled)
    }
}

fn global(
    addresses: &[SocketAddr],
    kind: CandidateKind,
) -> impl Iterator<Item = (CandidateKind, SocketAddr)> + '_ {
    addresses
        .iter()
        .filter(|address| global_unicast(address.ip()))
        .map(move |&address| (kind, address))
}
