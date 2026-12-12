//! Profile address occupancy and conflict arbitration (spec §15.10.3).

use std::net::IpAddr;

use super::messages::RoutePeerInfo;
use super::profile::{claims, Claim, Kind};
use super::sync::RouteSync;
use super::topology::Metric;
use crate::net::IpNet;

/// The local result for one automatically assigned address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    /// No other reachable peer claims the address. The sync barrier still applies.
    Uncontested,
    /// Keep this candidate and suspend activation until the duplicate is gone.
    Retain,
    /// Withdraw this candidate and select again with the current occupancy.
    Reselect,
}

/// A snapshot of every valid claim by a reachable remote member of a Profile.
/// A duplicate host keeps each of its claimants.
pub struct AddressClaims {
    own: u32,
    entries: Vec<(u32, Claim)>,
}

impl AddressClaims {
    /// Take claims from accepted route information and the current topology.
    /// The caller must identify the network as a Profile.
    pub fn from_sync(sync: &RouteSync) -> Self {
        let own = sync.id();
        let reachable = sync.topology().routes(own, Metric::Hops, |_, _| None);
        Self::from_infos(
            own,
            sync.infos(),
            |peer| reachable.contains_key(&peer),
            claims,
        )
    }

    fn from_infos<'a>(
        own: u32,
        infos: impl IntoIterator<Item = &'a RoutePeerInfo>,
        reachable: impl Fn(u32) -> bool,
        read: impl Fn(&RoutePeerInfo) -> [Option<Claim>; 2],
    ) -> Self {
        let entries = infos
            .into_iter()
            .filter(|info| info.peer_id != own && reachable(info.peer_id))
            .flat_map(|info| {
                read(info)
                    .into_iter()
                    .flatten()
                    .map(move |claim| (info.peer_id, claim))
            })
            .collect();
        Self { own, entries }
    }

    /// Active and fixed addresses for range inference and occupancy checks.
    pub fn members(&self) -> impl Iterator<Item = IpNet> + '_ {
        self.entries
            .iter()
            .filter(|(_, claim)| claim.kind != Kind::Candidate)
            .map(|(_, claim)| claim.host)
    }

    /// Additional occupied hosts for selection. Only established member
    /// addresses contribute to range inference.
    pub fn candidates(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.entries
            .iter()
            .filter(|(_, claim)| claim.kind == Kind::Candidate)
            .map(|(_, claim)| claim.host.address())
    }

    /// Decide the disposition of the current local automatic addresses,
    /// IPv4 first. Fixed local addresses take the normal conflict path.
    /// Process each family independently. A retained candidate stays blocked
    /// and must be held outside ordinary reselection while its duplicate exists.
    pub fn arbitrate(&self, local: [Option<IpNet>; 2]) -> [Decision; 2] {
        let decide = |net: IpNet| self.for_host(net.address());
        local.map(|host| host.map_or(Decision::Uncontested, decide))
    }

    fn for_host(&self, host: IpAddr) -> Decision {
        let mut decision = Decision::Uncontested;
        for (peer, claim) in &self.entries {
            if claim.host.address() != host {
                continue;
            }
            if claim.kind == Kind::Fixed || *peer < self.own {
                return Decision::Reselect;
            }
            decision = Decision::Retain;
        }
        decision
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(text: &str) -> IpNet {
        IpNet::parse(text).unwrap()
    }

    #[test]
    fn concurrent_joins_keep_the_smallest_peer_in_either_order() {
        let candidate = host("192.0.2.2/29");
        let first = RoutePeerInfo {
            peer_id: 7,
            ..RoutePeerInfo::default()
        };
        let second = RoutePeerInfo {
            peer_id: 19,
            ..RoutePeerInfo::default()
        };
        let read = |_: &RoutePeerInfo| {
            [
                Some(Claim {
                    host: candidate,
                    kind: Kind::Candidate,
                }),
                None,
            ]
        };
        for order in [[&first, &second], [&second, &first]] {
            for (local, expected) in [
                (7, Decision::Retain),
                (11, Decision::Reselect),
                (19, Decision::Reselect),
            ] {
                let claims = AddressClaims::from_infos(local, order, |_| true, read);
                assert_eq!(
                    claims.arbitrate([Some(candidate), None]),
                    [expected, Decision::Uncontested]
                );
            }
        }
    }

    #[test]
    fn active_collision_and_late_fixed_address_are_independent_by_family() {
        let v4 = host("192.0.2.2/29");
        let v6 = host("2001:db8::b/124");
        let mut claims = AddressClaims {
            own: 7,
            entries: vec![(
                19,
                Claim {
                    host: host("192.0.2.2/28"),
                    kind: Kind::Active,
                },
            )],
        };
        let local = [Some(v4), Some(v6)];
        assert_eq!(
            claims.arbitrate(local),
            [Decision::Retain, Decision::Uncontested]
        );
        claims.entries.push((
            23,
            Claim {
                host: v4,
                kind: Kind::Fixed,
            },
        ));
        for _ in 0..2 {
            assert_eq!(
                claims.arbitrate(local),
                [Decision::Reselect, Decision::Uncontested]
            );
            claims.entries.reverse();
        }
        claims.entries.clear();
        assert_eq!(claims.arbitrate(local), [Decision::Uncontested; 2]);
    }

    #[test]
    fn all_reachable_claimants_block_selection_but_only_members_infer_ranges() {
        let infos = [7, 19, 23, 29].map(|peer_id| RoutePeerInfo {
            peer_id,
            ..RoutePeerInfo::default()
        });
        let v4 = host("192.0.2.2/29");
        let v6 = host("2001:db8::b/124");
        let read = |info: &RoutePeerInfo| {
            if info.peer_id == 29 {
                return [
                    None,
                    Some(Claim {
                        host: v6,
                        kind: Kind::Active,
                    }),
                ];
            }
            let kind = if info.peer_id == 7 {
                Kind::Fixed
            } else {
                Kind::Candidate
            };
            [Some(Claim { host: v4, kind }), None]
        };
        let claims = AddressClaims::from_infos(11, &infos, |peer| peer != 7, read);
        assert_eq!(claims.members().collect::<Vec<_>>(), [v6]);
        assert_eq!(
            claims.candidates().collect::<Vec<_>>(),
            [v4.address(), v4.address()]
        );
        assert_eq!(
            claims.arbitrate([Some(v4), None]),
            [Decision::Retain, Decision::Uncontested]
        );
    }
}
