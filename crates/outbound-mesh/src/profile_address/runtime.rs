//! Automatic addresses on a running node (spec §15.10.3 items 2-5).
//!
//! One [`Runtime::step`] per tick reads the accepted route information,
//! keeps the candidates in the advertisement, and installs the chosen
//! addresses (and so opens Data) only after the synchronization barrier of
//! the current round. Any loss of the conditions takes the addresses back
//! first.

use std::net::IpAddr;
use std::time::Instant;

use super::{
    exact, Acquisition, Addresses, Eligibility, FamilyRequest, Offer, Reason, Routes, StartError,
    Status,
};
use crate::config::NetworkKind;
use crate::net::IpNet;
use crate::node::Node;
use crate::route::arbitration::Decision;
use crate::route::profile::AddressUpdate;

pub struct Runtime {
    /// `None` when acquisition cannot start; Data then stays closed.
    acquisition: Option<Acquisition>,
    automatic: [bool; 2],
    ranges: [Option<IpNet>; 2],
    offer: Option<Offer>,
    /// The claims in the node's advertisement, candidate or active.
    published: Addresses,
}

impl Runtime {
    /// For a node whose settings ask for automatic addresses; `None` for
    /// any other node. Must run before the node opens connections.
    pub fn start(node: &mut Node, now: Instant) -> Option<Self> {
        let settings = node.settings();
        let auto = settings.auto_address.as_ref()?;
        let automatic = [auto.v4.is_some(), auto.v6.is_some()];
        let ranges = [auto.v4, auto.v6].map(|family| family.and_then(|family| family.network));
        let requests = std::array::from_fn(|index| {
            if automatic[index] {
                FamilyRequest::Automatic {
                    range: ranges[index],
                }
            } else {
                FamilyRequest::FixedOrDisabled
            }
        });
        let eligibility = Eligibility {
            profile: settings.kind == NetworkKind::Legacy,
            advertises_subnets: !settings.advertise_subnets.is_empty(),
            gateway: !settings.gateway_groups().is_empty(),
            bridge: settings.external_bridge.is_some(),
            border: settings.region_info.is_some(),
            waypoint_relay: settings.waypoint_relay,
        };
        let state = auto.state_dir.clone().zip(settings.instance_id.clone());
        let acquisition =
            state
                .ok_or(StartError::InvalidIdentity)
                .and_then(|(directory, instance_id)| {
                    Acquisition::new(
                        &directory,
                        &settings.network_name,
                        &instance_id,
                        &eligibility,
                        requests,
                    )
                });
        let mut runtime = Self {
            acquisition: acquisition.ok(),
            automatic,
            ranges,
            offer: None,
            published: [None; 2],
        };
        // No build vouches for legacy neighbours: an unsupported snapshot
        // answer proves nothing (spec §15.10.3 item 5), so only a caller
        // that established I22 scope out of band may call
        // `Node::attest_legacy_snapshots`.
        if !node.enable_profile_sync() {
            runtime.acquisition = None;
        }
        node.install_profile_addresses([None; 2], now);
        node.set_profile_status(Some(runtime.status()));
        Some(runtime)
    }

    pub fn status(&self) -> Status {
        self.acquisition.as_ref().map_or(
            Status::Acquiring {
                reason: Reason::Unavailable,
            },
            Acquisition::status,
        )
    }

    pub fn step(&mut self, node: &mut Node, now: Instant) {
        let status = self.advance(node, now);
        node.set_profile_status(Some(status));
    }

    fn advance(&mut self, node: &mut Node, now: Instant) -> Status {
        let Some(acquisition) = self.acquisition.as_mut() else {
            node.install_profile_addresses([None; 2], now);
            return self.status();
        };
        let claims = node.profile_claims();
        let members: Vec<IpNet> = claims.members().collect();
        let excluded = node.profile_excluded();
        // The addresses offered before this round decide who yields. A
        // candidate we keep is not an obstacle to itself.
        let held = self.offer.as_ref().map_or([None; 2], Offer::addresses);
        let decisions = claims.arbitrate(held);
        let reselect = decisions.contains(&Decision::Reselect);
        let retain = decisions.contains(&Decision::Retain);
        let occupied: Vec<IpAddr> = claims
            .candidates()
            .filter(|address| {
                !held.iter().zip(&decisions).any(|(host, decision)| {
                    *decision == Decision::Retain
                        && host.is_some_and(|host| host.address() == *address)
                })
            })
            .collect();
        let routes = Routes {
            members: &members,
            occupied: &occupied,
            excluded: &excluded,
        };
        let offer = acquisition.refresh(&routes);
        let mine = offer.addresses();
        self.offer = Some(offer.clone());

        // Data closes before anything else changes (item 5, "提交与失效").
        let ready = if node.profile_installed() {
            node.profile_initial_sync_holds()
        } else {
            node.profile_initial_sync_ready()
        };
        if node.profile_installed()
            && (reselect || retain || !ready || acquisition.status() != Status::Ready)
        {
            node.install_profile_addresses([None; 2], now);
            publish(node, self.automatic, self.published, false, now);
            if acquisition.status() == Status::Ready {
                acquisition.invalidate(reselect || retain);
            }
        }
        if !node.profile_installed()
            && exact_all(mine) != exact_all(self.published)
            && publish(node, self.automatic, mine, false, now)
        {
            self.published = mine;
        }

        // Without neighbours the barrier is trivially complete, which item 5
        // allows only for networks the user gave explicitly.
        let explicit = self
            .automatic
            .iter()
            .zip(&self.ranges)
            .all(|(automatic, range)| !automatic || range.is_some());
        if retain {
            return Status::Acquiring {
                reason: Reason::Conflict,
            };
        }
        if !node.has_neighbours() && !explicit {
            return Status::Acquiring {
                reason: Reason::NeedRange,
            };
        }
        let current = exact_all(mine) == exact_all(self.published);
        if !node.profile_installed()
            && current
            && node.profile_initial_sync_ready()
            && acquisition.confirm(&offer, &routes) == Status::Ready
        {
            if let Some(chosen) = acquisition.verified_addresses() {
                node.install_profile_addresses(chosen, now);
                if publish(node, self.automatic, chosen, true, now) {
                    self.published = chosen;
                } else {
                    node.install_profile_addresses([None; 2], now);
                    acquisition.invalidate(false);
                }
            }
        }
        acquisition.status()
    }
}

fn exact_all(addresses: Addresses) -> [Option<(IpAddr, u8)>; 2] {
    addresses.map(exact)
}

/// Advertises the claims of the automatic families; false when the node
/// refused (Profile sync off, identity renewal still pending, bad address).
fn publish(
    node: &mut Node,
    automatic: [bool; 2],
    addresses: Addresses,
    active: bool,
    now: Instant,
) -> bool {
    let updates = std::array::from_fn(|index| match (automatic[index], addresses[index]) {
        (false, _) => AddressUpdate::Keep,
        (true, None) => AddressUpdate::Withdraw,
        (true, Some(host)) if active => AddressUpdate::Active(host),
        (true, Some(host)) => AddressUpdate::Candidate(host),
    });
    matches!(node.update_profile_addresses(updates, now), Ok(true))
}
