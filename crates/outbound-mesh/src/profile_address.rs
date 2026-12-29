//! Profile terminal address acquisition (spec §15.10.3).
//!
//! [`Runtime`] drives it on a running node: evidence in, candidates and the
//! installed address out. It only runs for settings accepted by
//! `MeshConfig::validate_profile_auto`; the release path still uses
//! `validate`, which refuses an empty address.

mod private_dir;
mod runtime;
mod select;
mod store;

pub use self::private_dir::ensure_private;
pub use self::runtime::Runtime;

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use serde::Serialize;

use crate::config::valid_instance_id;
use crate::net::IpNet;

use self::store::Store;

/// Whether a network is a user-added Profile and the node can auto-configure.
/// Full and access terminals are both eligible.
#[derive(Default)]
pub struct Eligibility {
    pub profile: bool,
    pub advertises_subnets: bool,
    pub gateway: bool,
    pub bridge: bool,
    pub border: bool,
    pub waypoint_relay: bool,
}

impl Eligibility {
    fn allows_auto(&self) -> bool {
        self.profile
            && !self.advertises_subnets
            && !self.gateway
            && !self.bridge
            && !self.border
            && !self.waypoint_relay
    }
}

#[derive(Clone, Copy)]
pub enum FamilyRequest {
    FixedOrDisabled,
    Automatic { range: Option<IpNet> },
}

/// Only accepted, reachable virtual addresses and candidates are inputs.
/// Subnet advertisements must never be placed in either occupancy list.
pub struct Routes<'a> {
    pub members: &'a [IpNet],
    pub occupied: &'a [IpAddr],
    pub excluded: &'a [IpNet],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    NeedRange,
    AmbiguousRange,
    Exhausted,
    InitialSync,
    Conflict,
    SaveFailed,
    /// No eligible identity or state directory; nothing is chosen.
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Status {
    Acquiring { reason: Reason },
    Ready,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartError {
    Ineligible,
    InvalidIdentity,
    NoAutomaticFamily,
    LoadFailed,
}

/// Automatically selected host addresses with prefixes, IPv4 first.
pub type Addresses = [Option<IpNet>; 2];

/// Associates the synchronization barrier with one candidate revision.
#[derive(Clone)]
pub struct Offer {
    revision: Arc<()>,
    addresses: Addresses,
}

impl Offer {
    pub fn addresses(&self) -> Addresses {
        self.addresses
    }
}

pub struct Acquisition {
    instance_id: String,
    requests: [FamilyRequest; 2],
    store: Store,
    saved: Addresses,
    offer: Offer,
    status: Status,
}

impl Acquisition {
    /// Requests are ordered IPv4 then IPv6. `profile_id` is the persisted ID
    /// of the local Profile entry, distinct from its display name and secret.
    /// The caller provides its private state directory and checks that a fixed
    /// address and an automatic request do not coexist for the same family.
    pub fn new(
        directory: &Path,
        profile_id: &str,
        instance_id: &str,
        eligibility: &Eligibility,
        requests: [FamilyRequest; 2],
    ) -> Result<Self, StartError> {
        if !eligibility.allows_auto() {
            return Err(StartError::Ineligible);
        }
        if profile_id.is_empty() || !valid_instance_id(instance_id) {
            return Err(StartError::InvalidIdentity);
        }
        if requests
            .iter()
            .all(|request| matches!(request, FamilyRequest::FixedOrDisabled))
        {
            return Err(StartError::NoAutomaticFamily);
        }
        let store = Store::new(directory, profile_id, instance_id);
        let saved = store.load().map_err(|_| StartError::LoadFailed)?;
        Ok(Self {
            instance_id: instance_id.to_owned(),
            requests,
            store,
            saved,
            offer: Offer {
                revision: Arc::new(()),
                addresses: [None; 2],
            },
            status: Status::Acquiring {
                reason: Reason::InitialSync,
            },
        })
    }

    pub fn status(&self) -> Status {
        self.status
    }

    /// Only available after the current offer was checked and saved. The
    /// caller must also complete interface installation before opening Data.
    pub fn verified_addresses(&self) -> Option<Addresses> {
        (self.status == Status::Ready).then_some(self.offer.addresses)
    }

    /// Revoke readiness before a session/neighbor change or address conflict.
    /// The selector may keep valid candidates for the next round.
    pub fn invalidate(&mut self, conflict: bool) {
        self.offer.revision = Arc::new(());
        self.status = Status::Acquiring {
            reason: if conflict {
                Reason::Conflict
            } else {
                Reason::InitialSync
            },
        };
    }

    /// Recompute candidates with current routes and local route exclusions.
    /// An offer can include a candidate for only one of the requested families.
    pub fn refresh(&mut self, routes: &Routes<'_>) -> Offer {
        if self
            .offer
            .addresses
            .into_iter()
            .flatten()
            .any(|candidate| routes.occupies(candidate.address()))
        {
            self.invalidate(true);
        }
        let selected = std::array::from_fn(|index| self.select_family(index, routes));
        self.apply_selection(selected);
        self.offer.clone()
    }

    /// Called after the synchronization barrier for this offer. The caller
    /// must bind its evidence to the current sessions and route information.
    pub fn confirm(&mut self, offer: &Offer, routes: &Routes<'_>) -> Status {
        self.refresh(routes);
        self.commit_offer(offer);
        self.status
    }

    fn select_family(&self, index: usize, routes: &Routes<'_>) -> Result<Option<IpNet>, Reason> {
        let FamilyRequest::Automatic { range } = self.requests[index] else {
            return Ok(None);
        };
        let select = |preferred| {
            select::select(
                index == 0,
                range,
                routes.members,
                routes.occupied,
                routes.excluded,
                preferred,
                &self.instance_id,
            )
        };
        let current = self.offer.addresses[index];
        let saved = self.saved[index];
        let selected = select(current.or(saved))?;
        if saved.is_some() && current.is_some_and(|net| net.address() != selected.address()) {
            select(saved).map(Some)
        } else {
            Ok(Some(selected))
        }
    }

    fn apply_selection(&mut self, selected: [Result<Option<IpNet>, Reason>; 2]) {
        let addresses = selected.map(|result| result.ok().flatten());
        let changed = addresses.map(exact) != self.offer.addresses.map(exact);
        if changed {
            self.offer.addresses = addresses;
            self.invalidate(matches!(
                self.status,
                Status::Acquiring {
                    reason: Reason::Conflict,
                }
            ));
        }
        if let Some(reason) = selected.into_iter().find_map(Result::err) {
            self.status = Status::Acquiring { reason };
        }
    }

    fn commit_offer(&mut self, offer: &Offer) {
        if self.status == Status::Ready || !Arc::ptr_eq(&offer.revision, &self.offer.revision) {
            return;
        }
        let addresses = self.offer.addresses;
        if self
            .requests
            .iter()
            .zip(addresses)
            .any(|(request, address)| {
                matches!(request, FamilyRequest::Automatic { .. }) && address.is_none()
            })
        {
            return;
        }
        let saved = std::array::from_fn(|index| addresses[index].or(self.saved[index]));
        self.status = match self.store.save(saved) {
            Ok(()) => {
                self.saved = saved;
                Status::Ready
            }
            Err(_) => Status::Acquiring {
                reason: Reason::SaveFailed,
            },
        };
    }
}

/// Records the fixed addresses (IPv4, IPv6) this device runs a user-added
/// network with, where the automatic selection looks for the last address: a
/// later switch to automatic keeps them while they are free (spec §15.10.3
/// item 3). A family without a fixed address keeps what was saved for it.
#[cfg(any(feature = "outbound", test))]
pub(crate) fn remember_fixed(
    directory: &Path,
    profile_id: &str,
    instance_id: &str,
    fixed: Addresses,
) -> std::io::Result<()> {
    if fixed == [None; 2] {
        return Ok(());
    }
    let store = Store::new(directory, profile_id, instance_id);
    // A damaged record is replaced; one that cannot be read now is left alone.
    let saved = match store.load() {
        Ok(saved) => saved,
        Err(error) if error.kind() == std::io::ErrorKind::InvalidData => [None; 2],
        Err(error) => return Err(error),
    };
    let next = std::array::from_fn(|index| fixed[index].or(saved[index]));
    if next.map(exact) == saved.map(exact) {
        return Ok(());
    }
    store.save(next)
}

impl Routes<'_> {
    fn occupies(&self, host: IpAddr) -> bool {
        self.occupied.contains(&host) || self.members.iter().any(|net| net.address() == host)
    }
}

fn exact(address: Option<IpNet>) -> Option<(IpAddr, u8)> {
    address.map(|net| (net.address(), net.prefix()))
}

#[cfg(test)]
mod tests {
    use super::store::tests::TestDirectory;
    use super::*;

    fn start(directory: &Path) -> Acquisition {
        Acquisition::new(
            directory,
            "sample-profile",
            "device-a",
            &Eligibility {
                profile: true,
                ..Eligibility::default()
            },
            [FamilyRequest::Automatic { range: None }; 2],
        )
        .unwrap()
    }

    #[test]
    fn only_ordinary_profile_terminals_are_eligible() {
        for excluded_field in 0..=6 {
            let eligibility = Eligibility {
                profile: excluded_field != 0,
                advertises_subnets: excluded_field == 1,
                gateway: excluded_field == 2,
                bridge: excluded_field == 3,
                border: excluded_field == 4,
                waypoint_relay: excluded_field == 5,
            };
            assert_eq!(eligibility.allows_auto(), excluded_field == 6);
        }
    }

    #[test]
    fn only_a_current_complete_offer_can_be_saved() {
        let directory = TestDirectory::new();
        let mut acquisition = start(&directory.0);
        // Direct state transitions use documentation hosts. The production
        // selector applies the intranet range rules before this step.
        let v4 = IpNet::parse("192.0.2.3/29");
        let v6 = IpNet::parse("2001:db8::b/124");
        acquisition.apply_selection([Ok(v4), Err(Reason::NeedRange)]);
        acquisition.commit_offer(&acquisition.offer.clone());
        assert_eq!(
            acquisition.status(),
            Status::Acquiring {
                reason: Reason::NeedRange,
            }
        );
        assert!(acquisition.verified_addresses().is_none());

        acquisition.apply_selection([Ok(v4), Ok(v6)]);
        let stale = acquisition.offer.clone();
        acquisition.invalidate(false);
        acquisition.commit_offer(&stale);
        assert!(acquisition.verified_addresses().is_none());

        let stale = acquisition.offer.clone();
        let v4 = IpNet::parse("192.0.2.4/29");
        acquisition.apply_selection([Ok(v4), Ok(v6)]);
        acquisition.commit_offer(&stale);
        assert!(acquisition.verified_addresses().is_none());
        acquisition.commit_offer(&acquisition.offer.clone());
        assert_eq!(acquisition.status(), Status::Ready);
        assert_eq!(start(&directory.0).saved.map(exact), [v4, v6].map(exact));
    }

    #[test]
    fn save_failure_keeps_data_closed() {
        let directory = TestDirectory::new();
        let mut acquisition = start(&directory.0.join("missing"));
        acquisition.apply_selection([
            Ok(IpNet::parse("192.0.2.3/29")),
            Ok(IpNet::parse("2001:db8::b/124")),
        ]);
        acquisition.commit_offer(&acquisition.offer.clone());
        assert_eq!(
            acquisition.status(),
            Status::Acquiring {
                reason: Reason::SaveFailed,
            }
        );
        assert!(acquisition.verified_addresses().is_none());
    }

    #[test]
    fn a_fixed_address_is_preferred_after_switching_to_automatic() {
        let directory = TestDirectory::new();
        let fixed = IpNet::parse("10.144.1.187/24").unwrap();
        remember_fixed(
            &directory.0,
            "sample-profile",
            "device-a",
            [Some(fixed), None],
        )
        .unwrap();
        // The other family is recorded on its own; a run without a fixed address of a family leaves it saved.
        let v6 = IpNet::parse("fd00:144::187/64").unwrap();
        remember_fixed(&directory.0, "sample-profile", "device-a", [None, Some(v6)]).unwrap();
        remember_fixed(&directory.0, "sample-profile", "device-a", [None; 2]).unwrap();
        let mut acquisition = start(&directory.0);
        let members = [IpNet::parse("10.144.1.1/24").unwrap()];
        let offer = acquisition.refresh(&Routes {
            members: &members,
            occupied: &[],
            excluded: &[],
        });
        assert_eq!(
            offer.addresses()[0].map(|net| net.address()),
            Some(fixed.address())
        );
        assert_eq!(
            acquisition.saved.map(exact),
            [exact(Some(fixed)), exact(Some(v6))]
        );
    }
}
