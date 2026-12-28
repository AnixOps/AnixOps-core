//! What the Profile address controller needs from the node (spec §15.10.3):
//! evidence, installing or withdrawing the chosen addresses, and the Data
//! gate. The decisions are in [`crate::profile_address::runtime`].

use super::*;
use crate::profile_address::{Runtime, Status};
use crate::route::arbitration::AddressClaims;

impl Node {
    /// Valid claims of reachable members, from accepted route information.
    pub fn profile_claims(&self) -> AddressClaims {
        AddressClaims::from_sync(&self.sync)
    }

    /// Networks of this machine that a chosen address must not fall into
    /// (spec §15.4).
    pub fn profile_excluded(&self) -> Vec<IpNet> {
        self.local_networks
            .iter()
            .chain(&self.other_claims)
            .chain(&self.foreign_routes)
            .copied()
            .collect()
    }

    /// This node's virtual addresses with prefixes, IPv4 first. A family
    /// that still waits for its automatic address has none.
    pub fn own_networks(&self) -> Vec<IpNet> {
        let mut own = Vec::new();
        if !self.settings.auto_pending(true) {
            own.push(self.settings.address);
        }
        own.extend(self.settings.address_v6);
        own
    }

    /// The addresses shown for a member whose accepted ones are `accepted`.
    /// While this node still chooses its own address of a family, the route
    /// table has no subnet to check members' addresses against and refuses
    /// them all, so what they advertise is shown. For display only: Data
    /// stays closed until the address is installed (§15.10.3 item 5).
    pub fn shown_addresses(&self, peer: u32, accepted: Vec<IpAddr>) -> Vec<IpAddr> {
        let Some(info) = self.peer_info(peer).filter(|_| self.data_closed()) else {
            return accepted;
        };
        let shown = |address: &IpAddr| self.routes.admit_scope(*address).is_ok();
        let ipv4 = info.ipv4.map(IpAddr::V4);
        let ipv4 = ipv4.filter(|_| self.settings.auto_pending(true));
        let ipv6 = info.ipv6.map(|(address, _)| IpAddr::V6(address));
        let ipv6 = ipv6.filter(|_| self.settings.auto_pending(false));
        ipv4.into_iter()
            .filter(shown)
            .chain(accepted)
            .chain(ipv6.into_iter().filter(shown))
            .collect()
    }

    /// Whether any direct connection is up.
    pub fn has_neighbours(&self) -> bool {
        !self.neighbours().is_empty()
    }

    /// Whether Data is held back: a family the kernel chooses has no
    /// installed address yet (§15.10.3 item 5).
    pub fn data_closed(&self) -> bool {
        self.settings.auto_pending(true) || self.settings.auto_pending(false)
    }

    /// Whether every automatic family has its address installed.
    pub fn profile_installed(&self) -> bool {
        self.settings.auto_address.is_some() && !self.data_closed()
    }

    /// Closes or opens the data plane by taking away or installing the
    /// automatic addresses, IPv4 first; withdrawal drops what was queued
    /// for the old addresses.
    pub fn install_profile_addresses(&mut self, chosen: [Option<IpNet>; 2], now: Instant) {
        if self.settings.auto_address.is_none() {
            return;
        }
        self.settings.set_auto_addresses(chosen);
        self.routes.set_own_addresses(&self.settings);
        if chosen.iter().all(Option::is_none) {
            self.actions
                .retain(|action| !matches!(action, Action::Deliver(_)));
        }
        self.refresh_routes_now(now);
        self.refresh_names();
    }

    /// Starts choosing the addresses the settings ask for; call once, before
    /// the first connection.
    pub fn start_profile_addresses(&mut self, now: Instant) {
        self.profile_sync.runtime = Runtime::start(self, now);
        // A fixed-address member of a Profile network still serves the
        // snapshot, so automatic neighbours behind it can start. Builds
        // without the feature behave as before.
        if self.profile_sync.runtime.is_none() && cfg!(feature = "profile-auto-address") {
            self.serve_profile_snapshots();
        }
    }

    pub(super) fn drive_profile_addresses(&mut self, now: Instant) {
        if let Some(mut runtime) = self.profile_sync.runtime.take() {
            runtime.step(self, now);
            self.profile_sync.runtime = Some(runtime);
        }
    }

    /// The state the status reports; set by the controller.
    pub fn set_profile_status(&mut self, status: Option<Status>) {
        self.profile_sync.status = status;
    }

    pub fn profile_status(&self) -> Option<Status> {
        self.profile_sync.status
    }
}
