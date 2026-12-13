use std::io;
use std::net::IpAddr;

use super::Instance;

impl Instance {
    /// Whether `address` lies in the network's own virtual subnets yet no
    /// member has it, with the member list settled: the driver has no route
    /// for it, so a connection would only wait for its timeout (spec §14.1,
    /// TCP SYN row). Before the list is settled (just after the start, while
    /// route sync converges) the member may simply not be known yet, and
    /// this node's own addresses are never unclaimed.
    pub(crate) fn is_unclaimed(&self, address: IpAddr) -> bool {
        if self.settings.local_addresses().contains(&address) {
            return false;
        }
        let snapshot = self.snapshot.borrow();
        snapshot.view_settled
            && self
                .settings
                .virtual_subnets()
                .iter()
                .any(|subnet| subnet.contains(address))
            && !snapshot
                .members
                .iter()
                .any(|member| member.addresses.contains(&address))
    }
}

/// A virtual address no member has: the engine answers the SYN that dialed
/// it with a host unreachable error instead of waiting for a timeout.
pub(crate) fn unclaimed_address() -> io::Error {
    io::Error::new(
        io::ErrorKind::HostUnreachable,
        "no member of the mesh has this address",
    )
}

#[cfg(test)]
mod tests {
    use super::super::tests::settings;
    use super::super::Snapshot;
    use super::*;
    use crate::driver;

    #[tokio::test]
    async fn a_virtual_address_no_member_has_is_unclaimed() {
        let instance = Instance::new(settings()).unwrap();
        let snapshot = |view_settled| Snapshot {
            members: vec![driver::Member {
                addresses: vec!["10.144.0.7".parse().unwrap()],
                ..Default::default()
            }],
            view_settled,
            ..Default::default()
        };
        let claimed: IpAddr = "10.144.0.7".parse().unwrap();
        let nobody: IpAddr = "10.144.0.99".parse().unwrap();
        let own: IpAddr = "10.144.0.2".parse().unwrap();
        let outside: IpAddr = "192.0.2.1".parse().unwrap();
        // Not settled: the member may not be known yet, so the dial goes on.
        instance.pretend(snapshot(false));
        assert!(!instance.is_unclaimed(nobody));
        instance.pretend(snapshot(true));
        assert!(!instance.is_unclaimed(claimed));
        assert!(instance.is_unclaimed(nobody));
        // This node's own address is never unclaimed.
        assert!(!instance.is_unclaimed(own));
        // Outside the virtual subnets is the routes' business, not this check's.
        assert!(!instance.is_unclaimed(outside));
    }
}
