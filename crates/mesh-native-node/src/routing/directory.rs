//! What routing needs to know about the network's members (§§10.3 and 10.7).

use std::net::IpAddr;

use mesh_native_graph::{Lookup, PageAuthority, Prefix, Role, TransitionKind, VerifiedGraph};

use crate::directory::virtual_addresses;
use crate::{GraphDirectory, PeerDirectory};

/// One enabled, unrevoked native member as routing sees it.
#[derive(Clone, Debug)]
pub struct RouteMember {
    pub sign_pub: [u8; 32],
    /// Still accepted while a rotation is in transition (§2.6 point 3).
    pub prev_sign_pub: Option<[u8; 32]>,
    pub role: Role,
    /// The record's enabled advertised prefixes.
    pub advertise: Vec<Prefix>,
    /// `flags.transit` (§13.5).
    pub transit: bool,
}

/// The routing view of the adopted graph. [`GraphDirectory`] is the production
/// one.
pub trait RoutingDirectory {
    fn routing_network(&self) -> [u8; 16];
    /// An enabled native member on a loaded page.
    fn member(&self, node_id: u32) -> Option<RouteMember>;
    /// Whether `prefix` lies in a virtual subnet of another region.
    fn in_other_region_subnet(&self, prefix: &Prefix) -> bool;
    /// Whether `address` is the virtual address of a compatibility-only member.
    fn compatibility_address(&self, address: IpAddr) -> bool;
    /// Members that hold `address`, with the length of what matched: a virtual
    /// address, or an enabled advertised prefix (§10.7 point 2).
    fn owners(&self, address: IpAddr) -> Vec<(u32, u8)>;
}

impl RoutingDirectory for GraphDirectory {
    fn routing_network(&self) -> [u8; 16] {
        PeerDirectory::network_id(self)
    }

    fn member(&self, node_id: u32) -> Option<RouteMember> {
        PeerDirectory::peer(self, node_id)?;
        let snapshot = self.snapshot();
        let Lookup::Present(record) = snapshot.lookup(node_id) else {
            return None;
        };
        let native = record.native.as_ref()?;
        let prev_sign_pub =
            snapshot
                .transitions(node_id)
                .iter()
                .find_map(|transition| match transition.kind {
                    TransitionKind::Rotation {
                        prev_sign_pub,
                        authority,
                        ..
                    } if !snapshot.requires_root()
                        || matches!(authority, PageAuthority::RootSigned) =>
                    {
                        Some(prev_sign_pub)
                    }
                    _ => None,
                });
        Some(RouteMember {
            sign_pub: native.sign_pub,
            prev_sign_pub,
            role: native.role,
            advertise: native.enabled_advertise.clone(),
            transit: record.transit,
        })
    }

    fn in_other_region_subnet(&self, prefix: &Prefix) -> bool {
        let snapshot = self.snapshot();
        let own = snapshot.network_id();
        snapshot
            .regions()
            .iter()
            .filter(|region| region.network_id != *own)
            .any(|region| region.subnets.iter().any(|subnet| subnet.contains(prefix)))
    }

    fn compatibility_address(&self, address: IpAddr) -> bool {
        self.is_compatibility(address)
    }

    fn owners(&self, address: IpAddr) -> Vec<(u32, u8)> {
        let host = if address.is_ipv4() { 32 } else { 128 };
        // Asked per packet: the match comes first, and whether the member
        // counts is read from the set the directory keeps.
        self.snapshot()
            .listed_members()
            .filter_map(|record| {
                let native = record.native.as_ref()?;
                if virtual_addresses(record.vaddr4, record.vaddr6).any(|own| own == address) {
                    return Some((record.node_id, host));
                }
                native
                    .enabled_advertise
                    .iter()
                    .filter(|prefix| prefix.covers(address))
                    .map(|prefix| (record.node_id, prefix.prefix_len()))
                    .max_by_key(|&(_, len)| len)
            })
            .filter(|&(node_id, _)| self.is_active(node_id))
            .collect()
    }
}
