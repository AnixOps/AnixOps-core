//! The side of the host that faces a virtual interface: which member an
//! outgoing packet is for, what to route into the interface, and what happens
//! to an arriving packet that this node forwards (§§4.5 and 10.7).

use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::net::IpAddr;

use mesh_native_graph::{Certificate, MemberRecord, Prefix};
use mesh_native_node::{Env, LocalIdentity, PeerDirectory, SendError};

use crate::forward::{addresses, lower_ttl, time_exceeded};
use crate::{Host, Store};

/// This node's virtual addresses, from its certificate.
pub(crate) fn own_addresses(identity: &LocalIdentity) -> Vec<IpAddr> {
    Certificate::decode(&identity.current.certificate)
        .map(|certificate| {
            let fields = certificate.fields();
            virtual_addresses(fields.vaddr4, fields.vaddr6).collect()
        })
        .unwrap_or_default()
}

fn virtual_addresses(v4: [u8; 4], v6: [u8; 16]) -> impl Iterator<Item = IpAddr> {
    let v4 = (v4 != [0; 4]).then(|| IpAddr::from(v4));
    let v6 = (v6 != [0; 16]).then(|| IpAddr::from(v6));
    v4.into_iter().chain(v6)
}

fn enabled_advertise(record: &MemberRecord) -> &[Prefix] {
    record
        .native
        .as_ref()
        .map_or(&[][..], |native| native.enabled_advertise.as_slice())
}

fn route(prefix: &Prefix) -> (IpAddr, u8) {
    let bytes = prefix.address();
    let address = if prefix.family() == 4 {
        IpAddr::from([bytes[0], bytes[1], bytes[2], bytes[3]])
    } else {
        IpAddr::from(*bytes)
    };
    (address, prefix.prefix_len())
}

impl<S: Store> Host<'_, S> {
    /// The member that takes packets for `address`: the owner of the virtual
    /// address, else the advertiser of the longest prefix, else a border or
    /// transit node that carries it. Ties go to the lowest node ID. Only
    /// members on loaded pages are found.
    pub fn destination(&self, address: IpAddr) -> Option<u32> {
        let own = self.manager.node_id();
        let directory = self.manager.directory();
        directory
            .snapshot()
            .active_members()
            .filter(|record| record.node_id != own)
            .filter(|record| directory.routes(record.node_id, address))
            .min_by_key(|record| {
                let exact = virtual_addresses(record.vaddr4, record.vaddr6).any(|v| v == address);
                let longest = enabled_advertise(record)
                    .iter()
                    .filter(|prefix| prefix.covers(address))
                    .map(Prefix::prefix_len)
                    .max();
                (Reverse(exact), Reverse(longest), record.node_id)
            })
            .map(|record| record.node_id)
    }

    /// Sends one packet read from the virtual interface to the member it is
    /// for.
    pub fn send_packet(&mut self, env: &mut Env<'_>, packet: &[u8]) -> Result<(), SendError> {
        let (_, destination) = addresses(packet).ok_or(SendError::Packet)?;
        let node = self.destination(destination).ok_or(SendError::Route)?;
        self.send(env, node, packet)
    }

    /// What the integration routes into the virtual interface, as `(network,
    /// prefix length)`: the other members' addresses and enabled advertised
    /// prefixes, and with a border or transit node what it carries. This
    /// node's own advertisements stay where they are.
    pub fn tunnel_routes(&self) -> Vec<(IpAddr, u8)> {
        let own = self.manager.node_id();
        let directory = self.manager.directory();
        let snapshot = directory.snapshot();
        let mut routes = BTreeSet::new();
        let host = |address: IpAddr| (address, if address.is_ipv4() { 32 } else { 128 });
        for record in snapshot.active_members().filter(|r| r.node_id != own) {
            routes.extend(virtual_addresses(record.vaddr4, record.vaddr6).map(host));
            routes.extend(enabled_advertise(record).iter().map(route));
            let carried = snapshot
                .regions()
                .iter()
                .flat_map(|region| &region.subnets)
                .map(route)
                .filter(|&(address, _)| directory.carries(record.node_id, address));
            routes.extend(carried);
            routes.extend(
                snapshot
                    .compatibility_members()
                    .flat_map(|other| virtual_addresses(other.vaddr4, other.vaddr6))
                    .filter(|&address| directory.carries(record.node_id, address))
                    .map(host),
            );
        }
        routes.into_iter().collect()
    }

    /// An arriving packet as the integration writes it to the interface. One
    /// for another address is forwarded by this node: its TTL goes down, and
    /// one that expires is dropped and answered, within the sender's budget.
    pub(crate) fn arriving(
        &mut self,
        env: &mut Env<'_>,
        peer: u32,
        mut packet: Vec<u8>,
    ) -> Option<Vec<u8>> {
        let (_, destination) = addresses(&packet)?;
        if self.addresses.contains(&destination) || lower_ttl(&mut packet) {
            return Some(packet);
        }
        let own = self
            .addresses
            .iter()
            .find(|own| own.is_ipv4() == destination.is_ipv4())?;
        let answer = time_exceeded(*own, &packet)?;
        if self.errors.admit(env.now, peer) {
            // An error that cannot leave is a lost datagram.
            let _ = self.manager.send(env, peer, &answer);
        }
        None
    }
}
