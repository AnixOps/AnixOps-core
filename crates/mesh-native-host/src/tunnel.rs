//! The side of the host that faces a virtual interface: which member an
//! outgoing packet is for, what to route into the interface, and what happens
//! to an arriving packet that this node forwards (§§4.5 and 10.7).

use std::collections::BTreeSet;
use std::net::IpAddr;

use mesh_native_graph::{Certificate, MemberRecord, Prefix};
use mesh_native_node::{Env, LocalIdentity, PeerDirectory, SendError};

use crate::forward::{addresses, lower_ttl, time_exceeded};
use crate::graph::route_env;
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
    /// address, else the longest match among the advertised prefixes and what
    /// border and transit nodes announce, the nearest one on a tie (§10.7
    /// point 2). `None` also if that is this node itself. Only members on
    /// loaded pages are found.
    pub fn destination(&self, env: &Env<'_>, address: IpAddr) -> Option<u32> {
        self.router
            .lookup_address(&route_env(&self.manager, env), address)
            .filter(|&node| node != self.manager.node_id())
    }

    /// Sends one packet read from the virtual interface to the member it is
    /// for.
    pub fn send_packet(&mut self, env: &mut Env<'_>, packet: &[u8]) -> Result<(), SendError> {
        let (_, destination) = addresses(packet).ok_or(SendError::Packet)?;
        let node = self.destination(env, destination).ok_or(SendError::Route)?;
        self.send(env, node, packet)
    }

    /// What the integration routes into the virtual interface, as `(network,
    /// prefix length)`: the other members' addresses and enabled advertised
    /// prefixes, and with a border or transit node what it carries. What this
    /// node advertises or carries itself stays where it is, also when another
    /// member has the same prefix: its route would take this node's own
    /// network into the tunnel.
    pub fn tunnel_routes(&self) -> Vec<(IpAddr, u8)> {
        let own = self.manager.node_id();
        let directory = self.manager.directory();
        let snapshot = directory.snapshot();
        let host = |address: IpAddr| (address, if address.is_ipv4() { 32 } else { 128 });
        let mut routes = BTreeSet::new();
        let mut kept = BTreeSet::new();
        let mut transit = false;
        for record in snapshot.active_members() {
            let advertised = enabled_advertise(record).iter().map(route);
            if record.node_id == own {
                kept.extend(advertised);
                continue;
            }
            routes.extend(virtual_addresses(record.vaddr4, record.vaddr6).map(host));
            routes.extend(advertised);
            transit |= record.transit;
            let carried = snapshot
                .regions()
                .iter()
                .flat_map(|region| &region.subnets)
                .map(route)
                .filter(|&(address, _)| {
                    directory.carries(record.node_id, address) && !directory.carries(own, address)
                });
            routes.extend(carried);
        }
        if transit {
            let compatible = snapshot
                .compatibility_members()
                .flat_map(|record| virtual_addresses(record.vaddr4, record.vaddr6))
                .filter(|&address| !directory.carries(own, address))
                .map(host);
            routes.extend(compatible);
        }
        routes.difference(&kept).copied().collect()
    }

    /// An arriving packet as the integration writes it to the interface. One
    /// for another address is forwarded by this node: its TTL goes down, and
    /// one that expires is dropped and answered, within the sender's budget.
    /// One that would go back to `peer` is dropped.
    pub(crate) fn arriving(
        &mut self,
        env: &mut Env<'_>,
        peer: u32,
        mut packet: Vec<u8>,
    ) -> Option<Vec<u8>> {
        let (_, destination) = addresses(&packet)?;
        if self.addresses.contains(&destination) {
            return Some(packet);
        }
        // What this node carries itself leaves on the other side.
        let directory = self.manager.directory();
        if !directory.carries(self.manager.node_id(), destination)
            && self.destination(env, destination) == Some(peer)
        {
            return None;
        }
        if lower_ttl(&mut packet) {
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
