//! Enforcement of §4.5 (points 1 to 5 and 7) and §12 on inner IP packets.

use std::net::IpAddr;

use mesh_native_core::MonoMs;
use mesh_native_graph::{private_address, AccessQuery};

use crate::directory::virtual_addresses;
use crate::flow::{FlowKey, FlowRefusal, FlowTable, Origin};
use crate::inner::{parse, Inner, Layer4, Quoted};
use crate::{FlowLimits, LocalPolicy, PeerDirectory, PeerGrant};

/// Why an inner packet was dropped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketDrop {
    /// Not one whole, readable IPv4 or IPv6 packet.
    Malformed,
    /// An address outside the private ranges of §2.4.
    NotPrivate,
    /// A source address the peer may not use.
    Source,
    /// A destination this node does not take packets for.
    Destination,
    /// Outbound only: the destination does not belong to the peer.
    Route,
    /// No rule and no local flow lets it in.
    Denied,
    /// The flow table or the peer's share of it is full.
    FlowFull,
    /// The peer opens flows too fast.
    FlowRate,
    /// This node's own certificate does not fit the graph.
    NoPolicy,
}

const REASONS: usize = 9;

impl From<FlowRefusal> for PacketDrop {
    fn from(refusal: FlowRefusal) -> Self {
        match refusal {
            FlowRefusal::Full => Self::FlowFull,
            FlowRefusal::Rate => Self::FlowRate,
        }
    }
}

/// A checked outbound packet.
#[derive(Clone, Copy, Debug)]
pub struct Outbound {
    peer: u32,
    inner: Inner,
}

/// The packet filter of one node in one network: the checks, the flow table and
/// the drop counters. It performs no I/O and reads no clock.
pub struct AccessFilter {
    flows: FlowTable,
    drops: [u64; REASONS],
}

impl AccessFilter {
    pub fn new(limits: FlowLimits) -> Self {
        Self {
            flows: FlowTable::new(limits),
            drops: [0; REASONS],
        }
    }

    /// How many packets were dropped for `reason`, in either direction.
    pub fn dropped(&self, reason: PacketDrop) -> u64 {
        self.drops[reason as usize]
    }

    /// Flow entries held, counting ones that ended since the last packet.
    pub fn flows(&self) -> usize {
        self.flows.len()
    }

    /// Drops every flow with `peer`, after it lost its authorization or its state.
    pub fn forget(&mut self, peer: u32) {
        self.flows.forget(peer);
    }

    /// Decides whether a packet decrypted in a session with `peer`, authorized
    /// by `grant`, may reach the host.
    pub fn inbound<D: PeerDirectory>(
        &mut self,
        now: MonoMs,
        directory: &D,
        local: Option<&LocalPolicy>,
        (peer, grant): (u32, &PeerGrant),
        packet: &[u8],
    ) -> Result<(), PacketDrop> {
        let result = self.receive(now, directory, local, (peer, grant), packet);
        self.count(result)
    }

    /// Checks a packet this node wants to send to `peer` (§4.5 point 7). Pass
    /// the result to [`Self::track`] when the packet goes out.
    pub fn outbound<D: PeerDirectory>(
        &mut self,
        directory: &D,
        peer: u32,
        packet: &[u8],
    ) -> Result<Outbound, PacketDrop> {
        let result = check_outbound(directory, peer, packet);
        self.count(result)
    }

    /// Registers the connection a checked packet opens, so that the answers may
    /// come back (§12.1). An error means the packet must not be sent.
    pub fn track(&mut self, now: MonoMs, packet: &Outbound) -> Result<(), PacketDrop> {
        let result = self.register(now, packet).map_err(PacketDrop::from);
        self.count(result)
    }

    fn count<T>(&mut self, result: Result<T, PacketDrop>) -> Result<T, PacketDrop> {
        if let Err(reason) = &result {
            let counter = &mut self.drops[*reason as usize];
            *counter = counter.saturating_add(1);
        }
        result
    }

    fn receive<D: PeerDirectory>(
        &mut self,
        now: MonoMs,
        directory: &D,
        local: Option<&LocalPolicy>,
        (peer, grant): (u32, &PeerGrant),
        packet: &[u8],
    ) -> Result<(), PacketDrop> {
        let inner = parse(packet).ok_or(PacketDrop::Malformed)?;
        let local = local.ok_or(PacketDrop::NoPolicy)?;
        let Inner {
            source,
            destination,
            ..
        } = inner;
        // No peer speaks for this node's own address.
        let own = virtual_addresses(local.vaddr4, local.vaddr6).any(|held| held == source);
        let certified = grant.allowed_src.iter().any(|p| p.covers(source));
        if own || !(certified || directory.carries(peer, source)) {
            return Err(PacketDrop::Source);
        }
        if !private_address(source) || !private_address(destination) {
            return Err(PacketDrop::NotPrivate);
        }
        if !takes(directory, local, destination) {
            return Err(PacketDrop::Destination);
        }
        if self.answers(now, peer, &inner) {
            return Ok(());
        }
        let direct = virtual_addresses(grant.vaddr4, grant.vaddr6).any(|held| held == source);
        let query = AccessQuery {
            source,
            destination,
            protocol: inner.layer4.protocol(),
            destination_port: inner.layer4.destination_port(),
            source_groups: &grant.groups,
            destination_groups: &local.groups,
            forwarded: !direct,
        };
        if !directory.access_list().permits(&query) {
            return Err(PacketDrop::Denied);
        }
        match key(peer, &inner, false) {
            // A reply without a request opens nothing.
            Some(_) if matches!(inner.layer4, Layer4::Echo { request: false, .. }) => Ok(()),
            Some(key) => Ok(self.flows.admit(now, key, Origin::Peer)?),
            None => Ok(()),
        }
    }

    /// Whether the packet belongs to something this node started: a reply in a
    /// local flow, or an ICMP error about a packet of any flow with the peer.
    fn answers(&mut self, now: MonoMs, peer: u32, inner: &Inner) -> bool {
        match inner.layer4 {
            Layer4::Error {
                quoted: Some(quoted),
                ..
            } => {
                quoted.source == inner.destination
                    && self.flows.origin(now, &quoted_key(peer, &quoted)).is_some()
            }
            // A new connection is not an answer, whatever ports it picks.
            Layer4::Ports { opens: true, .. } | Layer4::Echo { request: true, .. } => false,
            Layer4::Ports { .. } | Layer4::Echo { .. } => key(peer, inner, false)
                .filter(|key| self.flows.origin(now, key) == Some(Origin::Local))
                .is_some_and(|key| self.flows.refresh(now, &key)),
            Layer4::Error { .. } | Layer4::Other { .. } => false,
        }
    }

    fn register(&mut self, now: MonoMs, packet: &Outbound) -> Result<(), FlowRefusal> {
        let Some(key) = key(packet.peer, &packet.inner, true) else {
            return Ok(());
        };
        let opens = match packet.inner.layer4 {
            Layer4::Ports {
                protocol, opens, ..
            } => opens || protocol != 6,
            Layer4::Echo { request, .. } => request,
            Layer4::Error { .. } | Layer4::Other { .. } => false,
        };
        // The middle of a TCP connection or a reply only keeps a flow alive, so
        // it cannot turn a flow the rules closed into a local one.
        if opens {
            self.flows.admit(now, key, Origin::Local)
        } else {
            self.flows.refresh(now, &key);
            Ok(())
        }
    }
}

/// §4.5 point 4.
fn takes<D: PeerDirectory>(directory: &D, local: &LocalPolicy, destination: IpAddr) -> bool {
    virtual_addresses(local.vaddr4, local.vaddr6).any(|own| own == destination)
        || directory.carries(local.node_id, destination)
        || (local.advertise.iter().any(|p| p.covers(destination))
            && directory.routes(local.node_id, destination))
}

fn check_outbound<D: PeerDirectory>(
    directory: &D,
    peer: u32,
    packet: &[u8],
) -> Result<Outbound, PacketDrop> {
    let inner = parse(packet).ok_or(PacketDrop::Malformed)?;
    if !private_address(inner.source) || !private_address(inner.destination) {
        return Err(PacketDrop::NotPrivate);
    }
    if !directory.routes(peer, inner.destination) {
        return Err(PacketDrop::Route);
    }
    Ok(Outbound { peer, inner })
}

/// The flow a packet belongs to. `sent` says which way it travels.
fn key(peer: u32, inner: &Inner, sent: bool) -> Option<FlowKey> {
    let (protocol, source_port, destination_port, local_echo) = match inner.layer4 {
        Layer4::Ports {
            protocol,
            source,
            destination,
            ..
        } => (protocol, source, destination, false),
        // A request belongs to its sender's side, a reply to the other one.
        Layer4::Echo {
            protocol,
            id,
            request,
        } => (protocol, id, id, request == sent),
        Layer4::Error { .. } | Layer4::Other { .. } => return None,
    };
    let (local, remote, local_port, remote_port) = if sent {
        (
            inner.source,
            inner.destination,
            source_port,
            destination_port,
        )
    } else {
        (
            inner.destination,
            inner.source,
            destination_port,
            source_port,
        )
    };
    Some(FlowKey {
        peer,
        protocol,
        local,
        remote,
        local_port,
        remote_port,
        local_echo,
    })
}

/// The flow of a quoted packet, which left this side for the peer.
fn quoted_key(peer: u32, quoted: &Quoted) -> FlowKey {
    FlowKey {
        peer,
        protocol: quoted.protocol,
        local: quoted.source,
        remote: quoted.destination,
        local_port: quoted.source_port,
        remote_port: quoted.destination_port,
        local_echo: quoted.echo,
    }
}
