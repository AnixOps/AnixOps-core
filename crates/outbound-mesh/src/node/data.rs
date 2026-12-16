//! IP delivery and correlation of downstream ICMP errors (§14.1).

use super::*;
use crate::ping::{self, ProbeError, ReplyKey};

const RETURN_LIFETIME: Duration = Duration::from_secs(4);
const RETURN_CAPACITY: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Direction {
    Sent,
    Forwarded,
}

struct ProbeReturn {
    direction: Direction,
    peer: u32,
    key: ReplyKey,
    checksum: u16,
    payload: Vec<u8>,
    deadline: Instant,
}

#[derive(Default)]
pub(super) struct ProbeReturns {
    entries: VecDeque<ProbeReturn>,
}

impl ProbeReturns {
    pub(super) fn expire(&mut self, now: Instant) {
        self.entries.retain(|entry| entry.deadline > now);
    }

    fn remember(
        &mut self,
        direction: Direction,
        peer: u32,
        (key, checksum, payload): (ReplyKey, u16, &[u8]),
        now: Instant,
    ) {
        self.expire(now);
        self.entries
            .retain(|entry| entry.direction != direction || entry.peer != peer || entry.key != key);
        if self.entries.len() < RETURN_CAPACITY {
            self.entries.push_back(ProbeReturn {
                direction,
                peer,
                key,
                checksum,
                payload: payload.to_vec(),
                deadline: now + RETURN_LIFETIME,
            });
        }
    }

    fn matching(
        &self,
        direction: Direction,
        peer: Option<u32>,
        error: &ProbeError<'_>,
        now: Instant,
    ) -> Option<usize> {
        self.entries.iter().position(|entry| {
            entry.direction == direction
                && peer.is_none_or(|peer| entry.peer == peer)
                && entry.deadline > now
                && error.key == entry.key
                && error.matches(entry.checksum, &entry.payload)
        })
    }

    fn finish(&mut self, direction: Direction, peer: u32, packet: &[u8], now: Instant) {
        if self.entries.is_empty() {
            return;
        }
        let index = if let Some((key, payload)) = ping::parse_reply(packet) {
            self.entries.iter().position(|entry| {
                entry.direction == direction
                    && entry.peer == peer
                    && entry.deadline > now
                    && entry.key == key
                    && entry.payload == payload
            })
        } else {
            ping::parse_error(packet)
                .and_then(|error| self.matching(direction, Some(peer), &error, now))
        };
        if let Some(index) = index {
            self.entries.remove(index);
        }
    }
}

impl Node {
    pub(super) fn receive_data(&mut self, from: u32, mut packet: Vec<u8>, now: Instant) {
        if self.bidirectional_return(from, &mut packet, now) {
            return;
        }
        match self.check_mesh_delivery(PeerId(from), &packet) {
            Ok(()) => {
                self.direct.note_traffic(from, now);
                let packet = self.clamp_inbound(from, packet);
                if self.routes.for_backbone(&packet) {
                    self.actions.push_back(Action::ToBackbone(packet));
                } else {
                    self.probe_returns
                        .finish(Direction::Sent, from, &packet, now);
                    self.remember_forwarded_probe(from, &packet, now);
                    self.actions.push_back(Action::Deliver(packet));
                }
            }
            Err(Denied::Spoofed) if self.accept_downstream_error(from, &packet, now) => {
                self.actions.push_back(Action::Deliver(packet));
            }
            Err(_) => self.counters.refused_incoming += 1,
        }
    }

    /// An IP packet from the virtual interface.
    ///
    /// A broadcast or multicast goes to every direct neighbour, addressed
    /// to each of them, and is not relayed further (spec §15.3).
    pub fn send_ip(&mut self, packet: &[u8], now: Instant) -> Result<(), Denied> {
        if self.data_closed() {
            self.counters.refused_outgoing += 1;
            return Err(Denied::NoRoute);
        }
        // Queries to the network's resolver address are answered here and
        // never routed (spec §15.9.2 item 8).
        if let Some(replies) = self.resolver.handle(packet, &self.names, now) {
            self.actions
                .extend(replies.into_iter().map(Action::Deliver));
            return Ok(());
        }
        // Among several advertisers of a subnet the one with the fewest hops
        // is used (spec §15.2, requirement R7); unreachable ones are
        // skipped. The count is fixed to hops, whatever the path policy,
        // so that changing latencies do not move the gateway from packet
        // to packet; the next hop towards it still follows the policy.
        // The paths are only worked out when a subnet destination needs
        // them.
        let paths = std::cell::OnceCell::new();
        let hops = |peer: PeerId| {
            paths
                .get_or_init(|| self.compute_routes(Metric::Hops))
                .get(&peer.0)
                .map(|route: &Route| route.hops)
        };
        let outgoing = match self.routes.classify_outgoing_by(packet, hops) {
            Ok(outgoing) => outgoing,
            Err(Denied::ForeignSource) if self.return_downstream_error(packet, now) => {
                return Ok(());
            }
            Err(denied) => {
                self.counters.refused_outgoing += 1;
                return Err(denied);
            }
        };
        let sent = match outgoing {
            routes::Outgoing::Peer(peer) => self.send_and_track(peer.0, packet, now),
            routes::Outgoing::Neighbours => {
                let mut any = false;
                for neighbour in self.neighbours() {
                    any |= self.originate(neighbour, packet_type::DATA, packet, now);
                }
                any
            }
        };
        if !sent {
            return Err(Denied::NoRoute);
        }
        Ok(())
    }

    fn send_and_track(&mut self, to: u32, packet: &[u8], now: Instant) -> bool {
        if !self.send_data(to, packet, now) {
            return false;
        }
        self.probe_returns
            .finish(Direction::Forwarded, to, packet, now);
        if let Some(request) = ping::parse_request(packet) {
            if !self.is_member_address(request.0.from)
                && self.settings.local_addresses().contains(&request.0.to)
            {
                self.probe_returns
                    .remember(Direction::Sent, to, request, now);
            }
        }
        true
    }

    fn advertises_probe_destination(&self, destination: IpAddr) -> bool {
        self.advertising
            .iter()
            .any(|prefix| prefix.contains(destination))
    }

    fn peer_has_source(&self, peer: u32, source: IpAddr) -> bool {
        self.routes
            .peer(PeerId(peer))
            .is_some_and(|routes| routes.addresses.contains(&source))
    }

    fn remember_forwarded_probe(&mut self, from: u32, packet: &[u8], now: Instant) {
        if self.advertising.is_empty() {
            return;
        }
        if let Some(request) = ping::parse_request(packet) {
            if self.advertises_probe_destination(request.0.from)
                && self.peer_has_source(from, request.0.to)
            {
                self.probe_returns
                    .remember(Direction::Forwarded, from, request, now);
            }
        }
    }

    /// A subnet gateway can return the exact downstream packet to the
    /// member whose request it forwarded. The recorded requester is the
    /// destination of the mesh Data packet.
    fn return_downstream_error(&mut self, packet: &[u8], now: Instant) -> bool {
        let Some(error) = ping::parse_error(packet) else {
            return false;
        };
        if self.is_member_address(error.source)
            || !self.advertises_probe_destination(error.key.from)
        {
            return false;
        }
        let Some(index) = self
            .probe_returns
            .matching(Direction::Forwarded, None, &error, now)
        else {
            return false;
        };
        let peer = self.probe_returns.entries[index].peer;
        if !self.peer_has_source(peer, error.key.to)
            || !self.originate(peer, packet_type::DATA, packet, now)
        {
            return false;
        }
        self.probe_returns.entries.remove(index);
        true
    }

    /// The requester accepts a foreign source only for an error from the
    /// selected advertiser with a matching, unconsumed request.
    fn accept_downstream_error(&mut self, from: u32, packet: &[u8], now: Instant) -> bool {
        let Some(error) = ping::parse_error(packet) else {
            return false;
        };
        if self.is_member_address(error.source) {
            return false;
        }
        let Some(index) = self
            .probe_returns
            .matching(Direction::Sent, Some(from), &error, now)
        else {
            return false;
        };
        let paths = std::cell::OnceCell::new();
        if self.routes.lookup_by(error.key.from, |peer| {
            paths
                .get_or_init(|| self.compute_routes(Metric::Hops))
                .get(&peer.0)
                .map(|route| route.hops)
        }) != Ok(PeerId(from))
            || !self.settings.local_addresses().contains(&error.key.to)
        {
            return false;
        }
        self.probe_returns.entries.remove(index);
        true
    }
}
