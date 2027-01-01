//! Port mapping on the default gateway: PCP MAP (RFC 6887) with NAT-PMP
//! (RFC 6886) as the fallback (§8.2 point 1). Codec and timers only; the socket
//! is in `portmap_io`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use mesh_native_core::MonoMs;

use super::wire::array;

/// The gateway's port.
pub const PORTMAP_PORT: u16 = 5351;
pub const PORTMAP_CLIENT_PORT: u16 = 5350;
const LIFETIME_SECS: u32 = 3600;
const UDP: u8 = 17;
const PCP_LEN: usize = 60;
const TRIES: u8 = 3;
const FIRST_WAIT_MS: u64 = 250;
/// Before trying both protocols again after neither answered.
const RESTART_MS: u64 = 600_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MappingProtocol {
    Pcp,
    NatPmp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mapping {
    pub external: SocketAddr,
    pub lifetime_secs: u32,
    pub protocol: MappingProtocol,
}

#[derive(Clone, Copy)]
enum Step {
    Pcp,
    /// NAT-PMP: ask for the external address first.
    Address,
    Map(Ipv4Addr),
}

/// One UDP mapping of the protocol's IPv4 listening port.
pub struct MappingClient {
    local: Ipv4Addr,
    port: u16,
    nonce: [u8; 12],
    step: Step,
    sends: u8,
    /// When the next request is due.
    due: MonoMs,
    held: Option<(Mapping, MonoMs)>,
}

impl MappingClient {
    /// `nonce` identifies the mapping to a PCP server and must be random.
    pub fn new(local: Ipv4Addr, port: u16, nonce: [u8; 12]) -> Self {
        Self {
            local,
            port,
            nonce,
            step: Step::Pcp,
            sends: 0,
            due: MonoMs(0),
            held: None,
        }
    }

    pub fn mapping(&self) -> Option<Mapping> {
        self.held.map(|(mapping, _)| mapping)
    }

    pub fn next_deadline(&self) -> MonoMs {
        self.held
            .map_or(self.due, |(_, expires)| expires.min(self.due))
    }

    /// The request to send to the gateway now, if one is due.
    pub fn poll(&mut self, now: MonoMs) -> Option<Vec<u8>> {
        if self.held.is_some_and(|(_, expires)| now >= expires) {
            self.held = None;
        }
        if now < self.due {
            return None;
        }
        if self.sends >= TRIES {
            self.sends = 0;
            self.step = match self.step {
                Step::Pcp => Step::Address,
                Step::Address | Step::Map(_) => {
                    self.step = Step::Pcp;
                    self.due = MonoMs(now.0.saturating_add(RESTART_MS));
                    return None;
                }
            };
        }
        self.due = MonoMs(now.0.saturating_add(FIRST_WAIT_MS << self.sends));
        self.sends += 1;
        Some(match self.step {
            Step::Pcp => self.pcp(LIFETIME_SECS),
            Step::Address => vec![0, 0],
            Step::Map(_) => self.pmp(LIFETIME_SECS),
        })
    }

    /// Processes a datagram from the gateway. True if the mapping changed.
    pub fn receive(&mut self, now: MonoMs, datagram: &[u8]) -> bool {
        match (self.step, datagram) {
            // A server without PCP answers in NAT-PMP's version.
            (Step::Pcp, [0, _, ..]) => {
                self.advance(Step::Address, now);
                false
            }
            (Step::Pcp, [2, 0x81, ..]) => self.on_pcp(now, datagram),
            (Step::Address, [0, 128, 0, 0, ..]) => {
                if let Some(ip) = array::<4>(datagram, 8) {
                    self.advance(Step::Map(Ipv4Addr::from(ip)), now);
                }
                false
            }
            (Step::Map(ip), [0, 129, 0, 0, ..]) => self.on_pmp(now, ip, datagram),
            _ => false,
        }
    }

    /// The request that removes the mapping, sent when leaving.
    pub fn release(&mut self) -> Option<Vec<u8>> {
        let (mapping, _) = self.held.take()?;
        Some(match mapping.protocol {
            MappingProtocol::Pcp => self.pcp(0),
            MappingProtocol::NatPmp => self.pmp(0),
        })
    }

    fn advance(&mut self, step: Step, now: MonoMs) {
        self.step = step;
        self.sends = 0;
        self.due = now;
    }

    fn pcp(&self, lifetime: u32) -> Vec<u8> {
        let mut request = vec![2, 1, 0, 0];
        request.extend_from_slice(&lifetime.to_be_bytes());
        request.extend_from_slice(&self.local.to_ipv6_mapped().octets());
        request.extend_from_slice(&self.nonce);
        request.extend_from_slice(&[UDP, 0, 0, 0]);
        request.extend_from_slice(&self.port.to_be_bytes());
        // No preference for the external port and address.
        request.extend_from_slice(&[0, 0]);
        request.extend_from_slice(&Ipv4Addr::UNSPECIFIED.to_ipv6_mapped().octets());
        request
    }

    fn pmp(&self, lifetime: u32) -> Vec<u8> {
        let mut request = vec![0, 1, 0, 0];
        request.extend_from_slice(&self.port.to_be_bytes());
        let external = if lifetime == 0 { 0 } else { self.port };
        request.extend_from_slice(&external.to_be_bytes());
        request.extend_from_slice(&lifetime.to_be_bytes());
        request
    }

    fn on_pcp(&mut self, now: MonoMs, datagram: &[u8]) -> bool {
        if datagram.len() < PCP_LEN || datagram[24..36] != self.nonce || datagram[36] != UDP {
            return false;
        }
        if array(datagram, 40) != Some(self.port.to_be_bytes()) {
            return false;
        }
        // A refusal leaves the other protocol to try.
        if datagram[3] != 0 {
            self.advance(Step::Address, now);
            return false;
        }
        let (Some(lifetime), Some(port), Some(ip)) = (
            array(datagram, 4),
            array(datagram, 42),
            array::<16>(datagram, 44),
        ) else {
            return false;
        };
        let ip = IpAddr::V6(Ipv6Addr::from(ip)).to_canonical();
        let external = SocketAddr::new(ip, u16::from_be_bytes(port));
        self.hold(
            now,
            external,
            u32::from_be_bytes(lifetime),
            MappingProtocol::Pcp,
        )
    }

    fn on_pmp(&mut self, now: MonoMs, ip: Ipv4Addr, datagram: &[u8]) -> bool {
        if datagram.len() < 16 || array(datagram, 8) != Some(self.port.to_be_bytes()) {
            return false;
        }
        let (Some(port), Some(lifetime)) = (array(datagram, 10), array(datagram, 12)) else {
            return false;
        };
        let external = SocketAddr::new(IpAddr::V4(ip), u16::from_be_bytes(port));
        self.hold(
            now,
            external,
            u32::from_be_bytes(lifetime),
            MappingProtocol::NatPmp,
        )
    }

    /// Renews at half of the granted lifetime, from the external address on for
    /// NAT-PMP so that an address change is seen.
    fn hold(
        &mut self,
        now: MonoMs,
        external: SocketAddr,
        lifetime_secs: u32,
        protocol: MappingProtocol,
    ) -> bool {
        if lifetime_secs == 0 || external.port() == 0 {
            return false;
        }
        let lifetime_ms = u64::from(lifetime_secs.min(LIFETIME_SECS)) * 1000;
        let mapping = Mapping {
            external,
            lifetime_secs,
            protocol,
        };
        let changed = self.held.map(|(held, _)| held.external) != Some(external);
        self.held = Some((mapping, MonoMs(now.0.saturating_add(lifetime_ms))));
        self.step = match protocol {
            MappingProtocol::Pcp => Step::Pcp,
            MappingProtocol::NatPmp => Step::Address,
        };
        self.sends = 0;
        self.due = MonoMs(now.0.saturating_add(lifetime_ms / 2));
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 2);

    #[test]
    fn a_silent_pcp_server_leads_to_nat_pmp() {
        let mut client = MappingClient::new(LOCAL, 4000, [3; 12]);
        let mut now = MonoMs(0);
        for _ in 0..3 {
            assert_eq!(client.poll(now).unwrap().len(), PCP_LEN);
            now = client.next_deadline();
        }
        assert_eq!(client.poll(now), Some(vec![0, 0]));
        let mut address = vec![0, 128, 0, 0, 0, 0, 0, 1];
        address.extend_from_slice(&[11, 1, 1, 1]);
        assert!(!client.receive(now, &address));
        assert_eq!(client.poll(now).unwrap()[..2], [0, 1]);
        let mut mapped = vec![0, 129, 0, 0, 0, 0, 0, 1];
        mapped.extend_from_slice(&[0x0f, 0xa0, 0x13, 0x88, 0, 0, 0x0e, 0x10]);
        assert!(client.receive(now, &mapped));
        let mapping = client.mapping().unwrap();
        assert_eq!(mapping.external, "11.1.1.1:5000".parse().unwrap());
        assert_eq!(client.next_deadline(), MonoMs(now.0 + 1_800_000));
        assert_eq!(client.release().unwrap()[6..], [0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn a_pcp_reply_needs_the_nonce() {
        let mut client = MappingClient::new(LOCAL, 4000, [3; 12]);
        let mut reply = client.poll(MonoMs(0)).unwrap();
        reply[1] = 0x81;
        reply[3] = 0;
        reply[4..8].copy_from_slice(&7200_u32.to_be_bytes());
        reply[8..24].fill(0);
        // The nonce, protocol and internal port stay where the request had them.
        reply[42..44].copy_from_slice(&6000_u16.to_be_bytes());
        reply[44..60].copy_from_slice(&Ipv4Addr::new(11, 2, 2, 2).to_ipv6_mapped().octets());
        let mut forged = reply.clone();
        forged[24] ^= 1;
        assert!(!client.receive(MonoMs(1), &forged));
        assert!(client.receive(MonoMs(1), &reply));
        assert_eq!(client.mapping().unwrap().protocol, MappingProtocol::Pcp);
    }
}
