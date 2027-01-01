//! Access rule data model, encoding and matching (§12.2). Enforcement, the flow
//! table included, belongs to the caller.

use std::net::IpAddr;

use crate::wire::{ascending, Reader};
use crate::{GraphError, Prefix};

const MAX_GROUPS: usize = 8;
const MAX_PREFIXES: usize = 4;
const MAX_PORT_RANGES: usize = 4;
pub(crate) const MAX_RULES: u16 = 512;
/// The reserved source group of packets that enter from the backbone (§12.2).
pub const BACKBONE_GROUP: u16 = 0xffff;

const PROTOCOL_ICMP: u8 = 1;
const PROTOCOL_ICMPV6: u8 = 58;
/// Router and neighbour solicitation, advertisement and redirect.
const NEIGHBOUR_DISCOVERY: std::ops::RangeInclusive<u8> = 133..=137;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Allow,
    Deny,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rule {
    pub action: Action,
    /// 0 any, 1 ICMP, 6 TCP, 17 UDP.
    pub protocol: u8,
    pub forwarded_ok: bool,
    /// Empty lists mean "any".
    pub src_groups: Vec<u16>,
    pub dst_groups: Vec<u16>,
    pub src_prefixes: Vec<Prefix>,
    pub dst_prefixes: Vec<Prefix>,
    /// Inclusive destination port ranges.
    pub ports: Vec<(u16, u16)>,
}

/// What the rules see of one inner IP packet.
#[derive(Clone, Copy, Debug)]
pub struct AccessQuery<'a> {
    pub source: IpAddr,
    pub destination: IpAddr,
    /// The IP protocol number; `None` if a fragment does not show it.
    pub protocol: Option<u8>,
    /// `None` without a TCP or UDP header, as in a later fragment.
    pub destination_port: Option<u16>,
    /// The ICMP or ICMPv6 message type; `None` for other packets and later
    /// fragments.
    pub icmp_type: Option<u8>,
    /// The session peer's certificate groups, or [`BACKBONE_GROUP`] alone.
    pub source_groups: &'a [u16],
    /// This node's certificate groups.
    pub destination_groups: &'a [u16],
    /// The packet arrived through a forwarder: its source is not the session
    /// peer's own virtual address.
    pub forwarded: bool,
}

impl Rule {
    /// Whether the rule decides `query`. Where a packet hides what a rule asks
    /// about, a deny rule matches and an allow rule does not. `forwarded_ok`
    /// limits allow rules only.
    pub fn matches(&self, query: &AccessQuery<'_>) -> bool {
        let prefix = |list: &[Prefix], address| {
            list.is_empty() || list.iter().any(|prefix| prefix.covers(address))
        };
        (!query.forwarded || self.forwarded_ok || self.action == Action::Deny)
            && self.matches_protocol(query)
            && group_matches(&self.src_groups, query.source_groups)
            && group_matches(&self.dst_groups, query.destination_groups)
            && prefix(&self.src_prefixes, query.source)
            && prefix(&self.dst_prefixes, query.destination)
            && self.matches_port(query.destination_port)
    }

    /// `ICMP` covers both ICMP versions, but never allows neighbour discovery.
    fn matches_protocol(&self, query: &AccessQuery<'_>) -> bool {
        let deny = self.action == Action::Deny;
        match (self.protocol, query.protocol) {
            (0, _) => true,
            (_, None) => deny,
            (PROTOCOL_ICMP, Some(PROTOCOL_ICMP)) => query.destination.is_ipv4(),
            (PROTOCOL_ICMP, Some(PROTOCOL_ICMPV6)) => {
                let discovery = query
                    .icmp_type
                    .is_some_and(|kind| NEIGHBOUR_DISCOVERY.contains(&kind));
                query.destination.is_ipv6() && (deny || !discovery)
            }
            (wanted, Some(found)) => wanted == found,
        }
    }

    fn matches_port(&self, port: Option<u16>) -> bool {
        if self.ports.is_empty() {
            return true;
        }
        match port {
            Some(port) => self
                .ports
                .iter()
                .any(|&(low, high)| (low..=high).contains(&port)),
            None => self.action == Action::Deny,
        }
    }
}

/// A certificate without groups is in the reserved group 0 (§12.2).
fn group_matches(wanted: &[u16], held: &[u16]) -> bool {
    let held: &[u16] = if held.is_empty() { &[0] } else { held };
    wanted.is_empty() || wanted.iter().any(|group| held.contains(group))
}

/// Rules in first-match order. A graph without an ACL page denies by default.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AccessList {
    pub default_allow: bool,
    pub rules: Vec<Rule>,
}

impl AccessList {
    /// The decision of the first matching rule. Without one, only a direct
    /// packet can be let through by `default_allow`.
    pub fn permits(&self, query: &AccessQuery<'_>) -> bool {
        match self.rules.iter().find(|rule| rule.matches(query)) {
            Some(rule) => rule.action == Action::Allow,
            None => self.default_allow && !query.forwarded,
        }
    }
}

pub(crate) fn decode_rule(body: &mut Reader<'_>) -> Result<Rule, GraphError> {
    let action = match body.u8()? {
        0 => Action::Allow,
        1 => Action::Deny,
        _ => return Err(GraphError::Record),
    };
    let protocol = body.u8()?;
    let flags = body.u8()?;
    if !matches!(protocol, 0 | 1 | 6 | 17) || flags > 1 {
        return Err(GraphError::Record);
    }
    let rule = Rule {
        action,
        protocol,
        forwarded_ok: flags == 1,
        src_groups: decode_groups(body)?,
        dst_groups: decode_groups(body)?,
        src_prefixes: body.prefixes(MAX_PREFIXES)?,
        dst_prefixes: body.prefixes(MAX_PREFIXES)?,
        ports: decode_ports(body)?,
    };
    let has_ports = matches!(rule.protocol, 6 | 17);
    if (!has_ports && !rule.ports.is_empty()) || (rule.forwarded_ok && rule.src_prefixes.is_empty())
    {
        return Err(GraphError::Record);
    }
    Ok(rule)
}

fn decode_groups(body: &mut Reader<'_>) -> Result<Vec<u16>, GraphError> {
    let count = body.count(MAX_GROUPS)?;
    let mut groups = Vec::with_capacity(count);
    for _ in 0..count {
        let group = body.u16()?;
        ascending(&groups, &group)?;
        groups.push(group);
    }
    Ok(groups)
}

fn decode_ports(body: &mut Reader<'_>) -> Result<Vec<(u16, u16)>, GraphError> {
    let count = body.count(MAX_PORT_RANGES)?;
    let mut ports = Vec::with_capacity(count);
    for _ in 0..count {
        let range = (body.u16()?, body.u16()?);
        if range.0 > range.1 {
            return Err(GraphError::Record);
        }
        ascending(&ports, &range)?;
        ports.push(range);
    }
    Ok(ports)
}
