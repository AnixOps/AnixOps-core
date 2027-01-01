//! Access rule data model and encoding (§12.2). Matching is not implemented here.

use crate::wire::Reader;
use crate::{GraphError, Prefix};

const MAX_GROUPS: usize = 8;
const MAX_PREFIXES: usize = 4;
const MAX_PORT_RANGES: usize = 4;
pub(crate) const MAX_RULES: u16 = 512;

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

/// Rules in first-match order. A graph without an ACL page denies by default.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AccessList {
    pub default_allow: bool,
    pub rules: Vec<Rule>,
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
        if groups.contains(&group) {
            return Err(GraphError::Order);
        }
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
        if ports.contains(&range) {
            return Err(GraphError::Order);
        }
        ports.push(range);
    }
    Ok(ports)
}
