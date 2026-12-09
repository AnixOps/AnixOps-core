//! What this machine already reaches without the mesh, with the interface it
//! belongs to (spec §15.4, 与其他组网软件共存): the sources an advertised
//! subnet may overlap. The decision to keep an overlapping subnet local is
//! made from the plain networks ([`crate::node::Node::set_local_networks`],
//! [`crate::node::Node::set_foreign_routes`]); the sources only name the
//! cause for the status (`subnets[].overlapSource`).

use std::net::IpAddr;
use std::sync::Arc;

use serde_json::{json, Value};

use crate::IpNet;

/// What kind of thing on another interface an advertised subnet overlaps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceKind {
    /// The network of an address of another interface.
    InterfaceAddress,
    /// A route another interface carries (another mesh program's).
    Route,
}

impl SourceKind {
    fn name(self) -> &'static str {
        match self {
            Self::InterfaceAddress => "interface_address",
            Self::Route => "route",
        }
    }
}

/// One network or route of another interface of this machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostSource {
    pub kind: SourceKind,
    /// The interface's name (on Windows its alias), or its index when no
    /// name was read.
    pub interface: String,
    pub prefix: IpNet,
}

/// Reads the sources of this machine's other interfaces, leaving out the
/// interface that carries any of the given addresses (the tunnel's own);
/// `None` when they cannot be read. A blocking call. The routes among them
/// are the ones [`crate::node::Node::set_foreign_routes`] takes.
pub type HostReader = Arc<dyn Fn(&[IpAddr]) -> Option<Vec<HostSource>> + Send + Sync>;

/// The routes among `sources`, as plain networks.
pub fn routes(sources: &[HostSource]) -> Vec<IpNet> {
    let mut found: Vec<IpNet> = sources
        .iter()
        .filter(|source| source.kind == SourceKind::Route)
        .map(|source| source.prefix.trunc())
        .collect();
    found.sort();
    found.dedup();
    found
}

/// The source that explains why `subnet` stays local: the most specific
/// prefix that overlaps it, then the smaller interface name. With
/// `local_overlap` (an interface network of this machine holds it) the
/// addresses come first, otherwise only routes count: a route is the cause
/// only when no interface network overlaps.
pub fn overlap_source<'a>(
    subnet: &IpNet,
    local_overlap: bool,
    sources: &'a [HostSource],
) -> Option<&'a HostSource> {
    let pick = |kind: SourceKind| {
        sources
            .iter()
            .filter(|source| source.kind == kind && source.prefix.overlaps(subnet))
            .min_by(|a, b| {
                b.prefix
                    .prefix()
                    .cmp(&a.prefix.prefix())
                    .then_with(|| a.interface.cmp(&b.interface))
            })
    };
    if local_overlap {
        pick(SourceKind::InterfaceAddress).or_else(|| pick(SourceKind::Route))
    } else {
        pick(SourceKind::Route)
    }
}

/// `subnets[].overlapSource`: `null` unless the subnet overlaps something of
/// this machine and a source was read for it.
pub fn overlap_source_value(
    subnet: &IpNet,
    overlaps: bool,
    local_overlap: bool,
    sources: &[HostSource],
) -> Value {
    if !overlaps {
        return Value::Null;
    }
    overlap_source(subnet, local_overlap, sources).map_or(Value::Null, |source| {
        json!({
            "kind": source.kind.name(),
            "interface": source.interface,
            "prefix": source.prefix.trunc().to_string(),
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(text: &str) -> IpNet {
        IpNet::parse(text).unwrap()
    }

    fn source(kind: SourceKind, interface: &str, prefix: &str) -> HostSource {
        HostSource {
            kind,
            interface: interface.into(),
            prefix: net(prefix),
        }
    }

    #[test]
    fn the_most_specific_overlapping_source_is_named() {
        let sources = [
            source(SourceKind::Route, "Tailscale", "100.64.0.0/10"),
            source(SourceKind::Route, "Tailscale", "100.76.1.2/32"),
            source(SourceKind::Route, "Other", "100.64.0.0/10"),
        ];
        let found = overlap_source(&net("100.64.0.0/16"), false, &sources).unwrap();
        // The /32 does not overlap the /16; the /10s do, the name breaks the tie.
        assert_eq!(found.interface, "Other");
        let found = overlap_source(&net("100.76.0.0/16"), false, &sources).unwrap();
        assert_eq!(found.prefix, net("100.76.1.2/32"));
        assert!(overlap_source(&net("10.100.0.0/24"), false, &sources).is_none());
    }

    #[test]
    fn addresses_come_first_for_a_local_overlap_and_routes_alone_otherwise() {
        let sources = [
            source(SourceKind::Route, "Tailscale", "100.64.0.0/10"),
            source(SourceKind::InterfaceAddress, "WLAN", "100.65.0.0/16"),
        ];
        let subnet = net("100.65.4.0/24");
        let local = overlap_source(&subnet, true, &sources).unwrap();
        assert_eq!(
            (local.kind, local.interface.as_str()),
            (SourceKind::InterfaceAddress, "WLAN")
        );
        let foreign = overlap_source(&subnet, false, &sources).unwrap();
        assert_eq!(
            (foreign.kind, foreign.interface.as_str()),
            (SourceKind::Route, "Tailscale")
        );
        // A local overlap without a read address falls back to a route.
        let only_route = &sources[..1];
        assert_eq!(
            overlap_source(&subnet, true, only_route).unwrap().interface,
            "Tailscale"
        );
    }

    #[test]
    fn the_status_value_is_null_without_an_overlap_or_a_source() {
        let sources = [source(SourceKind::Route, "Tailscale", "100.64.0.0/10")];
        assert_eq!(
            overlap_source_value(&net("100.64.0.0/16"), false, false, &sources),
            Value::Null
        );
        assert_eq!(
            overlap_source_value(&net("10.0.0.0/24"), true, true, &sources),
            Value::Null
        );
        assert_eq!(
            overlap_source_value(&net("100.64.0.0/16"), true, false, &sources),
            json!({"kind": "route", "interface": "Tailscale", "prefix": "100.64.0.0/10"})
        );
    }

    #[test]
    fn routes_are_listed_once_without_addresses() {
        let sources = [
            source(SourceKind::Route, "A", "100.64.0.0/10"),
            source(SourceKind::Route, "B", "100.64.0.0/10"),
            source(SourceKind::InterfaceAddress, "C", "192.168.1.0/24"),
        ];
        assert_eq!(routes(&sources), vec![net("100.64.0.0/10")]);
    }
}
