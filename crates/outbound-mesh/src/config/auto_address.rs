//! Automatic virtual addresses of a user-added network (spec §15.10.3
//! item 1): which families the kernel chooses, and what the settings
//! report for a family until its address is installed.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use super::{check_interface_address, is_intranet_network, IpNet, MeshConfig, MeshSettings};
use super::{NetworkKind, NodeConfig};

/// One family whose address the kernel chooses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AutoFamily {
    /// The network the user gave (`node.auto_network`); `None` takes it from
    /// the members' addresses (§15.10.3 item 2).
    pub network: Option<IpNet>,
    /// The chosen address is in `MeshSettings` and installed. The settings
    /// the engine builds start with `false`; only the running node changes it.
    pub installed: bool,
}

impl MeshConfig {
    /// The validation a host calls for a network it runs. It accepts the
    /// automatic addresses of a user-added network only in a build with the
    /// `profile-auto-address` feature: until interop case I22 passes the
    /// release builds keep refusing them (spec §15.10.3 item 4).
    pub fn validate_host(self) -> Result<MeshSettings, &'static str> {
        self.validate_with(cfg!(feature = "profile-auto-address"))
    }
}

/// Families with an automatic address; `None` is fixed or absent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AutoAddress {
    pub v4: Option<AutoFamily>,
    pub v6: Option<AutoFamily>,
    /// Private directory for the saved address. Set by the host after
    /// validation, like `instance_id`; not part of the config.
    pub state_dir: Option<PathBuf>,
}

pub(super) struct Parsed {
    pub address: IpNet,
    pub address_v6: Option<IpNet>,
    pub auto: Option<AutoAddress>,
}

/// What `address` holds for an automatic IPv4 address not yet installed.
fn unset_v4() -> IpNet {
    IpNet::host(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

pub(super) fn parse(
    node: &NodeConfig,
    allowed: bool,
    kind: NetworkKind,
) -> Result<Parsed, &'static str> {
    let auto_v4 = node.address.trim().is_empty();
    let auto_v6 = node.address_v6.as_deref() == Some("auto");
    if (auto_v4 || auto_v6) && !(allowed && kind == NetworkKind::Legacy) {
        return Err("mesh node address is not address/prefix");
    }
    let range = |text: &Option<String>, auto: bool, v4: bool| match text {
        None => Ok(None),
        Some(_) if !auto => Err("mesh node auto_network needs an automatic address"),
        Some(text) => parse_range(text, v4).map(Some),
    };
    let network_v4 = range(&node.auto_network, auto_v4, true)?;
    let network_v6 = range(&node.auto_network_v6, auto_v6, false)?;
    let address = if auto_v4 {
        unset_v4()
    } else {
        let address =
            IpNet::parse(&node.address).ok_or("mesh node address is not address/prefix")?;
        if !address.is_ipv4() {
            return Err("mesh node address must be IPv4; use address_v6 for IPv6");
        }
        check_interface_address(&address, 8, 30)?;
        address
    };
    let address_v6 = match node.address_v6.as_deref() {
        None | Some("auto") => None,
        Some(text) => {
            let address = IpNet::parse(text).ok_or("mesh node address_v6 is not address/prefix")?;
            if address.is_ipv4() {
                return Err("mesh node address_v6 must be IPv6");
            }
            check_interface_address(&address, 8, 126)?;
            Some(address)
        }
    };
    let family = |auto: bool, network| {
        auto.then_some(AutoFamily {
            network,
            installed: false,
        })
    };
    let auto = (auto_v4 || auto_v6).then(|| AutoAddress {
        v4: family(auto_v4, network_v4),
        v6: family(auto_v6, network_v6),
        state_dir: None,
    });
    Ok(Parsed {
        address,
        address_v6,
        auto,
    })
}

/// A canonical network with host bits zero inside the intranet ranges.
fn parse_range(text: &str, v4: bool) -> Result<IpNet, &'static str> {
    let net = IpNet::parse(text)
        .filter(|net| net.to_string() == text && net.address() == net.network())
        .ok_or("mesh node auto_network is not a canonical network")?;
    let longest = if v4 { 30 } else { 126 };
    if net.is_ipv4() != v4 || !(8..=longest).contains(&net.prefix()) {
        return Err("mesh node auto_network has the wrong family or prefix");
    }
    if !is_intranet_network(&net) {
        return Err("mesh node auto_network is outside the intranet ranges");
    }
    Ok(net)
}

/// Virtual subnets for validating the other sections, IPv4 first.
pub(super) fn subnets(
    address: IpNet,
    address_v6: Option<IpNet>,
    auto: Option<&AutoAddress>,
) -> Vec<IpNet> {
    let pending = auto.is_some_and(|auto| auto.v4.is_some());
    let mut subnets = Vec::new();
    if !pending {
        subnets.push(address.trunc());
    }
    subnets.extend(address_v6.map(|address| address.trunc()));
    subnets
}

/// Only an ordinary terminal may choose its address (§15.10.3 item 1). The
/// roles that depend on the host (gateway, border) are checked again when
/// the node starts.
pub(super) fn check_eligible(settings: &MeshSettings) -> Result<(), &'static str> {
    if settings.auto_address.is_none() {
        return Ok(());
    }
    if !settings.advertise_subnets.is_empty()
        || settings.external_bridge.is_some()
        || settings.region_info.is_some()
        || !settings.host_groups.is_empty()
        || settings.waypoint_relay
    {
        return Err("mesh node needs a fixed address to advertise subnets or relay for waypoints");
    }
    Ok(())
}

impl MeshSettings {
    /// Whether this family's address is still to be chosen or installed.
    pub fn auto_pending(&self, v4: bool) -> bool {
        self.auto_address
            .as_ref()
            .and_then(|auto| if v4 { auto.v4 } else { auto.v6 })
            .is_some_and(|family| !family.installed)
    }

    /// The virtual subnets of the network, IPv4 first. A family without an
    /// installed address has none.
    pub fn virtual_subnets(&self) -> Vec<IpNet> {
        let mut subnets = Vec::new();
        if !self.auto_pending(true) {
            subnets.push(self.address.trunc());
        }
        subnets.extend(self.address_v6.map(|address| address.trunc()));
        subnets
    }

    /// This node's own virtual addresses.
    pub fn local_addresses(&self) -> Vec<IpAddr> {
        let mut addresses = Vec::new();
        if !self.auto_pending(true) {
            addresses.push(self.address.address());
        }
        addresses.extend(self.address_v6.map(|address| address.address()));
        addresses
    }

    /// Installs the chosen addresses, IPv4 first, or takes them away with
    /// `None`. Only families the kernel chooses change.
    pub fn set_auto_addresses(&mut self, chosen: [Option<IpNet>; 2]) {
        let Some(auto) = self.auto_address.as_mut() else {
            return;
        };
        if let Some(family) = auto.v4.as_mut() {
            family.installed = chosen[0].is_some();
            self.address = chosen[0].unwrap_or_else(unset_v4);
        }
        if let Some(family) = auto.v6.as_mut() {
            family.installed = chosen[1].is_some();
            self.address_v6 = chosen[1];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(address: &str) -> MeshConfig {
        serde_json::from_value(serde_json::json!({
            "config_version": 1,
            "network": { "name": "office", "secret": "s3cret", "kind": "legacy" },
            "node": { "address": address, "instance_id": "device-1" },
            "peers": [{ "server": "peer.example", "port": 40000 }],
        }))
        .unwrap()
    }

    #[test]
    fn the_host_validation_follows_the_release_gate() {
        // Only a build with the feature accepts an empty address; every
        // build accepts a fixed one, and plain `validate` never accepts it.
        let accepted = config("").validate_host().is_ok();
        assert_eq!(accepted, cfg!(feature = "profile-auto-address"));
        assert!(config("10.144.144.5/24").validate_host().is_ok());
        assert!(config("").validate().is_err());
    }
}
