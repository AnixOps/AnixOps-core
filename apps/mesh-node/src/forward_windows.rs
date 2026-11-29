//! Host side of a Windows full node (requirement R10): what lets the node
//! accept peers and carry traffic to the subnets it advertises.
//!
//! Every change is a guard from `platform_windows::mesh_host`, held by
//! [`HostChanges`] while the node runs; what a dead process left behind is
//! put back by `recover_mesh_host` on the next start. Only one process per
//! host makes these changes (the client or this node): a second one is
//! refused with `ResourceBusy` and runs without them.
//!
//! - Firewall: inbound TCP/UDP to this program's listen ports, and inbound
//!   from the mesh adapter to this program, for any full node that listens.
//! - Forwarding: interface-level forwarding on the mesh adapter and on each
//!   interface with an address on an advertised subnet, for a full node with
//!   subnets to advertise, for IPv6 too when the node has an IPv6 virtual
//!   address. The global `IPEnableRouter` setting is not touched. Other
//!   interfaces that already forward are reported, since Windows forwards
//!   between all of them.
//! - Translation: one WinNAT object whose internal prefix is the IPv4
//!   virtual subnet and whose external prefix is the advertised IPv4
//!   subnet, so hosts on that subnet answer this machine's address on it,
//!   and nothing leaving through other interfaces is translated. WinNAT
//!   takes one prefix of each kind per object and some Windows versions
//!   only one object at all, so the translation is made only when exactly
//!   one IPv4 subnet is advertised; subnets routed into the mesh from other
//!   nodes and IPv6 are not translated. Hosts on the advertised subnets need
//!   a route back otherwise. When no translation is made, forwarding stays
//!   on and a warning says so.

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::mpsc;
use std::time::Duration;

use outbound_mesh::IpNet;
use platform_windows::mesh_host::{self, FirewallGuard, ForwardingGuard, NatGuard};

/// The guards of one running node. Dropped in field order: translation
/// first, then forwarding, then the firewall rules.
#[derive(Debug, Default)]
pub struct HostChanges {
    nat: Option<NatGuard>,
    forwarding: Option<ForwardingGuard>,
    firewall: Option<FirewallGuard>,
}

impl HostChanges {
    /// Whether forwarding is held.
    pub fn forwarding(&self) -> bool {
        self.forwarding.is_some()
    }

    /// Adds the firewall rules of `network` for this program's
    /// `listen_ports`, the mesh adapter being `adapter`.
    pub fn allow_inbound(
        &mut self,
        network: &str,
        listen_ports: &[u16],
        adapter: &str,
    ) -> io::Result<()> {
        let program = std::env::current_exe()?;
        self.firewall = Some(mesh_host::add_mesh_firewall_rules(
            network,
            &program,
            listen_ports,
            adapter,
        )?);
        Ok(())
    }

    /// Switches forwarding on for `adapter` and the interfaces in `lan`
    /// (alias, advertised subnet it carries; IPv6 too when `ipv6`), then
    /// translates the IPv4 virtual subnet (`virtual_v4`, the node's address
    /// and prefix). Returns warnings: other interfaces that forward, and a
    /// translation WinNAT refused.
    pub fn forward(
        &mut self,
        network: &str,
        adapter: &str,
        lan: &[(String, IpNet)],
        virtual_v4: Option<(Ipv4Addr, u8)>,
        ipv6: bool,
    ) -> io::Result<Vec<String>> {
        let mut warnings = Vec::new();
        let mut aliases: Vec<String> = lan.iter().map(|(alias, _)| alias.clone()).collect();
        aliases.sort();
        aliases.dedup();
        let forwarding = mesh_host::enable_mesh_forwarding(adapter, &aliases, ipv6)?;
        match forwarding.other_forwarding_interfaces() {
            Ok(others) if !others.is_empty() => warnings.push(format!(
                "other interfaces forward too and can reach the advertised subnets: {}",
                others.join(", ")
            )),
            Ok(_) => {}
            Err(error) => warnings.push(format!("forwarding interfaces unknown: {error}")),
        }
        self.forwarding = Some(forwarding);
        if let Some((address, prefix)) = virtual_v4 {
            let translated = nat_target(lan).and_then(|external| {
                mesh_host::add_mesh_nat(network, address, prefix, external)
                    .map_err(|error| error.to_string())
            });
            match translated {
                Ok(guard) => self.nat = Some(guard),
                Err(reason) => warnings.push(format!(
                    "address translation is off ({reason}); hosts on the advertised subnets \
                     need a route back to the virtual subnet"
                )),
            }
        }
        Ok(warnings)
    }

    /// Undoes everything now, in the order the fields drop, and waits for
    /// the removals (including those of guards dropped before) so that none
    /// is left running when the service reports that it stopped. The wait
    /// is bounded by [`SHUTDOWN_WAIT`] in all: past it, a warning says so
    /// and what is left is put back by the next start or `restore-host`.
    /// Returns problems as warnings.
    pub fn shutdown(self) -> Vec<String> {
        let (done, finished) = mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("mesh-host-shutdown".into())
            .spawn(move || {
                let _ = done.send(self.undo());
            });
        let pending = format!(
            "host changes still being removed after {} s; the next start or \
             restore-host puts back what is left",
            SHUTDOWN_WAIT.as_secs()
        );
        match spawned {
            Ok(_) => finished
                .recv_timeout(SHUTDOWN_WAIT)
                .unwrap_or_else(|_| vec![pending]),
            Err(error) => vec![format!("host changes not removed: {error}")],
        }
    }

    /// The removals of [`HostChanges::shutdown`], one after another.
    fn undo(mut self) -> Vec<String> {
        let mut warnings = Vec::new();
        if let Some(nat) = self.nat.take() {
            if let Err(error) = nat.remove() {
                warnings.push(error.to_string());
            }
        }
        drop(self.forwarding.take());
        if let Some(firewall) = self.firewall.take() {
            if let Err(error) = firewall.remove() {
                warnings.push(error.to_string());
            }
        }
        // Guards dropped earlier (a start that failed half way) remove on
        // threads of their own: wait for those too.
        mesh_host::finish_mesh_firewall_removals();
        warnings
    }
}

/// How long shutdown waits in all for the host changes to be removed.
pub const SHUTDOWN_WAIT: Duration = Duration::from_secs(15);

/// Waits up to `limit` for the removals of guards dropped without
/// [`HostChanges::shutdown`] (networks cut off at exit). Returns whether
/// they finished; if not, the waiting thread is left to finish them and
/// the next start puts back what is left.
pub fn finish_removals(limit: Duration) -> bool {
    let (done, finished) = mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("mesh-removals-wait".into())
        .spawn(move || {
            mesh_host::finish_mesh_firewall_removals();
            let _ = done.send(());
        });
    match spawned {
        Ok(_) => finished.recv_timeout(limit).is_ok(),
        Err(_) => {
            mesh_host::finish_mesh_firewall_removals();
            true
        }
    }
}

/// The one advertised IPv4 subnet the translation is limited to (address
/// and prefix): WinNAT takes one external prefix per object, and some
/// Windows versions one object per host, so with several IPv4 subnets no
/// translation is made rather than one that reaches beyond them.
fn nat_target(lan: &[(String, IpNet)]) -> Result<(Ipv4Addr, u8), String> {
    let mut subnets: Vec<(Ipv4Addr, u8)> = lan
        .iter()
        .filter_map(|(_, subnet)| match subnet.network() {
            IpAddr::V4(network) => Some((network, subnet.prefix())),
            IpAddr::V6(_) => None,
        })
        .collect();
    subnets.sort();
    subnets.dedup();
    match subnets.as_slice() {
        [one] => Ok(*one),
        [] => Err("no IPv4 subnet is advertised".to_owned()),
        _ => Err("WinNAT translates toward one advertised IPv4 subnet only".to_owned()),
    }
}

/// The IPv4 address and prefix of `address`, `None` for IPv6.
pub fn ipv4(address: &IpNet) -> Option<(Ipv4Addr, u8)> {
    match address.address() {
        IpAddr::V4(v4) => Some((v4, address.prefix())),
        IpAddr::V6(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(text: &str) -> IpNet {
        IpNet::parse(text).unwrap()
    }

    #[test]
    fn only_ipv4_virtual_addresses_are_translated() {
        assert_eq!(
            ipv4(&net("10.144.0.5/24")),
            Some((Ipv4Addr::new(10, 144, 0, 5), 24))
        );
        assert_eq!(ipv4(&net("fd00::5/64")), None);
    }

    #[test]
    fn translation_is_limited_to_the_one_advertised_ipv4_subnet() {
        let lan = |subnets: &[&str]| -> Vec<(String, IpNet)> {
            subnets
                .iter()
                .map(|subnet| ("Ethernet".to_owned(), net(subnet)))
                .collect()
        };
        assert_eq!(
            nat_target(&lan(&["192.168.1.0/24", "fd10::/64"])),
            Ok((Ipv4Addr::new(192, 168, 1, 0), 24))
        );
        // The same subnet on two interfaces is still one.
        let mut twice = lan(&["192.168.1.0/24"]);
        twice.push(("Wi-Fi".to_owned(), net("192.168.1.0/24")));
        assert_eq!(nat_target(&twice), Ok((Ipv4Addr::new(192, 168, 1, 0), 24)));
        assert!(nat_target(&lan(&["192.168.1.0/24", "192.168.2.0/24"])).is_err());
        assert!(nat_target(&lan(&["fd10::/64"])).is_err());
    }

    #[test]
    fn nothing_held_puts_nothing_back() {
        let host = HostChanges::default();
        assert!(!host.forwarding());
        drop(host);
    }

    #[test]
    fn shutdown_with_nothing_held_returns_at_once() {
        let started = std::time::Instant::now();
        assert!(HostChanges::default().shutdown().is_empty());
        assert!(finish_removals(SHUTDOWN_WAIT));
        assert!(started.elapsed() < SHUTDOWN_WAIT);
    }
}
