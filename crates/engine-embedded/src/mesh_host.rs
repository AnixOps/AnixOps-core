//! What this machine's other interfaces carry, for the mesh engine's overlap
//! rule (spec §15.4, 与其他组网软件共存).
//!
//! An advertised subnet that overlaps a route or an address network of
//! another interface (another mesh program's virtual adapter, a LAN) is kept
//! local: it is not routed into the mesh and the status names the source
//! (`subnets[].overlapSource`). The interface networks themselves are read by
//! `mesh::local_networks`; this module reads the routes of other interfaces
//! (Windows: `GetIpForwardTable2`, `GetIfTable2`) and the names of the
//! interfaces, apart from it, so that one failing leaves the other's last
//! result in place.
//!
//! The host's own tunnel adapter never counts. It is recognised by the
//! interface index the host registered ([`claim_own_interface`]) or by
//! carrying one of the mesh's virtual addresses: the routes the host installs
//! on it would otherwise be found on the next read, withdrawn as an overlap,
//! and installed again once gone.

use std::sync::Mutex;

#[cfg(any(windows, test))]
use std::collections::{BTreeSet, HashMap};
#[cfg(any(windows, test))]
use std::net::IpAddr;

#[cfg(any(windows, test))]
use outbound_mesh::outbound::host::{HostSource, SourceKind};
#[cfg(any(windows, test))]
use outbound_mesh::IpNet;

/// Interface indexes the host registered as its own tunnel adapters.
static OWN: Mutex<Vec<u32>> = Mutex::new(Vec::new());

/// The registration of the host's tunnel adapter, `index` being its
/// interface index. Dropping it withdraws the registration (the adapter is
/// gone or about to be).
#[derive(Debug)]
pub struct OwnInterface(u32);

/// Registers `index` as the host's own tunnel adapter: its addresses and
/// routes do not count as another program's. Hold the result as long as the
/// adapter exists.
pub fn claim_own_interface(index: u32) -> OwnInterface {
    OWN.lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push(index);
    OwnInterface(index)
}

impl Drop for OwnInterface {
    fn drop(&mut self) {
        let mut own = OWN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(position) = own.iter().position(|index| *index == self.0) {
            own.swap_remove(position);
        }
    }
}

/// The interface indexes registered now.
#[cfg(any(windows, test))]
fn registered() -> Vec<u32> {
    OWN.lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

/// One interface as the rule needs it.
#[cfg(any(windows, test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Link {
    pub alias: String,
    /// Another program's virtual interface: point-to-point, a software
    /// adapter (Wintun, TAP) or one with a tunnel type.
    pub is_virtual: bool,
    pub is_loopback: bool,
}

/// One route of the table: its destination, the interface it leaves
/// through, and whether it has a gateway (a next hop other than the
/// unspecified address) rather than being on-link.
#[cfg(any(windows, test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Route {
    pub destination: IpNet,
    pub interface: u32,
    pub gateway: bool,
}

/// One usable unicast address (tentative and invalid ones already left
/// out) with its on-link prefix length.
#[cfg(any(windows, test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Address {
    pub interface: u32,
    pub address: IpAddr,
    pub prefix: u8,
}

/// Prefixes shorter than these are default routes or their splits
/// (0.0.0.0/1 + 128.0.0.0/1 and finer), not a network of a program (spec
/// §15.4: the same thresholds as for interface networks).
#[cfg(any(windows, test))]
fn wide_enough(net: &IpNet) -> bool {
    net.prefix() >= if net.is_ipv4() { 8 } else { 7 }
}

/// Destinations that are no network of any program: multicast, link-local,
/// loopback, the limited broadcast address.
#[cfg(any(windows, test))]
fn special(net: &IpNet) -> bool {
    match net.network() {
        IpAddr::V4(address) => {
            address.is_multicast()
                || address.is_link_local()
                || address.is_loopback()
                || address.is_broadcast()
        }
        IpAddr::V6(address) => {
            address.is_multicast()
                || address.is_loopback()
                || (address.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// The sources of the other interfaces.
///
/// - Routes: every route of another program's virtual interface (the
///   adapter of Tailscale and the like carries them on-link), and the
///   routes through a gateway on any other interface. A physical
///   interface's on-link routes are its address networks, which the
///   interface read covers; its host routes are its own addresses.
/// - Addresses: the network of every usable address of an interface that is
///   neither ours nor loopback, so that the status can name the adapter
///   behind an interface network.
///
/// Our own adapters (`own_indexes`, or any carrying an address of `own`)
/// give nothing. Sorted and without repeats.
#[cfg(any(windows, test))]
pub(crate) fn host_sources(
    routes: &[Route],
    links: &HashMap<u32, Link>,
    addresses: &[Address],
    own: &[IpAddr],
    own_indexes: &[u32],
) -> Vec<HostSource> {
    let mut ours: BTreeSet<u32> = own_indexes.iter().copied().collect();
    ours.extend(
        addresses
            .iter()
            .filter(|row| own.contains(&row.address))
            .map(|row| row.interface),
    );
    let usable = |interface: u32| {
        !ours.contains(&interface) && !links.get(&interface).is_some_and(|link| link.is_loopback)
    };
    let name = |interface: u32| {
        links
            .get(&interface)
            .map_or_else(|| interface.to_string(), |link| link.alias.clone())
    };
    let mut found = Vec::new();
    for row in addresses {
        if row.address.is_loopback() || !usable(row.interface) {
            continue;
        }
        let Some(net) = IpNet::new(row.address, row.prefix) else {
            continue;
        };
        if wide_enough(&net) {
            found.push(HostSource {
                kind: SourceKind::InterfaceAddress,
                interface: name(row.interface),
                prefix: net.trunc(),
            });
        }
    }
    for row in routes {
        let net = row.destination.trunc();
        let is_virtual = links
            .get(&row.interface)
            .is_some_and(|link| link.is_virtual);
        if !usable(row.interface) || !wide_enough(&net) || special(&net) {
            continue;
        }
        if is_virtual || row.gateway {
            found.push(HostSource {
                kind: SourceKind::Route,
                interface: name(row.interface),
                prefix: net,
            });
        }
    }
    found.sort_by(|a, b| {
        (a.kind as u8, &a.interface, a.prefix).cmp(&(b.kind as u8, &b.interface, b.prefix))
    });
    found.dedup();
    found
}

/// A route the host meant to install that overlaps something of another
/// interface of this machine: it is not installed, so that the host never
/// takes traffic from another program's network (spec §15.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteConflict {
    /// The route the host meant to install, as it was given.
    pub route: String,
    /// `route` (a route another interface carries) or `interface_address`
    /// (the network of another interface's address).
    pub kind: &'static str,
    /// The other interface's name.
    pub interface: String,
    /// The network or destination the route overlaps.
    pub prefix: String,
}

/// The order in which a conflict names its source: a route another
/// interface carries comes before the network of an interface address.
#[cfg(any(windows, test))]
fn source_rank(kind: SourceKind) -> u8 {
    match kind {
        SourceKind::Route => 0,
        SourceKind::InterfaceAddress => 1,
    }
}

/// The routes of `routes` (CIDR text) that overlap one of `sources`, each
/// with the most specific source (routes before addresses). A text that is
/// no network is left alone: it is not ours to judge. Sorted by route.
#[cfg(any(windows, test))]
pub(crate) fn conflicts_with(routes: &[String], sources: &[HostSource]) -> Vec<RouteConflict> {
    let mut found: Vec<RouteConflict> = routes
        .iter()
        .filter_map(|route| {
            let net = IpNet::parse(route.trim())?;
            let source = sources
                .iter()
                .filter(|source| source.prefix.overlaps(&net))
                .min_by(|a, b| {
                    (
                        source_rank(a.kind),
                        std::cmp::Reverse(a.prefix.prefix()),
                        &a.interface,
                    )
                        .cmp(&(
                            source_rank(b.kind),
                            std::cmp::Reverse(b.prefix.prefix()),
                            &b.interface,
                        ))
                })?;
            Some(RouteConflict {
                route: route.clone(),
                kind: match source.kind {
                    SourceKind::Route => "route",
                    SourceKind::InterfaceAddress => "interface_address",
                },
                interface: source.interface.clone(),
                prefix: source.prefix.to_string(),
            })
        })
        .collect();
    found.sort_by(|a, b| a.route.cmp(&b.route));
    found
}

/// Which of `routes` (CIDR text) overlap a route or an address network of
/// another interface of this machine, read now (Windows). `None` when the
/// tables cannot be read, and on other platforms: the caller then installs
/// what it has, as the engine's own read would have kept the overlapping
/// subnets out of its list. A blocking call; the registered own adapters
/// ([`claim_own_interface`]) never count.
#[cfg(windows)]
pub fn route_conflicts(routes: &[String]) -> Option<Vec<RouteConflict>> {
    Some(conflicts_with(routes, &read_host_sources(&[])?))
}

/// Other platforms read no other interface: nothing is known.
#[cfg(not(windows))]
pub fn route_conflicts(_routes: &[String]) -> Option<Vec<RouteConflict>> {
    None
}

/// The routes and addresses of this machine's other interfaces, `None` when
/// the tables cannot be read. A blocking call.
#[cfg(windows)]
pub(crate) fn read_host_sources(own: &[IpAddr]) -> Option<Vec<HostSource>> {
    use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, GetIpForwardTable2, GetUnicastIpAddressTable, IF_TYPE_PPP,
        IF_TYPE_PROP_VIRTUAL, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, MIB_IF_TABLE2,
        MIB_IPFORWARD_TABLE2, MIB_UNICASTIPADDRESS_TABLE,
    };
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    // Interfaces: the alias (the name Windows network settings show) and the
    // kind. Wintun and TAP report a software adapter, which is how another
    // program's virtual interface is told from Ethernet and Wi-Fi.
    let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
    // SAFETY: the function fills `table`, freed below.
    if unsafe { GetIfTable2(&mut table) } != NO_ERROR || table.is_null() {
        return None;
    }
    // SAFETY: a valid table of `NumEntries` rows until `FreeMibTable`.
    let links: HashMap<u32, Link> = unsafe {
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        rows.iter()
            .map(|row| {
                let end = row
                    .Alias
                    .iter()
                    .position(|unit| *unit == 0)
                    .unwrap_or(row.Alias.len());
                let kind: u32 = row.Type;
                (
                    row.InterfaceIndex,
                    Link {
                        alias: String::from_utf16_lossy(&row.Alias[..end]),
                        is_virtual: matches!(
                            kind,
                            IF_TYPE_PPP | IF_TYPE_PROP_VIRTUAL | IF_TYPE_TUNNEL
                        ) || row.TunnelType != 0,
                        is_loopback: kind == IF_TYPE_SOFTWARE_LOOPBACK,
                    },
                )
            })
            .collect()
    };
    // SAFETY: freed once.
    unsafe { FreeMibTable(table.cast()) };

    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: the function fills `table`, freed below.
    let code = unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut table) };
    let addresses: Vec<Address> = if code == ERROR_NOT_FOUND {
        Vec::new()
    } else if code != NO_ERROR || table.is_null() {
        return None;
    } else {
        // SAFETY: a valid table of `NumEntries` rows until `FreeMibTable`.
        let rows = unsafe {
            let rows =
                std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
            rows.iter()
                .filter_map(|row| {
                    // The same rows as the interface read keeps: preferred
                    // or deprecated addresses only.
                    let dad: i32 = row.DadState;
                    super::mesh::windows_entry(
                        row.InterfaceIndex,
                        super::mesh::sockaddr_ip(&row.Address)?,
                        row.OnLinkPrefixLength,
                        dad,
                    )
                    .map(|(_, address, prefix)| Address {
                        interface: row.InterfaceIndex,
                        address,
                        prefix,
                    })
                })
                .collect()
        };
        // SAFETY: freed once.
        unsafe { FreeMibTable(table.cast()) };
        rows
    };

    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: the function fills `table`, freed below.
    let code = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) };
    let routes: Vec<Route> = if code == ERROR_NOT_FOUND {
        Vec::new()
    } else if code != NO_ERROR || table.is_null() {
        return None;
    } else {
        // SAFETY: a valid table of `NumEntries` rows until `FreeMibTable`.
        let rows = unsafe {
            let rows =
                std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
            rows.iter()
                .filter(|row| !row.Loopback)
                .filter_map(|row| {
                    let destination = IpNet::new(
                        super::mesh::sockaddr_ip(&row.DestinationPrefix.Prefix)?,
                        row.DestinationPrefix.PrefixLength,
                    )?;
                    // The unspecified address (or a family that does not
                    // read) is an on-link route.
                    let gateway = super::mesh::sockaddr_ip(&row.NextHop)
                        .is_some_and(|hop| !hop.is_unspecified());
                    Some(Route {
                        destination,
                        interface: row.InterfaceIndex,
                        gateway,
                    })
                })
                .collect()
        };
        // SAFETY: freed once.
        unsafe { FreeMibTable(table.cast()) };
        rows
    };
    Some(host_sources(
        &routes,
        &links,
        &addresses,
        own,
        &registered(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(text: &str) -> IpNet {
        IpNet::parse(text).unwrap()
    }

    fn link(alias: &str, is_virtual: bool) -> Link {
        Link {
            alias: alias.into(),
            is_virtual,
            is_loopback: false,
        }
    }

    fn route(destination: &str, interface: u32, gateway: bool) -> Route {
        Route {
            destination: net(destination),
            interface,
            gateway,
        }
    }

    fn address(interface: u32, address: &str, prefix: u8) -> Address {
        Address {
            interface,
            address: address.parse().unwrap(),
            prefix,
        }
    }

    fn links() -> HashMap<u32, Link> {
        HashMap::from([
            (4, link("WLAN", false)),
            (7, link("Tailscale", true)),
            (9, link("AnixOps Mesh", true)),
            (
                1,
                Link {
                    alias: "Loopback".into(),
                    is_virtual: false,
                    is_loopback: true,
                },
            ),
        ])
    }

    /// The machine of the real case: Tailscale 100.76.1.2/32 with 100.64.0.0/10
    /// on its adapter, a WLAN address in 100.65.0.0/16, our own adapter with
    /// the mesh's routes.
    fn machine() -> (Vec<Route>, Vec<Address>) {
        (
            vec![
                route("0.0.0.0/0", 4, true),
                route("100.64.0.0/10", 7, false),
                route("100.76.1.2/32", 7, false),
                route("100.100.100.100/32", 7, false),
                route("100.65.0.0/16", 4, false),
                route("100.65.3.4/32", 4, false),
                route("10.100.0.0/24", 9, false),
                route("224.0.0.0/4", 4, false),
                route("255.255.255.255/32", 4, false),
                route("169.254.0.0/16", 4, false),
                route("172.30.0.0/16", 4, true),
            ],
            vec![
                address(7, "100.76.1.2", 32),
                address(4, "100.65.3.4", 16),
                address(9, "172.19.0.1", 30),
                address(1, "127.0.0.1", 8),
            ],
        )
    }

    fn pair(source: &HostSource) -> (SourceKind, String, String) {
        (
            source.kind,
            source.interface.clone(),
            source.prefix.to_string(),
        )
    }

    #[test]
    fn another_adapters_routes_and_addresses_are_named_and_ours_are_not() {
        let (routes, addresses) = machine();
        let found: Vec<_> = host_sources(&routes, &links(), &addresses, &[], &[9])
            .iter()
            .map(pair)
            .collect();
        let address = |name: &str, prefix: &str| {
            (
                SourceKind::InterfaceAddress,
                name.to_owned(),
                prefix.to_owned(),
            )
        };
        let route =
            |name: &str, prefix: &str| (SourceKind::Route, name.to_owned(), prefix.to_owned());
        assert_eq!(
            found,
            vec![
                address("Tailscale", "100.76.1.2/32"),
                address("WLAN", "100.65.0.0/16"),
                route("Tailscale", "100.64.0.0/10"),
                route("Tailscale", "100.76.1.2/32"),
                route("Tailscale", "100.100.100.100/32"),
                // A route through a gateway on a physical interface counts;
                // its on-link routes, multicast, broadcast, link-local and
                // the default route do not.
                route("WLAN", "172.30.0.0/16"),
            ]
        );
    }

    #[test]
    fn our_adapter_is_found_by_its_address_when_the_host_registered_none() {
        let (routes, mut addresses) = machine();
        addresses.push(address(9, "10.100.0.5", 24));
        let found = host_sources(
            &routes,
            &links(),
            &addresses,
            &["10.100.0.5".parse().unwrap()],
            &[],
        );
        assert!(found
            .iter()
            .all(|source| source.interface != "AnixOps Mesh"));
        // Without either, its routes would read as another program's.
        let unknown = host_sources(&routes, &links(), &machine().1, &[], &[]);
        assert!(unknown
            .iter()
            .any(|source| source.interface == "AnixOps Mesh"));
    }

    #[test]
    fn default_routes_and_their_splits_are_not_sources() {
        let routes = [
            route("0.0.0.0/0", 7, false),
            route("0.0.0.0/1", 7, false),
            route("128.0.0.0/1", 7, false),
            route("::/0", 7, false),
            route("::/1", 7, false),
            route("8000::/1", 7, false),
            route("fd7a:115c:a1e0::/48", 7, false),
        ];
        let found = host_sources(&routes, &links(), &[], &[], &[]);
        assert_eq!(
            found.iter().map(pair).collect::<Vec<_>>(),
            vec![(
                SourceKind::Route,
                "Tailscale".to_owned(),
                "fd7a:115c:a1e0::/48".to_owned()
            )]
        );
    }

    #[test]
    fn an_interface_without_a_name_is_named_by_its_index() {
        let found = host_sources(
            &[route("100.64.0.0/10", 77, false)],
            &HashMap::new(),
            &[],
            &[],
            &[],
        );
        // Not known as virtual and no gateway: nothing.
        assert!(found.is_empty());
        let found = host_sources(
            &[route("100.64.0.0/10", 77, true)],
            &HashMap::new(),
            &[],
            &[],
            &[],
        );
        assert_eq!(found[0].interface, "77");
    }

    #[test]
    fn a_route_that_overlaps_another_adapters_network_is_a_conflict() {
        let sources = [
            HostSource {
                kind: SourceKind::Route,
                interface: "Tailscale".into(),
                prefix: net("100.64.0.0/10"),
            },
            HostSource {
                kind: SourceKind::InterfaceAddress,
                interface: "WLAN".into(),
                prefix: net("100.65.0.0/16"),
            },
        ];
        let routes: Vec<String> = ["10.100.0.0/24", "100.70.1.0/24", "100.65.9.0/24", "junk"]
            .map(String::from)
            .to_vec();
        let found = conflicts_with(&routes, &sources);
        // The routes come before the addresses, whichever is the narrower.
        assert_eq!(
            found
                .iter()
                .map(|c| (
                    c.route.as_str(),
                    c.kind,
                    c.interface.as_str(),
                    c.prefix.as_str()
                ))
                .collect::<Vec<_>>(),
            vec![
                ("100.65.9.0/24", "route", "Tailscale", "100.64.0.0/10"),
                ("100.70.1.0/24", "route", "Tailscale", "100.64.0.0/10"),
            ]
        );
        assert!(conflicts_with(&routes, &[]).is_empty());
    }

    #[test]
    fn the_registration_is_counted_and_withdrawn_on_drop() {
        let first = claim_own_interface(4242);
        let second = claim_own_interface(4242);
        assert!(registered().contains(&4242));
        drop(first);
        assert!(registered().contains(&4242));
        drop(second);
        assert!(!registered().contains(&4242));
    }
}
