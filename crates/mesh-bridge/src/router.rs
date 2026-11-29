//! The subnet router of a Linux full node (requirement R10;
//! `docs/architecture/mesh-module.md`, Linux host changes).
//!
//! A full node that advertises subnets forwards traffic from its network's
//! virtual subnet to them. [`Router`] owns one `inet` table per mesh
//! interface, replaced as a whole in one `nft -f` transaction:
//!
//! - `forward`: from the mesh interface, sources in the virtual subnet
//!   towards the advertised subnets pass, and so do the replies back into
//!   the mesh. Nothing else is decided here; the chain's policy accepts, so
//!   traffic this table does not name is left to the host's own rules.
//! - `postrouting`: the same traffic leaves with the address of the
//!   interface it goes out on (masquerade), so hosts on the advertised
//!   subnets need no route back to the virtual subnet. Subnets given as
//!   untranslated (the ranges of host groups, spec §15.7 rule 3) are in
//!   the forwarded sets (`routes_*`) but not in the translated ones
//!   (`nat_*`): they are forwarded with the mesh addresses unchanged, so
//!   the tracked connections towards them carry no translation.
//!
//! No other table or chain is touched; deleting the table removes
//! everything. Tables are told apart from the bridge's by their prefix
//! ([`TABLE_PREFIX`]); the holder of the host-wide lock ([`crate::lock`])
//! removes both kinds at start and exit ([`crate::cleanup_all`]). The
//! caller writes [`crate::lock::ACTIVE_MARK_PATH`] before the first table,
//! as for a bridge.
//!
//! IPv4 forwarding is held on through the shared [`Forwarding`] while an
//! IPv4 subnet is routed. IPv6 forwarding is never changed (it makes Linux
//! ignore router advertisements, see [`crate::apply`]): IPv6 subnets are
//! routed only when the host forwards IPv6 already, otherwise they are left
//! out and [`ALERT_IPV6_FORWARDING_OFF`] is raised, so that nothing is
//! advertised that cannot be forwarded.

use std::fmt::Write as _;
use std::io;
use std::sync::Arc;

use outbound_mesh::IpNet;

use crate::apply::{flush, table_lists, BridgeAlert, FlowLists, Forwarding, ForwardingGuard, Host};
use crate::config::{valid_interface, BridgeError, MAX_INTERFACE_BYTES};
use crate::conntrack;
use crate::ruleset::{set, split};

/// Prefix of every router table.
pub const TABLE_PREFIX: &str = "anixops_router_";

/// Alert: another process holds the host-wide lock, so no subnet is routed
/// or advertised (`docs/architecture/mesh-status.md`).
pub const LOCK_HELD_ALERT: &str = "subnet_router_lock_held";
/// Alert: IPv6 subnets are configured and the host does not forward IPv6;
/// the detail lists the subnets left out.
pub const ALERT_IPV6_FORWARDING_OFF: &str = "ipv6_forwarding_off";

/// The table of one mesh interface: the prefix and the name's bytes in hex.
pub fn table_name(mesh_interface: &str) -> String {
    let mut name = String::from(TABLE_PREFIX);
    for byte in mesh_interface.bytes() {
        let _ = write!(name, "{byte:02x}");
    }
    name
}

/// Whether `name` is a router table: the prefix, then the hex of a
/// non-empty interface name as [`table_name`] writes it.
pub fn is_router_table(name: &str) -> bool {
    let Some(hex) = name.strip_prefix(TABLE_PREFIX) else {
        return false;
    };
    !hex.is_empty()
        && hex.len().is_multiple_of(2)
        && hex.len() <= 2 * MAX_INTERFACE_BYTES
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The script that installs or replaces the table of `mesh_interface`
/// (checked by [`valid_interface`]): `sources` towards `subnets` and back,
/// translated towards `translated` (a subset of `subnets`) only.
pub fn render(
    mesh_interface: &str,
    sources: &[IpNet],
    subnets: &[IpNet],
    translated: &[IpNet],
) -> String {
    let table = table_name(mesh_interface);
    let mesh = mesh_interface;
    let (allow_v4, allow_v6) = split(sources);
    let (routes_v4, routes_v6) = split(subnets);
    let (nat_v4, nat_v6) = split(translated);
    // Creating the table first makes the delete succeed when it does not
    // exist yet; all three statements are one transaction. The set names
    // are the bridge's, so `table_lists` reads the `allow_*` and `routes_*`
    // kinds; the `nat_*` sets are not read back (crash cleanup reads the
    // wider `routes_*` and still deletes only source-NAT-flagged entries).
    let mut out = format!("table inet {table}\ndelete table inet {table}\ntable inet {table} {{\n");
    set(&mut out, "allow_v4", true, true, &allow_v4);
    set(&mut out, "allow_v6", false, true, &allow_v6);
    set(&mut out, "routes_v4", true, true, &routes_v4);
    set(&mut out, "routes_v6", false, true, &routes_v6);
    set(&mut out, "nat_v4", true, true, &nat_v4);
    set(&mut out, "nat_v6", false, true, &nat_v6);
    let _ = write!(
        out,
        "\tchain forward {{\n\
         \t\ttype filter hook forward priority filter; policy accept;\n\
         \t\tiifname \"{mesh}\" ip saddr @allow_v4 ip daddr @routes_v4 accept\n\
         \t\tiifname \"{mesh}\" ip6 saddr @allow_v6 ip6 daddr @routes_v6 accept\n\
         \t\toifname \"{mesh}\" ip saddr @routes_v4 ip daddr @allow_v4 ct state established,related accept\n\
         \t\toifname \"{mesh}\" ip6 saddr @routes_v6 ip6 daddr @allow_v6 ct state established,related accept\n\
         \t}}\n"
    );
    let _ = write!(
        out,
        "\tchain postrouting {{\n\
         \t\ttype nat hook postrouting priority srcnat; policy accept;\n\
         \t\tiifname \"{mesh}\" ip saddr @allow_v4 ip daddr @nat_v4 masquerade\n\
         \t\tiifname \"{mesh}\" ip6 saddr @allow_v6 ip6 daddr @nat_v6 masquerade\n\
         \t}}\n"
    );
    out.push_str("}\n");
    out
}

/// The script that removes the table of `mesh_interface`; succeeds when it
/// does not exist.
pub fn render_removal(mesh_interface: &str) -> String {
    let table = table_name(mesh_interface);
    format!("table inet {table}\ndelete table inet {table}\n")
}

/// The router of one network on one mesh interface.
pub struct Router {
    host: Arc<dyn Host>,
    forwarding: Arc<Forwarding>,
    mesh_interface: String,
    installed: bool,
    guard: Option<ForwardingGuard>,
    /// IPv6 subnets left out because the host does not forward IPv6.
    ipv6_left_out: Vec<IpNet>,
    /// (sources, translated subnets) of the rules now installed: the
    /// tracked connections that carry a translation are the ones towards
    /// the translated subnets.
    rules: Option<(Vec<IpNet>, Vec<IpNet>)>,
    /// Tracked connections still to delete, from narrowed or removed rules
    /// whose deletion failed; retried on every change.
    pending: Vec<FlowLists>,
}

impl Router {
    /// Nothing is installed until [`Router::apply`].
    pub fn new(
        host: Arc<dyn Host>,
        forwarding: Arc<Forwarding>,
        mesh_interface: &str,
    ) -> Result<Self, BridgeError> {
        if !valid_interface(mesh_interface) {
            return Err(BridgeError::Interface);
        }
        Ok(Self {
            host,
            forwarding,
            mesh_interface: mesh_interface.to_owned(),
            installed: false,
            guard: None,
            ipv6_left_out: Vec::new(),
            rules: None,
            pending: Vec::new(),
        })
    }

    /// Routes `sources` (the network's virtual subnets) to `subnets` (the
    /// subnets this machine carries), installing or replacing the table in
    /// one transaction. `untranslated` names the carried subnets that are
    /// forwarded without address translation (host group ranges); the
    /// others are masqueraded. Returns the subnets now routed, which are the ones
    /// to advertise: IPv6 ones only when the host forwards IPv6. On failure
    /// the previous rules and forwarding stay, and nothing new should be
    /// advertised.
    pub fn apply(
        &mut self,
        sources: &[IpNet],
        subnets: &[IpNet],
        untranslated: &[IpNet],
    ) -> io::Result<Vec<IpNet>> {
        let ipv6 = subnets.iter().any(|net| !net.is_ipv4()) && self.forwarding.ipv6_on();
        let (routed, left_out): (Vec<IpNet>, Vec<IpNet>) = subnets
            .iter()
            .copied()
            .partition(|net| net.is_ipv4() || ipv6);
        let wants_v4 = routed.iter().any(IpNet::is_ipv4);
        let new_guard = if wants_v4 && self.guard.is_none() {
            Some(self.forwarding.hold()?)
        } else {
            None
        };
        // A table left by an earlier process of the same node is replaced
        // too; its lists are the old ones.
        if self.rules.is_none() {
            let table = table_name(&self.mesh_interface);
            self.rules = self
                .host
                .nft(&["-j", "list", "table", "inet", &table], None)
                .ok()
                .and_then(|json| table_lists(&json).ok());
            self.installed |= self.rules.is_some();
        }
        let translated: Vec<IpNet> = routed
            .iter()
            .copied()
            .filter(|net| !untranslated.contains(net))
            .collect();
        let script = render(&self.mesh_interface, sources, &routed, &translated);
        if let Err(error) = self.host.nft(&["-f", "-"], Some(&script)) {
            // `new_guard` drops here, so forwarding goes back if this
            // attempt turned it on.
            drop(new_guard);
            return Err(error);
        }
        self.installed = true;
        if let Some(guard) = new_guard {
            self.guard = Some(guard);
        } else if !wants_v4 {
            self.guard = None;
        }
        self.ipv6_left_out = left_out;
        // Connections set up under the old lists that the new ones no
        // longer allow would otherwise keep their translation.
        if let Some((old_sources, old_subnets)) = self.rules.take() {
            self.pending.extend(conntrack::narrowed(
                &old_sources,
                &old_subnets,
                Some((sources, &translated)),
            ));
        }
        self.rules = Some((sources.to_vec(), translated));
        self.flush_pending()?;
        Ok(routed)
    }

    fn flush_pending(&mut self) -> io::Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        flush(self.host.as_ref(), &self.pending)
            .map_err(|error| io::Error::new(error.kind(), format!("conntrack: {error}")))?;
        self.pending.clear();
        Ok(())
    }

    /// The tracked connections still to delete: those of rules a `remove`
    /// or `apply` took away whose deletion failed. They are only in memory,
    /// so a caller that is about to let the router go and has not got them
    /// out writes them where a later cleanup finds them (the active mark,
    /// [`crate::mark`]).
    pub fn pending(&self) -> Vec<FlowLists> {
        self.pending.clone()
    }

    /// Removes the table, releases forwarding and deletes the tracked
    /// connections translated through it. What could not be deleted stays
    /// in [`Router::pending`].
    pub fn remove(&mut self) -> io::Result<()> {
        if self.installed {
            self.host
                .nft(&["-f", "-"], Some(&render_removal(&self.mesh_interface)))?;
            self.installed = false;
        }
        self.guard = None;
        if let Some((old_sources, old_subnets)) = self.rules.take() {
            self.pending
                .extend(conntrack::narrowed(&old_sources, &old_subnets, None));
        }
        self.flush_pending()?;
        self.ipv6_left_out.clear();
        Ok(())
    }

    /// Alerts for the status API.
    pub fn alerts(&self) -> Vec<BridgeAlert> {
        let mut alerts = Vec::new();
        if !self.ipv6_left_out.is_empty() {
            let mut nets: Vec<String> = self.ipv6_left_out.iter().map(IpNet::to_string).collect();
            nets.sort();
            alerts.push(BridgeAlert {
                code: ALERT_IPV6_FORWARDING_OFF,
                detail: nets.join(", "),
            });
        }
        alerts
    }
}

impl Drop for Router {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apply::tests::FakeHost;
    use crate::apply::{cleanup_all, IPV4_FORWARD};
    use crate::conntrack::test_flow;
    use crate::ruleset;

    fn net(text: &str) -> IpNet {
        IpNet::parse(text).unwrap()
    }

    fn router(host: &Arc<FakeHost>) -> Router {
        let host: Arc<dyn Host> = host.clone();
        Router::new(host.clone(), Forwarding::new(host), "anixmesh0").unwrap()
    }

    #[test]
    fn router_tables_are_named_apart_from_bridge_tables() {
        let name = table_name("anixmesh0");
        assert_eq!(name, "anixops_router_616e69786d65736830");
        assert!(is_router_table(&name));
        assert!(!ruleset::is_own_table(&name));
        assert!(!is_router_table(&ruleset::table_name("anixmesh0")));
        assert!(!is_router_table("anixops_router_"));
        assert!(!is_router_table("anixops_router_abc"));
        assert!(!is_router_table("anixops_router_ZZ"));
        assert!(!is_router_table(&format!(
            "{TABLE_PREFIX}{}",
            "61".repeat(16)
        )));
    }

    #[test]
    fn the_rules_name_only_the_virtual_subnet_and_the_advertised_subnets() {
        let script = render(
            "anixmesh0",
            &[net("10.144.0.0/24")],
            &[net("192.168.10.0/24"), net("fd10::/64")],
            &[net("192.168.10.0/24"), net("fd10::/64")],
        );
        assert!(script.contains("elements = { 10.144.0.0/24 }"));
        assert!(script.contains("elements = { 192.168.10.0/24 }"));
        assert!(script.contains("elements = { fd10::/64 }"));
        assert!(
            script.contains("iifname \"anixmesh0\" ip saddr @allow_v4 ip daddr @nat_v4 masquerade")
        );
        assert!(script.contains(
            "oifname \"anixmesh0\" ip saddr @routes_v4 ip daddr @allow_v4 ct state established,related accept"
        ));
        // Nothing outside our own table.
        let table = table_name("anixmesh0");
        for line in script.lines().filter(|line| line.contains("table ")) {
            assert!(line.contains(&table), "{line}");
        }
    }

    /// Spec §15.7 rule 3: a host group range is forwarded, never
    /// masqueraded.
    #[test]
    fn an_untranslated_range_is_forwarded_but_not_masqueraded() {
        let plain = net("192.168.10.0/24");
        let group = net("192.168.50.0/24");
        let script = render(
            "anixmesh0",
            &[net("10.144.0.0/24")],
            &[plain, group],
            &[plain],
        );
        let set_of = |name: &str| {
            let start = script.find(&format!("set {name} ")).unwrap();
            script[start..].split('}').next().unwrap().to_owned()
        };
        assert!(set_of("routes_v4").contains("192.168.10.0/24"));
        assert!(set_of("routes_v4").contains("192.168.50.0/24"));
        assert!(set_of("nat_v4").contains("192.168.10.0/24"));
        assert!(!set_of("nat_v4").contains("192.168.50.0/24"));
        // Forwarded through `routes`, translated through `nat` only.
        assert!(script.contains("ip saddr @allow_v4 ip daddr @routes_v4 accept"));
        assert!(!script.contains("daddr @routes_v4 masquerade"));
        assert!(!script.contains("daddr @routes_v6 masquerade"));
    }

    #[test]
    fn a_range_that_stops_being_untranslated_loses_nothing_it_never_had() {
        let host = FakeHost::with_forwarding("0", "0");
        let mut router = router(&host);
        let sources = [net("10.144.0.0/24")];
        let group = net("192.168.50.0/24");
        let routed = router
            .apply(&sources, &[net("192.168.10.0/24"), group], &[group])
            .unwrap();
        assert_eq!(routed.len(), 2);
        let plain_flow = test_flow(
            "10.144.0.5".parse().unwrap(),
            "192.168.10.9".parse().unwrap(),
        );
        host.flows.lock().unwrap().push(plain_flow.clone());
        // Making the range plain adds it to the translated set; nothing
        // is deleted. Making it a group range again deletes the
        // translated entries towards it.
        router
            .apply(&sources, &[net("192.168.10.0/24"), group], &[])
            .unwrap();
        let translated = test_flow(
            "10.144.0.5".parse().unwrap(),
            "192.168.50.9".parse().unwrap(),
        );
        host.flows.lock().unwrap().push(translated);
        router
            .apply(&sources, &[net("192.168.10.0/24"), group], &[group])
            .unwrap();
        assert_eq!(*host.flows.lock().unwrap(), vec![plain_flow]);
    }

    #[test]
    fn ipv4_forwarding_is_held_and_ipv6_subnets_wait_for_the_host() {
        let host = FakeHost::with_forwarding("0", "0");
        let mut router = router(&host);
        let routed = router
            .apply(
                &[net("10.144.0.0/24")],
                &[net("192.168.10.0/24"), net("fd10::/64")],
                &[],
            )
            .unwrap();
        assert_eq!(routed, vec![net("192.168.10.0/24")]);
        assert_eq!(host.v4(), "1");
        let alerts = router.alerts();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].code, ALERT_IPV6_FORWARDING_OFF);
        assert_eq!(alerts[0].detail, "fd10::/64");
        // The IPv6 subnet is not in the rules either.
        let scripts = host.scripts.lock().unwrap();
        assert!(!scripts.last().unwrap().contains("fd10::/64"));
        drop(scripts);
        // Once the host forwards IPv6, the next apply routes it.
        host.sysctl
            .lock()
            .unwrap()
            .insert(crate::apply::IPV6_FORWARD.into(), "1".into());
        let routed = router
            .apply(
                &[net("10.144.0.0/24")],
                &[net("192.168.10.0/24"), net("fd10::/64")],
                &[],
            )
            .unwrap();
        assert_eq!(routed.len(), 2);
        assert!(router.alerts().is_empty());
        // Removing gives forwarding back and deletes the table.
        router.remove().unwrap();
        assert_eq!(host.v4(), "0");
        assert!(host.tables.lock().unwrap().is_empty());
    }

    #[test]
    fn forwarding_on_before_stays_on() {
        let host = FakeHost::with_forwarding("1", "0");
        let mut router = router(&host);
        router
            .apply(&[net("10.144.0.0/24")], &[net("192.168.10.0/24")], &[])
            .unwrap();
        drop(router);
        assert_eq!(host.sysctl.lock().unwrap()[IPV4_FORWARD], "1");
    }

    #[test]
    fn a_failed_load_keeps_nothing_new() {
        let host = FakeHost::with_forwarding("0", "0");
        let mut router = router(&host);
        *host.fail_nft.lock().unwrap() = true;
        assert!(router
            .apply(&[net("10.144.0.0/24")], &[net("192.168.10.0/24")], &[])
            .is_err());
        assert_eq!(host.v4(), "0");
        assert!(router.alerts().is_empty());
    }

    #[test]
    fn a_withdrawn_subnet_loses_its_translated_connections() {
        let host = FakeHost::with_forwarding("0", "0");
        let mut router = router(&host);
        let sources = [net("10.144.0.0/24")];
        router
            .apply(
                &sources,
                &[net("192.168.10.0/24"), net("192.168.20.0/24")],
                &[],
            )
            .unwrap();
        let kept = test_flow(
            "10.144.0.5".parse().unwrap(),
            "192.168.10.9".parse().unwrap(),
        );
        let gone = test_flow(
            "10.144.0.5".parse().unwrap(),
            "192.168.20.9".parse().unwrap(),
        );
        host.flows.lock().unwrap().extend([kept.clone(), gone]);
        router
            .apply(&sources, &[net("192.168.10.0/24")], &[])
            .unwrap();
        assert_eq!(*host.flows.lock().unwrap(), vec![kept]);
        router.remove().unwrap();
        assert!(host.flows.lock().unwrap().is_empty());
    }

    #[test]
    fn a_failed_flush_in_remove_leaves_the_lists_pending() {
        let host = FakeHost::with_forwarding("0", "0");
        let mut router = router(&host);
        router
            .apply(&[net("10.144.0.0/24")], &[net("192.168.10.0/24")], &[])
            .unwrap();
        assert!(router.pending().is_empty());
        host.flows.lock().unwrap().push(test_flow(
            "10.144.0.5".parse().unwrap(),
            "192.168.10.9".parse().unwrap(),
        ));
        *host.fail_conntrack.lock().unwrap() = true;
        assert!(router.remove().is_err());
        // The table is gone, the connection is not, and the lists that
        // select it are kept for the caller.
        assert!(host.tables.lock().unwrap().is_empty());
        assert_eq!(host.flows.lock().unwrap().len(), 1);
        assert_eq!(
            router.pending(),
            vec![(vec![net("10.144.0.0/24")], vec![net("192.168.10.0/24")])]
        );
        // A later remove retries them.
        *host.fail_conntrack.lock().unwrap() = false;
        router.remove().unwrap();
        assert!(router.pending().is_empty());
        assert!(host.flows.lock().unwrap().is_empty());
    }

    #[test]
    fn the_lock_holder_cleans_router_tables_with_bridge_tables() {
        let host = FakeHost::with_forwarding("0", "0");
        let mut router = router(&host);
        router
            .apply(&[net("10.144.0.0/24")], &[net("192.168.10.0/24")], &[])
            .unwrap();
        // As a crash would leave it: the table stays, nobody removes it.
        std::mem::forget(router);
        host.tables
            .lock()
            .unwrap()
            .push(("inet".into(), "someone_else".into()));
        let leftover = test_flow(
            "10.144.0.5".parse().unwrap(),
            "192.168.10.9".parse().unwrap(),
        );
        host.flows.lock().unwrap().push(leftover);
        assert_eq!(cleanup_all(host.as_ref()).unwrap(), 1);
        assert_eq!(
            *host.tables.lock().unwrap(),
            vec![("inet".to_owned(), "someone_else".to_owned())]
        );
        assert!(host.flows.lock().unwrap().is_empty());
    }
}
