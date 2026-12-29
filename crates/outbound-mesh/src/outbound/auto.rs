//! Automatic addresses of a user-added network in the embedded engine (spec
//! §15.10.3): where the node keeps the saved address, what the status
//! reports while the address is acquired, and how the claims and names of the
//! network follow the address once the node installs it.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use serde_json::{json, Map, Value};

use super::name_book::{NameBook, Place};
use super::registry::Registry;
use super::snapshot::NetworkView;
use super::stack::Instance;
use crate::claims::HostRoutes;
use crate::config::NetworkKind;
use crate::dns::QueryScope;
use crate::profile_address::{ensure_private, remember_fixed, Reason, Status};
use crate::{IpNet, MeshSettings};

/// The private directory that holds the saved addresses of the networks that
/// ask for automatic ones; one for the process, like the engine. The host
/// gives an absolute, application-private path; without one such a network
/// reports `unavailable` and holds no address. It applies to networks
/// started afterwards.
static STATE_DIR: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Sets or clears the directory of the saved automatic addresses.
pub fn set_state_dir(dir: Option<PathBuf>) {
    let slot = STATE_DIR.lock();
    *slot.unwrap_or_else(|poisoned| poisoned.into_inner()) = dir;
}

impl Registry {
    /// `routes_version` for the status of `views`: the automatic addresses
    /// they hold now count with the routes and the DNS domains.
    pub(super) fn tunnel_version(
        &self,
        routes: &[IpNet],
        domains: &[String],
        views: &[NetworkView<'_>],
    ) -> u64 {
        self.routes_version(routes, domains, &tunnel_addresses(views))
    }

    /// The settings a network runs with: those of the configuration, and for
    /// an automatic address the state directory, made private first. A
    /// directory that cannot be made private is not used. The fixed addresses
    /// of a user-added network are remembered there.
    pub(super) fn host_settings(&self, settings: &MeshSettings) -> MeshSettings {
        let mut settings = settings.clone();
        let dir = STATE_DIR.lock();
        let dir = dir.unwrap_or_else(|poisoned| poisoned.into_inner()).clone();
        // Only a build that offers automatic addresses keeps the record.
        let record = cfg!(feature = "profile-auto-address") && settings.kind == NetworkKind::Legacy;
        let used = settings.auto_address.is_some() || record;
        let dir = dir.filter(|dir| used && dir.is_absolute() && ensure_private(dir).is_ok());
        let target = dir.as_ref().filter(|_| record);
        if let Some((dir, instance_id)) = target.zip(settings.instance_id.as_deref()) {
            remember_fixed_addresses(dir, &settings, instance_id);
        }
        if let Some(auto) = settings.auto_address.as_mut() {
            auto.state_dir = dir;
        }
        settings
    }
}

/// Best effort: without the record a later automatic address is only chosen
/// afresh.
fn remember_fixed_addresses(dir: &Path, settings: &MeshSettings, instance_id: &str) {
    let auto = settings.auto_address.as_ref();
    let v4 = auto
        .is_none_or(|auto| auto.v4.is_none())
        .then_some(settings.address);
    let v6 = settings
        .address_v6
        .filter(|_| auto.is_none_or(|auto| auto.v6.is_none()));
    let _ = remember_fixed(dir, &settings.network_name, instance_id, [v4, v6]);
}

/// What the status shows for the addresses of one network: `address`,
/// `addressManaged`, `addressV6` and, for a network that asks for automatic
/// addresses, `addressAcquisition`. A family the kernel chooses shows its
/// installed address, and an empty text (IPv4) or `null` (IPv6) until then.
pub(super) fn own_addresses(view: &NetworkView<'_>, own: &mut Map<String, Value>, now: SystemTime) {
    let settings = view.settings;
    let installed = |v4: bool| {
        // A network that is not running holds no address (spec §15.10.3).
        let joined = view.joined.as_ref().filter(|joined| joined.running)?;
        joined
            .snapshot
            .own_networks
            .iter()
            .find(|net| net.is_ipv4() == v4)
            .copied()
    };
    let (v4, v6) = match &settings.auto_address {
        None => (Some(settings.address), settings.address_v6),
        Some(auto) => (
            if auto.v4.is_some() {
                installed(true)
            } else {
                Some(settings.address)
            },
            if auto.v6.is_some() {
                installed(false)
            } else {
                settings.address_v6
            },
        ),
    };
    own.insert(
        "address".into(),
        json!(v4.map_or_else(String::new, |net| net.address().to_string())),
    );
    let managed = v4
        .zip(settings.address_allocations.as_ref())
        .and_then(|(net, evidence)| evidence.allocated(net.address(), now));
    if let Some(allocated) = managed {
        own.insert("addressManaged".into(), json!(allocated));
    }
    own.insert(
        "addressV6".into(),
        json!(v6.map(|net| net.address().to_string())),
    );
    if settings.auto_address.is_some() {
        let status = view
            .joined
            .as_ref()
            .filter(|joined| joined.running)
            .and_then(|joined| joined.snapshot.address_acquisition)
            .unwrap_or(Status::Acquiring {
                reason: Reason::InitialSync,
            });
        own.insert("addressAcquisition".into(), acquisition(status));
    }
}

/// `self.addressAcquisition`: `reason` only while acquiring.
fn acquisition(status: Status) -> Value {
    match status {
        Status::Ready => json!({"state": "ready", "reason": Value::Null}),
        Status::Acquiring { reason } => json!({
            "state": "acquiring",
            "reason": serde_json::to_value(reason).unwrap_or(Value::Null),
        }),
    }
}

/// `tunnel.addresses`: the addresses, with prefixes, that the node chose
/// and installed for its networks now, in network order. A host puts them
/// on its tunnel interface, and again whenever `routesVersion` changes.
pub(super) fn tunnel_addresses(views: &[NetworkView<'_>]) -> Vec<IpNet> {
    let mut addresses = Vec::new();
    for view in views {
        let Some(auto) = &view.settings.auto_address else {
            continue;
        };
        let Some(joined) = view.joined.as_ref().filter(|joined| joined.running) else {
            continue;
        };
        for net in &joined.snapshot.own_networks {
            let family = if net.is_ipv4() { auto.v4 } else { auto.v6 };
            if family.is_some() {
                addresses.push(*net);
            }
        }
    }
    addresses
}

/// Follows the subnets of an automatic network: its instance holds none
/// until the node installs an address, and none again when it withdraws it.
/// Joins the claims with the subnets it has now and scopes its names to
/// them; says whether anything changed. Nothing for a network with fixed
/// addresses.
pub(super) fn follow(
    instance: &Instance,
    claims: &HostRoutes,
    owner: &str,
    (book, place, order): (&NameBook, Place, u64),
) -> bool {
    if instance.settings().auto_address.is_none() {
        return false;
    }
    let subnets = instance.virtual_subnets();
    // Only legacy networks ask for automatic addresses.
    if !claims.rejoin(owner, &subnets) {
        return false;
    }
    book.set_scope(place, order, name_scope(instance, &subnets));
    true
}

/// The names the network answers for: its suffix over `subnets` and its
/// host groups, `None` while the network's names are off.
pub(super) fn name_scope(instance: &Instance, subnets: &[IpNet]) -> Option<QueryScope> {
    let dns = instance.dns();
    dns.enabled.then(|| {
        QueryScope::new(
            &dns.suffix,
            subnets.iter().copied().chain(
                instance
                    .settings()
                    .host_groups
                    .iter()
                    .map(|group| group.cidr),
            ),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver::Snapshot;
    use crate::outbound::snapshot::{snapshot, Joined, Tunnel};
    use crate::MeshConfig;

    fn settings(address: &str) -> MeshSettings {
        let config: MeshConfig = serde_json::from_value(json!({
            "config_version": 1,
            "network": {"name": "office", "secret": "s3cret", "kind": "legacy"},
            "node": {"address": address, "role": "access", "instance_id": "device-1"},
            "peers": [{"server": "peer.example", "port": 40000}],
        }))
        .unwrap();
        config.validate_profile_auto().unwrap()
    }

    fn net(text: &str) -> IpNet {
        IpNet::parse(text).unwrap()
    }

    fn holding(own: &[&str], status: Option<Status>) -> Snapshot {
        Snapshot {
            own_networks: own.iter().map(|text| net(text)).collect(),
            address_acquisition: status,
            ..Snapshot::default()
        }
    }

    fn view<'a>(
        settings: &'a MeshSettings,
        snapshot: &'a Snapshot,
        running: bool,
    ) -> NetworkView<'a> {
        NetworkView {
            settings,
            joined: Some(Joined {
                running,
                failure: None,
                snapshot,
            }),
            static_key: None,
            device_managed: false,
        }
    }

    fn status_of(view: &NetworkView<'_>) -> Value {
        let tunnel = Tunnel {
            routes: &[],
            routes_version: 1,
            dns_domains: &[],
            host_sources: &[],
        };
        snapshot(view, std::slice::from_ref(view), &tunnel)
    }

    #[test]
    fn an_address_being_acquired_shows_its_reason_and_no_address() {
        let asked = settings("");
        let waiting = Status::Acquiring {
            reason: Reason::NeedRange,
        };
        let current = holding(&[], Some(waiting));
        let value = status_of(&view(&asked, &current, true));
        assert_eq!(value["self"]["address"], "");
        assert_eq!(value["self"]["addressV6"], Value::Null);
        assert_eq!(
            value["self"]["addressAcquisition"],
            json!({"state": "acquiring", "reason": "need_range"})
        );
        assert_eq!(value["tunnel"]["addresses"], json!([]));
    }

    #[test]
    fn the_address_the_node_installed_is_shown_and_given_to_the_host() {
        let asked = settings("");
        // The address of an overlay network, not a test range.
        let current = holding(&["10.144.0.9/24"], Some(Status::Ready));
        let value = status_of(&view(&asked, &current, true));
        assert_eq!(value["self"]["address"], "10.144.0.9");
        assert_eq!(
            value["self"]["addressAcquisition"],
            json!({"state": "ready", "reason": null})
        );
        assert_eq!(value["tunnel"]["addresses"], json!(["10.144.0.9/24"]));
    }

    #[test]
    fn a_network_not_running_gives_the_host_no_address() {
        let asked = settings("");
        let current = holding(&["10.144.0.9/24"], Some(Status::Ready));
        let stopped = view(&asked, &current, false);
        assert!(tunnel_addresses(std::slice::from_ref(&stopped)).is_empty());
        // Nor does its status show the address of the run that ended.
        let value = status_of(&stopped);
        assert_eq!(value["self"]["address"], "");
        assert_eq!(
            value["self"]["addressAcquisition"],
            json!({"state": "acquiring", "reason": "initial_sync"})
        );
        // A network that never published a status is still being acquired.
        let none = NetworkView {
            joined: None,
            ..view(&asked, &current, true)
        };
        let value = status_of(&none);
        assert_eq!(value["self"]["address"], "");
        assert_eq!(value["self"]["addressAcquisition"]["state"], "acquiring");
        assert_eq!(
            value["self"]["addressAcquisition"]["reason"],
            "initial_sync"
        );
        assert!(tunnel_addresses(&[none]).is_empty());
    }

    #[test]
    fn a_fixed_address_reports_no_acquisition_and_none_for_the_host() {
        let fixed = settings("10.144.0.5/24");
        let current = holding(&["10.144.0.5/24"], None);
        let value = status_of(&view(&fixed, &current, true));
        assert_eq!(value["self"]["address"], "10.144.0.5");
        assert!(value["self"].get("addressAcquisition").is_none());
        assert_eq!(value["tunnel"]["addresses"], json!([]));
    }

    #[test]
    fn only_the_families_the_node_chooses_go_to_the_host() {
        let config: MeshConfig = serde_json::from_value(json!({
            "config_version": 1,
            "network": {"name": "office", "secret": "s3cret", "kind": "legacy"},
            "node": {
                "address": "",
                "address_v6": "fd00:aa::5/64",
                "role": "access",
                "instance_id": "device-1",
            },
            "peers": [{"server": "peer.example", "port": 40000}],
        }))
        .unwrap();
        let both = config.validate_profile_auto().unwrap();
        let held = holding(&["10.144.0.9/24", "fd00:aa::5/64"], Some(Status::Ready));
        // IPv6 is fixed here: the host knows it from the configuration.
        let given = tunnel_addresses(&[view(&both, &held, true)]);
        assert_eq!(given, [net("10.144.0.9/24")]);
        let value = status_of(&view(&both, &held, true));
        assert_eq!(value["self"]["addressV6"], "fd00:aa::5");
    }
}
