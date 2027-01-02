//! Intranet names on the native plane (`intranet-mesh.md` §15.9.2): the name
//! list of the compatibility plane, built from the `dns` section of the
//! configuration and from the signed graph, and answered at the resolver
//! address on the virtual interface. As on the compatibility plane, the
//! system's DNS is not changed.
//!
//! The graph gives the host names of the members and, on its name pages, the
//! names set for devices behind a gateway or subnet router.

use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use mesh_native_graph::{MemberRecord, Prefix, Snapshot};
use mesh_native_host::Host;
use outbound_mesh::dns::intercept::Interceptor;
use outbound_mesh::dns::{DnsSettings, MemberNames, Names, NetworkView};
use outbound_mesh::IpNet;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::sync::watch;

use crate::native_state::NetworkState;

/// The name list in use, for the status.
pub type PublishedNames = Arc<Mutex<Option<Arc<Names>>>>;

/// What an engine's owner gives it for the names, and gets back.
#[derive(Clone)]
pub struct DnsFeed {
    /// The `dns` section, replaced while the engine runs.
    pub settings: watch::Receiver<DnsSettings>,
    pub virtual_subnets: Vec<IpNet>,
    /// This node's virtual addresses.
    pub local_addresses: Vec<IpAddr>,
    pub published: PublishedNames,
}

/// The names of one engine.
pub(super) struct Resolver {
    feed: DnsFeed,
    names: Option<Arc<Names>>,
    /// The directory revision `names` was built from (`None` inside: without
    /// a node). `None` outside: build again.
    built: Option<Option<u64>>,
    interceptor: Interceptor,
}

impl Resolver {
    pub fn new(feed: DnsFeed, mtu: u16) -> Self {
        let mut seed = [0; 8];
        // The seed only varies TCP sequence numbers on a local interface.
        let _ = SystemRandom::new().fill(&mut seed);
        Self {
            feed,
            names: None,
            built: None,
            interceptor: Interceptor::new(u64::from_le_bytes(seed), mtu),
        }
    }

    /// Waits for another `dns` section; never returns without an owner that
    /// could send one.
    pub async fn changed(&mut self) {
        if self.feed.settings.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
        self.built = None;
    }

    /// Builds the list again if the section or the directory of `host`
    /// changed. Without a node the list has the configured names only.
    pub fn refresh(&mut self, host: Option<&Host<'_, NetworkState>>) {
        let revision = host.map(Host::directory_revision);
        if self.built == Some(revision) {
            return;
        }
        self.built = Some(revision);
        let settings = self.feed.settings.borrow_and_update().clone();
        let (own_hostname, members) = host.map(graph_names).unwrap_or_default();
        let names = Arc::new(Names::build(
            &settings,
            &NetworkView {
                virtual_subnets: &self.feed.virtual_subnets,
                // The engine does not carry host groups yet.
                host_groups: &[],
                local_addresses: &self.feed.local_addresses,
                own_hostname: own_hostname.as_deref(),
                members: &members,
            },
        ));
        *self
            .feed
            .published
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&names));
        self.names = Some(names);
    }

    /// The answers to `packet` from the interface if it is for the resolver
    /// address; `None` if it goes on into the mesh.
    pub fn handle(&mut self, packet: &[u8]) -> Option<Vec<Vec<u8>>> {
        let names = self.names.as_deref()?;
        self.interceptor.handle(packet, names, Instant::now())
    }
}

/// This node's host name and the other names the adopted graph gives.
fn graph_names(host: &Host<'_, NetworkState>) -> (Option<String>, Vec<MemberNames>) {
    let manager = host.manager();
    names_of(manager.directory().snapshot(), manager.node_id())
}

fn names_of(snapshot: &Snapshot, own: u32) -> (Option<String>, Vec<MemberNames>) {
    let mut listed: Vec<&MemberRecord> = snapshot.active_members().collect();
    // Compatibility members are reached only through a transit node.
    if listed.iter().any(|record| record.transit) {
        listed.extend(snapshot.compatibility_members());
    }
    let mut own_hostname = None;
    let mut members = Vec::new();
    for record in &listed {
        let hostname = Some(record.hostname.clone()).filter(|name| !name.is_empty());
        if record.node_id == own {
            own_hostname = hostname;
            continue;
        }
        members.push(MemberNames {
            hostname,
            addresses: virtual_addresses(record),
            subnets: advertised(record).collect(),
        });
    }
    // A name set for a device stands only while its owner is a member that
    // advertises the address.
    for name in snapshot.names() {
        let Some(address) = prefix_address(&name.address) else {
            continue;
        };
        let subnet = listed
            .iter()
            .find(|record| record.node_id == name.owner_node)
            .and_then(|owner| advertised(owner).find(|net| net.contains(address)));
        if let Some(subnet) = subnet {
            members.push(MemberNames {
                hostname: Some(name.label.clone()),
                addresses: vec![address],
                subnets: vec![subnet],
            });
        }
    }
    (own_hostname, members)
}

fn virtual_addresses(record: &MemberRecord) -> Vec<IpAddr> {
    let v4 = (record.vaddr4 != [0; 4]).then(|| IpAddr::from(record.vaddr4));
    let v6 = (record.vaddr6 != [0; 16]).then(|| IpAddr::from(record.vaddr6));
    v4.into_iter().chain(v6).collect()
}

/// The enabled advertised prefixes of a native member.
fn advertised(record: &MemberRecord) -> impl Iterator<Item = IpNet> + '_ {
    record
        .native
        .iter()
        .flat_map(|native| &native.enabled_advertise)
        .filter_map(|prefix| IpNet::new(prefix_address(prefix)?, prefix.prefix_len()))
}

fn prefix_address(prefix: &Prefix) -> Option<IpAddr> {
    let bytes = prefix.address();
    Some(match prefix.family() {
        4 => IpAddr::from(<[u8; 4]>::try_from(&bytes[..4]).ok()?),
        _ => IpAddr::from(*bytes),
    })
}

#[cfg(test)]
mod tests {
    use outbound_mesh::dns::ConfiguredName;

    use super::*;

    #[test]
    fn configured_names_are_published_without_a_node_and_follow_the_section() {
        let mut section = DnsSettings {
            enabled: true,
            ..DnsSettings::default()
        };
        let (sender, settings) = watch::channel(section.clone());
        let published = PublishedNames::default();
        let feed = DnsFeed {
            settings,
            virtual_subnets: vec![IpNet::parse("10.150.0.0/16").unwrap()],
            local_addresses: vec!["10.150.0.5".parse().unwrap()],
            published: Arc::clone(&published),
        };
        let mut resolver = Resolver::new(feed, 1280);
        let listed = || published.lock().unwrap().clone().unwrap().entries().len();
        resolver.refresh(None);
        assert_eq!(listed(), 0);

        section.names.push(ConfiguredName {
            label: "web".to_owned(),
            region: "cn".to_owned(),
            address: "10.150.0.7".parse().unwrap(),
        });
        sender.send(section).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(resolver.changed());
        resolver.refresh(None);
        assert_eq!(listed(), 1);
    }
}
