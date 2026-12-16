//! The addresses this node holds now. A family the kernel chooses (spec
//! §15.10.3) has none until the node installs it, and none again when the
//! node withdraws it, so the stack follows the driver's snapshot instead of
//! the settings the network was built with.

use std::net::IpAddr;
use std::sync::{Arc, Weak};

use tokio::sync::watch;

use super::{Instance, Snapshot, Stack};
use crate::IpNet;

impl Stack {
    /// Makes `addresses` the stack's own, with a default route through the
    /// first of each family. Every destination is behind the driver, which
    /// checks it against the mesh routes again; an IP medium needs no
    /// neighbour, so the gateway is only a placeholder.
    pub(super) fn set_addresses(&mut self, addresses: &[IpAddr]) {
        use smoltcp::wire::{IpAddress, IpCidr};
        self.iface.update_ip_addrs(|addrs| {
            addrs.clear();
            for address in addresses {
                let cidr = match address {
                    IpAddr::V4(v4) => IpCidr::new(IpAddress::Ipv4(*v4), 32),
                    IpAddr::V6(v6) => IpCidr::new(IpAddress::Ipv6(*v6), 128),
                };
                let _ = addrs.push(cidr);
            }
        });
        let routes = self.iface.routes_mut();
        let _ = routes.remove_default_ipv4_route();
        let _ = routes.remove_default_ipv6_route();
        for address in addresses {
            match address {
                IpAddr::V4(v4) => {
                    let _ = routes.add_default_ipv4_route(*v4);
                }
                IpAddr::V6(v6) => {
                    let _ = routes.add_default_ipv6_route(*v6);
                }
            }
        }
    }
}

impl Instance {
    /// This node's virtual addresses now. A network with fixed addresses
    /// has the settings'; one that asks for automatic addresses has those
    /// the driver reports as installed.
    pub(crate) fn local_addresses(&self) -> Vec<IpAddr> {
        if self.settings.auto_address.is_none() {
            return self.settings.local_addresses();
        }
        let snapshot = self.snapshot.borrow();
        snapshot.own_networks.iter().map(IpNet::address).collect()
    }

    /// The network's virtual subnets now, like [`Self::local_addresses`].
    pub(crate) fn virtual_subnets(&self) -> Vec<IpNet> {
        if self.settings.auto_address.is_none() {
            return self.settings.virtual_subnets();
        }
        let snapshot = self.snapshot.borrow();
        snapshot.own_networks.iter().map(IpNet::trunc).collect()
    }

    /// Takes the installed addresses out of `snapshot` of a network that
    /// asks for automatic ones, as the driver that held them has ended (spec
    /// §15.10.3 item 5: the interface carries no address before the next run
    /// installs one). Says whether anything changed; a network with fixed
    /// addresses keeps the snapshot as it is.
    pub(super) fn withdraw_address(&self, snapshot: &mut Snapshot) -> bool {
        if self.settings.auto_address.is_none() {
            return false;
        }
        let held = !snapshot.own_networks.is_empty() || snapshot.address_acquisition.is_some();
        snapshot.own_networks.clear();
        snapshot.address_acquisition = None;
        held
    }

    /// Starts the task that keeps the stack's addresses those of the
    /// driver run `run`; nothing for a network with fixed addresses.
    pub(super) fn spawn_follower(self: &Arc<Self>, run: u64) {
        if self.settings.auto_address.is_none() {
            return;
        }
        let task = follow(Arc::downgrade(self), run, self.snapshot.subscribe());
        match &self.runtime {
            Some(runtime) => drop(runtime.spawn(task)),
            None => drop(tokio::spawn(task)),
        }
    }
}

/// Applies each change of the installed addresses to the stack, until the
/// run ends. Connections that used an address that went away end with it.
async fn follow(instance: Weak<Instance>, run: u64, mut snapshots: watch::Receiver<Snapshot>) {
    // The stack may still carry the addresses of an earlier run.
    let mut applied: Option<Vec<IpAddr>> = None;
    loop {
        {
            let Some(instance) = instance.upgrade() else {
                return;
            };
            let wanted = instance.local_addresses();
            if applied.as_ref() != Some(&wanted) {
                let mut core = instance.lock();
                if core.run != run || !core.running {
                    return;
                }
                let lost = applied
                    .as_ref()
                    .is_some_and(|old| old.iter().any(|address| !wanted.contains(address)));
                if lost {
                    core.stack.abort_all();
                }
                core.stack.set_addresses(&wanted);
                drop(core);
                applied = Some(wanted);
                instance.wake.notify_one();
                instance.changes.send_replace(());
            }
        }
        if snapshots.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use smoltcp::wire::IpAddress;

    use super::*;
    use crate::MeshConfig;

    fn instance(address: &str) -> Arc<Instance> {
        let config: MeshConfig = serde_json::from_value(serde_json::json!({
            "config_version": 1,
            "network": {"name": "office", "secret": "s3cret", "kind": "legacy"},
            "node": {"address": address, "role": "access", "instance_id": "device-1"},
            "peers": [{"server": "peer.example", "port": 40000}],
        }))
        .unwrap();
        Instance::new(config.validate_profile_auto().unwrap()).unwrap()
    }

    fn net(text: &str) -> IpNet {
        IpNet::parse(text).unwrap()
    }

    fn holding(own: &[&str]) -> Snapshot {
        Snapshot {
            own_networks: own.iter().map(|text| net(text)).collect(),
            ..Snapshot::default()
        }
    }

    fn carried(instance: &Instance) -> Vec<IpAddress> {
        let core = instance.lock();
        let cidrs = core.stack.iface.ip_addrs();
        cidrs.iter().map(|cidr| cidr.address()).collect()
    }

    #[test]
    fn a_fixed_address_stays_what_the_settings_say() {
        let fixed = instance("10.144.0.5/24");
        let own: Vec<IpAddr> = vec!["10.144.0.5".parse().unwrap()];
        assert_eq!(fixed.local_addresses(), own);
        assert_eq!(fixed.virtual_subnets(), [net("10.144.0.0/24")]);
        // What a snapshot says does not matter to it.
        fixed.snapshot.send_replace(holding(&["10.144.0.77/24"]));
        assert_eq!(fixed.local_addresses(), own);
    }

    #[test]
    fn an_automatic_address_is_the_one_the_driver_installed() {
        let asked = instance("");
        assert!(asked.local_addresses().is_empty());
        assert!(asked.virtual_subnets().is_empty());
        assert!(!asked.reaches("10.144.0.1".parse().unwrap()));
        asked.snapshot.send_replace(holding(&["10.144.0.9/24"]));
        assert_eq!(
            asked.local_addresses(),
            ["10.144.0.9".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(asked.virtual_subnets(), [net("10.144.0.0/24")]);
        assert!(asked.reaches("10.144.0.1".parse().unwrap()));
        // Its own address is not a destination.
        assert!(!asked.reaches("10.144.0.9".parse().unwrap()));
        asked.snapshot.send_replace(Snapshot::default());
        assert!(asked.local_addresses().is_empty());
    }

    #[test]
    fn the_stack_carries_the_address_and_drops_it_with_the_node() {
        let asked = instance("");
        let ten = IpAddress::v4(10, 144, 0, 9);
        assert!(carried(&asked).is_empty());
        let address: IpAddr = "10.144.0.9".parse().unwrap();
        let mut core = asked.lock();
        core.stack.set_addresses(&[address]);
        drop(core);
        assert_eq!(carried(&asked), [ten]);
        asked.lock().stack.set_addresses(&[]);
        assert!(carried(&asked).is_empty());
    }

    #[tokio::test]
    async fn the_follower_moves_the_stack_with_each_snapshot() {
        let asked = instance("");
        let run = {
            let mut core = asked.lock();
            core.run = 1;
            core.running = true;
            core.run
        };
        let task = tokio::spawn(follow(
            Arc::downgrade(&asked),
            run,
            asked.snapshot.subscribe(),
        ));
        let ten = IpAddress::v4(10, 144, 0, 9);
        for (own, expected) in [(&["10.144.0.9/24"][..], &[ten][..]), (&[][..], &[][..])] {
            asked.snapshot.send_replace(holding(own));
            let mut waited = 0;
            while carried(&asked) != expected {
                waited += 1;
                assert!(
                    waited < 200,
                    "the stack still carries {:?}",
                    carried(&asked)
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        // A run that ended ends its follower.
        asked.lock().run = 2;
        asked.snapshot.send_replace(holding(&["10.144.0.9/24"]));
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("the follower ends")
            .unwrap();
        assert!(carried(&asked).is_empty());
    }

    #[tokio::test]
    async fn a_stopped_network_and_its_restart_show_no_address() {
        let asked = instance("");
        let ready = Snapshot {
            address_acquisition: Some(crate::profile_address::Status::Ready),
            ..holding(&["10.144.0.9/24"])
        };
        asked.pretend(ready.clone());
        assert_eq!(asked.local_addresses().len(), 1);
        let run = asked.lock().run;
        asked.stopped(run, super::super::Failure::Stopped);
        assert!(asked.local_addresses().is_empty());
        assert!(asked.snapshot.borrow().own_networks.is_empty());
        assert!(asked.snapshot.borrow().address_acquisition.is_none());
        // The restart starts from nothing, even if the old run's snapshot
        // reached the watch again in between.
        asked.snapshot.send_replace(ready);
        asked.ensure_running().unwrap();
        assert!(asked.local_addresses().is_empty());
        assert!(asked.snapshot.borrow().address_acquisition.is_none());
    }

    #[tokio::test]
    async fn a_fixed_network_keeps_its_snapshot_when_it_stops() {
        let fixed = instance("10.144.0.5/24");
        fixed.pretend(holding(&["10.144.0.5/24"]));
        let run = fixed.lock().run;
        fixed.stopped(run, super::super::Failure::Stopped);
        assert_eq!(fixed.snapshot.borrow().own_networks.len(), 1);
    }
}
