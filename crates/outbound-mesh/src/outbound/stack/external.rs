//! A network whose packets another engine carries (feature `mesh-native`):
//! the private stack and its sockets as for any network, with packet channels
//! where the driver would be. No driver ever starts for it.

use std::io;
use std::sync::{Arc, Weak};

use ring::rand::SystemRandom;
use tokio::sync::mpsc;

use super::{pump, Failure, Instance};
use crate::dns::Names;
use crate::secure::noise::KeyPair;
use crate::{IpNet, MeshSettings};

impl Instance {
    /// A running network over `to_mesh` and `from_mesh`, whose pump runs on
    /// `runtime`. It ends when `from_mesh` closes or the instance is retired.
    pub fn over_channels(
        settings: MeshSettings,
        to_mesh: mpsc::Sender<Vec<u8>>,
        from_mesh: mpsc::Receiver<Vec<u8>>,
        runtime: &tokio::runtime::Handle,
    ) -> io::Result<Arc<Self>> {
        // No handshake of this crate uses it: the engine holds the keys.
        let key = KeyPair::generate(&SystemRandom::new())
            .map_err(|_| io::Error::other("mesh static key could not be made"))?;
        let instance = Self::with_key(settings, key, Some(runtime.clone()));
        {
            let mut core = instance.lock();
            core.external = true;
            core.running = true;
            core.run = 1;
            core.to_driver = Some(to_mesh);
        }
        let weak = Arc::downgrade(&instance);
        let wake = instance.wake.clone();
        eprintln!("DBG over_channels instance={:p}", Arc::as_ptr(&instance));
        runtime.spawn(carry(weak, wake, from_mesh));
        Ok(instance)
    }

    /// What the network reaches beyond its virtual subnets, and its names.
    pub fn set_reachable(&self, routes: Vec<IpNet>, names: Option<Arc<Names>>) {
        self.snapshot.send_if_modified(|snapshot| {
            let same_names = match (&snapshot.names, &names) {
                (Some(old), Some(new)) => Arc::ptr_eq(old, new),
                (old, new) => old.is_none() && new.is_none(),
            };
            if snapshot.system_routes == routes && same_names {
                return false;
            }
            snapshot.system_routes = routes;
            snapshot.names = names;
            true
        });
    }
}

async fn carry(
    instance: Weak<Instance>,
    wake: Arc<tokio::sync::Notify>,
    from_mesh: mpsc::Receiver<Vec<u8>>,
) {
    pump(instance.clone(), wake, 1, from_mesh).await;
    if let Some(instance) = instance.upgrade() {
        instance.stopped(1, Failure::Stopped);
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn the_key_list_of_the_other_plane_does_not_hold_it_back() {
        let config: crate::MeshConfig = serde_json::from_value(json!({
            "config_version": 1,
            "network": {
                "name": "eu", "secret": "s3cr3t", "kind": "managed", "native_keys": [],
            },
            "node": {"address": "10.82.0.2/24", "role": "access"},
            "peers": [{"server": "127.0.0.1", "port": 1}],
        }))
        .unwrap();
        let settings = config.validate().unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (to_mesh, _sent) = mpsc::channel(8);
            let (arrives, from_mesh) = mpsc::channel(8);
            let handle = tokio::runtime::Handle::current();
            let instance = Instance::over_channels(settings, to_mesh, from_mesh, &handle).unwrap();
            instance.ensure_running().unwrap();
            assert!(instance.state().0);
            // The engine ended: no driver takes its place.
            drop(arrives);
            while instance.state().0 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            assert!(instance.ensure_running().is_err());
            assert!(!instance.state().0);
        });
    }
}
