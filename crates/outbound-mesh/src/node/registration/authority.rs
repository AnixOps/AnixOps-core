//! 将途经点的授权与租约绑定到同一生效点。

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
#[cfg(feature = "runtime")]
use std::time::Instant;

use crate::config::BidirectionalWaypoint;
use crate::node::Node;
use crate::waypoint::leases::Leases;

pub(crate) struct WaypointAuthority {
    pub(crate) config: BidirectionalWaypoint,
    pub(crate) leases: Leases,
}

impl WaypointAuthority {
    pub(crate) fn shared(config: &BidirectionalWaypoint) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self::new(config.clone())))
    }

    pub(crate) fn new(config: BidirectionalWaypoint) -> Self {
        Self {
            config,
            leases: Leases::default(),
        }
    }

    #[cfg(feature = "runtime")]
    pub(crate) fn replace(&mut self, value: BidirectionalWaypoint, now: Instant) {
        self.leases.retain_authorized(now, |identity, target| {
            value.enabled
                && value
                    .grants()
                    .iter()
                    .any(|grant| super::grant_allows(grant, identity, target))
        });
        self.config = value;
    }
}

impl Node {
    pub(in crate::node) fn waypoint_authority(&self) -> MutexGuard<'_, WaypointAuthority> {
        self.authority
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}
