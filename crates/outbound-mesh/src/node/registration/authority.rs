//! 将途经点的授权与租约绑定到同一生效点。

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use crate::config::BidirectionalWaypoint;
use crate::node::Node;
use crate::waypoint::leases::Leases;
use crate::waypoint::nat::NatTable;

pub(crate) struct WaypointAuthority {
    pub(crate) config: BidirectionalWaypoint,
    pub(crate) leases: Leases,
    /// 与租约同一把锁保护，登记消失时同步清除映射。
    pub(crate) nat: NatTable,
    /// 数据面丢弃原因计数。
    pub(crate) counters: crate::waypoint::dataplane::Counters,
}

impl WaypointAuthority {
    pub(crate) fn shared(config: &BidirectionalWaypoint) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self::new(config.clone())))
    }

    pub(crate) fn new(config: BidirectionalWaypoint) -> Self {
        Self {
            config,
            leases: Leases::default(),
            nat: NatTable::default(),
            counters: Default::default(),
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
        self.sync_nat(now);
    }

    /// 清除登记已撤销、过期或失去授权的映射。每次租约变化后在同一把锁内调用。
    pub(crate) fn sync_nat(&mut self, now: Instant) {
        let leases = &self.leases;
        self.nat
            .retain_registrations(|id| leases.lookup(id, now).is_some(), now);
    }
}

impl Node {
    pub(in crate::node) fn waypoint_authority(&self) -> MutexGuard<'_, WaypointAuthority> {
        self.authority
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}
