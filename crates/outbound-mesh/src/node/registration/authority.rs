//! 将途经点的授权与租约绑定到同一生效点。

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use crate::config::BidirectionalWaypoint;
use crate::node::Node;
use crate::waypoint::leases::Leases;
use crate::waypoint::leases::Lost;
use crate::waypoint::nat::NatTable;

pub(crate) struct WaypointAuthority {
    pub(crate) config: BidirectionalWaypoint,
    pub(crate) leases: Leases,
    /// 与租约同一把锁保护，登记消失时同步清除映射。
    pub(crate) nat: NatTable,
    /// 数据面丢弃原因计数。
    pub(crate) counters: crate::waypoint::dataplane::Counters,
    /// 已撤销或被配置替换清除、尚未通知发起方的登记，由节点在下一次轮询送出
    /// 种类 8 代码 1（协议 §17.2.9）。
    pub(crate) lost: Vec<Lost>,
}

/// 待通知登记的上限，超出的计入 `Reason::Revoked` 丢弃数，登记照常清除。
#[cfg(feature = "runtime")]
pub(crate) const MAX_LOST: usize = 256;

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
            lost: Vec::new(),
        }
    }

    /// 替换授权配置并清除失去授权的登记。
    ///
    /// 登记在这里同步清除（返回前完成撤销），种类 8 代码 1 由节点在下一次轮询送出：
    /// 发起方凭自己仍有效的登记匹配该通知，先清后通知不改变效果。
    #[cfg(feature = "runtime")]
    pub(crate) fn replace(&mut self, value: BidirectionalWaypoint, now: Instant) {
        let lost = self.leases.retain_authorized(now, |identity, target| {
            value.enabled
                && value
                    .grants()
                    .iter()
                    .any(|grant| super::grant_allows(grant, identity, target))
        });
        self.config = value;
        self.record_lost(lost);
        self.sync_nat(now);
    }

    /// 记录待通知的登记。
    #[cfg(feature = "runtime")]
    pub(crate) fn record_lost(&mut self, lost: impl IntoIterator<Item = Lost>) {
        for item in lost {
            if self.lost.len() < MAX_LOST {
                self.lost.push(item);
            } else {
                self.counters
                    .count(crate::waypoint::dataplane::Reason::Revoked);
            }
        }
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
