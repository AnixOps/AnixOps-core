use std::collections::BTreeMap;

use super::PeerId;
use crate::net::IpNet;

/// 仅当所有有路由的目的均选中同一通告者时返回该节点。输入为已准入的可达路由。
pub(crate) fn sole_selected_peer(
    target: IpNet,
    rows: impl Iterator<Item = (IpNet, u32, PeerId)>,
) -> Option<PeerId> {
    let mut best = BTreeMap::new();
    for (net, hops, peer) in rows {
        // 覆盖目标的上级前缀裁至目标范围，仍按原前缀长度、跳数、节点编号选路。
        let range = if net.covers(&target) { target } else { net };
        let rank = (std::cmp::Reverse(net.prefix()), hops, peer);
        let current = best.entry(range).or_insert(rank);
        *current = (*current).min(rank);
    }
    // 按网络地址和前缀长度逆序遍历，子网先于父网。栈中各段互不重叠。
    let width = if target.is_ipv4() { 32 } else { 128 };
    let size = |net: IpNet| 1u128 << (width - net.prefix());
    let mut covered = Vec::new();
    let mut selected = None;
    for (net, (_, _, peer)) in best.into_iter().rev() {
        let mut remaining = size(net);
        while covered.last().is_some_and(|child| net.covers(child)) {
            remaining -= size(covered.pop()?);
        }
        if remaining != 0 {
            if selected.is_some_and(|previous| previous != peer) {
                return None;
            }
            selected = Some(peer);
        }
        covered.push(net);
    }
    selected
}
