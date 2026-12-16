//! Selects the packet's custom path for forwarding or inspection.

use super::*;

impl PathRuntime {
    /// How to send an IP packet to `destination` (an address) that goes to
    /// node `b`, whose virtual addresses are `owner` (spec §17.2.2). `member`
    /// tells whether `destination` is a member's virtual address. `None`
    /// when no path matches. One-way subnet paths are judged again when
    /// their advertiser changes. Bidirectional paths are judged per actual
    /// gateway and route to `Node::send_bidirectional`, or fall back.
    pub fn outbound(
        &mut self,
        destination: IpAddr,
        member: bool,
        b: u32,
        owner: &[IpAddr],
        facts: &dyn Facts,
        now: Instant,
    ) -> Option<Outbound> {
        let index = self.find(destination, member, owner)?;
        if self.entries[index].path.bidirectional {
            return Some(self.bidirectional_outbound(index, destination, member, b, facts, now));
        }
        let entry = &mut self.entries[index];
        if needs_destination_update(entry, b) {
            entry.destination = Some(b);
            self.evaluate(facts, now);
        }
        let entry = &mut self.entries[index];
        entry.used = Some(now);
        Some(outbound_for(entry, destination))
    }

    /// Reads the effective route without marking the path used. When forwarding
    /// would update the destination, assess the same candidate without changing
    /// the live path or health probes.
    pub(crate) fn probe_route(
        &self,
        destination: IpAddr,
        member: bool,
        advertiser: u32,
        owner: &[IpAddr],
        facts: &dyn Facts,
        now: Instant,
    ) -> Route {
        let Some(index) = self.find(destination, member, owner) else {
            return Route::Default;
        };
        let entry = &self.entries[index];
        // 双向路径的跳序诊断另行实现；此处按默认路径处理。
        if entry.path.bidirectional {
            return Route::Default;
        }
        if !needs_destination_update(entry, advertiser) {
            return outbound_for(entry, destination).route;
        }

        let mut candidate = entry.clone();
        candidate.destination = Some(advertiser);
        candidate.ids = candidate
            .path
            .via
            .iter()
            .map(|address| single(facts.owners(*address)))
            .collect();
        // The judge only uses a contiguous resolved prefix. Copy at most
        // those sequences, keeping the active probe windows intact.
        let mut sequences = BTreeMap::new();
        let mut prefix = Vec::new();
        for id in candidate.ids.iter().map_while(|id| *id) {
            prefix.push(id);
            if let Some(state) = self.sequences.get(&prefix) {
                sequences.insert(prefix.clone(), state.clone());
            }
        }
        judge(
            &mut candidate,
            &self.caps,
            &mut sequences,
            self.encrypted,
            facts,
            now,
        );
        outbound_for(&candidate, destination).route
    }

    /// The MSS limit for a TCP SYN or SYN-ACK that arrived from the network
    /// with source address `source`, sent by a node whose virtual addresses
    /// are `sender` (spec §17.2.5, size, rule 2, matched by source).
    pub fn inbound_mss(&self, source: IpAddr, member: bool, sender: &[IpAddr]) -> Option<u16> {
        let index = self.find(source, member, sender)?;
        let entry = &self.entries[index];
        // 双向回程由末端途经点还原，不按单向路径限制 MSS。
        if entry.path.bidirectional {
            return None;
        }
        let ipv6 = source.is_ipv6();
        match &entry.plan {
            Plan::Strict(waypoints) | Plan::Prefix { waypoints, .. } => {
                Some(waypoint::max_mss(waypoints.len() - 1, ipv6))
            }
            Plan::Pending => Some(waypoint::max_mss(
                entry.path.via.len().saturating_sub(1),
                ipv6,
            )),
            _ => None,
        }
    }

    fn find(&self, address: IpAddr, member: bool, owner: &[IpAddr]) -> Option<usize> {
        if owner.is_empty() {
            return waypoint::match_path(&self.paths, address, member, None);
        }
        owner
            .iter()
            .find_map(|owner| waypoint::match_path(&self.paths, address, member, Some(*owner)))
    }
}

fn needs_destination_update(entry: &Entry, advertiser: u32) -> bool {
    entry.destination != Some(advertiser)
}

fn outbound_for(entry: &Entry, destination: IpAddr) -> Outbound {
    let ipv6 = destination.is_ipv6();
    match &entry.plan {
        Plan::Strict(waypoints) | Plan::Prefix { waypoints, .. } => Outbound {
            mss: Some(waypoint::max_mss(waypoints.len() - 1, ipv6)),
            route: Route::Encapsulate(waypoints.clone()),
        },
        Plan::FirstHop { neighbour, .. } => Outbound {
            route: Route::FirstHop(*neighbour),
            mss: None,
        },
        Plan::Pending => Outbound {
            route: Route::Default,
            mss: Some(waypoint::max_mss(
                entry.path.via.len().saturating_sub(1),
                ipv6,
            )),
        },
        Plan::Direct | Plan::Fallback { .. } => Outbound::DEFAULT,
    }
}
