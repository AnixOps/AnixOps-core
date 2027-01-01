//! The bounded flow table of §§12.1 and 12.3.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr};

use mesh_native_core::MonoMs;

/// UDP and ICMP flows end after this much silence (§12.3).
const DATAGRAM_IDLE_MS: u64 = 60_000;
/// TCP flows end after this much silence (§12.3).
const STREAM_IDLE_MS: u64 = 300_000;
const RATE_WINDOW_MS: u64 = 1_000;

/// The flow budget of one platform (§12.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FlowLimits {
    pub entries: usize,
    /// Entries one peer can hold.
    pub per_peer: usize,
    /// New entries one peer can cause in any second.
    pub new_per_second: usize,
}

impl FlowLimits {
    /// Desktop and server.
    pub const DESKTOP: Self = Self::new(16_384, 1_024, 200);
    pub const OPENWRT: Self = Self::new(4_096, 256, 200);
    pub const ANDROID: Self = Self::new(4_096, 256, 50);
    pub const IOS: Self = Self::new(2_048, 128, 50);

    const fn new(entries: usize, per_peer: usize, new_per_second: usize) -> Self {
        Self {
            entries,
            per_peer,
            new_per_second,
        }
    }
}

/// One connection with one peer, seen from this node.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct FlowKey {
    pub peer: u32,
    pub protocol: u8,
    pub local: IpAddr,
    pub remote: IpAddr,
    /// An echo identifier stands in both ports.
    pub local_port: u16,
    pub remote_port: u16,
    /// Keeps this side's echo requests apart from the peer's.
    pub local_echo: bool,
}

/// Who opened the flow. Only a local one lets the peer's packets pass without
/// a rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Origin {
    Local,
    Peer,
}

#[derive(Clone, Copy)]
struct Entry {
    origin: Origin,
    ends: MonoMs,
}

#[derive(Default)]
struct PeerFlows {
    held: usize,
    /// When entries were added during the last second.
    recent: VecDeque<MonoMs>,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum FlowRefusal {
    Full,
    Rate,
}

pub(crate) struct FlowTable {
    limits: FlowLimits,
    entries: BTreeMap<FlowKey, Entry>,
    /// The same entries by the instant they end.
    ends: BTreeSet<(MonoMs, FlowKey)>,
    peers: BTreeMap<u32, PeerFlows>,
}

impl FlowTable {
    pub fn new(limits: FlowLimits) -> Self {
        Self {
            limits,
            entries: BTreeMap::new(),
            ends: BTreeSet::new(),
            peers: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Who opened a flow that is still alive.
    pub fn origin(&mut self, now: MonoMs, key: &FlowKey) -> Option<Origin> {
        self.expire(now);
        self.entries.get(key).map(|entry| entry.origin)
    }

    /// Restarts the idle timer of a live flow. False if there is none.
    pub fn refresh(&mut self, now: MonoMs, key: &FlowKey) -> bool {
        self.expire(now);
        let Some(entry) = self.entries.get_mut(key) else {
            return false;
        };
        self.ends.remove(&(entry.ends, *key));
        entry.ends = ends(now, key.protocol);
        self.ends.insert((entry.ends, *key));
        true
    }

    /// Refreshes a flow or adds it. A full table evicts nothing (§12.3).
    pub fn admit(&mut self, now: MonoMs, key: FlowKey, origin: Origin) -> Result<(), FlowRefusal> {
        if self.refresh(now, &key) {
            return Ok(());
        }
        let held = self.peers.get(&key.peer).map_or(0, |peer| peer.held);
        if self.entries.len() >= self.limits.entries || held >= self.limits.per_peer {
            return Err(FlowRefusal::Full);
        }
        if self.limits.new_per_second == 0 {
            return Err(FlowRefusal::Rate);
        }
        let peer = self.peers.entry(key.peer).or_default();
        while peer
            .recent
            .front()
            .is_some_and(|at| now.0.saturating_sub(at.0) >= RATE_WINDOW_MS)
        {
            peer.recent.pop_front();
        }
        if peer.recent.len() >= self.limits.new_per_second {
            return Err(FlowRefusal::Rate);
        }
        peer.recent.push_back(now);
        peer.held += 1;
        let entry = Entry {
            origin,
            ends: ends(now, key.protocol),
        };
        self.entries.insert(key, entry);
        self.ends.insert((entry.ends, key));
        Ok(())
    }

    /// Drops every flow with `peer`. Costs only that peer's entries.
    pub fn forget(&mut self, peer: u32) {
        if self.peers.remove(&peer).is_none() {
            return;
        }
        let lowest = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let first = FlowKey {
            peer,
            protocol: 0,
            local: lowest,
            remote: lowest,
            local_port: 0,
            remote_port: 0,
            local_echo: false,
        };
        let held: Vec<(MonoMs, FlowKey)> = self
            .entries
            .range(first..)
            .take_while(|(key, _)| key.peer == peer)
            .map(|(key, entry)| (entry.ends, *key))
            .collect();
        for flow in held {
            self.entries.remove(&flow.1);
            self.ends.remove(&flow);
        }
    }

    fn expire(&mut self, now: MonoMs) {
        while self.ends.first().is_some_and(|(at, _)| *at <= now) {
            let Some((_, key)) = self.ends.pop_first() else {
                return;
            };
            self.entries.remove(&key);
            if let Some(peer) = self.peers.get_mut(&key.peer) {
                peer.held = peer.held.saturating_sub(1);
                if peer.held == 0 {
                    self.peers.remove(&key.peer);
                }
            }
        }
    }
}

fn ends(now: MonoMs, protocol: u8) -> MonoMs {
    let idle = if protocol == 6 {
        STREAM_IDLE_MS
    } else {
        DATAGRAM_IDLE_MS
    };
    MonoMs(now.0.saturating_add(idle))
}
