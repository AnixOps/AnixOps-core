//! The limit on hole punching requests (spec §20.2 step 3).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use crate::direct::{PUNCH_PEERS, PUNCH_PER_MINUTE, PUNCH_PER_PEER_PER_SECOND};

/// Limits `SendUdpHolePunchPacket` (spec §20.2 step 3): the call makes this
/// node send a packet to an address the caller names, so it is limited per
/// caller and in total.
#[derive(Default)]
pub struct PunchLimiter {
    peers: BTreeMap<u32, (Instant, u32)>,
    minute: Option<(Instant, u32)>,
}

impl PunchLimiter {
    /// Whether `peer` may have a packet sent now; counts it when it may.
    pub fn allow(&mut self, peer: u32, now: Instant) -> bool {
        let total = match self.minute {
            Some((start, count))
                if now.saturating_duration_since(start) < Duration::from_secs(60) =>
            {
                (start, count)
            }
            _ => (now, 0),
        };
        if total.1 >= PUNCH_PER_MINUTE {
            self.minute = Some(total);
            return false;
        }
        if self.peers.len() >= PUNCH_PEERS {
            self.peers.retain(|_, (start, _)| {
                now.saturating_duration_since(*start) < Duration::from_secs(1)
            });
        }
        let own = match self.peers.get(&peer) {
            Some(&(start, count))
                if now.saturating_duration_since(start) < Duration::from_secs(1) =>
            {
                (start, count)
            }
            _ => (now, 0),
        };
        if own.1 >= PUNCH_PER_PEER_PER_SECOND {
            self.peers.insert(peer, own);
            return false;
        }
        if !self.peers.contains_key(&peer) && self.peers.len() >= PUNCH_PEERS {
            return false;
        }
        self.peers.insert(peer, (own.0, own.1 + 1));
        self.minute = Some((total.0, total.1 + 1));
        true
    }
}
