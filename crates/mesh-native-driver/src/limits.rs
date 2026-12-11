//! Packet buffering while the driver establishes a peer handshake (§3.7).

use mesh_native_core::admission::AdmissionConfig;
use std::collections::VecDeque;

/// A preallocated FIFO for one destination's packets while its handshake is pending.
pub struct PendingPackets<Packet> {
    queue: VecDeque<Packet>,
    limit: usize,
}

impl<Packet> PendingPackets<Packet> {
    pub fn new(config: AdmissionConfig) -> Self {
        let limit = config.pending_packets_per_peer();
        Self {
            queue: VecDeque::with_capacity(limit),
            limit,
        }
    }

    /// Append a packet and return the oldest one if the protocol queue limit is reached.
    pub fn push(&mut self, packet: Packet) -> Option<Packet> {
        let discarded = if self.queue.len() == self.limit {
            self.queue.pop_front()
        } else {
            None
        };
        self.queue.push_back(packet);
        discarded
    }

    pub fn pop(&mut self) -> Option<Packet> {
        self.queue.pop_front()
    }
}
