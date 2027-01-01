//! Pushing RevNotice after a manifest was verified and applied (§11.7 points
//! 7a and 7b). Only a hint: what is lost here the reconciliation brings.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use mesh_native_core::MonoMs;

use super::window::{random, Window};
use super::wire::Message;
use super::Outputs;

const FANOUT: usize = 8;
const QUEUE: usize = 64;
const LINK_INTERVAL_MS: u64 = 10_000;
const PER_MINUTE: usize = 60;
const REMEMBERED: usize = 1_024;

type Hash = [u8; 32];

#[derive(Default)]
pub(crate) struct Push {
    queue: Vec<(u64, Hash, u32)>,
    /// Manifests already pushed, each at most once.
    done: VecDeque<Hash>,
    sent: BTreeMap<u32, MonoMs>,
    node: Window,
}

impl Push {
    /// Picks up to eight of `links` at random, leaving out those that already
    /// announced the manifest.
    pub fn offer(
        &mut self,
        entropy: &mut dyn FnMut(&mut [u8]),
        (version, hash): (u64, Hash),
        links: impl Iterator<Item = u32>,
        told: &BTreeSet<u32>,
    ) {
        if self.done.contains(&hash) {
            return;
        }
        self.done.push_back(hash);
        if self.done.len() > REMEMBERED {
            self.done.pop_front();
        }
        let mut eligible: Vec<u32> = links.filter(|peer| !told.contains(peer)).collect();
        for _ in 0..FANOUT {
            if eligible.is_empty() {
                break;
            }
            let at = random(entropy, eligible.len() as u64 - 1);
            let peer = eligible.swap_remove(at as usize);
            self.queue.push((version, hash, peer));
        }
        while self.queue.len() > QUEUE {
            let lowest = self
                .queue
                .iter()
                .enumerate()
                .min_by_key(|(_, entry)| entry.0)
                .map(|(at, _)| at);
            if let Some(at) = lowest {
                self.queue.remove(at);
            }
        }
    }

    /// Sends what the per-link and node limits allow.
    pub fn flush(&mut self, now: MonoMs, out: &mut Outputs) {
        let mut at = 0;
        while let Some(&(version, hash, peer)) = self.queue.get(at) {
            if self.link_opens(peer) > now || !self.node.admit(now, 60_000, PER_MINUTE) {
                at += 1;
                continue;
            }
            self.queue.remove(at);
            self.sent.insert(peer, now);
            out.send(peer, &Message::RevNotice { version, hash });
        }
    }

    fn link_opens(&self, peer: u32) -> MonoMs {
        self.sent
            .get(&peer)
            .map_or(MonoMs(0), |at| MonoMs(at.0 + LINK_INTERVAL_MS))
    }

    pub fn link_down(&mut self, peer: u32) {
        self.queue.retain(|&(_, _, to)| to != peer);
    }

    pub fn next_deadline(&self) -> Option<MonoMs> {
        let node = self.node.opens(60_000, PER_MINUTE).unwrap_or_default();
        self.queue
            .iter()
            .map(|&(_, _, peer)| self.link_opens(peer).max(node))
            .min()
    }
}
