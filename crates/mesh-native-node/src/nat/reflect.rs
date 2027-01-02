//! The reflection service of §8.3, over link sessions only.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use mesh_native_core::MonoMs;

use super::wire::{address, array, put_address, ADDRESS_LEN};

pub const REFLECT_REQ: u8 = 0x50;
pub const REFLECT_RESP: u8 = 0x51;
const REQUEST_LEN: usize = 9;
const RESPONSE_LEN: usize = 9 + ADDRESS_LEN;
const INTERVAL_MS: u64 = 1_000;
const MAX_SESSIONS: usize = 4096;
/// Observations kept for the candidate list.
const MAX_OBSERVED: usize = 4;

/// Answers one request per session and second.
#[derive(Default)]
pub struct ReflectServer {
    answered: BTreeMap<u32, MonoMs>,
}

impl ReflectServer {
    /// `source` is where the link session's packets come from.
    pub fn answer(
        &mut self,
        now: MonoMs,
        node: u32,
        request: &[u8],
        source: SocketAddr,
    ) -> Option<Vec<u8>> {
        if request.len() != REQUEST_LEN || request[0] != REFLECT_REQ {
            return None;
        }
        let soon = self
            .answered
            .get(&node)
            .is_some_and(|at| now.0.saturating_sub(at.0) < INTERVAL_MS);
        if soon {
            return None;
        }
        if self.answered.len() >= MAX_SESSIONS {
            self.answered
                .retain(|_, at| now.0.saturating_sub(at.0) < INTERVAL_MS);
        }
        self.answered.insert(node, now);
        let mut response = vec![REFLECT_RESP];
        response.extend_from_slice(&request[1..]);
        put_address(&mut response, source);
        Some(response)
    }
}

/// Asks reflectors and keeps what they saw.
#[derive(Default)]
pub struct ReflectClient {
    pending: BTreeMap<u32, ([u8; 8], MonoMs)>,
    /// `(reflector, address)`, oldest observation first.
    observed: Vec<(u32, SocketAddr)>,
}

impl ReflectClient {
    /// The request to send to `reflector`, at most one per second.
    pub fn request(
        &mut self,
        now: MonoMs,
        reflector: u32,
        entropy: &mut dyn FnMut(&mut [u8]),
    ) -> Option<Vec<u8>> {
        let soon = self
            .pending
            .get(&reflector)
            .is_some_and(|(_, at)| now.0.saturating_sub(at.0) < INTERVAL_MS);
        if soon {
            return None;
        }
        let mut nonce = [0; 8];
        entropy(&mut nonce);
        self.pending.insert(reflector, (nonce, now));
        let mut request = vec![REFLECT_REQ];
        request.extend_from_slice(&nonce);
        Some(request)
    }

    /// True if the response changed the observed addresses.
    pub fn response(&mut self, reflector: u32, body: &[u8]) -> bool {
        if body.len() != RESPONSE_LEN || body[0] != REFLECT_RESP {
            return false;
        }
        let expected = self.pending.get(&reflector).map(|&(nonce, _)| nonce);
        if expected.is_none() || array(body, 1) != expected {
            return false;
        }
        let Some(seen) = address(&body[REQUEST_LEN..]) else {
            return false;
        };
        self.pending.remove(&reflector);
        if self.observed.contains(&(reflector, seen)) {
            return false;
        }
        self.observed.retain(|&(held, _)| held != reflector);
        if self.observed.len() >= MAX_OBSERVED {
            self.observed.remove(0);
        }
        self.observed.push((reflector, seen));
        true
    }

    /// Drops every observation, as after a network change.
    pub fn clear(&mut self) {
        self.pending.clear();
        self.observed.clear();
    }

    /// Distinct observed addresses, oldest first.
    pub fn addresses(&self) -> Vec<SocketAddr> {
        let mut out = Vec::new();
        for &(_, seen) in &self.observed {
            if !out.contains(&seen) {
                out.push(seen);
            }
        }
        out
    }

    /// Two reflectors saw different ports: a NAT that picks one per
    /// destination (§8.6).
    pub fn hard_nat(&self) -> bool {
        self.observed.iter().enumerate().any(|(at, (_, first))| {
            self.observed[at + 1..]
                .iter()
                .any(|(_, other)| other.ip() == first.ip() && other.port() != first.port())
        })
    }
}
