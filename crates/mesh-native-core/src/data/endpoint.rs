use core::time::Duration;

use super::{DataPayload, Received};
use crate::{session::elapsed, MonoMs};

const VALID_FOR: Duration = Duration::from_secs(5);
const RATE_PERIOD: Duration = Duration::from_secs(1);
const CHALLENGE_LIMIT: usize = 4;

/// A direct challenge to send while continuing regular traffic to the current
/// endpoint. The caller is responsible for carrier I/O.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EndpointChallenge<A> {
    pub destination: A,
    tx_id: u64,
}

impl<A> EndpointChallenge<A> {
    /// Control body of an endpoint-validation AddrPing (§8.1A).
    pub fn control_body(&self) -> [u8; 10] {
        let mut body = [0; 10];
        body[0] = 0x27;
        body[1..9].copy_from_slice(&self.tx_id.to_le_bytes());
        body
    }
}

#[derive(Clone, Copy)]
struct Pending<A> {
    challenge: EndpointChallenge<A>,
    issued: MonoMs,
}

/// Tracks the currently verified endpoint and bounded challenges for one
/// session. The host supplies monotonic elapsed time.
pub struct EndpointTracker<A> {
    current: A,
    pending: [Option<Pending<A>>; 2],
    issued: [Option<MonoMs>; CHALLENGE_LIMIT],
}

impl<A: Copy + Eq> EndpointTracker<A> {
    pub fn new(current: A) -> Self {
        Self {
            current,
            pending: [None; 2],
            issued: [None; CHALLENGE_LIMIT],
        }
    }

    pub fn current(&self) -> A {
        self.current
    }

    /// Process the endpoint evidence in an authenticated datagram.
    /// Call once for the datagram on its ingress carrier.
    pub fn observe(
        &mut self,
        received: &Received,
        source: A,
        now: MonoMs,
        entropy: &mut dyn FnMut(&mut [u8]),
    ) -> Option<EndpointChallenge<A>> {
        for slot in &mut self.pending {
            if slot.is_some_and(|pending| elapsed(now, pending.issued, VALID_FOR)) {
                *slot = None;
            }
        }
        if !received.newest {
            return None;
        }
        let response = pong_id(received.payload());
        let confirmed = self.pending.iter_mut().find(|slot| {
            slot.is_some_and(|pending| {
                pending.challenge.destination == source && Some(pending.challenge.tx_id) == response
            })
        });
        if let Some(slot) = confirmed {
            self.current = source;
            *slot = None;
            return None;
        }
        if source == self.current {
            return None;
        }
        self.issue(source, now, entropy)
    }

    fn issue(
        &mut self,
        source: A,
        now: MonoMs,
        entropy: &mut dyn FnMut(&mut [u8]),
    ) -> Option<EndpointChallenge<A>> {
        if self
            .pending
            .iter()
            .flatten()
            .any(|pending| pending.challenge.destination == source)
        {
            return None;
        }
        let free_slot = self.pending.iter().position(Option::is_none)?;
        let rate_slot = self
            .issued
            .iter_mut()
            .find(|time| time.is_none_or(|time| elapsed(now, time, RATE_PERIOD)))?;
        let mut random = [0; 8];
        entropy(&mut random);
        let tx_id = u64::from_le_bytes(random);
        if self
            .pending
            .iter()
            .flatten()
            .any(|pending| pending.challenge.tx_id == tx_id)
        {
            return None;
        }
        let challenge = EndpointChallenge {
            destination: source,
            tx_id,
        };
        self.pending[free_slot] = Some(Pending {
            challenge,
            issued: now,
        });
        *rate_slot = Some(now);
        Some(challenge)
    }
}

fn pong_id(payload: DataPayload<'_>) -> Option<u64> {
    let DataPayload::Control(body) = payload else {
        return None;
    };
    if body.len() != 28 || body[0] != 0x28 || !matches!(body[9], 4 | 6) {
        return None;
    }
    Some(u64::from_le_bytes(body[1..9].try_into().ok()?))
}
