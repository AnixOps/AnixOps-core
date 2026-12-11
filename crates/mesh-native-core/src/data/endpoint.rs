use core::time::Duration;

use super::{DataPayload, Received};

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
    issued: Duration,
}

/// Tracks the currently verified endpoint and bounded challenges for one
/// session. The host supplies monotonic elapsed time.
pub struct EndpointTracker<A> {
    current: A,
    pending: [Option<Pending<A>>; 2],
    issued: [Option<Duration>; CHALLENGE_LIMIT],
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

    pub(super) fn observe(
        &mut self,
        received: &Received,
        source: A,
        now: Duration,
        tx_id: u64,
    ) -> Option<EndpointChallenge<A>> {
        for slot in &mut self.pending {
            if slot.is_some_and(|pending| now.saturating_sub(pending.issued) >= VALID_FOR) {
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
        self.issue(source, now, tx_id)
    }

    fn issue(&mut self, source: A, now: Duration, tx_id: u64) -> Option<EndpointChallenge<A>> {
        if self.pending.iter().flatten().any(|pending| {
            pending.challenge.destination == source || pending.challenge.tx_id == tx_id
        }) {
            return None;
        }

        let slot = self.pending.iter_mut().find(|slot| slot.is_none())?;
        let rate_slot = self
            .issued
            .iter_mut()
            .find(|time| time.is_none_or(|time| now.saturating_sub(time) >= RATE_PERIOD))?;
        let challenge = EndpointChallenge {
            destination: source,
            tx_id,
        };
        *slot = Some(Pending {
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
