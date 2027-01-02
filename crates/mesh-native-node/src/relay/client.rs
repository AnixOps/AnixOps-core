//! A node's reservations at the relays it wants to stay reachable through
//! (§9.2).

use std::collections::BTreeMap;

use mesh_native_core::MonoMs;

use super::messages::{Ack, Reserve, ACCEPTED, RELAY_RESERVE_ACK};
use crate::{Env, Event, Manager, PeerDirectory};

const ASKED_TTL_S: u32 = 600;
/// Before asking again after no answer.
const UNANSWERED_MS: u64 = 30_000;
/// Before asking again after a refusal.
const REFUSED_MS: u64 = 60_000;
/// Before trying again when there was no session to ask in.
const NO_SESSION_MS: u64 = 1_000;

struct Wanted {
    max_rate_kbps: u32,
    due: MonoMs,
    /// A request is out, and only then is an answer taken.
    asked: bool,
    /// The granted reservation, until when and at what rate.
    held: Option<(MonoMs, u32)>,
}

/// Reservations this node keeps. Renewal starts at half the granted time.
#[derive(Default)]
pub struct ReservationClient {
    wanted: BTreeMap<u32, Wanted>,
}

impl ReservationClient {
    /// Keeps a reservation at `relay` from now on. 0 asks for its default rate.
    pub fn want(&mut self, now: MonoMs, relay: u32, max_rate_kbps: u32) {
        self.wanted.entry(relay).or_insert(Wanted {
            max_rate_kbps,
            due: now,
            asked: false,
            held: None,
        });
    }

    /// Stops renewing; the relay lets the reservation run out.
    pub fn forget(&mut self, relay: u32) {
        self.wanted.remove(&relay);
    }

    /// The granted rate in kbit/s while the reservation at `relay` runs.
    pub fn active(&self, now: MonoMs, relay: u32) -> Option<u32> {
        let (ends, rate) = self.wanted.get(&relay)?.held?;
        (now < ends).then_some(rate)
    }

    /// When [`Self::pump`] next has work.
    pub fn next_deadline(&self) -> Option<MonoMs> {
        self.wanted.values().map(|wanted| wanted.due).min()
    }

    /// Sends the requests that are due, asking for a session where none is.
    pub fn pump<D: PeerDirectory>(&mut self, manager: &mut Manager<'_, D>, env: &mut Env<'_>) {
        for (relay, request) in self.due(env.now) {
            // An access node is never asked to relay (§9.1).
            if !manager.directory().may_relay(relay) {
                continue;
            }
            if manager.send_control(env, relay, &request).is_err() {
                manager.connect(env, relay);
                self.retry(env.now, relay);
            }
        }
    }

    fn due(&mut self, now: MonoMs) -> Vec<(u32, [u8; 9])> {
        self.wanted
            .iter_mut()
            .filter(|(_, wanted)| wanted.due <= now)
            .map(|(&relay, wanted)| {
                wanted.asked = true;
                wanted.due = MonoMs(now.0.saturating_add(UNANSWERED_MS));
                let request = Reserve {
                    ttl_s: ASKED_TTL_S,
                    max_rate_kbps: wanted.max_rate_kbps,
                };
                (relay, request.encode())
            })
            .collect()
    }

    fn retry(&mut self, now: MonoMs, relay: u32) {
        if let Some(wanted) = self.wanted.get_mut(&relay) {
            wanted.asked = false;
            wanted.due = MonoMs(now.0.saturating_add(NO_SESSION_MS));
        }
    }

    /// Takes the answers to its requests and returns every other event.
    pub fn handle_event(&mut self, now: MonoMs, event: Event) -> Option<Event> {
        match event {
            Event::Control {
                peer,
                relayed: false,
                body,
            } if body.first() == Some(&RELAY_RESERVE_ACK) => {
                if let Some(ack) = Ack::parse(&body) {
                    self.on_ack(now, peer, ack);
                }
                None
            }
            other => Some(other),
        }
    }

    /// An answer nobody waits for changes nothing, and a relay cannot grant
    /// more than was asked.
    fn on_ack(&mut self, now: MonoMs, relay: u32, ack: Ack) {
        let Some(wanted) = self.wanted.get_mut(&relay).filter(|wanted| wanted.asked) else {
            return;
        };
        wanted.asked = false;
        let ttl_ms = u64::from(ack.ttl_s.min(ASKED_TTL_S)) * 1_000;
        if ack.status != ACCEPTED || ttl_ms == 0 {
            // A reservation already held stays (§9.2).
            wanted.due = MonoMs(now.0.saturating_add(REFUSED_MS));
            return;
        }
        wanted.held = Some((MonoMs(now.0.saturating_add(ttl_ms)), ack.rate_kbps));
        wanted.due = MonoMs(now.0.saturating_add(ttl_ms / 2));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RELAY: u32 = 2;

    fn ack(status: u8, ttl_s: u32) -> Event {
        let ack = Ack {
            status,
            ttl_s,
            rate_kbps: 16_000,
        };
        Event::Control {
            peer: RELAY,
            relayed: false,
            body: ack.encode().to_vec(),
        }
    }

    #[test]
    fn a_reservation_is_renewed_at_half_time() {
        let mut client = ReservationClient::default();
        client.want(MonoMs(0), RELAY, 0);
        // Nothing was asked yet.
        client.handle_event(MonoMs(0), ack(ACCEPTED, 600));
        assert_eq!(client.active(MonoMs(0), RELAY), None);
        assert_eq!(client.due(MonoMs(0)).len(), 1);
        client.handle_event(MonoMs(10), ack(ACCEPTED, 100));
        assert_eq!(client.active(MonoMs(10), RELAY), Some(16_000));
        assert_eq!(client.next_deadline(), Some(MonoMs(50_010)));
        assert!(client.due(MonoMs(50_009)).is_empty());
        assert_eq!(client.due(MonoMs(50_010)).len(), 1);
        // A refused renewal leaves what is held.
        client.handle_event(MonoMs(50_020), ack(2, 0));
        assert_eq!(client.active(MonoMs(100_009), RELAY), Some(16_000));
        assert_eq!(client.active(MonoMs(100_010), RELAY), None);
        assert_eq!(client.next_deadline(), Some(MonoMs(110_020)));
    }

    #[test]
    fn a_relay_cannot_stretch_a_grant() {
        let mut client = ReservationClient::default();
        client.want(MonoMs(0), RELAY, 0);
        client.due(MonoMs(0));
        client.handle_event(MonoMs(0), ack(ACCEPTED, u32::MAX));
        assert_eq!(client.next_deadline(), Some(MonoMs(300_000)));
        assert_eq!(client.active(MonoMs(600_000), RELAY), None);
        // A second answer to one request is ignored.
        client.handle_event(MonoMs(1), ack(1, 0));
        assert_eq!(client.next_deadline(), Some(MonoMs(300_000)));
    }
}
