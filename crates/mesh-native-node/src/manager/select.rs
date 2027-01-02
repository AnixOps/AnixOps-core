//! Choosing among the sessions of one peer (§7.6 points 3 and 6): probing a
//! silent carrier, falling back to TCP and switching to a standby.
//!
//! A displaced session only receives from then on, so a switch is never undone
//! without a new handshake and the choice cannot flap.

use std::num::NonZeroU32;
use std::time::Duration;

use mesh_native_core::session::{Carrier, Slot};
use mesh_native_core::MonoMs;

use super::initiator::later;
use super::Manager;
use crate::control::ADDR_PING;
use crate::link::Path;
use crate::peer::{SessionMeta, Watch, BETTER_MS};
use crate::{Env, PeerDirectory};

/// Silence after data after which the carrier is probed, and how often.
const QUIET: Duration = Duration::from_secs(2);
const PROBE_EVERY: Duration = Duration::from_secs(1);
/// UDP this silent brings TCP in (point 6).
const FALLBACK_MS: u64 = 3_000;
/// A carrier this silent is lost (point 3).
const LOST_MS: u64 = 5_000;
/// Probing stops after this; the next packet starts it again.
const GIVE_UP_MS: u64 = 60_000;

/// The link cost of §10.5 without loss and load, which a single session does
/// not measure.
fn cost(meta: &SessionMeta) -> u32 {
    let penalty = match meta.link.path().session() {
        Carrier::Udp => 0,
        Carrier::Quic => 3,
        Carrier::Tcp => 25,
        Carrier::Relay => 40,
    };
    (meta.rtt_ms / 2).max(1).saturating_add(2 + penalty)
}

/// The cheapest standby on another carrier than the current session.
struct Standby {
    carrier: Carrier,
    cost: u32,
    /// `None` without a current session.
    current: Option<u32>,
}

impl<D: PeerDirectory> Manager<'_, D> {
    /// Data left on the current session: expect to hear from that carrier,
    /// where there is another one to turn to.
    pub(super) fn watch_sent(&mut self, now: MonoMs, node: u32) {
        if self.routes.contains_key(&node) {
            return;
        }
        let other =
            self.directory.tcp_endpoint(node).is_some() || self.best_standby(now, node).is_some();
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        if peer.watch.is_none() && other {
            peer.watch = Some(Watch {
                since: now,
                next: later(now, QUIET),
            });
        }
    }

    /// An authenticated packet on the session `index`.
    pub(super) fn carrier_heard(&mut self, now: MonoMs, node: u32, index: NonZeroU32) {
        let current = self.current_path(now, node).map(Path::session);
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        let heard = peer.meta.get(&index).map(|meta| meta.link.path().session());
        if heard == current {
            peer.watch = None;
        }
    }

    fn best_standby(&mut self, now: MonoMs, node: u32) -> Option<Standby> {
        let peer = self.peers.get_mut(node)?;
        let sessions = &mut peer.sessions;
        let mut current = None;
        let mut standbys = Vec::new();
        for (&index, meta) in &peer.meta {
            match sessions.slot(now, index) {
                Some(Slot::Current) => current = Some(meta),
                Some(Slot::Standby) => standbys.push(meta),
                _ => {}
            }
        }
        let used = current.map(|meta| meta.link.path().session());
        let (carrier, cheapest) = standbys
            .into_iter()
            .map(|meta| (meta.link.path().session(), cost(meta)))
            .filter(|&(carrier, _)| Some(carrier) != used)
            .min_by_key(|&(_, cost)| cost)?;
        Some(Standby {
            carrier,
            cost: cheapest,
            current: current.map(cost),
        })
    }

    /// Remembers since when a standby costs less than 80 % of the current
    /// session. Without a current session it is due at once.
    pub(super) fn note_better(&mut self, now: MonoMs, node: u32) {
        let best = self
            .best_standby(now, node)
            .filter(|_| !self.routes.contains_key(&node))
            .filter(|best| {
                best.current
                    .is_none_or(|current| u64::from(best.cost) * 5 < u64::from(current) * 4)
            });
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        peer.better = best.map(|best| match (best.current, peer.better) {
            (None, _) => (best.carrier, MonoMs(now.0.saturating_sub(BETTER_MS))),
            (Some(_), Some((held, since))) if held == best.carrier => (held, since),
            _ => (best.carrier, now),
        });
    }

    fn switch_to(&mut self, env: &mut Env<'_>, node: u32, carrier: Carrier) {
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        if !peer.sessions.promote_standby(env.now, carrier) {
            return;
        }
        peer.watch = None;
        peer.better = None;
        self.settle(env.now, node);
    }

    /// The timers of §7.6 for one peer.
    pub(super) fn tick_select(&mut self, env: &mut Env<'_>, node: u32) {
        self.tick_better(env, node);
        self.tick_race(env, node);
        self.tick_watch(env, node);
    }

    fn tick_better(&mut self, env: &mut Env<'_>, node: u32) {
        self.note_better(env.now, node);
        let held = self.peers.get(node).and_then(|peer| peer.better);
        if let Some((carrier, since)) = held {
            if env.now.0.saturating_sub(since.0) >= BETTER_MS {
                self.switch_to(env, node, carrier);
            }
        }
    }

    fn tick_race(&mut self, env: &mut Env<'_>, node: u32) {
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        let Some(race) = peer.race.as_mut() else {
            return;
        };
        if race.due.is_none_or(|due| env.now < due) {
            return;
        }
        race.due = None;
        // A rekey has its connection already.
        if race.connection.is_some() {
            self.send_lane(env, node);
            return;
        }
        let up = peer.has_current(env.now);
        peer.race = None;
        if !up {
            self.dial_lane(env, node);
        }
    }

    fn tick_watch(&mut self, env: &mut Env<'_>, node: u32) {
        let routed = self.routes.contains_key(&node);
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        let Some(watch) = peer.watch else {
            return;
        };
        if env.now < watch.next {
            return;
        }
        let silent = env.now.0.saturating_sub(watch.since.0);
        if routed || silent >= GIVE_UP_MS || !peer.has_current(env.now) {
            peer.watch = None;
            return;
        }
        peer.watch = Some(Watch {
            since: watch.since,
            next: later(env.now, PROBE_EVERY),
        });
        if silent >= LOST_MS {
            if let Some(best) = self.best_standby(env.now, node) {
                self.switch_to(env, node, best.carrier);
                return;
            }
        }
        if silent >= FALLBACK_MS {
            self.fall_back(env, node);
        }
        self.probe_current(env, node);
    }

    /// TCP beside a new UDP handshake, while the silent session stays.
    fn fall_back(&mut self, env: &mut Env<'_>, node: u32) {
        let udp = matches!(self.current_path(env.now, node), Some(Path::Udp(_)));
        if !udp || self.directory.tcp_endpoint(node).is_none() {
            return;
        }
        self.start_attempt(env, node);
        self.dial_lane(env, node);
    }

    /// One-way traffic is silent for up to 10 s, so ask for an answer.
    fn probe_current(&mut self, env: &mut Env<'_>, node: u32) {
        let to = match self.current_path(env.now, node) {
            Some(Path::Udp(at)) => at,
            Some(Path::Stream(_, at)) => at,
            _ => return,
        };
        let mut body = [0; 10];
        body[0] = ADDR_PING;
        (env.entropy)(&mut body[1..9]);
        // Marked as a supplement: it asks for no ping in return (§8.5).
        body[9] = 1;
        self.send_on_address(env, node, &body, to);
    }
}
