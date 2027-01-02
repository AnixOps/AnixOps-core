//! Moving one end-to-end session between a relay and a direct path (§8.7). The
//! session is never set up again.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use mesh_native_core::MonoMs;

use super::traversal::ACTIVE_MS;

/// How long a direct path has to hold before it takes over.
const SETTLE_MS: u64 = 5_000;
/// A direct path this silent is lost, under traffic.
const LOST_MS: u64 = 5_000;
/// Silence after which the path is probed.
const QUIET_MS: u64 = 2_000;
const PING_MS: u64 = 1_000;
/// A round trip older than this does not count as holding.
const HELD_MS: u64 = 2_500;

/// Where a peer's session stands.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathState {
    /// Nothing verified: the session stays where it is.
    Relay,
    /// A verified address that has to prove itself.
    Settling {
        address: SocketAddr,
        since: MonoMs,
        answered: MonoMs,
        rtt_ms: u32,
    },
    Direct {
        address: SocketAddr,
        since: MonoMs,
    },
}

/// What the supervisor learns about a peer before deciding.
#[derive(Clone, Copy, Debug, Default)]
pub struct PathView {
    /// The relay to use or fall back to, if one is known.
    pub hop: Option<u32>,
    /// The link session with `hop` is up.
    pub relay_alive: bool,
    /// The last authenticated packet that came straight from the peer.
    pub direct_heard: Option<MonoMs>,
    /// The last time the peer's packets came through `hop`.
    pub relay_heard: Option<MonoMs>,
    /// The session sends straight to the peer now.
    pub is_direct: bool,
    /// The last inner packet in either direction.
    pub traffic: Option<MonoMs>,
    /// The relay path's round trip, when a path probe knows it.
    pub relay_cost_ms: Option<u32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathAction {
    /// Probe the address once.
    Ping { node: u32, address: SocketAddr },
    /// Send the session's packets straight to `address`.
    UseDirect { node: u32, address: SocketAddr },
    /// Send them through `hop` again.
    UseRelay { node: u32, hop: u32 },
}

struct Path {
    state: PathState,
    pinged: Option<MonoMs>,
    /// When traffic last started again after a pause.
    resumed: MonoMs,
    idle: bool,
}

#[derive(Default)]
pub struct PathSupervisor {
    paths: BTreeMap<u32, Path>,
}

impl PathSupervisor {
    pub fn state(&self, node: u32) -> PathState {
        self.paths.get(&node).map_or(PathState::Relay, |p| p.state)
    }

    pub fn forget(&mut self, node: u32) {
        self.paths.remove(&node);
    }

    pub fn nodes(&self) -> Vec<u32> {
        self.paths.keys().copied().collect()
    }

    fn path(&mut self, now: MonoMs, node: u32) -> &mut Path {
        self.paths.entry(node).or_insert(Path {
            state: PathState::Relay,
            pinged: None,
            resumed: now,
            idle: false,
        })
    }

    /// A verified address of a session that is relayed.
    pub fn verified(&mut self, now: MonoMs, node: u32, address: SocketAddr, rtt_ms: u32) {
        let path = self.path(now, node);
        if !matches!(path.state, PathState::Direct { .. }) {
            path.state = PathState::Settling {
                address,
                since: now,
                answered: now,
                rtt_ms,
            };
        }
    }

    /// A later answer from the address being settled.
    pub fn answered(&mut self, now: MonoMs, node: u32, from: SocketAddr, rtt_ms: u32) {
        if let Some(Path {
            state:
                PathState::Settling {
                    address,
                    answered,
                    rtt_ms: held,
                    ..
                },
            ..
        }) = self.paths.get_mut(&node)
        {
            if *address == from {
                *answered = now;
                *held = rtt_ms;
            }
        }
    }

    /// Decides for one peer. Call it about twice a second while it matters.
    pub fn check(&mut self, now: MonoMs, node: u32, view: PathView) -> Option<PathAction> {
        let path = self.path(now, node);
        let busy = view
            .traffic
            .is_some_and(|at| now.0.saturating_sub(at.0) < ACTIVE_MS);
        if busy && path.idle {
            path.resumed = now;
        }
        path.idle = !busy;
        match path.state {
            PathState::Relay => fallback(path, now, node, view, busy),
            PathState::Settling { .. } => settle(path, now, node, view),
            PathState::Direct { address, since } => {
                if !busy {
                    return None;
                }
                let heard = view
                    .direct_heard
                    .map_or(since, |at| at.max(since))
                    .max(path.resumed);
                let silent = now.0.saturating_sub(heard.0);
                match view.hop {
                    Some(hop) if silent >= LOST_MS && view.relay_alive => {
                        path.state = PathState::Relay;
                        Some(PathAction::UseRelay { node, hop })
                    }
                    _ if silent >= QUIET_MS => ping(path, now, node, address),
                    _ => None,
                }
            }
        }
    }
}

fn ping(path: &mut Path, now: MonoMs, node: u32, address: SocketAddr) -> Option<PathAction> {
    if path
        .pinged
        .is_some_and(|at| now.0.saturating_sub(at.0) < PING_MS)
    {
        return None;
    }
    path.pinged = Some(now);
    Some(PathAction::Ping { node, address })
}

/// A direct session nothing was supervising, whose peer now speaks through a
/// relay and no longer directly, follows it.
fn fallback(
    path: &mut Path,
    now: MonoMs,
    node: u32,
    view: PathView,
    busy: bool,
) -> Option<PathAction> {
    let relayed = view.relay_heard?;
    let direct = view.direct_heard.unwrap_or(path.resumed);
    let moved = relayed > direct && now.0.saturating_sub(direct.0) >= LOST_MS;
    let hop = view.hop.filter(|_| view.is_direct && view.relay_alive)?;
    (busy && moved).then_some(PathAction::UseRelay { node, hop })
}

/// §8.7 point 1: below 80 % of the relay's cost for five seconds, or at once
/// when the relay is gone. Without a measured relay cost the relay's penalty
/// is taken to make any held direct path the cheaper one.
fn settle(path: &mut Path, now: MonoMs, node: u32, view: PathView) -> Option<PathAction> {
    let PathState::Settling {
        address,
        since,
        answered,
        rtt_ms,
    } = path.state
    else {
        return None;
    };
    let relay_gone = view.hop.is_some() && !view.relay_alive;
    let cheaper = view
        .relay_cost_ms
        .is_none_or(|relay| u64::from(rtt_ms) * 5 < u64::from(relay) * 4);
    let stale = now.0.saturating_sub(answered.0) >= HELD_MS;
    if stale && now.0.saturating_sub(answered.0) >= LOST_MS {
        path.state = PathState::Relay;
        return None;
    }
    let mut since = since;
    if stale || !cheaper {
        since = now;
        path.state = PathState::Settling {
            address,
            since,
            answered,
            rtt_ms,
        };
    }
    if relay_gone || now.0.saturating_sub(since.0) >= SETTLE_MS {
        path.state = PathState::Direct {
            address,
            since: now,
        };
        return Some(PathAction::UseDirect { node, address });
    }
    ping(path, now, node, address)
}
