//! GraphVersion exchange and refresh limits (§11.6). Everything here is an
//! unproven hint: it only makes the node ask the control plane earlier.

use std::collections::BTreeMap;

use mesh_native_core::MonoMs;
use mesh_native_graph::PageKind;

use super::window::{jitter, random, Window};
use super::wire::Message;
use super::{Discard, Outputs, SpreadEnv, SpreadOutput};

const FIRST_DELAY_MS: u64 = 30_000;
const INTERVAL_MS: u64 = 300_000;
const RECEIVE_INTERVAL_MS: u64 = 60_000;
const VERSION_WINDOW: u64 = 1 << 16;
const REFRESH_INTERVAL_MS: u64 = 60_000;
const REFRESH_JITTER_MS: u64 = 30_000;
const PAGE_INTERVAL_MS: u64 = 60_000;
const PAGES_PER_MINUTE: usize = 4;
const PENALTY_MS: u64 = 3_600_000;

struct Link {
    send_at: MonoMs,
    received: Option<MonoMs>,
}

#[derive(Default)]
pub(crate) struct Hint {
    links: BTreeMap<u32, Link>,
    /// Neighbors not believed until then. Reconnecting does not clear it.
    ignored: BTreeMap<u32, MonoMs>,
    /// Versions neighbors claimed since the last refresh request.
    claims: BTreeMap<u32, u64>,
    /// Those behind the refresh that is running.
    asked: BTreeMap<u32, u64>,
    refresh_at: Option<MonoMs>,
    refreshed: Option<MonoMs>,
    pages: BTreeMap<u16, MonoMs>,
    page_window: Window,
}

impl Hint {
    pub fn link_up(&mut self, env: &mut SpreadEnv<'_>, peer: u32) {
        let send_at = MonoMs(env.now.0 + random(&mut *env.entropy, FIRST_DELAY_MS));
        self.links.entry(peer).or_insert(Link {
            send_at,
            received: None,
        });
    }

    pub fn link_down(&mut self, peer: u32) {
        self.links.remove(&peer);
        self.claims.remove(&peer);
        self.asked.remove(&peer);
    }

    pub fn receive(&mut self, env: &mut SpreadEnv<'_>, peer: u32, version: u64, out: &mut Outputs) {
        let Some(link) = self.links.get_mut(&peer) else {
            return;
        };
        let soon = link
            .received
            .is_some_and(|at| env.now.0.saturating_sub(at.0) < RECEIVE_INTERVAL_MS);
        if soon
            || self
                .ignored
                .get(&peer)
                .is_some_and(|&until| until > env.now)
        {
            return out.count(Discard::HintRate);
        }
        link.received = Some(env.now);
        let own = env.state.max_version;
        if version <= own || version - own > VERSION_WINDOW {
            return out.count(Discard::HintWindow);
        }
        self.claims.insert(peer, version);
        self.want(env);
    }

    /// Schedules one full refresh; further hints join it.
    fn want(&mut self, env: &mut SpreadEnv<'_>) {
        if self.refresh_at.is_some() {
            return;
        }
        let earliest = self
            .refreshed
            .map_or(env.now, |at| MonoMs(at.0 + REFRESH_INTERVAL_MS));
        let delay = random(&mut *env.entropy, REFRESH_JITTER_MS);
        self.refresh_at = Some(MonoMs(earliest.max(env.now).0 + delay));
    }

    /// A handshake showed that the page listing `node` may be stale.
    pub fn mismatch(&mut self, env: &mut SpreadEnv<'_>, node: u32, out: &mut Outputs) {
        let page = env
            .graph
            .manifest()
            .pages()
            .iter()
            .filter(|item| item.kind == PageKind::Members && item.first_id <= node)
            .map(|item| item.index)
            .next_back();
        let Some(page) = page else {
            return self.want(env);
        };
        let now = env.now;
        let recent = self
            .pages
            .get(&page)
            .is_some_and(|at| now.0.saturating_sub(at.0) < PAGE_INTERVAL_MS);
        if recent || !self.page_window.admit(now, 60_000, PAGES_PER_MINUTE) {
            return self.want(env);
        }
        self.pages.insert(page, now);
        out.push(SpreadOutput::PageRefresh { node });
    }

    /// The refresh asked for has ended. A neighbor that claimed more than an
    /// answer brought is not believed for an hour; no answer proves nothing.
    pub fn refresh_done(&mut self, env: &SpreadEnv<'_>, answered: bool) {
        for (peer, claimed) in std::mem::take(&mut self.asked) {
            if answered && env.state.max_version < claimed {
                self.ignored.insert(peer, MonoMs(env.now.0 + PENALTY_MS));
            }
        }
    }

    pub fn tick(&mut self, env: &mut SpreadEnv<'_>, out: &mut Outputs) {
        let now = env.now;
        self.ignored.retain(|_, until| *until > now);
        let version = env.state.max_version;
        let mut hash = [0; 16];
        hash.copy_from_slice(&env.graph.manifest().hash()[..16]);
        for (&peer, link) in &mut self.links {
            if link.send_at <= now {
                out.send(peer, &Message::GraphVersion { version, hash });
                link.send_at = MonoMs(now.0 + jitter(&mut *env.entropy, INTERVAL_MS));
            }
        }
        if self.refresh_at.is_some_and(|at| at <= now) {
            self.refresh_at = None;
            self.refreshed = Some(now);
            self.asked.append(&mut self.claims);
            out.push(SpreadOutput::Refresh);
        }
    }

    pub fn next_deadline(&self) -> Option<MonoMs> {
        let sends = self.links.values().map(|link| link.send_at);
        sends.chain(self.refresh_at).min()
    }
}
