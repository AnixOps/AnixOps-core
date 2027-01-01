//! Spreading the control plane between neighbors (§§11.6 and 11.7):
//! GraphVersion hints, revocation notices, version reconciliation, page
//! transfer and the pending revocations that result.
//!
//! [`Spread`] is caller driven, like [`crate::Manager`] and beside it. The host
//! tells it which link sessions exist, hands it the link control messages of
//! types 0x60 to 0x65 that the manager reports as [`crate::Event::Control`],
//! calls [`Spread::tick`] at [`Spread::next_deadline`], and after each call
//! drains [`Spread::poll_output`], sending with
//! [`crate::Manager::send_control`]. On [`SpreadOutput::PendingChanged`] it
//! persists [`Spread::pending`], installs it with
//! [`crate::GraphDirectory::set_pending`] and calls
//! [`crate::Manager::directory_changed`], which ends the sessions concerned.

mod fetch;
mod hint;
mod push;
mod records;
mod serve;
mod store;
mod transfer;
mod verify;
mod window;
mod wire;

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use mesh_native_core::MonoMs;
use mesh_native_graph::{
    Clock, Enrollment, ItemClass, PendingSet, RevocationKey, Snapshot, TrustState,
};

use fetch::{Fetcher, Verified};
use hint::Hint;
use push::Push;
use serve::Server;
use store::Store;
use window::{jitter, random};
use wire::Message;

const FIRST_SYNC_MS: u64 = 5_000;
const SYNC_MS: u64 = 60_000;
const SYNC_RECEIVE_MS: u64 = 20_000;
const NOTICE_RECEIVE_MS: u64 = 10_000;
const DIGEST_REPORT_MS: u64 = 600_000;
const VERSION_WINDOW: u64 = 1 << 20;
const DISCARDS: usize = 11;

/// The inputs of one call. `graph` is the adopted snapshot, `state` and
/// `enrollment` what it was adopted under, `clock` the local clock of §2.5.
pub struct SpreadEnv<'a> {
    pub now: MonoMs,
    /// Fills the buffer with fresh bytes from a CSPRNG.
    pub entropy: &'a mut dyn FnMut(&mut [u8]),
    pub enrollment: &'a Enrollment,
    pub state: &'a TrustState,
    pub clock: Clock,
    pub graph: &'a Snapshot,
}

#[derive(Clone, Copy, Debug)]
pub struct SpreadConfig {
    /// PageReq served per second by the whole node, `R`. Hubs may raise it.
    pub service_rate: u32,
}

impl Default for SpreadConfig {
    fn default() -> Self {
        Self { service_rate: 400 }
    }
}

/// What the host must do after a call, in order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SpreadOutput {
    /// A link control message for `peer`.
    Send {
        peer: u32,
        body: Vec<u8>,
    },
    /// Persist and install [`Spread::pending`].
    PendingChanged,
    /// Ask the control plane for the current graph, then call
    /// [`Spread::refresh_done`].
    Refresh,
    /// Fetch the manifest and the member page listing `node`.
    PageRefresh {
        node: u32,
    },
    Report(SpreadReport),
}

/// Conditions the host reports upwards.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpreadReport {
    /// `pending_full`: new items of this class are no longer applied.
    PendingFull(ItemClass),
    /// A class of the pending set is at nine tenths of its limit.
    PendingHighWater(ItemClass),
    /// A neighbor holds the same manifest and another pending set.
    DigestMismatch { peer: u32 },
    /// Another manifest of the adopted version exists.
    VersionFork { peer: u32 },
}

/// Why something was ignored; see [`Spread::discarded`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Discard {
    /// Not a message of §§11.6 and 11.7, or from no known link.
    Message,
    HintRate,
    HintWindow,
    SyncRate,
    NoticeRate,
    /// A hint outside `(M, M + 2^20]`.
    ClueWindow,
    /// A PageReq over the link limits.
    PageFlood,
    /// The same member asked for the same chunk within two seconds.
    PageRepeat,
    /// A PageReq for something not held.
    PageUnknown,
    /// A PageResp or PageBusy that was not asked for, or does not fit.
    PageUnsolicited,
    /// A PageBusy over its own limit.
    BusyLimit,
}

/// Where the parts put their outputs.
#[derive(Default)]
pub(crate) struct Outputs {
    queue: VecDeque<SpreadOutput>,
    discarded: [u64; DISCARDS],
}

impl Outputs {
    fn push(&mut self, output: SpreadOutput) {
        self.queue.push_back(output);
    }

    fn send(&mut self, peer: u32, message: &Message<'_>) {
        let body = message.encode();
        self.push(SpreadOutput::Send { peer, body });
    }

    fn count(&mut self, reason: Discard) {
        let counter = &mut self.discarded[reason as usize];
        *counter = counter.saturating_add(1);
    }
}

struct Link {
    sync_at: MonoMs,
    sync_received: Option<MonoMs>,
    notice_received: Option<MonoMs>,
}

type Tables = (Vec<RevocationKey>, Vec<u32>);

/// One network's propagation state.
pub struct Spread {
    pending: PendingSet,
    links: BTreeMap<u32, Link>,
    store: Store,
    server: Server,
    fetch: Fetcher,
    push: Push,
    hint: Hint,
    out: Outputs,
    /// The adopted restrictions, to tell a revocation from a refresh.
    tables: Option<Tables>,
    digest_reported: Option<MonoMs>,
}

impl Spread {
    /// `pending` is the persisted set, empty on first start. Call
    /// [`Self::adopted`] with the cached graph before anything else.
    pub fn new(config: SpreadConfig, pending: PendingSet) -> Self {
        Self {
            pending,
            links: BTreeMap::new(),
            store: Store::default(),
            server: Server::new(config.service_rate),
            fetch: Fetcher::default(),
            push: Push::default(),
            hint: Hint::default(),
            out: Outputs::default(),
            tables: None,
            digest_reported: None,
        }
    }

    pub fn pending(&self) -> &PendingSet {
        &self.pending
    }

    pub fn poll_output(&mut self) -> Option<SpreadOutput> {
        self.out.queue.pop_front()
    }

    pub fn discarded(&self, reason: Discard) -> u64 {
        self.out.discarded[reason as usize]
    }

    /// A complete graph was adopted; `env` already holds it and `manifest` and
    /// `pages` are its signed bytes. Clears the pending items it covers (§11.7
    /// point 5).
    pub fn adopted(&mut self, env: &mut SpreadEnv<'_>, manifest: &[u8], pages: &[&[u8]]) {
        let Some((version, hash)) = self.store.adopt(manifest, pages) else {
            return;
        };
        if self.pending.prune(env.graph) {
            self.out.push(SpreadOutput::PendingChanged);
        }
        self.fetch.adopted(version);
        let tables: Tables = (
            env.graph.revocations().keys().copied().collect(),
            env.graph.suspensions().keys().copied().collect(),
        );
        let changed = self.tables.as_ref().is_some_and(|old| *old != tables);
        self.tables = Some(tables);
        if changed {
            self.announce(env, (version, hash), &BTreeSet::new());
        }
        self.drive(env);
    }

    /// A link session with `peer` became usable. Rekeying an existing one is
    /// not a new link; calling this again changes nothing.
    pub fn link_up(&mut self, env: &mut SpreadEnv<'_>, peer: u32) {
        if self.links.contains_key(&peer) {
            return;
        }
        let first = random(&mut *env.entropy, FIRST_SYNC_MS);
        self.links.insert(
            peer,
            Link {
                sync_at: MonoMs(env.now.0 + first),
                sync_received: None,
                notice_received: None,
            },
        );
        self.fetch.link_up(env.now, peer);
        self.hint.link_up(env, peer);
    }

    pub fn link_down(&mut self, env: &mut SpreadEnv<'_>, peer: u32) {
        self.links.remove(&peer);
        self.server.link_down(peer);
        self.fetch.link_down(env.now, peer);
        self.push.link_down(peer);
        self.hint.link_down(peer);
        self.drive(env);
    }

    /// The round trip estimate of a link, for the request timeouts.
    pub fn set_rtt(&mut self, peer: u32, rtt_ms: u64) {
        self.fetch.set_rtt(peer, rtt_ms);
    }

    /// One control message of types 0x60 to 0x65 that arrived directly on the
    /// link session with `peer`.
    pub fn handle(&mut self, env: &mut SpreadEnv<'_>, peer: u32, body: &[u8]) {
        let message = Message::parse(body).filter(|_| self.links.contains_key(&peer));
        let Some(message) = message else {
            return self.out.count(Discard::Message);
        };
        match message {
            Message::GraphVersion { version, .. } => {
                self.hint.receive(env, peer, version, &mut self.out)
            }
            Message::RevNotice { version, hash } => self.on_notice(env, peer, (version, hash)),
            Message::RevSync {
                top_version,
                top_hash,
                pend_digest,
            } => self.on_sync(env, peer, (top_version, top_hash), pend_digest),
            Message::PageReq { hash, offset } => {
                self.server
                    .request(env.now, peer, (hash, offset), &self.store, &mut self.out)
            }
            Message::PageResp {
                hash,
                offset,
                total,
                data,
            } => {
                let place = (hash, offset, total);
                self.fetch
                    .response(env, &self.store, peer, place, data, &mut self.out)
            }
            Message::PageBusy {
                hash,
                offset,
                retry_after,
            } => {
                let place = (hash, offset);
                self.fetch
                    .busy(env, peer, place, retry_after, &mut self.out)
            }
        }
        self.drive(env);
    }

    pub fn tick(&mut self, env: &mut SpreadEnv<'_>) {
        self.sync(env);
        self.hint.tick(env, &mut self.out);
        self.fetch.tick(env.now, &mut self.out);
        self.drive(env);
    }

    /// The earliest instant at which [`Self::tick`] has work.
    pub fn next_deadline(&self, now: MonoMs) -> Option<MonoMs> {
        // Without an adopted graph there is no version to reconcile.
        let syncs = self.store.top().and_then(|_| {
            let times = self.links.values().map(|link| link.sync_at);
            times.min()
        });
        syncs
            .into_iter()
            .chain(self.hint.next_deadline())
            .chain(self.server.next_deadline(now))
            .chain(self.fetch.next_deadline(now))
            .chain(self.push.next_deadline())
            .min()
    }

    /// A handshake with `node` failed because the presented certificate is not
    /// the one this node's graph lists (§3.8 point 5).
    pub fn handshake_mismatch(&mut self, env: &mut SpreadEnv<'_>, node: u32) {
        self.hint.mismatch(env, node, &mut self.out);
    }

    /// A [`SpreadOutput::Refresh`] has ended and what it brought is adopted.
    /// `answered` is false when the control plane could not be reached.
    pub fn refresh_done(&mut self, env: &mut SpreadEnv<'_>, answered: bool) {
        self.hint.refresh_done(env, answered);
    }

    /// The wall clock was set by 60 seconds or more.
    pub fn clock_corrected(&mut self, env: &mut SpreadEnv<'_>) {
        self.fetch.clock_corrected();
        self.drive(env);
    }

    /// Applies what was verified, then lets every part send what it may.
    fn drive(&mut self, env: &mut SpreadEnv<'_>) {
        self.server.serve(env.now, &self.store, &mut self.out);
        loop {
            self.fetch.schedule(env, &self.store, &mut self.out);
            let Some(verified) = self.fetch.verified.pop_front() else {
                break;
            };
            self.apply(env, verified);
        }
        self.push.flush(env.now, &mut self.out);
    }

    /// Partial adoption (§11.7 point 4): only ever stricter.
    fn apply(&mut self, env: &mut SpreadEnv<'_>, verified: Verified) {
        let version = verified.set.version;
        if version <= env.state.max_version {
            return;
        }
        let before = ItemClass::ALL.map(|class| self.pending.count(class));
        let merge = self
            .pending
            .merge(&verified.set, env.graph, env.state.root.as_ref());
        if merge.changed {
            self.out.push(SpreadOutput::PendingChanged);
        }
        for (class, before) in ItemClass::ALL.into_iter().zip(before) {
            let high = class.limit() / 10 * 9;
            if before < high && self.pending.count(class) >= high {
                self.report(SpreadReport::PendingHighWater(class));
            }
        }
        if !merge.full.is_empty() {
            self.fetch.mark_short(&verified.hash);
        }
        for class in merge.full {
            self.report(SpreadReport::PendingFull(class));
        }
        let pages: Vec<&[u8]> = verified.pages.iter().map(Vec::as_slice).collect();
        self.store.add_source(&verified.manifest, &pages);
        self.announce(env, (version, verified.hash), &verified.told);
    }

    fn announce(
        &mut self,
        env: &mut SpreadEnv<'_>,
        manifest: (u64, [u8; 32]),
        told: &BTreeSet<u32>,
    ) {
        let links = self.links.keys().copied();
        self.push.offer(&mut *env.entropy, manifest, links, told);
    }

    fn report(&mut self, report: SpreadReport) {
        self.out.push(SpreadOutput::Report(report));
    }

    fn sync(&mut self, env: &mut SpreadEnv<'_>) {
        let Some((top_version, top_hash)) = self.store.top() else {
            return;
        };
        if self.links.values().all(|link| link.sync_at > env.now) {
            return;
        }
        let pend_digest = self.pending.digest();
        for (&peer, link) in &mut self.links {
            if link.sync_at > env.now {
                continue;
            }
            let message = Message::RevSync {
                top_version,
                top_hash,
                pend_digest,
            };
            self.out.send(peer, &message);
            link.sync_at = MonoMs(env.now.0 + jitter(&mut *env.entropy, SYNC_MS));
        }
    }

    fn on_notice(&mut self, env: &mut SpreadEnv<'_>, peer: u32, clue: (u64, [u8; 32])) {
        let Some(link) = self.links.get_mut(&peer) else {
            return;
        };
        let soon = link
            .notice_received
            .is_some_and(|at| env.now.0.saturating_sub(at.0) < NOTICE_RECEIVE_MS);
        if soon {
            return self.out.count(Discard::NoticeRate);
        }
        link.notice_received = Some(env.now);
        self.on_clue(env, peer, clue);
    }

    fn on_sync(
        &mut self,
        env: &mut SpreadEnv<'_>,
        peer: u32,
        top: (u64, [u8; 32]),
        pend_digest: [u8; 16],
    ) {
        let Some(link) = self.links.get_mut(&peer) else {
            return;
        };
        let soon = link
            .sync_received
            .is_some_and(|at| env.now.0.saturating_sub(at.0) < SYNC_RECEIVE_MS);
        if soon {
            return self.out.count(Discard::SyncRate);
        }
        link.sync_received = Some(env.now);
        if self.store.top().is_some_and(|(_, own)| own == top.1) {
            let quiet = self
                .digest_reported
                .is_some_and(|at| env.now.0.saturating_sub(at.0) < DIGEST_REPORT_MS);
            if pend_digest != self.pending.digest() && !quiet {
                self.digest_reported = Some(env.now);
                self.report(SpreadReport::DigestMismatch { peer });
            }
            return;
        }
        self.on_clue(env, peer, top);
    }

    /// A version and manifest hash someone claims. Held manifests need nothing.
    fn on_clue(&mut self, env: &mut SpreadEnv<'_>, peer: u32, (version, hash): (u64, [u8; 32])) {
        if self.store.get(&hash).is_some() {
            return;
        }
        let adopted = env.state.max_version;
        if version == adopted {
            return self.report(SpreadReport::VersionFork { peer });
        }
        if version < adopted || version - adopted > VERSION_WINDOW {
            return self.out.count(Discard::ClueWindow);
        }
        self.fetch.clue(env.now, peer, (version, hash));
    }
}
