//! The node's side of custom paths (spec §17.2): the capability cache with
//! its query queue (§17.2.4), the state of every configured path with its
//! timers and hysteresis (§17.2.3), probing (§17.2.6) and the rate limits a
//! waypoint applies to errors and echoes (§17.2.5 rule 6, §17.2.6 rule 4).
//!
//! Free of I/O like [`crate::waypoint`]: the node describes the network
//! through [`Facts`], sends the queries, probes and packets that come out,
//! and feeds back answers, echoes and errors.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;
use std::ops::Bound;
use std::time::{Duration, Instant};

use crate::config::{CustomPath, PathTarget};
use crate::net::IpNet;
use crate::waypoint::registration::Target;
use crate::waypoint::{
    self, judge_error, Capabilities, Capability, Culprit, DestinationView, Echo, ErrorAction, Held,
    LivePath, PathError, Plan, ProbeState, Reason, Transit, Verdict, WaypointContext,
};

/// A capability query unanswered this long failed (spec §17.2.4).
pub const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
/// Queries out at once per network (spec §17.2.4).
pub const MAX_QUERIES: usize = 16;
/// Capability entries per network (spec §17.2.4).
pub const MAX_CACHE: usize = 4096;
/// Node IDs waiting for a query triggered by type 40 (spec §17.2.4).
pub const MAX_QUEUE: usize = 256;
/// Queries triggered by type 40 per second (spec §17.2.4).
pub const TRIGGERED_PER_SECOND: u32 = 4;
/// "Supported" and "not relaying" answers are refreshed this often.
pub const REFRESH: Duration = Duration::from_secs(600);
/// First wait after "not supported", doubled each time up to
/// [`BACKOFF_MAX`]; "unknown" waits 5 s and 10 s before backing off too.
pub const BACKOFF_START: Duration = Duration::from_secs(60);
pub const BACKOFF_MAX: Duration = Duration::from_secs(600);
/// Entries used while relaying as a waypoint this recently are kept and
/// queried first (spec §17.2.4).
pub const FORWARDING_PROTECTION: Duration = Duration::from_secs(600);
/// Longest `pending` (spec §17.2.3).
pub const PENDING_LIMIT: Duration = Duration::from_secs(60);
/// How long after a path takes effect an unreachable waypoint or
/// destination still counts as `pending`: the topology is being learnt
/// (spec §17.2.8). The same bound as a capability query.
pub const START_GRACE: Duration = QUERY_TIMEOUT;
/// How long an accepted path error holds the path in `fallback`.
pub const ERROR_HOLD: Duration = Duration::from_secs(30);
/// A topology or probe cause must stay away this long before a fallback
/// ends; also the least time between two states that are not `fallback`
/// (spec §17.2.3).
pub const RECOVERY: Duration = Duration::from_secs(10);
/// How long a probe waits for its echoes (spec §17.2.6 rule 3).
pub const PROBE_WAIT: Duration = Duration::from_secs(3);
/// Warm-up probes go out this often (spec §17.2.6 rule 7).
pub const WARMUP_INTERVAL: Duration = Duration::from_secs(1);
/// A path used this recently is probed (spec §17.2.6 rule 1).
pub const USED_WINDOW: Duration = Duration::from_secs(60);
/// Echoes per (source, outer sender) per second (spec §17.2.6 rule 4).
pub const ECHO_PAIR_RATE: u32 = 32;
/// Echoes per second for the whole process.
pub const ECHO_RATE: u32 = 1024;
/// 全局令牌桶低于半满时，每个外层发送方的每秒回显上限。
pub const ECHO_SOURCE_RATE: u32 = 64;
/// Path errors per second for the whole process (spec §17.2.5 rule 6).
pub const ERROR_RATE: u32 = 64;
/// Rate-limiter entries kept before idle ones are dropped.
const LIMITER_ENTRIES: usize = 4096;

/// A token bucket that refills `capacity` tokens a second.
#[derive(Clone, Copy, Debug)]
struct Bucket {
    capacity: u32,
    /// Thousandths of a token.
    milli: u64,
    at: Instant,
}

impl Bucket {
    fn full(capacity: u32, now: Instant) -> Self {
        Self {
            capacity,
            milli: u64::from(capacity) * 1000,
            at: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.at).as_millis();
        let elapsed = u64::try_from(elapsed).unwrap_or(u64::MAX);
        let max = u64::from(self.capacity) * 1000;
        self.milli = self
            .milli
            .saturating_add(elapsed.saturating_mul(u64::from(self.capacity)))
            .min(max);
        self.at = now;
    }

    /// Whole tokens left.
    fn level(&mut self, now: Instant) -> u32 {
        self.refill(now);
        (self.milli / 1000) as u32
    }

    fn take(&mut self, now: Instant) -> bool {
        self.refill(now);
        if self.milli < 1000 {
            return false;
        }
        self.milli -= 1000;
        true
    }

    fn is_full(&mut self, now: Instant) -> bool {
        self.level(now) >= self.capacity
    }
}

/// How a capability query ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Capabilities(Capabilities),
    /// Error 3: the service is unknown there (spec §11.4).
    InvalidService,
    /// A timeout or any other error.
    Failed,
}

#[derive(Clone, Debug)]
struct CapEntry {
    capability: Capability,
    bidirectional: bool,
    /// 能力应答的字段 5（§17.2.4）：应答携带的值；没有该服务（错误码 3）按 `false`；
    /// 尚无应答或查询失败为 `None`。与 `capability` 无关，版本 0 的应答也携带它。
    external_bridge: Option<bool>,
    /// 上一次发起查询时的路由信息版本（§12.3 字段 9）。
    version: Option<u32>,
    /// When to query next; `None` while a query is out.
    due: Option<Instant>,
    asking: bool,
    /// Failed answers in a row.
    failures: u32,
    /// "Not supported" answers in a row.
    refusals: u32,
    used: Instant,
}

/// What this node knows about other nodes' capabilities (spec §17.2.4).
pub struct CapCache {
    entries: BTreeMap<u32, CapEntry>,
    /// Queries triggered by type 40: (outer sender of that packet, node).
    queue: VecDeque<(u32, u32)>,
    /// The outer sender served last, for the round robin.
    last_source: Option<u32>,
    /// When a node was last used while relaying as a waypoint.
    forwarded: BTreeMap<u32, Instant>,
    triggered: Bucket,
    /// Triggered queries dropped: not in the topology, queue or cache full.
    dropped: u64,
}

fn backoff(times: u32) -> Duration {
    let doublings = times.saturating_sub(1).min(4);
    BACKOFF_START
        .saturating_mul(1 << doublings)
        .min(BACKOFF_MAX)
}

impl CapCache {
    pub fn new(now: Instant) -> Self {
        Self {
            entries: BTreeMap::new(),
            queue: VecDeque::new(),
            last_source: None,
            forwarded: BTreeMap::new(),
            triggered: Bucket::full(TRIGGERED_PER_SECOND, now),
            dropped: 0,
        }
    }

    /// The capability of `id`; [`Capability::Pending`] while unknown.
    pub fn capability(&self, id: u32) -> Capability {
        self.entries
            .get(&id)
            .map_or(Capability::Pending, |entry| entry.capability)
    }

    /// Whether a query for `id` is queued or out without any answer yet.
    pub fn pending(&self, id: u32) -> bool {
        self.entries
            .get(&id)
            .is_some_and(|entry| entry.capability == Capability::Pending)
            || self.queue.iter().any(|(_, queued)| *queued == id)
    }

    /// Triggered queries dropped so far.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn protected(&self, id: u32, now: Instant) -> bool {
        self.forwarded
            .get(&id)
            .is_some_and(|at| now.saturating_duration_since(*at) < FORWARDING_PROTECTION)
    }

    /// 添加可立即查询的缓存项。满时淘汰最近最少使用且无路径占用、无保护、无查询的项。
    fn insert(&mut self, id: u32, kept: &BTreeSet<u32>, now: Instant) -> bool {
        if self.entries.contains_key(&id) {
            return true;
        }
        if self.entries.len() >= MAX_CACHE {
            let victim = self
                .entries
                .iter()
                .filter(|(id, entry)| {
                    !entry.asking && !kept.contains(id) && !self.protected(**id, now)
                })
                .min_by_key(|(_, entry)| entry.used)
                .map(|(id, _)| *id);
            match victim {
                Some(victim) => {
                    self.entries.remove(&victim);
                }
                None => return false,
            }
        }
        self.entries.insert(
            id,
            CapEntry {
                capability: Capability::Pending,
                bidirectional: false,
                external_bridge: None,
                version: None,
                due: Some(now),
                asking: false,
                failures: 0,
                refusals: 0,
                used: now,
            },
        );
        true
    }

    /// A waypoint of one of this node's paths: asked at once, without the
    /// limit for triggered queries.
    pub fn want(&mut self, id: u32, kept: &BTreeSet<u32>, now: Instant) {
        if self.insert(id, kept, now) {
            if let Some(entry) = self.entries.get_mut(&id) {
                entry.used = now;
            }
        }
    }

    /// A query a type-40 packet from outer sender `source` calls for
    /// (spec §17.2.4, §17.2.5 rules 5 and 6, §17.2.6 rule 2). Nodes outside
    /// the topology are not asked; past the queue's room the request is
    /// dropped. Both count.
    pub fn trigger(&mut self, id: u32, source: u32, in_topology: bool) {
        if self.entries.contains_key(&id) || self.queue.iter().any(|(_, queued)| *queued == id) {
            return;
        }
        if !in_topology || self.queue.len() >= MAX_QUEUE {
            self.dropped += 1;
            return;
        }
        self.queue.push_back((source, id));
    }

    /// `id` was used while relaying as a waypoint: the next or previous
    /// waypoint, or the source.
    pub fn forwarded(&mut self, id: u32, now: Instant) {
        if self.forwarded.len() >= MAX_CACHE && !self.forwarded.contains_key(&id) {
            self.forwarded
                .retain(|_, at| now.saturating_duration_since(*at) < FORWARDING_PROTECTION);
            if self.forwarded.len() >= MAX_CACHE {
                return;
            }
        }
        self.forwarded.insert(id, now);
        if let Some(entry) = self.entries.get_mut(&id) {
            entry.used = now;
        }
    }

    /// 请求在查询槽可用时重新查询（错误码 3 或路由信息版本变化）。
    pub fn requery(&mut self, id: u32, now: Instant) {
        if let Some(entry) = self.entries.get_mut(&id) {
            if !entry.asking {
                entry.due = Some(now);
            }
        }
    }

    /// 清除已离开拓扑的节点记录和过期保护标记（§17.2.4）。
    pub fn retain(&mut self, in_topology: impl Fn(u32) -> bool, now: Instant) {
        self.entries.retain(|id, _| in_topology(*id));
        self.queue.retain(|(_, id)| in_topology(*id));
        self.forwarded.retain(|id, at| {
            in_topology(*id) && now.saturating_duration_since(*at) < FORWARDING_PROTECTION
        });
    }

    /// The queries to send now: entries that are due, then the queue in
    /// its order (protected nodes first, then one per outer sender in
    /// turn) as far as the rate allows, at most [`MAX_QUERIES`] out at
    /// once. An entry whose route information version changed since its
    /// last query is due at once.
    pub fn take_due(
        &mut self,
        in_topology: impl Fn(u32) -> bool,
        version: impl Fn(u32) -> Option<u32>,
        kept: &BTreeSet<u32>,
        now: Instant,
    ) -> Vec<u32> {
        for (id, entry) in &mut self.entries {
            let current = version(*id);
            if !entry.asking
                && entry.version.is_some()
                && current.is_some()
                && entry.version != current
            {
                entry.due = Some(now);
            }
        }
        let out_now = self.entries.values().filter(|entry| entry.asking).count();
        let mut slots = MAX_QUERIES.saturating_sub(out_now);
        let mut due: Vec<(Instant, u32)> = self
            .entries
            .iter()
            .filter(|(_, entry)| !entry.asking)
            .filter_map(|(id, entry)| entry.due.filter(|due| *due <= now).map(|due| (due, *id)))
            .collect();
        due.sort();
        let mut out = Vec::new();
        for (_, id) in due {
            if slots == 0 {
                break;
            }
            if !in_topology(id) {
                continue;
            }
            self.start(id, version(id));
            out.push(id);
            slots -= 1;
        }
        while slots > 0 && !self.queue.is_empty() && self.triggered.level(now) >= 1 {
            let Some(at) = self.next_queued(now) else {
                break;
            };
            let Some((source, id)) = self.queue.remove(at) else {
                break;
            };
            self.last_source = Some(source);
            if self.entries.contains_key(&id) || !in_topology(id) {
                continue;
            }
            if !self.insert(id, kept, now) {
                self.dropped += 1;
                continue;
            }
            self.triggered.take(now);
            self.start(id, version(id));
            out.push(id);
            slots -= 1;
        }
        out
    }

    fn start(&mut self, id: u32, version: Option<u32>) {
        if let Some(entry) = self.entries.get_mut(&id) {
            entry.asking = true;
            entry.due = None;
            entry.version = version;
        }
    }

    /// The queue position to serve next: a protected node first, else the
    /// first node of the next outer sender after the one served last.
    fn next_queued(&self, now: Instant) -> Option<usize> {
        if let Some(at) = self
            .queue
            .iter()
            .position(|(_, id)| self.protected(*id, now))
        {
            return Some(at);
        }
        let sources: BTreeSet<u32> = self.queue.iter().map(|(source, _)| *source).collect();
        let source = self
            .last_source
            .and_then(|last| {
                sources
                    .range((Bound::Excluded(last), Bound::Unbounded))
                    .next()
                    .copied()
            })
            .or_else(|| sources.first().copied())?;
        self.queue.iter().position(|(from, _)| *from == source)
    }

    /// 记录查询结果并安排刷新，返回任一能力是否变化（§17.2.4）。
    pub fn answered(&mut self, id: u32, answer: Answer, now: Instant) -> bool {
        let Some(entry) = self.entries.get_mut(&id) else {
            return false;
        };
        if !entry.asking {
            return false;
        }
        entry.asking = false;
        let capability = match answer {
            Answer::Capabilities(caps) => caps.capability(),
            Answer::InvalidService => Capability::Unsupported,
            Answer::Failed => Capability::Unknown,
        };
        let bidirectional = capability == Capability::Supported
            && matches!(answer, Answer::Capabilities(caps) if caps.bidirectional);
        let external_bridge = match answer {
            Answer::Capabilities(caps) => Some(caps.external_bridge),
            Answer::InvalidService => Some(false),
            Answer::Failed => None,
        };
        let wait = match capability {
            Capability::Supported | Capability::NotRelay => {
                entry.failures = 0;
                entry.refusals = 0;
                REFRESH
            }
            Capability::Unsupported => {
                entry.failures = 0;
                entry.refusals = entry.refusals.saturating_add(1);
                backoff(entry.refusals)
            }
            Capability::Unknown | Capability::Pending => {
                entry.refusals = 0;
                entry.failures = entry.failures.saturating_add(1);
                match entry.failures {
                    1 => Duration::from_secs(5),
                    2 => Duration::from_secs(10),
                    n => backoff(n - 2),
                }
            }
        };
        entry.due = Some(now + wait);
        let changed = (entry.capability, entry.bidirectional) != (capability, bidirectional);
        entry.capability = capability;
        entry.bidirectional = bidirectional;
        entry.external_bridge = external_bridge;
        changed
    }
}

/// The rate limits of a waypoint on path errors and echoes.
struct Limits {
    errors_sent: BTreeMap<(u32, u8, u32), Instant>,
    errors: ErrorBudget,
    echo_pairs: BTreeMap<(u32, u32), Bucket>,
    echo_sources: BTreeMap<u32, Bucket>,
    echoes: Bucket,
}

impl Limits {
    fn new(now: Instant) -> Self {
        Self {
            errors_sent: BTreeMap::new(),
            errors: ErrorBudget::process(now),
            echo_pairs: BTreeMap::new(),
            echo_sources: BTreeMap::new(),
            echoes: Bucket::full(ECHO_RATE, now),
        }
    }

    /// One error a second per (source, code, failed node), 64 a second in
    /// all for the whole process (spec §17.2.5 rule 6).
    fn error(&mut self, error: &PathError, now: Instant) -> bool {
        self.allow((error.origin, error.code as u8, error.failed), now)
    }

    fn allow(&mut self, key: (u32, u8, u32), now: Instant) -> bool {
        let second = Duration::from_secs(1);
        if self
            .errors_sent
            .get(&key)
            .is_some_and(|at| now.saturating_duration_since(*at) < second)
        {
            return false;
        }
        if !self.errors.take(now) {
            return false;
        }
        if self.errors_sent.len() >= LIMITER_ENTRIES {
            self.errors_sent
                .retain(|_, at| now.saturating_duration_since(*at) < second);
        }
        self.errors_sent.insert(key, now);
        true
    }

    /// The three layers of spec §17.2.6 rule 4: per (source, outer sender),
    /// for the whole process, and per outer sender other than the source
    /// once the process bucket is below half. Tokens are taken only when
    /// the echo goes out.
    fn echo(&mut self, origin: u32, outer: u32, now: Instant) -> bool {
        if self.echo_pairs.len() >= LIMITER_ENTRIES {
            self.echo_pairs.retain(|_, bucket| !bucket.is_full(now));
        }
        if self.echo_sources.len() >= LIMITER_ENTRIES {
            self.echo_sources.retain(|_, bucket| !bucket.is_full(now));
        }
        // Both tables are hard-bounded: with every entry still active, a
        // new key is refused like an exhausted bucket (as the CapCache).
        let from_source = outer == origin;
        if self.echo_pairs.len() >= LIMITER_ENTRIES
            && !self.echo_pairs.contains_key(&(origin, outer))
        {
            return false;
        }
        if !from_source
            && self.echo_sources.len() >= LIMITER_ENTRIES
            && !self.echo_sources.contains_key(&outer)
        {
            return false;
        }
        let global = self.echoes.level(now);
        if global == 0 {
            return false;
        }
        let pair = self
            .echo_pairs
            .entry((origin, outer))
            .or_insert_with(|| Bucket::full(ECHO_PAIR_RATE, now));
        if pair.level(now) == 0 {
            return false;
        }
        if !from_source {
            let source = self
                .echo_sources
                .entry(outer)
                .or_insert_with(|| Bucket::full(ECHO_SOURCE_RATE, now));
            if global < ECHO_RATE / 2 && source.level(now) == 0 {
                return false;
            }
            source.take(now);
        }
        if let Some(pair) = self.echo_pairs.get_mut(&(origin, outer)) {
            pair.take(now);
        }
        self.echoes.take(now);
        true
    }
}

/// What the node knows about the network, for judging paths.
pub trait Facts {
    fn self_id(&self) -> u32;
    /// Reachable nodes whose route information claims `address`.
    fn owners(&self, address: IpAddr) -> Vec<u32>;
    /// Reachable in the topology with a connection to the next hop.
    fn reachable(&self, id: u32) -> bool;
    /// A direct neighbour.
    fn direct(&self, id: u32) -> bool;
    /// The node's route information says it relays other nodes' packets
    /// (feature flag `avoid_relay_data` clear, spec §12.3). `false` for an
    /// unknown node. Unlike the capability query it is known for every
    /// node in the topology, so the first-hop policy can tell a node that
    /// does not relay from one that does not know the path service (spec
    /// §17.2.3).
    fn relays(&self, id: u32) -> bool;
    /// Hops of the default route between two nodes, if any.
    fn hops(&self, from: u32, to: u32) -> Option<u32>;
    /// 网段起点当前选中的通告者。
    fn advertiser(&self, subnet: &IpNet) -> Option<u32>;
    /// Secure mode without `native_keys`: a direct destination falls back
    /// (spec §17.2.5, inner packet).
    fn unverified_direct(&self) -> bool;
    /// 旧模式使用共享密钥时仍不属于安全模式（§8）。
    fn secure_mode(&self) -> bool;
    /// Listed in the topology (route information known).
    fn in_topology(&self, id: u32) -> bool;
    /// Route information version (spec §12.3 field 9).
    fn version(&self, id: u32) -> Option<u32>;
    /// A virtual address of a node, for the status.
    fn address(&self, id: u32) -> Option<IpAddr>;
}

/// Probing of one encapsulated waypoint sequence.
#[derive(Clone)]
struct Sequence {
    probe: ProbeState,
    destination: u32,
    /// Tokens of the open rounds and when they close, oldest first.
    open: Vec<(u64, Instant)>,
    next_at: Option<Instant>,
    /// Periodic probing is needed (a path used recently or held by
    /// probes); warm-up probes regardless.
    needed: bool,
    /// A path would encapsulate through it now. One that is not (its
    /// waypoint briefly unreachable, say) keeps its probe state for
    /// [`USED_WINDOW`] without probing, so it need not warm up again.
    referenced: bool,
    last_referenced: Instant,
}

/// One configured path and its state.
#[derive(Clone)]
struct Entry {
    path: CustomPath,
    destination: Option<u32>,
    plan: Plan,
    since: Instant,
    pending_since: Option<Instant>,
    /// The path timed out in `pending`: its fallback names this node until
    /// the sequence is ready (spec §17.2.3).
    timed_out: Option<Culprit>,
    error_hold: Option<(Held, Instant)>,
    /// The current fallback came from a path error (its hold is the wait).
    by_error: bool,
    /// Error code 2 while this node cannot reach B either (spec §17.2.5
    /// rule 7): the state stays, B is reported unreachable.
    destination_down: Option<Instant>,
    clear_since: Option<Instant>,
    used: Option<Instant>,
    /// The encapsulated waypoints of the plan before probes are judged.
    sequence: Option<Vec<u32>>,
    /// Waypoint node IDs as resolved last, in configured order.
    ids: Vec<Option<u32>>,
    /// The path left the `pending` it starts in at least once. Before
    /// that, and for at most [`START_GRACE`] after `born`, an unreachable
    /// waypoint or destination keeps it `pending`: right after start or a
    /// new list the topology is still being learnt (spec §17.2.8).
    started: bool,
    /// When the path took effect.
    born: Instant,
    /// 双向 `to_subnet`：按实际通告网关各自判定的路径状态（§17.2.9）。
    gateways: BTreeMap<u32, Entry>,
    /// 双向路径：已跟踪的通告子网内的实际目的及其网关，只用于状态汇总。
    tracked: BTreeMap<IpAddr, bidirectional::Tracked>,
}

impl Entry {
    fn new(path: CustomPath, now: Instant) -> Self {
        let ids = vec![None; path.via.len()];
        let plan = if path.bidirectional {
            Plan::Fallback {
                reason: Reason::BidirectionalUnsupported,
                culprit: Culprit::Waypoint(0),
            }
        } else {
            Plan::Pending
        };
        Self {
            destination: None,
            plan,
            since: now,
            pending_since: (!path.bidirectional).then_some(now),
            path,
            timed_out: None,
            error_hold: None,
            by_error: false,
            destination_down: None,
            clear_since: None,
            used: None,
            sequence: None,
            ids,
            started: false,
            born: now,
            gateways: BTreeMap::new(),
            tracked: BTreeMap::new(),
        }
    }
}

/// Custom paths of one network.
pub struct PathRuntime {
    paths: Vec<CustomPath>,
    entries: Vec<Entry>,
    caps: CapCache,
    sequences: BTreeMap<Vec<u32>, Sequence>,
    limits: Limits,
    /// Sequences in the current probe layout.
    layout: Vec<Vec<u32>>,
    budget: diagnostic::SendBudget,
    #[cfg(feature = "runtime")]
    samples: diagnostic::Samples,
    counters: PathCounters,
    /// Whether this network can carry type 40 at all: an inner packet must
    /// be encrypted (spec §17.2.5 rule 3), so a network without encryption
    /// does not relay it.
    encrypted: bool,
}

impl PathRuntime {
    pub fn new(paths: Vec<CustomPath>, encrypted: bool, now: Instant) -> Self {
        let entries = paths
            .iter()
            .cloned()
            .map(|path| Entry::new(path, now))
            .collect();
        Self {
            paths,
            entries,
            caps: CapCache::new(now),
            sequences: BTreeMap::new(),
            limits: Limits::new(now),
            layout: Vec::new(),
            budget: diagnostic::SendBudget::default(),
            #[cfg(feature = "runtime")]
            samples: diagnostic::Samples::default(),
            counters: PathCounters::default(),
            encrypted,
        }
    }

    pub fn paths(&self) -> &[CustomPath] {
        &self.paths
    }

    /// 仅保留目标、途经点和方向均未改变的路径状态（§17.2.8）。
    pub fn set_paths(&mut self, paths: Vec<CustomPath>, now: Instant) {
        #[cfg(feature = "runtime")]
        self.samples.cancel_all();
        let mut old: Vec<Entry> = std::mem::take(&mut self.entries);
        self.entries = paths
            .iter()
            .cloned()
            .map(
                |path| match old.iter().position(|entry| entry.path == path) {
                    Some(at) => old.swap_remove(at),
                    None => Entry::new(path, now),
                },
            )
            .collect();
        self.paths = paths;
    }

    pub fn counters(&self) -> PathCounters {
        PathCounters {
            dropped_queries: self.caps.dropped(),
            ..self.counters
        }
    }

    pub fn count_dropped(&mut self) {
        self.counters.dropped += 1;
    }

    /// 双向路径错误与超限反馈共用路径错误的限速（协议 §17.2.9）。
    pub fn allow_error(&mut self, key: (u32, u8, u32), now: Instant) -> bool {
        self.limits.allow(key, now)
    }

    /// 来源或下一途经点缺少能力缓存时按 §17.2.4 发起查询。
    pub fn want_capability(&mut self, id: u32, from: u32, facts: &dyn Facts) {
        self.caps.trigger(id, from, facts.in_topology(id));
    }

    /// The process-wide budget this runtime's path errors draw on; the
    /// initiator's ICMP feedback shares it (spec §17.2.9).
    pub(crate) fn error_budget(&self) -> ErrorBudget {
        self.limits.errors.clone()
    }

    #[cfg(test)]
    pub(crate) fn share_error_budget(&mut self, budget: ErrorBudget) {
        self.limits.errors = budget;
    }

    pub fn count_oversize(&mut self) {
        self.counters.oversize += 1;
    }

    pub fn capability(&self, id: u32) -> Capability {
        self.caps.capability(id)
    }

    /// 节点 `id` 是否声明装有外部桥接（§17.2.4 字段 5）；没有该服务的节点为
    /// `Some(false)`，尚无应答或查询失败为 `None`。
    pub fn external_bridge(&self, id: u32) -> Option<bool> {
        self.caps.entries.get(&id)?.external_bridge
    }

    pub fn supports_bidirectional(&self, id: u32) -> bool {
        matches!(self.caps.entries.get(&id), Some(entry) if entry.bidirectional)
    }

    /// Node IDs on this node's paths: their cache entries are kept.
    fn kept(&self) -> BTreeSet<u32> {
        self.entries
            .iter()
            .flat_map(|entry| entry.ids.iter().flatten().copied())
            .collect()
    }

    /// Re-judges every path (spec §17.2.3): after a topology change, a
    /// capability answer, an echo or error, and once a second.
    pub fn evaluate(&mut self, facts: &dyn Facts, now: Instant) {
        // Resolve the waypoints first so their queries go out at once.
        for entry in &mut self.entries {
            entry.ids = entry
                .path
                .via
                .iter()
                .map(|address| single(facts.owners(*address)))
                .collect();
        }
        let kept = self.kept();
        for id in &kept {
            self.caps.want(*id, &kept, now);
        }
        let Self {
            entries,
            caps,
            sequences,
            encrypted,
            ..
        } = self;
        for sequence in sequences.values_mut() {
            sequence.referenced = false;
        }
        for entry in entries.iter_mut() {
            if entry.path.bidirectional {
                bidirectional::evaluate(entry, caps, *encrypted, facts, now);
            } else {
                judge(entry, caps, sequences, *encrypted, facts, now);
            }
        }
        // Sequences no path has encapsulated through for a while go.
        sequences.retain(|_, sequence| {
            sequence.referenced
                || now.saturating_duration_since(sequence.last_referenced) < USED_WINDOW
        });
        for (key, sequence) in sequences.iter_mut() {
            sequence.needed = entries.iter().any(|entry| {
                entry.sequence.as_ref() == Some(key)
                    && (entry
                        .used
                        .is_some_and(|used| now.saturating_duration_since(used) < USED_WINDOW)
                        || matches!(sequence.probe.verdict(), Verdict::Held { .. }))
            });
        }
    }

    /// The capability queries to send now (spec §17.2.4).
    pub fn take_queries(&mut self, facts: &dyn Facts, now: Instant) -> Vec<u32> {
        let kept = self.kept();
        self.caps.retain(|id| facts.in_topology(id), now);
        self.caps.take_due(
            |id| facts.in_topology(id),
            |id| facts.version(id),
            &kept,
            now,
        )
    }

    /// A capability query ended. Sequences through a node whose capability
    /// changed warm up again (spec §17.2.6 rule 7).
    pub fn answered(&mut self, id: u32, answer: Answer, now: Instant) {
        if self.caps.answered(id, answer, now) {
            for (key, sequence) in &mut self.sequences {
                if key.contains(&id) {
                    sequence.probe.rewarm();
                    sequence.open.clear();
                    sequence.next_at = Some(now);
                }
            }
        }
    }

    /// The probes to send now (spec §17.2.6 rules 1 and 7). Warm-up sends
    /// one a second; periodic probes go every T seconds, spread over T in
    /// the order of the sequences with a small jitter. No waypoint gets
    /// more than 16 probes in one second; a probe over that waits for the
    /// next second (one at a time, so the wait does not bunch them).
    pub fn probes(&mut self, random: &mut dyn FnMut() -> u64, now: Instant) -> Vec<Probe> {
        let periodic: Vec<Vec<u32>> = self
            .sequences
            .iter()
            .filter(|(_, sequence)| {
                sequence.referenced && !sequence.probe.warming() && sequence.needed
            })
            .map(|(key, _)| key.clone())
            .collect();
        let mut per_waypoint: BTreeMap<u32, u32> = BTreeMap::new();
        for key in self
            .sequences
            .iter()
            .filter(|(_, sequence)| {
                sequence.referenced && (sequence.probe.warming() || sequence.needed)
            })
            .map(|(key, _)| key)
        {
            for id in key {
                *per_waypoint.entry(*id).or_default() += 1;
            }
        }
        let busiest = per_waypoint.values().copied().max().unwrap_or(0);
        let interval = Duration::from_secs(u64::from(waypoint::probe_interval(busiest)));
        if periodic != self.layout {
            // New phases: i × T / m plus up to T / (2m) of jitter.
            let m = periodic.len().max(1) as u32;
            let slot = interval / m;
            for (i, key) in periodic.iter().enumerate() {
                if let Some(sequence) = self.sequences.get_mut(key) {
                    let jitter_ms = (slot / 2).as_millis().max(1) as u64;
                    let jitter = Duration::from_millis(random() % jitter_ms);
                    sequence.next_at = Some(now + slot * i as u32 + jitter);
                }
            }
            self.layout = periodic;
        }
        let second = Duration::from_secs(1);
        self.budget.reap(now);
        let mut out = Vec::new();
        for (key, sequence) in &mut self.sequences {
            let warming = sequence.probe.warming();
            if !sequence.referenced || (!warming && !sequence.needed) {
                continue;
            }
            let due = sequence.next_at.is_none_or(|at| at <= now);
            if !due {
                continue;
            }
            let token = random();
            #[cfg(feature = "runtime")]
            if self.samples.contains(token) {
                continue;
            }
            if !self.budget.take(key, now) {
                sequence.next_at = Some(now + second);
                continue;
            }
            // When the oldest round is closed to make room, its verdict
            // shows in the next `verdict()`; `open` keeps only the rounds
            // the probe state still has open.
            let _ = sequence.probe.start(token);
            let probe = &sequence.probe;
            sequence.open.retain(|(open, _)| probe.is_open(*open));
            sequence.open.push((token, now + PROBE_WAIT));
            let step = if warming { WARMUP_INTERVAL } else { interval };
            sequence.next_at = Some(match sequence.next_at {
                Some(at) if at + step > now => at + step,
                _ => now + step,
            });
            out.push(Probe {
                waypoints: key.clone(),
                destination: sequence.destination,
                token,
            });
        }
        out
    }

    /// An echo from outer sender `from` (spec §17.2.6 rule 4, last
    /// sentence). A round that now has every echo closes at once. Returns
    /// whether a round closed.
    pub fn on_echo(&mut self, echo: &Echo, from: u32, self_id: u32) -> bool {
        if echo.origin != self_id {
            self.counters.refused_echoes += 1;
            return false;
        }
        for sequence in self.sequences.values_mut() {
            if !sequence.probe.waypoints().contains(&from) || !sequence.probe.echo(echo, from) {
                continue;
            }
            if echo.status == waypoint::EchoStatus::NotEncapsulable {
                self.counters.not_encapsulable += 1;
            }
            if sequence.probe.answered_all(echo.token) {
                sequence.open.retain(|(token, _)| *token != echo.token);
                sequence.probe.finish(echo.token);
                return true;
            }
            return false;
        }
        self.counters.refused_echoes += 1;
        false
    }

    /// A path error from outer sender `reporter` (spec §17.2.5 rule 7).
    /// Returns whether it was accepted.
    pub fn on_error(
        &mut self,
        error: &PathError,
        reporter: u32,
        facts: &dyn Facts,
        now: Instant,
    ) -> bool {
        if error.origin != facts.self_id() {
            self.counters.refused_errors += 1;
            return false;
        }
        let mut accepted = false;
        let mut requery = Vec::new();
        for entry in &mut self.entries {
            // 种类 2 的错误不改变双向路径的状态（§17.2.9）。
            if entry.path.bidirectional || entry.destination != Some(error.destination) {
                continue;
            }
            let action = match entry.plan.encapsulated() {
                Some(waypoints) => judge_error(
                    error,
                    reporter,
                    &LivePath {
                        destination: error.destination,
                        waypoints,
                        destination_reachable: facts.reachable(error.destination),
                    },
                ),
                None => continue,
            };
            match action {
                ErrorAction::Ignore => {}
                ErrorAction::Fallback { reason, failed } => {
                    let culprit = if failed == error.destination {
                        Culprit::Destination
                    } else {
                        entry
                            .ids
                            .iter()
                            .position(|id| *id == Some(failed))
                            .map_or(Culprit::Destination, Culprit::Waypoint)
                    };
                    entry.error_hold = Some((Held { reason, culprit }, now + ERROR_HOLD));
                    accepted = true;
                }
                ErrorAction::DestinationDown => {
                    entry.destination_down = Some(now);
                    accepted = true;
                }
                ErrorAction::Requery(id) => {
                    requery.push(id);
                    accepted = true;
                }
            }
        }
        for id in requery {
            self.caps.requery(id, now);
        }
        if !accepted {
            self.counters.refused_errors += 1;
        }
        accepted
    }

    /// A Forward or Probe that reached this node as a waypoint (spec
    /// §17.2.5 rules 1–6, §17.2.6 rules 2 and 4).
    pub fn relay(
        &mut self,
        transit: &Transit<'_>,
        outer: Outer,
        relays: bool,
        facts: &dyn Facts,
        now: Instant,
    ) -> Relayed {
        let probe = matches!(transit.body, waypoint::Body::Probe(_));
        // Queries this packet calls for, before judging it, so that a probe
        // held up by one echoes status 1.
        let mut wanted = Vec::new();
        if probe && outer.from != transit.origin {
            wanted.push(outer.from);
        }
        if let Some(next) = transit.remaining.first() {
            wanted.push(*next);
        }
        wanted.push(transit.origin);
        for id in wanted {
            self.caps.trigger(id, outer.from, facts.in_topology(id));
        }
        let step = {
            let caps = &self.caps;
            let reachable = |id: u32| facts.reachable(id);
            let supported = |id: u32| caps.capability(id) == Capability::Supported;
            let pending = |id: u32| caps.pending(id);
            waypoint::step(
                transit,
                &WaypointContext {
                    self_id: facts.self_id(),
                    relays: relays && self.encrypted,
                    forward_counter: outer.forward_counter,
                    latency_first: outer.latency_first,
                    reachable: &reachable,
                    outer_from: outer.from,
                    supported: &supported,
                    pending: &pending,
                },
            )
        };
        if step.report.is_none()
            && step.echo.is_none()
            && step.next.is_none()
            && step.release.is_none()
        {
            self.counters.dropped += 1;
            return Relayed::default();
        }
        // Errors and echoes go only to a source that understands type 40;
        // its query was started above otherwise (spec §17.2.5 rule 6).
        let answers = self.caps.capability(transit.origin).understands_type_40();
        let mut out = Relayed {
            next: step.next,
            release: step.release,
            ..Relayed::default()
        };
        if out.next.is_some() || out.release.is_some() {
            self.caps.forwarded(transit.origin, now);
            self.caps.forwarded(outer.from, now);
            if let Some(next) = &out.next {
                self.caps.forwarded(next.to, now);
            }
        }
        if let (Some(echo), true) = (step.echo, answers) {
            if self.limits.echo(transit.origin, outer.from, now) {
                out.echo = Some(echo);
            } else {
                // Over the limit: the probe goes no further either.
                self.counters.limited += 1;
                out.next = None;
            }
        }
        if let Some(error) = step.report {
            self.counters.dropped += 1;
            if answers {
                if self.limits.error(&error, now) {
                    out.error = Some(error);
                } else {
                    self.counters.limited += 1;
                }
            }
        }
        out
    }

    /// The waypoints that traffic to member `destination` is sure to
    /// cross, in order, while its `to_peer` path is `active` or
    /// `first_hop_only`: every waypoint, the leading run that is
    /// encapsulated, or the first-hop neighbour (`mesh-status.md`,
    /// `members[].path`). `None` when the member has no such path or it is
    /// in another state, or the destination is the first waypoint itself.
    pub fn kept_waypoints(&self, destination: u32) -> Option<Vec<u32>> {
        let entry = self.entries.iter().find(|entry| {
            matches!(entry.path.target, PathTarget::Peer(_))
                && entry.destination == Some(destination)
        })?;
        Self::kept_plan(entry)
    }

    /// [`PathRuntime::kept_waypoints`] for every `to_peer` path at once, as
    /// (destination, waypoints).
    pub fn kept_routes(&self) -> Vec<(u32, Vec<u32>)> {
        self.entries
            .iter()
            .filter(|entry| matches!(entry.path.target, PathTarget::Peer(_)))
            .filter_map(|entry| Some((entry.destination?, Self::kept_plan(entry)?)))
            .collect()
    }

    fn kept_plan(entry: &Entry) -> Option<Vec<u32>> {
        match &entry.plan {
            Plan::Strict(waypoints) | Plan::Prefix { waypoints, .. } => Some(waypoints.clone()),
            Plan::FirstHop { neighbour, .. } => Some(vec![*neighbour]),
            Plan::Pending | Plan::Direct | Plan::Fallback { .. } => None,
        }
    }

    /// The paths for the status (`mesh-status.md`, `paths[]`), without
    /// registration results: bidirectional destinations that wait for or
    /// lack a registration are not listed.
    pub fn status(&self, facts: &dyn Facts, now: Instant) -> Vec<PathStatus> {
        self.status_with(facts, &|_| Registration::Unknown, now)
    }

    /// [`PathRuntime::status`] with the registration result of each tracked
    /// bidirectional destination, by its target.
    pub fn status_with(
        &self,
        facts: &dyn Facts,
        registration: &dyn Fn(Target) -> Registration,
        now: Instant,
    ) -> Vec<PathStatus> {
        self.entries
            .iter()
            .map(|entry| {
                let named = |culprit: Culprit| match culprit {
                    Culprit::Waypoint(at) => entry.path.via.get(at).copied(),
                    Culprit::Destination => match entry.path.target {
                        PathTarget::Peer(address) => Some(address),
                        PathTarget::Subnet(_) => entry.destination.and_then(|b| facts.address(b)),
                    },
                };
                let (reason, culprit) = match &entry.plan {
                    Plan::Fallback { reason, culprit } => (Some(*reason), Some(*culprit)),
                    Plan::Prefix {
                        reason, culprit, ..
                    }
                    | Plan::FirstHop {
                        reason, culprit, ..
                    } => (Some(*reason), Some(Culprit::Waypoint(*culprit))),
                    _ => (None, None),
                };
                let down = entry
                    .destination_down
                    .is_some_and(|at| now.saturating_duration_since(at) < ERROR_HOLD);
                let (reason, culprit) = if down && reason.is_none() {
                    (Some(Reason::Unreachable), Some(Culprit::Destination))
                } else {
                    (reason, culprit)
                };
                let mut status = PathStatus {
                    id: waypoint::status_id(&entry.path.target),
                    target: entry.path.target,
                    via: entry.path.via.clone(),
                    bidirectional: entry.path.bidirectional,
                    state: entry.plan.state(),
                    reason,
                    unreachable: culprit.and_then(named),
                    destinations: None,
                };
                if entry.path.bidirectional {
                    bidirectional::describe(entry, &mut status, facts, registration, now);
                }
                status
            })
            .collect()
    }
}

fn single(ids: Vec<u32>) -> Option<u32> {
    match ids.as_slice() {
        [id] => Some(*id),
        _ => None,
    }
}

/// Judges one path and commits its new state under the hysteresis of spec
/// §17.2.3.
fn judge(
    entry: &mut Entry,
    caps: &CapCache,
    sequences: &mut BTreeMap<Vec<u32>, Sequence>,
    encrypted: bool,
    facts: &dyn Facts,
    now: Instant,
) {
    let destination = match entry.path.target {
        PathTarget::Peer(address) => single(facts.owners(address)),
        PathTarget::Subnet(subnet) => entry
            .destination
            .filter(|b| facts.reachable(*b))
            .or_else(|| facts.advertiser(&subnet)),
    };
    entry.destination = destination;
    if entry
        .destination_down
        .is_some_and(|at| now.saturating_duration_since(at) >= ERROR_HOLD)
        || destination.is_some_and(|b| facts.reachable(b))
    {
        entry.destination_down = None;
    }
    if entry.error_hold.is_some_and(|(_, until)| now >= until) {
        entry.error_hold = None;
    }
    let error_held = entry.error_hold.map(|(held, _)| held);
    let unheld = match destination {
        None => Plan::Fallback {
            reason: Reason::Unreachable,
            culprit: Culprit::Destination,
        },
        Some(b) => {
            let views = bidirectional::views(entry, caps, encrypted, facts, b, false);
            let view = DestinationView {
                direct_unverified: facts.unverified_direct() && facts.direct(b),
            };
            waypoint::plan(&views, view, None)
        }
    };
    // An accepted path error holds the path; the sequence it would use
    // stays warm meanwhile, so the path comes back without warming up.
    let base = match error_held {
        Some(held) if unheld != Plan::Direct => Plan::Fallback {
            reason: held.reason,
            culprit: held.culprit,
        },
        _ => unheld.clone(),
    };
    let sequence = unheld.encapsulated().map(<[u32]>::to_vec);
    let mut candidate = base.clone();
    if let (Some(key), Some(b)) = (&sequence, destination) {
        let state = sequences.entry(key.clone()).or_insert_with(|| Sequence {
            probe: ProbeState::new(key.clone()),
            destination: b,
            open: Vec::new(),
            next_at: None,
            needed: false,
            referenced: true,
            last_referenced: now,
        });
        state.referenced = true;
        state.last_referenced = now;
        if entry.timed_out.is_some() {
            // No warm-up after a pending timeout (spec §17.2.3).
            state.probe.give_up();
        }
        let verdict = state.probe.verdict();
        match verdict {
            // Held by an error: that fallback stands.
            _ if base != unheld => {}
            Verdict::Warming => candidate = Plan::Pending,
            Verdict::Held { waypoint, reason } => {
                candidate = Plan::Fallback {
                    reason,
                    culprit: Culprit::Waypoint(waypoint),
                }
            }
            Verdict::Ready => entry.timed_out = None,
        }
    }
    entry.sequence = sequence;
    if let Some(culprit) = entry.timed_out {
        match candidate {
            Plan::Pending => {
                candidate = Plan::Fallback {
                    reason: Reason::PendingTimeout,
                    culprit,
                }
            }
            // Probes after the timeout have not recovered yet.
            Plan::Fallback {
                reason: Reason::NoEcho,
                ..
            } if entry.sequence.is_some() => {
                candidate = Plan::Fallback {
                    reason: Reason::PendingTimeout,
                    culprit,
                }
            }
            Plan::Fallback { .. } => {}
            _ => entry.timed_out = None,
        }
    }
    if !entry.started
        && now.saturating_duration_since(entry.born) < START_GRACE
        && matches!(
            candidate,
            Plan::Fallback {
                reason: Reason::Unreachable,
                ..
            }
        )
    {
        candidate = Plan::Pending;
    }
    if candidate == Plan::Pending {
        let since = *entry.pending_since.get_or_insert(now);
        if now.saturating_duration_since(since) >= PENDING_LIMIT {
            let probe = entry
                .sequence
                .as_ref()
                .and_then(|key| sequences.get_mut(key));
            let stalled = probe.as_ref().and_then(|state| state.probe.stalled());
            let culprit = stalled
                .or_else(|| {
                    entry.ids.iter().position(|id| {
                        id.is_none_or(|id| caps.capability(id) == Capability::Pending)
                    })
                })
                .unwrap_or(0);
            if let Some(state) = probe {
                state.probe.give_up();
            }
            let culprit = Culprit::Waypoint(culprit);
            entry.timed_out = Some(culprit);
            candidate = Plan::Fallback {
                reason: Reason::PendingTimeout,
                culprit,
            };
        }
    } else {
        entry.pending_since = None;
    }
    commit(entry, candidate, error_held.is_some(), now);
}

/// Commits `candidate` (spec §17.2.3): a fallback at once; out of a
/// fallback only after its cause stayed away 10 s (an error's own 30 s
/// hold is its wait); between two other states at most every 10 s;
/// `pending` at once.
fn commit(entry: &mut Entry, candidate: Plan, by_error: bool, now: Instant) {
    let to_fallback = matches!(candidate, Plan::Fallback { .. });
    if to_fallback {
        entry.clear_since = None;
    }
    if entry.plan == candidate {
        return;
    }
    let from_fallback = matches!(entry.plan, Plan::Fallback { .. });
    let pending = candidate == Plan::Pending || entry.plan == Plan::Pending;
    let ready = if to_fallback {
        true
    } else if from_fallback {
        entry.by_error || {
            let clear = *entry.clear_since.get_or_insert(now);
            now.saturating_duration_since(clear) >= RECOVERY
        }
    } else {
        pending || now.saturating_duration_since(entry.since) >= RECOVERY
    };
    if ready {
        entry.started |= candidate != Plan::Pending;
        entry.by_error = to_fallback && by_error;
        entry.plan = candidate;
        entry.since = now;
        entry.clear_since = None;
    }
}

mod bidirectional;
mod budget;
mod diagnostic;
mod selection;
mod types;

pub(crate) use budget::ErrorBudget;
pub use types::{
    BidirectionalRoute, DestinationState, Outbound, Outer, PathCounters, PathStatus, Probe,
    Registration, Relayed, Route,
};

#[cfg(test)]
mod tests;
