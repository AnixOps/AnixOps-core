//! Redirect lines ([`config_core::redirect`]) in the [`Dispatcher`]: rewriting
//! a flow's destination before it is routed, forcing the user's lines marked
//! `direct` through DIRECT, counting what each line did, and probing whether a
//! destination answers.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use config_core::redirect::{RedirectHost, RedirectTable, RedirectTo};
use config_core::routing::{RouteNetwork, RouteQuery};
use engine_outbound::sniff::HttpRequestHead;
use engine_outbound::TargetAddr;
use serde::Serialize;

use super::{lock, unix_millis, Dispatcher, FlowOrigin, ManagedMeshFlow, Mode};
use crate::routing::{FlowSource, RouteInfo};

/// The rule a connection sent by a `direct` redirect line shows.
pub const REDIRECT_DIRECT_RULE: &str = "REDIRECT-DIRECT";

/// A rewritten destination: the new one and the redirect line that chose it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RedirectSnapshot {
    pub destination: String,
    pub rule: String,
    /// The plugin whose approved line it is (`plugin_redirects`); absent for
    /// one of the user's `redirects`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plugin: Option<String>,
}

/// What one redirect line did since the engine started.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RedirectStatus {
    /// The line in its normal form.
    pub line: String,
    /// The line ends with `direct`.
    pub direct: bool,
    /// The plugin whose line it is; absent for one of the user's `redirects`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plugin: Option<String>,
    /// Connections the line matched.
    pub hits: u64,
    /// Matched connections that never connected.
    pub failures: u64,
    /// Why the latest result was a failure; `None` when it was a success or
    /// there is none yet.
    pub last_error: Option<String>,
    /// Unix time in milliseconds of the latest result, `None` before one.
    pub last_at_ms: Option<u64>,
}

/// The answer of [`Dispatcher::probe_target`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProbeResult {
    pub ok: bool,
    pub elapsed_ms: u64,
    /// `timeout`, `rejected` or the connect error's text.
    pub error: Option<String>,
}

/// The counters of one line.
#[derive(Default)]
struct LineStats {
    hits: AtomicU64,
    failures: AtomicU64,
    /// Time of the latest result and its error.
    last: Mutex<Option<(u64, Option<String>)>>,
}

impl LineStats {
    fn record(&self, error: Option<String>) {
        if error.is_some() {
            self.failures.fetch_add(1, Ordering::Relaxed);
        }
        *lock(&self.last) = Some((unix_millis(), error));
    }
}

/// What a redirected connection keeps. Boxed in [`EntryRedirect`]: most
/// connections match no line, and there can be 100k of them.
struct Redirected {
    snapshot: RedirectSnapshot,
    /// The line's counters belong to the dispatcher, so they outlive the
    /// connection list.
    stats: Arc<LineStats>,
    dial_error: Option<String>,
}

/// A connection's redirect: what the list shows and what counts for the line.
#[derive(Default)]
pub(super) struct EntryRedirect(Mutex<Option<Box<Redirected>>>);

impl EntryRedirect {
    pub(super) fn matched(&self, hit: &RedirectHit) {
        hit.stats.hits.fetch_add(1, Ordering::Relaxed);
        *lock(&self.0) = Some(Box::new(Redirected {
            snapshot: hit.snapshot.clone(),
            stats: hit.stats.clone(),
            dial_error: None,
        }));
    }

    pub(super) fn snapshot(&self) -> Option<RedirectSnapshot> {
        lock(&self.0).as_ref().map(|kept| kept.snapshot.clone())
    }

    pub(super) fn connected(&self) {
        if let Some(kept) = lock(&self.0).as_ref() {
            kept.stats.record(None);
        }
    }

    pub(super) fn dial_failed(&self, error: &io::Error) {
        if let Some(kept) = lock(&self.0).as_mut() {
            kept.dial_error = Some(error.to_string());
        }
    }

    /// The connection ended; one that never connected is a failure.
    pub(super) fn finished(&self, connected: bool, code: Option<&'static str>) {
        if connected {
            return;
        }
        if let Some(kept) = lock(&self.0).as_ref() {
            let error = kept.dial_error.clone();
            kept.stats.record(Some(
                error.unwrap_or_else(|| code.unwrap_or("connect_failed").to_string()),
            ));
        }
    }
}

/// The lines of a dispatcher and their counters, in the same order.
#[derive(Default)]
pub(super) struct Redirects {
    table: RedirectTable,
    stats: Vec<Arc<LineStats>>,
}

/// One flow a line matched.
pub(super) struct RedirectHit {
    pub(super) target: TargetAddr,
    /// What the connection list shows.
    pub(super) snapshot: RedirectSnapshot,
    /// One of the user's own lines named a new host, not only a new port.
    pub(super) user_host: bool,
    pub(super) direct: bool,
    stats: Arc<LineStats>,
}

impl Dispatcher {
    /// Rewrites the destination of every matching flow before it is routed;
    /// see [`config_core::redirect`]. The rules then route the new
    /// destination alone: the sniffed host no longer applies to it. A flow
    /// matched by a `direct` line skips the rules and the mode and goes
    /// DIRECT, unless the new destination is a mesh address. Managed mesh
    /// destinations retain their original address.
    pub fn with_redirects(mut self, table: RedirectTable) -> Self {
        let stats = table.rules().iter().map(|_| Arc::default()).collect();
        self.redirects = Arc::new(Redirects { table, stats });
        self
    }

    /// What every redirect line did, in the order they are tried: the user's
    /// `redirects`, then the plugins' lines.
    pub fn redirect_status(&self) -> Vec<RedirectStatus> {
        let lines = self.redirects.table.rules().iter();
        lines
            .zip(&self.redirects.stats)
            .map(|(rule, stats)| {
                let last = lock(&stats.last).clone();
                RedirectStatus {
                    line: rule.to_string(),
                    direct: rule.direct,
                    plugin: rule.plugin.clone(),
                    hits: stats.hits.load(Ordering::Relaxed),
                    failures: stats.failures.load(Ordering::Relaxed),
                    last_at_ms: last.as_ref().map(|(at, _)| *at),
                    last_error: last.and_then(|(_, error)| error),
                }
            })
            .collect()
    }

    /// The new destination of a flow a redirect line matches, or `None`. Boxed
    /// to keep every flow's future small.
    pub(super) fn redirect(
        &self,
        target: &TargetAddr,
        host: Option<&str>,
        origin: FlowOrigin<'_>,
        network: RouteNetwork,
        http: Option<&HttpRequestHead>,
    ) -> Option<Box<RedirectHit>> {
        if self.redirects.table.is_empty() {
            return None;
        }
        let mut query = match target {
            TargetAddr::Ip(addr) => RouteQuery::ip(addr.ip()),
            TargetAddr::Domain(domain, _) => RouteQuery::domain(domain.clone()),
        }
        .with_port(target.port())
        .with_network(network)
        .with_source(origin.source.address, origin.source.in_port)
        .with_source_port(origin.source.port);
        if query.domain.is_none() {
            query.domain = host.map(str::to_string);
        }
        query.process = origin.process.map(str::to_string);
        if let Some(http) = http {
            query.user_agent.clone_from(&http.user_agent);
            query.url.clone_from(&http.url);
        }
        let (index, rule) = self.redirects.table.find_indexed(&query)?;
        let new = redirected_target(target, &rule.to);
        let snapshot = RedirectSnapshot {
            destination: new.to_string(),
            rule: rule.to_string(),
            plugin: rule.plugin.clone(),
        };
        Some(Box::new(RedirectHit {
            target: new,
            snapshot,
            user_host: rule.plugin.is_none() && rule.to.host != RedirectHost::Keep,
            // A plugin's line can never bypass the proxy.
            direct: rule.direct && rule.plugin.is_none(),
            stats: self.redirects.stats.get(index)?.clone(),
        }))
    }

    /// Where a `direct` line sends `target`: its mesh network when it is a
    /// mesh address, which comes ahead of every mode, else DIRECT.
    pub(super) fn direct_or_mesh(&self, target: &TargetAddr) -> ManagedMeshFlow {
        self.managed_mesh_flow(target)
            .or_else(|| self.routed.as_ref()?.mesh_flow(target))
            .unwrap_or_else(|| {
                let route = RouteInfo {
                    rule: REDIRECT_DIRECT_RULE.to_string(),
                    chain: vec!["DIRECT".to_string()],
                    outbound: "DIRECT".to_string(),
                    reject: None,
                };
                (route, self.direct.clone())
            })
    }

    /// Whether `target` answers a TCP connect within `timeout`: through
    /// DIRECT, as a `direct` line would send it, or with `direct` false the
    /// way an app's connection to it would go (redirects included). The
    /// connection is closed at once, is not listed and counts for no
    /// `redirects` line.
    pub async fn probe_target(
        &self,
        target: &TargetAddr,
        direct: bool,
        timeout: Duration,
    ) -> ProbeResult {
        let started = Instant::now();
        let error = match tokio::time::timeout(timeout, self.probe_connect(target, direct)).await {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(error.to_string()),
            Err(_) => Some("timeout".to_string()),
        };
        ProbeResult {
            ok: error.is_none(),
            elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            error,
        }
    }

    async fn probe_connect(&self, target: &TargetAddr, direct: bool) -> io::Result<()> {
        let mode = self.mode();
        let managed = self.managed_mesh_flow(target);
        let original = match (target, &managed) {
            (TargetAddr::Ip(address), None) => Some(address.ip()),
            _ => None,
        };
        let unfaked = match managed {
            None => self.unfake(target, None)?,
            Some(_) => None,
        };
        let target = unfaked.as_ref().unwrap_or(target);
        let hit = if direct || managed.is_some() {
            None
        } else {
            let origin = FlowOrigin::default();
            self.redirect(target, None, origin, RouteNetwork::Tcp, None)
        };
        let direct = direct || hit.as_ref().is_some_and(|hit| hit.direct);
        let target = hit.as_ref().map_or(target, |hit| &hit.target);
        let outbound = if let Some((_, outbound)) = managed {
            Some(outbound)
        } else if direct {
            Some(self.direct_or_mesh(target).1)
        } else if let Some((_, node)) = self.routed.as_ref().and_then(|r| r.mesh_flow(target)) {
            Some(node)
        } else {
            match (mode, &self.routed) {
                (Mode::Direct, _) => Some(self.direct.clone()),
                (Mode::Global, Some(routed)) => routed.route_global().1,
                (Mode::Rule, Some(routed)) => {
                    let source = FlowSource::default();
                    routed
                        .route_network_flow(target, None, None, RouteNetwork::Tcp, None, source)
                        .await
                        .1
                }
                (_, None) => Some(self.outbound.clone()),
            }
        };
        let outbound =
            outbound.ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "rejected"))?;
        let mode = if direct { Mode::Direct } else { mode };
        let resolved = self.direct_target(target, &*outbound, mode, false).await?;
        let dial: &TargetAddr = resolved.as_ref().unwrap_or(target);
        self.ordinary_route_guard(original)
            .run(outbound.connect(dial))
            .await
            .map(drop)
    }
}

/// [`Dispatcher::probe_target`] for the control handler, which is
/// synchronous: on a runtime of its own on a scoped thread. `None` when that
/// runtime could not be built or the probe panicked. It blocks, so a caller
/// must not hold a lock that packets need.
pub(crate) fn probe_blocking(
    dispatcher: &Dispatcher,
    target: &TargetAddr,
    direct: bool,
    timeout: Duration,
) -> Option<ProbeResult> {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .ok()?;
                let result = runtime.block_on(dispatcher.probe_target(target, direct, timeout));
                // A lookup still running after the timeout is not waited for.
                runtime.shutdown_background();
                Some(result)
            })
            .join()
            .ok()
            .flatten()
    })
}

/// `target` rewritten by `to`: its host, its port, or both.
fn redirected_target(target: &TargetAddr, to: &RedirectTo) -> TargetAddr {
    let port = to.port.unwrap_or_else(|| target.port());
    match (&to.host, target) {
        (RedirectHost::Ip(ip), _) => TargetAddr::Ip(SocketAddr::new(*ip, port)),
        (RedirectHost::Domain(domain), _) => TargetAddr::Domain(domain.clone(), port),
        (RedirectHost::Keep, TargetAddr::Ip(addr)) => {
            TargetAddr::Ip(SocketAddr::new(addr.ip(), port))
        }
        (RedirectHost::Keep, TargetAddr::Domain(domain, _)) => {
            TargetAddr::Domain(domain.clone(), port)
        }
    }
}
