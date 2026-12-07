//! Resolving a name for routing rules with the config's own DNS.
//!
//! A domain target that reaches an IP rule (`IP-CIDR`, `GEOIP`) without
//! `no-resolve` needs an address before the rule can match. The system
//! resolver would send that name in the clear to the local network's
//! resolver, which on a filtered network both reveals the site and returns a
//! poisoned answer, even when the connection itself then goes through the
//! proxy. [`PolicyResolver`] asks the `dns` section instead: hosts answer
//! locally, DNS rules pick the server, a `proxy` server is reached through
//! [`RoutedOutbound::dns_outbound`] (never DIRECT by a rule) and a `direct`
//! or `system` one through the DIRECT outbound, raced and with the fallback
//! as [`crate::dns_client`] does, the same way the tunnel forwards an app's
//! query. Answers are kept for their TTL.
//!
//! The direct mode sends nothing through a node: a Fake-IP flow that goes
//! DIRECT there is resolved with [`DomainResolver::resolve_direct`], which
//! asks every server through the DIRECT outbound, as the tunnel forwards a
//! query in that mode. Those answers are kept apart from the others, so an
//! answer a `proxy` server gave in the clear never reaches an IP rule after
//! the switch back to the rule mode.
//!
//! `reset_network` drops the kept addresses and upstream connections
//! ([`DomainResolver::reset_network`]); a lookup that started before it
//! answers its connection but keeps nothing.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use engine_outbound::{BoxFuture, TcpOutbound};

use crate::config::DnsVia;
use crate::dns::{self, TYPE_A, TYPE_AAAA};
use crate::dns_cache::{self, DnsPools, DnsReset};
use crate::dns_policy::{DnsPolicy, Plan};
use crate::routing::{DomainResolver, RoutedOutbound};

/// Most names kept.
const MAX_CACHED: usize = 1024;
/// Longest time a resolved address is kept for routing.
const MAX_CACHE_TTL: Duration = Duration::from_secs(600);

/// Resolves names for IP rules through the `dns` section; see the module
/// docs. Bind it to the routed outbound that uses it with
/// [`PolicyResolver::bind`]; until then every lookup fails, which rejects the
/// connection rather than falling back to the system resolver.
pub struct PolicyResolver {
    policy: Arc<DnsPolicy>,
    routed: OnceLock<Weak<RoutedOutbound>>,
    pools: DnsPools,
    cache: Mutex<HashMap<CacheKey, (IpAddr, Instant)>>,
    /// Like `cache`, for [`PolicyResolver::lookup_all`]; flushed with it.
    all_cache: Mutex<HashMap<CacheKey, (Vec<IpAddr>, Instant)>>,
    next_id: AtomicU16,
    /// Moves on with every reset, under the `cache` lock; an address looked
    /// up before it is not kept.
    generation: AtomicU64,
}

/// A cached answer: the name, and whether `proxy` servers were reached
/// through the proxy (`false` in the direct mode, where every server is
/// asked directly).
#[derive(PartialEq, Eq, Hash)]
struct CacheKey {
    name: String,
    proxied: bool,
}

impl PolicyResolver {
    pub fn new(policy: Arc<DnsPolicy>) -> Arc<Self> {
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.subsec_nanos() as u16);
        Arc::new(Self {
            policy,
            routed: OnceLock::new(),
            pools: DnsPools::default(),
            cache: Mutex::default(),
            all_cache: Mutex::default(),
            next_id: AtomicU16::new(seed),
            generation: AtomicU64::new(0),
        })
    }

    /// Uses `routed` for the rule sets of DNS rules and for its outbounds.
    pub fn bind(&self, routed: &Arc<RoutedOutbound>) {
        let _ = self.routed.set(Arc::downgrade(routed));
    }

    /// The address of `domain`, with `proxy` servers reached through the
    /// proxy when `proxied`, else (the direct mode) directly.
    async fn lookup(&self, domain: &str, proxied: bool) -> io::Result<IpAddr> {
        let key = CacheKey {
            name: domain.trim_end_matches('.').to_ascii_lowercase(),
            proxied,
        };
        let now = Instant::now();
        let generation = self.generation.load(Ordering::Acquire);
        if let Some((address, expires)) = self.cached(&key) {
            if expires > now {
                return Ok(address);
            }
        }
        let routed =
            self.routed.get().and_then(Weak::upgrade).ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotConnected, "resolver is not bound")
            })?;
        for qtype in [TYPE_A, TYPE_AAAA] {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let query = dns::query(id, &key.name, qtype)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid domain"))?;
            let Some(question) = dns::question(&query) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid domain",
                ));
            };
            let response = match self.policy.plan(&query, Some(routed.rule_sets())) {
                Plan::Local(response) => response,
                Plan::Forward(server) => self.forward(&routed, server, &query, key.proxied).await?,
            };
            if let Some((address, ttl)) = dns_cache::first_address(&response, &question) {
                self.remember(key, address, now + ttl.min(MAX_CACHE_TTL), generation);
                return Ok(address);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "domain has no address",
        ))
    }

    /// Every A and AAAA address of `domain`. A failed or empty A query does
    /// not stop the AAAA query; it is an error only when both give nothing.
    async fn lookup_all(&self, domain: &str, proxied: bool) -> io::Result<Vec<IpAddr>> {
        let key = CacheKey {
            name: domain.trim_end_matches('.').to_ascii_lowercase(),
            proxied,
        };
        let now = Instant::now();
        let generation = self.generation.load(Ordering::Acquire);
        if let Some((addresses, expires)) = self
            .all_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned()
        {
            if expires > now {
                return Ok(addresses);
            }
        }
        let routed =
            self.routed.get().and_then(Weak::upgrade).ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotConnected, "resolver is not bound")
            })?;
        let mut found: Vec<IpAddr> = Vec::new();
        let mut keep = MAX_CACHE_TTL;
        let mut failure: Option<io::Error> = None;
        for qtype in [TYPE_A, TYPE_AAAA] {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let query = dns::query(id, &key.name, qtype)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid domain"))?;
            let Some(question) = dns::question(&query) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid domain",
                ));
            };
            let response = match self.policy.plan(&query, Some(routed.rule_sets())) {
                Plan::Local(response) => response,
                Plan::Forward(server) => {
                    match self.forward(&routed, server, &query, key.proxied).await {
                        Ok(response) => response,
                        Err(error) => {
                            failure = Some(error);
                            continue;
                        }
                    }
                }
            };
            if let Some((addresses, ttl)) = dns_cache::all_addresses(&response, &question) {
                for address in addresses {
                    if !found.contains(&address) {
                        found.push(address);
                    }
                }
                keep = keep.min(ttl);
            }
        }
        if found.is_empty() {
            return Err(failure.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "domain has no address")
            }));
        }
        let mut cache = self.all_cache.lock().unwrap_or_else(|e| e.into_inner());
        if self.generation.load(Ordering::Acquire) == generation {
            if cache.len() >= MAX_CACHED && !cache.contains_key(&key) {
                let now = Instant::now();
                cache.retain(|_, (_, expires)| *expires > now);
                if cache.len() >= MAX_CACHED {
                    cache.clear();
                }
            }
            cache.insert(key, (found.clone(), now + keep));
        }
        Ok(found)
    }

    async fn forward(
        &self,
        routed: &RoutedOutbound,
        target: usize,
        query: &[u8],
        proxied: bool,
    ) -> io::Result<Vec<u8>> {
        let outbound_for = |index: usize| self.server_outbound(routed, index, proxied);
        crate::dns_client::resolve(&self.policy, target, query, &outbound_for, &self.pools)
            .await
            .map_err(|failure| io::Error::other(failure.as_str()))
    }

    /// The outbound to ask server `index` through. Routing that rejects a
    /// proxied server gives no outbound for it. Without `proxied` (the
    /// direct mode) every server is asked directly, as the tunnel does in
    /// that mode.
    fn server_outbound(
        &self,
        routed: &RoutedOutbound,
        index: usize,
        proxied: bool,
    ) -> Option<Arc<dyn TcpOutbound>> {
        let server = &self.policy.servers()[index];
        match (server.via, server.upstream.target()) {
            (DnsVia::Proxy, Some(address)) if proxied => {
                routed.dns_outbound_as(address, server.upstream.rule_protocol())
            }
            _ => Some(routed.direct().clone()),
        }
    }

    fn cached(&self, key: &CacheKey) -> Option<(IpAddr, Instant)> {
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
            .copied()
    }

    fn remember(&self, key: CacheKey, address: IpAddr, expires: Instant, generation: u64) {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if self.generation.load(Ordering::Acquire) != generation {
            return;
        }
        if cache.len() >= MAX_CACHED && !cache.contains_key(&key) {
            let now = Instant::now();
            cache.retain(|_, (_, expires)| *expires > now);
            if cache.len() >= MAX_CACHED {
                cache.clear();
            }
        }
        cache.insert(key, (address, expires));
    }
}

impl DomainResolver for PolicyResolver {
    fn resolve<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, io::Result<IpAddr>> {
        Box::pin(self.lookup(domain, true))
    }

    fn resolve_direct<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, io::Result<IpAddr>> {
        Box::pin(self.lookup(domain, false))
    }

    fn resolve_all_direct<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
        Box::pin(self.lookup_all(domain, false))
    }

    fn probe_dns<'a>(
        &'a self,
        timeout: Duration,
        proxied: bool,
    ) -> BoxFuture<'a, Vec<crate::path_latency::DnsHop>> {
        Box::pin(async move {
            let Some(routed) = self.routed.get().and_then(Weak::upgrade) else {
                return Vec::new();
            };
            let outbound_for = |index: usize| self.server_outbound(&routed, index, proxied);
            crate::path_latency::probe_dns(&self.policy, &outbound_for, timeout).await
        })
    }

    fn reset_network(&self) -> DnsReset {
        let flushed = {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            let mut all = self.all_cache.lock().unwrap_or_else(|e| e.into_inner());
            self.generation.fetch_add(1, Ordering::AcqRel);
            let flushed = cache.len();
            cache.clear();
            all.clear();
            flushed
        };
        DnsReset {
            flushed,
            dropped: self.pools.clear(),
        }
    }
}
