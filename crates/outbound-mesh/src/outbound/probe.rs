//! Hop measurements for private mesh paths (spec §14.1).

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use engine_outbound::{HopMeasurement, PingHopReply};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::sync::watch;

use super::{ping, Instance};
use crate::{ProbeDestination, ProbeHop, ProbeHopKind, ProbePath, ResolvedProbe};

const HOP_TIMEOUT: Duration = Duration::from_secs(3);
const SOURCE_RATE: u64 = 96;
const PROCESS_RATE: u64 = 768;
const MAX_SOURCES: usize = 2 * PROCESS_RATE as usize;
const ONE_TOKEN: u64 = 1_000_000_000;

#[derive(PartialEq, Eq, Hash)]
enum Source {
    Device(String),
    Key([u8; 32]),
}

struct Bucket {
    updated: Instant,
    credit: u64,
}

impl Bucket {
    fn available(&self, now: Instant, rate: u64) -> u64 {
        let elapsed = now.saturating_duration_since(self.updated).as_nanos();
        let nanos = elapsed.min(u128::from(ONE_TOKEN)) as u64;
        (self.credit + nanos * rate).min(rate * ONE_TOKEN)
    }
}

struct Limits {
    process: Bucket,
    sources: HashMap<Source, Bucket>,
}

impl Limits {
    fn new(now: Instant) -> Self {
        Self {
            process: Bucket {
                updated: now,
                credit: PROCESS_RATE * ONE_TOKEN,
            },
            sources: HashMap::new(),
        }
    }

    fn take(&mut self, source: Source, now: Instant) -> bool {
        let process = self.process.available(now, PROCESS_RATE);
        let local = self
            .sources
            .get(&source)
            .map_or(SOURCE_RATE * ONE_TOKEN, |bucket| {
                bucket.available(now, SOURCE_RATE)
            });
        if process < ONE_TOKEN || local < ONE_TOKEN {
            return false;
        }
        if self.sources.len() >= MAX_SOURCES && !self.sources.contains_key(&source) {
            self.sources
                .retain(|_, bucket| now.duration_since(bucket.updated) < Duration::from_secs(1));
            if self.sources.len() >= MAX_SOURCES {
                return false;
            }
        }
        // Both buckets are charged only after both grant the request.
        self.process = Bucket {
            updated: now,
            credit: process - ONE_TOKEN,
        };
        self.sources.insert(
            source,
            Bucket {
                updated: now,
                credit: local - ONE_TOKEN,
            },
        );
        true
    }
}

static LIMITS: LazyLock<Mutex<Limits>> = LazyLock::new(|| Mutex::new(Limits::new(Instant::now())));

fn allow(instance: &Instance) -> bool {
    let source = instance
        .settings()
        .instance_id
        .clone()
        .map(Source::Device)
        .unwrap_or_else(|| Source::Key(instance.static_public_key()));
    LIMITS
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .take(source, Instant::now())
}

fn unavailable() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "mesh echo did not answer")
}

async fn path(instance: &Instance, dst: IpAddr, len: usize) -> io::Result<ResolvedProbe> {
    instance
        .query_probe_path(dst, len, None)
        .await?
        .ok_or_else(unavailable)
}

fn same_hop(a: &ProbeHop, b: &ProbeHop) -> bool {
    a.address == b.address && a.kind == b.kind
}

/// At the selected gateway (hop H-1), host forwarding consumes one hop.
/// Its ingress needs one more than the remaining limit on its LAN egress.
fn gateway_ingress_limit(hop_limit: u8, destination_hop: usize) -> Option<u8> {
    if destination_hop < 2 {
        return None;
    }
    let extra_hops = usize::from(hop_limit).checked_sub(destination_hop)?;
    u8::try_from(extra_hops + 2).ok()
}

/// A relay requires its ordinary prefix. A gateway Echo may keep waypoints
/// when it follows the same sequence of visible hops.
fn compatible(prefix: &[ProbeHop], echo: &ProbePath) -> bool {
    let Some((target, earlier)) = prefix.split_last() else {
        return false;
    };
    target.address.is_some()
        && echo.destination_kind == ProbeDestination::Member
        && echo.hops.len() == prefix.len()
        && echo.hops.last().is_some_and(|end| {
            end.address == target.address && end.kind == ProbeHopKind::Destination
        })
        && match target.kind {
            ProbeHopKind::Relay {
                prefix_matches: true,
            } => earlier
                .iter()
                .all(|hop| matches!(hop.kind, ProbeHopKind::Relay { .. })),
            ProbeHopKind::Gateway => true,
            _ => false,
        }
        && earlier
            .iter()
            .zip(&echo.hops)
            .all(|(expected, actual)| expected.address.is_some() && same_hop(expected, actual))
}

struct ProbeRoute {
    dst: IpAddr,
    packet_len: usize,
    original: ResolvedProbe,
    changes: watch::Receiver<()>,
}

impl ProbeRoute {
    async fn read(
        instance: &Arc<Instance>,
        dst: IpAddr,
        packet_len: usize,
        deadline: Instant,
    ) -> io::Result<Self> {
        instance.ensure_running()?;
        let changes = instance.changes();
        let original = tokio::time::timeout(remaining(deadline), async {
            instance.wait_for_path_driver().await?;
            path(instance, dst, packet_len).await
        })
        .await
        .map_err(|_| unavailable())??;
        if changes.has_changed().unwrap_or(true) || remaining(deadline).is_zero() {
            return Err(unavailable());
        }
        Ok(Self {
            dst,
            packet_len,
            original,
            changes,
        })
    }
}

fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

pub(super) async fn transport_hop(
    instance: &Arc<Instance>,
    dst: IpAddr,
    hop_limit: u8,
    packet_len: usize,
    source: IpAddr,
    is_local: fn(IpAddr) -> bool,
) -> io::Result<Option<HopMeasurement>> {
    let deadline = Instant::now() + HOP_TIMEOUT;
    if hop_limit == 0 || instance.is_retired() {
        return Err(unavailable());
    }
    let settings = instance.settings();
    if settings.address.is_directed_broadcast(dst) || instance.local_addresses().contains(&dst) {
        return Ok(None);
    }
    let route = ProbeRoute::read(instance, dst, packet_len, deadline).await?;
    let hop = usize::from(hop_limit);
    if hop >= route.original.path.destination_hop {
        return Ok(None);
    }
    if !is_local(source) || !allow(instance) {
        return Err(unavailable());
    }
    let instance = instance.clone();
    Ok(Some(Box::pin(async move {
        measure(&instance, route, hop, deadline).await
    })))
}

pub(super) async fn ping_hop(
    instance: &Arc<Instance>,
    dst: IpAddr,
    ident: u16,
    seq: u16,
    payload: &[u8],
    timeout: Duration,
    probe: (u8, usize, bool),
) -> io::Result<PingHopReply> {
    let (hop_limit, packet_len, local_source) = probe;
    if hop_limit == 0 || timeout.is_zero() || instance.is_retired() {
        return Err(unavailable());
    }
    if instance.local_addresses().contains(&dst) {
        return Ok(PingHopReply::Echo);
    }
    // Another engine chooses the path: the echo goes to the destination and
    // no hop before it can be told apart.
    #[cfg(feature = "mesh-native")]
    if instance.is_external() {
        instance.ping(dst, ident, seq, payload, timeout).await?;
        return Ok(PingHopReply::Echo);
    }
    let began = Instant::now();
    let deadline = began.checked_add(timeout).ok_or_else(unavailable)?;
    let route = ProbeRoute::read(instance, dst, packet_len, deadline).await?;
    let hop = usize::from(hop_limit);
    let destination_hop = route.original.path.destination_hop;
    if hop >= destination_hop {
        return tokio::time::timeout(remaining(deadline), async {
            let time_left = remaining(deadline);
            if time_left.is_zero() {
                return Err(unavailable());
            }
            let reply = match route.original.path.destination_kind {
                ProbeDestination::Member => {
                    instance.ping(dst, ident, seq, payload, time_left).await?;
                    PingHopReply::Echo
                }
                ProbeDestination::Advertised => {
                    let limit = gateway_ingress_limit(hop_limit, destination_hop)
                        .ok_or_else(unavailable)?;
                    match instance
                        .ping_advertised(dst, payload, time_left, limit, packet_len)
                        .await?
                    {
                        Some((source, kind, code, mtu)) if local_source => PingHopReply::Error {
                            source,
                            kind,
                            code,
                            mtu,
                        },
                        Some(_) => return Err(unavailable()),
                        None => PingHopReply::Echo,
                    }
                }
            };
            let current = path(instance, dst, packet_len).await?;
            if route.changes.has_changed().unwrap_or(true)
                || !route.original.path.same_route(&current.path)
                || remaining(deadline).is_zero()
            {
                return Err(unavailable());
            }
            Ok(reply)
        })
        .await
        .map_err(|_| unavailable())?;
    }
    if !local_source || !allow(instance) {
        return Err(unavailable());
    }
    let source = measure(instance, route, hop, began + timeout.min(HOP_TIMEOUT)).await?;
    Ok(PingHopReply::Error {
        source,
        kind: if source.is_ipv6() { 3 } else { 11 },
        code: 0,
        mtu: 0,
    })
}

async fn measure(
    instance: &Arc<Instance>,
    route: ProbeRoute,
    hop: usize,
    deadline: Instant,
) -> io::Result<IpAddr> {
    let ProbeRoute {
        dst,
        packet_len,
        original,
        mut changes,
    } = route;
    let remaining = || remaining(deadline);
    tokio::time::timeout(remaining(), async {
        if remaining().is_zero() || changes.has_changed().unwrap_or(true) {
            return Err(unavailable());
        }
        let prefix = original.path.hops.get(..hop).ok_or_else(unavailable)?;
        let entry = prefix.last().ok_or_else(unavailable)?;
        let target = entry
            .address
            .filter(|address| address.is_ipv4() == dst.is_ipv4())
            .ok_or_else(unavailable)?;
        if entry.kind == ProbeHopKind::Waypoint {
            let sample = async {
                let sampled = instance
                    .query_probe_path(dst, packet_len, Some((original.clone(), hop, deadline)))
                    .await
                    .map_err(|_| unavailable())?
                    .ok_or_else(unavailable)?;
                let current = path(instance, dst, packet_len).await?;
                // A peer can change even if the visible path stays the same.
                if !original.same_route(&sampled) || !sampled.same_route(&current) {
                    return Err(unavailable());
                }
                Ok(target)
            };
            let result = tokio::select! {
                biased;
                _ = changes.changed() => return Err(unavailable()),
                result = sample => result,
            };
            if changes.has_changed().unwrap_or(true) || remaining().is_zero() {
                return Err(unavailable());
            }
            return result;
        }
        if !instance.reaches(target) {
            return Err(unavailable());
        }
        // A fresh, small challenge is matched by the private stack.
        let mut challenge = [0; 20];
        SystemRandom::new()
            .fill(&mut challenge)
            .map_err(|_| unavailable())?;
        let payload = &challenge[4..];
        // The gateway keeps the waypoints chosen for the original
        // destination, which the default path to the gateway would not.
        if entry.kind == ProbeHopKind::Gateway
            && prefix.iter().any(|hop| hop.kind == ProbeHopKind::Waypoint)
        {
            let time_left = remaining();
            if time_left.is_zero() {
                return Err(unavailable());
            }
            let along = (dst, packet_len, &original);
            instance
                .ping_along(target, along, payload, time_left)
                .await?;
            let current = path(instance, dst, packet_len).await?;
            // A peer can change even if the visible path stays the same.
            if changes.has_changed().unwrap_or(true)
                || !original.same_route(&current)
                || remaining().is_zero()
            {
                return Err(unavailable());
            }
            return Ok(target);
        }
        let echo_len = ping::header_len(target) + ping::ECHO_HEADER + payload.len();
        let echo = path(instance, target, echo_len).await?;
        if changes.has_changed().unwrap_or(true) || !compatible(prefix, &echo.path) {
            return Err(unavailable());
        }
        let ident = u16::from_be_bytes([challenge[0], challenge[1]]);
        let seq = u16::from_be_bytes([challenge[2], challenge[3]]);
        let time_left = remaining();
        if time_left.is_zero() {
            return Err(unavailable());
        }
        instance
            .ping(target, ident, seq, payload, time_left)
            .await?;
        let (current, current_echo) = tokio::try_join!(
            path(instance, dst, packet_len),
            path(instance, target, echo_len),
        )?;
        if changes.has_changed().unwrap_or(true)
            || !original.path.same_route(&current.path)
            || !echo.path.same_route(&current_echo.path)
            || remaining().is_zero()
        {
            return Err(unavailable());
        }
        Ok(target)
    })
    .await
    .map_err(|_| unavailable())?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(index: usize) -> Source {
        Source::Device(format!("sample-{index}"))
    }

    #[test]
    fn gateway_ingress_leaves_the_expected_budget_after_forwarding() {
        // N = H leaves one hop on the LAN, after the gateway decrements.
        assert_eq!(gateway_ingress_limit(2, 2), Some(2));
        assert_eq!(gateway_ingress_limit(3, 3), Some(2));
        assert_eq!(gateway_ingress_limit(4, 3), Some(3));
        assert_eq!(gateway_ingress_limit(2, 3), None);
        assert_eq!(gateway_ingress_limit(u8::MAX, 2), Some(u8::MAX));
    }

    #[test]
    fn echo_requires_the_visible_prefix_and_path_checks_ignore_rtt() {
        let relay = ProbeHopKind::Relay {
            prefix_matches: true,
        };
        let hop = |address: &str, kind| ProbeHop {
            address: Some(address.parse().unwrap()),
            measured_rtt: None,
            kind,
        };
        let echo = ProbePath {
            hops: vec![
                hop("192.0.2.2", relay),
                hop("192.0.2.3", ProbeHopKind::Destination),
            ],
            destination_hop: 2,
            destination_kind: ProbeDestination::Member,
        };
        let mut prefix = echo.hops.clone();
        prefix[1].kind = relay;
        assert!(compatible(&prefix, &echo));
        let mut later = echo.clone();
        later.hops[0].measured_rtt = Some(Duration::from_millis(5));
        assert!(echo.same_route(&later));
        later.destination_hop += 1;
        assert!(!echo.same_route(&later));
        later.destination_hop = echo.destination_hop;
        later.hops[0].address = None;
        assert!(!echo.same_route(&later));
        assert!(!compatible(&prefix, &later));
        prefix[0].kind = ProbeHopKind::Waypoint;
        assert!(!compatible(&prefix, &echo));
    }

    #[test]
    fn gateway_prefix_compatibility_is_the_same_in_both_families() {
        let relay = ProbeHopKind::Relay {
            prefix_matches: true,
        };
        let hop = |address: &str, kind| ProbeHop {
            address: Some(address.parse().unwrap()),
            measured_rtt: None,
            kind,
        };
        for (relay_address, gateway) in [("192.0.2.3", "192.0.2.5"), ("2001:db8::3", "2001:db8::5")]
        {
            let echo = ProbePath {
                hops: vec![
                    hop(relay_address, relay),
                    hop(gateway, ProbeHopKind::Destination),
                ],
                destination_hop: 2,
                destination_kind: ProbeDestination::Member,
            };
            let mut prefix = echo.hops.clone();
            prefix[1].kind = ProbeHopKind::Gateway;
            assert!(compatible(&prefix, &echo), "{gateway}");
            // A waypoint before the gateway is not the default path to it;
            // that case is sampled along the selected route instead.
            prefix[0].kind = ProbeHopKind::Waypoint;
            assert!(!compatible(&prefix, &echo), "{gateway}");
            prefix[0].kind = relay;
            prefix[1].address = None;
            assert!(!compatible(&prefix, &echo), "{gateway}");
        }
    }

    #[test]
    fn quotas_charge_atomically_refill_and_reclaim_inactive_sources() {
        let now = Instant::now();
        let mut limits = Limits::new(now);
        for node in 0..8 {
            for _ in 0..SOURCE_RATE {
                assert!(limits.take(device(node), now));
            }
            assert!(!limits.take(device(node), now));
        }
        assert!(!limits.take(device(8), now));
        assert!(!limits.sources.contains_key(&device(8)));
        let partial = now + Duration::from_millis(11);
        assert!(limits.take(device(0), partial));
        assert!(!limits.take(device(0), partial));
        let later = now + Duration::from_secs(1);
        for _ in 0..SOURCE_RATE {
            assert!(limits.take(device(8), later));
        }
        for index in 9..=MAX_SOURCES {
            let at = later + Duration::from_millis(2 * index as u64);
            assert!(limits.take(device(index), at));
        }
        assert!(limits.sources.len() < MAX_SOURCES);
        assert!(!limits.sources.contains_key(&device(0)));
    }
}
