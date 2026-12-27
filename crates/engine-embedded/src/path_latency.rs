//! Link latency on request (`path_latency`, `docs/architecture/connection-details.md` §5).
//!
//! One ICMP Echo to the default gateway the client gave with `set_network`,
//! and one root `NS` query to each configured upstream DNS server (the first
//! [`MAX_DNS_SERVERS`], in config order), each through the path that server
//! normally uses and past every cache. Nothing is measured unless the client
//! asks, nothing is kept beyond the last answer (2 seconds, see
//! [`PathLatency`]), and nothing is logged.
//!
//! The gateway probe is unprivileged: a `SOCK_DGRAM` ICMP socket on Linux
//! (which needs `net.ipv4.ping_group_range` to include the process; without
//! it the probe answers `not_permitted`), Android, macOS and iOS, and
//! `IcmpSendEcho` on Windows. The socket goes through the process-wide
//! socket protector ([`engine_outbound::protect`]) like every direct socket,
//! so it leaves by the physical network, never into the tunnel; on Windows
//! the router is on-link of the physical adapter, which the on-link route
//! reaches before any tunnel route.
//!
//! `timeout_ms` is clamped to [`MIN_TIMEOUT_MS`]..=[`MAX_TIMEOUT_MS`]
//! (default [`DEFAULT_TIMEOUT_MS`]) instead of refused.

use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use engine_outbound::{TargetAddr, TcpOutbound};
use serde::Serialize;

use crate::connections::{Dispatcher, Mode};
use crate::dns::{self, OutboundFailure, Upstream};
use crate::dns_client::OutboundFor;
use crate::dns_policy::DnsPolicy;

/// Timeout of a request that names none.
pub const DEFAULT_TIMEOUT_MS: i64 = 1000;
/// Smallest timeout; a smaller request is raised to it.
pub const MIN_TIMEOUT_MS: i64 = 100;
/// Largest timeout; a larger request is lowered to it.
pub const MAX_TIMEOUT_MS: i64 = 3000;
/// Upstream DNS servers probed, in config order.
pub const MAX_DNS_SERVERS: usize = 4;
/// A request this soon after the last finished probe gets its answer.
pub const MIN_INTERVAL: Duration = Duration::from_secs(2);

/// The timeout of a request: `timeout_ms` clamped, or the default.
pub fn clamp_timeout(timeout_ms: Option<i64>) -> Duration {
    let ms = timeout_ms
        .unwrap_or(DEFAULT_TIMEOUT_MS)
        .clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS);
    Duration::from_millis(ms as u64)
}

/// Why a hop has no time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeError {
    /// No answer in time.
    Timeout,
    /// The network or the server refused or could not be reached.
    Unreachable,
    /// The system does not allow unprivileged ICMP.
    NotPermitted,
    /// This platform or server kind cannot be probed.
    Unsupported,
}

impl ProbeError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Unreachable => "unreachable",
            Self::NotPermitted => "not_permitted",
            Self::Unsupported => "unsupported",
        }
    }
}

/// The outcome of one probe: `ms` or `error`, never both.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Reading {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ms: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<&'static str>,
}

impl From<Result<u32, ProbeError>> for Reading {
    fn from(result: Result<u32, ProbeError>) -> Self {
        match result {
            Ok(ms) => Self {
                ms: Some(ms),
                error: None,
            },
            Err(error) => Self {
                ms: None,
                error: Some(error.as_str()),
            },
        }
    }
}

/// The gateway row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GatewayHop {
    pub address: String,
    #[serde(flatten)]
    pub reading: Reading,
}

/// One upstream DNS server row; `server` is its address or URL without
/// credentials or query.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DnsHop {
    pub server: String,
    #[serde(flatten)]
    pub reading: Reading,
}

/// The `path_latency` answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PathLatencyAnswer {
    pub measured_at_ms: u64,
    /// `None` (`null`) when the client gave no router.
    pub gateway: Option<GatewayHop>,
    pub dns: Vec<DnsHop>,
}

/// Runs probes one at a time and keeps the last answer for
/// [`MIN_INTERVAL`]: a request that arrives while a probe runs waits for it
/// and gets its answer, and one within the interval of the last finished
/// probe gets that answer without a new probe.
pub struct PathLatency {
    interval: Duration,
    last: tokio::sync::Mutex<Option<(Instant, PathLatencyAnswer)>>,
}

impl PathLatency {
    pub fn new() -> Self {
        Self::with_interval(MIN_INTERVAL)
    }

    /// [`Self::new`] with another interval (tests).
    pub fn with_interval(interval: Duration) -> Self {
        Self {
            interval,
            last: tokio::sync::Mutex::new(None),
        }
    }

    /// The last answer when it is recent enough, else the answer of
    /// `probe`, kept as the last one. Holding the lock through the probe is
    /// what makes concurrent requests wait for it.
    pub async fn measure<F, Fut>(&self, probe: F) -> PathLatencyAnswer
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = PathLatencyAnswer>,
    {
        let mut last = self.last.lock().await;
        if let Some((finished, answer)) = last.as_ref() {
            if finished.elapsed() < self.interval {
                return answer.clone();
            }
        }
        let answer = probe().await;
        *last = Some((Instant::now(), answer.clone()));
        answer
    }
}

impl Default for PathLatency {
    fn default() -> Self {
        Self::new()
    }
}

/// Answers `path_latency` for the control handler, which is synchronous:
/// the probe runs on a runtime of its own on a scoped thread, so a caller
/// already inside a runtime is safe too. `None` when that runtime could not
/// be built or the probe panicked. It blocks for up to the timeout (longer
/// behind a probe already running), so a caller must not hold a lock that
/// packets need (see `EmbeddedRuntime::detach_control`).
pub fn measure_blocking(
    dispatcher: &Dispatcher,
    timeout_ms: Option<i64>,
) -> Option<PathLatencyAnswer> {
    let timeout = clamp_timeout(timeout_ms);
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .ok()?;
                Some(
                    runtime.block_on(
                        dispatcher
                            .path_latency()
                            .measure(|| probe(dispatcher, timeout)),
                    ),
                )
            })
            .join()
            .ok()
            .flatten()
    })
}

/// One measurement: the gateway and the DNS servers at the same time.
pub async fn probe(dispatcher: &Dispatcher, timeout: Duration) -> PathLatencyAnswer {
    let router = dispatcher
        .router()
        .filter(|router| !router.is_unspecified());
    // In the direct mode every server is asked directly, as the tunnel does.
    let proxied = dispatcher.mode() != Mode::Direct;
    let gateway = async {
        match router {
            Some(address) => Some(GatewayHop {
                address: address.to_string(),
                reading: probe_gateway(address, timeout).await.into(),
            }),
            None => None,
        }
    };
    let dns = probe_dispatcher_dns(dispatcher, timeout, proxied);
    let (gateway, dns) = tokio::join!(gateway, dns);
    PathLatencyAnswer {
        measured_at_ms: now_ms(),
        gateway,
        dns,
    }
}

/// The DNS rows of any config shape: the policy a tunnel registered, asked
/// through the dispatcher's outbounds; else the resolver of a routing
/// config's IP rules.
async fn probe_dispatcher_dns(
    dispatcher: &Dispatcher,
    timeout: Duration,
    proxied: bool,
) -> Vec<DnsHop> {
    if let Some(policy) = dispatcher.dns_policy() {
        // The mode is read by `dns_outbound_as`: DIRECT mode asks directly.
        let outbound_for = |index: usize| -> Option<Arc<dyn TcpOutbound>> {
            let server = &policy.servers()[index];
            match server.upstream.target() {
                Some(target) => {
                    dispatcher.dns_outbound_as(server.via, target, server.upstream.rule_protocol())
                }
                // `system`: always direct.
                None => Some(dispatcher.direct().clone()),
            }
        };
        return probe_dns(&policy, &outbound_for, timeout).await;
    }
    match dispatcher.routed_outbound() {
        Some(routed) => routed.resolver().probe_dns(timeout, proxied).await,
        None => Vec::new(),
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

/// Whole milliseconds since `started`, rounded up so a reply is never 0.
fn elapsed_ms(started: Instant) -> u32 {
    let micros = started.elapsed().as_micros();
    micros.div_ceil(1000).min(u128::from(u32::MAX)) as u32
}

/// One ICMP Echo to `address`, off the async threads.
pub async fn probe_gateway(address: IpAddr, timeout: Duration) -> Result<u32, ProbeError> {
    tokio::task::spawn_blocking(move || echo::ping(address, timeout))
        .await
        .unwrap_or(Err(ProbeError::Unreachable))
}

/// One query to each of the first [`MAX_DNS_SERVERS`] servers of `policy`,
/// at the same time, in config order. `outbound_for` gives the outbound a
/// server is reached through, `None` when routing rejects it. Connections
/// kept for earlier queries are not used.
pub async fn probe_dns(
    policy: &DnsPolicy,
    outbound_for: OutboundFor<'_>,
    timeout: Duration,
) -> Vec<DnsHop> {
    let servers = policy.servers().iter().enumerate().take(MAX_DNS_SERVERS);
    futures::future::join_all(servers.map(|(index, server)| async move {
        let reading = match outbound_for(index) {
            Some(outbound) => ask(&server.upstream, outbound.as_ref(), timeout).await,
            None => Err(ProbeError::Unreachable),
        };
        DnsHop {
            server: server_label(&server.upstream),
            reading: reading.into(),
        }
    }))
    .await
}

/// Milliseconds to the first answer of `upstream` to a root `NS` query,
/// whatever its response code.
async fn ask(
    upstream: &Upstream,
    outbound: &dyn TcpOutbound,
    timeout: Duration,
) -> Result<u32, ProbeError> {
    // `system` without addresses asks `getaddrinfo`, which cannot look up NS.
    if matches!(upstream, Upstream::System(servers) if servers.is_empty()) {
        return Err(ProbeError::Unsupported);
    }
    let query = root_ns_query(query_id());
    let started = Instant::now();
    match tokio::time::timeout(
        timeout,
        dns::exchange(upstream, outbound, &query, timeout, None),
    )
    .await
    {
        Ok(Ok(_)) => Ok(elapsed_ms(started)),
        Ok(Err(failure)) => Err(failure_error(failure)),
        Err(_) => Err(ProbeError::Timeout),
    }
}

fn failure_error(failure: OutboundFailure) -> ProbeError {
    match failure {
        OutboundFailure::ConnectTimeout | OutboundFailure::ReplyTimeout => ProbeError::Timeout,
        OutboundFailure::QueryInvalid => ProbeError::Unsupported,
        _ => ProbeError::Unreachable,
    }
}

/// A recursive query for `.` `NS` with an EDNS0 OPT record (1232 bytes), so
/// the answer does not come back truncated and retried over TCP.
fn root_ns_query(id: u16) -> Vec<u8> {
    let mut query = Vec::with_capacity(12 + 5 + 11);
    query.extend_from_slice(&id.to_be_bytes());
    // RD set; one question, no answers, one additional record.
    query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
    // Root name, type NS (2), class IN (1).
    query.extend_from_slice(&[0, 0, 2, 0, 1]);
    // OPT: root name, type 41, payload size 1232, no flags.
    query.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
    query
}

fn query_id() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.subsec_nanos());
    (nanos as u16).wrapping_add(NEXT.fetch_add(1, Ordering::Relaxed))
}

/// The server as configured: `host[:port]` for TCP (what a bare address
/// parses to), `udp://`, `tls://`, `quic://` and `https://` URLs otherwise
/// (a default port is left out, `https` keeps its path), and `system`. No
/// credentials and no query ever appear.
fn server_label(upstream: &Upstream) -> String {
    let label = match upstream {
        Upstream::Tcp(target) => endpoint(target, 53),
        Upstream::Udp(target) => format!("udp://{}", endpoint(target, 53)),
        #[cfg(feature = "dns-tls")]
        Upstream::Tls { target, .. } => format!("tls://{}", endpoint(target, 853)),
        #[cfg(feature = "dns-tls")]
        Upstream::Https { host, path, .. } => format!("https://{host}{path}"),
        #[cfg(feature = "dns-quic")]
        Upstream::Quic { target, .. } => format!("quic://{}", endpoint(target, 853)),
        Upstream::System(_) => "system".to_string(),
    };
    redact(&label)
}

fn endpoint(target: &TargetAddr, default_port: u16) -> String {
    let host = match target {
        TargetAddr::Ip(address) if address.is_ipv6() => format!("[{}]", address.ip()),
        TargetAddr::Ip(address) => address.ip().to_string(),
        TargetAddr::Domain(name, _) => name.clone(),
    };
    match target.port() {
        port if port == default_port => host,
        port => format!("{host}:{port}"),
    }
}

/// `text` without the user info of its authority and without a query or
/// fragment.
fn redact(text: &str) -> String {
    let text = text.split(['?', '#']).next().unwrap_or_default();
    let (scheme, rest) = match text.split_once("://") {
        Some((scheme, rest)) => (Some(scheme), rest),
        None => (None, text),
    };
    let (authority, path) = match rest.find('/') {
        Some(slash) => rest.split_at(slash),
        None => (rest, ""),
    };
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    match scheme {
        Some(scheme) => format!("{scheme}://{host}{path}"),
        None => format!("{host}{path}"),
    }
}

/// One unprivileged ICMP Echo, blocking up to the timeout.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
))]
mod echo {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use super::{elapsed_ms, ProbeError};

    /// The fixed head of every payload; the rest is a per-call nonce.
    const PREFIX: &[u8; 8] = b"nc-ping\0";
    const PAYLOAD_LEN: usize = PREFIX.len() + 8;
    const SEQUENCE: u16 = 1;
    const ECHO_REQUEST: u8 = 8;
    const ECHO_REQUEST_V6: u8 = 128;
    const ECHO_REPLY: u8 = 0;
    const ECHO_REPLY_V6: u8 = 129;

    /// A payload no other probe of this process, or of an earlier run, sends:
    /// the fixed prefix and a nonce from a process-wide counter mixed with
    /// the process id and the clock.
    fn next_payload() -> [u8; PAYLOAD_LEN] {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let count = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        // splitmix64 finaliser: the counter alone would be guessable.
        let mut mixed = count
            .wrapping_add(u64::from(std::process::id()) << 32)
            .wrapping_add(nanos)
            .wrapping_add(0x9e37_79b9_7f4a_7c15);
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^= mixed >> 31;
        let mut payload = [0u8; PAYLOAD_LEN];
        payload[..PREFIX.len()].copy_from_slice(PREFIX);
        payload[PREFIX.len()..].copy_from_slice(&mixed.to_be_bytes());
        payload
    }

    pub fn ping(address: IpAddr, timeout: Duration) -> Result<u32, ProbeError> {
        let payload = next_payload();
        let (family, protocol) = match address {
            IpAddr::V4(_) => (libc::AF_INET, libc::IPPROTO_ICMP),
            IpAddr::V6(_) => (libc::AF_INET6, libc::IPPROTO_ICMPV6),
        };
        // SAFETY: plain `socket(2)`; the descriptor is owned right below.
        let raw = unsafe { libc::socket(family, libc::SOCK_DGRAM, protocol) };
        if raw < 0 {
            return Err(os_error(true));
        }
        // SAFETY: `raw` is a new open descriptor nothing else owns.
        let socket = unsafe { OwnedFd::from_raw_fd(raw) };
        let fd = socket.as_raw_fd();
        // SAFETY: `fd` is open; failing to set the flag costs nothing.
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        // Leave by the physical network, as every direct socket does.
        engine_outbound::protect::protect_socket(fd, SocketAddr::new(address, 0))
            .map_err(|_| ProbeError::Unreachable)?;

        let started = Instant::now();
        send(fd, address, &payload)?;
        let deadline = started + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(ProbeError::Timeout);
            }
            let mut poll = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let wait = left.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
            // SAFETY: one valid `pollfd` that lives for the call.
            let ready = unsafe { libc::poll(&mut poll, 1, wait) };
            if ready < 0 {
                if last_errno() == Some(libc::EINTR) {
                    continue;
                }
                return Err(ProbeError::Unreachable);
            }
            if ready == 0 {
                continue;
            }
            let mut buffer = [0u8; 1500];
            // SAFETY: an all-zero `sockaddr_storage` is valid.
            let mut source: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut source_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            // SAFETY: `buffer`, `source` and `source_len` are writable for
            // their lengths for the call.
            let received = unsafe {
                libc::recvfrom(
                    fd,
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    libc::MSG_DONTWAIT,
                    (&mut source as *mut libc::sockaddr_storage).cast(),
                    &mut source_len,
                )
            };
            if received < 0 {
                match last_errno() {
                    Some(e) if e == libc::EAGAIN || e == libc::EWOULDBLOCK || e == libc::EINTR => {
                        continue
                    }
                    _ => return Err(os_error(false)),
                }
            }
            let from = source_ip(&source);
            if accepts(
                from,
                address,
                &buffer[..received as usize],
                &payload,
                address.is_ipv4(),
            ) {
                return Ok(elapsed_ms(started));
            }
        }
    }

    /// The address a datagram came from, if it is an IP one.
    fn source_ip(storage: &libc::sockaddr_storage) -> Option<IpAddr> {
        match libc::c_int::from(storage.ss_family) {
            libc::AF_INET => {
                // SAFETY: the family says the kernel wrote a `sockaddr_in`,
                // which fits and is aligned within a `sockaddr_storage`.
                let v4 = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
                Some(IpAddr::V4(Ipv4Addr::from(v4.sin_addr.s_addr.to_ne_bytes())))
            }
            libc::AF_INET6 => {
                // SAFETY: as above, for a `sockaddr_in6`.
                let v6 = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
                Some(IpAddr::V6(Ipv6Addr::from(v6.sin6_addr.s6_addr)))
            }
            _ => None,
        }
    }

    /// Whether a datagram is the answer to this probe: it came from the
    /// probed address and echoes this call's own payload.
    ///
    /// Both checks are needed. macOS delivers echo replies to every
    /// unprivileged ICMP datagram socket of the host rather than only the
    /// one whose identifier they carry, as Linux does, so a probe must not
    /// take another probe's (or another program's) reply for its own.
    fn accepts(
        source: Option<IpAddr>,
        expected: IpAddr,
        packet: &[u8],
        payload: &[u8],
        v4: bool,
    ) -> bool {
        source == Some(expected) && is_reply(packet, v4, payload)
    }

    fn send(
        fd: libc::c_int,
        address: IpAddr,
        payload: &[u8; PAYLOAD_LEN],
    ) -> Result<(), ProbeError> {
        let mut packet = [0u8; 8 + PAYLOAD_LEN];
        packet[0] = if address.is_ipv4() {
            ECHO_REQUEST
        } else {
            ECHO_REQUEST_V6
        };
        // The kernel sets the identifier of a ping socket; the checksum of
        // ICMPv6 is the kernel's too.
        packet[6..8].copy_from_slice(&SEQUENCE.to_be_bytes());
        packet[8..].copy_from_slice(payload);
        if address.is_ipv4() {
            let sum = checksum(&packet);
            packet[2..4].copy_from_slice(&sum.to_be_bytes());
        }
        let sent = match address {
            IpAddr::V4(v4) => {
                // SAFETY: an all-zero `sockaddr_in` is valid.
                let mut to: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                to.sin_family = libc::AF_INET as libc::sa_family_t;
                to.sin_addr = libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.octets()),
                };
                // SAFETY: `packet` and `to` live for the call with the
                // lengths passed.
                unsafe {
                    libc::sendto(
                        fd,
                        packet.as_ptr().cast(),
                        packet.len(),
                        0,
                        (&to as *const libc::sockaddr_in).cast(),
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                }
            }
            IpAddr::V6(v6) => {
                // SAFETY: an all-zero `sockaddr_in6` is valid.
                let mut to: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
                to.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                to.sin6_addr = libc::in6_addr {
                    s6_addr: v6.octets(),
                };
                // SAFETY: as above.
                unsafe {
                    libc::sendto(
                        fd,
                        packet.as_ptr().cast(),
                        packet.len(),
                        0,
                        (&to as *const libc::sockaddr_in6).cast(),
                        std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    )
                }
            }
        };
        if sent < 0 {
            Err(os_error(false))
        } else {
            Ok(())
        }
    }

    /// Whether `data` is an echo reply carrying exactly `payload`. macOS and
    /// iOS hand over the IPv4 header with it; Linux does not. The payload is
    /// compared after the 8-byte ICMP header, so a reply to another probe
    /// (same sequence, other nonce) is refused.
    fn is_reply(data: &[u8], v4: bool, payload: &[u8]) -> bool {
        let icmp = if v4 && data.first().is_some_and(|first| first >> 4 == 4) {
            let header = usize::from(data[0] & 0x0f) * 4;
            match data.get(header..) {
                Some(icmp) => icmp,
                None => return false,
            }
        } else {
            data
        };
        let reply = if v4 { ECHO_REPLY } else { ECHO_REPLY_V6 };
        icmp.len() >= 8 + payload.len()
            && icmp[0] == reply
            && icmp[6..8] == SEQUENCE.to_be_bytes()
            && icmp[8..8 + payload.len()] == *payload
    }

    fn checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = data
            .chunks(2)
            .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn last_errno() -> Option<i32> {
        io::Error::last_os_error().raw_os_error()
    }

    /// The error of the last system call; `opening` for `socket(2)`, where
    /// a refusal means the system does not allow unprivileged ICMP.
    fn os_error(opening: bool) -> ProbeError {
        match last_errno() {
            Some(e) if e == libc::EACCES || e == libc::EPERM => ProbeError::NotPermitted,
            Some(e)
                if opening
                    && (e == libc::EPROTONOSUPPORT
                        || e == libc::EAFNOSUPPORT
                        || e == libc::ESOCKTNOSUPPORT) =>
            {
                ProbeError::Unsupported
            }
            _ => ProbeError::Unreachable,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn checksum_of_a_request_verifies() {
            let payload = next_payload();
            let mut packet = [0u8; 8 + PAYLOAD_LEN];
            packet[0] = ECHO_REQUEST;
            packet[6..8].copy_from_slice(&SEQUENCE.to_be_bytes());
            packet[8..].copy_from_slice(&payload);
            let sum = checksum(&packet);
            packet[2..4].copy_from_slice(&sum.to_be_bytes());
            assert_eq!(checksum(&packet), 0);
        }

        fn reply_with(kind: u8, payload: &[u8]) -> Vec<u8> {
            let mut reply = vec![kind, 0, 0, 0, 0, 0, 0, 1];
            reply.extend_from_slice(payload);
            reply
        }

        #[test]
        fn payloads_differ_between_calls_and_share_the_prefix() {
            let (a, b) = (next_payload(), next_payload());
            assert_ne!(a, b);
            assert_eq!(&a[..PREFIX.len()], PREFIX);
            assert_eq!(&b[..PREFIX.len()], PREFIX);
        }

        #[test]
        fn replies_are_told_with_or_without_the_ip_header() {
            let payload = next_payload();
            let reply = reply_with(ECHO_REPLY, &payload);
            assert!(is_reply(&reply, true, &payload));
            let mut with_header = vec![
                0x45, 0, 0, 30, 0, 0, 0, 0, 64, 1, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
            ];
            with_header.extend_from_slice(&reply);
            assert!(is_reply(&with_header, true, &payload));
            // Another sequence number, a request, a short datagram.
            let mut other_sequence = reply.clone();
            other_sequence[7] = 9;
            assert!(!is_reply(&other_sequence, true, &payload));
            assert!(!is_reply(
                &reply_with(ECHO_REQUEST, &payload),
                true,
                &payload
            ));
            assert!(!is_reply(&[ECHO_REPLY], true, &payload));
            assert!(!is_reply(&reply[..reply.len() - 1], true, &payload));
            assert!(is_reply(
                &reply_with(ECHO_REPLY_V6, &payload),
                false,
                &payload
            ));
        }

        #[test]
        fn another_probes_reply_or_another_source_is_refused() {
            let ours = next_payload();
            let theirs = next_payload();
            let target = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
            let stranger = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
            let right = reply_with(ECHO_REPLY, &ours);
            assert!(accepts(Some(target), target, &right, &ours, true));
            // The same sequence and type, but the nonce of another probe.
            let wrong_nonce = reply_with(ECHO_REPLY, &theirs);
            assert!(!accepts(Some(target), target, &wrong_nonce, &ours, true));
            // The right payload from an address that was not probed.
            assert!(!accepts(Some(stranger), target, &right, &ours, true));
            assert!(!accepts(None, target, &right, &ours, true));
            let target6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
            let right6 = reply_with(ECHO_REPLY_V6, &ours);
            assert!(accepts(Some(target6), target6, &right6, &ours, false));
            assert!(!accepts(Some(target), target6, &right6, &ours, false));
        }
    }
}

/// One ICMP Echo through the IP helper, blocking up to the timeout.
#[cfg(windows)]
mod echo {
    use std::net::IpAddr;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{GetLastError, HANDLE};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        Icmp6CreateFile, Icmp6SendEcho2, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET6, SOCKADDR_IN6};

    use super::{elapsed_ms, ProbeError};

    const PAYLOAD: &[u8; 16] = b"networkcore-ping";
    /// `IP_SUCCESS` and `IP_REQ_TIMED_OUT` of `ipexport.h`.
    const IP_SUCCESS: u32 = 0;
    const IP_REQ_TIMED_OUT: u32 = 11010;
    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_NOT_SUPPORTED: u32 = 50;
    /// Offset of `Status` in `ICMP_ECHO_REPLY` and in `ICMPV6_ECHO_REPLY`
    /// (after its packed 26-byte `IPV6_ADDRESS_EX`).
    const STATUS_OFFSET: usize = 4;
    const STATUS_OFFSET_V6: usize = 26;

    /// Closes the handle of an echo session.
    struct Session(HANDLE);

    impl Drop for Session {
        fn drop(&mut self) {
            // SAFETY: the handle came from `IcmpCreateFile` and is closed once.
            unsafe { IcmpCloseHandle(self.0) };
        }
    }

    fn invalid(handle: HANDLE) -> bool {
        handle as isize == -1 || handle as usize == 0
    }

    pub fn ping(address: IpAddr, timeout: Duration) -> Result<u32, ProbeError> {
        // 8-byte aligned, with room for the reply, the data and the error
        // information the API appends.
        let mut reply = [0u64; 64];
        let size = std::mem::size_of_val(&reply) as u32;
        let wait = timeout.as_millis().min(u128::from(u32::MAX)) as u32;
        let started = Instant::now();
        let (count, status_at) = match address {
            IpAddr::V4(v4) => {
                // SAFETY: no arguments.
                let handle = unsafe { IcmpCreateFile() };
                if invalid(handle) {
                    return Err(error(unsafe { GetLastError() }));
                }
                let session = Session(handle);
                // SAFETY: the buffers live for the call with the lengths passed.
                let count = unsafe {
                    IcmpSendEcho(
                        session.0,
                        u32::from_ne_bytes(v4.octets()),
                        PAYLOAD.as_ptr().cast(),
                        PAYLOAD.len() as u16,
                        std::ptr::null(),
                        reply.as_mut_ptr().cast(),
                        size,
                        wait,
                    )
                };
                (count, STATUS_OFFSET)
            }
            IpAddr::V6(v6) => {
                // SAFETY: no arguments.
                let handle = unsafe { Icmp6CreateFile() };
                if invalid(handle) {
                    return Err(error(unsafe { GetLastError() }));
                }
                let session = Session(handle);
                // SAFETY: an all-zero `SOCKADDR_IN6` is valid.
                let mut source: SOCKADDR_IN6 = unsafe { std::mem::zeroed() };
                source.sin6_family = AF_INET6;
                // SAFETY: as above.
                let mut destination: SOCKADDR_IN6 = unsafe { std::mem::zeroed() };
                destination.sin6_family = AF_INET6;
                destination.sin6_addr.u.Byte = v6.octets();
                // SAFETY: the buffers live for the call with the lengths
                // passed; without an event or a routine the call waits.
                let count = unsafe {
                    Icmp6SendEcho2(
                        session.0,
                        0 as HANDLE,
                        None,
                        std::ptr::null(),
                        &source,
                        &destination,
                        PAYLOAD.as_ptr().cast(),
                        PAYLOAD.len() as u16,
                        std::ptr::null(),
                        reply.as_mut_ptr().cast(),
                        size,
                        wait,
                    )
                };
                (count, STATUS_OFFSET_V6)
            }
        };
        if count == 0 {
            // SAFETY: no arguments.
            return Err(error(unsafe { GetLastError() }));
        }
        // SAFETY: `reply` is initialized and larger than the offset.
        let bytes = unsafe {
            std::slice::from_raw_parts(reply.as_ptr().cast::<u8>(), std::mem::size_of_val(&reply))
        };
        let status = u32::from_ne_bytes([
            bytes[status_at],
            bytes[status_at + 1],
            bytes[status_at + 2],
            bytes[status_at + 3],
        ]);
        match status {
            IP_SUCCESS => Ok(elapsed_ms(started)),
            IP_REQ_TIMED_OUT => Err(ProbeError::Timeout),
            _ => Err(ProbeError::Unreachable),
        }
    }

    fn error(code: u32) -> ProbeError {
        match code {
            IP_REQ_TIMED_OUT => ProbeError::Timeout,
            ERROR_ACCESS_DENIED => ProbeError::NotPermitted,
            ERROR_NOT_SUPPORTED => ProbeError::Unsupported,
            _ => ProbeError::Unreachable,
        }
    }
}

/// Platforms without an unprivileged echo.
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    windows
)))]
mod echo {
    use std::net::IpAddr;
    use std::time::Duration;

    use super::ProbeError;

    pub fn ping(_address: IpAddr, _timeout: Duration) -> Result<u32, ProbeError> {
        Err(ProbeError::Unsupported)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use serde_json::json;
    use tokio::net::UdpSocket;

    use super::*;
    use crate::direct::DirectOutbound;
    use engine_outbound::TcpDialer;

    fn direct() -> Arc<dyn TcpOutbound> {
        Arc::new(DirectOutbound::new(Arc::new(TcpDialer)))
    }

    fn answer(marker: u64) -> PathLatencyAnswer {
        PathLatencyAnswer {
            measured_at_ms: marker,
            gateway: None,
            dns: Vec::new(),
        }
    }

    /// A DNS server on loopback that answers every query with no records.
    async fn fake_dns_server() -> std::net::SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
                let mut response = buffer[..length].to_vec();
                // QR set, no answers.
                response[2] |= 0x80;
                let _ = socket.send_to(&response, from).await;
            }
        });
        address
    }

    /// An address nothing answers: a bound socket that never replies.
    async fn silent_server() -> (UdpSocket, std::net::SocketAddr) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        (socket, address)
    }

    #[test]
    fn timeouts_are_clamped_to_the_range() {
        let ms = |value| clamp_timeout(value).as_millis();
        assert_eq!(ms(None), 1000);
        assert_eq!(ms(Some(1500)), 1500);
        assert_eq!(ms(Some(100)), 100);
        assert_eq!(ms(Some(3000)), 3000);
        assert_eq!(ms(Some(0)), 100);
        assert_eq!(ms(Some(-7)), 100);
        assert_eq!(ms(Some(99)), 100);
        assert_eq!(ms(Some(3001)), 3000);
        assert_eq!(ms(Some(i64::MAX)), 3000);
    }

    #[test]
    fn answers_have_the_documented_shape() {
        let answer = PathLatencyAnswer {
            measured_at_ms: 1764380000000,
            gateway: Some(GatewayHop {
                address: "192.168.1.1".to_string(),
                reading: Reading::from(Ok::<u32, ProbeError>(2)),
            }),
            dns: vec![
                DnsHop {
                    server: "223.5.5.5".to_string(),
                    reading: Reading::from(Ok::<u32, ProbeError>(14)),
                },
                DnsHop {
                    server: "https://dns.example/dns-query".to_string(),
                    reading: Reading::from(Err::<u32, _>(ProbeError::Timeout)),
                },
            ],
        };
        assert_eq!(
            serde_json::to_value(&answer).unwrap(),
            json!({
                "measured_at_ms": 1764380000000u64,
                "gateway": {"address": "192.168.1.1", "ms": 2},
                "dns": [
                    {"server": "223.5.5.5", "ms": 14},
                    {"server": "https://dns.example/dns-query", "error": "timeout"},
                ],
            })
        );
        let none = serde_json::to_value(answer_without_gateway()).unwrap();
        assert_eq!(none["gateway"], json!(null));
        assert_eq!(none["dns"], json!([]));
    }

    fn answer_without_gateway() -> PathLatencyAnswer {
        answer(5)
    }

    #[test]
    fn error_names_are_the_documented_ones() {
        let names: Vec<_> = [
            ProbeError::Timeout,
            ProbeError::Unreachable,
            ProbeError::NotPermitted,
            ProbeError::Unsupported,
        ]
        .into_iter()
        .map(ProbeError::as_str)
        .collect();
        assert_eq!(
            names,
            ["timeout", "unreachable", "not_permitted", "unsupported"]
        );
    }

    #[tokio::test]
    async fn a_recent_answer_is_returned_without_a_new_probe() {
        let latency = PathLatency::new();
        let probes = AtomicUsize::new(0);
        let probe = |marker| {
            let probes = &probes;
            move || async move {
                probes.fetch_add(1, Ordering::SeqCst);
                answer(marker)
            }
        };
        let first = latency.measure(probe(1)).await;
        let second = latency.measure(probe(2)).await;
        assert_eq!(first, second);
        assert_eq!(second.measured_at_ms, 1);
        assert_eq!(probes.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn an_old_answer_is_measured_again() {
        let latency = PathLatency::with_interval(Duration::ZERO);
        let probes = AtomicUsize::new(0);
        for marker in 1..=2 {
            let probes = &probes;
            let got = latency
                .measure(|| async move {
                    probes.fetch_add(1, Ordering::SeqCst);
                    answer(marker)
                })
                .await;
            assert_eq!(got.measured_at_ms, marker);
        }
        assert_eq!(probes.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn concurrent_requests_share_one_probe() {
        let latency = PathLatency::new();
        let probes = AtomicUsize::new(0);
        let probes = &probes;
        let request = || {
            latency.measure(|| async move {
                probes.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(50)).await;
                answer(7)
            })
        };
        let (a, b, c) = tokio::join!(request(), request(), request());
        assert_eq!(probes.load(Ordering::SeqCst), 1);
        assert_eq!((a, b, c), (answer(7), answer(7), answer(7)));
    }

    #[tokio::test]
    async fn without_a_router_the_gateway_is_null() {
        let dispatcher = Dispatcher::single(direct());
        let answer = probe(&dispatcher, Duration::from_millis(100)).await;
        assert_eq!(answer.gateway, None);
        assert!(answer.dns.is_empty());
        assert!(answer.measured_at_ms > 0);
        assert_eq!(
            serde_json::to_value(&answer).unwrap()["gateway"],
            json!(null)
        );
    }

    #[tokio::test]
    async fn a_single_outbound_config_has_gateway_and_dns_rows() {
        let live = fake_dns_server().await;
        let config: crate::config::DnsConfig = serde_json::from_value(json!({
            "servers": [{"name": "a", "url": format!("udp://{live}"), "via": "direct"}],
        }))
        .unwrap();
        let dispatcher = Dispatcher::single(direct());
        assert!(dispatcher.routed_outbound().is_none());
        dispatcher.set_dns_policy(Arc::new(DnsPolicy::from_config(&config).unwrap()));
        dispatcher.set_router(Some("127.0.0.1".parse().unwrap()));
        let answer = probe(&dispatcher, Duration::from_millis(300)).await;
        let gateway = answer.gateway.unwrap();
        assert_eq!(gateway.address, "127.0.0.1");
        assert_eq!(answer.dns.len(), 1);
        assert_eq!(answer.dns[0].server, format!("udp://{live}"));
        assert!(answer.dns[0].reading.ms.is_some());
        // Forgetting the router clears the gateway.
        dispatcher.set_router(None);
        let again = probe(&dispatcher, Duration::from_millis(100)).await;
        assert_eq!(again.gateway, None);
    }

    #[test]
    fn engines_do_not_share_cached_answers() {
        let first = Dispatcher::single(direct());
        let second = Dispatcher::single(direct());
        first.set_router(Some("127.0.0.1".parse().unwrap()));
        let a = measure_blocking(&first, Some(100)).unwrap();
        let b = measure_blocking(&second, Some(100)).unwrap();
        assert!(a.gateway.is_some());
        assert_eq!(b.gateway, None);
    }

    #[test]
    fn the_blocking_entry_answers_outside_a_runtime() {
        let dispatcher = Dispatcher::single(direct());
        let answer = measure_blocking(&dispatcher, Some(100)).unwrap();
        assert_eq!(answer.gateway, None);
    }

    #[tokio::test]
    async fn an_unanswered_gateway_probe_fails_with_a_named_error() {
        // TEST-NET-1 answers nothing. CI may also forbid unprivileged ICMP
        // or have no route at all.
        let started = Instant::now();
        let result = probe_gateway("192.0.2.1".parse().unwrap(), Duration::from_millis(200)).await;
        assert!(
            matches!(
                result,
                Err(ProbeError::Timeout | ProbeError::NotPermitted | ProbeError::Unreachable)
            ),
            "{result:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn the_root_ns_query_is_a_valid_question() {
        let query = root_ns_query(0x1234);
        let question = dns::question(&query).unwrap();
        assert_eq!(question.name, "");
        assert_eq!(question.qtype, 2);
        assert_eq!(&query[..2], &[0x12, 0x34]);
        // One question and one OPT record.
        assert_eq!(&query[4..6], &[0, 1]);
        assert_eq!(&query[10..12], &[0, 1]);
    }

    #[tokio::test]
    async fn a_dns_server_that_answers_gets_a_time() {
        let address = fake_dns_server().await;
        let upstream = Upstream::Udp(TargetAddr::Ip(address));
        let direct = direct();
        let ms = ask(&upstream, direct.as_ref(), Duration::from_millis(1000))
            .await
            .unwrap();
        assert!((1..1000).contains(&ms), "{ms}");
    }

    #[tokio::test]
    async fn a_dns_server_that_stays_silent_times_out() {
        let (_socket, address) = silent_server().await;
        let upstream = Upstream::Udp(TargetAddr::Ip(address));
        let direct = direct();
        let result = ask(&upstream, direct.as_ref(), Duration::from_millis(150)).await;
        assert_eq!(result, Err(ProbeError::Timeout));
    }

    #[tokio::test]
    async fn a_refused_tcp_connection_is_unreachable() {
        // A port that was just free and has no listener.
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let upstream = Upstream::Tcp(TargetAddr::Ip(([127, 0, 0, 1], port).into()));
        let direct = direct();
        // Windows answers a refused connect only after retrying the SYN for
        // about two seconds, so the probe's longest timeout is used here.
        let result = ask(
            &upstream,
            direct.as_ref(),
            Duration::from_millis(MAX_TIMEOUT_MS as u64),
        )
        .await;
        assert_eq!(result, Err(ProbeError::Unreachable));
    }

    #[tokio::test]
    async fn system_without_addresses_is_unsupported() {
        let upstream = Upstream::System(Arc::from(Vec::new()));
        let direct = direct();
        let result = ask(&upstream, direct.as_ref(), Duration::from_millis(100)).await;
        assert_eq!(result, Err(ProbeError::Unsupported));
    }

    #[test]
    fn failures_map_to_the_documented_errors() {
        assert_eq!(
            failure_error(OutboundFailure::ConnectTimeout),
            ProbeError::Timeout
        );
        assert_eq!(
            failure_error(OutboundFailure::ReplyTimeout),
            ProbeError::Timeout
        );
        assert_eq!(
            failure_error(OutboundFailure::QueryInvalid),
            ProbeError::Unsupported
        );
        for failure in [
            OutboundFailure::ConnectRefused,
            OutboundFailure::ConnectUnreachable,
            OutboundFailure::ConnectFailed,
            OutboundFailure::ReplyClosed,
            OutboundFailure::ReplyRejected,
            OutboundFailure::ReplyFailed,
        ] {
            assert_eq!(failure_error(failure), ProbeError::Unreachable);
        }
    }

    #[tokio::test]
    async fn servers_are_probed_in_config_order_up_to_four() {
        let live = fake_dns_server().await;
        let (_socket, silent) = silent_server().await;
        let server = |name: &str, address: std::net::SocketAddr| json!({"name": name, "url": format!("udp://{address}"), "via": "direct"});
        let config: crate::config::DnsConfig = serde_json::from_value(json!({
            "servers": [
                server("a", live),
                server("b", silent),
                server("c", live),
                server("d", live),
                server("e", live),
            ],
        }))
        .unwrap();
        let policy = DnsPolicy::from_config(&config).unwrap();
        let direct = direct();
        let outbound_for = |_: usize| Some(direct.clone());
        let hops = probe_dns(&policy, &outbound_for, Duration::from_millis(300)).await;
        assert_eq!(hops.len(), MAX_DNS_SERVERS);
        assert_eq!(hops[0].server, format!("udp://{live}"));
        assert!(hops[0].reading.ms.is_some());
        assert_eq!(hops[1].server, format!("udp://{silent}"));
        assert_eq!(hops[1].reading.error, Some("timeout"));
        assert!(hops[2].reading.ms.is_some() && hops[3].reading.ms.is_some());
    }

    #[tokio::test]
    async fn a_server_routing_rejects_is_unreachable() {
        let config: crate::config::DnsConfig = serde_json::from_value(json!({
            "servers": [{"name": "a", "url": "udp://127.0.0.1:5353", "via": "direct"}],
        }))
        .unwrap();
        let policy = DnsPolicy::from_config(&config).unwrap();
        let outbound_for = |_: usize| -> Option<Arc<dyn TcpOutbound>> { None };
        let hops = probe_dns(&policy, &outbound_for, Duration::from_millis(100)).await;
        assert_eq!(hops.len(), 1);
        assert_eq!(hops[0].reading.error, Some("unreachable"));
    }

    #[test]
    fn labels_show_the_server_as_configured() {
        let label = |url: &str| server_label(&Upstream::parse(url, None).unwrap());
        assert_eq!(label("223.5.5.5"), "223.5.5.5");
        assert_eq!(label("223.5.5.5:5353"), "223.5.5.5:5353");
        assert_eq!(label("tcp://dns.example"), "dns.example");
        assert_eq!(label("udp://[2001:db8::1]"), "udp://[2001:db8::1]");
        assert_eq!(label("udp://1.1.1.1:5353"), "udp://1.1.1.1:5353");
        assert_eq!(label("system"), "system");
    }

    #[cfg(feature = "dns-tls")]
    #[test]
    fn labels_of_encrypted_servers_keep_the_url_without_a_query() {
        let label = |url: &str| server_label(&Upstream::parse(url, None).unwrap());
        assert_eq!(label("tls://dns.example"), "tls://dns.example");
        assert_eq!(
            label("https://dns.example/dns-query"),
            "https://dns.example/dns-query"
        );
        assert_eq!(
            label("https://dns.example"),
            "https://dns.example/dns-query"
        );
        assert_eq!(
            label("https://dns.example:8443/doh?token=secret#frag"),
            "https://dns.example:8443/doh"
        );
    }

    #[test]
    fn redaction_drops_credentials_and_queries() {
        assert_eq!(
            redact("https://user:pass@dns.example/dns-query?key=abc"),
            "https://dns.example/dns-query"
        );
        assert_eq!(redact("https://token@dns.example"), "https://dns.example");
        assert_eq!(redact("user:pw@1.1.1.1"), "1.1.1.1");
        assert_eq!(
            redact("https://dns.example/a/b?x=1#y"),
            "https://dns.example/a/b"
        );
        assert_eq!(redact("223.5.5.5"), "223.5.5.5");
        assert_eq!(redact("udp://[2001:db8::1]:53"), "udp://[2001:db8::1]:53");
    }
}
