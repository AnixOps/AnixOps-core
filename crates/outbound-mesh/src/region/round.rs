//! One measurement round over UDP (appendix D.4), feature `runtime`.
//!
//! Each border node gets its own socket, connected to its probe address,
//! so only datagrams from that address and port are read (D.3: the source
//! must be the probe's target). Each border node gets a fresh ephemeral
//! key, wiped when the round ends.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ring::rand::{SecureRandom, SystemRandom};
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::directory::{probe_target_ok, Border, Directory};
use super::measure::{border_median, region_result, BorderResult, RegionResult, PROBES_PER_BORDER};
use super::probe::{Prober, ANSWER_LEN, NONCE_LEN};

/// Gap between two probes to one border node (D.4 item 1).
pub const PROBE_GAP: Duration = Duration::from_millis(100);
/// Longest wait for one answer (D.4 item 2).
pub const ANSWER_TIMEOUT: Duration = Duration::from_millis(1000);
/// Border nodes probed at once (D.4 item 1).
pub const PARALLEL_BORDERS: usize = 16;
/// Longest random wait before a round (D.4 item 1).
pub const START_JITTER: Duration = Duration::from_secs(30);

/// Most border nodes one round probes. A border takes about 2 s
/// (10 probes 100 ms apart, then up to 1 s for the last answer) and 16
/// run at once, so a 60 s round fits about 480; 384 leaves a margin. A
/// directory may hold up to 1024 (64 regions of 16); the rest are skipped,
/// see [`RoundResult::skipped`].
pub const MAX_PROBE_TARGETS: usize = 384;

/// The two waits of a probe (D.4 item 1, 2); [`Timing::SPEC`] outside tests.
#[derive(Debug, Clone, Copy)]
struct Timing {
    gap: Duration,
    answer_timeout: Duration,
}

impl Timing {
    const SPEC: Timing = Timing {
        gap: PROBE_GAP,
        answer_timeout: ANSWER_TIMEOUT,
    };
}

/// The outcome of one round: each reachable region's result, and the
/// regions none of whose border nodes answered enough.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RoundResult {
    pub regions: BTreeMap<String, RegionResult>,
    pub unreachable: Vec<String>,
    /// Border nodes not probed: over [`MAX_PROBE_TARGETS`] or not a valid
    /// probe target.
    pub skipped: usize,
    /// The deadline of [`measure_within`] passed; the result holds only
    /// the border nodes finished by then, and a region without one is in
    /// `unreachable`.
    pub timed_out: bool,
}

impl RoundResult {
    /// The region RTTs as the enrolment's `latencies` and the history's
    /// round (D.4, D.5).
    pub fn latencies(&self) -> BTreeMap<String, f64> {
        self.regions
            .iter()
            .map(|(code, result)| (code.clone(), result.rtt_ms))
            .collect()
    }
}

/// A uniformly random duration in `[0, max]`.
pub fn jitter(max: Duration) -> Duration {
    let mut bytes = [0u8; 8];
    if SystemRandom::new().fill(&mut bytes).is_err() {
        return Duration::ZERO;
    }
    let millis = max.as_millis().min(u128::from(u64::MAX)) as u64;
    Duration::from_millis(u64::from_be_bytes(bytes) % millis.saturating_add(1))
}

/// The border nodes a round probes, and how many were left out. Invalid
/// targets (those failing `accept`; production passes [`probe_target_ok`])
/// are dropped; beyond `limit` the rest
/// are cut deterministically, taking the first border of every region in
/// directory order, then the second of each, and so on, so every region
/// keeps a share.
fn probe_targets(
    directory: &Directory,
    limit: usize,
    accept: fn(&SocketAddr) -> bool,
) -> (Vec<(&str, &Border)>, usize) {
    let total = directory.borders().count();
    let width = directory
        .regions
        .iter()
        .map(|region| region.borders.len())
        .max()
        .unwrap_or(0);
    let mut targets = Vec::new();
    for index in 0..width {
        for region in &directory.regions {
            if let Some(border) = region.borders.get(index) {
                if targets.len() < limit && accept(&border.probe) {
                    targets.push((region.code.as_str(), border));
                }
            }
        }
    }
    let skipped = total - targets.len();
    (targets, skipped)
}

/// Measures every region of `directory` once, without the start jitter
/// (the caller waits [`jitter`]`(START_JITTER)` first; `enroll` is run by
/// hand and does not). A region without border nodes is unreachable. At
/// most [`MAX_PROBE_TARGETS`] border nodes are probed.
pub async fn measure(directory: &Directory) -> RoundResult {
    run(
        directory,
        MAX_PROBE_TARGETS,
        None,
        Timing::SPEC,
        probe_target_ok,
    )
    .await
}

/// [`measure`] with a caller-chosen target filter, for tests whose
/// responders listen on loopback (which [`probe_target_ok`] rejects).
#[cfg(feature = "test-support")]
pub async fn measure_accepting(
    directory: &Directory,
    accept: fn(&SocketAddr) -> bool,
) -> RoundResult {
    run(directory, MAX_PROBE_TARGETS, None, Timing::SPEC, accept).await
}

/// Like [`measure`], but stops after `limit`: the border nodes finished by
/// then give the result (`timed_out` is set) instead of nothing.
pub async fn measure_within(directory: &Directory, limit: Duration) -> RoundResult {
    let deadline = Instant::now() + limit;
    run(
        directory,
        MAX_PROBE_TARGETS,
        Some(deadline),
        Timing::SPEC,
        probe_target_ok,
    )
    .await
}

async fn run(
    directory: &Directory,
    max_targets: usize,
    deadline: Option<Instant>,
    timing: Timing,
    accept: fn(&SocketAddr) -> bool,
) -> RoundResult {
    let permits = Arc::new(Semaphore::new(PARALLEL_BORDERS));
    let (targets, skipped) = probe_targets(directory, max_targets, accept);
    // Dropping the set aborts the probes still running.
    let mut tasks = JoinSet::new();
    for (code, border) in targets {
        let permits = Arc::clone(&permits);
        let code = code.to_owned();
        let border = border.clone();
        tasks.spawn(async move {
            let _permit = permits.acquire_owned().await.ok();
            let samples = probe_border(&border, timing).await;
            (
                code,
                BorderResult {
                    name: border.name.clone(),
                    median_ms: border_median(&samples),
                },
            )
        });
    }
    let mut by_region: BTreeMap<String, Vec<BorderResult>> = directory
        .regions
        .iter()
        .map(|region| (region.code.clone(), Vec::new()))
        .collect();
    let mut timed_out = false;
    loop {
        let next = match deadline {
            Some(deadline) => match tokio::time::timeout_at(deadline, tasks.join_next()).await {
                Ok(next) => next,
                Err(_) => {
                    timed_out = true;
                    break;
                }
            },
            None => tasks.join_next().await,
        };
        match next {
            Some(Ok((code, result))) => by_region.entry(code).or_default().push(result),
            Some(Err(_)) => {}
            None => break,
        }
    }
    drop(tasks);
    let mut out = RoundResult {
        skipped,
        timed_out,
        ..RoundResult::default()
    };
    for (code, borders) in by_region {
        match region_result(&borders) {
            Some(result) => {
                out.regions.insert(code, result);
            }
            None => out.unreachable.push(code),
        }
    }
    out
}

fn unspecified(target: &SocketAddr) -> SocketAddr {
    match target.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
}

/// The RTTs in milliseconds of the probes to one border node that got an
/// authentic answer in time; empty when the socket could not be opened.
async fn probe_border(border: &Border, timing: Timing) -> Vec<f64> {
    let rng = SystemRandom::new();
    let mut secret = Zeroizing::new([0u8; 32]);
    if rng.fill(&mut secret[..]).is_err() {
        return Vec::new();
    }
    let Some(prober) = Prober::new(*secret, &border.key) else {
        return Vec::new();
    };
    let Ok(socket) = UdpSocket::bind(unspecified(&border.probe)).await else {
        return Vec::new();
    };
    if socket.connect(border.probe).await.is_err() {
        return Vec::new();
    }
    let mut sent: HashMap<([u8; NONCE_LEN], u32), Instant> = HashMap::new();
    let mut rtts = Vec::new();
    let mut buf = [0u8; ANSWER_LEN + 1];
    let mut next_send = Instant::now();
    let mut seq: u32 = 0;
    loop {
        let deadline = if (seq as usize) < PROBES_PER_BORDER {
            next_send
        } else {
            match sent.values().max() {
                Some(last) => *last + timing.answer_timeout,
                None => break,
            }
        };
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                if (seq as usize) < PROBES_PER_BORDER {
                    let mut nonce = [0u8; NONCE_LEN];
                    if rng.fill(&mut nonce).is_err() {
                        break;
                    }
                    let request = prober.request(nonce, seq);
                    // A failed send counts as a lost probe.
                    let at = Instant::now();
                    if socket.send(&request).await.is_ok() {
                        sent.insert((nonce, seq), at);
                    }
                    seq += 1;
                    next_send = at + timing.gap;
                } else {
                    break;
                }
            }
            received = socket.recv(&mut buf) => {
                let Ok(len) = received else { continue };
                let now = Instant::now();
                if let Some(key) = prober.check(&buf[..len]) {
                    if let Some(at) = sent.remove(&key) {
                        let rtt = now.saturating_duration_since(at);
                        if rtt <= timing.answer_timeout {
                            rtts.push(rtt.as_secs_f64() * 1000.0);
                        }
                    }
                }
            }
        }
        // Forget probes past their timeout so the final wait ends with
        // the last one that can still be answered.
        let now = Instant::now();
        sent.retain(|_, at| now.saturating_duration_since(*at) <= timing.answer_timeout);
        if seq as usize >= PROBES_PER_BORDER && sent.is_empty() {
            break;
        }
    }
    rtts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::IpNet;
    use crate::region::directory::Region;
    use crate::region::probe::Responder;
    use x25519_dalek::{PublicKey, StaticSecret};

    async fn responder(private: [u8; 32], answer: bool, delay: Duration) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut responder = Responder::new(private, std::time::Instant::now());
            let mut buf = [0u8; 256];
            loop {
                let Ok((len, from)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                if let Ok(reply) =
                    responder.handle(&buf[..len], from.ip(), std::time::Instant::now())
                {
                    if answer {
                        tokio::time::sleep(delay).await;
                        let _ = socket.send_to(&reply, from).await;
                    }
                }
            }
        });
        address
    }

    // The test responders listen on loopback, which production rejects.
    fn loopback_ok(address: &SocketAddr) -> bool {
        address.ip().is_loopback() && address.port() != 0
    }

    fn public(private: [u8; 32]) -> [u8; 32] {
        PublicKey::from(&StaticSecret::from(private)).to_bytes()
    }

    #[tokio::test]
    async fn a_round_measures_answering_regions_and_lists_silent_ones() {
        let key = [3u8; 32];
        let near = responder(key, true, Duration::ZERO).await;
        let silent = responder(key, false, Duration::ZERO).await;
        // A responder holding another key: its answers do not verify.
        let impostor = responder([4u8; 32], true, Duration::ZERO).await;
        let directory = Directory {
            preferred: None,
            regions: vec![
                Region {
                    code: "eu".into(),
                    subnet: IpNet::parse("10.130.0.0/16").unwrap(),
                    borders: vec![Border {
                        name: "near".into(),
                        probe: near,
                        key: public(key),
                    }],
                },
                Region {
                    code: "ap".into(),
                    subnet: IpNet::parse("10.131.0.0/16").unwrap(),
                    borders: vec![
                        Border {
                            name: "silent".into(),
                            probe: silent,
                            key: public(key),
                        },
                        Border {
                            name: "impostor".into(),
                            probe: impostor,
                            key: public(key),
                        },
                    ],
                },
                Region {
                    code: "na".into(),
                    subnet: IpNet::parse("10.132.0.0/16").unwrap(),
                    borders: vec![],
                },
            ],
            rejected: 0,
        };
        let result = run(
            &directory,
            MAX_PROBE_TARGETS,
            None,
            Timing::SPEC,
            loopback_ok,
        )
        .await;
        assert_eq!(result.regions.len(), 1);
        let eu = &result.regions["eu"];
        assert_eq!(eu.border, "near");
        assert!(eu.rtt_ms < 1000.0);
        assert_eq!(result.unreachable, vec!["ap".to_owned(), "na".to_owned()]);
        assert_eq!(result.latencies().len(), 1);

        // Production still rejects loopback targets: near, silent and
        // impostor are all skipped.
        let production = measure(&directory).await;
        assert_eq!(production.skipped, 3);
        assert!(production.regions.is_empty(), "{production:?}");
    }

    fn border_at(name: &str, probe: &str) -> Border {
        Border {
            name: name.into(),
            probe: probe.parse().unwrap(),
            key: [9u8; 32],
        }
    }

    fn region(code: &str, net: &str, borders: Vec<Border>) -> Region {
        Region {
            code: code.into(),
            subnet: IpNet::parse(net).unwrap(),
            borders,
        }
    }

    #[test]
    fn the_target_cap_applies_and_keeps_every_region_a_share() {
        let borders = |n: usize| -> Vec<Border> {
            (0..n)
                .map(|i| border_at(&format!("b{i}"), &format!("198.51.100.{}:11013", i + 1)))
                .collect()
        };
        let directory = Directory {
            preferred: None,
            regions: vec![
                region("eu", "10.130.0.0/16", borders(6)),
                region("ap", "10.131.0.0/16", borders(6)),
                region("na", "10.132.0.0/16", borders(6)),
            ],
            rejected: 0,
        };
        let (targets, skipped) = probe_targets(&directory, 4, probe_target_ok);
        assert_eq!(skipped, 14);
        let picked: Vec<(&str, &str)> = targets
            .iter()
            .map(|(code, border)| (*code, border.name.as_str()))
            .collect();
        // First border of every region, then the second of the first.
        assert_eq!(
            picked,
            vec![("eu", "b0"), ("ap", "b0"), ("na", "b0"), ("eu", "b1")]
        );
        // Deterministic.
        let (again, _) = probe_targets(&directory, 4, probe_target_ok);
        assert_eq!(again.len(), 4);
        let (all, none) = probe_targets(&directory, MAX_PROBE_TARGETS, probe_target_ok);
        assert_eq!((all.len(), none), (18, 0));
        // A full directory (64 x 16) is cut to the constant.
        let big = Directory {
            preferred: None,
            regions: (0..64)
                .map(|r| region(&format!("r{r}"), &format!("10.{r}.0.0/16"), borders(16)))
                .collect(),
            rejected: 0,
        };
        let (targets, skipped) = probe_targets(&big, MAX_PROBE_TARGETS, probe_target_ok);
        assert_eq!(targets.len(), MAX_PROBE_TARGETS);
        assert_eq!(skipped, 1024 - MAX_PROBE_TARGETS);
    }

    #[test]
    fn broadcast_multicast_and_unspecified_targets_are_filtered() {
        let directory = Directory {
            preferred: None,
            regions: vec![region(
                "eu",
                "10.130.0.0/16",
                vec![
                    border_at("bcast", "255.255.255.255:11013"),
                    border_at("mcast", "224.0.0.1:11013"),
                    border_at("mcast6", "[ff02::1]:11013"),
                    border_at("any", "0.0.0.0:11013"),
                    border_at("any6", "[::]:11013"),
                    border_at("ok", "198.51.100.7:11013"),
                ],
            )],
            rejected: 0,
        };
        let (targets, skipped) = probe_targets(&directory, MAX_PROBE_TARGETS, probe_target_ok);
        assert_eq!(skipped, 5);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].1.name, "ok");
    }

    #[tokio::test]
    async fn a_deadline_returns_the_results_already_finished() {
        // Probes 5 ms apart: the fast border is done in about 50 ms. The
        // silent border waits 5 s for its last answer, so it is never done
        // before the 1 s deadline: 20 times the fast border's time, and a
        // fifth of the silent one's.
        let timing = Timing {
            gap: Duration::from_millis(5),
            answer_timeout: Duration::from_secs(5),
        };
        let key = [3u8; 32];
        let near = responder(key, true, Duration::ZERO).await;
        let silent = responder(key, false, Duration::ZERO).await;
        let directory = Directory {
            preferred: None,
            regions: vec![
                region(
                    "eu",
                    "10.130.0.0/16",
                    vec![Border {
                        name: "near".into(),
                        probe: near,
                        key: public(key),
                    }],
                ),
                region(
                    "ap",
                    "10.131.0.0/16",
                    vec![Border {
                        name: "silent".into(),
                        probe: silent,
                        key: public(key),
                    }],
                ),
            ],
            rejected: 0,
        };
        let deadline = Some(Instant::now() + Duration::from_secs(1));
        let result = run(&directory, MAX_PROBE_TARGETS, deadline, timing, loopback_ok).await;
        assert!(result.timed_out);
        assert!(result.regions.contains_key("eu"), "{result:?}");
        assert!(!result.regions.contains_key("ap"), "{result:?}");
        assert_eq!(result.unreachable, vec!["ap".to_owned()]);

        // Without a deadline the same round ends by itself, not timed out.
        let quick = Timing {
            gap: Duration::from_millis(5),
            answer_timeout: Duration::from_millis(200),
        };
        let full = run(&directory, MAX_PROBE_TARGETS, None, quick, loopback_ok).await;
        assert!(!full.timed_out);
        assert!(full.regions.contains_key("eu"));
    }

    #[test]
    fn jitter_stays_within_its_bound() {
        for _ in 0..100 {
            assert!(jitter(Duration::from_millis(50)) <= Duration::from_millis(50));
        }
        assert_eq!(jitter(Duration::ZERO), Duration::ZERO);
    }
}
