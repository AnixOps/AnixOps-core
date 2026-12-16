//! Waypoint probe send budget and per-request diagnostic correlation.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

#[cfg(feature = "runtime")]
use tokio::sync::oneshot;

use super::PathRuntime;
#[cfg(feature = "runtime")]
use super::{Echo, Probe, Sequence, PROBE_WAIT};
use crate::waypoint::ECHO_BUDGET;
#[cfg(feature = "runtime")]
use crate::ResolvedProbe;

const SEND_WINDOW: Duration = Duration::from_secs(1);

#[derive(Default)]
pub(super) struct SendBudget(BTreeMap<u32, VecDeque<Instant>>);

impl SendBudget {
    pub(super) fn reap(&mut self, now: Instant) {
        self.0.retain(|_, sends| {
            while sends
                .front()
                .is_some_and(|&sent| now.saturating_duration_since(sent) >= SEND_WINDOW)
            {
                sends.pop_front();
            }
            !sends.is_empty()
        });
    }

    pub(super) fn take(&mut self, waypoints: &[u32], now: Instant) -> bool {
        for (index, id) in waypoints.iter().enumerate() {
            let cost = waypoints[..=index]
                .iter()
                .filter(|other| *other == id)
                .count();
            if !self.fits_at(*id, now, cost) {
                return false;
            }
        }
        for id in waypoints {
            self.0.entry(*id).or_default().push_back(now);
        }
        true
    }

    fn fits_at(&self, waypoint: u32, at: Instant, extra: usize) -> bool {
        let used = self.0.get(&waypoint).map_or(0, |sends| {
            sends
                .iter()
                .rev()
                .take_while(|&&sent| at.saturating_duration_since(sent) < SEND_WINDOW)
                .count()
        });
        used + extra <= ECHO_BUDGET as usize
    }

    #[cfg(feature = "runtime")]
    fn leaves_room_for_liveness(
        &self,
        waypoints: &[u32],
        sequences: &BTreeMap<Vec<u32>, Sequence>,
        now: Instant,
    ) -> bool {
        let window_end = now + SEND_WINDOW;
        waypoints.iter().enumerate().all(|(index, id)| {
            let cost = waypoints[..=index]
                .iter()
                .filter(|other| *other == id)
                .count();
            let mut due: Vec<_> = sequences
                .iter()
                .filter(|(_, sequence)| {
                    sequence.referenced && (sequence.probe.warming() || sequence.needed)
                })
                .filter_map(|(key, sequence)| {
                    let at = sequence.next_at.unwrap_or(now).max(now);
                    (at < window_end).then_some((key, at))
                })
                .flat_map(|(key, at)| {
                    key.iter()
                        .filter(move |waypoint| *waypoint == id)
                        .map(move |_| at)
                })
                // A full window of scheduled sends already rules out the sample.
                .take(ECHO_BUDGET as usize)
                .collect();
            due.sort_unstable();
            // At each due send, older charges may have expired. The sample
            // and all earlier scheduled sends still count within this window.
            due.into_iter()
                .enumerate()
                .all(|(index, at)| self.fits_at(*id, at, cost + index + 1))
        })
    }
}

impl PathRuntime {
    /// Closes the probe rounds whose 3 s are up.
    pub fn close_rounds(&mut self, now: Instant) {
        #[cfg(feature = "runtime")]
        self.samples.reap(now);
        for sequence in self.sequences.values_mut() {
            while let Some(&(token, deadline)) = sequence.open.first() {
                if deadline > now {
                    break;
                }
                sequence.open.remove(0);
                sequence.probe.finish(token);
            }
        }
    }
}

impl PathRuntime {
    /// 双向探测向途经点序列申请发送额度，与单向探测共用每途经点每秒 16 个的预算
    /// （协议 §17.2.9「封装与探测」）。
    pub(crate) fn take_probe_budget(&mut self, waypoints: &[u32], now: Instant) -> bool {
        self.budget.reap(now);
        self.budget.take(waypoints, now)
    }

    /// 途经点回显的三层限速（协议 §17.2.6 第 4 条），双向 Probe 与单向共用；
    /// 超限时计数，调用方不再转发该 Probe。
    pub(crate) fn allow_echo(&mut self, origin: u32, outer: u32, now: Instant) -> bool {
        let allowed = self.limits.echo(origin, outer, now);
        if !allowed {
            self.counters.limited += 1;
        }
        allowed
    }

    /// 转发了一个 Probe：涉及的节点计入转发保护。
    pub(crate) fn note_forwarded(&mut self, ids: &[u32], now: Instant) {
        for id in ids {
            self.caps.forwarded(*id, now);
        }
    }
}

/// A source's 96-request burst plus three seconds of replenishment.
#[cfg(feature = "runtime")]
const MAX_SAMPLES: usize = 384;

#[cfg(feature = "runtime")]
type SampleReply = (ResolvedProbe, oneshot::Sender<Option<ResolvedProbe>>);

#[cfg(feature = "runtime")]
struct Sample {
    origin: u32,
    destination: u32,
    target: u32,
    deadline: Instant,
    forget_at: Instant,
    pending: Option<SampleReply>,
}

#[cfg(feature = "runtime")]
#[derive(Default)]
pub(super) struct Samples(BTreeMap<u64, Sample>);

#[cfg(feature = "runtime")]
impl Samples {
    pub(super) fn contains(&self, token: u64) -> bool {
        self.0.contains_key(&token)
    }

    pub(super) fn cancel_all(&mut self) {
        for sample in self.0.values_mut() {
            sample.pending = None;
        }
    }

    fn reap(&mut self, now: Instant) {
        self.0.retain(|_, sample| {
            if now >= sample.deadline
                || sample
                    .pending
                    .as_ref()
                    .is_some_and(|(_, reply)| reply.is_closed())
            {
                sample.pending = None;
            }
            now < sample.forget_at
        });
    }
}

#[cfg(feature = "runtime")]
impl PathRuntime {
    pub(crate) fn start_sample(
        &mut self,
        probe: &Probe,
        (origin, target): (u32, u32),
        deadline: Instant,
        sent: ResolvedProbe,
        reply: oneshot::Sender<Option<ResolvedProbe>>,
        now: Instant,
    ) -> bool {
        self.samples.reap(now);
        if !self.encrypted
            || now >= deadline
            || reply.is_closed()
            || !probe.waypoints.contains(&target)
            || self.samples.0.len() >= MAX_SAMPLES
            || self.samples.contains(probe.token)
            || self
                .sequences
                .values()
                .any(|sequence| sequence.probe.is_open(probe.token))
        {
            return false;
        }
        self.budget.reap(now);
        if !self
            .budget
            .leaves_room_for_liveness(&probe.waypoints, &self.sequences, now)
            || !self.budget.take(&probe.waypoints, now)
        {
            return false;
        }
        let forget_at = now + PROBE_WAIT;
        self.samples.0.insert(
            probe.token,
            Sample {
                origin,
                destination: probe.destination,
                target,
                deadline: deadline.min(forget_at),
                forget_at,
                pending: Some((sent, reply)),
            },
        );
        true
    }

    pub(crate) fn cancel_sample(&mut self, token: u64) {
        if let Some(sample) = self.samples.0.get_mut(&token) {
            sample.pending = None;
        }
    }

    /// Consumes replies to diagnostic tokens before liveness sees them.
    pub(crate) fn sample_echo(&mut self, echo: &Echo, from: u32, local: u32, now: Instant) -> bool {
        let Some(sample) = self.samples.0.get_mut(&echo.token) else {
            return false;
        };
        if now >= sample.deadline {
            sample.pending = None;
            return true;
        }
        if sample.origin == local
            && echo.origin == local
            && echo.destination == sample.destination
            && echo.waypoint == from
            && from == sample.target
        {
            let Some((sent, reply)) = sample.pending.take() else {
                return true;
            };
            // Any status proves this waypoint answered. Keep the token
            // reserved through the reply window to absorb other echoes.
            let _ = reply.send(Some(sent));
        }
        true
    }
}

#[cfg(all(test, feature = "runtime"))]
mod tests {
    use std::net::IpAddr;

    use tokio::sync::oneshot::error::TryRecvError;

    use super::*;
    use crate::config::{CustomPath, PathTarget};
    use crate::waypoint::{EchoStatus, ProbeState, Verdict};
    use crate::{ProbeDestination, ProbePath};

    type SampleReceiver = oneshot::Receiver<Option<ResolvedProbe>>;

    fn sample(runtime: &mut PathRuntime, now: Instant) -> Option<(SampleReceiver, Echo)> {
        let probe = Probe {
            waypoints: vec![2, 3],
            destination: 4,
            token: 7,
        };
        let sent = ResolvedProbe {
            path: ProbePath {
                hops: Vec::new(),
                destination_hop: 3,
                destination_kind: ProbeDestination::Member,
            },
            peer: 4,
            forwarding: vec![2, 3, 4],
        };
        let (reply, receiver) = oneshot::channel();
        let started = runtime.start_sample(&probe, (1, 3), now + PROBE_WAIT, sent, reply, now);
        let echo = Echo {
            origin: 1,
            destination: 4,
            waypoint: 3,
            token: 7,
            status: EchoStatus::Pending,
        };
        started.then_some((receiver, echo))
    }

    fn warming(waypoints: &[u32], now: Instant) -> Sequence {
        Sequence {
            probe: ProbeState::new(waypoints.to_vec()),
            destination: 4,
            open: Vec::new(),
            next_at: None,
            needed: false,
            referenced: true,
            last_referenced: now,
        }
    }

    fn finish_warmup(sequence: &mut Sequence, waypoints: &[u32]) {
        let token = 5;
        let _ = sequence.probe.start(token);
        for &waypoint in waypoints {
            let echo = Echo {
                origin: 1,
                destination: sequence.destination,
                waypoint,
                token,
                status: EchoStatus::Forwarded,
            };
            assert!(sequence.probe.echo(&echo, waypoint));
        }
        assert_eq!(sequence.probe.finish(token), Verdict::Ready);
    }

    #[test]
    fn accepts_only_the_requested_waypoint_even_if_it_did_not_forward() {
        let now = Instant::now();
        let mut runtime = PathRuntime::new(Vec::new(), true, now);
        let (mut receiver, echo) = sample(&mut runtime, now).unwrap();
        let mut other = echo;
        other.destination = 5;
        assert!(runtime.sample_echo(&other, 3, 1, now));
        assert!(runtime.sample_echo(&echo, 2, 1, now));
        assert!(runtime.sample_echo(&echo, 3, 8, now));
        assert_eq!(receiver.try_recv(), Err(TryRecvError::Empty));
        assert!(runtime.sample_echo(&echo, 3, 1, now));
        let sent = receiver.try_recv().unwrap().unwrap();
        assert_eq!(sent.path.destination_hop, 3);
        assert_eq!(sent.peer, 4);
        assert_eq!(sent.forwarding, [2, 3, 4]);
        assert!(runtime.sample_echo(&echo, 3, 1, now));
        assert!(runtime.samples.0[&echo.token].pending.is_none());
    }

    #[test]
    fn path_replacement_and_deadline_drop_waiters() {
        let now = Instant::now();
        let mut runtime = PathRuntime::new(Vec::new(), true, now);
        let (mut receiver, echo) = sample(&mut runtime, now).unwrap();
        runtime.set_paths(Vec::new(), now);
        assert!(runtime.sample_echo(&echo, 3, 1, now));
        assert_eq!(receiver.try_recv(), Err(TryRecvError::Closed));

        let mut runtime = PathRuntime::new(Vec::new(), true, now);
        let (mut receiver, echo) = sample(&mut runtime, now).unwrap();
        assert!(runtime.sample_echo(&echo, 3, 1, now + PROBE_WAIT));
        assert_eq!(receiver.try_recv(), Err(TryRecvError::Closed));
        runtime.close_rounds(now + PROBE_WAIT);
        assert!(runtime.samples.0.is_empty());
    }

    #[test]
    fn diagnostics_leave_one_liveness_slot_for_a_shared_sequence() {
        let start = Instant::now();
        let paths = (20..36)
            .map(|id| CustomPath {
                target: PathTarget::Peer(IpAddr::from([192, 0, 2, id])),
                via: vec![IpAddr::from([192, 0, 2, 2])],
                bidirectional: false,
            })
            .collect();
        let mut runtime = PathRuntime::new(paths, true, start);
        for entry in &mut runtime.entries {
            entry.ids[0] = Some(2);
        }
        runtime.sequences.insert(vec![2], warming(&[2], start));
        for _ in 2..ECHO_BUDGET {
            assert!(runtime.budget.take(&[2], start));
        }
        let (_receiver, _) = sample(&mut runtime, start).unwrap();
        assert_eq!(runtime.probes(&mut || 8, start).len(), 1);
        let budget = &mut runtime.budget;
        assert!(!budget.take(&[3, 2], start));
        assert_eq!(budget.0[&3].len(), 1);
        let before = start + Duration::from_millis(999);
        budget.reap(before);
        assert!(!budget.take(&[2], before));
        let after = start + SEND_WINDOW;
        budget.reap(after);
        assert!(budget.take(&[2, 3], after));
    }

    #[test]
    fn diagnostics_can_use_a_waypoint_shared_by_warmed_idle_sequences() {
        let now = Instant::now();
        let mut runtime = PathRuntime::new(Vec::new(), true, now);
        for peer in 20..20 + ECHO_BUDGET {
            let waypoints = [2, peer];
            let mut sequence = warming(&waypoints, now);
            finish_warmup(&mut sequence, &waypoints);
            runtime.sequences.insert(waypoints.to_vec(), sequence);
        }
        assert!(runtime.probes(&mut || 8, now).is_empty());
        assert!(sample(&mut runtime, now).is_some());
    }

    #[test]
    fn diagnostics_reserve_due_warmup_and_periodic_sends_within_the_window() {
        let start = Instant::now();
        let now = start + Duration::from_millis(100);
        let window_end = now + SEND_WINDOW;
        for is_warming in [true, false] {
            for (next_at, admitted) in [
                (None, false),
                (Some(start), false),
                (Some(now + Duration::from_millis(500)), false),
                (Some(window_end), true),
                (Some(window_end + SEND_WINDOW), true),
            ] {
                let mut runtime = PathRuntime::new(Vec::new(), true, now);
                let mut sequence = warming(&[2], now);
                if !is_warming {
                    finish_warmup(&mut sequence, &[2]);
                    sequence.needed = true;
                }
                sequence.next_at = next_at;
                runtime.sequences.insert(vec![2], sequence);
                for _ in 1..ECHO_BUDGET {
                    assert!(runtime.budget.take(&[2], now));
                }
                assert_eq!(
                    sample(&mut runtime, now).is_some(),
                    admitted,
                    "warming={is_warming}, next_at={next_at:?}"
                );
            }
        }
    }

    #[test]
    fn diagnostics_can_use_capacity_that_expires_before_a_liveness_send() {
        let start = Instant::now();
        let mut runtime = PathRuntime::new(Vec::new(), true, start);
        let earlier = start + Duration::from_millis(750);
        let later = start + SEND_WINDOW;
        for (waypoints, next_at) in [(vec![2], earlier), (vec![2, 3], later)] {
            let mut sequence = warming(&waypoints, start);
            sequence.next_at = Some(next_at);
            runtime.sequences.insert(waypoints, sequence);
        }
        for _ in 2..ECHO_BUDGET {
            assert!(runtime.budget.take(&[2], start));
        }
        let now = start + Duration::from_millis(500);
        let (_receiver, _) = sample(&mut runtime, now).unwrap();
        assert_eq!(runtime.probes(&mut || 8, earlier).len(), 1);
        assert_eq!(runtime.probes(&mut || 9, later).len(), 1);
    }
}
