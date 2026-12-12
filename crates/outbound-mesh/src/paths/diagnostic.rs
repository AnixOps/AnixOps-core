//! Waypoint probe send budget and per-request diagnostic correlation.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

#[cfg(feature = "runtime")]
use tokio::sync::oneshot;

use super::PathRuntime;
#[cfg(feature = "runtime")]
use super::{Echo, Probe, PROBE_WAIT};
use crate::waypoint::ECHO_BUDGET;
#[cfg(feature = "runtime")]
use crate::ProbePath;

#[derive(Default)]
pub(super) struct SendBudget(BTreeMap<u32, VecDeque<Instant>>);

impl SendBudget {
    pub(super) fn reap(&mut self, now: Instant) {
        self.0.retain(|_, sends| {
            while sends
                .front()
                .is_some_and(|&sent| now.saturating_duration_since(sent) >= Duration::from_secs(1))
            {
                sends.pop_front();
            }
            !sends.is_empty()
        });
    }

    pub(super) fn take(
        &mut self,
        waypoints: &[u32],
        now: Instant,
        reserved: impl Fn(u32) -> usize,
    ) -> bool {
        for (index, id) in waypoints.iter().enumerate() {
            let used = self.0.get(id).map_or(0, VecDeque::len);
            let cost = waypoints[..=index]
                .iter()
                .filter(|other| *other == id)
                .count();
            if used + cost + reserved(*id) > ECHO_BUDGET as usize {
                return false;
            }
        }
        for id in waypoints {
            self.0.entry(*id).or_default().push_back(now);
        }
        true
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

/// A source's 96-request burst plus three seconds of replenishment.
#[cfg(feature = "runtime")]
const MAX_SAMPLES: usize = 384;

#[cfg(feature = "runtime")]
type SampleReply = (ProbePath, oneshot::Sender<Option<ProbePath>>);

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
        expected: ProbePath,
        reply: oneshot::Sender<Option<ProbePath>>,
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
        // Liveness probes are shared by sequence. Reserve one slot for
        // each referenced sequence, even if it has no probe due yet.
        let sequences = &self.sequences;
        if !self.budget.take(&probe.waypoints, now, |id| {
            sequences
                .iter()
                .filter(|(key, sequence)| sequence.referenced && key.contains(&id))
                .count()
        }) {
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
                pending: Some((expected, reply)),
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
            let Some((expected, reply)) = sample.pending.take() else {
                return true;
            };
            // Any status proves this waypoint answered. Keep the token
            // reserved through the reply window to absorb other echoes.
            let _ = reply.send(Some(expected));
        }
        true
    }
}

#[cfg(all(test, feature = "runtime"))]
mod tests {
    use std::net::IpAddr;

    use tokio::sync::oneshot::error::TryRecvError;

    use super::super::Sequence;
    use super::*;
    use crate::config::{CustomPath, PathTarget};
    use crate::waypoint::{EchoStatus, ProbeState};
    use crate::ProbeDestination;

    type SampleReceiver = oneshot::Receiver<Option<ProbePath>>;

    fn sample(runtime: &mut PathRuntime, now: Instant) -> (SampleReceiver, Echo) {
        let probe = Probe {
            waypoints: vec![2, 3],
            destination: 4,
            token: 7,
        };
        let path = ProbePath {
            hops: Vec::new(),
            destination_hop: 3,
            destination_kind: ProbeDestination::Member,
        };
        let (reply, receiver) = oneshot::channel();
        assert!(runtime.start_sample(&probe, (1, 3), now + PROBE_WAIT, path, reply, now));
        let echo = Echo {
            origin: 1,
            destination: 4,
            waypoint: 3,
            token: 7,
            status: EchoStatus::Pending,
        };
        (receiver, echo)
    }

    #[test]
    fn accepts_only_the_requested_waypoint_even_if_it_did_not_forward() {
        let now = Instant::now();
        let mut runtime = PathRuntime::new(Vec::new(), true, now);
        let (mut receiver, echo) = sample(&mut runtime, now);
        let mut other = echo;
        other.destination = 5;
        assert!(runtime.sample_echo(&other, 3, 1, now));
        assert!(runtime.sample_echo(&echo, 2, 1, now));
        assert!(runtime.sample_echo(&echo, 3, 8, now));
        assert_eq!(receiver.try_recv(), Err(TryRecvError::Empty));
        assert!(runtime.sample_echo(&echo, 3, 1, now));
        assert_eq!(receiver.try_recv().unwrap().unwrap().destination_hop, 3);
        assert!(runtime.sample_echo(&echo, 3, 1, now));
        assert!(runtime.samples.0[&echo.token].pending.is_none());
    }

    #[test]
    fn path_replacement_and_deadline_drop_waiters() {
        let now = Instant::now();
        let mut runtime = PathRuntime::new(Vec::new(), true, now);
        let (mut receiver, echo) = sample(&mut runtime, now);
        runtime.set_paths(Vec::new(), now);
        assert!(runtime.sample_echo(&echo, 3, 1, now));
        assert_eq!(receiver.try_recv(), Err(TryRecvError::Closed));

        let mut runtime = PathRuntime::new(Vec::new(), true, now);
        let (mut receiver, echo) = sample(&mut runtime, now);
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
            })
            .collect();
        let mut runtime = PathRuntime::new(paths, true, start);
        for entry in &mut runtime.entries {
            entry.ids[0] = Some(2);
        }
        runtime.sequences.insert(
            vec![2],
            Sequence {
                probe: ProbeState::new(vec![2]),
                destination: 4,
                open: Vec::new(),
                next_at: None,
                needed: false,
                referenced: true,
                last_referenced: start,
            },
        );
        for _ in 2..ECHO_BUDGET {
            assert!(runtime.budget.take(&[2], start, |_| 0));
        }
        let (_receiver, _) = sample(&mut runtime, start);
        assert_eq!(runtime.probes(&mut || 8, start).len(), 1);
        let budget = &mut runtime.budget;
        assert!(!budget.take(&[3, 2], start, |_| 1));
        assert_eq!(budget.0[&3].len(), 1);
        let before = start + Duration::from_millis(999);
        budget.reap(before);
        assert!(!budget.take(&[2], before, |_| 0));
        let after = start + Duration::from_secs(1);
        budget.reap(after);
        assert!(budget.take(&[2, 3], after, |_| 1));
    }
}
