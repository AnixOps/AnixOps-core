//! Message 1 timestamp state and persistence snapshots (specification §3.7).
//!
//! Wall time is the effective Unix time from §2.5. Monotonic time is an elapsed
//! duration from an arbitrary origin in the current process. Both are caller inputs.

use super::AdmissionConfig;
use crate::{MonoMs, WallTime};
use core::{cmp::Reverse, num::NonZeroU32, time::Duration};
use std::collections::BTreeMap;

const ABSOLUTE_WINDOW: Duration = Duration::from_secs(3600);
const LATE_TOLERANCE: Duration = Duration::from_secs(5);
const SAVE_INTERVAL: Duration = Duration::from_secs(60);
const SAVE_LEAD: Duration = Duration::from_secs(120);

/// Decode the exact 12-byte message 1 timestamp field (§3.4.2).
pub fn decode_timestamp(bytes: &[u8]) -> Option<WallTime> {
    let (seconds, nanoseconds) = bytes.split_first_chunk::<8>()?;
    timestamp_from_parts(
        u64::from_be_bytes(*seconds),
        u32::from_be_bytes(nanoseconds.try_into().ok()?),
    )
}

/// Convert the Noise parser's Unix timestamp fields without normalizing invalid nanoseconds.
pub fn timestamp_from_parts(seconds: u64, nanoseconds: u32) -> Option<WallTime> {
    (nanoseconds < 1_000_000_000).then(|| WallTime(Duration::new(seconds, nanoseconds)))
}

/// A graph-identified peer within this responder's network.
///
/// Certificate renewal and signing-key rotation retain this key and its replay history.
/// A different Noise static public key has its own history.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReplayPeer {
    pub node_id: NonZeroU32,
    pub static_public: [u8; 32],
}

/// The responder snapshot stored by the caller as one record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponderSnapshot {
    pub high_water: WallTime,
    pub now: WallTime,
}

/// Network-scoped replay state for one responder instance epoch.
///
/// A history is allocated only on authorized admission. Histories live for the
/// whole epoch, so temporarily unloaded or ineligible keys keep their replay
/// state if they become eligible again. Memory follows the distinct admitted
/// peer keys over the epoch, including accepted rotation predecessors.
pub struct ResponderReplay {
    histories: BTreeMap<ReplayPeer, [Option<Duration>; 5]>,
    reboot_floor: Duration,
    high_water: Option<Duration>,
    save_interval: Option<Duration>,
    last_snapshot_at: Option<MonoMs>,
}

impl ResponderReplay {
    /// Start without persistent state, with an inclusive floor of `boot_now - W`.
    /// At boot the eligible timestamp interval is `[boot_now - W, boot_now + W]`,
    /// subject to the normal checks. Previously accepted messages in that residual
    /// interval can be accepted once in this epoch.
    pub fn volatile(boot_now: WallTime) -> Self {
        Self {
            histories: BTreeMap::new(),
            reboot_floor: boot_now.0.saturating_sub(ABSOLUTE_WINDOW),
            high_water: None,
            save_interval: None,
            last_snapshot_at: None,
        }
    }

    /// Restore the global high-water mark and the inclusive floor `persisted.now - interval`.
    /// With a stable wall clock, the timestamp could first have been accepted
    /// `W + interval` before the saved `now` (61 minutes, or 65 on OpenWrt).
    /// Reboot may occur after that snapshot. The normal absolute window and
    /// per-epoch replay check still apply. Without a snapshot, use the boot floor.
    pub fn persistent(
        boot_now: WallTime,
        config: AdmissionConfig,
        persisted: Option<ResponderSnapshot>,
    ) -> Self {
        let mut replay = Self::volatile(boot_now);
        replay.save_interval = Some(config.replay_save_interval);
        if let Some(snapshot) = persisted {
            replay.high_water = Some(snapshot.high_water.0);
            replay.reboot_floor = snapshot.now.0.saturating_sub(config.replay_save_interval);
        }
        replay
    }

    /// Check the authenticated timestamp before certificate verification.
    /// The result can become stale while work proceeds and must be checked again at commit.
    pub fn precheck(&self, peer: &ReplayPeer, timestamp: WallTime, now: WallTime) -> bool {
        let (timestamp, now) = (timestamp.0, now.0);
        timestamp >= self.reboot_floor
            && timestamp.abs_diff(now) <= ABSOLUTE_WINDOW
            && self.histories.get(peer).is_none_or(|latest| {
                let cutoff = latest[0].and_then(|t| t.checked_sub(LATE_TOLERANCE));
                latest[4].max(cutoff).is_none_or(|lower| timestamp > lower)
                    && !latest.contains(&Some(timestamp))
            })
    }

    /// Recheck and record as one exclusive operation after the certificate verifies
    /// and stage D admits the handshake, before KEM encapsulation or response.
    /// A denied or stale attempt leaves the replay state unchanged.
    pub fn commit_after_admission(
        &mut self,
        peer: ReplayPeer,
        timestamp: WallTime,
        now: WallTime,
        admitted: bool,
    ) -> bool {
        if !admitted || !self.precheck(&peer, timestamp, now) {
            return false;
        }
        // Four recent timestamps and the greatest eviction, in descending order.
        // The new timestamp passed the exclusive floor, so the old fifth value
        // is the only candidate we can discard before sorting.
        let timestamp = timestamp.0;
        let latest = self.histories.entry(peer).or_default();
        latest[4] = Some(timestamp);
        latest.sort_unstable_by_key(|t| Reverse(*t));
        self.high_water = self.high_water.max(Some(timestamp));
        true
    }

    /// Reserve a periodic persistence slot and return the snapshot to store.
    /// The caller owns durable writes and must serialize snapshots in issue order.
    pub fn snapshot(&mut self, now: WallTime, monotonic: MonoMs) -> Option<ResponderSnapshot> {
        let interval = self.save_interval?;
        let high_water = WallTime(self.high_water?);
        reserve_snapshot(&mut self.last_snapshot_at, monotonic, interval)?;
        Some(ResponderSnapshot { high_water, now })
    }
}

/// Timestamp generator for one selected peer identity, including its Noise static key.
/// Keep using the same generator for retries and across eligible certificate renewals.
pub struct InitiatorTimestamps {
    next_floor: Option<Duration>,
    last_used: Option<Duration>,
    last_snapshot_at: Option<MonoMs>,
}

impl InitiatorTimestamps {
    /// Restore from a saved value. `None` from this constructor means the restored
    /// timestamp cannot be advanced within the wire format's seconds range.
    pub fn new(persisted: Option<WallTime>) -> Option<Self> {
        let next = match persisted {
            Some(saved) => saved.0.checked_add(Duration::from_secs(1))?,
            None => Duration::ZERO,
        };
        Some(Self {
            next_floor: Some(next),
            last_used: None,
            last_snapshot_at: None,
        })
    }

    /// Issue a fresh timestamp for each message 1, including a cookie-triggered retry.
    pub fn next(&mut self, now: WallTime) -> Option<WallTime> {
        let timestamp = now.0.max(self.next_floor?);
        self.next_floor = timestamp.checked_add(Duration::from_nanos(1));
        self.last_used = Some(timestamp);
        Some(WallTime(timestamp))
    }

    /// Reserve a periodic persistence slot, or take the final snapshot on normal shutdown.
    /// The caller owns durable writes and must serialize snapshots in issue order.
    pub fn snapshot(
        &mut self,
        now: WallTime,
        monotonic: MonoMs,
        shutting_down: bool,
    ) -> Option<WallTime> {
        let last_used = self.last_used?;
        let interval = if shutting_down {
            Duration::ZERO
        } else {
            SAVE_INTERVAL
        };
        reserve_snapshot(&mut self.last_snapshot_at, monotonic, interval)?;
        Some(WallTime(last_used.min(now.0).saturating_add(SAVE_LEAD)))
    }
}

fn reserve_snapshot(last: &mut Option<MonoMs>, now: MonoMs, interval: Duration) -> Option<()> {
    if last.is_some_and(|at| {
        now.0
            .checked_sub(at.0)
            .is_none_or(|ms| Duration::from_millis(ms) < interval)
    }) {
        return None;
    }
    *last = Some(now);
    Some(())
}
