//! Message 1 timestamp state and persistence snapshots (specification §3.7).
//!
//! Wall time is the effective Unix time from §2.5. Monotonic time is an elapsed
//! duration from an arbitrary origin in the current process. Both are caller inputs.

use core::{num::NonZeroU32, time::Duration};
use std::collections::BTreeMap;

const ABSOLUTE_WINDOW: Duration = Duration::from_secs(3600);
const LATE_TOLERANCE: Duration = Duration::from_secs(5);
const SAVE_INTERVAL: Duration = Duration::from_secs(60);
const OPENWRT_SAVE_INTERVAL: Duration = Duration::from_secs(300);
const SAVE_LEAD: Duration = Duration::from_secs(120);

/// Decode the exact 12-byte message 1 timestamp field (§3.4.2).
pub fn decode_timestamp(bytes: &[u8]) -> Option<Duration> {
    let (seconds, nanoseconds) = bytes.split_first_chunk::<8>()?;
    timestamp_from_parts(
        u64::from_be_bytes(*seconds),
        u32::from_be_bytes(nanoseconds.try_into().ok()?),
    )
}

/// Convert the Noise parser's Unix timestamp fields without normalizing invalid nanoseconds.
pub fn timestamp_from_parts(seconds: u64, nanoseconds: u32) -> Option<Duration> {
    if nanoseconds >= 1_000_000_000 {
        return None;
    }
    Some(Duration::new(seconds, nanoseconds))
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
    pub high_water: Duration,
    pub now: Duration,
}

/// Persistence cadence for a responder with durable storage.
#[derive(Clone, Copy)]
pub enum ResponderPersistence {
    Standard,
    OpenWrt,
}

impl ResponderPersistence {
    fn interval(self) -> Duration {
        match self {
            Self::Standard => SAVE_INTERVAL,
            Self::OpenWrt => OPENWRT_SAVE_INTERVAL,
        }
    }
}

/// Network-scoped replay state for one responder instance epoch.
///
/// A history is allocated only on authorized admission. Histories live for the
/// whole epoch, so temporarily unloaded or ineligible keys keep their replay
/// state if they become eligible again. Memory follows the distinct admitted
/// peer keys over the epoch, including accepted rotation predecessors.
pub struct ResponderReplay {
    histories: BTreeMap<ReplayPeer, TimestampHistory>,
    reboot_floor: Duration,
    high_water: Option<Duration>,
    persistence: Option<ResponderPersistence>,
    last_snapshot_at: Option<Duration>,
}

impl ResponderReplay {
    /// Start without persistent state, with an inclusive floor of `boot_now - W`.
    /// At boot the eligible timestamp interval is `[boot_now - W, boot_now + W]`,
    /// subject to the normal checks. Previously accepted messages in that residual
    /// interval can be accepted once in this epoch.
    pub fn volatile(boot_now: Duration) -> Self {
        Self {
            histories: BTreeMap::new(),
            reboot_floor: boot_now.saturating_sub(ABSOLUTE_WINDOW),
            high_water: None,
            persistence: None,
            last_snapshot_at: None,
        }
    }

    /// Restore the global high-water mark and the inclusive floor `persisted.now - interval`.
    /// With a stable wall clock, the timestamp could first have been accepted
    /// `W + interval` before the saved `now` (61 minutes, or 65 on OpenWrt).
    /// Reboot may occur after that snapshot. The normal absolute window and
    /// per-epoch replay check still apply. Without a snapshot, use the boot floor.
    pub fn persistent(
        boot_now: Duration,
        persistence: ResponderPersistence,
        persisted: Option<ResponderSnapshot>,
    ) -> Self {
        let mut replay = Self::volatile(boot_now);
        replay.persistence = Some(persistence);
        if let Some(snapshot) = persisted {
            replay.high_water = Some(snapshot.high_water);
            replay.reboot_floor = snapshot.now.saturating_sub(persistence.interval());
        }
        replay
    }

    /// Check the authenticated timestamp before certificate verification.
    /// The result can become stale while work proceeds and must be checked again at commit.
    pub fn precheck(&self, peer: &ReplayPeer, timestamp: Duration, now: Duration) -> bool {
        timestamp >= self.reboot_floor
            && timestamp.abs_diff(now) <= ABSOLUTE_WINDOW
            && self
                .histories
                .get(peer)
                .is_none_or(|history| history.allows(timestamp))
    }

    /// Recheck and record as one exclusive operation after the certificate verifies
    /// and stage D admits the handshake, before KEM encapsulation or response.
    /// A denied or stale attempt leaves the replay state unchanged.
    pub fn commit_after_admission(
        &mut self,
        peer: ReplayPeer,
        timestamp: Duration,
        now: Duration,
        admitted: bool,
    ) -> bool {
        if !admitted || !self.precheck(&peer, timestamp, now) {
            return false;
        }
        self.histories.entry(peer).or_default().record(timestamp);
        self.high_water = self.high_water.max(Some(timestamp));
        true
    }

    /// Reserve a periodic persistence slot and return the snapshot to store.
    /// The caller owns durable writes and must serialize snapshots in issue order.
    pub fn snapshot(&mut self, now: Duration, monotonic: Duration) -> Option<ResponderSnapshot> {
        let interval = self.persistence?.interval();
        let high_water = self.high_water?;
        if !snapshot_due(self.last_snapshot_at, monotonic, interval) {
            return None;
        }
        self.last_snapshot_at = Some(monotonic);
        Some(ResponderSnapshot { high_water, now })
    }
}

#[derive(Default)]
struct TimestampHistory {
    // Descending order. Empty slots sort below every timestamp.
    recent: [Option<Duration>; 4],
    floor: Option<Duration>,
}

impl TimestampHistory {
    fn allows(&self, timestamp: Duration) -> bool {
        let late_cutoff = self.recent[0].and_then(|latest| latest.checked_sub(LATE_TOLERANCE));
        self.floor
            .max(late_cutoff)
            .is_none_or(|lower| timestamp > lower)
            && !self.recent.contains(&Some(timestamp))
    }

    fn record(&mut self, timestamp: Duration) {
        let mut candidate = Some(timestamp);
        for recent in &mut self.recent {
            if candidate > *recent {
                core::mem::swap(&mut candidate, recent);
            }
        }
        self.floor = self.floor.max(candidate);
    }
}

/// Timestamp generator for one selected peer identity, including its Noise static key.
/// Keep using the same generator for retries and across eligible certificate renewals.
pub struct InitiatorTimestamps {
    restart_floor: Duration,
    last_used: Option<Duration>,
    last_snapshot_at: Option<Duration>,
}

impl InitiatorTimestamps {
    /// Restore from a saved value. `None` from this constructor means the restored
    /// timestamp cannot be advanced within the wire format's seconds range.
    pub fn new(persisted: Option<Duration>) -> Option<Self> {
        let restart_floor = match persisted {
            Some(value) => value.checked_add(Duration::from_secs(1))?,
            None => Duration::ZERO,
        };
        Some(Self {
            restart_floor,
            last_used: None,
            last_snapshot_at: None,
        })
    }

    /// Issue a fresh timestamp for each message 1, including a cookie-triggered retry.
    pub fn next(&mut self, now: Duration) -> Option<Duration> {
        let lower = match self.last_used {
            Some(value) => value.checked_add(Duration::from_nanos(1))?,
            None => self.restart_floor,
        };
        let timestamp = now.max(lower);
        self.last_used = Some(timestamp);
        Some(timestamp)
    }

    /// Reserve a periodic persistence slot, or take the final snapshot on normal shutdown.
    /// The caller owns durable writes and must serialize snapshots in issue order.
    pub fn snapshot(
        &mut self,
        now: Duration,
        monotonic: Duration,
        shutting_down: bool,
    ) -> Option<Duration> {
        let last_used = self.last_used?;
        if !shutting_down && !snapshot_due(self.last_snapshot_at, monotonic, SAVE_INTERVAL) {
            return None;
        }
        self.last_snapshot_at = Some(monotonic);
        Some(last_used.min(now).saturating_add(SAVE_LEAD))
    }
}

fn snapshot_due(last_snapshot: Option<Duration>, now: Duration, interval: Duration) -> bool {
    last_snapshot.is_none_or(|last| now.saturating_sub(last) >= interval)
}
