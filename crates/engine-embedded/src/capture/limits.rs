//! How much capture keeps: the budget of the whole capture and the bytes
//! kept of each direction of one connection, both set by `set_capture`.
//!
//! One connection keeps at most half the budget, so while the connection
//! limit is above its default the budget in effect is at least four times
//! the limit (never above [`MAX_TOTAL_BYTES_LIMIT`]): a smaller
//! `max_total_bytes`, given or default, is raised to that and comes back
//! once the limit is lowered again. At the default limit the budget is what
//! `set_capture` named, as before.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::{lock, CaptureStore};

/// Capture budget when `set_capture` names none.
pub const DEFAULT_MAX_TOTAL_BYTES: usize = 2 * 1024 * 1024;
/// Largest budget `set_capture` accepts.
pub const MAX_TOTAL_BYTES_LIMIT: usize = 16 * 1024 * 1024;
/// Smallest budget `set_capture` accepts.
pub const MIN_TOTAL_BYTES: usize = 64 * 1024;
/// Bytes kept per connection and direction when `set_capture` names no
/// `max_connection_bytes`; also the smallest it accepts.
pub const MAX_DIRECTION_BYTES: usize = 64 * 1024;
/// Largest `max_connection_bytes` accepted. Lower on iOS, where the Network
/// Extension has little memory.
pub const MAX_CONNECTION_BYTES_LIMIT: usize = if cfg!(target_os = "ios") {
    1024 * 1024
} else {
    4 * 1024 * 1024
};
/// Datagrams (or TCP reads and writes that could not be merged) kept per
/// connection at the default connection limit; a larger limit keeps
/// proportionally more.
pub const MAX_CHUNKS: usize = 512;
/// Room above half the budget a connection has while the limit is raised,
/// for what is counted besides its bytes, so that both directions reach the
/// limit even when the budget is just four times it.
const RAISED_SHARE_SLACK: usize = 64 * 1024;

/// The two limits as set.
pub(super) struct Limits {
    /// The budget as asked for; see [`Limits::budget`].
    total: AtomicUsize,
    direction: AtomicUsize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            total: AtomicUsize::new(DEFAULT_MAX_TOTAL_BYTES),
            direction: AtomicUsize::new(MAX_DIRECTION_BYTES),
        }
    }
}

impl Limits {
    /// Bytes kept per connection and direction.
    pub(super) fn direction(&self) -> usize {
        self.direction.load(Ordering::Relaxed)
    }

    /// The budget in effect.
    pub(super) fn budget(&self) -> usize {
        let total = self.total.load(Ordering::Relaxed);
        let direction = self.direction();
        if direction > MAX_DIRECTION_BYTES {
            total.max((4 * direction).min(MAX_TOTAL_BYTES_LIMIT))
        } else {
            total
        }
    }

    /// The most one connection's raw bytes may count against `budget`.
    pub(super) fn share(&self, budget: usize) -> usize {
        if self.direction() > MAX_DIRECTION_BYTES {
            budget / 2 + RAISED_SHARE_SLACK
        } else {
            budget / 2
        }
    }

    /// Chunks kept per connection.
    pub(super) fn max_chunks(&self) -> usize {
        MAX_CHUNKS * (self.direction() / MAX_DIRECTION_BYTES)
    }

    /// Raises the budget to hold `used` bytes (a loaded session).
    pub(super) fn raise_total(&self, used: usize) {
        if used > self.budget() {
            self.total
                .store(used.min(MAX_TOTAL_BYTES_LIMIT), Ordering::Relaxed);
        }
    }
}

impl CaptureStore {
    /// Turns capture on or off for later connections and data. `max_total_bytes`
    /// is clamped to [`MIN_TOTAL_BYTES`]..=[`MAX_TOTAL_BYTES_LIMIT`]; a smaller
    /// budget drops the oldest connections at once.
    pub fn set(&self, enabled: bool, max_total_bytes: Option<usize>) {
        if let Some(total) = max_total_bytes {
            let total = total.clamp(MIN_TOTAL_BYTES, MAX_TOTAL_BYTES_LIMIT);
            self.limits.total.store(total, Ordering::Relaxed);
            lock(&self.inner).make_room(u64::MAX, self.limits.budget());
        }
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    /// Sets the bytes kept per connection and direction from now on, clamped
    /// to [`MAX_DIRECTION_BYTES`]..=[`MAX_CONNECTION_BYTES_LIMIT`]. Bytes
    /// already kept stay; a TCP direction that already left bytes out does
    /// not resume.
    pub fn set_max_connection_bytes(&self, bytes: usize) {
        let bytes = bytes.clamp(MAX_DIRECTION_BYTES, MAX_CONNECTION_BYTES_LIMIT);
        self.limits.direction.store(bytes, Ordering::Relaxed);
        lock(&self.inner).make_room(u64::MAX, self.limits.budget());
    }
}

#[cfg(test)]
#[path = "limits_tests.rs"]
mod tests;
