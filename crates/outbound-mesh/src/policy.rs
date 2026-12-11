//! When a node tries members and how long it waits after a failure (spec §20.2.1).

use std::time::Duration;

use crate::config::{NetworkKind, Role};
use crate::direct::{BACKOFF_MAX, BACKOFF_MIN};

/// Whether this node tries every member (a full node of a legacy network,
/// like the reference behaviour) or only the members in use (spec §20.2,
/// "我方策略").
pub fn always_attempts(kind: NetworkKind, role: Role) -> bool {
    kind == NetworkKind::Legacy && role == Role::Full
}

/// The wait after the `failures`-th failed attempt in a row: 30 s doubling
/// up to 10 min, spread by up to 20 % either way with `jitter` (any `u32`).
pub fn backoff_delay(failures: u32, jitter: u32) -> Duration {
    let doubled = failures.saturating_sub(1).min(16);
    let base = (BACKOFF_MIN.as_millis() as u64)
        .saturating_mul(1u64 << doubled)
        .min(BACKOFF_MAX.as_millis() as u64);
    // 800_000..=1_200_000 per million: fine enough that the middle of the
    // spread is the plain value to well under a millisecond per second.
    let ppm = 800_000 + u64::from(jitter) * 400_000 / u64::from(u32::MAX);
    Duration::from_micros(base * ppm / 1000).min(BACKOFF_MAX)
}
