use core::time::Duration;

use crate::session::elapsed;

pub const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
pub const REKEY_ATTEMPT_TIME: Duration = Duration::from_secs(90);
pub const COOKIE_ROTATE: Duration = Duration::from_secs(120);
pub const RETRY_COOLDOWN: Duration = Duration::from_secs(30);

/// Node-wide cookie rotation alarm. Once due, install fresh key material in
/// the cookie codec and retain its previous key before advancing the alarm.
pub struct CookieTimer {
    rotated: Duration,
}

impl CookieTimer {
    pub fn new(now: Duration) -> Self {
        Self { rotated: now }
    }

    pub fn due(&self, now: Duration) -> bool {
        elapsed(now, self.rotated, COOKIE_ROTATE)
    }

    pub fn rotated(&mut self, now: Duration) {
        self.rotated = now;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetryAction {
    Idle,
    Send,
    Failed,
}

struct Attempt {
    ends: Duration,
    next_send: Duration,
    messages: u8,
    cookie_used: bool,
}

/// Retry schedule per peer. For each send and successful cookie event,
/// generate a fresh initiation, sender index and timestamp.
#[derive(Default)]
pub struct Retry {
    attempt: Option<Attempt>,
    cooldown_until: Duration,
}

impl Retry {
    /// True requests the initial message 1. Jitter is in percentage points.
    pub fn start(&mut self, now: Duration, jitter_percent: i8) -> bool {
        if self.attempt.is_some() || now < self.cooldown_until {
            return false;
        }
        self.attempt = Some(Attempt {
            ends: now.saturating_add(REKEY_ATTEMPT_TIME),
            next_send: now.saturating_add(retry_interval(0, jitter_percent)),
            messages: 1,
            cookie_used: false,
        });
        true
    }

    /// Process the valid response before polling the boundary at 90 seconds.
    pub fn complete(&mut self, now: Duration) -> bool {
        if self
            .attempt
            .as_ref()
            .is_some_and(|attempt| now <= attempt.ends)
        {
            self.attempt = None;
            return true;
        }
        false
    }

    /// Abandon the active window when glare or a winning carrier cancels it.
    pub fn cancel(&mut self) {
        self.attempt = None;
    }

    /// Call after verifying the cookie matches the active message 1. The
    /// immediate resend leaves the normal retry schedule and budget intact.
    pub fn cookie(&mut self, now: Duration) -> bool {
        let Some(attempt) = self.attempt.as_mut() else {
            return false;
        };
        if now >= attempt.ends || attempt.cookie_used {
            return false;
        }
        attempt.cookie_used = true;
        true
    }

    pub fn deadline(&self) -> Option<Duration> {
        let attempt = self.attempt.as_ref()?;
        Some(if attempt.messages < 5 {
            attempt.ends.min(attempt.next_send)
        } else {
            attempt.ends
        })
    }

    /// Failed requests dropping the queue. The cooldown starts at the
    /// scheduled window boundary, including when the caller polls late.
    pub fn tick(&mut self, now: Duration, jitter_percent: i8) -> RetryAction {
        let Some(attempt) = self.attempt.as_mut() else {
            return RetryAction::Idle;
        };
        if now >= attempt.ends {
            self.cooldown_until = attempt.ends.saturating_add(RETRY_COOLDOWN);
            self.attempt = None;
            return RetryAction::Failed;
        }
        if attempt.messages == 5 || now < attempt.next_send {
            return RetryAction::Idle;
        }
        attempt.next_send = now.saturating_add(retry_interval(attempt.messages, jitter_percent));
        attempt.messages += 1;
        attempt.cookie_used = false;
        RetryAction::Send
    }
}

fn retry_interval(retry: u8, jitter_percent: i8) -> Duration {
    let base_ms = REKEY_TIMEOUT.as_millis() as u64 * (1 << retry.min(3));
    let scale = 100 + i64::from(jitter_percent.clamp(-20, 20));
    Duration::from_millis(base_ms * scale as u64 / 100)
}
