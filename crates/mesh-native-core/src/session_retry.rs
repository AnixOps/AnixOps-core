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

/// Identifies one message 1 within a peer's retry controller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetryMessageId(u64);

struct Attempt {
    ends: Duration,
    next_send: Duration,
    messages: u8,
}

/// Retry schedule per peer. For each send and successful cookie event,
/// generate a fresh initiation, sender index and timestamp.
#[derive(Default)]
pub struct Retry {
    attempt: Option<Attempt>,
    cooldown_until: Duration,
    last_message_id: u64,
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
        });
        self.advance_message_id();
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

    /// Record this ID with the fresh sender index whenever a send is requested.
    pub fn message_id(&self) -> Option<RetryMessageId> {
        self.attempt.as_ref()?;
        Some(RetryMessageId(self.last_message_id))
    }

    /// After matching the receiver index and verifying the cookie reply with
    /// that message's MAC1, supply its recorded ID. Success requests a fresh
    /// message 1 with a new ID and preserves the scheduled retry and budget.
    pub fn cookie(&mut self, now: Duration, message_id: RetryMessageId) -> bool {
        let active = self.attempt.as_ref().is_some_and(|a| now < a.ends);
        if !active || self.last_message_id != message_id.0 {
            return false;
        }
        self.advance_message_id();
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
        self.advance_message_id();
        RetryAction::Send
    }

    fn advance_message_id(&mut self) {
        self.last_message_id = self.last_message_id.wrapping_add(1);
    }
}

fn retry_interval(retry: u8, jitter_percent: i8) -> Duration {
    let base_ms = REKEY_TIMEOUT.as_millis() as u64 * (1 << retry.min(3));
    let scale = 100 + i64::from(jitter_percent.clamp(-20, 20));
    Duration::from_millis(base_ms * scale as u64 / 100)
}
