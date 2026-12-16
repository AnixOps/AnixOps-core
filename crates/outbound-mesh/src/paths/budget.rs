//! The process-wide budget of path errors and ICMP feedback.

#[cfg(not(test))]
use std::sync::LazyLock;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use super::{Bucket, ERROR_RATE};

/// The per-second budget of path errors and ICMP feedback of the whole
/// process (spec §17.2.5 rule 6, §17.2.9): every node of the process
/// draws on the same bucket, however many network instances run.
#[derive(Clone)]
pub(crate) struct ErrorBudget(Arc<Mutex<Bucket>>);

#[cfg(not(test))]
static PROCESS_BUDGET: LazyLock<ErrorBudget> = LazyLock::new(|| ErrorBudget::new(Instant::now()));

impl ErrorBudget {
    fn new(now: Instant) -> Self {
        Self(Arc::new(Mutex::new(Bucket::full(ERROR_RATE, now))))
    }

    /// The process-wide budget. Test builds hand out a fresh one each time,
    /// so that concurrent test cases and their simulated clocks do not
    /// draw on each other.
    pub(crate) fn process(now: Instant) -> Self {
        #[cfg(not(test))]
        {
            let _ = now;
            PROCESS_BUDGET.clone()
        }
        #[cfg(test)]
        Self::new(now)
    }

    pub(crate) fn take(&self, now: Instant) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take(now)
    }
}
