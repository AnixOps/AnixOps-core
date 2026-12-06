//! Internal transport integration for publication-sensitive queued writes.
//!
//! A synchronous poll can hand data to a queue instead of writing it directly.
//! Queues retain the current fence with that data and apply it again when their
//! writer polls the carrier. A scope must never extend over an await.

use std::cell::RefCell;
use std::sync::Arc;

type Run = dyn Fn(&mut dyn FnMut()) -> bool + Send + Sync;

thread_local! {
    static CURRENT: RefCell<Option<WriteFence>> = const { RefCell::new(None) };
}

#[derive(Clone)]
pub struct WriteFence(Arc<Run>);

impl WriteFence {
    /// `run` executes the operation once while publication is fenced, returning
    /// true, or returns false without executing it if the write is forbidden.
    pub fn new(run: impl Fn(&mut dyn FnMut()) -> bool + Send + Sync + 'static) -> Self {
        Self(Arc::new(run))
    }

    /// Makes this fence available during a synchronous poll or enqueue.
    /// Invoking the operation here does not itself acquire the fence.
    pub fn scope<T>(&self, operation: impl FnOnce() -> T) -> T {
        scoped(Some(self.clone()), operation)
    }

    pub(crate) fn current() -> Option<Self> {
        CURRENT.with(|current| current.borrow().clone())
    }

    pub(crate) fn without<T>(operation: impl FnOnce() -> T) -> T {
        scoped(None, operation)
    }

    /// Runs one synchronous operation with this ambient fence, when allowed.
    pub fn try_scope<T>(&self, operation: impl FnOnce() -> T) -> Option<T> {
        let mut operation = Some(operation);
        let mut result = None;
        let ran = (self.0)(&mut || {
            if let Some(operation) = operation.take() {
                result = Some(self.scope(operation));
            }
        });
        if ran {
            result
        } else {
            None
        }
    }
}

fn scoped<T>(fence: Option<WriteFence>, operation: impl FnOnce() -> T) -> T {
    struct Restore(Option<WriteFence>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let _ = CURRENT.with(|current| current.replace(self.0.take()));
        }
    }

    let _restore = Restore(CURRENT.with(|current| current.replace(fence)));
    operation()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    fn allowing(allowed: &Arc<AtomicBool>) -> WriteFence {
        let allowed = allowed.clone();
        WriteFence::new(move |run| {
            if !allowed.load(Ordering::Relaxed) {
                return false;
            }
            run();
            true
        })
    }

    fn is_current(fence: &WriteFence) -> bool {
        WriteFence::current().is_some_and(|current| Arc::ptr_eq(&current.0, &fence.0))
    }

    #[test]
    fn scopes_nest_and_restore_the_outer_fence() {
        let outer = allowing(&Arc::new(AtomicBool::new(true)));
        let inner = allowing(&Arc::new(AtomicBool::new(true)));
        assert!(WriteFence::current().is_none());
        outer.scope(|| {
            assert!(is_current(&outer));
            inner.scope(|| assert!(is_current(&inner)));
            assert!(is_current(&outer));
            WriteFence::without(|| assert!(WriteFence::current().is_none()));
            assert!(is_current(&outer));
        });
        assert!(WriteFence::current().is_none());
    }

    #[test]
    fn a_panic_inside_a_scope_restores_the_previous_fence() {
        let outer = allowing(&Arc::new(AtomicBool::new(true)));
        let inner = allowing(&Arc::new(AtomicBool::new(true)));
        outer.scope(|| {
            let panicked = catch_unwind(AssertUnwindSafe(|| {
                inner.scope(|| panic!("poll failed"));
            }));
            assert!(panicked.is_err());
            assert!(is_current(&outer));
        });
        assert!(WriteFence::current().is_none());
    }

    #[test]
    fn try_scope_runs_the_operation_under_the_fence_when_allowed() {
        let fence = allowing(&Arc::new(AtomicBool::new(true)));
        let ran = fence.try_scope(|| is_current(&fence));
        assert_eq!(ran, Some(true));
        assert!(WriteFence::current().is_none());
    }

    #[test]
    fn try_scope_does_not_run_a_refused_operation() {
        let fence = allowing(&Arc::new(AtomicBool::new(false)));
        let calls = AtomicUsize::new(0);
        assert_eq!(
            fence.try_scope(|| calls.fetch_add(1, Ordering::Relaxed)),
            None
        );
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn try_scope_reports_nothing_when_the_fence_never_invokes_the_operation() {
        // `run` claims success without executing anything: no result exists.
        let fence = WriteFence::new(|_| true);
        let calls = AtomicUsize::new(0);
        assert_eq!(
            fence.try_scope(|| calls.fetch_add(1, Ordering::Relaxed)),
            None
        );
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn try_scope_runs_the_operation_at_most_once() {
        let fence = WriteFence::new(|run| {
            run();
            run();
            true
        });
        let calls = AtomicUsize::new(0);
        assert_eq!(
            fence.try_scope(|| calls.fetch_add(1, Ordering::Relaxed)),
            Some(0)
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }
}
