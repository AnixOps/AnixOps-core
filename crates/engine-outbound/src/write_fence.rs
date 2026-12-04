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
