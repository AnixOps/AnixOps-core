use super::{Driver, Work};
use mesh_native_core::{admission::Source, MonoMs};
use std::io;
use std::num::NonZeroUsize;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TryRecvError};
use std::sync::Arc;
use std::thread::{Builder, JoinHandle};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Dispatch {
    Started,
    Empty,
    Busy,
    Stopped,
    WrongDriver,
    Disconnected(Source),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkerFailure {
    Panicked,
    Disconnected,
}

/// One completed job. A failed worker produces no protocol reply.
pub struct Completion<R> {
    pub source: Source,
    pub result: Result<R, WorkerFailure>,
}

type Event<R> = (usize, Result<R, WorkerFailure>);

struct Worker<Message> {
    jobs: Option<SyncSender<Work<Message>>>,
    thread: JoinHandle<()>,
    active: Option<Source>,
}

/// Explicitly started worker threads for a driver's fair queue.
///
/// Each worker holds one credit from dispatch through collection of its result.
/// The executor keeps no separate backlog. Use [`crate::respond_with`] in a
/// handler to run the handshake with short-lived loans of core state. A handler
/// can read caller routing metadata from [`Work::message`] and return it with the reply.
/// Drop closes the job channels and joins the workers. Callbacks must return
/// for shutdown to finish. Drop the pool outside locks that callbacks may need.
pub struct WorkerPool<Message, R> {
    owner: Arc<()>,
    workers: Vec<Worker<Message>>,
    completed: Receiver<Event<R>>,
}

impl<Message: Send + 'static, R: Send + 'static> WorkerPool<Message, R> {
    /// Create one independent handler per worker on the calling thread.
    /// A count above the driver's work budget returns `InvalidInput`.
    /// Each driver can own one active pool at a time.
    pub fn new<Handler>(
        driver: &mut Driver<Message>,
        count: NonZeroUsize,
        mut make_worker: impl FnMut() -> Handler,
    ) -> io::Result<Self>
    where
        Handler: FnMut(Work<Message>) -> R + Send + 'static,
    {
        let count = count.get();
        if count > driver.ready.limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "worker count exceeds driver capacity",
            ));
        }
        let owner = driver.worker_pool.get_or_insert_with(|| Arc::new(()));
        if Arc::strong_count(owner) > 1 {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "driver already has a worker pool",
            ));
        }
        let (results, completed) = sync_channel(count);
        let mut pool = Self {
            owner: Arc::clone(owner),
            workers: Vec::with_capacity(count),
            completed,
        };
        for index in 0..count {
            let (jobs, incoming) = sync_channel(1);
            let results = results.clone();
            let handler = make_worker();
            let thread = Builder::new().spawn(move || run(index, incoming, results, handler))?;
            pool.workers.push(Worker {
                jobs: Some(jobs),
                thread,
                active: None,
            });
        }
        Ok(pool)
    }

    /// Dispatch at most one job without blocking. Busy and stopped pools leave
    /// the driver queue and its backpressure unchanged.
    pub fn try_dispatch(&mut self, driver: &mut Driver<Message>, now_ms: MonoMs) -> Dispatch {
        if driver
            .worker_pool
            .as_ref()
            .is_none_or(|owner| !Arc::ptr_eq(owner, &self.owner))
        {
            return Dispatch::WrongDriver;
        }
        let Some(worker) = self.workers.iter_mut().find(|worker| {
            worker.active.is_none() && worker.jobs.is_some() && !worker.thread.is_finished()
        }) else {
            return if self.workers.iter().any(|worker| worker.active.is_some()) {
                Dispatch::Busy
            } else {
                Dispatch::Stopped
            };
        };
        let Some(work) = driver.dequeue(now_ms) else {
            return Dispatch::Empty;
        };
        let source = work.source();
        let Some(jobs) = &worker.jobs else {
            return Dispatch::Disconnected(source);
        };
        if jobs.try_send(work).is_err() {
            worker.jobs = None;
            return Dispatch::Disconnected(source);
        }
        worker.active = Some(source);
        Dispatch::Started
    }

    /// Collect one available result and release that worker's credit.
    pub fn try_next(&mut self) -> Option<Completion<R>> {
        match self.completed.try_recv() {
            Ok(event) => self.complete(event),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => self.disconnected(),
        }
    }

    /// Wait for one in-flight result. Returns immediately when no work is in flight.
    pub fn wait_next(&mut self) -> Option<Completion<R>> {
        if !self.workers.iter().any(|worker| worker.active.is_some()) {
            return None;
        }
        match self.completed.recv() {
            Ok(event) => self.complete(event),
            Err(_) => self.disconnected(),
        }
    }

    fn complete(&mut self, (index, result): Event<R>) -> Option<Completion<R>> {
        let worker = self.workers.get_mut(index)?;
        let source = worker.active.take()?;
        if result.is_err() {
            worker.jobs = None;
        }
        Some(Completion { source, result })
    }

    fn disconnected(&mut self) -> Option<Completion<R>> {
        let worker = self
            .workers
            .iter_mut()
            .find(|worker| worker.active.is_some())?;
        worker.jobs = None;
        Some(Completion {
            source: worker.active.take()?,
            result: Err(WorkerFailure::Disconnected),
        })
    }
}

impl<Message, R> Drop for WorkerPool<Message, R> {
    fn drop(&mut self) {
        for worker in &mut self.workers {
            worker.jobs = None;
        }
        while let Some(worker) = self.workers.pop() {
            let _ = worker.thread.join();
        }
    }
}

fn run<Message, R>(
    index: usize,
    incoming: Receiver<Work<Message>>,
    results: SyncSender<Event<R>>,
    mut handler: impl FnMut(Work<Message>) -> R,
) {
    while let Ok(work) = incoming.recv() {
        let result = match catch_unwind(AssertUnwindSafe(|| handler(work))) {
            Ok(result) => result,
            Err(payload) => {
                let _ = results.try_send((index, Err(WorkerFailure::Panicked)));
                drop(payload);
                break;
            }
        };
        if results.try_send((index, Ok(result))).is_err() {
            break;
        }
    }
}
