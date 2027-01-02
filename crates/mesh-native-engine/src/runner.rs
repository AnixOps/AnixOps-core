//! The thread of one engine. An engine is not `Send`, so it runs on a current
//! thread runtime here; what is asked of it arrives as [`Job`]s.

use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use outbound_mesh::control_device::NativeStatus;
use tokio::sync::{mpsc, oneshot};

use crate::engine::{
    Command, DnsFeed, Engine, EngineError, Keyring, Policy, Reply, RequestParameters, Settings,
    Tunnel,
};

/// What is asked of a running engine.
pub enum Job {
    Stop,
    NetworkChanged,
    Certificate(Vec<u8>, Reply<()>),
    Graph {
        manifest: Vec<u8>,
        pages: Vec<Vec<u8>>,
        reply: Reply<()>,
    },
    Request {
        parameters: Box<RequestParameters>,
        instance_id: String,
        reply: Reply<Vec<u8>>,
    },
    Status(oneshot::Sender<NativeStatus>),
}

/// What an engine is started with, every time.
pub struct Boot {
    pub dir: PathBuf,
    pub listen_port: u16,
    /// The wall clock was synchronized lately (§11.4).
    pub clock_reliable: fn() -> bool,
    pub dns: DnsFeed,
    pub policy: Policy,
}

/// Why an engine did not start.
#[derive(Debug)]
pub enum StartError {
    /// The virtual interface cannot be made.
    Tunnel(io::Error),
    Engine(EngineError),
    /// The thread or its runtime cannot be made, or the engine ended early.
    Stopped(String),
}

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tunnel(error) => write!(f, "native mesh interface: {error}"),
            Self::Engine(error) => error.fmt(f),
            Self::Stopped(detail) => f.write_str(detail),
        }
    }
}

impl std::error::Error for StartError {}

type Ready = oneshot::Sender<Result<String, StartError>>;

/// The handles of an engine thread.
pub struct Spawned {
    pub jobs: mpsc::Sender<Job>,
    /// The interface's name, or why the engine did not start.
    pub ready: oneshot::Receiver<Result<String, StartError>>,
    /// Answered when the thread ends.
    pub done: oneshot::Receiver<()>,
    /// Why a started engine ended by itself.
    pub exit: Arc<Mutex<Option<String>>>,
}

/// Runs an engine on a thread of its own. `tunnel` makes the interface, on
/// that thread, at every start.
pub fn spawn<T: Tunnel + 'static>(
    boot: Boot,
    tunnel: impl FnMut() -> io::Result<T> + Send + 'static,
) -> io::Result<Spawned> {
    let (jobs, queue) = mpsc::channel(8);
    let (ready, started) = oneshot::channel();
    let (done, ended) = oneshot::channel();
    let exit = Arc::new(Mutex::new(None));
    let failed = Arc::clone(&exit);
    std::thread::Builder::new()
        .name("mesh-native".to_owned())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            match runtime {
                Ok(runtime) => runtime.block_on(serve(boot, tunnel, queue, ready, &failed)),
                Err(error) => {
                    let _ = ready.send(Err(StartError::Stopped(error.to_string())));
                }
            }
            let _ = done.send(());
        })?;
    Ok(Spawned {
        jobs,
        ready: started,
        done: ended,
        exit,
    })
}

/// Runs the engine, and runs it again when it asks to be restarted.
async fn serve<T: Tunnel>(
    boot: Boot,
    mut tunnel: impl FnMut() -> io::Result<T>,
    mut jobs: mpsc::Receiver<Job>,
    ready: Ready,
    exit: &Mutex<Option<String>>,
) {
    let mut ready = Some(ready);
    loop {
        if let Err(error) = run_once(&boot, &mut tunnel, &mut jobs, &mut ready).await {
            match ready.take() {
                Some(ready) => {
                    let _ = ready.send(Err(error));
                }
                None => {
                    let mut exit = exit.lock().unwrap_or_else(PoisonError::into_inner);
                    *exit = Some(error.to_string());
                }
            }
            return;
        }
        // `ready` is answered: this pass ended in a restart or a stop.
        if jobs.is_closed() {
            return;
        }
    }
}

/// One engine from start to end. `Ok` after a restart was asked for; a stop
/// closes `jobs`.
async fn run_once<T: Tunnel>(
    boot: &Boot,
    tunnel: &mut impl FnMut() -> io::Result<T>,
    jobs: &mut mpsc::Receiver<Job>,
    ready: &mut Option<Ready>,
) -> Result<(), StartError> {
    let keyring = Keyring::default();
    let tunnel = tunnel().map_err(StartError::Tunnel)?;
    let name = tunnel.name().to_owned();
    let settings = Settings {
        dir: &boot.dir,
        listen_port: boot.listen_port,
        clock_reliable: (boot.clock_reliable)(),
        dns: boot.dns.clone(),
        policy: boot.policy.clone(),
    };
    let engine = Engine::start(settings, &keyring, tunnel)
        .await
        .map_err(StartError::Engine)?;
    if let Some(ready) = ready.take() {
        let _ = ready.send(Ok(name));
    }
    let (commands, queue) = mpsc::channel(8);
    // Control's graph is delivered unasked: a request for one is dropped.
    let (notices, _) = mpsc::channel(1);
    let run = engine.run(queue, notices);
    tokio::pin!(run);
    let failed = |error: io::Error| StartError::Stopped(error.to_string());
    let restart = tokio::select! {
        result = &mut run => {
            return Err(match result {
                Err(error) => failed(error),
                Ok(()) => StartError::Stopped("stopped".to_owned()),
            });
        }
        restart = forward(jobs, &commands) => restart,
    };
    // The engine closes its sessions and the port before this returns.
    let (_, result) = tokio::join!(commands.send(Command::Stop), run);
    result.map_err(failed)?;
    if !restart {
        jobs.close();
    }
    Ok(())
}

/// Passes one command on and waits for its answer; `None` once the engine has
/// ended.
async fn ask<T>(
    commands: &mpsc::Sender<Command>,
    command: impl FnOnce(Reply<T>) -> Command,
) -> Option<Result<T, EngineError>> {
    let (reply, answer) = oneshot::channel();
    commands.send(command(reply)).await.ok()?;
    answer.await.ok()
}

/// Passes jobs on until a stop (`false`) or until the engine asks to be
/// started again (`true`).
async fn forward(jobs: &mut mpsc::Receiver<Job>, commands: &mpsc::Sender<Command>) -> bool {
    while let Some(job) = jobs.recv().await {
        let (result, reply) = match job {
            Job::Stop => return false,
            Job::NetworkChanged => {
                let _ = commands.send(Command::NetworkChanged).await;
                continue;
            }
            Job::Certificate(bytes, reply) => (
                ask(commands, |tx| Command::Certificate(bytes, tx)).await,
                reply,
            ),
            Job::Graph {
                manifest,
                pages,
                reply,
            } => {
                let graph = |tx| Command::Graph {
                    manifest,
                    pages,
                    reply: tx,
                };
                (ask(commands, graph).await, reply)
            }
            Job::Request {
                parameters,
                instance_id,
                reply,
            } => {
                let request = |tx| Command::Request {
                    parameters,
                    instance_id,
                    reply: tx,
                };
                if let Some(result) = ask(commands, request).await {
                    let _ = reply.send(result);
                }
                continue;
            }
            Job::Status(reply) => {
                let _ = commands.send(Command::Status(reply)).await;
                continue;
            }
        };
        match result {
            // What was delivered is stored; the next engine takes it up.
            Some(Err(EngineError::Restart)) => {
                let _ = reply.send(Ok(()));
                return true;
            }
            Some(result) => {
                let _ = reply.send(result);
            }
            None => {}
        }
    }
    false
}
