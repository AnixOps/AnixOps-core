//! The thread of one engine. An engine is not `Send`, so it runs on a current
//! thread runtime here; what is asked of it arrives as [`Job`]s.

use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use outbound_mesh::control_device::NativeStatus;
use outbound_mesh::status::FailureCode;
use tokio::sync::{mpsc, oneshot};

use super::super::{lock, refusal};
use crate::native_engine::{
    Command, DnsFeed, Engine, EngineError, Keyring, Policy, Reply, RequestParameters, Settings,
    INTERFACE_MTU,
};
use crate::tun::{InterfaceAddresses, Tun};

/// What is asked of a running engine.
pub(super) enum Job {
    Stop,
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

pub(super) struct Boot {
    pub dir: PathBuf,
    pub listen_port: u16,
    pub interface: String,
    pub address: InterfaceAddresses,
    pub dns: DnsFeed,
    pub policy: Policy,
}

type Ready = oneshot::Sender<Result<String, (FailureCode, String)>>;

pub(super) struct Spawned {
    pub jobs: mpsc::Sender<Job>,
    /// The interface's name, or why the engine did not start.
    pub ready: oneshot::Receiver<Result<String, (FailureCode, String)>>,
    pub done: oneshot::Receiver<()>,
    pub exit: Arc<Mutex<Option<String>>>,
}

pub(super) fn spawn(boot: Boot) -> io::Result<Spawned> {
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
                Ok(runtime) => runtime.block_on(serve(boot, queue, ready, &failed)),
                Err(error) => {
                    let _ = ready.send(Err((FailureCode::StartRefused, error.to_string())));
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

/// The wall clock was synchronized lately (§11.4).
#[cfg(target_os = "linux")]
pub(super) fn clock_reliable() -> bool {
    /// `TIME_ERROR`: the kernel's clock is not synchronized.
    const UNSYNCHRONIZED: i32 = 5;
    // SAFETY: an all-zero `timex` asks for nothing to be changed.
    let mut time: libc::timex = unsafe { std::mem::zeroed() };
    // SAFETY: `time` is valid for the call.
    let state = unsafe { libc::adjtimex(&mut time) };
    (0..UNSYNCHRONIZED).contains(&state)
}

#[cfg(not(target_os = "linux"))]
pub(super) fn clock_reliable() -> bool {
    false
}

#[cfg(target_os = "linux")]
fn create_tun(boot: &Boot) -> io::Result<Tun> {
    let (address, address_v6) = boot.address;
    Tun::create_managed(&boot.interface, address, address_v6, INTERFACE_MTU)
}

#[cfg(not(target_os = "linux"))]
fn create_tun(boot: &Boot) -> io::Result<Tun> {
    let (address, address_v6) = boot.address;
    Tun::create(&boot.interface, address, address_v6, INTERFACE_MTU)
}

/// Runs the engine, and runs it again when it asks to be restarted.
async fn serve(
    boot: Boot,
    mut jobs: mpsc::Receiver<Job>,
    ready: Ready,
    exit: &Mutex<Option<String>>,
) {
    let mut ready = Some(ready);
    loop {
        if let Err((code, detail)) = run_once(&boot, &mut jobs, &mut ready).await {
            match ready.take() {
                Some(ready) => {
                    let _ = ready.send(Err((code, detail)));
                }
                None => *lock(exit) = Some(detail),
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
async fn run_once(
    boot: &Boot,
    jobs: &mut mpsc::Receiver<Job>,
    ready: &mut Option<Ready>,
) -> Result<(), (FailureCode, String)> {
    let keyring = Keyring::default();
    let tunnel = create_tun(boot).map_err(|error| {
        let what = format!("interface {}", boot.interface);
        refusal(&what, &error, FailureCode::TunInUse)
    })?;
    let name = tunnel.name().to_owned();
    let settings = Settings {
        dir: &boot.dir,
        listen_port: boot.listen_port,
        clock_reliable: clock_reliable(),
        dns: boot.dns.clone(),
        policy: boot.policy.clone(),
    };
    let engine = Engine::start(settings, &keyring, tunnel)
        .await
        .map_err(|error| match &error {
            EngineError::Port(port) => refusal("listen", port, FailureCode::PortInUse),
            _ => (FailureCode::StartRefused, error.to_string()),
        })?;
    if let Some(ready) = ready.take() {
        let _ = ready.send(Ok(name));
    }
    let (commands, queue) = mpsc::channel(8);
    // Control's graph is delivered unasked: a request for one is dropped.
    let (notices, _) = mpsc::channel(1);
    let run = engine.run(queue, notices);
    tokio::pin!(run);
    let failed = |error: io::Error| (FailureCode::StartRefused, error.to_string());
    let restart = tokio::select! {
        result = &mut run => {
            return Err(match result {
                Err(error) => failed(error),
                Ok(()) => (FailureCode::StartRefused, "stopped".to_owned()),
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
