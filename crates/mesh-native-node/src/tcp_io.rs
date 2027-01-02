//! The TCP sockets behind [`crate::udp::UdpNode`]: one task reads and one
//! writes each connection. All decisions stay in the manager.

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::Instant;

use crate::ConnectionId;

/// Events of all connections waiting for the node; readers wait beyond this.
const EVENTS: usize = 64;
/// Frames waiting for one slow connection; further ones are dropped.
const WRITE_QUEUE: usize = 64;
const READ_CHUNK: usize = 4096;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Pause after a failed accept, such as when descriptors run out.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// Makes an outgoing connection in place of [`TcpStream::connect`], for a host
/// whose sockets have to stay outside its own VPN.
pub type Dial = fn(SocketAddr) -> Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send>>;

/// What the sockets report; feed it to the manager's `tcp_accept`,
/// `tcp_opened`, `handle_stream` and `tcp_closed`.
pub enum StreamEvent {
    Accepted(TcpStream, SocketAddr),
    Connected(ConnectionId, Option<TcpStream>),
    Data(ConnectionId, Vec<u8>),
    Closed(ConnectionId),
}

struct Open {
    /// Dropping it lets the writer finish its queue and shut down.
    writer: mpsc::Sender<Vec<u8>>,
    reader: AbortHandle,
}

/// The sockets that carry out [`crate::Output::Connect`], `Stream` and
/// `Disconnect`, for hosts other than [`crate::udp::UdpNode`].
pub struct Sockets {
    events: mpsc::Sender<StreamEvent>,
    received: mpsc::Receiver<StreamEvent>,
    open: BTreeMap<ConnectionId, Open>,
    dialling: BTreeMap<ConnectionId, AbortHandle>,
    listeners: Vec<JoinHandle<()>>,
    dial: Option<Dial>,
}

impl Default for Sockets {
    fn default() -> Self {
        let (events, received) = mpsc::channel(EVENTS);
        Self {
            events,
            received,
            open: BTreeMap::new(),
            dialling: BTreeMap::new(),
            listeners: Vec::new(),
            dial: None,
        }
    }
}

impl Sockets {
    pub async fn listen(&mut self, address: SocketAddr) -> io::Result<SocketAddr> {
        let listener = TcpListener::bind(address).await?;
        let local = listener.local_addr()?;
        let task = tokio::spawn(accept(listener, self.events.clone()));
        self.listeners.push(task);
        Ok(local)
    }

    /// Stops accepting. The listening ports are free once this returns, which
    /// dropping the sockets does not promise.
    pub async fn stop_listening(&mut self) {
        for listener in self.listeners.drain(..) {
            listener.abort();
            // The error is the cancellation just asked for.
            let _ = listener.await;
        }
    }

    /// Cancel safe.
    pub async fn receive(&mut self) -> StreamEvent {
        match self.received.recv().await {
            Some(event) => event,
            // Unreachable while `self` holds a sender.
            None => std::future::pending().await,
        }
    }

    /// Connections made from now on go through `dial`.
    pub fn dial_with(&mut self, dial: Dial) {
        self.dial = Some(dial);
    }

    pub fn connect(&mut self, id: ConnectionId, to: SocketAddr) {
        let events = self.events.clone();
        let connect = match self.dial {
            Some(dial) => dial(to),
            None => Box::pin(TcpStream::connect(to)),
        };
        let task = tokio::spawn(async move {
            let stream = match tokio::time::timeout(CONNECT_TIMEOUT, connect).await {
                Ok(Ok(stream)) => Some(stream),
                _ => None,
            };
            let _ = events.send(StreamEvent::Connected(id, stream)).await;
        });
        self.dialling.insert(id, task.abort_handle());
    }

    /// False if the dial was given up meanwhile.
    pub fn take_dial(&mut self, id: ConnectionId) -> bool {
        self.dialling.remove(&id).is_some()
    }

    pub fn attach(&mut self, id: ConnectionId, stream: TcpStream) {
        // Frames are whole protocol packets; waiting to fill segments only adds delay.
        let _ = stream.set_nodelay(true);
        let (read, write) = stream.into_split();
        let (writer, queue) = mpsc::channel(WRITE_QUEUE);
        tokio::spawn(write_all(write, queue, self.events.clone(), id));
        let reader = tokio::spawn(read_all(read, self.events.clone(), id)).abort_handle();
        self.open.insert(id, Open { writer, reader });
    }

    pub fn send(&mut self, id: ConnectionId, bytes: Vec<u8>) {
        if let Some(open) = self.open.get(&id) {
            // A full queue loses the frame, which the protocol tolerates.
            let _ = open.writer.try_send(bytes);
        }
    }

    pub fn close(&mut self, id: ConnectionId) {
        if let Some(task) = self.dialling.remove(&id) {
            task.abort();
        }
        if let Some(open) = self.open.remove(&id) {
            open.reader.abort();
        }
    }
}

impl Drop for Sockets {
    fn drop(&mut self) {
        for listener in &self.listeners {
            listener.abort();
        }
        let readers = self.open.values().map(|open| &open.reader);
        for task in self.dialling.values().chain(readers) {
            task.abort();
        }
    }
}

async fn accept(listener: TcpListener, events: mpsc::Sender<StreamEvent>) {
    loop {
        match listener.accept().await {
            Ok((stream, from)) => {
                if events
                    .send(StreamEvent::Accepted(stream, from))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            Err(_) => tokio::time::sleep(ACCEPT_PAUSE).await,
        }
    }
}

async fn read_all(mut half: OwnedReadHalf, events: mpsc::Sender<StreamEvent>, id: ConnectionId) {
    let mut buffer = vec![0; READ_CHUNK];
    loop {
        match half.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(length) => {
                let data = StreamEvent::Data(id, buffer[..length].to_vec());
                if events.send(data).await.is_err() {
                    return;
                }
            }
        }
    }
    let _ = events.send(StreamEvent::Closed(id)).await;
}

async fn write_all(
    mut half: OwnedWriteHalf,
    mut queue: mpsc::Receiver<Vec<u8>>,
    events: mpsc::Sender<StreamEvent>,
    id: ConnectionId,
) {
    // Once the connection is given up, its whole queue shares one deadline: a
    // peer that reads slowly would otherwise hold the socket for each frame.
    let mut last = None;
    while let Some(bytes) = queue.recv().await {
        let mut until = Instant::now() + WRITE_TIMEOUT;
        if queue.is_closed() {
            until = *last.get_or_insert(until);
        }
        let written = tokio::time::timeout_at(until, half.write_all(&bytes)).await;
        if !matches!(written, Ok(Ok(()))) {
            // A partial frame leaves the stream unusable.
            let _ = events.send(StreamEvent::Closed(id)).await;
            return;
        }
    }
}
