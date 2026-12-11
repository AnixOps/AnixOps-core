//! Responder work scheduling for the native mesh protocol.
//!
//! Route incoming message 1 fragments through [`Admission::receive_first`] and
//! [`Admission::receive_tail`]. Return any cookie on the triggering path.
//! After reassembly, pass the context and message to [`Driver::try_enqueue_with`].
//! The queue serves one message per active origin in turn and preserves each
//! origin's arrival order. [`executor::WorkerPool`] dispatches to idle threads.
//! An event loop can instead consume one [`Work`] at a time with [`Driver::dequeue`].
//! Keep the transport's connection identifier with the message so the worker
//! can resume the same connection when several share a socket address.

#![forbid(unsafe_code)]

pub mod executor;
pub mod limits;
mod worker;

pub use worker::{respond_with, ResponderHandshake, ResponderState, Response, WorkerReply};

use mesh_native_core::admission::replay::ResponderReplay;
use mesh_native_core::admission::{
    Action, Admission, AdmissionConfig, AdmissionTime, AdmittedSlot, ConnectionAction,
    ConnectionState, CookieSecrets, HandshakeMac, Source, StageB, StageState,
};
use mesh_native_core::MonoMs;
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;

/// A completed handshake scheduled for stage B. Each work item is consumed once.
pub struct Work<Message> {
    stage_b: StageB,
    message: Message,
}

impl<Message> Work<Message> {
    pub fn source(&self) -> Source {
        self.stage_b.source()
    }

    /// The caller's owned message, including any connection-routing metadata.
    pub fn message(&self) -> &Message {
        &self.message
    }

    pub fn into_parts(self) -> (StageB, Message) {
        (self.stage_b, self.message)
    }
}

/// One network's responder admission and fair, bounded worker queue.
pub struct Driver<Message> {
    admission: Admission,
    ready: Ready<Work<Message>>,
    worker_pool: Option<Arc<()>>,
}

impl<Message> Driver<Message> {
    pub fn new(config: AdmissionConfig, keys: Vec<HandshakeMac>, cookies: CookieSecrets) -> Self {
        Self {
            admission: Admission::new(config, keys, cookies),
            ready: Ready::new(config.work_queue_capacity()),
            worker_pool: None,
        }
    }

    /// Core ingress and reassembly hooks for the transport.
    pub fn admission_mut(&mut self) -> &mut Admission {
        &mut self.admission
    }

    pub fn try_enqueue(
        &mut self,
        now_ms: MonoMs,
        slot: AdmittedSlot,
        message: Message,
        connection: Option<&mut ConnectionState>,
    ) -> ConnectionAction {
        self.try_enqueue_with(now_ms, slot, connection, || message)
    }

    /// Run stage A before converting bytes into owned worker data.
    pub fn try_enqueue_with(
        &mut self,
        now_ms: MonoMs,
        slot: AdmittedSlot,
        connection: Option<&mut ConnectionState>,
        build: impl FnOnce() -> Message,
    ) -> ConnectionAction {
        let stage_b = match self.admission.stage_a(now_ms, slot, connection) {
            Action::Drop => return ConnectionAction::Drop,
            Action::Close => return ConnectionAction::Close,
            Action::StageB(permit) => permit,
        };
        if !self.ready.push(Origin::from(stage_b.source()), || Work {
            stage_b,
            message: build(),
        }) {
            return ConnectionAction::Drop;
        }
        if self.ready.is_full() {
            self.admission.set_backpressure(now_ms, true);
        }
        ConnectionAction::Allow
    }

    pub fn dequeue(&mut self, now_ms: MonoMs) -> Option<Work<Message>> {
        let was_full = self.ready.is_full();
        let work = self.ready.pop()?;
        if was_full {
            self.admission.set_backpressure(now_ms, false);
        }
        Some(work)
    }

    /// Execute the next scheduled worker steps using the current caller-supplied time.
    pub fn respond<Handshake: ResponderHandshake<Message>>(
        &mut self,
        at: AdmissionTime,
        replay: &mut ResponderReplay,
        work: Work<Message>,
        connection: Option<&mut ConnectionState>,
        handshake: &mut Handshake,
    ) -> Response<Handshake::Authorized> {
        respond_with(
            &mut StageState {
                at,
                admission: &mut self.admission,
                replay,
                connection,
            },
            work,
            handshake,
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    Address(IpAddr),
    LinkPeer(u32),
}

impl From<Source> for Origin {
    fn from(source: Source) -> Self {
        let address = match source {
            Source::Forwarded { peer, .. } => return Self::LinkPeer(peer),
            Source::Udp(address) | Source::Tcp(address) | Source::Quic(address) => address,
        };
        match address.ip() {
            IpAddr::V4(ip) => Self::Address(IpAddr::V4(ip)),
            IpAddr::V6(ip) => {
                let prefix = Ipv6Addr::from(u128::from(ip) & (u128::MAX << 64));
                Self::Address(IpAddr::V6(prefix))
            }
        }
    }
}

struct Ready<Item> {
    items: VecDeque<(Origin, Item)>,
    turns: VecDeque<Origin>,
    limit: usize,
}

impl<Item> Ready<Item> {
    fn new(limit: usize) -> Self {
        Self {
            items: VecDeque::with_capacity(limit),
            turns: VecDeque::with_capacity(limit),
            limit,
        }
    }

    fn is_full(&self) -> bool {
        self.items.len() == self.limit
    }

    fn push(&mut self, origin: Origin, build: impl FnOnce() -> Item) -> bool {
        if self.is_full() {
            return false;
        }
        let item = build();
        if !self.turns.contains(&origin) {
            self.turns.push_back(origin);
        }
        self.items.push_back((origin, item));
        true
    }

    fn pop(&mut self) -> Option<Item> {
        let origin = self.turns.pop_front()?;
        let index = self
            .items
            .iter()
            .position(|(pending, _)| *pending == origin)?;
        let (_, item) = self.items.remove(index)?;
        if self.items.iter().any(|(pending, _)| *pending == origin) {
            self.turns.push_back(origin);
        }
        Some(item)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ready_queue_round_robins_origins_and_keeps_fifo_order_within_each() {
        let mut ready = Ready::new(6);
        let a = Origin::from(Source::Udp("192.0.2.1:5000".parse().unwrap()));
        let b = Origin::from(Source::Udp("192.0.2.2:5000".parse().unwrap()));
        let c = Origin::from(Source::Udp("192.0.2.3:5000".parse().unwrap()));
        for (origin, item) in [(a, 1), (a, 2), (b, 3), (a, 4), (c, 5), (b, 6)] {
            assert!(ready.push(origin, || item));
        }
        assert!(ready.is_full());
        assert!(!ready.push(c, || panic!("full queue built worker data")));
        let served = std::array::from_fn(|_| ready.pop());
        assert_eq!(served, [1, 3, 5, 2, 6, 4].map(Some));
        assert!(ready.pop().is_none());
    }

    #[test]
    fn changing_ports_hosts_within_a_prefix_or_relay_claims_cannot_gain_turns() {
        let a = Origin::from(Source::Udp("192.0.2.1:5000".parse().unwrap()));
        let other_port = Origin::from(Source::Quic("192.0.2.1:6000".parse().unwrap()));
        assert!(a == other_port);

        let prefix = Origin::from(Source::Udp("[2001:db8::1]:5000".parse().unwrap()));
        let other_host = Origin::from(Source::Udp("[2001:db8::2]:6000".parse().unwrap()));
        assert!(prefix == other_host);
        assert!(prefix != Origin::from(Source::Udp("[2001:db8:1::1]:5000".parse().unwrap())));

        let link = |session, src_node| {
            Origin::from(Source::Forwarded {
                peer: 7,
                session,
                src_node,
            })
        };
        assert!(link(1, 2) == link(3, 4));
    }
}
