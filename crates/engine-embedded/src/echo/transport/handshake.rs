//! Deferred TCP handshake for SYNs to mesh destinations.
//!
//! The userspace stack answers a SYN at once, so a connection to an
//! unreachable or closed mesh port would look established to the app and
//! path probes would see a SYN-ACK that no real peer sent. A SYN to a mesh
//! route is therefore held while the outbound handshake runs. Only after
//! it succeeds is the SYN given to the stack; the stream is kept for the
//! flow the stack then accepts and is not dialed a second time.

use std::collections::{hash_map::Entry, HashMap};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use engine_outbound::BoxStream;

use super::packet::{Request, Syn};
use crate::icmp::{checksum, echo_error, ipv4_header, ipv6_header};

/// SYNs being dialed at once; a further SYN is dropped, as a full listen
/// queue would, and its sender retransmits.
pub(super) const MAX_DIALING: usize = 256;

const TCP: u8 = 6;
const RST_ACK: u8 = 0x14;

/// One TCP flow as the app opened it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) struct Flow {
    pub(crate) app: SocketAddr,
    pub(crate) destination: SocketAddr,
}

impl Flow {
    pub(super) fn of(request: &Request, syn: Syn) -> Self {
        Self {
            app: SocketAddr::new(request.src, syn.src_port),
            destination: SocketAddr::new(request.dst, syn.dst_port),
        }
    }
}

enum State {
    /// The outbound handshake runs for the SYN with this initial sequence number.
    Dialing { isn: u32, ticket: u64 },
    /// The handshake finished and the SYN went to the stack. `stream` stays
    /// until the accepted flow claims it; the entry stays until that flow ends.
    Ready {
        stream: Option<BoxStream>,
        ticket: u64,
    },
}

/// What to do with a SYN to a mesh route.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Begin {
    /// Dial now; the number identifies this attempt.
    Dial(u64),
    /// A retransmission of the SYN being dialed: drop it, keep the deadline.
    Duplicate,
    /// The flow already has its handshake: leave the SYN to the stack.
    Established,
}

#[derive(Default)]
pub(crate) struct Deferred {
    next: AtomicU64,
    table: Mutex<HashMap<Flow, State>>,
}

impl Deferred {
    fn table(&self) -> MutexGuard<'_, HashMap<Flow, State>> {
        self.table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(super) fn begin(&self, flow: Flow, isn: u32) -> Begin {
        let ticket = self.next.fetch_add(1, Ordering::Relaxed);
        let mut table = self.table();
        match table.entry(flow) {
            Entry::Vacant(slot) => {
                slot.insert(State::Dialing { isn, ticket });
                Begin::Dial(ticket)
            }
            Entry::Occupied(mut slot) => {
                let restart = match slot.get() {
                    State::Dialing { isn: current, .. } => *current != isn,
                    State::Ready { .. } => return Begin::Established,
                };
                if !restart {
                    return Begin::Duplicate;
                }
                // The app started over on the same ports: the old attempt is
                // abandoned and its result discarded.
                slot.insert(State::Dialing { isn, ticket });
                Begin::Dial(ticket)
            }
        }
    }

    /// Records the handshake's result. `false` when a newer attempt for the
    /// flow replaced this one, so its result is dropped unused.
    pub(super) fn finish(&self, flow: Flow, ticket: u64, result: io::Result<BoxStream>) -> bool {
        let mut table = self.table();
        let current = matches!(
            table.get(&flow),
            Some(State::Dialing { ticket: t, .. }) if *t == ticket
        );
        if current {
            match result {
                Ok(stream) => {
                    let stream = Some(stream);
                    table.insert(flow, State::Ready { stream, ticket });
                }
                Err(_) => {
                    table.remove(&flow);
                }
            }
        }
        current
    }

    /// Forgets a handshake nobody claimed (the SYN never became a flow).
    pub(super) fn expire(&self, flow: Flow, ticket: u64) {
        let mut table = self.table();
        if matches!(
            table.get(&flow),
            Some(State::Ready { stream: Some(_), ticket: t }) if *t == ticket
        ) {
            table.remove(&flow);
        }
    }

    /// Drops the entry of an attempt that cannot proceed.
    pub(super) fn cancel(&self, flow: Flow, ticket: u64) {
        let mut table = self.table();
        let current = match table.get(&flow) {
            Some(State::Ready { ticket: t, .. } | State::Dialing { ticket: t, .. }) => *t == ticket,
            None => false,
        };
        if current {
            table.remove(&flow);
        }
    }

    /// Takes the stream dialed for the flow the stack accepted. The entry
    /// stays, so a late SYN retransmission never starts a second dial, and
    /// goes when the claim drops.
    pub(crate) fn claim(self: &Arc<Self>, flow: Flow) -> Option<(BoxStream, Claim)> {
        let mut table = self.table();
        let State::Ready { stream, ticket } = table.get_mut(&flow)? else {
            return None;
        };
        let ticket = *ticket;
        let stream = stream.take()?;
        let claim = Claim {
            deferred: self.clone(),
            flow,
            ticket,
        };
        Some((stream, claim))
    }

    pub(super) fn schedule_expiry(self: &Arc<Self>, flow: Flow, ticket: u64, after: Duration) {
        let deferred = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(after).await;
            deferred.expire(flow, ticket);
        });
    }
}

/// Keeps the entry of an accepted flow until the flow ends.
pub(crate) struct Claim {
    deferred: Arc<Deferred>,
    flow: Flow,
    ticket: u64,
}

impl Drop for Claim {
    fn drop(&mut self) {
        self.deferred.cancel(self.flow, self.ticket);
    }
}

/// How a failed outbound handshake is answered.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Answer {
    /// The peer refused: a RST that ends this attempt.
    Reset,
    /// No usable route or path: an ICMP unreachable.
    Unreachable,
    /// Timeout or any other failure: nothing, as a silent host would.
    Silent,
}

pub(super) fn answer_for(error: &io::Error) -> Answer {
    match error.kind() {
        io::ErrorKind::ConnectionRefused => Answer::Reset,
        io::ErrorKind::InvalidInput
        | io::ErrorKind::NotFound
        | io::ErrorKind::NetworkUnreachable
        | io::ErrorKind::HostUnreachable
        | io::ErrorKind::AddrNotAvailable => Answer::Unreachable,
        _ => Answer::Silent,
    }
}

/// The reply to the `packet` SYN for a failed handshake, from the SYN's
/// destination to its sender.
pub(super) fn failure_reply(answer: &Answer, request: &Request, packet: &[u8]) -> Option<Vec<u8>> {
    let syn = request.syn?;
    match answer {
        Answer::Silent => None,
        Answer::Reset => reset(request, syn),
        Answer::Unreachable => {
            // Host unreachable (3/1) or address unreachable (1/3).
            let (kind, code) = if request.src.is_ipv6() {
                (1, 3)
            } else {
                (3, 1)
            };
            let quote = &packet[..request.packet_len.min(packet.len())];
            echo_error(request.src, request.dst, kind, code, 0, quote)
        }
    }
}

/// `RST, ACK` with sequence 0 answering a SYN that has no ACK (RFC 9293 3.10.7.1).
fn reset(request: &Request, syn: Syn) -> Option<Vec<u8>> {
    let mut segment = Vec::with_capacity(20);
    segment.extend_from_slice(&syn.dst_port.to_be_bytes());
    segment.extend_from_slice(&syn.src_port.to_be_bytes());
    segment.extend_from_slice(&0u32.to_be_bytes());
    segment.extend_from_slice(&syn.seq.wrapping_add(1).to_be_bytes());
    segment.extend_from_slice(&[0x50, RST_ACK, 0, 0, 0, 0, 0, 0]);
    let length = u16::try_from(segment.len()).ok()?;
    let (mut packet, sum) = match (request.src, request.dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let pseudo = [
                &dst.octets()[..],
                &src.octets(),
                &[0, TCP],
                &length.to_be_bytes(),
            ]
            .concat();
            (
                ipv4_header(dst.octets(), src.octets(), TCP, 20 + length),
                checksum(&[&pseudo[..], &segment[..]]),
            )
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let pseudo = [
                &dst.octets()[..],
                &src.octets(),
                &u32::from(length).to_be_bytes(),
                &[0, 0, 0, TCP],
            ]
            .concat();
            (
                ipv6_header(dst.octets(), src.octets(), TCP, length),
                checksum(&[&pseudo[..], &segment[..]]),
            )
        }
        _ => return None,
    };
    segment[16..18].copy_from_slice(&sum.to_be_bytes());
    packet.extend_from_slice(&segment);
    Some(packet)
}

#[cfg(test)]
mod tests;
