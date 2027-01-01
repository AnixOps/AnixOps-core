//! Which later UDP fragments may follow a first fragment that was let in
//! (§12.1). They carry no ports, so neither rules nor flows can tell.

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;

use mesh_native_core::MonoMs;

use crate::inner::{Inner, Layer4};

const UDP: u8 = 17;
/// How long a first fragment is remembered.
const KEPT_MS: u64 = 15_000;
/// Datagrams remembered per peer; the oldest one makes room.
const PER_PEER: usize = 64;

#[derive(Clone, Copy, Eq, PartialEq)]
struct Datagram {
    source: IpAddr,
    destination: IpAddr,
    id: u32,
}

struct Note {
    datagram: Datagram,
    /// The length of the first fragment: later ones may not start below it.
    first: usize,
    ends: MonoMs,
}

/// Notes per peer, oldest first.
#[derive(Default)]
pub(crate) struct FragmentTable(BTreeMap<u32, VecDeque<Note>>);

impl FragmentTable {
    /// Remembers an accepted packet if it is a first UDP fragment.
    pub fn record(&mut self, now: MonoMs, peer: u32, inner: &Inner) {
        let (Layer4::Ports { protocol: UDP, .. }, Some(piece)) = (inner.layer4, inner.fragment)
        else {
            return;
        };
        if piece.offset != 0 || !piece.more {
            return;
        }
        let datagram = datagram(inner, piece.id);
        let notes = self.0.entry(peer).or_default();
        notes.retain(|note| note.ends > now && note.datagram != datagram);
        if notes.len() >= PER_PEER {
            notes.pop_front();
        }
        notes.push_back(Note {
            datagram,
            first: piece.length,
            ends: MonoMs(now.0.saturating_add(KEPT_MS)),
        });
    }

    /// For a later UDP fragment of a remembered datagram: whether it may pass.
    /// `None` leaves the packet to the rules.
    pub fn verdict(&self, now: MonoMs, peer: u32, inner: &Inner) -> Option<bool> {
        let (
            Layer4::Other {
                protocol: Some(UDP),
            },
            Some(piece),
        ) = (inner.layer4, inner.fragment)
        else {
            return None;
        };
        if piece.offset == 0 {
            return None;
        }
        let datagram = datagram(inner, piece.id);
        self.0
            .get(&peer)?
            .iter()
            .find(|note| note.ends > now && note.datagram == datagram)
            .map(|note| piece.offset >= note.first)
    }

    pub fn forget(&mut self, peer: u32) {
        self.0.remove(&peer);
    }
}

fn datagram(inner: &Inner, id: u32) -> Datagram {
    Datagram {
        source: inner.source,
        destination: inner.destination,
        id,
    }
}
