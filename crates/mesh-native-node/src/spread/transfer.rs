//! One object being fetched from one provider: a manifest or a page, in
//! chunks of at most 960 bytes (§11.7 point 3).

use std::collections::BTreeMap;

use mesh_native_core::MonoMs;

use super::wire::{CHUNK, MAX_OBJECT};

type Hash = [u8; 32];

/// An object and the chunks of it received so far.
pub(crate) struct Object {
    pub hash: Hash,
    /// Unknown for a manifest until its first chunk.
    pub len: Option<u32>,
    chunks: BTreeMap<u32, Vec<u8>>,
}

impl Object {
    pub fn new(hash: Hash, len: Option<u32>) -> Self {
        Self {
            hash,
            len,
            chunks: BTreeMap::new(),
        }
    }

    /// The next offset neither received nor asked for.
    pub fn next_offset(&self, sent: &BTreeMap<u32, Sent>) -> Option<u32> {
        match self.len {
            None => (sent.is_empty() && self.chunks.is_empty()).then_some(0),
            Some(len) => (0..len)
                .step_by(CHUNK as usize)
                .find(|offset| !self.chunks.contains_key(offset) && !sent.contains_key(offset)),
        }
    }

    /// Takes one chunk: it must start on a chunk boundary, be as long as that
    /// place of the object is, and agree on the total.
    pub fn accept(&mut self, offset: u32, total: u32, data: &[u8]) -> bool {
        let agrees = self.len.is_none_or(|len| len == total);
        let placed = total <= MAX_OBJECT && offset < total && offset.is_multiple_of(CHUNK);
        if !agrees || !placed || data.len() != (total - offset).min(CHUNK) as usize {
            return false;
        }
        self.len = Some(total);
        self.chunks.insert(offset, data.to_vec());
        true
    }

    /// The whole object once every chunk is here.
    pub fn complete(&self) -> Option<Vec<u8>> {
        let len = self.len?;
        (self.chunks.len() == len.div_ceil(CHUNK) as usize)
            .then(|| self.chunks.values().flatten().copied().collect())
    }
}

/// An outstanding PageReq.
pub(crate) struct Sent {
    pub at: MonoMs,
    pub tries: u8,
}

/// The slot of one neighbor.
pub(crate) struct Transfer {
    /// The manifest hash of the record being worked on.
    pub record: Hash,
    pub object: Object,
    pub sent: BTreeMap<u32, Sent>,
    pub started: MonoMs,
    /// The last valid PageResp or PageBusy.
    pub progress: MonoMs,
    /// The provider is overloaded: nothing more is asked, and the slot is
    /// given up once the requests it did take are answered. When to resume.
    pub busy: Option<MonoMs>,
    /// Chunks of every object of this transfer whose length is known.
    pub packets: u64,
}

impl Transfer {
    pub fn new(now: MonoMs, record: Hash, object: Object) -> Self {
        let mut transfer = Self {
            record,
            object: Object::new(record, None),
            sent: BTreeMap::new(),
            started: now,
            progress: now,
            busy: None,
            packets: 0,
        };
        transfer.switch(object);
        transfer
    }

    /// Moves on to another object.
    pub fn switch(&mut self, object: Object) {
        self.packets += object.len.map_or(0, |len| u64::from(len.div_ceil(CHUNK)));
        self.object = object;
        self.sent.clear();
    }

    /// When the whole transfer is given up.
    pub fn limit(&self, rtt_ms: u64) -> MonoMs {
        let per_packet = rtt_ms.clamp(50, 2_000);
        let budget = 60_000 + self.packets.saturating_mul(per_packet);
        MonoMs(self.started.0 + budget.min(600_000))
    }
}
