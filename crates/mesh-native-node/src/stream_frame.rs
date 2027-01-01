//! Length-prefixed frames on a TCP stream (§7.2 point 1), without any I/O.

use std::sync::Arc;

/// The largest frame of anything but a handshake message.
pub(crate) const MAX_FRAME: usize = 2048;
/// The largest frame of a handshake message, and the size of its buffer.
pub(crate) const MAX_HANDSHAKE_FRAME: usize = 2200;

/// The pool that authenticated connections borrow handshake buffers from. The
/// count follows the leases, so a dropped connection returns its block.
pub(crate) struct BorrowPool {
    leases: Arc<()>,
    limit: usize,
}

impl BorrowPool {
    pub fn new(limit: usize) -> Self {
        Self {
            leases: Arc::new(()),
            limit,
        }
    }

    fn borrow(&self) -> Option<Lease> {
        (Arc::strong_count(&self.leases) <= self.limit).then(|| Lease {
            _held: Arc::clone(&self.leases),
        })
    }
}

pub(crate) struct Lease {
    _held: Arc<()>,
}

/// One whole frame. A borrowed block goes back when it is dropped.
pub(crate) struct Frame {
    pub data: Vec<u8>,
    _lease: Option<Lease>,
}

pub(crate) enum Step {
    /// All input is consumed and no frame is complete.
    More,
    Frame(Frame),
    /// A large frame was read and thrown away for want of a buffer.
    Discarded,
    /// The connection has to be closed.
    Violation,
}

enum State {
    Length {
        bytes: [u8; 2],
        have: usize,
    },
    /// A large frame of this length, before its packet type.
    Kind(usize),
    Body {
        len: usize,
        data: Vec<u8>,
        lease: Option<Lease>,
    },
    Skip(usize),
}

const START: State = State::Length {
    bytes: [0; 2],
    have: 0,
};

/// The receiving half of one connection.
pub(crate) struct Decoder {
    state: State,
}

impl Default for Decoder {
    fn default() -> Self {
        Self { state: START }
    }
}

fn body(len: usize, lease: Option<Lease>) -> State {
    State::Body {
        len,
        data: Vec::with_capacity(len),
        lease,
    }
}

impl Decoder {
    /// A frame above [`MAX_FRAME`] is under way; it has a deadline.
    pub fn large_pending(&self) -> bool {
        match &self.state {
            State::Length { .. } => false,
            State::Kind(_) | State::Skip(_) => true,
            State::Body { len, .. } => *len > MAX_FRAME,
        }
    }

    /// Consumes input up to the next outcome. `authenticated` says whether the
    /// connection has a session: then large frames need a block of `pool`,
    /// otherwise the connection uses a buffer of its own.
    pub fn next(&mut self, input: &mut &[u8], authenticated: bool, pool: &BorrowPool) -> Step {
        loop {
            match &mut self.state {
                State::Length { bytes, have } => {
                    while *have < 2 {
                        let Some((&byte, rest)) = input.split_first() else {
                            return Step::More;
                        };
                        bytes[*have] = byte;
                        *have += 1;
                        *input = rest;
                    }
                    let len = usize::from(u16::from_le_bytes(*bytes));
                    if len == 0 || len > MAX_HANDSHAKE_FRAME {
                        return Step::Violation;
                    }
                    self.state = if len > MAX_FRAME {
                        State::Kind(len)
                    } else {
                        body(len, None)
                    };
                }
                State::Kind(len) => {
                    let len = *len;
                    let Some(&kind) = input.first() else {
                        return Step::More;
                    };
                    // Only handshake messages are this large.
                    if !matches!(kind, 1 | 2) {
                        return Step::Violation;
                    }
                    self.state = match authenticated.then(|| pool.borrow()) {
                        None => body(len, None),
                        Some(Some(lease)) => body(len, Some(lease)),
                        Some(None) => State::Skip(len),
                    };
                }
                State::Body { len, data, lease } => {
                    let take = (*len - data.len()).min(input.len());
                    data.extend_from_slice(&input[..take]);
                    *input = &input[take..];
                    if data.len() < *len {
                        return Step::More;
                    }
                    let frame = Frame {
                        data: std::mem::take(data),
                        _lease: lease.take(),
                    };
                    self.state = START;
                    return Step::Frame(frame);
                }
                State::Skip(left) => {
                    let take = (*left).min(input.len());
                    *left -= take;
                    *input = &input[take..];
                    if *left > 0 {
                        return Step::More;
                    }
                    self.state = START;
                    return Step::Discarded;
                }
            }
        }
    }
}

/// Prefixes one protocol packet with its length. `None` if no peer may
/// receive a packet of this size and type.
pub(crate) fn encode(packet: &[u8]) -> Option<Vec<u8>> {
    let limit = match packet.first()? {
        1 | 2 => MAX_HANDSHAKE_FRAME,
        _ => MAX_FRAME,
    };
    let len = u16::try_from(packet.len())
        .ok()
        .filter(|_| packet.len() <= limit)?;
    let mut frame = Vec::with_capacity(2 + packet.len());
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(packet);
    Some(frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire(len: usize, kind: u8) -> Vec<u8> {
        let mut wire = u16::try_from(len).unwrap().to_le_bytes().to_vec();
        wire.resize(2 + len, kind);
        wire
    }

    fn frame_of(step: Step) -> Option<Vec<u8>> {
        match step {
            Step::Frame(frame) => Some(frame.data),
            _ => None,
        }
    }

    #[test]
    fn frames_survive_any_split_of_the_stream() {
        let pool = BorrowPool::new(1);
        let mut stream = wire(5, 4);
        stream.extend(wire(2120, 1));
        stream.extend(wire(1, 4));
        for chunk in [1, 3, 7, 4000] {
            let mut decoder = Decoder::default();
            let mut seen = Vec::new();
            for mut part in stream.chunks(chunk) {
                loop {
                    match decoder.next(&mut part, false, &pool) {
                        Step::More => break,
                        step => seen.push(frame_of(step).unwrap().len()),
                    }
                }
            }
            assert_eq!(seen, vec![5, 2120, 1], "chunk {chunk}");
        }
    }

    #[test]
    fn lengths_and_large_types_out_of_range_are_violations() {
        let pool = BorrowPool::new(1);
        for bad in [
            vec![0, 0],
            2201_u16.to_le_bytes().to_vec(),
            [&2049_u16.to_le_bytes()[..], &[4]].concat(),
            [&2200_u16.to_le_bytes()[..], &[3]].concat(),
        ] {
            let mut input = &bad[..];
            let step = Decoder::default().next(&mut input, true, &pool);
            assert!(matches!(step, Step::Violation), "{bad:?}");
        }
        for (len, kind) in [(2048, 4), (2200, 1), (2049, 2)] {
            let wire = wire(len, kind);
            let mut input = &wire[..];
            let step = Decoder::default().next(&mut input, false, &pool);
            assert_eq!(frame_of(step).map(|data| data.len()), Some(len));
        }
    }

    #[test]
    fn authenticated_connections_share_the_borrow_pool() {
        let pool = BorrowPool::new(1);
        let large = wire(2100, 1);
        let mut first = Decoder::default();
        let mut start = &large[..10];
        assert!(matches!(first.next(&mut start, true, &pool), Step::More));
        assert!(first.large_pending());
        // No block is left: the frame is read, dropped, and the stream goes on.
        let mut second = Decoder::default();
        let mut input = &large[..];
        assert!(matches!(
            second.next(&mut input, true, &pool),
            Step::Discarded
        ));
        let small = wire(3, 4);
        let mut input = &small[..];
        assert!(matches!(
            second.next(&mut input, true, &pool),
            Step::Frame(_)
        ));
        // A dropped connection returns its block.
        drop(first);
        let mut input = &large[..];
        assert!(matches!(
            second.next(&mut input, true, &pool),
            Step::Frame(_)
        ));
    }

    #[test]
    fn only_handshake_packets_may_exceed_the_data_limit() {
        assert!(encode(&[]).is_none());
        assert!(encode(&[4; 2049]).is_none());
        assert!(encode(&[1; 2201]).is_none());
        assert_eq!(encode(&[1; 2120]).map(|frame| frame.len()), Some(2122));
    }
}
