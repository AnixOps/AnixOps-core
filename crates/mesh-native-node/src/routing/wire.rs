//! Byte forms of the routing control messages (§§10.2, 10.3 and 10.9). All
//! integers are little-endian.

use mesh_native_graph::Prefix;

use super::announce::{Announcement, Subject};

const LINK_PROBE: u8 = 0x01;
const LINK_PROBE_ACK: u8 = 0x02;
const ROUTE_UPDATE: u8 = 0x10;
const ROUTE_REQUEST: u8 = 0x11;
const SEQNO_REQUEST: u8 = 0x12;
const TRACE_REQ: u8 = 0x25;
const TRACE_RESP: u8 = 0x26;

/// Largest body of one update message (§10.3).
pub(super) const MAX_UPDATE: usize = 1_100;
pub(super) const UPDATE_HEADER: usize = 6;
pub(super) const MAX_ITEMS: usize = 100;
pub(super) const MAX_REQUESTED: usize = 64;
pub(super) const MAX_TRACED: usize = 16;

/// One routing entry of an update.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Item {
    /// Kind 1.
    Node {
        seqno: u16,
        metric: u16,
        hops: u8,
        node: u32,
    },
    /// Kind 2.
    Summary {
        seqno: u16,
        metric: u16,
        hops: u8,
        origin: u32,
        prefix: Prefix,
    },
    /// Kinds 3 and 4.
    Announce(Announcement),
}

impl Item {
    /// Bytes this item takes in an update.
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::Node { .. } => 10,
            Self::Summary { .. } => 28,
            Self::Announce(announcement) => match announcement.subject {
                Subject::Node { .. } => 91,
                Subject::Summary(_) => 93,
            },
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Node {
                seqno,
                metric,
                hops,
                node,
            } => {
                out.push(1);
                put_route(out, *seqno, *metric, *hops);
                out.extend_from_slice(&node.to_le_bytes());
            }
            Self::Summary {
                seqno,
                metric,
                hops,
                origin,
                prefix,
            } => {
                out.push(2);
                put_route(out, *seqno, *metric, *hops);
                out.extend_from_slice(&origin.to_le_bytes());
                out.extend_from_slice(&prefix.encode());
            }
            Self::Announce(announcement) => announcement.encode(out),
        }
    }

    fn decode(reader: &mut Reader<'_>) -> Option<Self> {
        match reader.u8()? {
            1 => Some(Self::Node {
                seqno: reader.u16()?,
                metric: reader.u16()?,
                hops: reader.u8()?,
                node: reader.u32()?,
            }),
            2 => Some(Self::Summary {
                seqno: reader.u16()?,
                metric: reader.u16()?,
                hops: reader.u8()?,
                origin: reader.u32()?,
                prefix: reader.prefix()?,
            }),
            kind @ (3 | 4) => Announcement::decode(kind, reader).map(Self::Announce),
            _ => None,
        }
    }
}

fn put_route(out: &mut Vec<u8>, seqno: u16, metric: u16, hops: u8) {
    out.extend_from_slice(&seqno.to_le_bytes());
    out.extend_from_slice(&metric.to_le_bytes());
    out.push(hops);
}

/// RouteUpdate (0x10).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Update {
    /// Part of a full update sequence.
    pub full: bool,
    /// The last message of that sequence.
    pub last: bool,
    pub interval_s: u16,
    pub items: Vec<Item>,
}

/// TraceReq (0x25).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Trace {
    pub trace_id: u32,
    pub origin: u32,
    pub target: u32,
    pub ttl: u8,
    /// Nodes passed so far.
    pub nodes: Vec<u32>,
}

/// Every control message of this layer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Message {
    Probe {
        seq: u32,
        tx_us: u64,
    },
    ProbeAck {
        seq: u32,
        tx_us: u64,
        load: u8,
        transit: bool,
    },
    Update(Update),
    Request {
        summaries: bool,
        announcements: bool,
        nodes: Vec<u32>,
    },
    SeqnoRequest {
        node: u32,
        seqno: u16,
        hop_count: u8,
    },
    TraceReq(Trace),
    TraceResp {
        trace_id: u32,
        origin: u32,
        nodes: Vec<u32>,
    },
}

impl Message {
    /// The messages of §10.3, which a paused session may not send.
    pub(super) fn is_route_exchange(&self) -> bool {
        matches!(
            self,
            Self::Update(_) | Self::Request { .. } | Self::SeqnoRequest { .. }
        )
    }

    /// `None` for anything that is not exactly one well formed message.
    pub fn decode(body: &[u8]) -> Option<Self> {
        let mut reader = Reader(body);
        let message = match reader.u8()? {
            LINK_PROBE => Self::Probe {
                seq: reader.u32()?,
                tx_us: reader.u64()?,
            },
            LINK_PROBE_ACK => decode_ack(&mut reader)?,
            ROUTE_UPDATE => {
                if body.len() > MAX_UPDATE {
                    return None;
                }
                Self::Update(decode_update(&mut reader)?)
            }
            ROUTE_REQUEST => decode_request(&mut reader)?,
            SEQNO_REQUEST => Self::SeqnoRequest {
                node: reader.u32()?,
                seqno: reader.u16()?,
                hop_count: reader.u8()?,
            },
            TRACE_REQ => Self::TraceReq(Trace {
                trace_id: reader.u32()?,
                origin: reader.u32()?,
                target: reader.u32()?,
                ttl: reader.u8()?,
                nodes: reader.nodes(MAX_TRACED)?,
            }),
            TRACE_RESP => Self::TraceResp {
                trace_id: reader.u32()?,
                origin: reader.u32()?,
                nodes: reader.nodes(MAX_TRACED)?,
            },
            _ => return None,
        };
        reader.0.is_empty().then_some(message)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Probe { seq, tx_us } => put_probe(&mut out, LINK_PROBE, *seq, *tx_us),
            Self::ProbeAck {
                seq,
                tx_us,
                load,
                transit,
            } => {
                put_probe(&mut out, LINK_PROBE_ACK, *seq, *tx_us);
                out.extend_from_slice(&[*load, u8::from(*transit)]);
            }
            Self::Update(update) => encode_update(&mut out, update),
            Self::Request {
                summaries,
                announcements,
                nodes,
            } => {
                let flags = u8::from(*summaries) | (u8::from(*announcements) << 1);
                out.extend_from_slice(&[ROUTE_REQUEST, flags]);
                put_nodes(&mut out, nodes, MAX_REQUESTED);
            }
            Self::SeqnoRequest {
                node,
                seqno,
                hop_count,
            } => {
                out.push(SEQNO_REQUEST);
                out.extend_from_slice(&node.to_le_bytes());
                out.extend_from_slice(&seqno.to_le_bytes());
                out.push(*hop_count);
            }
            Self::TraceReq(trace) => {
                out.push(TRACE_REQ);
                for field in [trace.trace_id, trace.origin, trace.target] {
                    out.extend_from_slice(&field.to_le_bytes());
                }
                out.push(trace.ttl);
                put_nodes(&mut out, &trace.nodes, MAX_TRACED);
            }
            Self::TraceResp {
                trace_id,
                origin,
                nodes,
            } => {
                out.push(TRACE_RESP);
                out.extend_from_slice(&trace_id.to_le_bytes());
                out.extend_from_slice(&origin.to_le_bytes());
                put_nodes(&mut out, nodes, MAX_TRACED);
            }
        }
        out
    }
}

fn decode_ack(reader: &mut Reader<'_>) -> Option<Message> {
    let seq = reader.u32()?;
    let tx_us = reader.u64()?;
    let load = reader.u8()?;
    let flags = reader.u8()?;
    (load <= 100).then_some(Message::ProbeAck {
        seq,
        tx_us,
        load,
        transit: flags & 1 != 0,
    })
}

fn decode_update(reader: &mut Reader<'_>) -> Option<Update> {
    let flags = reader.u8()?;
    let interval_s = reader.u16()?;
    let count = usize::from(reader.u16()?);
    if count > MAX_ITEMS {
        return None;
    }
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        items.push(Item::decode(reader)?);
    }
    Some(Update {
        full: flags & 1 != 0,
        last: flags & 2 != 0,
        interval_s,
        items,
    })
}

fn decode_request(reader: &mut Reader<'_>) -> Option<Message> {
    let flags = reader.u8()?;
    let nodes = reader.nodes(MAX_REQUESTED)?;
    Some(Message::Request {
        summaries: flags & 1 != 0,
        announcements: flags & 2 != 0,
        nodes,
    })
}

fn put_probe(out: &mut Vec<u8>, kind: u8, seq: u32, tx_us: u64) {
    out.push(kind);
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&tx_us.to_le_bytes());
}

fn put_nodes(out: &mut Vec<u8>, nodes: &[u32], max: usize) {
    let nodes = &nodes[..nodes.len().min(max)];
    out.push(nodes.len() as u8);
    for node in nodes {
        out.extend_from_slice(&node.to_le_bytes());
    }
}

fn encode_update(out: &mut Vec<u8>, update: &Update) {
    let flags = u8::from(update.full) | (u8::from(update.last) << 1);
    out.extend_from_slice(&[ROUTE_UPDATE, flags]);
    out.extend_from_slice(&update.interval_s.to_le_bytes());
    out.extend_from_slice(&(update.items.len() as u16).to_le_bytes());
    for item in &update.items {
        item.encode(out);
    }
}

/// Bounds-checked reading; `None` once the input runs out.
pub(super) struct Reader<'a>(pub(super) &'a [u8]);

impl Reader<'_> {
    pub(super) fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (field, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*field)
    }

    pub(super) fn u8(&mut self) -> Option<u8> {
        self.array().map(|[byte]| byte)
    }

    pub(super) fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_le_bytes)
    }

    pub(super) fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_le_bytes)
    }

    pub(super) fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_le_bytes)
    }

    pub(super) fn prefix(&mut self) -> Option<Prefix> {
        Prefix::decode(&self.array()?).ok()
    }

    fn nodes(&mut self, max: usize) -> Option<Vec<u32>> {
        let count = usize::from(self.u8()?);
        if count > max {
            return None;
        }
        (0..count).map(|_| self.u32()).collect()
    }
}
