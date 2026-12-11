//! Handshake envelopes and fragment sizing (specification §§3.2 and 7.2).

mod reassembly;

pub use reassembly::{Complete, ReassemblyPool, Receive};
use subtle::ConstantTimeEq;

const HEADER_LEN: usize = 16;
const TAG_LEN: usize = 16;
const OVERHEAD: usize = HEADER_LEN + 2 * TAG_LEN;
const MAX_FRAGMENTS: usize = 3;
const MIN_FRAGMENT_DATA: usize = 691;

/// The transport budget for a handshake packet, excluding any TCP length prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Carrier {
    /// Maximum protocol datagram length reported by the carrier.
    Datagram {
        mtu: usize,
    },
    Forwarded,
    Tcp,
}

impl Carrier {
    fn max_data(self) -> Option<usize> {
        let max = match self {
            Self::Datagram { mtu } => mtu.checked_sub(OVERHEAD)?.min(1152),
            Self::Forwarded => 960,
            Self::Tcp => 2072,
        };
        (max >= MIN_FRAGMENT_DATA).then_some(max)
    }
}

/// Handshake message type in the outer envelope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MessageKind {
    Init = 1,
    Response = 2,
}

impl MessageKind {
    fn body_overhead(self) -> usize {
        match self {
            Self::Init => 1326,
            Self::Response => 1174,
        }
    }

    /// Check the exact wire length against the certificate length after payload decryption.
    pub fn matches_certificate_len(self, total_len: usize, cert_len: usize) -> bool {
        (204..=746).contains(&cert_len) && total_len == self.body_overhead() + cert_len
    }

    fn in_range(self, total_len: usize) -> bool {
        let overhead = self.body_overhead();
        (overhead + 204..=overhead + 746).contains(&total_len)
    }

    fn valid_indices(self, sender: u32, receiver: u32) -> bool {
        sender != 0 && (receiver == 0) == (self == Self::Init)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct MessageHeader {
    kind: MessageKind,
    sender: u32,
    receiver: u32,
    len: u16,
    count: u8,
}

/// A borrowed, structurally validated handshake fragment. Authentication is separate.
pub struct Fragment<'a> {
    wire: &'a [u8],
    data: &'a [u8],
    mac1: &'a [u8; TAG_LEN],
    mac2: &'a [u8; TAG_LEN],
    header: MessageHeader,
    index: u8,
    offset: u16,
}

impl<'a> Fragment<'a> {
    /// Parse an untrusted protocol packet without allocating or copying its payload.
    pub fn parse(wire: &'a [u8], carrier: Carrier) -> Option<Self> {
        let data_len = wire.len().checked_sub(OVERHEAD)?;
        let max_data = carrier.max_data()?;
        let kind = match wire[0] {
            1 => MessageKind::Init,
            2 => MessageKind::Response,
            _ => return None,
        };
        let index = wire[1];
        let count = wire[2];
        let sender = u32::from_le_bytes(wire[4..8].try_into().ok()?);
        let receiver = u32::from_le_bytes(wire[8..12].try_into().ok()?);
        let len = u16::from_le_bytes(wire[12..14].try_into().ok()?);
        let offset = u16::from_le_bytes(wire[14..16].try_into().ok()?);
        let total_len = usize::from(len);
        if wire[3] != 0
            || usize::from(count) > MAX_FRAGMENTS
            || index >= count
            || !kind.valid_indices(sender, receiver)
            || !kind.in_range(total_len)
            || !(1..=max_data).contains(&data_len)
            || usize::from(offset) + data_len > total_len
        {
            return None;
        }
        let data_end = HEADER_LEN + data_len;
        let mac1: &[u8; TAG_LEN] = wire[data_end..data_end + TAG_LEN].try_into().ok()?;
        let mac2: &[u8; TAG_LEN] = wire[data_end + TAG_LEN..].try_into().ok()?;
        if total_len > usize::from(count) * max_data
            || !valid_split(carrier, count, index, data_len, total_len, mac2)
        {
            return None;
        }
        Some(Self {
            wire,
            data: &wire[HEADER_LEN..data_end],
            mac1,
            mac2,
            header: MessageHeader {
                kind,
                sender,
                receiver,
                len,
                count,
            },
            index,
            offset,
        })
    }

    pub fn kind(&self) -> MessageKind {
        self.header.kind
    }

    pub fn sender_index(&self) -> u32 {
        self.header.sender
    }

    pub fn receiver_index(&self) -> u32 {
        self.header.receiver
    }

    pub fn frag_idx(&self) -> u8 {
        self.index
    }

    pub fn frag_count(&self) -> u8 {
        self.header.count
    }

    pub fn total_len(&self) -> usize {
        usize::from(self.header.len)
    }

    pub fn frag_offset(&self) -> usize {
        usize::from(self.offset)
    }

    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    pub fn wire(&self) -> &'a [u8] {
        self.wire
    }

    pub fn mac1_input(&self) -> &'a [u8] {
        &self.wire[..HEADER_LEN + self.data.len()]
    }

    pub fn mac2_input(&self) -> &'a [u8] {
        &self.wire[..HEADER_LEN + self.data.len() + TAG_LEN]
    }

    pub fn mac1(&self) -> &'a [u8; TAG_LEN] {
        self.mac1
    }

    pub fn mac2(&self) -> &'a [u8; TAG_LEN] {
        self.mac2
    }

    /// Accept a fragment only after the caller checks MAC1 against an accepted local key.
    pub fn authenticate(
        self,
        verify_mac1: impl FnOnce(&Self) -> bool,
    ) -> Option<AuthenticatedFragment<'a>> {
        self.authenticate_with(|fragment| verify_mac1(fragment).then_some(()))
            .map(|(fragment, ())| fragment)
    }

    pub(crate) fn authenticate_with<T>(
        self,
        verify_mac1: impl FnOnce(&Self) -> Option<T>,
    ) -> Option<(AuthenticatedFragment<'a>, T)> {
        let verified = verify_mac1(&self)?;
        Some((AuthenticatedFragment(self), verified))
    }
}

fn valid_split(
    carrier: Carrier,
    count: u8,
    index: u8,
    data_len: usize,
    total_len: usize,
    mac2: &[u8; TAG_LEN],
) -> bool {
    if carrier == Carrier::Tcp {
        return count == 1 && data_len == total_len && bool::from(mac2.ct_eq(&[0; TAG_LEN]));
    }
    count >= 2 && (index == count - 1 || data_len >= MIN_FRAGMENT_DATA)
}

/// A fragment whose MAC1 the caller has verified.
pub struct AuthenticatedFragment<'a>(Fragment<'a>);

/// Sender-side fragments in increasing index order.
pub struct Fragments<'a> {
    header: MessageHeader,
    chunks: core::slice::Chunks<'a, u8>,
    index: u8,
    offset: usize,
    allow_mac2: bool,
}

impl<'a> Fragments<'a> {
    pub fn new(
        kind: MessageKind,
        sender: u32,
        receiver: u32,
        message: &'a [u8],
        carrier: Carrier,
    ) -> Option<Self> {
        if !kind.in_range(message.len()) || !kind.valid_indices(sender, receiver) {
            return None;
        }
        let chunks = message.chunks(carrier.max_data()?);
        Some(Self {
            header: MessageHeader {
                kind,
                sender,
                receiver,
                len: message.len().try_into().ok()?,
                count: chunks.len().try_into().ok()?,
            },
            chunks,
            index: 0,
            offset: 0,
            allow_mac2: kind == MessageKind::Init && carrier != Carrier::Tcp,
        })
    }
}

impl<'a> Iterator for Fragments<'a> {
    type Item = OutgoingFragment<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let data = self.chunks.next()?;
        let fragment = OutgoingFragment {
            header: self.header,
            index: self.index,
            offset: self.offset.try_into().ok()?,
            data,
            allow_mac2: self.allow_mac2,
        };
        self.index += 1;
        self.offset += data.len();
        Some(fragment)
    }
}

/// One outgoing fragment with MAC inputs formed from the bytes written to the wire.
pub struct OutgoingFragment<'a> {
    header: MessageHeader,
    index: u8,
    offset: u16,
    data: &'a [u8],
    allow_mac2: bool,
}

impl OutgoingFragment<'_> {
    /// Write the fragment to caller-owned memory. Supply an all-zero MAC2 when no cookie is used.
    /// The MAC2 callback is skipped for TCP and message 2.
    pub fn write<'a>(
        &self,
        output: &'a mut [u8],
        mac1: impl FnOnce(&[u8]) -> [u8; TAG_LEN],
        mac2: impl FnOnce(&[u8]) -> [u8; TAG_LEN],
    ) -> Option<&'a [u8]> {
        let frame = output.get_mut(..OVERHEAD + self.data.len())?;
        let (mac2_input, second_tag) = frame.split_at_mut(frame.len() - TAG_LEN);
        let (mac1_input, first_tag) = mac2_input.split_at_mut(HEADER_LEN + self.data.len());
        mac1_input[..4].copy_from_slice(&[
            self.header.kind as u8,
            self.index,
            self.header.count,
            0,
        ]);
        mac1_input[4..8].copy_from_slice(&self.header.sender.to_le_bytes());
        mac1_input[8..12].copy_from_slice(&self.header.receiver.to_le_bytes());
        mac1_input[12..14].copy_from_slice(&self.header.len.to_le_bytes());
        mac1_input[14..16].copy_from_slice(&self.offset.to_le_bytes());
        mac1_input[HEADER_LEN..].copy_from_slice(self.data);
        first_tag.copy_from_slice(&mac1(mac1_input));
        if self.allow_mac2 {
            second_tag.copy_from_slice(&mac2(mac2_input));
        } else {
            second_tag.fill(0);
        }
        Some(frame)
    }
}

/// Classify a TCP frame length before reading its payload (specification §7.2).
/// `None` means close the connection. A large frame is legal only for a handshake type.
pub fn tcp_frame_limit(frame_len: u16, first_byte: Option<u8>) -> Option<()> {
    match frame_len {
        1..=2048 => Some(()),
        2049..=2200 if first_byte.is_none_or(|kind| matches!(kind, 1 | 2)) => Some(()),
        _ => None,
    }
}
