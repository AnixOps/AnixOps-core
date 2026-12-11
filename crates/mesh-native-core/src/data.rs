//! V1 data datagrams (§4.1–§4.4 and §4.6).

mod endpoint;
mod replay;

use core::num::NonZeroU32;
use std::sync::Arc;

use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    admission::PendingConfirmation,
    handshake::SessionKeys,
    symmetric::{chachapoly_open, chachapoly_seal, noise_nonce},
    MonoMs, SecretBytes,
};

pub use endpoint::{EndpointChallenge, EndpointTracker};

use replay::ReplayWindow;

const HEADER_LEN: usize = 16;
const TAG_LEN: usize = 16;
const ENVELOPE_LEN: usize = HEADER_LEN + TAG_LEN;
const BODY_HEADER_LEN: usize = 3;
const DATA_OVERHEAD: usize = ENVELOPE_LEN + BODY_HEADER_LEN;

/// First counter value prohibited in either direction (§3.10).
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);

/// Default virtual interface MTU (§4.6).
pub const DEFAULT_VIRTUAL_MTU: usize = 1280;

/// Recognized v1 packet types (§4.1).
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketType {
    HandshakeInit = 1,
    HandshakeResp = 2,
    CookieReply = 3,
    Data = 4,
    Probe = 5,
    RegionProbe = 6,
    RegionProbeAck = 7,
    /// Valid only inside a forwarding frame.
    PathError = 8,
}

impl PacketType {
    pub fn from_byte(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::HandshakeInit),
            2 => Some(Self::HandshakeResp),
            3 => Some(Self::CookieReply),
            4 => Some(Self::Data),
            5 => Some(Self::Probe),
            6 => Some(Self::RegionProbe),
            7 => Some(Self::RegionProbeAck),
            8 => Some(Self::PathError),
            _ => None,
        }
    }
}

/// Unauthenticated routing fields. Use the session to authenticate the packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DataHeader {
    pub receiver_index: NonZeroU32,
    pub counter: u64,
}

impl DataHeader {
    pub fn parse(packet: &[u8]) -> Option<Self> {
        if packet.len() < ENVELOPE_LEN || packet[..4] != [PacketType::Data as u8, 0, 0, 0] {
            return None;
        }
        let receiver_index = NonZeroU32::new(u32::from_le_bytes(packet[4..8].try_into().ok()?))?;
        let counter = u64::from_le_bytes(packet[8..HEADER_LEN].try_into().ok()?);
        Some(Self {
            receiver_index,
            counter,
        })
    }

    fn encode(self) -> [u8; HEADER_LEN] {
        let mut header = [0; HEADER_LEN];
        header[0] = PacketType::Data as u8;
        header[4..8].copy_from_slice(&self.receiver_index.get().to_le_bytes());
        header[8..].copy_from_slice(&self.counter.to_le_bytes());
        header
    }
}

/// Packet contents. The upper layer validates IP and forwarding bodies and
/// handles control-message payloads and their processing budgets.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum DataPayload<'a> {
    Keepalive,
    Ip(&'a [u8]),
    Forward(&'a [u8]),
    Control(&'a [u8]),
}

impl<'a> DataPayload<'a> {
    fn body(self) -> Option<(u8, &'a [u8])> {
        match self {
            Self::Keepalive => None,
            Self::Ip(body) => Some((0, body)),
            Self::Forward(body) => Some((1, body)),
            Self::Control(body) => Some((2, body)),
        }
    }
}

/// Padding target for the plaintext, including its three-byte body header.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Padding {
    #[default]
    None,
    MultipleOf16,
    ToLength(u16),
}

impl Padding {
    fn target(self, length: usize) -> Option<usize> {
        match self {
            Self::None => Some(length),
            Self::MultipleOf16 => length.checked_next_multiple_of(16),
            Self::ToLength(target) if usize::from(target) >= length => Some(usize::from(target)),
            Self::ToLength(_) => None,
        }
    }
}

/// The local handshake role, which determines the key direction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataRole {
    Initiator,
    Responder,
}

/// A valid opened datagram. Its plaintext is cleared on drop.
pub struct Received {
    pub counter: u64,
    pub newest: bool,
    plaintext: Zeroizing<Vec<u8>>,
    body_start: usize,
    body_end: usize,
}

impl Received {
    pub fn payload(&self) -> DataPayload<'_> {
        let body = &self.plaintext[self.body_start..self.body_end];
        match self.plaintext.first() {
            Some(0) => DataPayload::Ip(body),
            Some(1) => DataPayload::Forward(body),
            Some(2) => DataPayload::Control(body),
            _ => DataPayload::Keepalive,
        }
    }
}

/// Owns the directional keys and monotonically advances the send counter.
/// Create this exactly once per fresh Split result. A responder may send only
/// after receiving its first authenticated and well-formed data packet.
pub struct DataSession {
    send_key: SecretBytes,
    receive_key: SecretBytes,
    local_index: NonZeroU32,
    remote_index: NonZeroU32,
    send_counter: u64,
    role: DataRole,
    send_enabled: bool,
    replay: ReplayWindow,
    owner: Option<Arc<u32>>,
    confirmation: Option<PendingConfirmation>,
}

impl ZeroizeOnDrop for DataSession {}

impl DataSession {
    pub fn new(
        keys: SessionKeys,
        role: DataRole,
        local_index: NonZeroU32,
        remote_index: NonZeroU32,
    ) -> Self {
        let SessionKeys {
            initiator_to_responder,
            responder_to_initiator,
        } = keys;
        let (send_key, receive_key) = match role {
            DataRole::Initiator => (initiator_to_responder, responder_to_initiator),
            DataRole::Responder => (responder_to_initiator, initiator_to_responder),
        };
        Self {
            send_key,
            receive_key,
            local_index,
            remote_index,
            send_counter: 0,
            role,
            send_enabled: role == DataRole::Initiator,
            replay: ReplayWindow::default(),
            owner: None,
            confirmation: None,
        }
    }

    pub(crate) fn from_handshake(
        local_index: u32,
        remote_index: u32,
        role: crate::session::Role,
        keys: SessionKeys,
        owner: Arc<u32>,
    ) -> Self {
        let role = match role {
            crate::session::Role::Initiator => DataRole::Initiator,
            crate::session::Role::Responder => DataRole::Responder,
        };
        let mut state = Self::new(
            keys,
            role,
            NonZeroU32::new(local_index).expect("validated handshake index"),
            NonZeroU32::new(remote_index).expect("validated handshake index"),
        );
        state.owner = Some(owner);
        state
    }

    pub(crate) fn set_confirmation(&mut self, confirmation: Option<PendingConfirmation>) {
        self.confirmation = confirmation;
    }

    pub(crate) fn take_confirmation(&mut self) -> Option<PendingConfirmation> {
        self.confirmation.take()
    }

    pub(crate) fn owner(&self) -> Option<&Arc<u32>> {
        self.owner.as_ref()
    }

    pub(crate) fn local_index(&self) -> NonZeroU32 {
        self.local_index
    }

    pub(crate) fn role(&self) -> DataRole {
        self.role
    }

    pub(crate) fn can_send(&self) -> bool {
        self.send_enabled
    }

    #[cfg(test)]
    pub(crate) fn set_send_counter(&mut self, counter: u64) {
        self.send_counter = counter;
    }

    /// Counter assigned to the next successfully sealed packet.
    pub fn send_counter(&self) -> u64 {
        self.send_counter
    }

    /// Seal a packet within the carrier's maximum protocol datagram length.
    /// Keepalives always use empty plaintext. For unpadded IP sends requiring
    /// a path MTU check and a usable limit on failure, use [Self::send_ip].
    pub fn send(
        &mut self,
        payload: DataPayload<'_>,
        padding: Padding,
        datagram_mtu: usize,
    ) -> Option<Vec<u8>> {
        if !self.send_enabled
            || self.confirmation.is_some()
            || self.send_counter >= REJECT_AFTER_MESSAGES
        {
            return None;
        }
        let mut plaintext = encode_payload(payload, padding, datagram_mtu)?;
        let header = DataHeader {
            receiver_index: self.remote_index,
            counter: self.send_counter,
        };
        let aad = header.encode();
        let tag = chachapoly_seal(
            self.send_key.as_array(),
            &noise_nonce(header.counter),
            &aad,
            &mut plaintext,
        )
        .ok()?;
        self.send_counter += 1;
        let mut packet = Vec::with_capacity(ENVELOPE_LEN + plaintext.len());
        packet.extend_from_slice(&aad);
        packet.extend_from_slice(&plaintext);
        packet.extend_from_slice(&tag);
        Some(packet)
    }

    /// Seal an unpadded inner IP packet using the selected path's budget. The
    /// wrapper and carrier are responsible for forwarding, ICMP, and MSS.
    pub fn send_ip(
        &mut self,
        packet: &[u8],
        inner: IpFamily,
        path: DataPath,
        datagram_mtu: usize,
    ) -> Result<Vec<u8>, IpSendError> {
        let overhead = path.overhead().ok_or(IpSendError::InvalidPath)?;
        let available = inner_ip_budget(datagram_mtu, overhead);
        if datagram_mtu < overhead || packet.len() > available || !supports_ip_mtu(inner, available)
        {
            return Err(IpSendError::Mtu { available });
        }
        self.send(DataPayload::Ip(packet), Padding::None, datagram_mtu)
            .ok_or(IpSendError::DatagramRejected)
    }

    /// Open a packet after its cheap structural and replay checks.
    /// All receive-side drops return None.
    pub fn receive(&mut self, packet: &[u8], datagram_mtu: usize) -> Option<Received> {
        if self.confirmation.is_some() || packet.len() > datagram_mtu {
            return None;
        }
        let header = DataHeader::parse(packet)?;
        if header.receiver_index != self.local_index
            || header.counter >= REJECT_AFTER_MESSAGES
            || !self.replay.can_accept(header.counter)
        {
            return None;
        }
        let tag_offset = packet.len() - TAG_LEN;
        let mut plaintext = Zeroizing::new(packet[HEADER_LEN..tag_offset].to_vec());
        chachapoly_open(
            self.receive_key.as_array(),
            &noise_nonce(header.counter),
            &packet[..HEADER_LEN],
            &mut plaintext,
            packet[tag_offset..].try_into().ok()?,
        )
        .ok()?;
        let newest = self.replay.accept(header.counter);
        let (body_start, body_end) = decode_payload(&plaintext)?;
        self.send_enabled = true;
        Some(Received {
            counter: header.counter,
            newest,
            plaintext,
            body_start,
            body_end,
        })
    }

    /// Open a packet from a direct carrier and process endpoint validation.
    /// Supply monotonic elapsed time and the host’s CSPRNG callback. Send a returned challenge directly to the candidate endpoint.
    pub fn receive_from<A: Copy + Eq>(
        &mut self,
        packet: &[u8],
        datagram_mtu: usize,
        endpoints: &mut EndpointTracker<A>,
        source: A,
        now: MonoMs,
        entropy: &mut dyn FnMut(&mut [u8]),
    ) -> Option<(Received, Option<EndpointChallenge<A>>)> {
        let received = self.receive(packet, datagram_mtu)?;
        let challenge = endpoints.observe(&received, source, now, entropy);
        Some((received, challenge))
    }
}

fn encode_payload(
    payload: DataPayload<'_>,
    padding: Padding,
    datagram_mtu: usize,
) -> Option<Zeroizing<Vec<u8>>> {
    let limit = datagram_mtu.checked_sub(ENVELOPE_LEN)?;
    let Some((kind, body)) = payload.body() else {
        return Some(Zeroizing::new(Vec::new()));
    };
    let body_len = u16::try_from(body.len()).ok()?;
    let target = padding.target(BODY_HEADER_LEN + body.len())?;
    if target > limit {
        return None;
    }

    let mut plaintext = Zeroizing::new(vec![0; target]);
    plaintext[0] = kind;
    plaintext[1..BODY_HEADER_LEN].copy_from_slice(&body_len.to_le_bytes());
    plaintext[BODY_HEADER_LEN..BODY_HEADER_LEN + body.len()].copy_from_slice(body);
    Some(plaintext)
}

fn decode_payload(plaintext: &[u8]) -> Option<(usize, usize)> {
    if plaintext.is_empty() {
        return Some((0, 0));
    }
    let [kind, lo, hi, rest @ ..] = plaintext else {
        return None;
    };
    let len = usize::from(u16::from_le_bytes([*lo, *hi]));
    let (_, padding) = rest.split_at_checked(len)?;
    if *kind > 2 || padding.iter().any(|b| *b != 0) {
        return None;
    }
    Some((BODY_HEADER_LEN, BODY_HEADER_LEN + len))
}

/// Datagram wrapping described by the path (§4.6).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataPath {
    Direct,
    Relayed { waypoints: u8 },
}

impl DataPath {
    fn overhead(self) -> Option<usize> {
        match self {
            Self::Direct => Some(DATA_OVERHEAD),
            Self::Relayed { waypoints } if waypoints <= 6 => {
                Some(DATA_OVERHEAD * 2 + 12 + usize::from(waypoints) * 4)
            }
            Self::Relayed { .. } => None,
        }
    }
}

/// Local IP send failure. The host can use the MTU value for ICMP/MSS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpSendError {
    InvalidPath,
    Mtu { available: usize },
    DatagramRejected,
}

/// IP family of the inner packet or the outer UDP transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpFamily {
    V4,
    V6,
}

/// Convert an IP path MTU to a UDP protocol datagram budget without an outer coat.
pub fn udp_datagram_mtu(path_mtu: usize, outer: IpFamily) -> Option<usize> {
    path_mtu.checked_sub(match outer {
        IpFamily::V4 => 28,
        IpFamily::V6 => 48,
    })
}

/// The maximum unpadded inner IP length. The carrier has already accounted for
/// its own overhead when reporting the protocol datagram MTU.
pub fn inner_ip_mtu(datagram_mtu: usize, path: DataPath, inner: IpFamily) -> Option<usize> {
    let overhead = path.overhead()?;
    let mtu = inner_ip_budget(datagram_mtu, overhead);
    (datagram_mtu >= overhead && supports_ip_mtu(inner, mtu)).then_some(mtu)
}

fn supports_ip_mtu(inner: IpFamily, mtu: usize) -> bool {
    inner == IpFamily::V4 || mtu >= 1280
}

fn inner_ip_budget(datagram_mtu: usize, overhead: usize) -> usize {
    datagram_mtu
        .saturating_sub(overhead)
        .min(usize::from(u16::MAX) - (overhead - DATA_OVERHEAD))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn final_send_counter_is_used_once_and_never_wraps() {
        let keys = SessionKeys {
            initiator_to_responder: SecretBytes::from_ref(&[1; 32]),
            responder_to_initiator: SecretBytes::from_ref(&[2; 32]),
        };
        let mut session = DataSession::new(
            keys,
            DataRole::Initiator,
            NonZeroU32::MIN,
            NonZeroU32::new(2).unwrap(),
        );
        session.send_counter = REJECT_AFTER_MESSAGES - 1;
        assert!(session
            .send(DataPayload::Keepalive, Padding::None, 31)
            .is_none());
        assert_eq!(session.send_counter(), REJECT_AFTER_MESSAGES - 1);

        let packet = session
            .send(DataPayload::Keepalive, Padding::None, 32)
            .unwrap();
        assert_eq!(
            DataHeader::parse(&packet).unwrap().counter,
            REJECT_AFTER_MESSAGES - 1
        );
        assert!(session
            .send(DataPayload::Keepalive, Padding::None, 32)
            .is_none());
        assert_eq!(session.send_counter(), REJECT_AFTER_MESSAGES);
    }
}
