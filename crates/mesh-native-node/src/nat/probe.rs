//! The sessionless probe message, packet type 5 (§8.1).

use std::net::SocketAddr;

use mesh_native_core::symmetric::{chachapoly_open, chachapoly_seal};
use mesh_native_core::SecretBytes;

use super::wire::{address, array, hkdf, put_address, ADDRESS_LEN};

const TYPE: u8 = 5;
const HEADER: usize = 20;
const TAG: usize = 16;
/// `kind`, `tx_id`, `time_ms`, address and `pad_len`.
const PLAINTEXT: usize = 1 + 8 + 8 + ADDRESS_LEN + 2;
/// Ping and Pong are of the same length without padding.
pub const PROBE_LEN: usize = HEADER + PLAINTEXT + TAG;
/// Padding a receiver still accepts.
const MAX_PADDING: usize = 1_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeKind {
    Ping = 1,
    Pong = 2,
    /// The one supplementary ping; it is answered and never supplemented.
    Supplement = 3,
}

/// The plaintext of a probe. `observed` is set in a Pong only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Probe {
    pub kind: ProbeKind,
    pub tx_id: u64,
    pub time_ms: u64,
    pub observed: Option<SocketAddr>,
}

/// The key of one direction in one hourly epoch.
pub struct ProbeKey(SecretBytes);

impl ProbeKey {
    /// `dh` is the static-static X25519 of both ends.
    pub fn derive(dh: &[u8; 32], network_id: &[u8; 16], from: u32, to: u32, epoch: u64) -> Self {
        Self(hkdf(
            network_id,
            dh,
            &[
                b"mesh-native/1 probe\0",
                &from.to_le_bytes(),
                &to.to_le_bytes(),
                &epoch.to_le_bytes(),
            ],
        ))
    }
}

impl Probe {
    pub fn encode(&self, key: &ProbeKey, sender: u32, nonce: [u8; 12]) -> Option<Vec<u8>> {
        let mut packet = Vec::with_capacity(PROBE_LEN);
        packet.extend_from_slice(&[TYPE, 0, 0, 0]);
        packet.extend_from_slice(&sender.to_le_bytes());
        packet.extend_from_slice(&nonce);
        packet.push(self.kind as u8);
        packet.extend_from_slice(&self.tx_id.to_le_bytes());
        packet.extend_from_slice(&self.time_ms.to_le_bytes());
        match self.observed {
            Some(observed) => put_address(&mut packet, observed),
            None => packet.extend_from_slice(&[0; ADDRESS_LEN]),
        }
        packet.extend_from_slice(&0_u16.to_le_bytes());
        let (header, body) = packet.split_at_mut(HEADER);
        let tag = chachapoly_seal(key.0.as_array(), &nonce, header, body).ok()?;
        packet.extend_from_slice(&tag);
        Some(packet)
    }

    /// The claimed sender and the nonce, before any cryptography.
    pub fn header(packet: &[u8]) -> Option<(u32, [u8; 12])> {
        if !(PROBE_LEN..=PROBE_LEN + MAX_PADDING).contains(&packet.len()) {
            return None;
        }
        if packet.get(..4)? != [TYPE, 0, 0, 0] {
            return None;
        }
        Some((u32::from_le_bytes(array(packet, 4)?), array(packet, 8)?))
    }

    /// `None` unless the packet authenticates under `key` and is well formed.
    pub fn decode(packet: &[u8], key: &ProbeKey) -> Option<Self> {
        let (_, nonce) = Self::header(packet)?;
        let end = packet.len().checked_sub(TAG)?;
        let tag: [u8; TAG] = array(packet, end)?;
        let mut body = packet.get(HEADER..end)?.to_vec();
        chachapoly_open(key.0.as_array(), &nonce, &packet[..HEADER], &mut body, &tag).ok()?;
        let padding = usize::from(u16::from_le_bytes(array(&body, PLAINTEXT - 2)?));
        if body.len() != PLAINTEXT + padding || body[PLAINTEXT..].iter().any(|&byte| byte != 0) {
            return None;
        }
        let kind = match body[0] {
            1 => ProbeKind::Ping,
            2 => ProbeKind::Pong,
            3 => ProbeKind::Supplement,
            _ => return None,
        };
        let field = body.get(17..17 + ADDRESS_LEN)?;
        let observed = match kind {
            ProbeKind::Pong => Some(address(field)?),
            // A ping carries no address.
            _ if field.iter().all(|&byte| byte == 0) => None,
            _ => return None,
        };
        Some(Self {
            kind,
            tx_id: u64::from_le_bytes(array(&body, 1)?),
            time_ms: u64::from_le_bytes(array(&body, 9)?),
            observed,
        })
    }
}
