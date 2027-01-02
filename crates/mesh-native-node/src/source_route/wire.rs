//! PathError (packet type 8, §6.5) and the PathProbe messages (§6.6).

use mesh_native_graph::Ed25519PublicKey;

use crate::control::{PATH_PROBE, PATH_PROBE_ACK};

/// The length of a PathError packet.
pub const PATH_ERROR_LEN: usize = 88;
/// The part of it the signature covers.
const SIGNED_LEN: usize = 24;
const DOMAIN: &[u8] = b"mesh-native/1 patherr\0";
const PACKET_TYPE: u8 = 8;

/// This node's Ed25519 signing key (§2.1), held by the host.
pub trait ReportSigner {
    fn sign(&self, message: &[u8]) -> [u8; 64];
}

/// Why a frame could not be forwarded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ErrorReason {
    NoRoute = 1,
    NotAuthorized = 2,
    Ttl = 3,
    NotRelay = 4,
    Quota = 5,
    Other = 6,
}

impl ErrorReason {
    fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::NoRoute),
            2 => Some(Self::NotAuthorized),
            3 => Some(Self::Ttl),
            4 => Some(Self::NotRelay),
            5 => Some(Self::Quota),
            6 => Some(Self::Other),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PathError {
    pub reason: ErrorReason,
    /// The originator of the path, whom the report is for.
    pub target_node: u32,
    pub reporter: u32,
    pub failed_node: u32,
    /// The destination of the frame that failed.
    pub dst_node: u32,
    /// Unix seconds.
    pub ts: u32,
    pub signature: [u8; 64],
}

impl PathError {
    /// Signs the fields; `signature` is replaced.
    pub fn sign(mut self, network_id: &[u8; 16], signer: &dyn ReportSigner) -> Self {
        self.signature = signer.sign(&self.signed_bytes(network_id));
        self
    }

    fn head(&self) -> [u8; SIGNED_LEN] {
        let mut head = [0; SIGNED_LEN];
        head[0] = PACKET_TYPE;
        head[1] = self.reason as u8;
        head[4..8].copy_from_slice(&self.target_node.to_le_bytes());
        head[8..12].copy_from_slice(&self.reporter.to_le_bytes());
        head[12..16].copy_from_slice(&self.failed_node.to_le_bytes());
        head[16..20].copy_from_slice(&self.dst_node.to_le_bytes());
        head[20..24].copy_from_slice(&self.ts.to_le_bytes());
        head
    }

    fn signed_bytes(&self, network_id: &[u8; 16]) -> Vec<u8> {
        [DOMAIN, network_id, &self.head()].concat()
    }

    pub fn encode(&self) -> [u8; PATH_ERROR_LEN] {
        let mut packet = [0; PATH_ERROR_LEN];
        packet[..SIGNED_LEN].copy_from_slice(&self.head());
        packet[SIGNED_LEN..].copy_from_slice(&self.signature);
        packet
    }

    /// `None` for another length or type, an unknown reason or reserved bytes
    /// that are set. The signature is not checked.
    pub fn decode(packet: &[u8]) -> Option<Self> {
        let packet = <&[u8; PATH_ERROR_LEN]>::try_from(packet).ok()?;
        if packet[0] != PACKET_TYPE || packet[2..4] != [0, 0] {
            return None;
        }
        let word = |at: usize| {
            let mut bytes = [0; 4];
            bytes.copy_from_slice(&packet[at..at + 4]);
            u32::from_le_bytes(bytes)
        };
        let mut signature = [0; 64];
        signature.copy_from_slice(&packet[SIGNED_LEN..]);
        Some(Self {
            reason: ErrorReason::from_code(packet[1])?,
            target_node: word(4),
            reporter: word(8),
            failed_node: word(12),
            dst_node: word(16),
            ts: word(20),
            signature,
        })
    }

    /// Strict Ed25519 under the rules of §2.2.
    pub fn verify(&self, network_id: &[u8; 16], sign_pub: &[u8; 32]) -> bool {
        Ed25519PublicKey::from_bytes(sign_pub).is_ok_and(|key| {
            key.verify(&self.signed_bytes(network_id), &self.signature)
                .is_ok()
        })
    }
}

/// `msg_type`, `route_id` and `nonce`.
pub(super) fn probe(route_id: u32, nonce: u64) -> Vec<u8> {
    let mut body = vec![PATH_PROBE];
    body.extend_from_slice(&route_id.to_le_bytes());
    body.extend_from_slice(&nonce.to_le_bytes());
    body
}

/// The `route_id` and `nonce` of a PathProbeAck.
pub(super) fn probe_ack(body: &[u8]) -> Option<(u32, u64)> {
    let (&PATH_PROBE_ACK, rest) = body.split_first()? else {
        return None;
    };
    let (route_id, nonce) = rest.split_first_chunk::<4>()?;
    let nonce = <[u8; 8]>::try_from(nonce).ok()?;
    Some((u32::from_le_bytes(*route_id), u64::from_le_bytes(nonce)))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Echo;

    impl ReportSigner for Echo {
        fn sign(&self, message: &[u8]) -> [u8; 64] {
            [message[message.len() - 1]; 64]
        }
    }

    #[test]
    fn the_packet_is_88_bytes_and_strict() {
        let report = PathError {
            reason: ErrorReason::NotAuthorized,
            target_node: 1,
            reporter: 2,
            failed_node: 3,
            dst_node: 4,
            ts: 0x0102_0304,
            signature: [0; 64],
        }
        .sign(&[7; 16], &Echo);
        let packet = report.encode();
        assert_eq!(packet[..8], [8, 2, 0, 0, 1, 0, 0, 0]);
        assert_eq!(packet[20..24], [4, 3, 2, 1]);
        assert_eq!(packet[24], 1);
        assert_eq!(PathError::decode(&packet), Some(report.clone()));
        assert_eq!(report.signed_bytes(&[7; 16]).len(), 22 + 16 + 24);
        for (at, value) in [(0, 4), (1, 0), (1, 7), (2, 1), (3, 1)] {
            let mut bad = packet;
            bad[at] = value;
            assert_eq!(PathError::decode(&bad), None, "{at} {value}");
        }
        assert_eq!(PathError::decode(&packet[..87]), None);
    }

    #[test]
    fn probes_echo_their_fields() {
        let mut body = probe(9, 0x55);
        assert_eq!(body.len(), 13);
        assert_eq!(probe_ack(&body), None);
        body[0] = PATH_PROBE_ACK;
        assert_eq!(probe_ack(&body), Some((9, 0x55)));
        assert_eq!(probe_ack(&body[..12]), None);
    }
}
