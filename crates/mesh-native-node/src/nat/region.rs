//! RegionProbe, packet types 6 and 7 (§8.9): a node without a certificate
//! measures the border nodes of each region.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use mesh_native_core::asymmetric::X25519Secret;
use mesh_native_core::symmetric::{
    blake2s_hash, blake2s_mac128, blake2s_mac128_verify, chachapoly_open, chachapoly_seal,
};
use mesh_native_core::{MonoMs, SecretBytes};

use super::budget::TokenBucket;
use super::wire::{address, array, hkdf, put_address, ADDRESS_LEN};

const REQUEST_LEN: usize = 100;
const RESPONSE_LEN: usize = 72;
const MAC_AT: usize = 36;
const REQUEST_BODY: usize = 52;
const RESPONSE_BODY: usize = 16;
const REPLY_PLAINTEXT: usize = 40;
const MAX_SKEW_MS: u64 = 120_000;
const MAX_SOURCES: usize = 4096;

fn mac_key(network_id: &[u8; 16], border: &[u8; 32]) -> SecretBytes {
    blake2s_hash(&[b"mesh-native/1 rpmac1", network_id, border])
}

fn key(
    label: &[u8],
    network_id: &[u8; 16],
    dh: &SecretBytes,
    e: &[u8; 32],
    border: &[u8; 32],
) -> SecretBytes {
    hkdf(network_id, dh.as_array(), &[label, e, border])
}

const REQUEST_LABEL: &[u8] = b"mesh-native/1 regionprobe req\0";
const RESPONSE_LABEL: &[u8] = b"mesh-native/1 regionprobe resp\0";

/// A request to send.
pub struct RegionRequest {
    pub datagram: Vec<u8>,
    pub pending: RegionPending,
}

/// What the requester keeps to read the reply.
pub struct RegionPending {
    key: SecretBytes,
    tx_id: [u8; 8],
    time_ms: u64,
    sent: MonoMs,
}

/// An authenticated reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegionReply {
    pub rtt_ms: u32,
    /// This node as the border node saw it.
    pub observed: SocketAddr,
}

impl RegionRequest {
    /// A request to the border node with static key `border`. Every call draws
    /// a new ephemeral key. `None` if the key gives an all-zero secret.
    pub fn new(
        network_id: &[u8; 16],
        border: &[u8; 32],
        now: MonoMs,
        now_ms: u64,
        entropy: &mut dyn FnMut(&mut [u8]),
    ) -> Option<Self> {
        let mut seed = [0; 32];
        entropy(&mut seed);
        let ephemeral = X25519Secret::from_bytes(&SecretBytes::from_ref(&seed));
        std::hint::black_box(&mut seed).fill(0);
        let e = ephemeral.public_key();
        let dh = ephemeral.diffie_hellman(border).ok()?;
        let mut datagram = vec![6, 0, 0, 0];
        datagram.extend_from_slice(&e);
        let mac = blake2s_mac128(mac_key(network_id, border).as_ref(), &datagram);
        datagram.extend_from_slice(&mac);
        let mut tx_id = [0; 8];
        entropy(&mut tx_id);
        let mut body = [0; 32];
        body[..8].copy_from_slice(&tx_id);
        body[8..16].copy_from_slice(&now_ms.to_le_bytes());
        let request_key = key(REQUEST_LABEL, network_id, &dh, &e, border);
        let tag = chachapoly_seal(request_key.as_array(), &[0; 12], &datagram, &mut body).ok()?;
        datagram.extend_from_slice(&body);
        datagram.extend_from_slice(&tag);
        Some(Self {
            datagram,
            pending: RegionPending {
                key: key(RESPONSE_LABEL, network_id, &dh, &e, border),
                tx_id,
                time_ms: now_ms,
                sent: now,
            },
        })
    }
}

impl RegionPending {
    /// Nothing is believed before the reply authenticates.
    pub fn open(&self, now: MonoMs, datagram: &[u8]) -> Option<RegionReply> {
        if datagram.len() != RESPONSE_LEN || datagram[..4] != [7, 0, 0, 0] {
            return None;
        }
        let nonce: [u8; 12] = array(datagram, 4)?;
        let tag: [u8; 16] = array(datagram, RESPONSE_BODY + REPLY_PLAINTEXT)?;
        let mut body: [u8; REPLY_PLAINTEXT] = array(datagram, RESPONSE_BODY)?;
        let header = &datagram[..RESPONSE_BODY];
        chachapoly_open(self.key.as_array(), &nonce, header, &mut body, &tag).ok()?;
        if body[..8] != self.tx_id || body[8..16] != self.time_ms.to_le_bytes() {
            return None;
        }
        Some(RegionReply {
            rtt_ms: u32::try_from(now.0.saturating_sub(self.sent.0)).unwrap_or(u32::MAX),
            observed: address(&body[16..16 + ADDRESS_LEN])?,
        })
    }
}

/// The three independent limits of §8.9 rule 1. Only border nodes hold one.
pub struct RegionResponder {
    per_address: BTreeMap<IpAddr, TokenBucket>,
    per_network: BTreeMap<IpAddr, TokenBucket>,
    global: TokenBucket,
}

/// Zeroes all but `v4` or `v6` leading bytes.
fn masked(ip: IpAddr, v4: usize, v6: usize) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let mut octets = ip.octets();
            octets[v4..].fill(0);
            IpAddr::from(octets)
        }
        IpAddr::V6(ip) => {
            let mut octets = ip.octets();
            octets[v6..].fill(0);
            IpAddr::V6(Ipv6Addr::from(octets))
        }
    }
}

fn take(map: &mut BTreeMap<IpAddr, TokenBucket>, now: MonoMs, ip: IpAddr, rate: u64) -> bool {
    if map.len() >= MAX_SOURCES && !map.contains_key(&ip) {
        map.clear();
    }
    map.entry(ip)
        .or_insert_with(|| TokenBucket::new(rate, rate))
        .take(now)
}

impl Default for RegionResponder {
    fn default() -> Self {
        Self {
            per_address: BTreeMap::new(),
            per_network: BTreeMap::new(),
            global: TokenBucket::new(100, 100),
        }
    }
}

impl RegionResponder {
    /// The reply to one request, or nothing. `dh` runs X25519 with this node's
    /// static key and returns `None` for an all-zero result.
    #[allow(clippy::too_many_arguments)]
    pub fn answer(
        &mut self,
        now: MonoMs,
        now_ms: u64,
        from: SocketAddr,
        datagram: &[u8],
        network_id: &[u8; 16],
        border: &[u8; 32],
        dh: impl FnOnce(&[u8; 32]) -> Option<SecretBytes>,
        entropy: &mut dyn FnMut(&mut [u8]),
    ) -> Option<Vec<u8>> {
        if datagram.len() != REQUEST_LEN || datagram[..4] != [6, 0, 0, 0] {
            return None;
        }
        let mac: [u8; 16] = array(datagram, MAC_AT)?;
        let mac_key = mac_key(network_id, border);
        if !blake2s_mac128_verify(mac_key.as_ref(), &datagram[..MAC_AT], &mac) {
            return None;
        }
        // All three are charged, and any of them drops the request.
        let address_ok = take(&mut self.per_address, now, masked(from.ip(), 4, 8), 5);
        let network_ok = take(&mut self.per_network, now, masked(from.ip(), 3, 6), 20);
        if !address_ok || !network_ok || !self.global.take(now) {
            return None;
        }
        let e: [u8; 32] = array(datagram, 4)?;
        let shared = dh(&e)?;
        let request_key = key(REQUEST_LABEL, network_id, &shared, &e, border);
        let mut body: [u8; 32] = array(datagram, REQUEST_BODY)?;
        let tag: [u8; 16] = array(datagram, REQUEST_BODY + 32)?;
        let header = &datagram[..REQUEST_BODY];
        chachapoly_open(request_key.as_array(), &[0; 12], header, &mut body, &tag).ok()?;
        let time_ms = u64::from_le_bytes(array(&body, 8)?);
        if now_ms.abs_diff(time_ms) > MAX_SKEW_MS {
            return None;
        }
        let response_key = key(RESPONSE_LABEL, network_id, &shared, &e, border);
        reply(&response_key, &body[..16], from, entropy)
    }
}

fn reply(
    key: &SecretBytes,
    echo: &[u8],
    from: SocketAddr,
    entropy: &mut dyn FnMut(&mut [u8]),
) -> Option<Vec<u8>> {
    let mut nonce = [0; 12];
    entropy(&mut nonce);
    let mut datagram = vec![7, 0, 0, 0];
    datagram.extend_from_slice(&nonce);
    let mut body = echo.to_vec();
    put_address(&mut body, from);
    body.resize(REPLY_PLAINTEXT, 0);
    let tag = chachapoly_seal(key.as_array(), &nonce, &datagram, &mut body).ok()?;
    datagram.extend_from_slice(&body);
    datagram.extend_from_slice(&tag);
    Some(datagram)
}
