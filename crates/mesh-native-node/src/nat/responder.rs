//! Receiving and building sessionless probes, with every limit of §8.1.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use mesh_native_core::{MonoMs, SecretBytes};

use super::bloom::ReplayFilter;
use super::budget::{ProbeProfile, ReplyWindow, ResponseBudget, TokenBucket};
use super::probe::{Probe, ProbeKey, ProbeKind};

const EPOCH_SECS: u64 = 3600;
const MAX_SKEW_MS: u64 = 120_000;
const KNOWN_RATE: u64 = 80;
const KNOWN_BURST: u64 = 128;
const OTHER_RATE: u64 = 20;
const OTHER_BURST: u64 = 32;
/// Source addresses and peers whose state is kept.
const MAX_SOURCES: usize = 4096;
const MAX_PEERS: usize = 4096;

/// What an accepted probe means.
#[derive(Debug, Eq, PartialEq)]
pub enum Received {
    Ping {
        node: u32,
        tx_id: u64,
        /// A supplementary ping must not be supplemented.
        supplement: bool,
        /// The Pong to send back to the source, if the budgets allow one.
        pong: Option<Vec<u8>>,
        /// Whether one supplementary ping may follow.
        may_supplement: bool,
    },
    Pong {
        node: u32,
        tx_id: u64,
        observed: SocketAddr,
    },
}

struct PeerState {
    static_public: [u8; 32],
    dh: SecretBytes,
    pings: TokenBucket,
    window: ReplyWindow,
}

/// The local side of sessionless probing in one network.
pub struct ProbeResponder {
    profile: ProbeProfile,
    network_id: [u8; 16],
    node_id: u32,
    replay: ReplayFilter,
    known_group: TokenBucket,
    known: BTreeMap<IpAddr, TokenBucket>,
    others: BTreeMap<IpAddr, TokenBucket>,
    pings: TokenBucket,
    peers: BTreeMap<u32, PeerState>,
}

/// IPv6 sources are counted by /64.
fn bucket_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => {
            let mut octets = ip.octets();
            octets[8..].fill(0);
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        v4 => v4,
    }
}

fn take_source(
    map: &mut BTreeMap<IpAddr, TokenBucket>,
    now: MonoMs,
    ip: IpAddr,
    rate: u64,
    burst: u64,
) -> bool {
    if map.len() >= MAX_SOURCES && !map.contains_key(&ip) {
        // Forgetting gives a source one fresh burst, which stays bounded.
        map.clear();
    }
    map.entry(ip)
        .or_insert_with(|| TokenBucket::new(rate, burst))
        .take(now)
}

impl ProbeResponder {
    pub(crate) fn new(
        profile: ProbeProfile,
        network_id: [u8; 16],
        node_id: u32,
        entropy: &mut dyn FnMut(&mut [u8]),
    ) -> Self {
        let mut salt = [0; 16];
        entropy(&mut salt);
        let known = profile.known_sources_rate();
        let pings = profile.ping_rate();
        Self {
            profile,
            network_id,
            node_id,
            replay: ReplayFilter::new(profile.replay_items(), salt),
            known_group: TokenBucket::new(known, known),
            known: BTreeMap::new(),
            others: BTreeMap::new(),
            pings: TokenBucket::new(pings, pings * 2),
            peers: BTreeMap::new(),
        }
    }

    /// Forgets cached secrets, for a key rotation or a new graph.
    pub(crate) fn forget_keys(&mut self) {
        self.peers.clear();
    }

    /// The pre-AEAD filter of §8.1 point 1(a). A known source over its budget
    /// is counted as any other.
    fn admit_source(&mut self, now: MonoMs, ip: IpAddr, known: bool) -> bool {
        let ip = bucket_key(ip);
        if known
            && take_source(&mut self.known, now, ip, KNOWN_RATE, KNOWN_BURST)
            && self.known_group.take(now)
        {
            return true;
        }
        take_source(&mut self.others, now, ip, OTHER_RATE, OTHER_BURST)
    }

    /// The cached shared secret with `node`. `dh` runs X25519 once per key.
    fn peer(
        &mut self,
        node: u32,
        static_public: [u8; 32],
        dh: impl FnOnce(&[u8; 32]) -> Option<SecretBytes>,
    ) -> Option<&mut PeerState> {
        let stale = self
            .peers
            .get(&node)
            .is_none_or(|peer| peer.static_public != static_public);
        if stale {
            let shared = dh(&static_public)?;
            if self.peers.len() >= MAX_PEERS {
                self.peers.clear();
            }
            let rate = self.profile.peer_ping_rate();
            self.peers.insert(
                node,
                PeerState {
                    static_public,
                    dh: shared,
                    pings: TokenBucket::new(rate, rate * 2),
                    window: ReplyWindow::default(),
                },
            );
        }
        self.peers.get_mut(&node)
    }

    /// A probe to `node`, whose current static key is `static_public`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build(
        &mut self,
        node: u32,
        static_public: [u8; 32],
        dh: impl FnOnce(&[u8; 32]) -> Option<SecretBytes>,
        probe: Probe,
        entropy: &mut dyn FnMut(&mut [u8]),
    ) -> Option<Vec<u8>> {
        let (own, network) = (self.node_id, self.network_id);
        let peer = self.peer(node, static_public, dh)?;
        let epoch = probe.time_ms / 1000 / EPOCH_SECS;
        let key = ProbeKey::derive(peer.dh.as_array(), &network, own, node, epoch);
        let mut nonce = [0; 12];
        entropy(&mut nonce);
        probe.encode(&key, own, nonce)
    }

    /// One datagram of type 5. `member` returns the static key of an enabled,
    /// unrevoked member of a loaded page, and `known` says whether the source
    /// IP is one of §8.1 point 1(a). Every failure is silent.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn receive(
        &mut self,
        now: MonoMs,
        now_ms: u64,
        from: SocketAddr,
        packet: &[u8],
        known: bool,
        member: impl FnOnce(u32) -> Option<[u8; 32]>,
        dh: impl FnOnce(&[u8; 32]) -> Option<SecretBytes>,
        replies: &mut ResponseBudget,
        entropy: &mut dyn FnMut(&mut [u8]),
    ) -> Option<Received> {
        if !self.admit_source(now, from.ip(), known) {
            return None;
        }
        let (node, nonce) = Probe::header(packet)?;
        if node == self.node_id {
            return None;
        }
        let static_public = member(node)?;
        let (own, network) = (self.node_id, self.network_id);
        let peer = self.peer(node, static_public, dh)?;
        let epoch = now_ms / 1000 / EPOCH_SECS;
        let probe = [epoch, epoch.saturating_sub(1), epoch + 1]
            .into_iter()
            .find_map(|epoch| {
                let key = ProbeKey::derive(peer.dh.as_array(), &network, node, own, epoch);
                Probe::decode(packet, &key)
            })?;
        if probe.kind == ProbeKind::Pong {
            return Some(Received::Pong {
                node,
                tx_id: probe.tx_id,
                observed: probe.observed?,
            });
        }
        if !self.admit_ping(now, now_ms, node, probe.time_ms, &nonce) {
            return None;
        }
        let pong = self.pong(now, now_ms, node, probe.tx_id, from, replies, entropy);
        let supplement = probe.kind == ProbeKind::Supplement;
        let may_supplement = !supplement
            && self
                .peers
                .get_mut(&node)
                .is_some_and(|peer| peer.window.admit_supplement(now, from))
            && replies.admit_supplement(now);
        Some(Received::Ping {
            node,
            tx_id: probe.tx_id,
            supplement,
            pong,
            may_supplement,
        })
    }

    /// §8.1 point 2: time, replay query, both buckets, then record.
    fn admit_ping(
        &mut self,
        now: MonoMs,
        now_ms: u64,
        node: u32,
        time_ms: u64,
        nonce: &[u8; 12],
    ) -> bool {
        if now_ms.abs_diff(time_ms) > MAX_SKEW_MS || self.replay.contains(now, nonce) {
            return false;
        }
        let Some(peer) = self.peers.get_mut(&node) else {
            return false;
        };
        if !peer.pings.ready(now) || !self.pings.ready(now) {
            return false;
        }
        let taken = peer.pings.take(now) && self.pings.take(now);
        if taken {
            self.replay.insert(now, nonce);
        }
        taken
    }

    #[allow(clippy::too_many_arguments)]
    fn pong(
        &mut self,
        now: MonoMs,
        now_ms: u64,
        node: u32,
        tx_id: u64,
        from: SocketAddr,
        replies: &mut ResponseBudget,
        entropy: &mut dyn FnMut(&mut [u8]),
    ) -> Option<Vec<u8>> {
        let (own, network) = (self.node_id, self.network_id);
        let peer = self.peers.get_mut(&node)?;
        if !peer.window.admit_pong(now, tx_id) || !replies.admit_pong(now) {
            return None;
        }
        let epoch = now_ms / 1000 / EPOCH_SECS;
        let key = ProbeKey::derive(peer.dh.as_array(), &network, own, node, epoch);
        let mut nonce = [0; 12];
        entropy(&mut nonce);
        let probe = Probe {
            kind: ProbeKind::Pong,
            tx_id,
            time_ms: now_ms,
            observed: Some(from),
        };
        probe.encode(&key, own, nonce)
    }
}
