use super::Source;
use crate::fragment::Fragment;
use crate::symmetric::{blake2s_hash, chachapoly_open, chachapoly_seal};
use crate::{MonoMs, SecretBytes};
use blake2::digest::{consts::U16, KeyInit, Mac};
use blake2::Blake2sMac;
use std::net::IpAddr;
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

type Cookie = Zeroizing<[u8; 16]>;

const ROTATE_MS: u64 = 120_000;
const NONCE: [u8; 12] = [0; 12];
pub const COOKIE_REPLY_LEN: usize = 56;

fn valid_at(now_ms: MonoMs, started_ms: MonoMs, window_ms: u64) -> bool {
    now_ms
        .0
        .checked_sub(started_ms.0)
        .is_some_and(|age| age < window_ms)
}

fn mac128(key: &[u8], input: &[&[u8]]) -> Cookie {
    let mut mac = <Blake2sMac<U16> as KeyInit>::new_from_slice(key).expect("fixed-length MAC key");
    for part in input {
        mac.update(part);
    }
    Zeroizing::new(mac.finalize().into_bytes().into())
}

/// Keys derived from the network and the receiving static public key (§3.5).
#[derive(Debug)]
pub struct HandshakeMac {
    mac1: SecretBytes,
    cookie: SecretBytes,
}

impl HandshakeMac {
    pub fn new(network_id: &[u8; 16], receiver_static_pub: &[u8; 32]) -> Self {
        Self {
            mac1: blake2s_hash(&[b"mesh-native/1 mac1", network_id, receiver_static_pub]),
            cookie: blake2s_hash(&[b"mesh-native/1 cookie", network_id, receiver_static_pub]),
        }
    }

    pub fn mac1(&self, input: &[u8]) -> [u8; 16] {
        *mac128(self.mac1.as_ref(), &[input])
    }

    pub fn verifies_mac1(&self, input: &[u8], mac1: &[u8; 16]) -> bool {
        bool::from(self.mac1(input).ct_eq(mac1))
    }

    pub(super) fn reply(
        &self,
        fragment: &Fragment<'_>,
        entropy: &mut dyn FnMut(&mut [u8]),
        mut cookie: Cookie,
    ) -> Option<[u8; COOKIE_REPLY_LEN]> {
        let mut salt = [0; 16];
        entropy(&mut salt);
        let subkey = blake2s_hash(&[self.cookie.as_ref(), &salt]);
        let tag =
            chachapoly_seal(subkey.as_array(), &NONCE, fragment.mac1(), cookie.as_mut()).ok()?;
        let mut reply = [0; COOKIE_REPLY_LEN];
        reply[0] = 3;
        reply[4..8].copy_from_slice(&fragment.sender_index().to_le_bytes());
        reply[8..24].copy_from_slice(&salt);
        reply[24..40].copy_from_slice(cookie.as_ref());
        reply[40..].copy_from_slice(&tag);
        Some(reply)
    }

    /// `pending_index` and `mac1` must belong to an outstanding message 1 on this path.
    pub fn open_reply(
        &self,
        now_ms: MonoMs,
        pending_index: u32,
        mac1: &[u8; 16],
        reply: &[u8],
    ) -> Option<InitiatorCookie> {
        let reply: &[u8; COOKIE_REPLY_LEN] = reply.try_into().ok()?;
        if pending_index == 0
            || reply[..4] != [3, 0, 0, 0]
            || reply[4..8] != pending_index.to_le_bytes()
        {
            return None;
        }
        let subkey = blake2s_hash(&[self.cookie.as_ref(), &reply[8..24]]);
        let mut cookie = Zeroizing::new(<[u8; 16]>::try_from(&reply[24..40]).ok()?);
        let tag = reply[40..].try_into().ok()?;
        chachapoly_open(subkey.as_array(), &NONCE, mac1, cookie.as_mut(), tag).ok()?;
        Some(InitiatorCookie {
            time_ms: now_ms,
            cookie,
        })
    }
}

/// A cookie for retransmission on the path of the triggering message.
pub struct InitiatorCookie {
    time_ms: MonoMs,
    cookie: Cookie,
}

impl core::fmt::Debug for InitiatorCookie {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("InitiatorCookie(..)")
    }
}

impl InitiatorCookie {
    pub fn mac2(&self, now_ms: MonoMs, input: &[u8]) -> Option<[u8; 16]> {
        valid_at(now_ms, self.time_ms, ROTATE_MS).then(|| *mac128(self.cookie.as_ref(), &[input]))
    }
}

/// Cookie secrets and monotonic rotation state.
#[derive(Debug)]
pub struct CookieSecrets {
    current: (MonoMs, SecretBytes),
    previous: Option<(MonoMs, SecretBytes)>,
}

impl CookieSecrets {
    /// The entropy source fills the requested buffer with fresh CSPRNG bytes.
    pub fn new(now_ms: MonoMs, entropy: &mut dyn FnMut(&mut [u8])) -> Self {
        Self {
            current: (now_ms, cookie_secret(entropy)),
            previous: None,
        }
    }

    /// Refresh the secret when its rotation interval elapses.
    pub fn rotate(&mut self, now_ms: MonoMs, entropy: &mut dyn FnMut(&mut [u8])) {
        let (started, _) = &self.current;
        if now_ms.0.saturating_sub(started.0) >= ROTATE_MS {
            let next = (now_ms, cookie_secret(entropy));
            self.previous = Some(std::mem::replace(&mut self.current, next));
        }
    }

    pub(super) fn issue(&self, now_ms: MonoMs, source: Source) -> Option<Cookie> {
        if !valid_at(now_ms, self.current.0, ROTATE_MS) {
            return None;
        }
        source_cookie(&self.current.1, source)
    }

    pub(super) fn verifies(&self, now_ms: MonoMs, source: Source, fragment: &Fragment<'_>) -> bool {
        let usable = std::iter::once(&self.current)
            .chain(&self.previous)
            .filter(|(at, _)| valid_at(now_ms, *at, 2 * ROTATE_MS));
        let tag = fragment.mac2();
        let matches = usable
            .filter_map(|(_, secret)| source_cookie(secret, source))
            .fold(Choice::from(0), |found, cookie| {
                found | mac128(cookie.as_ref(), &[fragment.mac2_input()]).ct_eq(tag)
            });
        bool::from(matches & !tag.ct_eq(&[0; 16]))
    }
}

fn cookie_secret(entropy: &mut dyn FnMut(&mut [u8])) -> SecretBytes {
    let mut secret = Zeroizing::new([0; 32]);
    entropy(secret.as_mut());
    SecretBytes(secret)
}

fn source_cookie(secret: &SecretBytes, source: Source) -> Option<Cookie> {
    let secret = secret.as_ref();
    match source {
        Source::Udp(addr) => {
            let port = addr.port().to_le_bytes();
            Some(match addr.ip() {
                IpAddr::V4(ip) => mac128(secret, &[&ip.octets(), &port]),
                IpAddr::V6(ip) => mac128(secret, &[&ip.octets(), &port]),
            })
        }
        Source::Forwarded {
            session, src_node, ..
        } => Some(mac128(
            secret,
            &[b"fwd", &session.to_le_bytes(), &src_node.to_le_bytes()],
        )),
        Source::Tcp(_) | Source::Quic(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotation_draws_fresh_entropy_only_when_due() {
        let mut generation = 0u8;
        let mut entropy = |bytes: &mut [u8]| {
            assert_eq!(bytes.len(), 32);
            generation += 1;
            bytes.fill(generation);
        };
        let source = Source::Udp("192.0.2.1:10000".parse().unwrap());
        let mut cookies = CookieSecrets::new(MonoMs(100), &mut entropy);
        let first = cookies.issue(MonoMs(100), source).unwrap();
        cookies.rotate(MonoMs(99), &mut entropy);
        cookies.rotate(MonoMs(100 + ROTATE_MS - 1), &mut entropy);
        assert_eq!(
            cookies
                .issue(MonoMs(100 + ROTATE_MS - 1), source)
                .as_deref(),
            Some(&*first)
        );
        cookies.rotate(MonoMs(100 + ROTATE_MS), &mut entropy);
        let second = cookies.issue(MonoMs(100 + ROTATE_MS), source).unwrap();
        assert_ne!(*first, *second);
        assert_eq!(generation, 2);
    }
}
