//! Bounded admission cache for certificate signing keys (§2.2).

use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard, PoisonError};

use subtle::ConstantTimeEq;

use crate::{Ed25519PublicKey, SignatureError};

const MAX_CACHED_SIGNING_KEYS: usize = 64;

/// Caller-owned cache of admitted signing keys from authorized certificates.
///
/// Reuse it across handshakes. It retains up to 64 keys, evicting the oldest
/// insertion when full. Certificate signatures and graph authorization are
/// checked for every handshake.
#[derive(Default)]
pub struct SigningKeyCache {
    keys: Mutex<VecDeque<Ed25519PublicKey>>,
}

impl SigningKeyCache {
    /// Look up a previously admitted public key by its exact wire encoding.
    /// A hit establishes only key validity; peer authorization is per handshake.
    pub fn lookup(&self, bytes: &[u8; 32]) -> Option<Ed25519PublicKey> {
        self.entries()
            .iter()
            .find(|key| bool::from(key.as_bytes().ct_eq(bytes)))
            .copied()
    }

    pub(crate) fn admit(
        &self,
        bytes: &[u8; 32],
        admit_key: impl FnOnce(&[u8; 32]) -> Result<Ed25519PublicKey, SignatureError>,
    ) -> Result<Ed25519PublicKey, SignatureError> {
        match self.lookup(bytes) {
            Some(key) => Ok(key),
            None => admit_key(bytes),
        }
    }

    pub(crate) fn remember(&self, key: Ed25519PublicKey) {
        let mut entries = self.entries();
        // A concurrent authorization may have admitted the same key since lookup.
        if entries
            .iter()
            .any(|entry| bool::from(entry.as_bytes().ct_eq(key.as_bytes())))
        {
            return;
        }
        if entries.len() == MAX_CACHED_SIGNING_KEYS {
            let _ = entries.pop_front();
        }
        entries.push_back(key);
    }

    fn entries(&self) -> MutexGuard<'_, VecDeque<Ed25519PublicKey>> {
        self.keys.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use std::cell::Cell;

    fn admitted_key(index: usize) -> Ed25519PublicKey {
        let mut seed = [0; 32];
        seed[..8].copy_from_slice(&(index as u64).to_le_bytes());
        let key = SigningKey::from_bytes(&seed).verifying_key();
        Ed25519PublicKey::from_bytes(key.as_bytes()).unwrap()
    }

    #[test]
    fn only_exact_admitted_bytes_bypass_admission() {
        let cache = SigningKeyCache::default();
        let key = admitted_key(0);
        let bytes = key.as_bytes();
        let misses = Cell::new(0);
        let admit = |incoming: &[u8; 32]| {
            misses.set(misses.get() + 1);
            Ed25519PublicKey::from_bytes(incoming)
        };
        for _ in 0..2 {
            assert!(cache.admit(bytes, admit).is_ok());
        }
        assert_eq!(misses.get(), 2);

        cache.remember(key);
        let hit = cache
            .admit(bytes, |_| panic!("cached key repeated admission"))
            .unwrap();
        assert_eq!(hit.as_bytes(), bytes);
        let mut different = *bytes;
        different[31] ^= 0x80;
        assert!(cache.admit(&different, admit).is_ok());
        assert_eq!(misses.get(), 3);
    }

    #[test]
    fn capacity_evicts_oldest_and_duplicate_does_not_evict() {
        let cache = SigningKeyCache::default();
        let oldest = admitted_key(0);
        cache.remember(oldest);
        for index in 1..MAX_CACHED_SIGNING_KEYS {
            cache.remember(admitted_key(index));
        }
        cache.remember(oldest);
        assert!(cache
            .admit(oldest.as_bytes(), |_| panic!(
                "duplicate evicted cached key"
            ))
            .is_ok());

        let newest = admitted_key(MAX_CACHED_SIGNING_KEYS);
        cache.remember(newest);
        assert_eq!(cache.entries().len(), MAX_CACHED_SIGNING_KEYS);
        let misses = Cell::new(0);
        let result = cache.admit(oldest.as_bytes(), |incoming| {
            misses.set(misses.get() + 1);
            Ed25519PublicKey::from_bytes(incoming)
        });
        assert!(result.is_ok());
        assert_eq!(misses.get(), 1);
        assert!(cache
            .admit(newest.as_bytes(), |_| panic!("newest key should be cached"))
            .is_ok());
    }
}
