//! This node's keys: made here on first use, or held by the host, which may
//! give the pair it is rotating out besides (agent contract §7.7).

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use mesh_native_core::asymmetric::X25519Secret;
use mesh_native_core::SecretBytes;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use zeroize::Zeroizing;

use super::{
    any, read, trust, write, NetworkState, StateError, CERTIFICATE, KEYS, PIN, PLANE, PREVIOUS,
    RENEWED,
};

/// An X25519 private key and an Ed25519 key.
pub(super) struct KeyPair {
    static_secret: Zeroizing<[u8; 32]>,
    signing: Ed25519KeyPair,
}

impl KeyPair {
    /// From the private key followed by the Ed25519 seed.
    fn decode(bytes: &[u8]) -> Option<Self> {
        let (secret, seed) = bytes.split_first_chunk::<32>()?;
        Some(Self {
            static_secret: Zeroizing::new(*secret),
            signing: Ed25519KeyPair::from_seed_unchecked(seed).ok()?,
        })
    }

    pub(super) fn secret(&self) -> X25519Secret {
        X25519Secret::from_bytes(&SecretBytes::from_ref(&self.static_secret))
    }

    pub(super) fn static_public(&self) -> [u8; 32] {
        self.secret().public_key()
    }

    pub(super) fn sign_public(&self) -> [u8; 32] {
        let mut public = [0; 32];
        public.copy_from_slice(self.signing.public_key().as_ref());
        public
    }

    pub(super) fn sign(&self, message: &[u8]) -> [u8; 64] {
        let mut signature = [0; 64];
        signature.copy_from_slice(self.signing.sign(message).as_ref());
        signature
    }
}

pub(super) struct Keys {
    pub current: KeyPair,
    pub previous: Option<KeyPair>,
}

/// The keys the host holds, by state directory: they are never written there.
/// One pair of 64 bytes, or two with the previous one second.
static SUPPLIED: Mutex<BTreeMap<PathBuf, Zeroizing<Vec<u8>>>> = Mutex::new(BTreeMap::new());

/// Uses the host's private keys (X25519 private key and Ed25519 seed, agent
/// contract §7.7) for the state in `dir`, for as long as the process runs.
/// `previous` is the pair a rotation replaces; a certificate for it stays in
/// use, and answered, until the host leaves it out. A stored certificate that
/// is for neither pair is dropped: the host replaced them, and the next
/// request enrolls anew. No engine of `dir` may run while the keys change.
pub fn supply_keys(
    dir: &Path,
    static_key: &[u8; 32],
    sign_seed: &[u8; 32],
    previous: Option<(&[u8; 32], &[u8; 32])>,
) -> Result<(), StateError> {
    // Never reallocated, so that no copy is left behind.
    let mut bytes = Zeroizing::new(Vec::with_capacity(128));
    bytes.extend_from_slice(static_key);
    bytes.extend_from_slice(sign_seed);
    if let Some((static_key, sign_seed)) = previous {
        bytes.extend_from_slice(static_key);
        bytes.extend_from_slice(sign_seed);
    }
    SUPPLIED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(dir.to_path_buf(), bytes);
    drop_foreign(&NetworkState::open(dir)?)
}

pub(super) fn remove(dir: &Path, name: &str) -> io::Result<()> {
    match std::fs::remove_file(dir.join(name)) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Drops the stored certificates that are for no held key.
fn drop_foreign(state: &NetworkState) -> Result<(), StateError> {
    // The bytes of a record, and whether a held key pair is its.
    let record = |name: &'static str| -> Result<Option<(Vec<u8>, bool)>, StateError> {
        let held = state.certificate(name)?;
        Ok(held.map(|(certificate, bytes)| (bytes, state.pair_of(&certificate).is_some())))
    };
    let dir = &state.dir;
    let used = record(CERTIFICATE)?;
    let renewed = record(RENEWED)?;
    if matches!(record(PREVIOUS)?, Some((_, false))) {
        remove(dir, PREVIOUS)?;
    }
    // The renewed one first: alone it would read as damaged state.
    if matches!(renewed, Some((_, false))) {
        remove(dir, RENEWED)?;
    }
    if matches!(used, Some((_, false))) {
        // A renewed one for a held key takes over at once.
        if let Some((bytes, true)) = renewed {
            write(dir, CERTIFICATE, &bytes)?;
        }
        if !matches!(record(CERTIFICATE)?, Some((_, true))) {
            remove(dir, CERTIFICATE)?;
        }
        remove(dir, RENEWED)?;
    }
    Ok(())
}

/// The supplied keys, or the stored ones, made on first use.
pub(super) fn load(dir: &Path) -> Result<Keys, StateError> {
    let damaged = || StateError::Damaged(KEYS);
    let supplied = SUPPLIED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(dir)
        .cloned();
    if let Some(bytes) = supplied {
        let (current, previous) = bytes.split_at_checked(64).ok_or_else(damaged)?;
        return Ok(Keys {
            current: KeyPair::decode(current).ok_or_else(damaged)?,
            previous: KeyPair::decode(previous),
        });
    }
    let bytes = match read(dir, KEYS)? {
        Some(bytes) => Zeroizing::new(bytes),
        None => create(dir)?,
    };
    if bytes.len() != 64 {
        return Err(damaged());
    }
    Ok(Keys {
        current: KeyPair::decode(&bytes).ok_or_else(damaged)?,
        previous: None,
    })
}

fn create(dir: &Path) -> Result<Zeroizing<Vec<u8>>, StateError> {
    // Every other record is written after the keys: someone removed them.
    if any(dir, &[PIN, CERTIFICATE, RENEWED, PLANE, trust::TRUST])? || any(dir, &trust::RUNNING)? {
        return Err(StateError::Damaged(KEYS));
    }
    let mut bytes = Zeroizing::new(vec![0_u8; 64]);
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| io::Error::other("no system randomness"))?;
    write(dir, KEYS, &bytes)?;
    Ok(bytes)
}
