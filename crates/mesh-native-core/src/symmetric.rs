//! Symmetric primitives for the fixed v1 suite (specification §§3.1, 3.3, 4.2).

use crate::SecretBytes;
use blake2::digest::{consts::U16, Output};
use blake2::{Blake2s256, Blake2sMac, Digest};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const HASH_LEN: usize = 32;
const BLOCK_LEN: usize = 64;

/// Compute BLAKE2s-256 over the concatenation of the given parts.
pub fn blake2s_hash(parts: &[&[u8]]) -> SecretBytes {
    let mut output = Zeroizing::new([0; HASH_LEN]);
    finish_hash(Blake2s256::new(), parts, &mut output);
    SecretBytes(output)
}

/// Compute HMAC-BLAKE2s-256 over the concatenation of the given parts.
pub fn hmac_blake2s(key: &[u8], parts: &[&[u8]]) -> SecretBytes {
    let mut pad = Zeroizing::new([0; BLOCK_LEN]);
    let mut intermediate = Zeroizing::new([0; HASH_LEN]);
    if key.len() <= BLOCK_LEN {
        pad[..key.len()].copy_from_slice(key);
    } else {
        finish_hash(Blake2s256::new(), &[key], &mut intermediate);
        pad[..HASH_LEN].copy_from_slice(&intermediate[..]);
    }

    for byte in pad.iter_mut() {
        *byte ^= 0x36;
    }
    let mut inner = Blake2s256::new();
    inner.update(&pad[..]);
    finish_hash(inner, parts, &mut intermediate);

    for byte in pad.iter_mut() {
        *byte ^= 0x36 ^ 0x5c;
    }
    let mut output = Zeroizing::new([0; HASH_LEN]);
    finish_hash(
        Blake2s256::new(),
        &[&pad[..], &intermediate[..]],
        &mut output,
    );
    SecretBytes(output)
}

fn finish_hash(mut hash: Blake2s256, parts: &[&[u8]], output: &mut [u8; HASH_LEN]) {
    for part in parts {
        hash.update(part);
    }
    hash.finalize_into(Output::<Blake2s256>::from_mut_slice(output));
}

/// Derive the two ordered outputs of Noise HKDF used by MixKey and Split.
pub fn noise_hkdf(
    chaining_key: &[u8; HASH_LEN],
    input_key_material: &[u8],
) -> (SecretBytes, SecretBytes) {
    let temp_key = hmac_blake2s(chaining_key, &[input_key_material]);
    let output1 = hmac_blake2s(temp_key.as_ref(), &[&[0x01]]);
    let output2 = hmac_blake2s(temp_key.as_ref(), &[output1.as_ref(), &[0x02]]);
    (output1, output2)
}

/// Encode a counter for Noise ChaChaPoly and the v1 data plane.
///
/// Callers enforce their protocol's counter limit before encoding.
pub fn noise_nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    nonce
}

/// Opaque failure for a ChaChaPoly operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AeadError;

impl std::fmt::Display for AeadError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ChaChaPoly operation failed")
    }
}

impl std::error::Error for AeadError {}

/// Encrypt in place and return the tag to append after the ciphertext.
///
/// The caller must use each nonce at most once with a given key.
pub fn chachapoly_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    payload: &mut [u8],
) -> Result<[u8; 16], AeadError> {
    ChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt_in_place_detached(Nonce::from_slice(nonce), aad, payload)
        .map(Into::into)
        .map_err(|_| AeadError)
}

/// Authenticate a ciphertext using the detached tag and decrypt it in place.
/// A failed authentication leaves the ciphertext unchanged.
pub fn chachapoly_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    payload: &mut [u8],
    tag: &[u8; 16],
) -> Result<(), AeadError> {
    ChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt_in_place_detached(Nonce::from_slice(nonce), aad, payload, Tag::from_slice(tag))
        .map_err(|_| AeadError)
}

/// BLAKE2s keyed with at most 32 bytes, 16 bytes of output (§0.5 `MAC128`).
///
/// # Panics
///
/// If the key is longer than 32 bytes.
pub fn blake2s_mac128(key: &[u8], input: &[u8]) -> [u8; 16] {
    use blake2::digest::Mac;
    let mut mac =
        <Blake2sMac<U16> as KeyInit>::new_from_slice(key).expect("key of at most 32 bytes");
    Mac::update(&mut mac, input);
    mac.finalize().into_bytes().into()
}

/// Constant-time check of [`blake2s_mac128`].
pub fn blake2s_mac128_verify(key: &[u8], input: &[u8], tag: &[u8; 16]) -> bool {
    bool::from(blake2s_mac128(key, input).ct_eq(tag))
}
