//! Key agreement and encapsulation for the fixed v1 suite (§3.3, §3.4, §3.6).

use crate::SecretBytes;
use core::fmt;
#[cfg(test)]
use core::sync::atomic::{AtomicUsize, Ordering};

use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Ciphertext, Encoded, EncodedSizeUser, KemCore, MlKem768};
use rand_core::{CryptoRng, RngCore};
use subtle::{Choice, ConstantTimeEq, ConstantTimeGreater};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Length of the X25519 public key and shared secret.
pub const X25519_LEN: usize = 32;
/// Length of the ML-KEM-768 encapsulation key.
pub const ML_KEM_PUBLIC_KEY_LEN: usize = 1184;
/// Length of the ML-KEM-768 ciphertext.
pub const ML_KEM_CIPHERTEXT_LEN: usize = 1088;

type KemPublicKey = <MlKem768 as KemCore>::EncapsulationKey;
type KemPrivateKey = <MlKem768 as KemCore>::DecapsulationKey;

/// A primitive failure. Handshake callers discard rejected messages locally (§3.6).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AsymmetricError {
    InvalidLength,
    NonCanonicalKemKey,
    AllZeroDh,
    KemFailure,
}

impl fmt::Display for AsymmetricError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidLength => "invalid asymmetric input length",
            Self::NonCanonicalKemKey => "non-canonical ML-KEM public key",
            Self::AllZeroDh => "all-zero X25519 shared secret",
            Self::KemFailure => "ML-KEM operation failed",
        })
    }
}

impl std::error::Error for AsymmetricError {}

/// An X25519 private key for a static or ephemeral handshake role.
pub struct X25519Secret {
    private: StaticSecret,
    public: Zeroizing<[u8; X25519_LEN]>,
    #[cfg(test)]
    dh_calls: AtomicUsize,
}

impl fmt::Debug for X25519Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("X25519Secret(..)")
    }
}

impl X25519Secret {
    /// Import a static private key.
    pub fn from_bytes(bytes: &SecretBytes) -> Self {
        let private = StaticSecret::from(*bytes.as_array());
        let public = Zeroizing::new(PublicKey::from(&private).to_bytes());
        Self {
            private,
            public,
            #[cfg(test)]
            dh_calls: AtomicUsize::new(0),
        }
    }

    pub(crate) fn generate(entropy: &mut dyn FnMut(&mut [u8])) -> Self {
        let mut bytes = Zeroizing::new([0; X25519_LEN]);
        entropy(bytes.as_mut());
        Self::from_bytes(&SecretBytes(bytes))
    }

    /// Return the public key computed at construction. Stage B only pays for `es`.
    pub fn public_key(&self) -> [u8; X25519_LEN] {
        *self.public
    }

    #[cfg(test)]
    pub(crate) fn dh_calls(&self) -> usize {
        self.dh_calls.load(Ordering::Relaxed)
    }

    /// Compute DH and reject an all-zero result (§3.6).
    pub fn diffie_hellman(&self, peer_public: &[u8]) -> Result<SecretBytes, AsymmetricError> {
        let peer_public: [u8; X25519_LEN] = peer_public
            .try_into()
            .map_err(|_| AsymmetricError::InvalidLength)?;
        #[cfg(test)]
        self.dh_calls.fetch_add(1, Ordering::Relaxed);
        let shared = self.private.diffie_hellman(&PublicKey::from(peer_public));
        if bool::from(shared.as_bytes().ct_eq(&[0; X25519_LEN])) {
            return Err(AsymmetricError::AllZeroDh);
        }
        Ok(SecretBytes::from_ref(shared.as_bytes()))
    }
}

/// An in-memory ephemeral ML-KEM-768 decapsulation key.
pub struct MlKemDecapsulationKey(KemPrivateKey);

// The upstream zeroize feature clears the private polynomial and rejection seed.
const _: fn() = || {
    fn assert_zeroizes<T: ZeroizeOnDrop>() {}
    assert_zeroizes::<KemPrivateKey>();
};

impl ZeroizeOnDrop for MlKemDecapsulationKey {}

impl fmt::Debug for MlKemDecapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MlKemDecapsulationKey(..)")
    }
}

impl MlKemDecapsulationKey {
    /// Generate a fresh key pair. The entropy callback must fully fill each
    /// requested buffer from a cryptographically secure random source.
    pub fn generate(entropy: &mut dyn FnMut(&mut [u8])) -> (Self, MlKemEncapsulationKey) {
        let (private, public) = MlKem768::generate(&mut CallbackRng(entropy));
        (Self(private), MlKemEncapsulationKey(public.as_bytes().0))
    }

    /// Check ciphertext length and apply ML-KEM's implicit rejection.
    ///
    /// A modified ciphertext of the correct length yields a pseudorandom key.
    /// The handshake authenticates the subsequent payload with the derived key.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<SecretBytes, AsymmetricError> {
        let ciphertext = Ciphertext::<MlKem768>::try_from(ciphertext)
            .map_err(|_| AsymmetricError::InvalidLength)?;
        let mut shared = self
            .0
            .decapsulate(&ciphertext)
            .map_err(|_| AsymmetricError::KemFailure)?;
        let secret = SecretBytes::from_ref(&shared.0);
        shared.as_mut_slice().zeroize();
        Ok(secret)
    }
}

/// A length- and modulus-checked ML-KEM-768 encapsulation key.
pub struct MlKemEncapsulationKey([u8; ML_KEM_PUBLIC_KEY_LEN]);

impl MlKemEncapsulationKey {
    /// Perform the FIPS 203 §7.2 input checks before the later encapsulation step.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AsymmetricError> {
        let bytes: [u8; ML_KEM_PUBLIC_KEY_LEN] = bytes
            .try_into()
            .map_err(|_| AsymmetricError::InvalidLength)?;
        // Three 384-byte polynomials encode pairs of 12-bit coefficients in
        // each three-byte chunk. Decode/re-encode is identical exactly when
        // all coefficients are below q = 3329. The last 32 bytes are the seed.
        let mut invalid = Choice::from(0);
        for &[lo, mid, hi] in bytes[..ML_KEM_PUBLIC_KEY_LEN - 32].as_chunks::<3>().0 {
            let first = u16::from(lo) | (u16::from(mid & 0x0f) << 8);
            let second = u16::from(mid >> 4) | (u16::from(hi) << 4);
            invalid |= first.ct_gt(&3328) | second.ct_gt(&3328);
        }
        if bool::from(invalid) {
            return Err(AsymmetricError::NonCanonicalKemKey);
        }
        Ok(Self(bytes))
    }

    /// Return the encoded public key.
    pub fn to_bytes(&self) -> [u8; ML_KEM_PUBLIC_KEY_LEN] {
        self.0
    }

    /// Encapsulate using a callback that fills each buffer with fresh CSPRNG bytes.
    pub fn encapsulate(
        &self,
        entropy: &mut dyn FnMut(&mut [u8]),
    ) -> Result<([u8; ML_KEM_CIPHERTEXT_LEN], SecretBytes), AsymmetricError> {
        let public = KemPublicKey::from_bytes(&Encoded::<KemPublicKey>::from(self.0));
        let (ciphertext, mut shared) = public
            .encapsulate(&mut CallbackRng(entropy))
            .map_err(|_| AsymmetricError::KemFailure)?;
        let secret = SecretBytes::from_ref(&shared.0);
        shared.as_mut_slice().zeroize();
        Ok((ciphertext.0, secret))
    }
}

// Adapt the host's entropy source to the RNG interface used by ML-KEM.
struct CallbackRng<'a>(&'a mut dyn FnMut(&mut [u8]));

impl RngCore for CallbackRng<'_> {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = Zeroizing::new([0; 4]);
        self.fill_bytes(bytes.as_mut());
        u32::from_le_bytes(*bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = Zeroizing::new([0; 8]);
        self.fill_bytes(bytes.as_mut());
        u64::from_le_bytes(*bytes)
    }

    fn fill_bytes(&mut self, output: &mut [u8]) {
        (self.0)(output);
    }

    fn try_fill_bytes(&mut self, output: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(output);
        Ok(())
    }
}

impl CryptoRng for CallbackRng<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex<const N: usize>(input: &str) -> Zeroizing<[u8; N]> {
        let mut bytes = Zeroizing::new([0; N]);
        let mut offset = 0;
        for line in input.lines() {
            let (pairs, remainder) = line.as_bytes().as_chunks::<2>();
            assert!(remainder.is_empty());
            for pair in pairs {
                let digits = std::str::from_utf8(pair).unwrap();
                bytes[offset] = u8::from_str_radix(digits, 16).unwrap();
                offset += 1;
            }
        }
        assert_eq!(offset, N);
        bytes
    }

    #[test]
    fn ml_kem_768_private_key_matches_nist_acvp() {
        // V5, NIST ACVP keyGen tcId 26.
        let d = decode_hex::<32>(include_str!("../tests/vectors/ml_kem_keygen_d.hex"));
        let z = decode_hex::<32>(include_str!("../tests/vectors/ml_kem_keygen_z.hex"));
        let expected = decode_hex::<2400>(include_str!("../tests/vectors/ml_kem_keygen_dk.hex"));
        let mut inputs = [d.as_slice(), z.as_slice()].into_iter();
        let (private, _) = MlKemDecapsulationKey::generate(&mut |out| {
            out.copy_from_slice(inputs.next().unwrap());
        });
        let mut encoded = private.0.as_bytes();
        let matches = encoded.as_slice().ct_eq(expected.as_slice());
        encoded.as_mut_slice().zeroize();
        assert!(bool::from(matches));
    }
}
