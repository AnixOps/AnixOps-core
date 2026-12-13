//! Public-key admission and single-signature Ed25519 verification (§2.2).

use ed25519_dalek::{Signature, VerifyingKey};
use subtle::{Choice, ConstantTimeEq, ConstantTimeLess};

/// Local signature verification failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureError {
    UnknownCaKey,
    InvalidPublicKey,
    InvalidSignature,
}

/// Admitted canonical Ed25519 public key in the nonidentity prime-order subgroup.
///
/// CA keys can be admitted once and reused across certificate verifications.
#[derive(Clone, Copy)]
pub struct Ed25519PublicKey(VerifyingKey);

impl Ed25519PublicKey {
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, SignatureError> {
        let key = VerifyingKey::from_bytes(bytes).map_err(|_| SignatureError::InvalidPublicKey)?;
        let point = key.to_edwards();
        // Dalek decodes with ZIP-215 semantics. Recompress to require the unique encoding.
        if !bool::from(point.compress().to_bytes().ct_eq(bytes))
            || key.is_weak()
            || !point.is_torsion_free()
        {
            return Err(SignatureError::InvalidPublicKey);
        }
        Ok(Self(key))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// Verifies a single signature with canonical `S` and `R` and the uncofactored equation.
    pub fn verify(&self, message: &[u8], signature: &[u8; 64]) -> Result<(), SignatureError> {
        // Enforce S < L even when another consumer enables Dalek's legacy scalar handling.
        if !bool::from(le_less_than(&signature[32..], SCALAR_ORDER)) {
            return Err(SignatureError::InvalidSignature);
        }
        // With the admitted A, a matching R = [S]B - [k]A is also in the subgroup.
        self.0
            .verify_strict(message, &Signature::from_bytes(signature))
            .map_err(|_| SignatureError::InvalidSignature)
    }
}

// Order L of the Ed25519 basepoint, little endian.
const SCALAR_ORDER: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

const FIELD_PRIME: [u8; 32] = {
    let mut bytes = [0xff; 32];
    bytes[0] = 0xed;
    bytes[31] = 0x7f;
    bytes
};

const LOW_ORDER_X25519: [[u8; 32]; 5] = [
    [0; 32],
    {
        let mut bytes = [0; 32];
        bytes[0] = 1;
        bytes
    },
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    {
        let mut bytes = FIELD_PRIME;
        bytes[0] -= 1;
        bytes
    },
];

pub(crate) fn valid_x25519_key(bytes: &[u8; 32]) -> bool {
    let canonical = le_less_than(bytes, FIELD_PRIME);
    let small_order = LOW_ORDER_X25519
        .iter()
        .fold(Choice::from(0), |found, point| found | bytes.ct_eq(point));
    bool::from(canonical & !small_order)
}

fn le_less_than(bytes: &[u8], limit: [u8; 32]) -> Choice {
    // Each later (more significant) octet overrides the lower-octet comparison if unequal.
    bytes
        .iter()
        .zip(limit)
        .fold(Choice::from(0), |less, (byte, limit)| {
            byte.ct_lt(&limit) | (byte.ct_eq(&limit) & less)
        })
}
