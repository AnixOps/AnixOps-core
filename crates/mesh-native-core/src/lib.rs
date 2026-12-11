//! Core library for the native mesh protocol (specification §0.7).

#![forbid(unsafe_code)]

use core::{fmt, ops::Deref};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub mod admission;
pub mod asymmetric;
pub mod authorization;
pub mod data;
pub mod fragment;
pub mod handshake;
pub mod session;
pub mod symmetric;

mod session_retry;

/// An owned 32-byte hash, key, or secret input cleared on drop.
pub struct SecretBytes(Zeroizing<[u8; 32]>);

impl SecretBytes {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }
}

impl Deref for SecretBytes {
    type Target = [u8; 32];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<[u8]> for SecretBytes {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl Zeroize for SecretBytes {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for SecretBytes {}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(..)")
    }
}
