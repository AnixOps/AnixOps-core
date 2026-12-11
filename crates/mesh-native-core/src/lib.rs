//! Core library for the native mesh protocol (specification §0.7).

#![forbid(unsafe_code)]

use core::{fmt, time::Duration};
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

/// Effective Unix time (§2.5), with nanosecond precision for handshake timestamps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct WallTime(pub Duration);

/// Milliseconds on the host's monotonic clock, relative to this process epoch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct MonoMs(pub u64);

/// An owned 32-byte hash, key, or secret input cleared on drop.
pub struct SecretBytes(Zeroizing<[u8; 32]>);

impl SecretBytes {
    /// Copy from a borrowed buffer into storage that is cleared on drop.
    pub fn from_ref(bytes: &[u8; 32]) -> Self {
        let mut owned = Zeroizing::new([0; 32]);
        owned.copy_from_slice(bytes);
        Self(owned)
    }

    pub fn as_array(&self) -> &[u8; 32] {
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
