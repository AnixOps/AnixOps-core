//! Core library for the native mesh protocol (specification §0.7).

#![forbid(unsafe_code)]

pub mod asymmetric;
pub mod symmetric;

/// An owned 32-byte hash, key, or secret input cleared on drop.
pub type SecretBytes = zeroize::Zeroizing<[u8; 32]>;
