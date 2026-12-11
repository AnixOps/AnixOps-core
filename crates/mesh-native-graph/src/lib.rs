//! Certificate admission and peer authorization for native mesh (§2 and §3.8).
#![forbid(unsafe_code)]

mod cert;
mod graph;
mod key_cache;
mod peer;
mod prefixes;
mod signatures;

pub use cert::{
    Capabilities, Certificate, CertificateError, CertificateFields, CertificateHashes, Role,
};
pub use graph::*;
pub use key_cache::SigningKeyCache;
pub use peer::{active_member, authorize_peer, PeerPermissions, RejectReason};
pub use prefixes::{Prefix, PrefixError};
pub use signatures::{Ed25519PublicKey, SignatureError};
