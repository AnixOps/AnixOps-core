//! Certificate admission, network graph verification and peer authorization for
//! native mesh (§§2, 3.8 and 11.1 to 11.5).
#![forbid(unsafe_code)]

mod acl;
mod adopt;
mod cert;
mod error;
mod fuzzing;
mod graph;
mod key_cache;
mod manifest;
mod member_index;
mod members;
mod notice;
mod peer;
mod pending;
mod plan;
mod prefixes;
mod signatures;
mod snapshot;
mod tables;
mod wire;

pub use acl::{AccessList, AccessQuery, Action, Rule, BACKBONE_GROUP};
pub use adopt::{adopt, restore, Clock, Enrollment, RootPin, RootState, TrustState};

pub use cert::{
    Capabilities, Certificate, CertificateError, CertificateFields, CertificateHashes, Role,
};
pub use error::GraphError;
pub use fuzzing::decode_page_records;
pub use graph::*;
pub use key_cache::SigningKeyCache;
pub use manifest::{
    Manifest, ManifestHeader, PageItem, PageKind, MAX_MANIFEST_LEN, MAX_PAGES, MAX_PAGE_LEN,
    MAX_TOTAL_PAGE_BYTES,
};
pub use members::{BorderNode, Endpoint, MemberRecord, Region};
pub use notice::{check_restriction_pages, check_source_manifest, RestrictionSet};
pub use peer::{active_member, authorize_peer, PeerPermissions, RejectReason};
pub use pending::{ItemClass, ItemKey, Merge, PendingSet};
pub use plan::{Members, Wanted};
pub use prefixes::{private_address, Prefix, PrefixError};
pub use signatures::{Ed25519PublicKey, SignatureError};
pub use snapshot::{page_hash, Lookup, Snapshot};
pub use tables::{NameEntry, Relay, RevocationKey};
