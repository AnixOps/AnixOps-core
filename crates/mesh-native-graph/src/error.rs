//! Local rejection reasons for network graphs (§§11.2 and 11.4).

/// Why a manifest or page was refused. Values carry no secrets and are for local
/// diagnostics; §11.4 and §11.7 name the ones a node reports.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GraphError {
    /// Truncated input, trailing bytes, or a field outside its encoding.
    Encoding,
    /// Manifest header fields are outside their fixed values.
    Header,
    /// An unknown page kind rejects the whole graph.
    UnknownPageKind,
    /// A page list that is not canonical.
    PageList,
    /// A manifest, page, table or total size limit was exceeded.
    SizeLimit,
    /// `valid_until` is outside `(issued_at, issued_at + 7 days]`.
    Window,
    Network,
    /// Version zero or above 2^62.
    VersionRange,
    /// A version below the accepted one.
    Rollback,
    /// The accepted version delivered with different content.
    VersionConflict,
    /// `version_gap`: more than 2^20 above the accepted version.
    VersionGap,
    /// A first graph below the enrollment minimum (`min_graph_version` or `min_rc_version`).
    BelowEnrollment,
    Expired,
    IssuedInFuture,
    /// The CA page does not provide a trusted, current key for the signature.
    CaKey,
    CaSignature,
    /// Signature list or root fields do not match the enrolled root configuration.
    RootFields,
    RootSignature,
    /// `rc_digest` differs from the value recomputed from the manifest.
    RootContentDigest,
    /// `rs_digest` differs from the value recomputed from the baseline items.
    RootSetDigest,
    /// `rc_version` went backwards.
    RootRollback,
    /// `rc_version_conflict`: one `rc_version` with different signed values.
    RootConflict,
    /// `rc_signature_stale`.
    RootSignatureStale,
    /// `revocation_rollback`: the graph lacks items this node already holds.
    /// `highest_since` is the review version the administrator must reach (§2.8).
    RevocationRollback {
        missing: usize,
        highest_since: u64,
    },
    /// A page that every node loads is absent.
    MissingPage,
    /// A supplied page is not listed by the manifest.
    UnlistedPage,
    /// Page bytes differ from the listed hash or length.
    PageHash,
    /// Page header, `first_id`, `rc_hash` or packing does not match the manifest.
    PageContent,
    /// A record violates its field rules.
    Record,
    /// Records out of the specified order, or duplicated.
    Order,
    /// Records that contradict one another across pages.
    Consistency,
    /// The cached graph is not the one recorded in the persisted state.
    CacheMismatch,
}
