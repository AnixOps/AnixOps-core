//! Domain contracts for the AnixOps network control kernel.
//!
//! This crate intentionally contains only pure domain types and port traits. It
//! must not depend on platform SDKs, proxy engine processes, UI code, or network
//! transports.

use std::error::Error;
use std::fmt::{Display, Formatter};

/// Result type used by domain ports.
pub type DomainResult<T> = Result<T, DomainError>;

/// Stable schema version for configuration documents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchemaVersion(u32);

impl SchemaVersion {
    /// Creates a schema version.
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// Returns the numeric schema version.
    pub const fn value(self) -> u32 {
        self.0
    }
}

/// Error returned by domain ports when an operation cannot produce a valid value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainError {
    pub code: String,
    pub message: String,
}

impl DomainError {
    /// Creates a domain error with a stable code and human-readable message.
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl Display for DomainError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}

impl Error for DomainError {}

/// Diagnostic severity for validation, parsing, and runtime explanations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DiagnosticSeverity {
    Info,
    Warning,
    Error,
}

/// Human- and machine-readable diagnostic message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub severity: DiagnosticSeverity,
    pub code: String,
    pub message: String,
    pub source: Option<String>,
}

impl Diagnostic {
    /// Creates a diagnostic message.
    pub fn new(
        severity: DiagnosticSeverity,
        code: impl Into<String>,
        message: impl Into<String>,
        source: Option<String>,
    ) -> Self {
        Self {
            severity,
            code: code.into(),
            message: message.into(),
            source,
        }
    }
}

/// Generic key/value metadata used by domain inputs.
#[derive(Clone, PartialEq, Eq)]
pub struct MetadataEntry {
    pub key: String,
    pub value: String,
}

impl std::fmt::Debug for MetadataEntry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let is_sensitive = matches!(
            self.key.as_str(),
            NODE_METADATA_SHADOWSOCKS_PASSWORD
                | NODE_METADATA_TROJAN_PASSWORD
                | NODE_METADATA_HYSTERIA2_PASSWORD
                | NODE_METADATA_HYSTERIA2_OBFS_PASSWORD
                | NODE_METADATA_TUIC_PASSWORD
                | NODE_METADATA_SNELL_PSK
                | NODE_METADATA_SNELL_USER_KEY
                | NODE_METADATA_WIREGUARD_PRIVATE_KEY
                | NODE_METADATA_WIREGUARD_PRE_SHARED_KEY
        ) || self.key.ends_with(".password");
        formatter
            .debug_struct("MetadataEntry")
            .field("key", &self.key)
            .field(
                "value",
                &if is_sensitive {
                    "[REDACTED]"
                } else {
                    &self.value
                },
            )
            .finish()
    }
}

pub type Metadata = Vec<MetadataEntry>;

pub mod maintenance;

pub const NODE_METADATA_SHADOWSOCKS_METHOD: &str = "shadowsocks.method";
pub const NODE_METADATA_SHADOWSOCKS_PASSWORD: &str = "shadowsocks.password";
/// The SIP003 plugin a Shadowsocks node needs (`obfs-local`, `v2ray-plugin`,
/// `shadow-tls`, ...), by name only: its options can hold passwords. The
/// engine implements no plugin, so such a node cannot run.
pub const NODE_METADATA_SHADOWSOCKS_PLUGIN: &str = "shadowsocks.plugin";
pub const NODE_METADATA_TROJAN_PASSWORD: &str = "trojan.password";
pub const NODE_METADATA_VLESS_UUID: &str = "vless.uuid";
pub const NODE_METADATA_VMESS_UUID: &str = "vmess.uuid";
pub const NODE_METADATA_VMESS_SECURITY: &str = "vmess.security";
pub const NODE_METADATA_VMESS_ALTER_ID: &str = "vmess.alter_id";
pub const NODE_METADATA_VLESS_FLOW: &str = "vless.flow";
/// VLESS `encryption` when it is not `none` (Xray VLESS Encryption, not implemented).
pub const NODE_METADATA_VLESS_ENCRYPTION: &str = "vless.encryption";
pub const NODE_METADATA_HYSTERIA2_PASSWORD: &str = "hysteria2.password";
pub const NODE_METADATA_HYSTERIA2_SERVER_PORTS: &str = "hysteria2.server_ports";
pub const NODE_METADATA_HYSTERIA2_OBFS_TYPE: &str = "hysteria2.obfs.type";
pub const NODE_METADATA_HYSTERIA2_OBFS_PASSWORD: &str = "hysteria2.obfs.password";
pub const NODE_METADATA_HYSTERIA2_OBFS_MIN_PACKET_SIZE: &str = "hysteria2.obfs.min_packet_size";
pub const NODE_METADATA_HYSTERIA2_OBFS_MAX_PACKET_SIZE: &str = "hysteria2.obfs.max_packet_size";
pub const NODE_METADATA_TUIC_UUID: &str = "tuic.uuid";
pub const NODE_METADATA_TUIC_PASSWORD: &str = "tuic.password";
pub const NODE_METADATA_TUIC_CONGESTION_CONTROL: &str = "tuic.congestion_control";
pub const NODE_METADATA_MIERU_USERNAME: &str = "mieru.username";
pub const NODE_METADATA_MIERU_PASSWORD: &str = "mieru.password";
/// `TCP` or `UDP`, the transport of the binding the endpoint port came from.
pub const NODE_METADATA_MIERU_TRANSPORT: &str = "mieru.transport";
/// `low-high`, when the server listens on a port range.
pub const NODE_METADATA_MIERU_PORT_RANGE: &str = "mieru.port_range";
pub const NODE_METADATA_MIERU_MTU: &str = "mieru.mtu";
pub const NODE_METADATA_MIERU_MULTIPLEXING: &str = "mieru.multiplexing";
pub const NODE_METADATA_MIERU_HANDSHAKE_MODE: &str = "mieru.handshake_mode";
pub const NODE_METADATA_MIERU_TRAFFIC_PATTERN: &str = "mieru.traffic_pattern";
pub const NODE_METADATA_SNELL_PSK: &str = "snell.psk";
pub const NODE_METADATA_SNELL_VERSION: &str = "snell.version";
pub const NODE_METADATA_SNELL_MODE: &str = "snell.mode";
pub const NODE_METADATA_SNELL_OBFS: &str = "snell.obfs";
pub const NODE_METADATA_SNELL_OBFS_HOST: &str = "snell.obfs_host";
pub const NODE_METADATA_SNELL_OBFS_URI: &str = "snell.obfs_uri";
pub const NODE_METADATA_SNELL_REUSE: &str = "snell.reuse";
pub const NODE_METADATA_SNELL_USER_KEY: &str = "snell.user_key";
/// Username of an HTTP or SOCKS5 proxy node. The node runs over TLS (an
/// HTTPS proxy) when [`NODE_METADATA_TLS_ENABLED`] is `true`.
pub const NODE_METADATA_PROXY_USERNAME: &str = "proxy.username";
/// Password of an HTTP or SOCKS5 proxy node.
pub const NODE_METADATA_PROXY_PASSWORD: &str = "proxy.password";
pub const NODE_METADATA_IWAN_USERNAME: &str = "iwan.username";
pub const NODE_METADATA_IWAN_PASSWORD: &str = "iwan.password";
pub const NODE_METADATA_IWAN_MTU: &str = "iwan.mtu";
pub const NODE_METADATA_IWAN_ENCRYPT: &str = "iwan.encrypt";
pub const NODE_METADATA_ANX_USER_KEY: &str = "anx.user_key";
pub const NODE_METADATA_ANX_PUBLIC_KEY: &str = "anx.public_key";
pub const NODE_METADATA_ANX_SERVER_NAME: &str = "anx.server_name";
pub const NODE_METADATA_ANX_ALPN: &str = "anx.alpn";
pub const NODE_METADATA_ANX_FINGERPRINT: &str = "anx.fingerprint";
pub const NODE_METADATA_ANX_JACKET: &str = "anx.jacket";
pub const NODE_METADATA_ANX_WG_PORT: &str = "anx.wg_port";
/// TCP port of the ANX-bare jacket (user to domestic ingress only).
pub const NODE_METADATA_ANX_BARE_PORT: &str = "anx.bare_port";
/// The subscription origin (`scheme://host:port`) whose ANX license applies to
/// the node (anx spec §2.4.1: one device key per origin). Only the client sets
/// it, from where it fetched the subscription; it never comes from the
/// subscription's own text.
pub const NODE_METADATA_ANX_LICENSE_ORIGIN: &str = "anx.license_origin";
/// Id of the node this one connects through (`via`, a proxy chain).
pub const NODE_METADATA_VIA: &str = "proxy.via";
/// Client multiplexing the subscription turned on for the node (Clash
/// `smux`, sing-box `multiplex`), as the engine's `multiplex` JSON object.
pub const NODE_METADATA_MULTIPLEX: &str = "proxy.multiplex";
/// How the node's traffic crosses the border, from an AnixOps subscription's
/// `#anixops:path=trunk` line: `trunk` for a domestic ingress whose
/// cross-border leg is a link many users share. Clients pick such a node by
/// default (anx FUTURE-IMPROVEMENTS F-51, 默认路径规则).
pub const NODE_METADATA_PATH: &str = "proxy.path";
/// The `NODE_METADATA_PATH` value of a trunk node.
pub const NODE_PATH_TRUNK: &str = "trunk";
/// The subscription's name for that node when it could not be resolved to
/// an imported node; such a node cannot run.
pub const NODE_METADATA_VIA_UNRESOLVED: &str = "proxy.via_unresolved";
/// An option of the node's source the parser recognized but no node field
/// can carry, as one of the `NODE_UNSUPPORTED_OPTION_*` codes. Running the
/// node without it would connect differently from what the source asks
/// (without its TLS, through another transport), so such a node cannot run.
pub const NODE_METADATA_UNSUPPORTED_OPTION: &str = "proxy.unsupported_option";
/// Clash `network: http`, Loon `transport=http`, Quantumult X `obfs=http`:
/// HTTP/1.1 request header obfuscation.
pub const NODE_UNSUPPORTED_OPTION_HTTP_OBFS: &str = "http-obfs";
/// A transport (`network`, `transport=`, `obfs=`) no reader knows.
pub const NODE_UNSUPPORTED_OPTION_TRANSPORT: &str = "transport";
/// Encrypted Client Hello turned on (Clash `ech-opts`).
pub const NODE_UNSUPPORTED_OPTION_ECH: &str = "ech";
/// XHTTP settings other than path, host, mode and headers (Clash `xhttp-opts`).
pub const NODE_UNSUPPORTED_OPTION_XHTTP: &str = "xhttp-option";
/// Extra request headers or a request path of an HTTP proxy node (Clash
/// `headers`, sing-box `headers` and `path`).
pub const NODE_UNSUPPORTED_OPTION_HTTP_PROXY_HEADERS: &str = "http-proxy-headers";
pub const NODE_METADATA_WIREGUARD_PRIVATE_KEY: &str = "wireguard.private_key";
pub const NODE_METADATA_WIREGUARD_PEER_PUBLIC_KEY: &str = "wireguard.peer_public_key";
pub const NODE_METADATA_WIREGUARD_LOCAL_ADDRESS: &str = "wireguard.local_address";
pub const NODE_METADATA_WIREGUARD_PRE_SHARED_KEY: &str = "wireguard.pre_shared_key";
pub const NODE_METADATA_WIREGUARD_MTU: &str = "wireguard.mtu";
/// The peer's AllowedIPs, comma-separated CIDRs.
pub const NODE_METADATA_WIREGUARD_ALLOWED_IPS: &str = "wireguard.allowed_ips";
/// Three reserved header bytes (Cloudflare WARP), comma-separated decimals.
pub const NODE_METADATA_WIREGUARD_RESERVED: &str = "wireguard.reserved";
pub const NODE_METADATA_TLS_SERVER_NAME: &str = "tls.server_name";
pub const NODE_METADATA_TLS_ENABLED: &str = "tls.enabled";
pub const NODE_METADATA_TLS_INSECURE: &str = "tls.insecure";
pub const NODE_METADATA_TLS_ALPN: &str = "tls.alpn";
/// Certificate pins: SHA-256 digests of the server's whole leaf certificate
/// (DER), comma-separated, in lowercase hex (Hysteria2 `pinSHA256`, Xray
/// `pcs`, sing-box `certificate_sha256`, Clash `fingerprint`, Surge
/// `server-cert-fingerprint-sha256`, Loon and Quantumult X
/// `tls-cert-sha256`). The leaf has to match one of these or one of
/// [`NODE_METADATA_TLS_CERTIFICATE_PUBLIC_KEY_SHA256`], with or without
/// `tls.insecure`.
pub const NODE_METADATA_TLS_CERTIFICATE_SHA256: &str = "tls.certificate_sha256";
/// Public key pins: SHA-256 digests of the leaf certificate's
/// SubjectPublicKeyInfo (DER), comma-separated, in standard base64 (sing-box
/// `certificate_public_key_sha256`, Loon and Quantumult X
/// `tls-pubkey-sha256`). Imports before [`NODE_METADATA_TLS_CERTIFICATE_SHA256`]
/// existed kept share-link certificate pins here in hex; a hex value here is
/// read as a certificate pin.
pub const NODE_METADATA_TLS_CERTIFICATE_PUBLIC_KEY_SHA256: &str =
    "tls.certificate_public_key_sha256";
pub const NODE_METADATA_TLS_UTLS_FINGERPRINT: &str = "tls.utls.fingerprint";
pub const NODE_METADATA_TLS_REALITY_PUBLIC_KEY: &str = "tls.reality.public_key";
pub const NODE_METADATA_TLS_REALITY_SHORT_ID: &str = "tls.reality.short_id";
pub const NODE_METADATA_V2RAY_TRANSPORT_TYPE: &str = "v2ray.transport.type";
pub const NODE_METADATA_V2RAY_TRANSPORT_HOST: &str = "v2ray.transport.host";
pub const NODE_METADATA_V2RAY_TRANSPORT_PATH: &str = "v2ray.transport.path";
pub const NODE_METADATA_V2RAY_TRANSPORT_SERVICE_NAME: &str = "v2ray.transport.service_name";
/// XHTTP upload mode (`auto`, `packet-up`, `stream-up`, `stream-one`).
pub const NODE_METADATA_V2RAY_TRANSPORT_MODE: &str = "v2ray.transport.mode";
/// XHTTP `extra` settings as the share link carries them (JSON text).
pub const NODE_METADATA_V2RAY_TRANSPORT_EXTRA: &str = "v2ray.transport.extra";
pub const NODE_METADATA_SOURCE_FORMAT: &str = "subscription.source_format";
/// The id a subscription node had in releases before stable node ids
/// (its name made ASCII plus a position-dependent suffix). Clients look a
/// saved selection up by it once, on the subscription content they stored,
/// and then save the node's current id; see `config_core::node_id`.
pub const NODE_METADATA_LEGACY_ID: &str = "subscription.legacy_id";

/// Operating system capability target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperatingSystem {
    Linux,
    Macos,
    Windows,
    Ios,
    Unknown,
}

/// Platform capabilities visible to the domain layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformCapabilities {
    pub os: OperatingSystem,
    pub supports_tunnel: bool,
    pub supports_mitm: bool,
    pub supports_embedded_runtime: bool,
}

/// Availability of a platform feature after permissions and platform limits are considered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlatformFeatureState {
    Available,
    Unavailable { reason: String },
    Unknown,
}

impl PlatformFeatureState {
    /// Creates an available platform feature state.
    pub const fn available() -> Self {
        Self::Available
    }

    /// Creates an unavailable platform feature state with a stable denial reason.
    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self::Unavailable {
            reason: reason.into(),
        }
    }

    /// Creates an unknown platform feature state.
    pub const fn unknown() -> Self {
        Self::Unknown
    }

    /// Returns whether the feature is currently available.
    pub fn is_available(&self) -> bool {
        matches!(self, Self::Available)
    }

    /// Returns the reason a feature cannot be used yet.
    pub fn denial_reason(&self) -> Option<&str> {
        match self {
            Self::Available => None,
            Self::Unavailable { reason } => Some(reason.as_str()),
            Self::Unknown => Some("platform feature availability is unknown"),
        }
    }
}

/// Trust state of the MITM certificate visible to the domain layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CertificateTrustState {
    NotInstalled,
    InstalledUntrusted,
    Trusted,
    Revoked,
    Unknown,
}

impl CertificateTrustState {
    /// Returns whether a certificate is present on the platform.
    pub fn is_installed(self) -> bool {
        matches!(
            self,
            Self::InstalledUntrusted | Self::Trusted | Self::Revoked
        )
    }

    /// Returns whether the platform currently trusts the MITM certificate.
    pub fn is_trusted(self) -> bool {
        self == Self::Trusted
    }

    /// Returns a denial reason when the certificate cannot be used for MITM.
    pub fn denial_reason(self) -> Option<&'static str> {
        match self {
            Self::Trusted => None,
            Self::NotInstalled => Some("mitm certificate is not installed"),
            Self::InstalledUntrusted => Some("mitm certificate is installed but not trusted"),
            Self::Revoked => Some("mitm certificate is revoked"),
            Self::Unknown => Some("mitm certificate trust state is unknown"),
        }
    }
}

/// MITM certificate status reported by a platform adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MitmCertificateStatus {
    pub state: CertificateTrustState,
    pub subject: Option<String>,
    pub fingerprint_sha256: Option<String>,
    pub diagnostics: Vec<Diagnostic>,
}

impl MitmCertificateStatus {
    /// Creates MITM certificate status with no certificate metadata.
    pub fn new(state: CertificateTrustState) -> Self {
        Self {
            state,
            subject: None,
            fingerprint_sha256: None,
            diagnostics: Vec::new(),
        }
    }

    /// Returns whether the certificate is installed on the platform.
    pub fn is_installed(&self) -> bool {
        self.state.is_installed()
    }

    /// Returns whether the certificate is trusted by the platform.
    pub fn is_trusted(&self) -> bool {
        self.state.is_trusted()
    }
}

/// Rich platform capability status visible to domain services and clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformCapabilityStatus {
    pub os: OperatingSystem,
    pub tunnel: PlatformFeatureState,
    pub mitm: PlatformFeatureState,
    pub embedded_runtime: PlatformFeatureState,
    pub remote_script_execution: PlatformFeatureState,
    pub mitm_certificate: MitmCertificateStatus,
    pub diagnostics: Vec<Diagnostic>,
}

impl PlatformCapabilityStatus {
    /// Returns whether MITM can be used now, including certificate trust.
    pub fn mitm_available(&self) -> bool {
        self.mitm.is_available() && self.mitm_certificate.is_trusted()
    }

    /// Returns the first reason MITM cannot be used now.
    pub fn mitm_denied_reason(&self) -> Option<&str> {
        self.mitm
            .denial_reason()
            .or_else(|| self.mitm_certificate.state.denial_reason())
    }
}

/// Normalized configuration snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigSnapshot {
    pub version: SchemaVersion,
    pub profiles: Vec<String>,
    pub listeners: Vec<ListenerDescriptor>,
    pub nodes: Vec<NodeDescriptor>,
    pub policies: Vec<RuleSet>,
    pub dns: Vec<DnsUpstream>,
    pub plugins: Vec<PluginManifest>,
}

/// Inbound listener protocol family.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ListenerKind {
    LocalTcp,
    Socks,
    Http,
    Tun,
    Other(String),
}

/// Listener bind address without socket ownership.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ListenerBind {
    pub host: String,
    pub port: u16,
}

/// Transport network accepted by a listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ListenerNetwork {
    Tcp,
    Udp,
    TcpUdp,
}

/// Route entry selected by a listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenerRoute {
    RuleSet { rule_set_id: String },
    DefaultAction(RouteAction),
}

/// Normalized inbound listener description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerDescriptor {
    pub id: String,
    pub enabled: bool,
    pub kind: ListenerKind,
    pub bind: ListenerBind,
    pub network: ListenerNetwork,
    pub route: ListenerRoute,
    pub tags: Vec<String>,
    pub metadata: Metadata,
}

/// Proxy protocol family.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Protocol {
    Http,
    Socks,
    Shadowsocks,
    Vmess,
    Vless,
    Trojan,
    Hysteria,
    Hysteria2,
    Tuic,
    WireGuard,
    Mieru,
    Snell,
    /// Panabit iWAN, a layer-3 tunnel (docs/protocols/iwan.md).
    Iwan,
    /// ANX-A, AnixOps' private protocol under the A2 jacket. The public
    /// build only parses it; a client build that compiles the protocol in
    /// runs it.
    Anx,
    Other(String),
}

/// Network endpoint without transport ownership.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

/// Normalized proxy node description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeDescriptor {
    pub id: String,
    pub name: String,
    pub protocol: Protocol,
    pub endpoint: Endpoint,
    pub tags: Vec<String>,
    pub metadata: Metadata,
}

/// Subscription source descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionSource {
    pub id: String,
    pub location: String,
}

/// Raw subscription payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSubscription {
    pub source_id: String,
    pub content: String,
}

/// Parsed subscription before normalization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionDocument {
    pub nodes: Vec<NodeDescriptor>,
    pub rules: Vec<RuleSet>,
    pub diagnostics: Vec<Diagnostic>,
}

/// Normalized node and rule catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeCatalog {
    pub nodes: Vec<NodeDescriptor>,
    pub rules: Vec<RuleSet>,
}

/// Route action selected by policy routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteAction {
    Direct,
    Proxy { node_id: String },
    Reject,
}

/// Route matching rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteRule {
    pub id: String,
    pub priority: u32,
    pub action: RouteAction,
    pub metadata: Metadata,
}

/// Policy routing rule set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSet {
    pub id: String,
    pub rules: Vec<RouteRule>,
    pub default_action: RouteAction,
}

/// Network family for route decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    Tcp,
    Udp,
}

/// Route decision input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteContext {
    pub network: Network,
    pub source: Endpoint,
    pub destination: Endpoint,
    pub metadata: Metadata,
}

/// Runtime health state for a node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeRuntimeState {
    pub node_id: String,
    pub healthy: bool,
}

/// Runtime state available to policy routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeState {
    pub nodes: Vec<NodeRuntimeState>,
}

/// Supported proxy engine family.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ProxyEngineKind {
    Native,
    Other(String),
}

/// Capability exposed by a proxy execution engine adapter.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ProxyEngineCapability {
    TcpProxy,
    UdpProxy,
    Tun,
    Dns,
    Mitm,
    HotReload,
    HealthCheck,
}

/// Available proxy execution engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyEngineDescriptor {
    pub id: String,
    pub kind: ProxyEngineKind,
    pub version: Option<String>,
    pub capabilities: Vec<ProxyEngineCapability>,
}

/// Standardized engine configuration input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyEngineConfig {
    pub engine_id: String,
    pub config: ConfigSnapshot,
    pub nodes: Vec<NodeDescriptor>,
    pub metadata: Metadata,
}

/// Proxy execution engine lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProxyEngineLifecycleState {
    Stopped,
    Starting,
    Running,
    Degraded,
    Reloading,
    Stopping,
    Failed,
    RollingBack,
}

/// Proxy execution engine status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyEngineStatus {
    pub engine_id: String,
    pub state: ProxyEngineLifecycleState,
    pub diagnostics: Vec<Diagnostic>,
}

/// Evidence collected by an engine adapter health probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyEngineHealthReport {
    pub engine_id: String,
    pub state: ProxyEngineLifecycleState,
    pub config_validated: bool,
    pub runtime_resources_ready: bool,
    pub listener_reachable: bool,
    pub diagnostics: Vec<Diagnostic>,
}

impl ProxyEngineHealthReport {
    /// Returns true only when every engine-owned readiness check succeeded.
    pub fn is_healthy(&self) -> bool {
        self.state == ProxyEngineLifecycleState::Running
            && self.config_validated
            && self.runtime_resources_ready
            && self.listener_reachable
    }
}

/// Proxy execution engine event kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProxyEngineEventKind {
    Started,
    Reloaded,
    Stopped,
    HealthChanged,
    Failed,
}

/// Proxy execution engine event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyEngineEvent {
    pub engine_id: String,
    pub kind: ProxyEngineEventKind,
    pub diagnostics: Vec<Diagnostic>,
}

/// Durable control-plane snapshot captured before a lifecycle mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyEngineSnapshot {
    pub engine_id: String,
    pub config: ProxyEngineConfig,
    pub status: ProxyEngineStatus,
}

/// Result of preparing an adapter request for a lifecycle mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyEnginePrepareReport {
    pub snapshot: ProxyEngineSnapshot,
    pub diagnostics: Vec<Diagnostic>,
}

/// Request to restore the configuration captured by a lifecycle snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyEngineRollbackRequest {
    pub snapshot: ProxyEngineSnapshot,
    pub expected_state: ProxyEngineLifecycleState,
}

/// Verifies that an adapter-reported lifecycle transition is allowed by the
/// shared control-plane state machine. Adapters may collapse transient states
/// (for example, `Stopped -> Running`) but may not skip a recovery boundary.
pub fn validate_proxy_engine_transition(
    current: ProxyEngineLifecycleState,
    next: ProxyEngineLifecycleState,
) -> DomainResult<()> {
    if current == next {
        return Ok(());
    }

    let allowed = match current {
        ProxyEngineLifecycleState::Stopped => {
            matches!(
                next,
                ProxyEngineLifecycleState::Starting | ProxyEngineLifecycleState::Running
            )
        }
        ProxyEngineLifecycleState::Starting => matches!(
            next,
            ProxyEngineLifecycleState::Running
                | ProxyEngineLifecycleState::Degraded
                | ProxyEngineLifecycleState::Stopping
                | ProxyEngineLifecycleState::Failed
        ),
        ProxyEngineLifecycleState::Running => matches!(
            next,
            ProxyEngineLifecycleState::Degraded
                | ProxyEngineLifecycleState::Reloading
                | ProxyEngineLifecycleState::Stopping
                | ProxyEngineLifecycleState::Stopped
                | ProxyEngineLifecycleState::Failed
                | ProxyEngineLifecycleState::RollingBack
        ),
        ProxyEngineLifecycleState::Degraded => matches!(
            next,
            ProxyEngineLifecycleState::Running
                | ProxyEngineLifecycleState::Reloading
                | ProxyEngineLifecycleState::Stopping
                | ProxyEngineLifecycleState::Stopped
                | ProxyEngineLifecycleState::Failed
                | ProxyEngineLifecycleState::RollingBack
        ),
        ProxyEngineLifecycleState::Reloading => matches!(
            next,
            ProxyEngineLifecycleState::Running
                | ProxyEngineLifecycleState::Degraded
                | ProxyEngineLifecycleState::Failed
                | ProxyEngineLifecycleState::RollingBack
        ),
        ProxyEngineLifecycleState::Stopping => matches!(
            next,
            ProxyEngineLifecycleState::Stopped | ProxyEngineLifecycleState::Failed
        ),
        ProxyEngineLifecycleState::Failed => matches!(
            next,
            ProxyEngineLifecycleState::Stopped
                | ProxyEngineLifecycleState::Starting
                | ProxyEngineLifecycleState::RollingBack
        ),
        ProxyEngineLifecycleState::RollingBack => matches!(
            next,
            ProxyEngineLifecycleState::Running
                | ProxyEngineLifecycleState::Degraded
                | ProxyEngineLifecycleState::Stopped
                | ProxyEngineLifecycleState::Failed
        ),
    };

    if allowed {
        return Ok(());
    }

    Err(DomainError::new(
        "control.engine.lifecycle_transition_invalid",
        format!(
            "proxy engine lifecycle transition from {:?} to {:?} is not allowed",
            current, next
        ),
    ))
}

/// Maximum number of lifecycle events exposed by one control-plane query.
pub const MAX_PROXY_ENGINE_EVENTS: usize = 128;

/// Verifies the stable identity and expected lifecycle state returned by an adapter.
pub fn validate_proxy_engine_status(
    status: &ProxyEngineStatus,
    expected_engine_id: &str,
    expected_state: ProxyEngineLifecycleState,
) -> DomainResult<()> {
    if status.engine_id != expected_engine_id {
        return Err(DomainError::new(
            "control.engine.status_engine_id_mismatch",
            format!(
                "proxy engine adapter returned status for '{}' while '{}' was requested",
                status.engine_id, expected_engine_id
            ),
        ));
    }

    if status.state != expected_state {
        return Err(DomainError::new(
            "control.engine.lifecycle_state_unexpected",
            format!(
                "proxy engine '{}' returned state {:?}, expected {:?}",
                expected_engine_id, status.state, expected_state
            ),
        ));
    }

    Ok(())
}

/// Returns only the newest bounded portion of an adapter event history.
pub fn bound_proxy_engine_events(events: Vec<ProxyEngineEvent>) -> Vec<ProxyEngineEvent> {
    let start = events.len().saturating_sub(MAX_PROXY_ENGINE_EVENTS);
    events.into_iter().skip(start).collect()
}

/// Compiled routing rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledRules {
    pub rule_set_id: String,
}

/// Route decision output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteDecision {
    pub action: RouteAction,
    pub reason: String,
    pub diagnostics: Vec<Diagnostic>,
}

/// DNS record type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DnsRecordType {
    A,
    Aaaa,
    Cname,
    Txt,
    Other,
}

/// DNS policy input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuery {
    pub name: String,
    pub record_type: DnsRecordType,
    pub client_context: Metadata,
}

/// DNS upstream descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsUpstream {
    pub id: String,
    pub endpoint: Endpoint,
}

/// DNS resolution strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DnsStrategy {
    System,
    Remote,
    Direct,
}

/// DNS cache policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CachePolicy {
    UseCache,
    Refresh,
    Bypass,
}

/// DNS decision output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsDecision {
    pub upstream: Option<DnsUpstream>,
    pub strategy: DnsStrategy,
    pub cache_policy: CachePolicy,
    pub diagnostics: Vec<Diagnostic>,
}

/// Cached DNS result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedDnsResult {
    pub query: DnsQuery,
    pub values: Vec<String>,
}

/// DNS cache update event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheEvent {
    pub query: DnsQuery,
    pub values: Vec<String>,
    pub policy: CachePolicy,
}

/// Plugin permission declaration.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PluginPermission {
    ReadRequest,
    ModifyRequest,
    ReadResponse,
    ModifyResponse,
    NetworkAccess,
    PersistentStorage,
    RedirectTraffic,
}

/// Plugin hook declaration.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HookPoint {
    Request,
    Response,
}

/// MITM plugin manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginManifest {
    pub id: String,
    pub version: String,
    pub permissions: Vec<PluginPermission>,
    pub hooks: Vec<HookPoint>,
}

/// Plugin package payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginPackage {
    pub manifest: PluginManifest,
    pub source: String,
}

/// Granted plugin permissions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantedPermissions {
    pub permissions: Vec<PluginPermission>,
}

/// Loaded plugin instance descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginInstance {
    pub manifest: PluginManifest,
    /// Optional loaded source snapshot for stateless adapters.
    ///
    /// This field is owned by the plugin service boundary and must not be
    /// surfaced in client status, diagnostics, release notes, or logs.
    pub loaded_source: Option<String>,
}

/// HTTP event visible to plugin logic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpEvent {
    pub request_id: String,
    pub headers: Metadata,
    pub body: Vec<u8>,
}

/// HTTP MITM phase used by plugin mutation planning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpMitmPhase {
    Request,
    Response,
}

/// Rich HTTP MITM event visible to mutation-capable plugin logic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpMitmEvent {
    pub request_id: String,
    pub url: String,
    pub method: Option<String>,
    pub phase: HttpMitmPhase,
    pub status_code: Option<u16>,
    pub headers: Metadata,
    pub body: Vec<u8>,
}

impl HttpMitmEvent {
    /// Converts this rich MITM event to the legacy read-only HTTP event shape.
    pub fn legacy_event(&self) -> HttpEvent {
        HttpEvent {
            request_id: self.request_id.clone(),
            headers: self.headers.clone(),
            body: self.body.clone(),
        }
    }
}

/// Terminal action selected by MITM plugin policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpMitmAction {
    Continue,
    Redirect {
        status_code: u16,
        location: String,
    },
    Reject {
        status_code: u16,
    },
    /// Answers the request locally without contacting the origin, for
    /// example a Loon `[Map Local]` line.
    Respond {
        status_code: u16,
        headers: Vec<MetadataEntry>,
        body: Vec<u8>,
    },
}

/// Host-level MITM decision for one connection attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MitmHostnameDecision {
    /// The host is outside the plugin's MITM hostname list.
    Bypass,
    /// TCP TLS to the host is intercepted.
    Intercept,
    /// QUIC to the host must be refused so the client falls back to TCP TLS.
    RejectQuic,
}

/// Header mutation operation selected by plugin policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpHeaderMutationOperation {
    Add,
    Replace,
    Delete,
    Set,
}

/// Header mutation planned by plugin policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpHeaderMutation {
    pub operation: HttpHeaderMutationOperation,
    pub name: String,
    pub value: Option<String>,
}

/// Body mutation planned by plugin policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpBodyMutation {
    pub body: Vec<u8>,
    pub truncated: bool,
}

/// Script dispatch phase planned by plugin policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpMitmScriptKind {
    Request,
    Response,
}

/// Script dispatch planned by plugin policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpMitmScriptDispatch {
    pub kind: HttpMitmScriptKind,
    pub phase: HttpMitmPhase,
    pub requires_body: bool,
    pub timeout_ms: usize,
    pub max_size: usize,
    pub script_path: String,
    pub tag: String,
    pub argument: String,
    /// Loon/Surge `binary-body-mode`: the script gets the body as bytes.
    pub binary_body_mode: bool,
}

/// MITM plugin mutation plan consumed by a future HTTP/TLS data plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpMitmOutcome {
    pub action: HttpMitmAction,
    pub header_mutations: Vec<HttpHeaderMutation>,
    pub body_mutation: Option<HttpBodyMutation>,
    pub script_dispatch: Option<HttpMitmScriptDispatch>,
    pub audits: Vec<AuditEvent>,
    pub diagnostics: Vec<Diagnostic>,
}

/// Security audit decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditDecision {
    Allowed,
    Denied,
}

/// Security-sensitive audit event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub actor: String,
    pub action: String,
    pub decision: AuditDecision,
    pub reason: Option<String>,
}

/// MITM plugin operation result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginResult {
    pub audits: Vec<AuditEvent>,
    pub diagnostics: Vec<Diagnostic>,
}

/// Control API caller context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerContext {
    pub actor: String,
    pub permissions: Vec<String>,
}

/// Control API status query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusQuery {
    pub scope: String,
}

/// Control API status snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusSnapshot {
    pub status: String,
    pub diagnostics: Vec<Diagnostic>,
}

/// Control API operation result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationResult {
    pub accepted: bool,
    pub diagnostics: Vec<Diagnostic>,
    pub audits: Vec<AuditEvent>,
}

/// Reload operation scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReloadScope {
    pub target: String,
}

/// Stop operation scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopScope {
    pub target: String,
}

/// Diagnostic query scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticScope {
    pub target: String,
}

/// Configuration domain port.
pub trait ConfigurationService {
    fn validate(&self, raw_config: &str, capabilities: &PlatformCapabilities) -> Vec<Diagnostic>;

    fn normalize(
        &self,
        raw_config: &str,
        capabilities: &PlatformCapabilities,
    ) -> DomainResult<ConfigSnapshot>;

    fn migrate(
        &self,
        raw_config: &str,
        from_version: SchemaVersion,
        to_version: SchemaVersion,
    ) -> DomainResult<String>;
}

/// Platform capability domain port.
pub trait PlatformCapabilityService {
    fn status(&self) -> DomainResult<PlatformCapabilityStatus>;
}

/// Subscription parsing domain port.
pub trait SubscriptionService {
    fn fetch(&self, source: &SubscriptionSource) -> DomainResult<RawSubscription>;

    fn parse(&self, raw_subscription: &RawSubscription) -> DomainResult<SubscriptionDocument>;

    fn normalize(&self, document: &SubscriptionDocument) -> DomainResult<NodeCatalog>;
}

/// Policy routing domain port.
pub trait PolicyRoutingService {
    fn compile(&self, rule_set: &RuleSet) -> DomainResult<CompiledRules>;

    fn decide(
        &self,
        route_context: &RouteContext,
        compiled_rules: &CompiledRules,
        runtime_state: &RuntimeState,
    ) -> DomainResult<RouteDecision>;

    fn explain(&self, route_decision: &RouteDecision) -> Vec<Diagnostic>;
}

/// Legacy proxy execution engine domain port.
pub trait ProxyEngineService {
    fn list_engines(&self) -> Vec<ProxyEngineDescriptor>;

    fn validate_config(&self, engine_config: &ProxyEngineConfig) -> Vec<Diagnostic>;

    fn start(&self, engine_config: &ProxyEngineConfig) -> DomainResult<ProxyEngineStatus>;

    fn reload(&self, engine_config: &ProxyEngineConfig) -> DomainResult<ProxyEngineStatus>;

    fn stop(&self, engine_id: &str) -> DomainResult<ProxyEngineStatus>;

    /// Restores a configuration snapshot when the legacy service owns enough
    /// runtime state to perform that operation.
    fn rollback(&self, _request: &ProxyEngineRollbackRequest) -> DomainResult<ProxyEngineStatus> {
        Err(DomainError::new(
            "control.engine.rollback_unsupported",
            "proxy engine service does not own configuration rollback",
        ))
    }

    fn status(&self, engine_id: &str) -> DomainResult<ProxyEngineStatus>;

    /// Probes engine-owned runtime readiness. Legacy services remain explicit
    /// about which checks they cannot perform.
    fn health(&self, engine_id: &str) -> DomainResult<ProxyEngineHealthReport> {
        let status = self.status(engine_id)?;
        Ok(ProxyEngineHealthReport {
            engine_id: status.engine_id,
            state: status.state,
            config_validated: false,
            runtime_resources_ready: false,
            listener_reachable: false,
            diagnostics: vec![Diagnostic::new(
                DiagnosticSeverity::Warning,
                "control.engine.health_unverified",
                "proxy engine service does not expose complete health evidence",
                None,
            )],
        })
    }

    fn events(&self, engine_id: &str) -> DomainResult<Vec<ProxyEngineEvent>>;
}

/// Unified proxy engine lifecycle adapter domain port.
pub trait ProxyEngineAdapter {
    fn list_engines(&self) -> Vec<ProxyEngineDescriptor>;

    fn validate(&self, engine_config: &ProxyEngineConfig) -> Vec<Diagnostic>;

    fn prepare(&self, engine_config: &ProxyEngineConfig) -> DomainResult<ProxyEnginePrepareReport>;

    fn start(&self, engine_config: &ProxyEngineConfig) -> DomainResult<ProxyEngineStatus>;

    fn status(&self, engine_id: &str) -> DomainResult<ProxyEngineStatus>;

    fn health(&self, engine_id: &str) -> DomainResult<ProxyEngineHealthReport>;

    fn reload(&self, engine_config: &ProxyEngineConfig) -> DomainResult<ProxyEngineStatus>;

    fn stop(&self, engine_id: &str) -> DomainResult<ProxyEngineStatus>;

    fn rollback(&self, request: &ProxyEngineRollbackRequest) -> DomainResult<ProxyEngineStatus>;

    fn events(&self, engine_id: &str) -> DomainResult<Vec<ProxyEngineEvent>>;
}

/// Bridges existing engine services into the unified adapter contract while
/// keeping unsupported rollback explicit until an adapter owns restoration.
impl<T> ProxyEngineAdapter for T
where
    T: ProxyEngineService,
{
    fn list_engines(&self) -> Vec<ProxyEngineDescriptor> {
        ProxyEngineService::list_engines(self)
    }

    fn validate(&self, engine_config: &ProxyEngineConfig) -> Vec<Diagnostic> {
        ProxyEngineService::validate_config(self, engine_config)
    }

    fn prepare(&self, engine_config: &ProxyEngineConfig) -> DomainResult<ProxyEnginePrepareReport> {
        let diagnostics = self.validate(engine_config);
        if diagnostics
            .iter()
            .any(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error)
        {
            return Err(DomainError::new(
                "control.engine.prepare_invalid",
                "proxy engine configuration validation failed",
            ));
        }

        let status = ProxyEngineService::status(self, &engine_config.engine_id)?;
        validate_proxy_engine_status(&status, &engine_config.engine_id, status.state)?;

        Ok(ProxyEnginePrepareReport {
            snapshot: ProxyEngineSnapshot {
                engine_id: engine_config.engine_id.clone(),
                config: engine_config.clone(),
                status,
            },
            diagnostics,
        })
    }

    fn start(&self, engine_config: &ProxyEngineConfig) -> DomainResult<ProxyEngineStatus> {
        ProxyEngineService::start(self, engine_config)
    }

    fn status(&self, engine_id: &str) -> DomainResult<ProxyEngineStatus> {
        ProxyEngineService::status(self, engine_id)
    }

    fn health(&self, engine_id: &str) -> DomainResult<ProxyEngineHealthReport> {
        ProxyEngineService::health(self, engine_id)
    }

    fn reload(&self, engine_config: &ProxyEngineConfig) -> DomainResult<ProxyEngineStatus> {
        ProxyEngineService::reload(self, engine_config)
    }

    fn stop(&self, engine_id: &str) -> DomainResult<ProxyEngineStatus> {
        ProxyEngineService::stop(self, engine_id)
    }

    fn rollback(&self, request: &ProxyEngineRollbackRequest) -> DomainResult<ProxyEngineStatus> {
        ProxyEngineService::rollback(self, request)
    }

    fn events(&self, engine_id: &str) -> DomainResult<Vec<ProxyEngineEvent>> {
        ProxyEngineService::events(self, engine_id)
    }
}

/// DNS policy domain port.
pub trait DnsPolicyService {
    fn plan(
        &self,
        dns_query: &DnsQuery,
        config: &ConfigSnapshot,
        route_context: &RouteContext,
    ) -> DomainResult<DnsDecision>;

    fn cache_lookup(&self, dns_query: &DnsQuery) -> Option<CachedDnsResult>;

    fn cache_update(
        &self,
        dns_query: &DnsQuery,
        values: Vec<String>,
        policy: CachePolicy,
    ) -> DomainResult<CacheEvent>;
}

/// MITM plugin domain port.
pub trait MitmPluginService {
    fn validate_manifest(&self, plugin_manifest: &PluginManifest) -> Vec<Diagnostic>;

    fn load(
        &self,
        plugin_package: &PluginPackage,
        granted_permissions: &GrantedPermissions,
    ) -> DomainResult<PluginInstance>;

    fn handle_http_event(
        &self,
        plugin_instance: &PluginInstance,
        http_event: &HttpEvent,
    ) -> DomainResult<PluginResult>;

    fn handle_http_mitm_event(
        &self,
        plugin_instance: &PluginInstance,
        http_event: &HttpMitmEvent,
    ) -> DomainResult<HttpMitmOutcome> {
        let result = self.handle_http_event(plugin_instance, &http_event.legacy_event())?;
        Ok(HttpMitmOutcome {
            action: HttpMitmAction::Continue,
            header_mutations: Vec::new(),
            body_mutation: None,
            script_dispatch: None,
            audits: result.audits,
            diagnostics: result.diagnostics,
        })
    }

    /// Evaluates the plugin's MITM hostname list for one connection attempt
    /// on the active data plane. `is_quic` marks UDP/443 QUIC attempts.
    /// Adapters without hostname policy bypass every host.
    fn evaluate_mitm_hostname(
        &self,
        _plugin_instance: &PluginInstance,
        _hostname: &str,
        _is_quic: bool,
    ) -> DomainResult<MitmHostnameDecision> {
        Ok(MitmHostnameDecision::Bypass)
    }

    fn audit(&self, plugin_result: &PluginResult) -> Vec<AuditEvent>;
}

/// Control API domain port.
pub trait ControlApiService {
    fn status(
        &self,
        query: &StatusQuery,
        caller_context: &CallerContext,
    ) -> DomainResult<StatusSnapshot>;

    fn apply_config(
        &self,
        config_snapshot: &ConfigSnapshot,
        caller_context: &CallerContext,
    ) -> DomainResult<OperationResult>;

    fn reload(
        &self,
        scope: &ReloadScope,
        caller_context: &CallerContext,
    ) -> DomainResult<OperationResult>;

    fn stop(
        &self,
        scope: &StopScope,
        caller_context: &CallerContext,
    ) -> DomainResult<OperationResult>;

    fn diagnostics(
        &self,
        scope: &DiagnosticScope,
        caller_context: &CallerContext,
    ) -> DomainResult<Vec<Diagnostic>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_version_exposes_numeric_value() {
        let version = SchemaVersion::new(1);

        assert_eq!(version.value(), 1);
    }

    #[test]
    fn diagnostic_carries_structured_fields() {
        let diagnostic = Diagnostic::new(
            DiagnosticSeverity::Warning,
            "config.missing",
            "profile is missing",
            Some("profile.default".to_string()),
        );

        assert_eq!(diagnostic.severity, DiagnosticSeverity::Warning);
        assert_eq!(diagnostic.code, "config.missing");
        assert_eq!(diagnostic.source.as_deref(), Some("profile.default"));
    }

    #[test]
    fn domain_error_displays_code_and_message() {
        let error = DomainError::new("policy.invalid", "rule set is invalid");

        assert_eq!(error.to_string(), "policy.invalid: rule set is invalid");
    }

    #[test]
    fn proxy_engine_descriptor_preserves_adapter_identity() {
        let descriptor = ProxyEngineDescriptor {
            id: "native".to_string(),
            kind: ProxyEngineKind::Native,
            version: Some("adapter-managed".to_string()),
            capabilities: vec![
                ProxyEngineCapability::TcpProxy,
                ProxyEngineCapability::UdpProxy,
                ProxyEngineCapability::HotReload,
            ],
        };

        assert_eq!(descriptor.kind, ProxyEngineKind::Native);
        assert!(descriptor
            .capabilities
            .contains(&ProxyEngineCapability::HotReload));
    }

    #[test]
    fn listener_descriptor_preserves_inbound_configuration_boundary() {
        let listener = ListenerDescriptor {
            id: "loopback-socks".to_string(),
            enabled: true,
            kind: ListenerKind::Socks,
            bind: ListenerBind {
                host: "127.0.0.1".to_string(),
                port: 1080,
            },
            network: ListenerNetwork::Tcp,
            route: ListenerRoute::RuleSet {
                rule_set_id: "default-route".to_string(),
            },
            tags: vec!["local".to_string()],
            metadata: vec![MetadataEntry {
                key: "owner".to_string(),
                value: "user".to_string(),
            }],
        };

        assert_eq!(listener.id, "loopback-socks");
        assert!(listener.enabled);
        assert_eq!(listener.kind, ListenerKind::Socks);
        assert_eq!(listener.bind.host, "127.0.0.1");
        assert_eq!(listener.bind.port, 1080);
        assert_eq!(listener.network, ListenerNetwork::Tcp);
        assert_eq!(
            listener.route,
            ListenerRoute::RuleSet {
                rule_set_id: "default-route".to_string()
            }
        );
        assert_eq!(listener.tags, vec!["local".to_string()]);
        assert_eq!(listener.metadata[0].key, "owner");
    }

    #[test]
    fn listener_route_can_embed_default_route_action() {
        let route = ListenerRoute::DefaultAction(RouteAction::Proxy {
            node_id: "node-1".to_string(),
        });

        assert_eq!(
            route,
            ListenerRoute::DefaultAction(RouteAction::Proxy {
                node_id: "node-1".to_string()
            })
        );
    }

    #[test]
    fn config_snapshot_carries_listener_descriptors() {
        let snapshot = ConfigSnapshot {
            version: SchemaVersion::new(1),
            profiles: vec!["default".to_string()],
            listeners: vec![ListenerDescriptor {
                id: "local-tcp".to_string(),
                enabled: true,
                kind: ListenerKind::LocalTcp,
                bind: ListenerBind {
                    host: "::1".to_string(),
                    port: 8080,
                },
                network: ListenerNetwork::TcpUdp,
                route: ListenerRoute::DefaultAction(RouteAction::Direct),
                tags: Vec::new(),
                metadata: Vec::new(),
            }],
            nodes: Vec::new(),
            policies: Vec::new(),
            dns: Vec::new(),
            plugins: Vec::new(),
        };

        assert_eq!(snapshot.listeners.len(), 1);
        assert_eq!(snapshot.listeners[0].id, "local-tcp");
        assert_eq!(snapshot.listeners[0].bind.host, "::1");
        assert_eq!(snapshot.listeners[0].network, ListenerNetwork::TcpUdp);
    }

    #[test]
    fn platform_feature_state_exposes_denial_reason() {
        let unavailable =
            PlatformFeatureState::unavailable("network extension entitlement is missing");

        assert!(!unavailable.is_available());
        assert_eq!(
            unavailable.denial_reason(),
            Some("network extension entitlement is missing")
        );
    }

    #[test]
    fn mitm_availability_requires_trusted_certificate() {
        let status = PlatformCapabilityStatus {
            os: OperatingSystem::Ios,
            tunnel: PlatformFeatureState::available(),
            mitm: PlatformFeatureState::available(),
            embedded_runtime: PlatformFeatureState::available(),
            remote_script_execution: PlatformFeatureState::unavailable(
                "remote scripts are disabled on iOS",
            ),
            mitm_certificate: MitmCertificateStatus::new(CertificateTrustState::InstalledUntrusted),
            diagnostics: Vec::new(),
        };

        assert!(status.mitm_certificate.is_installed());
        assert!(!status.mitm_available());
        assert_eq!(
            status.mitm_denied_reason(),
            Some("mitm certificate is installed but not trusted")
        );
    }

    struct LegacyOnlyMitmService;

    impl MitmPluginService for LegacyOnlyMitmService {
        fn validate_manifest(&self, _plugin_manifest: &PluginManifest) -> Vec<Diagnostic> {
            Vec::new()
        }

        fn load(
            &self,
            plugin_package: &PluginPackage,
            _granted_permissions: &GrantedPermissions,
        ) -> DomainResult<PluginInstance> {
            Ok(PluginInstance {
                manifest: plugin_package.manifest.clone(),
                loaded_source: None,
            })
        }

        fn handle_http_event(
            &self,
            plugin_instance: &PluginInstance,
            http_event: &HttpEvent,
        ) -> DomainResult<PluginResult> {
            Ok(PluginResult {
                audits: vec![AuditEvent {
                    actor: plugin_instance.manifest.id.clone(),
                    action: format!("legacy-http-event:{}", http_event.request_id),
                    decision: AuditDecision::Allowed,
                    reason: None,
                }],
                diagnostics: vec![Diagnostic::new(
                    DiagnosticSeverity::Info,
                    "plugin.legacy_handled",
                    "legacy handler processed the HTTP event",
                    None,
                )],
            })
        }

        fn audit(&self, plugin_result: &PluginResult) -> Vec<AuditEvent> {
            plugin_result.audits.clone()
        }
    }

    #[test]
    fn mitm_plugin_service_rich_event_defaults_to_legacy_result_without_mutation() {
        let service = LegacyOnlyMitmService;
        let package = PluginPackage {
            manifest: PluginManifest {
                id: "legacy-only".to_string(),
                version: "0.1.0".to_string(),
                permissions: vec![PluginPermission::ReadRequest],
                hooks: vec![HookPoint::Request],
            },
            source: "legacy-source".to_string(),
        };
        let instance = service
            .load(
                &package,
                &GrantedPermissions {
                    permissions: vec![PluginPermission::ReadRequest],
                },
            )
            .expect("legacy service should load plugin");

        let outcome = service
            .handle_http_mitm_event(
                &instance,
                &HttpMitmEvent {
                    request_id: "request-rich".to_string(),
                    url: "https://example.test/".to_string(),
                    method: Some("GET".to_string()),
                    phase: HttpMitmPhase::Request,
                    status_code: None,
                    headers: Vec::new(),
                    body: Vec::new(),
                },
            )
            .expect("default rich handler should delegate to legacy handler");

        assert_eq!(outcome.action, HttpMitmAction::Continue);
        assert!(outcome.header_mutations.is_empty());
        assert!(outcome.body_mutation.is_none());
        assert!(outcome.script_dispatch.is_none());
        assert_eq!(outcome.audits[0].action, "legacy-http-event:request-rich");
        assert_eq!(outcome.diagnostics[0].code, "plugin.legacy_handled");
    }

    #[test]
    fn proxy_engine_status_contract_rejects_identity_and_state_drift() {
        let status = ProxyEngineStatus {
            engine_id: "other".to_string(),
            state: ProxyEngineLifecycleState::Stopped,
            diagnostics: Vec::new(),
        };

        let error =
            validate_proxy_engine_status(&status, "native", ProxyEngineLifecycleState::Running)
                .expect_err("adapter identity drift must be rejected");
        assert_eq!(error.code, "control.engine.status_engine_id_mismatch");

        let status = ProxyEngineStatus {
            engine_id: "native".to_string(),
            state: ProxyEngineLifecycleState::Stopped,
            diagnostics: Vec::new(),
        };
        let error =
            validate_proxy_engine_status(&status, "native", ProxyEngineLifecycleState::Running)
                .expect_err("unexpected lifecycle state must be rejected");
        assert_eq!(error.code, "control.engine.lifecycle_state_unexpected");
    }

    #[test]
    fn proxy_engine_events_are_bounded_to_the_newest_entries() {
        let events = (0..MAX_PROXY_ENGINE_EVENTS + 3)
            .map(|index| ProxyEngineEvent {
                engine_id: "native".to_string(),
                kind: ProxyEngineEventKind::HealthChanged,
                diagnostics: vec![Diagnostic::new(
                    DiagnosticSeverity::Info,
                    index.to_string(),
                    "event",
                    None,
                )],
            })
            .collect();

        let bounded = bound_proxy_engine_events(events);
        assert_eq!(bounded.len(), MAX_PROXY_ENGINE_EVENTS);
        assert_eq!(bounded[0].diagnostics[0].code, "3");
    }
}
