//! Runtime config envelope passed across the C ABI.
//!
//! The envelope is JSON. It carries either the one outbound the tunnel uses
//! or a `routing` section with named TCP outbounds, rules and policy groups.
//! Each outbound names its protocol with `type`; which types exist depends on
//! the cargo features this crate was built with (see [`crate::protocols`]).
//! Secrets (the Shadowsocks password, the VLESS uuid, the WireGuard private
//! and preshared keys) are read from the Keychain by the Swift side right
//! before the call and are never written back out by this crate (no `Debug`,
//! no status field).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use config_core::redirect::{
    RedirectTable, REDIRECT_MATCHER_UNSUPPORTED_CODE, REDIRECT_TARGET_INVALID_CODE,
    REDIRECT_TOO_MANY_CODE,
};
use config_core::routing::{NetworkRuleSpec, PolicyGroupSpec, RoutingRule, RoutingSpec};
use config_core::rule_set::{BareDomain, RuleSet, RuleSetEntries, MAX_RULE_SET_ENTRIES};
use engine_outbound::mux::{MuxConfig, MuxOutbound};
use engine_outbound::registry::{OutboundRegistry, Settings};
use engine_outbound::{Dialer, OutboundDialer, TcpOutbound};
#[cfg(feature = "mesh")]
use outbound_mesh::config::NetworkKind;
use serde::Deserialize;
#[cfg(feature = "mesh")]
use serde_json::Value;

use crate::connections::{Dispatcher, Mode};
use crate::direct::DirectOutbound;
use crate::dns_policy::DnsPolicy;
use crate::dns_resolver::PolicyResolver;
use crate::fake_ip::FakeIpPool;
use crate::routing::RoutedOutbound;
use crate::rule_set_cache::RuleSetCache;
use crate::rule_sets::{
    RemoteRuleSet, RuleSetStore, DEFAULT_UPDATE_INTERVAL_SECS, MIN_UPDATE_INTERVAL_SECS,
};
#[cfg(feature = "wireguard")]
use crate::wireguard::{self, WireGuardSettings};
use crate::{RuntimeError, RuntimeErrorCode};

pub const CONFIG_SCHEMA_VERSION: u32 = 1;

const MIN_MTU: u16 = 1280;
const MAX_MTU: u16 = 9000;
const MAX_PROFILE_ID_LEN: usize = 128;
/// Largest `limits.max_udp_flows`: what a desktop or gateway can hold (the
/// perf workflow measures 100 000 flows).
const MAX_UDP_FLOWS_LIMIT: usize = 1_000_000;
// Shared with the importer, which only offers routing that fits.
use node_import::{MAX_POLICY_GROUPS, MAX_ROUTED_OUTBOUNDS, MAX_ROUTING_RULES};
const MAX_RULE_SETS: usize = 32;
/// Longest `routing.rule_set_cache_dir`, in bytes.
const MAX_CACHE_DIR_LEN: usize = 4096;
/// Longest `via` chain, the outbound itself included; shared with the
/// importer.
const MAX_VIA_CHAIN: usize = node_import::MAX_VIA_CHAIN;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConfig {
    pub schema_version: u32,
    pub profile_id: String,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    /// Single outbound for every connection. Exactly one of `outbound` and
    /// `routing` is set.
    #[serde(default)]
    pub outbound: Option<OutboundConfig>,
    #[serde(default)]
    pub routing: Option<RoutingConfig>,
    /// The mode the engine starts in (`rule`, `global` or `direct`); the
    /// client switches it later with a `set_mode` control request.
    #[serde(default)]
    pub mode: Mode,
    /// Refuse UDP flows to port 443 so apps fall back from QUIC (HTTP/3) to
    /// TCP, where HTTPS decryption and domain rules see them. Off by
    /// default; the client switches it later with a `set_block_quic`
    /// control request. See [`Dispatcher::set_block_quic`].
    #[serde(default)]
    pub block_quic: bool,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub limits: Limits,
    /// HTTPS decryption; needs the `mitm` feature.
    #[serde(default)]
    pub mitm: Option<MitmConfig>,
    /// Destination rewrites, tried in order before routing: a rule line
    /// whose target is the new `host`, `host:port`, `[v6]:port` or `:port`,
    /// such as `IP-CIDR,203.0.113.10/32,10.8.0.5:7000`. TCP and UDP alike;
    /// see [`config_core::redirect`].
    #[serde(default)]
    pub redirects: Vec<String>,
    /// A ClientHello fingerprint bundle (`tls_mimic::install_profiles`:
    /// `{"format": 1, "revision": ..., "profiles": {"chrome": ..., "safari":
    /// ...}}`) that replaces the browser shapes built into this engine, so a
    /// subscription can follow a browser release without an app update.
    /// Process wide; absent means the built-in data. A bundle this build
    /// cannot use is skipped and the previous data stays: it comes from a
    /// server that also feeds newer builds, so it never stops the tunnel.
    /// Needs the `tls-fingerprints` feature (on with `vless`).
    #[serde(default)]
    pub tls_fingerprints: Option<serde_json::Value>,
    /// Whether the profile may run mesh networks. Off by default (closed
    /// when the client leaves it out): the whole config is refused when any
    /// outbound is a `"type": "mesh"` one (the top-level `outbound`,
    /// `routing.outbounds` or a layer of an inline `via`), with
    /// [`MESH_NOT_ALLOWED`], and the runtime answers every `mesh_*` command
    /// `unsupported` and `capabilities.mesh` `false`. A build without the
    /// `mesh` feature takes the field too (`docs/architecture/mesh-status.md`).
    /// Only [`RuntimeConfig::from_json`] checks it: a config changed after
    /// parsing is not checked again.
    #[serde(default)]
    pub allow_mesh: bool,
}

/// The `type` of mesh outbounds (`outbound_mesh::TYPE_NAME`).
pub(crate) const MESH_TYPE: &str = "mesh";

/// The message of a config refused for a mesh outbound under
/// `allow_mesh: false`; the code is `config_rejected`.
pub const MESH_NOT_ALLOWED: &str = "mesh outbounds are not allowed by this config";

/// Whether `outbound`, or an outbound its inline `via` chain builds, is a
/// mesh outbound.
fn builds_mesh(outbound: &OutboundConfig) -> bool {
    outbound_and_inline_vias(outbound).any(|outbound| outbound.kind == MESH_TYPE)
}

fn outbound_and_inline_vias(outbound: &OutboundConfig) -> impl Iterator<Item = &OutboundConfig> {
    std::iter::successors(Some(outbound), |&outbound| match &outbound.via {
        Some(Via::Inline(via)) => Some(via.as_ref()),
        _ => None,
    })
}

/// The `mitm` section: plugins and the device root (see `crate::mitm`).
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MitmConfig {
    /// Policy text in the `mitm_anixops` format (`[MITM] hostname`, `[URL
    /// Rewrite]`, `[Header Rewrite]`, `[Body Rewrite]`, `[Map Local]`),
    /// imported like the first plugin. May be empty.
    #[serde(default)]
    pub policy: String,
    /// Loon plugin texts, in order. Each is imported with
    /// `mitm_policy::loon_plugin` and all are merged into one policy.
    #[serde(default)]
    pub plugins: Vec<String>,
    /// Root certificate, base64 DER.
    pub ca_certificate: String,
    /// Root private key, a P-256 key in base64: ANSI X9.63
    /// (`04 || X || Y || D`) as the Swift side stores it, or PKCS#8 DER.
    pub ca_private_key: String,
    /// `[Script]` sources the user consented to: script URL (`script-path`)
    /// to the local file it was saved to. Each file is pinned by SHA-256 when
    /// the runtime starts. Needs the `scripts` feature.
    #[serde(default)]
    pub script_assets: BTreeMap<String, String>,
    /// Remote `[Map Local]` / Quantumult X `echo-response` bodies the app
    /// downloaded: URL as written in the plugin to the local file. Read
    /// once at start and inlined into the plugin; a line whose file is
    /// missing or too large is left out.
    #[serde(default)]
    pub resource_assets: BTreeMap<String, String>,
    /// JSON file backing `$persistentStore`; in memory when absent.
    #[serde(default)]
    pub script_store_path: Option<String>,
}

/// One outbound: a `type` name looked up in the [`OutboundRegistry`] and the
/// protocol's own settings, which only its factory parses.
///
/// A single `wireguard` outbound replaces the TCP/IP stack instead of carrying
/// its flows (the whole-device tunnel), so the runtime handles it itself; in
/// `routing.outbounds` it is an ordinary node from `outbound-wireguard`.
#[derive(Deserialize)]
pub struct OutboundConfig {
    #[serde(rename = "type")]
    pub kind: String,
    /// The outbound this one connects through (a proxy chain); see
    /// `docs/architecture/outbound-via.md`. Never part of `settings`.
    #[serde(default)]
    pub via: Option<Via>,
    /// Client multiplexing over pooled connections (sing-box `multiplex`);
    /// see `docs/architecture/outbound-multiplex.md`. Never part of
    /// `settings`.
    #[serde(default)]
    pub multiplex: Option<serde_json::Value>,
    #[serde(flatten)]
    pub settings: Settings,
}

/// The `via` of an outbound.
#[derive(Deserialize)]
#[serde(untagged)]
pub enum Via {
    /// Another node of `routing.outbounds`; nodes that name the same one
    /// share it (one iWAN session, one login).
    Node(String),
    /// An outbound of its own, built for this one only.
    Inline(Box<OutboundConfig>),
}

/// What the runtime runs for a config.
pub enum TunnelMode {
    /// Userspace TCP/IP stack with flows through a TCP outbound.
    Stack(Arc<dyn TcpOutbound>),
    /// Packets sealed straight to a WireGuard peer.
    #[cfg(feature = "wireguard")]
    WireGuard(WireGuardSettings),
}

/// Rule-based routing: TCP outbounds keyed by node id, `config-core` rule lines
/// that must end with FINAL, and policy groups over those node ids.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingConfig {
    pub outbounds: BTreeMap<String, OutboundConfig>,
    pub rules: Vec<String>,
    #[serde(default)]
    pub groups: Vec<PolicyGroupConfig>,
    /// Lists named by `RULE-SET,<name>,<target>` rules.
    #[serde(default)]
    pub rule_sets: BTreeMap<String, RuleSetConfig>,
    /// Directory the remote rule sets' downloads are kept in between runs
    /// (see [`crate::rule_set_cache`]): an absolute path the client owns and
    /// uses for nothing else, created when missing. A remote set then starts
    /// with its last good download instead of empty, keeps it while
    /// downloads fail, and is downloaded again an interval after it. Absent:
    /// nothing is written and every run downloads every remote set again.
    #[serde(default)]
    pub rule_set_cache_dir: Option<String>,
    /// Rule scripts named by `SCRIPT,<name>,<target>` rules (see
    /// [`crate::rule_scripts`]); needs the `scripts` feature.
    #[serde(default)]
    pub scripts: BTreeMap<String, RuleScriptConfig>,
    /// Where the global mode sends every connection: a policy group id, a
    /// node id or `DIRECT`. Defaults to the first group, else the first node.
    #[serde(default)]
    pub global: Option<String>,
    /// Device names by the address their connections come from, for
    /// `DEVICE-NAME` rules (see [`RoutedOutbound::parse_devices`]); the
    /// `set_devices` control command replaces them while running.
    #[serde(default)]
    pub devices: BTreeMap<String, String>,
}

/// One rule script: the local file the client saved it to, the
/// `$argument` it sees, and how long it may run (1 to 3 seconds, default 1).
/// The file is read once when the engine starts.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleScriptConfig {
    pub path: String,
    #[serde(default)]
    pub argument: String,
    #[serde(default)]
    pub timeout_secs: Option<u32>,
}

impl RuleScriptConfig {
    fn load(&self) -> Result<crate::rule_scripts::RuleScript, RuntimeError> {
        use crate::rule_scripts::{DEFAULT_TIMEOUT_SECS, MAX_SCRIPT_BYTES, MAX_TIMEOUT_SECS};
        let timeout_secs = self.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS);
        if !(1..=MAX_TIMEOUT_SECS).contains(&timeout_secs) || self.argument.len() > 4096 {
            return Err(rejected("rule script timeout or argument is out of range"));
        }
        let unreadable = || rejected("a rule script file is unreadable or too large");
        let file = std::fs::File::open(&self.path).map_err(|_| unreadable())?;
        let mut source = String::new();
        std::io::Read::read_to_string(
            &mut std::io::Read::take(file, MAX_SCRIPT_BYTES as u64 + 1),
            &mut source,
        )
        .map_err(|_| unreadable())?;
        if source.len() > MAX_SCRIPT_BYTES {
            return Err(unreadable());
        }
        Ok(crate::rule_scripts::RuleScript {
            source: source.into(),
            argument: self.argument.clone(),
            timeout: std::time::Duration::from_secs(u64::from(timeout_secs)),
        })
    }
}

/// One rule set. `RULE-SET,<name>` rules match it by name; the sets named
/// `geosite-<category>` and `geoip-<cc>` back `GEOSITE` and `GEOIP` rules.
/// With a `url` the engine downloads the list itself every `interval_secs`
/// (see [`crate::rule_sets`]); the inline entries are its starting content
/// unless `routing.rule_set_cache_dir` kept a download of it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSetConfig {
    #[serde(default)]
    pub domain: Vec<String>,
    #[serde(default)]
    pub domain_suffix: Vec<String>,
    #[serde(default)]
    pub domain_keyword: Vec<String>,
    /// Networks or bare addresses.
    #[serde(default)]
    pub ip_cidr: Vec<String>,
    /// An http(s) list in any common text shape: Surge/Loon/Clash classical
    /// lines, Clash `payload:` YAML, or one domain or network per line.
    #[serde(default)]
    pub url: Option<String>,
    /// How a bare domain line of the downloaded list matches: `suffix` (the
    /// domain and its subdomains, the default) or `domain` (that domain
    /// only, as Clash `behavior: domain` lists mean it).
    #[serde(default)]
    pub format: Option<String>,
    /// Refresh interval, at least 600 seconds; one day by default.
    #[serde(default)]
    pub interval_secs: Option<u32>,
    /// The policy group, node or `DIRECT` the download goes through;
    /// `DIRECT` by default.
    #[serde(default)]
    pub via: Option<String>,
    /// Ed25519 public key (32 bytes, base64): every download must come
    /// with a valid detached signature, see [`crate::rule_sets`].
    #[serde(default)]
    pub public_key: Option<String>,
    /// Where the signature is; `<url>.sig` by default. Needs `public_key`.
    #[serde(default)]
    pub signature_url: Option<String>,
}

impl RuleSetConfig {
    fn entries(&self) -> RuleSetEntries {
        RuleSetEntries {
            domain: self.domain.clone(),
            domain_suffix: self.domain_suffix.clone(),
            domain_keyword: self.domain_keyword.clone(),
            ip_cidr: self.ip_cidr.clone(),
        }
    }

    fn entry_count(&self) -> usize {
        self.domain.len()
            + self.domain_suffix.len()
            + self.domain_keyword.len()
            + self.ip_cidr.len()
    }

    /// The download settings of a remote set, validated.
    fn remote(&self, name: &str) -> Result<Option<RemoteRuleSet>, RuntimeError> {
        let Some(url) = &self.url else {
            if self.format.is_some()
                || self.interval_secs.is_some()
                || self.via.is_some()
                || self.public_key.is_some()
                || self.signature_url.is_some()
            {
                return Err(rejected("rule set download settings need a url"));
            }
            return Ok(None);
        };
        if !cfg!(feature = "local-proxy") {
            return Err(rejected("remote rule sets are not supported by this build"));
        }
        let url = url.trim();
        if !(url.starts_with("https://") || url.starts_with("http://")) || url.len() > 2048 {
            return Err(rejected("rule set url must be an http or https URL"));
        }
        let bare = match self.format.as_deref() {
            None | Some("suffix") => BareDomain::Suffix,
            Some("domain") => BareDomain::Exact,
            Some(_) => return Err(rejected("rule set format must be suffix or domain")),
        };
        let interval_secs = self.interval_secs.unwrap_or(DEFAULT_UPDATE_INTERVAL_SECS);
        if interval_secs < MIN_UPDATE_INTERVAL_SECS {
            return Err(rejected("rule set interval_secs must be at least 600"));
        }
        let signature = self.signature(url)?;
        Ok(Some(RemoteRuleSet {
            name: name.to_string(),
            url: url.to_string(),
            interval_secs,
            bare,
            via: self.via.clone().unwrap_or_else(|| "DIRECT".to_string()),
            signature,
        }))
    }

    #[cfg(feature = "local-proxy")]
    fn signature(
        &self,
        url: &str,
    ) -> Result<Option<crate::rule_sets::RuleSetSignature>, RuntimeError> {
        let Some(key) = &self.public_key else {
            if self.signature_url.is_some() {
                return Err(rejected("rule set signature_url needs a public_key"));
            }
            return Ok(None);
        };
        let public_key: [u8; 32] = crate::rule_sets::decode_base64(key)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| {
                rejected("rule set public_key must be a base64 Ed25519 key of 32 bytes")
            })?;
        let signature_url = match &self.signature_url {
            Some(signature_url) => signature_url.trim().to_string(),
            None => format!("{}.sig", url.split('#').next().unwrap_or(url)),
        };
        if !(signature_url.starts_with("https://") || signature_url.starts_with("http://"))
            || signature_url.len() > 2048
        {
            return Err(rejected(
                "rule set signature_url must be an http or https URL",
            ));
        }
        Ok(Some(crate::rule_sets::RuleSetSignature {
            public_key,
            url: signature_url,
        }))
    }

    #[cfg(not(feature = "local-proxy"))]
    fn signature(
        &self,
        _url: &str,
    ) -> Result<Option<crate::rule_sets::RuleSetSignature>, RuntimeError> {
        Ok(None)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyGroupConfig {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    /// Absent for a `subnet` group, whose members are its network rule
    /// targets and its default.
    #[serde(default)]
    pub members: Vec<String>,
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub interval_secs: Option<u32>,
    #[serde(default)]
    pub tolerance_ms: Option<u16>,
    /// Health-checked groups: a connection waits for a check while the
    /// group has no result (first use, after the network changed) instead
    /// of taking the first member.
    #[serde(default)]
    pub evaluate_before_use: bool,
    /// `subnet` groups: the first rule whose `when` matches the network the
    /// client reported with the `set_network` control command picks the
    /// target, else `default`.
    #[serde(default)]
    pub network_rules: Vec<NetworkRuleConfig>,
}

/// Most network rules one `subnet` group may have; shared with the
/// importer.
pub const MAX_NETWORK_RULES: usize = node_import::MAX_NETWORK_RULES;

/// One rule of a `subnet` group; see
/// [`config_core::routing::NetworkRuleSpec`] for `when`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkRuleConfig {
    pub when: String,
    pub target: String,
}

/// The `dns` section; see [`crate::dns_policy`].
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    /// DNS server reached over TCP through the outbound when `servers` is
    /// empty.
    #[serde(default = "default_dns_upstream")]
    pub upstream: SocketAddr,
    #[serde(default = "default_dns_timeout_ms")]
    pub timeout_ms: u64,
    /// Upstreams by name; `upstream` is ignored when there are any.
    #[serde(default)]
    pub servers: Vec<DnsServerConfig>,
    /// The server for names no rule picks; the first server by default. A
    /// list races its servers (see [`DnsServerRef`]).
    #[serde(default)]
    pub default: Option<DnsServerRef>,
    /// Servers asked when the chosen ones fail (no answer in time, or only
    /// SERVFAIL / REFUSED), e.g. `system` for names a company VPN serves.
    /// NXDOMAIN is an answer and does not fall back.
    #[serde(default)]
    pub fallback: Option<DnsServerRef>,
    /// The device's own resolvers (`192.168.1.1`, `[fe80::1%en0]:53` is not
    /// accepted: addresses with an optional port), which a server with the
    /// URL `system` asks over UDP through the direct outbound. The client
    /// fills them in from the physical network where the system resolver
    /// would come back to the tunnel (desktop TUN); without them `system`
    /// uses the system resolver (`getaddrinfo`).
    #[serde(default)]
    pub system_servers: Vec<String>,
    /// Names answered locally: `example.lan`, or `*.example.lan` for its
    /// subdomains, to 1-8 addresses.
    #[serde(default)]
    pub hosts: BTreeMap<String, Vec<IpAddr>>,
    /// Per-domain servers, first match wins.
    #[serde(default)]
    pub rules: Vec<DnsRuleConfig>,
    /// Fake-IP answers for the packet tunnel; see [`crate::fake_ip`].
    #[serde(default)]
    pub fake_ip: FakeIpConfig,
}

/// The `dns.fake_ip` section; off unless `enabled`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FakeIpConfig {
    #[serde(default)]
    pub enabled: bool,
    /// IPv4 network the fake addresses come from, /8 to /22; its first 256
    /// addresses are never handed out (the tunnel's own interface and DNS).
    #[serde(default = "default_fake_ip_range")]
    pub range: String,
    /// IPv6 network for fake `AAAA` answers, /8 to /96 (e.g. `fc00::/18`),
    /// or none to answer `AAAA` with no records. Only set it when the client
    /// routes the network into the tunnel. A name has the same slot in both
    /// ranges.
    #[serde(default)]
    pub range6: Option<String>,
    /// Most names kept; the least recently used name gives up its address
    /// when the table is full.
    #[serde(default = "default_fake_ip_max_entries")]
    pub max_entries: usize,
    /// Names that keep their real answers, besides the built-in list:
    /// `name`, `+.name` (it and its subdomains) or `*` for one label
    /// (`time.*.com`).
    #[serde(default)]
    pub filter: Vec<String>,
    /// Whether the built-in list ([`crate::fake_ip::DEFAULT_FILTER`]: LAN,
    /// NTP, STUN, captive portal, push) applies.
    #[serde(default = "default_true")]
    pub default_filter: bool,
}

impl Default for FakeIpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            range: default_fake_ip_range(),
            range6: None,
            max_entries: default_fake_ip_max_entries(),
            filter: Vec::new(),
            default_filter: true,
        }
    }
}

fn default_fake_ip_range() -> String {
    "198.18.0.0/15".to_string()
}

fn default_fake_ip_max_entries() -> usize {
    65_536
}

fn default_true() -> bool {
    true
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            upstream: default_dns_upstream(),
            timeout_ms: default_dns_timeout_ms(),
            servers: Vec::new(),
            default: None,
            fallback: None,
            system_servers: Vec::new(),
            hosts: BTreeMap::new(),
            rules: Vec::new(),
            fake_ip: FakeIpConfig::default(),
        }
    }
}

/// One DNS upstream.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsServerConfig {
    pub name: String,
    /// `1.1.1.1`, `tcp://host[:53]`, `udp://host[:53]`, `tls://host[:853]`
    /// (DNS over TLS), `https://host[:443][/dns-query]` (DNS over HTTPS),
    /// `quic://host[:853]` (DNS over QUIC) or `system` (the device's
    /// resolvers, see [`DnsConfig::system_servers`]).
    pub url: String,
    /// TLS name when the host is an address, e.g. `cloudflare-dns.com` for
    /// `tls://1.1.1.1`.
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub via: DnsVia,
}

/// How a DNS server is reached.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsVia {
    /// Through the proxy: the config's outbound, or in the rule mode the node
    /// a rule picks for the server and else the global target, never DIRECT
    /// because of a rule (see `Dispatcher::dns_outbound`); directly only in
    /// the direct mode.
    #[default]
    Proxy,
    /// Always through the direct outbound, e.g. for a domestic resolver.
    Direct,
}

impl DnsVia {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::Direct => "direct",
        }
    }
}

/// Names a server answers: the listed domains, their subdomains for
/// `domain_suffix`, names containing a `domain_keyword`, or names in a rule
/// set of the routing section (e.g. `geosite-cn`).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsRuleConfig {
    #[serde(default)]
    pub domain: Vec<String>,
    #[serde(default)]
    pub domain_suffix: Vec<String>,
    #[serde(default)]
    pub domain_keyword: Vec<String>,
    #[serde(default)]
    pub rule_set: Option<String>,
    pub server: DnsServerRef,
}

/// One server by name, or several raced against each other: every query
/// goes to all of them at once and the first answer that is not an error
/// wins (NXDOMAIN only once no server has a better answer).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum DnsServerRef {
    One(String),
    Race(Vec<String>),
}

impl DnsServerRef {
    pub fn names(&self) -> &[String] {
        match self {
            Self::One(name) => std::slice::from_ref(name),
            Self::Race(names) => names,
        }
    }
}

impl Default for DnsServerRef {
    fn default() -> Self {
        Self::One(String::new())
    }
}

impl From<&str> for DnsServerRef {
    fn from(name: &str) -> Self {
        Self::One(name.to_string())
    }
}

impl From<String> for DnsServerRef {
    fn from(name: String) -> Self {
        Self::One(name)
    }
}

impl DnsRuleConfig {
    pub fn entry_count(&self) -> usize {
        self.domain.len() + self.domain_suffix.len() + self.domain_keyword.len()
    }
}

/// Resource limits. The connection and flow defaults depend on the
/// platform: on iOS they stay within the ~50 MB Network Extension budget,
/// elsewhere they are higher (see [`crate::tunnel::DEFAULT_MAX_TCP_CONNECTIONS`]
/// and [`crate::tunnel::DEFAULT_MAX_UDP_FLOWS`]).
/// On Linux, Android, macOS and iOS both connection caps, configured or
/// default, are lowered to the process's file-descriptor budget after the
/// soft open-file limit is raised to the hard one.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// TCP connections relayed at once by the tunnel, and the connection cap
    /// of the system proxy. At the limit the connection idle longest (30 s
    /// at least) makes room for a new one.
    #[serde(default = "default_max_tcp_connections")]
    pub max_tcp_connections: usize,
    /// UDP flows open at once (DNS excluded). At the limit idle flows make
    /// room for new ones.
    #[serde(default = "default_max_udp_flows")]
    pub max_udp_flows: usize,
    #[serde(default = "default_max_dns_in_flight")]
    pub max_dns_in_flight: usize,
    /// Per-socket userspace TCP window in each direction, in bytes.
    #[serde(default = "default_tcp_window_bytes")]
    pub tcp_window_bytes: u32,
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
    /// Threads the tunnel runs on, 1 to 16; 0 (the default) picks for the
    /// platform: 1 on iOS and Android, the CPUs available (at most 4) on
    /// desktop. iOS and Android always use 1.
    #[serde(default)]
    pub worker_threads: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_tcp_connections: default_max_tcp_connections(),
            max_udp_flows: default_max_udp_flows(),
            max_dns_in_flight: default_max_dns_in_flight(),
            tcp_window_bytes: default_tcp_window_bytes(),
            idle_timeout_secs: default_idle_timeout_secs(),
            connect_timeout_secs: default_connect_timeout_secs(),
            worker_threads: 0,
        }
    }
}

fn default_mtu() -> u16 {
    1500
}

fn default_dns_upstream() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 53))
}

fn default_dns_timeout_ms() -> u64 {
    5_000
}

fn default_max_tcp_connections() -> usize {
    crate::tunnel::DEFAULT_MAX_TCP_CONNECTIONS
}

fn default_max_udp_flows() -> usize {
    crate::tunnel::DEFAULT_MAX_UDP_FLOWS
}

fn default_max_dns_in_flight() -> usize {
    32
}

fn default_tcp_window_bytes() -> u32 {
    64 * 1024
}

fn default_idle_timeout_secs() -> u64 {
    300
}

fn default_connect_timeout_secs() -> u64 {
    10
}

impl RuntimeConfig {
    pub fn from_json(bytes: &[u8]) -> Result<Self, RuntimeError> {
        // Check the schema first so a newer envelope reports a schema mismatch,
        // not an unknown-field error.
        #[derive(Deserialize)]
        struct Probe {
            schema_version: u32,
        }
        let probe: Probe = serde_json::from_slice(bytes).map_err(|_| {
            RuntimeError::new(
                RuntimeErrorCode::ConfigRejected,
                "runtime config is not a valid JSON envelope",
            )
        })?;
        if probe.schema_version != CONFIG_SCHEMA_VERSION {
            return Err(RuntimeError::new(
                RuntimeErrorCode::SchemaMismatch,
                "runtime config schema version is not supported",
            ));
        }
        let config: RuntimeConfig = serde_json::from_slice(bytes).map_err(|_| {
            RuntimeError::new(
                RuntimeErrorCode::ConfigRejected,
                "runtime config has missing or unknown fields",
            )
        })?;
        config.validate()?;
        Ok(config)
    }

    /// Preflight an authorized local proxy candidate and its instance ID
    /// agreement with the other mesh networks in the envelope.
    /// The host supplies its stageable features and checks live intent and
    /// adapter readiness separately. Preflight starts no resources.
    pub fn validate_local_proxy_mesh_candidate(
        bytes: &[u8],
        network: &str,
        stageable_features: &[&str],
    ) -> Result<(), RuntimeError> {
        let config = Self::from_json(bytes)?;
        if !config.allow_mesh {
            return Err(rejected(MESH_NOT_ALLOWED));
        }
        #[cfg(feature = "mesh")]
        {
            let outbound = config.local_proxy_mesh_outbound(network)?;
            validate_local_proxy_mesh_sections(&outbound.settings, stageable_features)?;
            let invalid_settings = "mesh settings are missing or invalid";
            let mesh: outbound_mesh::MeshConfig =
                engine_outbound::registry::parse_settings(&outbound.settings, invalid_settings)
                    .map_err(rejected)?;
            for other in config
                .routed_outbounds()
                .flat_map(outbound_and_inline_vias)
                .filter(|other| other.kind == MESH_TYPE)
            {
                let node = other.settings.get("node").and_then(Value::as_object);
                let node = node.ok_or_else(|| rejected(invalid_settings))?;
                let same_id = match node.get("instance_id") {
                    None | Some(Value::Null) => mesh.node.instance_id.is_none(),
                    Some(Value::String(id)) => mesh.node.instance_id.as_ref() == Some(id),
                    _ => false,
                };
                if !same_id {
                    return Err(rejected(
                        "mesh node instance_id differs from that of another mesh network",
                    ));
                }
            }
            let settings = mesh.validate().map_err(rejected)?;
            if settings.kind == NetworkKind::Managed && settings.private_key.is_none() {
                return Err(rejected("private_key_required"));
            }
            Ok(())
        }
        #[cfg(not(feature = "mesh"))]
        {
            let _ = (network, stageable_features);
            Err(rejected("mesh candidates are not supported by this build"))
        }
    }

    #[cfg(feature = "mesh")]
    fn local_proxy_mesh_outbound(&self, network: &str) -> Result<&OutboundConfig, RuntimeError> {
        let mut candidate = None;
        for (depth, outbound) in self
            .routed_outbounds()
            .flat_map(|outbound| outbound_and_inline_vias(outbound).enumerate())
        {
            let section = outbound.settings.get("network");
            let name = section.and_then(|section| section.get("name"));
            if outbound.kind != MESH_TYPE || name.and_then(Value::as_str) != Some(network) {
                continue;
            }
            if depth != 0 || outbound.via.is_some() {
                return Err(rejected("mesh candidate cannot use a via chain"));
            }
            if candidate.replace(outbound).is_some() {
                return Err(rejected("mesh candidate matches multiple outbounds"));
            }
        }
        let outbound = candidate.ok_or_else(|| rejected("mesh candidate outbound is missing"))?;
        let Some(multiplex) = &outbound.multiplex else {
            return Ok(outbound);
        };
        if MuxConfig::parse(multiplex).map_err(rejected)?.is_some() {
            return Err(rejected("mesh candidate cannot use multiplex"));
        }
        Ok(outbound)
    }

    fn routed_outbounds(&self) -> impl Iterator<Item = &OutboundConfig> {
        self.routing
            .iter()
            .flat_map(|routing| routing.outbounds.values())
    }

    /// Applies `tls_fingerprints` to the process; see the field.
    #[cfg(feature = "tls-fingerprints")]
    pub fn install_tls_fingerprints(&self) {
        match &self.tls_fingerprints {
            Some(bundle) => {
                let _ = tls_mimic::install_profiles(&bundle.to_string());
            }
            None => tls_mimic::clear_profiles(),
        }
    }

    /// Without tls-mimic in the build there is nothing to apply.
    #[cfg(not(feature = "tls-fingerprints"))]
    pub fn install_tls_fingerprints(&self) {}

    /// The Fake-IP pool of a runtime built from this config: the checks of
    /// [`Self::fake_ip_pool`], then [`FakeIpPool::retained`], so names keep
    /// their addresses across a rebuild with the same ranges. Build it once
    /// per runtime; checking a config uses [`Self::fake_ip_pool`].
    pub fn runtime_fake_ip_pool(&self) -> Result<Option<Arc<FakeIpPool>>, RuntimeError> {
        if self.fake_ip_pool()?.is_none() {
            return Ok(None);
        }
        FakeIpPool::retained(&self.dns.fake_ip).map_err(rejected)
    }

    /// The Fake-IP pool of `dns.fake_ip`, `None` when it is off. Each call
    /// builds a new, empty pool of its own and leaves the table kept for the
    /// next runtime alone; a runtime takes [`Self::runtime_fake_ip_pool`].
    pub fn fake_ip_pool(&self) -> Result<Option<Arc<FakeIpPool>>, RuntimeError> {
        let pool = FakeIpPool::from_config(&self.dns.fake_ip).map_err(rejected)?;
        if let Some(pool) = &pool {
            if self
                .dns
                .hosts
                .values()
                .flatten()
                .any(|address| pool.contains(*address))
            {
                return Err(rejected("dns hosts must not use the fake_ip range"));
            }
        }
        Ok(pool)
    }

    /// The root certificate of the `mitm` section as DER, when there is one
    /// and it decodes; only the certificate, never the key.
    pub fn mitm_ca_certificate_der(&self) -> Option<Vec<u8>> {
        use base64::Engine as _;
        let mitm = self.mitm.as_ref()?;
        base64::engine::general_purpose::STANDARD
            .decode(mitm.ca_certificate.trim())
            .ok()
            .filter(|der| !der.is_empty())
    }

    /// The parsed `redirects` lines.
    pub fn redirect_table(&self) -> Result<RedirectTable, RuntimeError> {
        RedirectTable::parse(&self.redirects).map_err(|error| {
            rejected(match error.code.as_str() {
                REDIRECT_TOO_MANY_CODE => "redirects may hold at most 256 lines",
                REDIRECT_TARGET_INVALID_CODE => {
                    "redirect target must be host, host:port, [v6]:port or :port"
                }
                REDIRECT_MATCHER_UNSUPPORTED_CODE => {
                    "redirects cannot match GEOIP, GEOSITE or RULE-SET"
                }
                _ => "redirect line must be a rule followed by its new destination",
            })
        })
    }

    fn validate(&self) -> Result<(), RuntimeError> {
        if !self.allow_mesh {
            let mut outbounds = self.outbound.iter().chain(self.routed_outbounds());
            if outbounds.any(builds_mesh) {
                return Err(rejected(MESH_NOT_ALLOWED));
            }
        }
        self.redirect_table()?;
        let profile_id_ok = is_identifier(&self.profile_id);
        if !profile_id_ok {
            return Err(rejected(
                "profile_id must be 1-128 characters of [A-Za-z0-9._-]",
            ));
        }
        match (&self.outbound, &self.routing) {
            (Some(_), None) => {}
            (None, Some(routing)) => {
                let rule_set_entries: usize = routing
                    .rule_sets
                    .values()
                    .map(RuleSetConfig::entry_count)
                    .sum();
                if routing.outbounds.is_empty()
                    || routing.outbounds.len() > MAX_ROUTED_OUTBOUNDS
                    || routing.rules.len() > MAX_ROUTING_RULES
                    || routing.groups.len() > MAX_POLICY_GROUPS
                    || routing
                        .groups
                        .iter()
                        .any(|group| group.network_rules.len() > MAX_NETWORK_RULES)
                    || routing.rule_sets.len() > MAX_RULE_SETS
                    || rule_set_entries > MAX_RULE_SET_ENTRIES
                {
                    return Err(rejected("routing section size is out of range"));
                }
                if routing.scripts.len() > crate::rule_scripts::MAX_RULE_SCRIPTS
                    || !routing.scripts.keys().all(|name| is_identifier(name))
                {
                    return Err(rejected(
                        "rule script names must be 1-128 characters of [A-Za-z0-9._-], at most 32",
                    ));
                }
                if !routing.scripts.is_empty() && !cfg!(feature = "scripts") {
                    return Err(rejected("SCRIPT rules are not supported by this build"));
                }
                if !routing.rule_sets.keys().all(|name| is_identifier(name)) {
                    return Err(rejected(
                        "rule set names must be 1-128 characters of [A-Za-z0-9._-]",
                    ));
                }
                if routing.rule_set_cache_dir.as_deref().is_some_and(|dir| {
                    dir.len() > MAX_CACHE_DIR_LEN || !std::path::Path::new(dir).is_absolute()
                }) {
                    return Err(rejected(
                        "routing rule_set_cache_dir must be an absolute path",
                    ));
                }
                if !routing.outbounds.keys().all(|id| is_identifier(id)) {
                    return Err(rejected(
                        "routing outbound ids must be 1-128 characters of [A-Za-z0-9._-]",
                    ));
                }
            }
            _ => return Err(rejected("exactly one of outbound and routing must be set")),
        }
        if !(MIN_MTU..=MAX_MTU).contains(&self.mtu) {
            return Err(rejected("mtu is out of range"));
        }
        let limits = &self.limits;
        if limits.max_tcp_connections == 0
            || limits.max_udp_flows == 0
            || limits.max_udp_flows > MAX_UDP_FLOWS_LIMIT
            || limits.max_dns_in_flight == 0
            || limits.tcp_window_bytes < 4 * 1024
            || limits.tcp_window_bytes > 1024 * 1024
            || limits.idle_timeout_secs == 0
            || limits.connect_timeout_secs == 0
            || limits.worker_threads > crate::tunnel::MAX_WORKER_THREADS
            || self.dns.timeout_ms == 0
        {
            return Err(rejected("resource limits are out of range"));
        }
        crate::dns_policy::DnsPolicy::from_config(&self.dns).map_err(rejected)?;
        self.fake_ip_pool()?;
        Ok(())
    }

    pub fn build_mode(
        &self,
        registry: &OutboundRegistry,
        dialer: Arc<dyn Dialer>,
    ) -> Result<TunnelMode, RuntimeError> {
        #[cfg(feature = "wireguard")]
        if let Some(outbound) = self
            .outbound
            .as_ref()
            .filter(|outbound| outbound.kind == wireguard::TYPE_NAME)
        {
            if outbound.via.is_some() {
                return Err(rejected(
                    "wireguard is a packet tunnel and cannot use a via",
                ));
            }
            return wireguard::settings_from(&outbound.settings)
                .map(TunnelMode::WireGuard)
                .map_err(rejected);
        }
        self.build_outbound(registry, dialer).map(TunnelMode::Stack)
    }

    pub fn build_outbound(
        &self,
        registry: &OutboundRegistry,
        dialer: Arc<dyn Dialer>,
    ) -> Result<Arc<dyn TcpOutbound>, RuntimeError> {
        match (&self.outbound, self.build_routed(registry, dialer.clone())?) {
            (Some(outbound), _) => {
                build_chained(registry, outbound, dialer).map(|(built, _)| built)
            }
            (None, Some(routed)) => Ok(routed as Arc<dyn TcpOutbound>),
            (None, None) => Err(rejected("exactly one of outbound and routing must be set")),
        }
    }

    /// The dispatcher for a config's flows, in the config's mode: routed by
    /// `routed` when given, else through the one outbound. The direct mode
    /// dials with `dialer`.
    pub fn build_dispatcher(
        &self,
        routed: Option<Arc<RoutedOutbound>>,
        registry: &OutboundRegistry,
        dialer: Arc<dyn Dialer>,
    ) -> Result<Dispatcher, RuntimeError> {
        let dispatcher = match routed {
            Some(routed) => Dispatcher::routed(routed),
            None => Dispatcher::single(self.build_outbound(registry, dialer.clone())?)
                .with_direct(Arc::new(DirectOutbound::new(dialer))),
        }
        .with_redirects(self.redirect_table()?)
        .with_fake_ip(self.runtime_fake_ip_pool()?);
        dispatcher.set_mode(self.mode);
        dispatcher.set_block_quic(self.block_quic);
        Ok(dispatcher)
    }

    /// The rule-based outbound of a `routing` config, or `None` for a single
    /// outbound. The desktop local proxy keeps it to run group health checks.
    pub fn build_routed(
        &self,
        registry: &OutboundRegistry,
        dialer: Arc<dyn Dialer>,
    ) -> Result<Option<Arc<RoutedOutbound>>, RuntimeError> {
        self.build_routed_with_plugin_rules(registry, dialer, &[])
    }

    /// As [`RuntimeConfig::build_routed`], with MITM plugin rules ahead of
    /// the user's rules (see [`RoutedOutbound::with_plugin_rules`]).
    pub fn build_routed_with_plugin_rules(
        &self,
        registry: &OutboundRegistry,
        dialer: Arc<dyn Dialer>,
        plugin_rules: &[RoutingRule],
    ) -> Result<Option<Arc<RoutedOutbound>>, RuntimeError> {
        let Some(routing) = self.routing.as_ref().filter(|_| self.outbound.is_none()) else {
            return Ok(None);
        };
        let mut built = BTreeMap::new();
        for id in routing.outbounds.keys() {
            build_routed_node(
                registry,
                &routing.outbounds,
                id,
                &dialer,
                &mut built,
                &mut Vec::new(),
            )?;
        }
        let nodes = built
            .into_iter()
            .map(|(id, (outbound, _))| (id, outbound))
            .collect();
        let spec = RoutingSpec {
            rules: routing.rules.clone(),
            groups: routing
                .groups
                .iter()
                .map(|group| PolicyGroupSpec {
                    id: group.id.clone(),
                    kind: group.kind.clone(),
                    members: group.members.clone(),
                    default: group.default.clone(),
                    url: group.url.clone(),
                    interval_secs: group.interval_secs,
                    tolerance_ms: group.tolerance_ms,
                    evaluate_before_use: group.evaluate_before_use,
                    network_rules: group
                        .network_rules
                        .iter()
                        .map(|rule| NetworkRuleSpec {
                            when: rule.when.clone(),
                            target: rule.target.clone(),
                        })
                        .collect(),
                })
                .collect(),
        };
        let rule_sets = routing
            .rule_sets
            .iter()
            .map(|(name, set)| {
                RuleSet::from_entries(&set.entries())
                    .map(|set| (name.clone(), set))
                    .map_err(|_| rejected("rule set entries are invalid"))
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        let mut remotes = Vec::new();
        for (name, set) in &routing.rule_sets {
            remotes.extend(set.remote(name)?);
        }
        // Kept downloads are read here, before the first connection is
        // routed, so the sets are in force from the start.
        let store = RuleSetStore::with_cache(
            rule_sets,
            remotes,
            routing.rule_set_cache_dir.as_deref().map(RuleSetCache::new),
        );
        let direct = Arc::new(DirectOutbound::new(dialer));
        let mut routed = RoutedOutbound::with_rule_set_store(&spec, direct, nodes, store)?;
        if let Some(global) = &routing.global {
            routed = routed.with_global(global)?;
        }
        let scripts = routing
            .scripts
            .iter()
            .map(|(name, script)| Ok((name.clone(), script.load()?)))
            .collect::<Result<BTreeMap<_, _>, RuntimeError>>()?;
        let routed = routed.with_rule_scripts(crate::rule_scripts::RuleScripts::new(scripts))?;
        routed.set_devices(RoutedOutbound::parse_devices(&routing.devices).map_err(rejected)?);
        // IP rules resolve names with the `dns` section, never the system
        // resolver, so a proxied name is not looked up in the clear.
        let policy = DnsPolicy::from_config(&self.dns).map_err(rejected)?;
        let resolver = PolicyResolver::new(Arc::new(policy));
        let routed = Arc::new(
            routed
                .with_plugin_rules(plugin_rules)
                .with_resolver(resolver.clone()),
        );
        resolver.bind(&routed);
        Ok(Some(routed))
    }
}

/// A built outbound and the length of its `via` chain, itself included.
type Chained = (Arc<dyn TcpOutbound>, usize);

/// Builds routing node `id` after the node its `via` names, sharing nodes
/// already in `built`. `path` holds the nodes that wait on this one.
fn build_routed_node(
    registry: &OutboundRegistry,
    configs: &BTreeMap<String, OutboundConfig>,
    id: &str,
    dialer: &Arc<dyn Dialer>,
    built: &mut BTreeMap<String, Chained>,
    path: &mut Vec<String>,
) -> Result<Chained, RuntimeError> {
    if let Some(node) = built.get(id) {
        return Ok(node.clone());
    }
    if path.iter().any(|waiting| waiting == id) {
        return Err(rejected(
            "routing outbounds run through each other in a loop",
        ));
    }
    let outbound = configs
        .get(id)
        .ok_or_else(|| rejected("a via names a routing outbound that does not exist"))?;
    // Not a routing node itself, so it resets with the node it carries.
    let mut inline_via = None;
    let (node_dialer, below) = match &outbound.via {
        None => (dialer.clone(), 0),
        Some(Via::Node(via)) => {
            path.push(id.to_string());
            let result = build_routed_node(registry, configs, via, dialer, built, path);
            path.pop();
            let (via, length) = result?;
            (Arc::new(OutboundDialer(via)) as Arc<dyn Dialer>, length)
        }
        Some(Via::Inline(via)) => {
            let (via, length) = build_chained(registry, via, dialer.clone())?;
            inline_via = Some(via.clone());
            (Arc::new(OutboundDialer(via)) as Arc<dyn Dialer>, length)
        }
    };
    let node = (
        with_inline_via(
            build_single_outbound(registry, outbound, node_dialer)?,
            inline_via,
        ),
        checked_chain(below)?,
    );
    built.insert(id.to_string(), node.clone());
    Ok(node)
}

/// Builds `outbound` after its inline `via`, if any. Only routing has nodes
/// for a `via` to name.
fn build_chained(
    registry: &OutboundRegistry,
    outbound: &OutboundConfig,
    dialer: Arc<dyn Dialer>,
) -> Result<Chained, RuntimeError> {
    let mut inline_via = None;
    let (dialer, below) = match &outbound.via {
        None => (dialer, 0),
        Some(Via::Node(_)) => {
            return Err(rejected(
                "a via can name another outbound only in routing.outbounds",
            ))
        }
        Some(Via::Inline(via)) => {
            let (via, length) = build_chained(registry, via, dialer)?;
            inline_via = Some(via.clone());
            (Arc::new(OutboundDialer(via)) as Arc<dyn Dialer>, length)
        }
    };
    Ok((
        with_inline_via(
            build_single_outbound(registry, outbound, dialer)?,
            inline_via,
        ),
        checked_chain(below)?,
    ))
}

/// `outbound`, resetting its inline `via` with it: a `via` written inline is
/// no routing node, so nothing else would reach its sessions when the
/// network changes.
fn with_inline_via(
    outbound: Arc<dyn TcpOutbound>,
    via: Option<Arc<dyn TcpOutbound>>,
) -> Arc<dyn TcpOutbound> {
    match via {
        Some(via) => Arc::new(InlineVia { outbound, via }),
        None => outbound,
    }
}

/// See [`with_inline_via`]. Everything but the reset is the outbound's own.
struct InlineVia {
    outbound: Arc<dyn TcpOutbound>,
    via: Arc<dyn TcpOutbound>,
}

impl TcpOutbound for InlineVia {
    fn protocol(&self) -> &'static str {
        self.outbound.protocol()
    }

    fn connect<'a>(
        &'a self,
        target: &'a engine_outbound::TargetAddr,
    ) -> engine_outbound::BoxFuture<'a, std::io::Result<engine_outbound::BoxStream>> {
        self.outbound.connect(target)
    }

    fn open_udp<'a>(
        &'a self,
        target: &'a engine_outbound::TargetAddr,
    ) -> engine_outbound::BoxFuture<'a, std::io::Result<engine_outbound::UdpFlow>> {
        self.outbound.open_udp(target)
    }

    fn probe<'a>(
        &'a self,
        target: &'a engine_outbound::TargetAddr,
        timeout: std::time::Duration,
    ) -> engine_outbound::BoxFuture<'a, std::io::Result<std::time::Duration>> {
        self.outbound.probe(target, timeout)
    }

    fn health(&self) -> Option<serde_json::Value> {
        self.outbound.health()
    }

    fn resume(&self) -> bool {
        self.outbound.resume()
    }

    fn reset_sessions(&self) -> usize {
        self.outbound.reset_sessions() + self.via.reset_sessions()
    }
}

/// The chain length of an outbound over a `via` chain of `below`.
fn checked_chain(below: usize) -> Result<usize, RuntimeError> {
    if below >= MAX_VIA_CHAIN {
        return Err(rejected("a via chain is longer than 4 outbounds"));
    }
    Ok(below + 1)
}

/// Builds one TCP outbound. With a `via`, the protocol must send all its
/// traffic through the dialer.
fn build_single_outbound(
    registry: &OutboundRegistry,
    outbound: &OutboundConfig,
    dialer: Arc<dyn Dialer>,
) -> Result<Arc<dyn TcpOutbound>, RuntimeError> {
    if outbound.via.is_some()
        && registry.contains(&outbound.kind)
        && !registry.supports_via(&outbound.kind)
    {
        return Err(rejected(
            "this protocol opens its own sockets and cannot run through a via",
        ));
    }
    if outbound.via.is_some()
        && outbound.kind == crate::direct::PROTOCOL
        && outbound.settings.contains_key("interface")
    {
        return Err(rejected(
            "a direct outbound bound to an interface cannot run through a via",
        ));
    }
    let built = registry
        .build(&outbound.kind, &outbound.settings, dialer)
        .map_err(rejected)?;
    match &outbound.multiplex {
        None => Ok(built),
        Some(multiplex) => multiplexed(outbound, multiplex, built),
    }
}

/// Protocols whose servers take sing-mux connections.
const MULTIPLEXED_TYPES: [&str; 4] = ["shadowsocks", "trojan", "vless", "vmess"];

/// Wraps `built` in the client multiplexer when `multiplex` turns it on.
fn multiplexed(
    outbound: &OutboundConfig,
    multiplex: &serde_json::Value,
    built: Arc<dyn TcpOutbound>,
) -> Result<Arc<dyn TcpOutbound>, RuntimeError> {
    let Some(settings) = MuxConfig::parse(multiplex).map_err(rejected)? else {
        return Ok(built);
    };
    if !MULTIPLEXED_TYPES.contains(&outbound.kind.as_str()) {
        return Err(rejected(
            "multiplex works with shadowsocks, trojan, vless and vmess only",
        ));
    }
    // Vision splices the inner TLS onto the connection; streams cannot.
    let flow = outbound.settings.get("flow").and_then(|flow| flow.as_str());
    if flow.is_some_and(|flow| !flow.is_empty() && flow != "none") {
        return Err(rejected("a vless flow cannot be multiplexed"));
    }
    Ok(Arc::new(MuxOutbound::new(built, settings)))
}

pub(crate) fn is_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_PROFILE_ID_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn rejected(message: &'static str) -> RuntimeError {
    RuntimeError::new(RuntimeErrorCode::ConfigRejected, message)
}

#[cfg(feature = "mesh")]
fn validate_local_proxy_mesh_sections(
    settings: &Settings,
    stageable_features: &[&str],
) -> Result<(), RuntimeError> {
    let present = |section: Option<&Value>| section.is_some_and(|value| !value.is_null());
    let network = settings.get("network");
    let unsupported = present(settings.get("address_allocations"))
        || present(network.and_then(|network| network.get("native_keys")))
        || crate::LOCAL_PROXY_MESH_SECTIONS
            .iter()
            .any(|&(section, feature)| {
                present(settings.get(section)) && !stageable_features.contains(&feature)
            });
    if unsupported {
        return Err(rejected(
            "mesh candidate includes an unavailable config section",
        ));
    }
    Ok(())
}

#[cfg(all(test, feature = "mesh"))]
mod mesh_type_tests {
    use super::{validate_local_proxy_mesh_sections, RuntimeConfig};
    use serde_json::json;

    #[test]
    fn the_mesh_type_is_the_mesh_factorys() {
        assert_eq!(super::MESH_TYPE, outbound_mesh::TYPE_NAME);
    }

    #[test]
    fn a_local_proxy_candidate_is_selected_by_network_name() {
        let config = RuntimeConfig::from_json(
            br#"{"schema_version":1,"profile_id":"proxy","allow_mesh":true,
            "routing":{"outbounds":{"mesh-profile-a":{"type":"mesh","network":{"name":"orchard"}}},
            "rules":["FINAL,DIRECT"]}}"#,
        )
        .unwrap();
        let candidate = config.local_proxy_mesh_outbound("orchard").unwrap();
        assert_eq!(candidate.settings["network"]["name"], "orchard");
        assert!(config.local_proxy_mesh_outbound("mesh-profile-a").is_err());
    }

    #[test]
    fn only_present_config_sections_need_a_staging_capability() {
        for settings in [
            json!({"network":{}}),
            json!({
                "network":{"native_keys":null}, "region_info":null, "address_allocations":null
            }),
        ] {
            assert!(validate_local_proxy_mesh_sections(settings.as_object().unwrap(), &[]).is_ok());
        }
        let settings = json!({
            "region_info":{"code":"east","directory":[],"border_addresses":[]}
        });
        let settings = settings.as_object().unwrap();
        assert!(validate_local_proxy_mesh_sections(settings, &["mesh_region_info"]).is_ok());
        assert!(validate_local_proxy_mesh_sections(settings, &["future"]).is_err());
    }
}
