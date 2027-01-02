//! The fixed v5 configuration and enrollment response shapes. Kernel-specific
//! validation still runs when the caller applies the projected configuration.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use serde_json::{json, Map, Value};

#[cfg(feature = "mesh-native")]
use super::{native, NATIVE_PROTOCOL_FEATURE};
use super::{
    valid_region_code, Rejection, MAX_ANSWER, REGION_PROBE_FEATURE, REGION_REQUEST_FEATURE,
};
use crate::config::RegionInfoConfig;
use crate::region::directory::Directory;
use crate::region::request::RegionRequest;
use crate::IpNet;

/// Fields a network may have in a device answer (contract §4 item 3).
/// Optional region fields are negotiated separately.
pub const NETWORK_FIELDS: &[&str] = &[
    "id",
    "name",
    "kind",
    "native_keys",
    "secret",
    "secure_mode",
    "cipher",
    "address",
    "role",
    "listen",
    "peers",
    "subnets",
    "routing",
    "dns",
    "address_allocations",
];

/// Most networks in one answer, as for `PUT /v1/mesh`.
pub const MAX_NETWORKS: usize = 64;

/// Longest enrolment or device token accepted.
pub const MAX_TOKEN: usize = 256;

/// Tag prefix of a mesh network in the kernel.
pub const TAG_PREFIX: &str = "mesh-";

/// A static public key: 32 bytes in standard base64 with padding.
pub fn valid_static_key(key: &str) -> bool {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = key.as_bytes();
    if bytes.len() != 44 || bytes[43] != b'=' {
        return false;
    }
    if !bytes[..43].iter().all(|b| ALPHABET.contains(b)) {
        return false;
    }
    // 32 bytes leave two unused bits in the last character.
    let last = ALPHABET.iter().position(|b| *b == bytes[42]).unwrap_or(1);
    last & 0b11 == 0
}

fn valid_token(token: &str, prefix: &str) -> bool {
    token.len() > prefix.len()
        && token.len() <= MAX_TOKEN
        && token.starts_with(prefix)
        && token.bytes().all(|b| b.is_ascii_graphic())
}

/// The enrolment token from its file: surrounding whitespace is dropped.
pub fn enroll_token(text: &str) -> Result<String, Rejection> {
    let token = text.trim();
    if valid_token(token, "mse_") {
        Ok(token.to_owned())
    } else {
        Err(Rejection::new(
            "token",
            "must be one mse_ token of printable ASCII, at most 256 bytes",
        ))
    }
}

/// The device token as saved in the state directory.
pub fn device_token(text: &str) -> Result<String, Rejection> {
    let token = text.trim();
    if valid_token(token, "msd_") {
        Ok(token.to_owned())
    } else {
        Err(Rejection::new(
            "device_token",
            "must be one msd_ token of printable ASCII, at most 256 bytes",
        ))
    }
}

/// `config.json`: the accepted configuration written as a config answer, so
/// that [`parse_config`] (with the region accepted) reads it back with the
/// same checks. The caller stores these secret-bearing bytes in protected
/// device state. `region` is written only when there is one.
/// Transient address evidence comes from Control again after a restart.
pub fn config_file(config: &Config) -> Vec<u8> {
    let list: Vec<Value> = config
        .networks
        .iter()
        .map(|network| {
            let mut fields = network.fields.clone();
            fields.remove("address_allocations");
            Value::Object(fields)
        })
        .collect();
    let mut data = Map::new();
    data.insert("networks".to_owned(), Value::Array(list));
    if let Some(region) = &config.region {
        data.insert("region".to_owned(), region.clone());
    }
    serde_json::to_vec(&json!({ "data": data })).unwrap_or_default()
}

/// One network of a device answer, checked against the fixed field set.
#[derive(Clone, PartialEq)]
pub struct Network {
    /// The region code.
    pub id: String,
    fields: Map<String, Value>,
}

impl Network {
    fn get(&self, key: &str) -> Option<&Value> {
        self.fields.get(key).filter(|value| !value.is_null())
    }

    pub fn role(&self) -> Option<&str> {
        self.get("role")?.as_str()
    }

    /// The configured IPv4 interface of an explicitly managed access node.
    pub fn access_address(&self) -> Option<(Ipv4Addr, u8)> {
        if self.get("kind")?.as_str()? != "managed" || self.role()? != "access" {
            return None;
        }
        let address = IpNet::parse(self.get("address")?.as_str()?)?;
        match address.address() {
            IpAddr::V4(host) => Some((host, address.prefix())),
            IpAddr::V6(_) => None,
        }
    }

    pub fn listen_entries(&self) -> Option<&[Value]> {
        self.get("listen")?.as_array().map(Vec::as_slice)
    }

    pub fn advertised_subnets(&self) -> Option<impl Iterator<Item = &str>> {
        let subnets = self.get("subnets")?.get("advertise")?.as_array()?;
        Some(subnets.iter().filter_map(Value::as_str))
    }

    pub fn region_request(&self) -> Option<RegionRequest> {
        RegionRequest::from_value(self.get("region_request")?, "region_request")
            .ok()
            .flatten()
    }
}

impl fmt::Debug for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Network")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// The accepted configuration of a device answer: its networks and, when
/// regions are on, the `region` object (appendix D.9.1). The region is kept
/// as given; the kernel's `RegionSection` checks it.
#[derive(Clone, PartialEq)]
pub struct Config {
    pub networks: Vec<Network>,
    pub region: Option<Value>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("networks", &self.networks)
            .finish_non_exhaustive()
    }
}

/// An accepted enrolment answer.
#[derive(Clone, PartialEq)]
pub struct Enrolled {
    pub device_id: u64,
    pub device_token: String,
    pub config: Config,
}

impl fmt::Debug for Enrolled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Enrolled")
            .field("device_id", &self.device_id)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

pub(super) fn parse_json(body: &[u8]) -> Result<Value, Rejection> {
    if body.len() > MAX_ANSWER {
        return Err(Rejection::new("answer", "larger than 1 MiB"));
    }
    serde_json::from_slice(body).map_err(|_| Rejection::new("answer", "is not JSON"))
}

/// Optional region fields negotiated for this Control response.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReplySections {
    /// `mesh_region_probe`: a top-level region measurement section.
    region: bool,
    /// `mesh_region_request_state`: the network's latest change request.
    region_request: bool,
    /// `mesh_region_info`: the network's display metadata.
    region_info: bool,
    /// `mesh_native_protocol_v1`: the network's `native` section.
    #[cfg(feature = "mesh-native")]
    native: bool,
}

impl ReplySections {
    /// Use the same capability names sent to Control for enrollment or a configuration read.
    pub fn from_features(features: &[&str]) -> Self {
        Self {
            region: features.contains(&REGION_PROBE_FEATURE),
            region_request: features.contains(&REGION_REQUEST_FEATURE),
            region_info: features.contains(&"mesh_region_info"),
            #[cfg(feature = "mesh-native")]
            native: features.contains(&NATIVE_PROTOCOL_FEATURE),
        }
    }
}

/// The object at `path` with exactly the keys `required` (plus any of
/// `optional`).
pub(super) fn object<'a>(
    value: &'a Value,
    path: &str,
    required: &[&str],
    optional: &[&str],
) -> Result<&'a Map<String, Value>, Rejection> {
    let Value::Object(map) = value else {
        return Err(Rejection::new(path, "must be an object"));
    };
    for key in map.keys() {
        if !required.contains(&key.as_str()) && !optional.contains(&key.as_str()) {
            // These documented fields can be disabled by capability negotiation.
            // All other names are untrusted and must never enter diagnostics.
            let field = match key.as_str() {
                "region" => "region",
                "region_request" => "region_request",
                "region_info" => "region_info",
                #[cfg(feature = "mesh-native")]
                "native" => "native",
                "host_groups" => "host_groups",
                "takeover" => "takeover",
                _ => "<unknown>",
            };
            return Err(Rejection::new(format!("{path}.{field}"), "is not allowed"));
        }
    }
    for key in required {
        if !map.contains_key(*key) {
            return Err(Rejection::new(format!("{path}.{key}"), "is missing"));
        }
    }
    Ok(map)
}

/// The optional keys next to `networks`: `region` only when negotiated.
fn config_optional(sections: ReplySections) -> &'static [&'static str] {
    if sections.region {
        &["region"]
    } else {
        &[]
    }
}

/// The `region` value: an object, or null (none).
fn region(map: &Map<String, Value>, path: &str) -> Result<Option<Value>, Rejection> {
    match map.get("region") {
        None | Some(Value::Null) => Ok(None),
        Some(value @ Value::Object(_)) => Ok(Some(value.clone())),
        Some(_) => Err(Rejection::new(
            format!("{path}.region"),
            "must be an object or null",
        )),
    }
}

/// `GET /api/v5/mesh/device/directory` (200), before or after enrollment.
pub fn parse_directory(body: &[u8]) -> Result<Directory, Rejection> {
    let answer = parse_json(body)?;
    let top = object(&answer, "answer", &["data"], &[])?;
    Directory::from_value(&top["data"])
        .map_err(|_| Rejection::new("data", "must be a valid region directory"))
}

/// `GET /api/v5/mesh/device/config`: `{"data":{"networks":[…]}}` and the
/// optional sections the caller negotiated. An unknown field rejects the answer.
pub fn parse_config(body: &[u8], sections: ReplySections) -> Result<Config, Rejection> {
    let answer = parse_json(body)?;
    let top = object(&answer, "answer", &["data"], &[])?;
    let data = object(
        &top["data"],
        "data",
        &["networks"],
        config_optional(sections),
    )?;
    Ok(Config {
        networks: networks(&data["networks"], "data.networks", sections)?,
        region: region(data, "data")?,
    })
}

/// `POST /api/v5/mesh/device/enroll` (201):
/// `{"data":{"device_id","device_token","config":{"networks":[…]}}}`; the
/// config takes `region` as in [`parse_config`].
pub fn parse_enrolled(body: &[u8], sections: ReplySections) -> Result<Enrolled, Rejection> {
    let answer = parse_json(body)?;
    let top = object(&answer, "answer", &["data"], &[])?;
    let data = object(
        &top["data"],
        "data",
        &["device_id", "device_token", "config"],
        &[],
    )?;
    let device_id = data["device_id"]
        .as_u64()
        .filter(|id| *id > 0)
        .ok_or_else(|| Rejection::new("data.device_id", "must be a positive integer"))?;
    let device_token = data["device_token"]
        .as_str()
        .ok_or_else(|| Rejection::new("data.device_token", "must be a string"))
        .and_then(device_token)?;
    let config = object(
        &data["config"],
        "data.config",
        &["networks"],
        config_optional(sections),
    )?;
    let config = Config {
        networks: networks(&config["networks"], "data.config.networks", sections)?,
        region: region(config, "data.config")?,
    };
    Ok(Enrolled {
        device_id,
        device_token,
        config,
    })
}

/// The networks of an answer, with their negotiated optional fields.
fn networks(value: &Value, path: &str, sections: ReplySections) -> Result<Vec<Network>, Rejection> {
    let Value::Array(items) = value else {
        return Err(Rejection::new(path, "must be a list"));
    };
    if items.len() > MAX_NETWORKS {
        return Err(Rejection::new(path, "at most 64 networks"));
    }
    let mut optional = NETWORK_FIELDS.to_vec();
    if sections.region_request {
        optional.push("region_request");
    }
    if sections.region_info {
        optional.push("region_info");
    }
    #[cfg(feature = "mesh-native")]
    if sections.native {
        optional.push("native");
    }
    let mut ids = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let at = format!("{path}[{index}]");
        let fields = object(
            item,
            &at,
            &["id", "name", "kind", "secret", "secure_mode", "address"],
            &optional,
        )?;
        let id = match fields["id"].as_str() {
            Some(id) if valid_region_code(id) => id.to_owned(),
            _ => return Err(Rejection::new(format!("{at}.id"), "must be a region code")),
        };
        if !ids.insert(id.clone()) {
            return Err(Rejection::new(format!("{at}.id"), "is used twice"));
        }
        if fields["name"].as_str() != Some(format!("{TAG_PREFIX}{id}").as_str()) {
            return Err(Rejection::new(format!("{at}.name"), "must be mesh-<id>"));
        }
        // Only managed region networks: a device never joins a legacy one.
        if fields["kind"].as_str() != Some("managed") {
            return Err(Rejection::new(format!("{at}.kind"), "must be managed"));
        }
        if !matches!(fields["secret"].as_str(), Some(secret) if !secret.is_empty()) {
            return Err(Rejection::new(
                format!("{at}.secret"),
                "must be a non-empty string",
            ));
        }
        if !fields["secure_mode"].is_boolean() {
            return Err(Rejection::new(
                format!("{at}.secure_mode"),
                "must be true or false",
            ));
        }
        if !fields["address"].is_string() {
            return Err(Rejection::new(format!("{at}.address"), "must be a string"));
        }
        if let Some(keys) = fields.get("native_keys").filter(|v| !v.is_null()) {
            let valid = keys.as_array().is_some_and(|keys| {
                keys.iter()
                    .all(|k| k.as_str().is_some_and(valid_static_key))
            });
            if !valid {
                return Err(Rejection::new(
                    format!("{at}.native_keys"),
                    "must be a list of static public keys",
                ));
            }
        }
        if let Some(request) = fields.get("region_request") {
            RegionRequest::from_value(request, &format!("{at}.region_request"))
                .map_err(|invalid| Rejection::new(invalid.field, invalid.rule))?;
        }
        if let Some(info) = fields.get("region_info") {
            serde_json::from_value::<Option<RegionInfoConfig>>(info.clone()).map_err(|_| {
                Rejection::new(
                    format!("{at}.region_info"),
                    "must be region display information or null",
                )
            })?;
        }
        #[cfg(feature = "mesh-native")]
        if let Some(section) = fields.get("native") {
            let role = fields.get("role").and_then(Value::as_str);
            native::check_section(section, role, &format!("{at}.native"))?;
        }
        out.push(Network {
            id,
            fields: fields.clone(),
        });
    }
    Ok(out)
}

/// Optional sections the local kernel takes (its own features).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Sections {
    /// `mesh_dns`: the `dns` section.
    dns: bool,
    /// `mesh_resolver_address`: `dns.resolver_address`.
    resolver_address: bool,
    /// `mesh_region_info`: the network's display metadata.
    region_info: bool,
    address_allocations: bool,
    native_keys: bool,
    /// `mesh_native_protocol_v1`: the `native` section.
    #[cfg(feature = "mesh-native")]
    native: bool,
}

impl Sections {
    /// Select optional configuration sections using the receiving kernel's capabilities.
    pub fn from_features(features: &[&str]) -> Self {
        Self {
            dns: features.contains(&"mesh_dns"),
            resolver_address: features.contains(&"mesh_resolver_address"),
            region_info: features.contains(&"mesh_region_info"),
            address_allocations: features.contains(&crate::address_allocations::FEATURE),
            native_keys: features.contains(&"mesh_native_keys"),
            #[cfg(feature = "mesh-native")]
            native: features.contains(&NATIVE_PROTOCOL_FEATURE),
        }
    }
}

/// A Control network in the kernel's layered `config_version` 1 form,
/// without the `type` and `tag` fields of the enclosing runtime.
/// The output contains its secret. The caller supplies the local private key
/// and instance ID when applying it to the embedded runtime. Managed networks
/// are refused unless the kernel advertises native key admission, and a
/// network whose native protocol is `active` unless it advertises that
/// protocol: without its section it would fall back to the compatible one.
pub fn kernel_config(n: &Network, sections: Sections) -> Result<Map<String, Value>, Rejection> {
    if !sections.native_keys {
        return Err(Rejection::new(
            "network.kind",
            "managed networks require mesh_native_keys",
        ));
    }
    #[cfg(feature = "mesh-native")]
    if !sections.native && native_active(n) {
        return Err(Rejection::new(
            "network.native",
            "an active network requires mesh_native_protocol_v1",
        ));
    }
    Ok(project_kernel_config(n, sections))
}

#[cfg(feature = "mesh-native")]
fn native_active(n: &Network) -> bool {
    n.get("native")
        .and_then(|native| native.get("state"))
        .and_then(Value::as_str)
        == Some("active")
}

fn project_kernel_config(n: &Network, sections: Sections) -> Map<String, Value> {
    let mut network = Map::new();
    for key in ["name", "secret", "secure_mode", "kind"] {
        if let Some(value) = n.get(key) {
            network.insert(key.to_owned(), value.clone());
        }
    }
    if let Some(cipher) = n.get("cipher").filter(|c| c.as_str() != Some("")) {
        network.insert("cipher".to_owned(), cipher.clone());
    }
    if let Some(keys) = n.get("native_keys") {
        network.insert("native_keys".to_owned(), keys.clone());
    }
    let mut node = Map::new();
    if let Some(address) = n.get("address") {
        node.insert("address".to_owned(), address.clone());
    }
    if let Some(role) = n.get("role").filter(|r| r.as_str() != Some("")) {
        node.insert("role".to_owned(), role.clone());
    }
    if let Some(listen) = n.get("listen").filter(|l| !is_empty_list(l)) {
        node.insert("listen".to_owned(), listen.clone());
    }
    let mut config = Map::new();
    config.insert("config_version".to_owned(), json!(1));
    config.insert("network".to_owned(), Value::Object(network));
    config.insert("node".to_owned(), Value::Object(node));
    config.insert(
        "peers".to_owned(),
        n.get("peers").cloned().unwrap_or_else(|| json!([])),
    );
    for key in ["subnets", "routing"] {
        if let Some(value) = n.get(key) {
            config.insert(key.to_owned(), value.clone());
        }
    }
    if sections.address_allocations {
        if let Some(value) = n.get("address_allocations") {
            config.insert("address_allocations".to_owned(), value.clone());
        }
    }
    if sections.dns {
        if let Some(dns) = n.get("dns") {
            config.insert(
                "dns".to_owned(),
                dns_section(dns, sections.resolver_address),
            );
        }
    }
    if sections.region_info {
        if let Some(info) = n.get("region_info") {
            config.insert("region_info".to_owned(), info.clone());
        }
    }
    // An `active` section is always kept, so that a kernel that cannot run
    // it refuses the configuration instead of using the compatible protocol.
    #[cfg(feature = "mesh-native")]
    if sections.native || native_active(n) {
        if let Some(native) = n.get("native") {
            config.insert("native".to_owned(), native.clone());
        }
    }
    config
}

/// The standalone node's `PUT /v1/mesh` body for accepted networks.
/// Each configuration is tagged `mesh-<id>` and keeps its `native_keys`.
/// The projected body contains the network secrets.
pub fn kernel_body(networks: &[Network], sections: Sections) -> Value {
    // The standalone managed implementation always supports allocation evidence.
    let sections = Sections {
        address_allocations: true,
        ..sections
    };
    let out: Vec<Value> = networks
        .iter()
        .map(|network| {
            let mut config = project_kernel_config(network, sections);
            config.insert(
                "tag".to_owned(),
                json!(format!("{TAG_PREFIX}{}", network.id)),
            );
            config.insert("type".to_owned(), json!("mesh"));
            Value::Object(config)
        })
        .collect();
    json!({ "networks": out })
}

fn is_empty_list(value: &Value) -> bool {
    value.as_array().is_some_and(Vec::is_empty)
}

/// Without `mesh_resolver_address` the kernel refuses the field, and with
/// it the whole configuration, so it is dropped.
fn dns_section(dns: &Value, resolver_address: bool) -> Value {
    match dns {
        Value::Object(fields) if !resolver_address && fields.contains_key("resolver_address") => {
            let mut fields = fields.clone();
            fields.remove("resolver_address");
            Value::Object(fields)
        }
        _ => dns.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejection_does_not_expose_unknown_names_or_enum_values() {
        let secret = "fixture-token\nforged-log";
        let network = json!({
            "id": "eu", "name": "mesh-eu", "kind": "managed",
            "secret": "network-secret", "secure_mode": true,
            "address": "10.150.128.9/16",
        });
        for (body, field) in [
            (
                json!({"data": {"networks": []}, (secret): true}),
                "answer.<unknown>",
            ),
            (
                json!({"data": {"networks": [], (secret): true}}),
                "data.<unknown>",
            ),
            (
                json!({"data": {"networks": [{
                    "id": "eu", "name": "mesh-eu", "kind": "managed",
                    "secret": "network-secret", "secure_mode": true,
                    "address": "10.150.128.9/16", (secret): true,
                }]}}),
                "data.networks[0].<unknown>",
            ),
        ] {
            let error =
                parse_config(body.to_string().as_bytes(), ReplySections::default()).unwrap_err();
            assert_eq!(error.field, field);
            assert!(!error.to_string().contains(secret));
            assert!(!format!("{error:?}").contains(secret));
        }

        let mut with_request = network;
        with_request["region_request"] = json!({
            "id": "request-1", "region": "eu", "state": secret,
            "reason": "", "reject_reason": null,
        });
        let body = json!({"data": {"networks": [with_request]}}).to_string();
        let sections = ReplySections::from_features(&[REGION_REQUEST_FEATURE]);
        let error = parse_config(body.as_bytes(), sections).unwrap_err();
        assert_eq!(error.field, "data.networks[0].region_request.state");
        assert!(!error.to_string().contains(secret));
        assert!(!format!("{error:?}").contains(secret));
    }

    #[test]
    fn embedded_projection_requires_admission_and_gates_allocations() {
        let body = json!({"data": {"networks": [{
            "id": "eu", "name": "mesh-eu", "kind": "managed",
            "secret": "network-secret", "secure_mode": true,
            "address": "10.150.128.9/16", "address_allocations": {"entries": []},
        }]}})
        .to_string();
        let config = parse_config(body.as_bytes(), ReplySections::default()).unwrap();
        let network = &config.networks[0];
        assert!(kernel_config(network, Sections::default()).is_err());
        let native = Sections::from_features(&["mesh_native_keys"]);
        assert!(!kernel_config(network, native)
            .unwrap()
            .contains_key("address_allocations"));
        let enabled = Sections::from_features(&["mesh_native_keys", "mesh_address_allocations"]);
        assert_eq!(
            kernel_config(network, enabled).unwrap()["address_allocations"],
            json!({"entries": []})
        );
        assert_eq!(
            kernel_body(&config.networks, Sections::default())["networks"][0]
                ["address_allocations"],
            json!({"entries": []})
        );
    }

    #[test]
    fn accepted_configuration_debug_omits_sensitive_reply_data() {
        let body = serde_json::to_vec(&json!({ "data": {
            "device_id": 7,
            "device_token": "msd_fixture_redacted",
            "config": {
                "networks": [{
                    "id": "eu",
                    "name": "mesh-eu",
                    "kind": "managed",
                    "secret": "fixture-network-secret",
                    "secure_mode": true,
                    "address": "10.150.128.9/16",
                }],
                "region": { "probe": "fixture-region-key" },
            },
        }}))
        .unwrap();
        let enrolled = parse_enrolled(&body, ReplySections::from_features(&["mesh_region_probe"]))
            .expect("valid enrollment reply");
        for formatted in [
            format!("{enrolled:?}"),
            format!("{:?}", enrolled.config),
            format!("{:?}", enrolled.config.networks[0]),
        ] {
            assert!(!formatted.contains("msd_fixture_redacted"));
            assert!(!formatted.contains("fixture-network-secret"));
            assert!(!formatted.contains("fixture-region-key"));
            assert!(!formatted.contains("10.150.128.9"));
        }
        let kernel = kernel_body(&enrolled.config.networks, Sections::default());
        assert_eq!(
            kernel["networks"][0]["network"]["secret"],
            "fixture-network-secret"
        );
    }

    #[test]
    fn region_display_information_is_negotiated_for_enrollment_and_refresh() {
        let info = json!({
            "code": "eu",
            "directory": [{"code": "eu", "subnet": "10.150.0.0/16"}],
            "border_addresses": ["10.150.0.1"],
        });
        let config = json!({ "networks": [{
            "id": "eu",
            "name": "mesh-eu",
            "kind": "managed",
            "secret": "fixture-network-secret",
            "secure_mode": true,
            "address": "10.150.128.9/16",
            "region_info": info,
        }] });
        let refresh = json!({"data": config}).to_string();
        let enrollment = json!({"data": {
            "device_id": 7,
            "device_token": "msd_fixture_redacted",
            "config": config,
        }})
        .to_string();
        let without_display =
            ReplySections::from_features(&["mesh_region_probe", "mesh_region_request_state"]);
        assert!(parse_config(refresh.as_bytes(), without_display).is_err());
        assert!(parse_enrolled(enrollment.as_bytes(), without_display).is_err());

        // Display metadata is independent of the probe and region-change capabilities.
        let with_display = ReplySections::from_features(&["mesh_region_info"]);
        let refreshed = parse_config(refresh.as_bytes(), with_display).expect("valid refresh");
        let enrolled =
            parse_enrolled(enrollment.as_bytes(), with_display).expect("valid enrollment");
        assert_eq!(refreshed, enrolled.config);
        assert_eq!(
            parse_config(&config_file(&refreshed), with_display).unwrap(),
            refreshed
        );
        let network = &refreshed.networks[0];
        assert!(kernel_config(network, Sections::default()).is_err());
        let native = Sections::from_features(&["mesh_native_keys"]);
        assert!(kernel_config(network, native)
            .unwrap()
            .get("region_info")
            .is_none());
        let sections = Sections::from_features(&["mesh_native_keys", "mesh_region_info"]);
        let embedded = kernel_config(network, sections).unwrap();
        assert_eq!(embedded["region_info"], info);
        assert!(embedded.get("tag").is_none());
        assert!(embedded.get("type").is_none());
        let standalone = kernel_body(&refreshed.networks, Sections::default());
        assert!(standalone["networks"][0].get("region_info").is_none());
        assert_eq!(standalone["networks"][0]["tag"], "mesh-eu");

        let mut invalid = config;
        invalid["networks"][0]["region_info"] = json!({"code": "eu"});
        let invalid = json!({"data": invalid}).to_string();
        assert!(parse_config(invalid.as_bytes(), with_display).is_err());
    }
}
