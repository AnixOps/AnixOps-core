//! The native mesh protocol part of the device contract with Control (agent
//! contract §7): the `native` section of a network, the routes of §7.5, the
//! answers a device reads and the status it reports. Certificates, requests,
//! manifests and pages are only carried, never decoded: the kernel checks
//! their signatures.

use std::collections::BTreeSet;
use std::net::IpAddr;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::configuration::{object, parse_json};
use super::{Endpoint, Rejection, MAX_NETWORKS};

/// Capability of a kernel that has the native mesh protocol.
pub const NATIVE_PROTOCOL_FEATURE: &str = "mesh_native_protocol_v1";

/// Reply header of a configuration read announcing graph versions.
pub const NATIVE_GRAPH_HEADER: &str = "AnixOps-Mesh-Native-Graph";

/// Most peers in one reported status (contract §7.8).
pub const MAX_NATIVE_PEERS: usize = 1024;

/// Length of a graph head: the version and the manifest hash.
pub const NATIVE_HEAD_LEN: usize = 40;

const ID_HEX: usize = 32;
const HASH_HEX: usize = 64;
const MAX_CODE: usize = 64;
const MAX_DETAIL: usize = 256;

macro_rules! native_route {
    ($suffix:literal) => {
        concat!("/api/v5/mesh/device/native/{network}/", $suffix)
    };
}

/// `POST`, no request body: the values of the next enrolment or renewal.
pub const NATIVE_PARAMETERS: Endpoint = Endpoint {
    refused: &[404, 409],
    bodyless: true,
    ..Endpoint::new("POST", native_route!("parameters"), 200)
};

/// Submits the kernel's signed request, as the bytes it produced.
pub const NATIVE_CERTIFICATE_REQUEST: Endpoint = Endpoint {
    refused: &[400, 404, 409, 413],
    ..Endpoint::new("POST", native_route!("certificate"), 202)
};

/// The current certificate; 204 while it cannot be delivered yet.
pub const NATIVE_CERTIFICATE: Endpoint = Endpoint {
    refused: &[404, 409],
    pending: Some(204),
    ..Endpoint::new("GET", native_route!("certificate"), 200)
};

/// Withdraws this device's consent while the network is `preparing`.
pub const NATIVE_WITHDRAW: Endpoint = Endpoint {
    refused: &[404, 409],
    ..Endpoint::new("DELETE", native_route!("certificate"), 204)
};

pub const NATIVE_HEAD: Endpoint = Endpoint {
    refused: &[404],
    ..Endpoint::new("GET", native_route!("head"), 200)
};

pub const NATIVE_MANIFEST: Endpoint = Endpoint {
    refused: &[404],
    ..Endpoint::new("GET", native_route!("manifest"), 200)
};

/// A page by its hash; refused (404) means: read the head again.
pub const NATIVE_PAGE: Endpoint = Endpoint {
    refused: &[404],
    ..Endpoint::new("GET", native_route!("pages/{hash}"), 200)
};

fn lower_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The path of `endpoint`. A native route takes its network ID, and the page
/// route also the page hash; no other route takes either.
pub fn endpoint_path(
    endpoint: Endpoint,
    network_id: Option<&str>,
    hash: Option<&str>,
) -> Result<String, Rejection> {
    let mut path = endpoint.path.to_owned();
    for (name, value, len) in [("network_id", network_id, ID_HEX), ("hash", hash, HASH_HEX)] {
        let placeholder = if name == "hash" {
            "{hash}"
        } else {
            "{network}"
        };
        match value {
            None if path.contains(placeholder) => {
                return Err(Rejection::new(name, "is required"));
            }
            None => {}
            Some(value) if path.contains(placeholder) && lower_hex(value, len) => {
                path = path.replace(placeholder, value);
            }
            Some(_) => return Err(Rejection::new(name, "is not accepted")),
        }
    }
    Ok(path)
}

/// The `native` section of a network (contract §7.4): exactly these fields,
/// so that a reply can never carry the private keys the host adds itself.
pub(crate) fn check_section(
    value: &Value,
    role: Option<&str>,
    path: &str,
) -> Result<(), Rejection> {
    let at = |field: &str| format!("{path}.{field}");
    if value.get("state").and_then(Value::as_str) == Some("off") {
        object(value, path, &["state"], &[])?;
        return Ok(());
    }
    let fields = object(
        value,
        path,
        &["state", "network_id", "ca_key_hash", "listen_port"],
        &[],
    )?;
    if !matches!(fields["state"].as_str(), Some("preparing" | "active")) {
        return Err(Rejection::new(
            at("state"),
            "must be preparing, active or off",
        ));
    }
    for (key, len) in [("network_id", ID_HEX), ("ca_key_hash", HASH_HEX)] {
        if !fields[key].as_str().is_some_and(|v| lower_hex(v, len)) {
            return Err(Rejection::new(at(key), "must be lowercase hexadecimal"));
        }
    }
    let port = fields["listen_port"].as_u64();
    // An access member lets the system choose; any other has a fixed port.
    let valid = port.is_some_and(|port| match role {
        Some("access") => port == 0,
        Some(_) => (1..=u64::from(u16::MAX)).contains(&port),
        None => port <= u64::from(u16::MAX),
    });
    if !valid {
        return Err(Rejection::new(
            at("listen_port"),
            "is not a port of this role",
        ));
    }
    Ok(())
}

/// The answer of [`NATIVE_PARAMETERS`] for `network_id`, as the input of the
/// kernel's `mesh_native_request`: `{"network_id", "parameters"}`.
pub fn parse_native_parameters(network_id: &str, body: &[u8]) -> Result<Value, Rejection> {
    const FIELDS: &[&str] = &[
        "network_id",
        "ca_key_hash",
        "min_graph_version",
        "ref_time",
        "credential_id",
        "panel_nonce",
    ];
    let answer = parse_json(body)?;
    let top = object(&answer, "answer", &["data"], &[])?;
    let data = object(&top["data"], "data", FIELDS, &[])?;
    for (key, len) in [
        ("network_id", ID_HEX),
        ("ca_key_hash", HASH_HEX),
        ("credential_id", ID_HEX),
        ("panel_nonce", ID_HEX),
    ] {
        if !data[key].as_str().is_some_and(|v| lower_hex(v, len)) {
            return Err(Rejection::new(
                format!("data.{key}"),
                "must be lowercase hexadecimal",
            ));
        }
    }
    for key in ["min_graph_version", "ref_time"] {
        if data[key].as_u64().is_none() {
            return Err(Rejection::new(
                format!("data.{key}"),
                "must be an unsigned integer",
            ));
        }
    }
    if data["network_id"].as_str() != Some(network_id) {
        return Err(Rejection::new("data.network_id", "is another network"));
    }
    Ok(json!({ "network_id": network_id, "parameters": top["data"] }))
}

/// The answer of [`NATIVE_HEAD`]: `{"version", "manifest_hash"}`.
pub fn parse_native_head(body: &[u8]) -> Result<Value, Rejection> {
    let rule = "must be 40 bytes";
    if body.len() != NATIVE_HEAD_LEN {
        return Err(Rejection::new("head", rule));
    }
    let (version, hash) = body.split_at(8);
    let version = u64::from_le_bytes(
        version
            .try_into()
            .map_err(|_| Rejection::new("head", rule))?,
    );
    let hash: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(json!({ "version": version, "manifest_hash": hash }))
}

/// Which protocol bytes [`native_content`] carries.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NativeContent {
    Certificate,
    Manifest,
    Page,
}

/// Wraps one answer of Control as the input of the kernel command that takes
/// it: `{"network_id", "certificate" | "manifest" | "pages": [..]}` in
/// standard base64. The bytes are not decoded.
pub fn native_content(
    network_id: &str,
    kind: NativeContent,
    body: &[u8],
) -> Result<Value, Rejection> {
    if !lower_hex(network_id, ID_HEX) {
        return Err(Rejection::new("network_id", "is not a network ID"));
    }
    if body.is_empty() {
        return Err(Rejection::new("answer", "is empty"));
    }
    let bytes = STANDARD.encode(body);
    Ok(match kind {
        NativeContent::Certificate => {
            json!({ "network_id": network_id, "certificate": bytes })
        }
        NativeContent::Manifest => json!({ "network_id": network_id, "manifest": bytes }),
        NativeContent::Page => json!({ "network_id": network_id, "pages": [bytes] }),
    })
}

/// The value of [`NATIVE_GRAPH_HEADER`]: comma-separated
/// `<network_id>=<version>` pairs.
pub fn parse_graph_notice(value: &str) -> Result<Vec<(String, u64)>, Rejection> {
    let refused = || Rejection::new("graph_notice", "must be <network_id>=<version>");
    let mut seen = BTreeSet::new();
    let mut graphs = Vec::new();
    for pair in value.split(',') {
        let (id, version) = pair.trim().split_once('=').ok_or_else(refused)?;
        if !lower_hex(id, ID_HEX)
            || !version.bytes().all(|b| b.is_ascii_digit())
            || !seen.insert(id)
            || graphs.len() == MAX_NETWORKS
        {
            return Err(refused());
        }
        graphs.push((id.to_owned(), version.parse().map_err(|_| refused())?));
    }
    Ok(graphs)
}

/// The `native` status of a network (contract §7.8), in the kernel's form.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NativeStatus {
    pub state: NativeState,
    pub failure: Option<NativeFailure>,
    pub certificate: Option<NativeCertificate>,
    pub graph: Option<NativeGraph>,
    pub peers: Vec<NativePeer>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NativeState {
    Off,
    Preparing,
    Active,
    Failed,
    Left,
}

/// `code` is open: Control reads an unknown one as "other".
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NativeFailure {
    pub code: String,
    pub detail: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NativeCertificate {
    pub generation: u64,
    pub not_after: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NativeGraph {
    pub version: u64,
    pub valid_until: u64,
    pub expired: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NativePeer {
    pub address: IpAddr,
    pub session: bool,
    pub path: Option<NativePath>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NativePath {
    Udp,
    Tcp,
    Relay,
}

impl NativeStatus {
    pub(super) fn check(&self, path: &str) -> Result<(), Rejection> {
        if let Some(failure) = &self.failure {
            let plain = !failure.code.is_empty()
                && failure.code.len() <= MAX_CODE
                && failure
                    .code
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
            if !plain || failure.detail.len() > MAX_DETAIL {
                return Err(Rejection::new(
                    format!("{path}.failure"),
                    "must be a code and a short detail",
                ));
            }
        }
        if self.peers.len() > MAX_NATIVE_PEERS {
            return Err(Rejection::new(
                format!("{path}.peers"),
                "at most 1024 peers",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
