//! How the management API of a node reaches the native plane of its managed
//! networks (feature `mesh-native`; agent contract §7.4 and §7.7): the
//! `native` section of a network, the three delivery operations and the
//! status. The bodies are parsed here, so that the kernel only routes them.

use std::collections::BTreeMap;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::control_device::{self, NativeStatus, Rejection};
use crate::status::BoxFuture;

/// Most pages in one delivery (§7.7).
pub const MAX_PAGES: usize = 64;

/// What of a section with a network goes on: its identity and port.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct NativeNetwork {
    pub network_id: [u8; 16],
    pub ca_key_hash: [u8; 32],
    /// UDP and TCP; 0 lets the system choose.
    pub listen_port: u16,
}

/// The `native` section of one network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeSection {
    Off,
    Preparing(NativeNetwork),
    Active(NativeNetwork),
}

/// The control plane's values for one enrollment or renewal request.
#[derive(Clone, Copy, Debug)]
pub struct NativeParameters {
    pub network_id: [u8; 16],
    pub ca_key_hash: [u8; 32],
    pub min_graph_version: u64,
    pub ref_time: u64,
    /// All zero in a renewal.
    pub credential_id: [u8; 16],
    pub panel_nonce: [u8; 16],
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
pub struct NativeDelivery {
    pub generation: u64,
    /// The certificate is the one the node uses now.
    pub in_use: bool,
}

#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct NativeAdopted {
    pub version: u64,
    pub manifest_hash: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct NativeGraphState {
    pub adopted: NativeAdopted,
    /// The version of a manifest whose pages are still missing.
    pub pending: Option<u64>,
    /// The hashes of those pages.
    pub wanted: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NativeError {
    UnknownNetwork,
    /// The request is refused.
    Invalid(String),
    /// The node failed to carry it out.
    Failed(String),
}

/// The native plane as the management API drives it.
pub trait NativeControl: Send + Sync {
    /// The sections of the configuration applied next, by network tag.
    fn set_sections(&self, sections: BTreeMap<String, NativeSection>);

    /// The signed enrollment or renewal request.
    fn request(&self, parameters: NativeParameters) -> BoxFuture<'_, Result<Vec<u8>, NativeError>>;

    fn certificate(
        &self,
        network_id: [u8; 16],
        certificate: Vec<u8>,
    ) -> BoxFuture<'_, Result<NativeDelivery, NativeError>>;

    /// Takes a manifest or pages, or neither, and answers what is missing.
    fn graph(
        &self,
        network_id: [u8; 16],
        manifest: Option<Vec<u8>>,
        pages: Vec<Vec<u8>>,
    ) -> BoxFuture<'_, Result<NativeGraphState, NativeError>>;

    /// The status of every network with a native section, by tag.
    fn status(&self) -> BoxFuture<'_, BTreeMap<String, NativeStatus>>;
}

fn hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let bytes = text.as_bytes();
    if bytes.len() != 2 * N
        || !bytes
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return None;
    }
    let mut out = [0; N];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(2 * index..2 * index + 2)?, 16).ok()?;
    }
    Some(out)
}

fn refuse(field: &str, rule: &'static str) -> Rejection {
    Rejection::new(field, rule)
}

/// The `native` section `value` of a network whose node has `role`.
pub fn parse_section(value: &Value, role: Option<&str>) -> Result<NativeSection, Rejection> {
    control_device::check_native_section(value, role, "native")?;
    if value["state"].as_str() == Some("off") {
        return Ok(NativeSection::Off);
    }
    let text = |key: &str| value[key].as_str().unwrap_or_default();
    let network = NativeNetwork {
        network_id: hex(text("network_id")).ok_or_else(|| refuse("native.network_id", "is bad"))?,
        ca_key_hash: hex(text("ca_key_hash"))
            .ok_or_else(|| refuse("native.ca_key_hash", "is bad"))?,
        listen_port: value["listen_port"]
            .as_u64()
            .and_then(|port| u16::try_from(port).ok())
            .ok_or_else(|| refuse("native.listen_port", "is bad"))?,
    };
    Ok(if text("state") == "active" {
        NativeSection::Active(network)
    } else {
        NativeSection::Preparing(network)
    })
}

fn body<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, NativeError> {
    // The error is not repeated: it may quote the input.
    serde_json::from_slice(bytes)
        .map_err(|_| NativeError::Invalid("invalid request body".to_owned()))
}

fn id<const N: usize>(text: &str, field: &str) -> Result<[u8; N], NativeError> {
    hex(text).ok_or_else(|| NativeError::Invalid(format!("{field}: must be lowercase hexadecimal")))
}

fn base64(text: &str, field: &str) -> Result<Vec<u8>, NativeError> {
    STANDARD
        .decode(text)
        .ok()
        .filter(|bytes| !bytes.is_empty())
        .ok_or_else(|| NativeError::Invalid(format!("{field}: must be standard base64")))
}

/// A network ID as the query of a graph read names it.
pub fn parse_network_id(text: &str) -> Result<[u8; 16], NativeError> {
    id(text, "network_id")
}

/// `{network_id, parameters}`, the parameters as Control answered them.
pub fn parse_request(bytes: &[u8]) -> Result<NativeParameters, NativeError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        network_id: String,
        parameters: Parameters,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Parameters {
        network_id: String,
        ca_key_hash: String,
        min_graph_version: u64,
        ref_time: u64,
        credential_id: String,
        panel_nonce: String,
    }
    let request: Request = body(bytes)?;
    let parameters = request.parameters;
    if parameters.network_id != request.network_id {
        return Err(NativeError::Invalid(
            "parameters.network_id: is another network".to_owned(),
        ));
    }
    Ok(NativeParameters {
        network_id: id(&parameters.network_id, "network_id")?,
        ca_key_hash: id(&parameters.ca_key_hash, "parameters.ca_key_hash")?,
        min_graph_version: parameters.min_graph_version,
        ref_time: parameters.ref_time,
        credential_id: id(&parameters.credential_id, "parameters.credential_id")?,
        panel_nonce: id(&parameters.panel_nonce, "parameters.panel_nonce")?,
    })
}

/// `{network_id, certificate}`.
pub fn parse_certificate(bytes: &[u8]) -> Result<([u8; 16], Vec<u8>), NativeError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Delivery {
        network_id: String,
        certificate: String,
    }
    let delivery: Delivery = body(bytes)?;
    Ok((
        id(&delivery.network_id, "network_id")?,
        base64(&delivery.certificate, "certificate")?,
    ))
}

/// A network ID, a manifest if one is delivered, and pages.
pub type GraphDelivery = ([u8; 16], Option<Vec<u8>>, Vec<Vec<u8>>);

/// `{network_id, manifest}` or `{network_id, pages}`.
pub fn parse_graph(bytes: &[u8]) -> Result<GraphDelivery, NativeError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Delivery {
        network_id: String,
        manifest: Option<String>,
        pages: Option<Vec<String>>,
    }
    let delivery: Delivery = body(bytes)?;
    let network = id(&delivery.network_id, "network_id")?;
    match (delivery.manifest, delivery.pages) {
        (Some(manifest), None) => Ok((network, Some(base64(&manifest, "manifest")?), Vec::new())),
        (None, Some(pages)) if pages.len() <= MAX_PAGES => {
            let pages = pages
                .iter()
                .map(|page| base64(page, "pages"))
                .collect::<Result<_, _>>()?;
            Ok((network, None, pages))
        }
        _ => Err(NativeError::Invalid(
            "one of manifest and at most 64 pages".to_owned(),
        )),
    }
}

/// The answer of a request.
pub fn request_answer(request: &[u8]) -> Value {
    json!({ "request": STANDARD.encode(request) })
}
