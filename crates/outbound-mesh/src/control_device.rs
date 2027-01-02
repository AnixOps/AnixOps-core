//! The mesh device HTTPS contract with Control, independent of transport and
//! credential storage. The caller owns TLS, polling, enrollment, and revocation.

use std::collections::BTreeMap;
use std::fmt;

use serde_json::{json, Map, Value};

use crate::region::directory::RegionSection;

mod configuration;
#[cfg(feature = "mesh-native")]
mod native;
mod report;

#[cfg(feature = "mesh-native")]
pub(crate) use native::check_section as check_native_section;
#[cfg(feature = "mesh-native")]
pub use native::{
    endpoint_path, native_content, parse_graph_notice, parse_native_head, parse_native_parameters,
    NativeCertificate, NativeContent, NativeFailure, NativeGraph, NativePath, NativePeer,
    NativeState, NativeStatus, MAX_NATIVE_PEERS, NATIVE_CERTIFICATE, NATIVE_CERTIFICATE_REQUEST,
    NATIVE_GRAPH_HEADER, NATIVE_HEAD, NATIVE_HEAD_LEN, NATIVE_MANIFEST, NATIVE_PAGE,
    NATIVE_PARAMETERS, NATIVE_PROTOCOL_FEATURE, NATIVE_WITHDRAW,
};

pub use report::{
    daemon_report_body, native_report_body, NativeDeviceReport, NativeDeviceReportFeature,
    NativeDeviceReportNetwork,
};

/// Capability for the top-level region measurement section.
pub const REGION_PROBE_FEATURE: &str = "mesh_region_probe";
/// Capability for a network's latest region change request.
pub const REGION_REQUEST_FEATURE: &str = "mesh_region_request_state";

pub use configuration::{
    config_file, device_token, enroll_token, kernel_body, kernel_config, parse_config,
    parse_directory, parse_enrolled, valid_static_key, Config, Enrolled, Network, ReplySections,
    Sections, MAX_NETWORKS, MAX_TOKEN, NETWORK_FIELDS, TAG_PREFIX,
};

/// Largest answer the device reads.
pub const MAX_ANSWER: usize = 1 << 20;

/// Most region latencies sent on enrolment (contract §4 item 2).
pub const MAX_LATENCIES: usize = 64;

/// The longest region-change reason, in characters.
pub const MAX_REGION_REASON: usize = crate::region::request::MAX_REASON_CHARS;

/// The method, path, and HTTP reply rules of a standalone device operation.
#[derive(Clone, Copy)]
pub struct Endpoint {
    pub method: &'static str,
    pub path: &'static str,
    success: u16,
    refused: &'static [u16],
    conflict_refuses_credential: bool,
    #[cfg(feature = "mesh-native")]
    pending: Option<u16>,
    #[cfg(feature = "mesh-native")]
    bodyless: bool,
}

/// Interpret a reply for its specific operation before reading its body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reply {
    Success,
    CredentialRefused,
    Refused,
    /// What was asked for is not ready yet; ask again later.
    #[cfg(feature = "mesh-native")]
    Pending,
    Unexpected,
}

impl Endpoint {
    const fn new(method: &'static str, path: &'static str, success: u16) -> Self {
        Self {
            method,
            path,
            success,
            refused: &[],
            conflict_refuses_credential: false,
            #[cfg(feature = "mesh-native")]
            pending: None,
            #[cfg(feature = "mesh-native")]
            bodyless: false,
        }
    }

    /// Whether the request carries a body.
    #[cfg(feature = "mesh-native")]
    pub fn sends_body(self) -> bool {
        self.method == "POST" && !self.bodyless
    }

    pub fn reply(self, status: u16) -> Reply {
        match status {
            status if status == self.success => Reply::Success,
            401 => Reply::CredentialRefused,
            #[cfg(feature = "mesh-native")]
            status if self.pending == Some(status) => Reply::Pending,
            409 if self.conflict_refuses_credential => Reply::CredentialRefused,
            status if self.refused.contains(&status) => Reply::Refused,
            _ => Reply::Unexpected,
        }
    }
}

pub const ENROLL: Endpoint = Endpoint {
    conflict_refuses_credential: true,
    ..Endpoint::new("POST", "/api/v5/mesh/device/enroll", 201)
};

pub const DIRECTORY: Endpoint = Endpoint {
    conflict_refuses_credential: true,
    ..Endpoint::new("GET", "/api/v5/mesh/device/directory", 200)
};

pub const CONFIG: Endpoint = Endpoint::new("GET", "/api/v5/mesh/device/config", 200);

pub const REPORT: Endpoint = Endpoint::new("POST", "/api/v5/mesh/device/report", 204);

/// Request a replacement for the device's own conflicted managed access IPv4 address.
pub const ADDRESS_REASSIGNMENT: Endpoint =
    Endpoint::new("POST", "/api/v5/mesh/device/address-reassignment", 204);

pub const SUBNET_REQUEST: Endpoint = Endpoint {
    refused: &[400, 409],
    ..Endpoint::new("POST", "/api/v5/mesh/device/subnet-request", 202)
};

const REGION_CHANGE_PATH: &str = "/api/v5/mesh/device/region-change";

pub const REGION_CHANGE: Endpoint = Endpoint {
    refused: &[400, 404, 409, 413],
    ..Endpoint::new("POST", REGION_CHANGE_PATH, 201)
};

pub const REGION_WITHDRAW: Endpoint = Endpoint {
    refused: &[404, 409],
    ..Endpoint::new("DELETE", REGION_CHANGE_PATH, 204)
};

/// Why an answer or an argument was refused: the field and the rule, never
/// the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    pub field: String,
    pub rule: &'static str,
}

impl Rejection {
    pub fn new(field: impl Into<String>, rule: &'static str) -> Self {
        Self {
            field: field.into(),
            rule,
        }
    }
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.rule)
    }
}

impl std::error::Error for Rejection {}

/// The kernel's check of a `region` object, plus the device's own rule: a
/// device never runs a probe responder (D.9.3 gives it to border nodes
/// only), so a `responder` refuses the whole object.
pub fn device_region_section(
    value: &Value,
    tags: &[&str],
) -> Result<Option<RegionSection>, Rejection> {
    let section = RegionSection::from_value(value, tags)
        .map_err(|invalid| Rejection::new(invalid.field, invalid.rule))?;
    if section.as_ref().is_some_and(|s| s.responder.is_some()) {
        return Err(Rejection::new(
            "region.responder",
            "not accepted on a device",
        ));
    }
    Ok(section)
}

/// A region code: 2-16 lowercase letters, digits or '-', starting with a
/// letter and not ending with '-' (the same rule as the kernel tag).
pub fn valid_region_code(code: &str) -> bool {
    let bytes = code.as_bytes();
    (2..=16).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[bytes.len() - 1] != b'-'
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// The enrolment request body. `static_key` is left out: the device has
/// its network keys only once it has the configuration, and the first
/// report gives them. The body contains credentials and is sent only to
/// the configured HTTPS origin.
pub fn enroll_request(
    token: &str,
    device_key: &str,
    latencies: &BTreeMap<String, f64>,
    features: &[&str],
) -> Result<Value, Rejection> {
    if latencies.len() > MAX_LATENCIES {
        return Err(Rejection::new("latency", "at most 64 regions"));
    }
    Ok(json!({
        "token": token,
        "device_key": device_key,
        "latencies": latencies,
        "features": features,
    }))
}

/// The `POST /api/v5/mesh/device/region-change` body for `region-request`:
/// `Some` to ask for `region` (with an optional `reason`), `None` to
/// withdraw. The arguments are checked as usage errors.
pub fn region_request(
    region: Option<&str>,
    reason: Option<&str>,
    withdraw: bool,
) -> Result<Option<Value>, Rejection> {
    if withdraw {
        if region.is_some() || reason.is_some() {
            return Err(Rejection::new(
                "withdraw",
                "cannot be combined with region or reason",
            ));
        }
        return Ok(None);
    }
    let Some(region) = region else {
        return Err(Rejection::new("region", "or withdraw is required"));
    };
    if !valid_region_code(region) {
        return Err(Rejection::new("region", "must be a region code"));
    }
    let mut body = Map::new();
    body.insert("region".to_owned(), json!(region));
    if let Some(reason) = reason {
        if reason.chars().count() > MAX_REGION_REASON {
            return Err(Rejection::new("reason", "at most 500 characters"));
        }
        body.insert("reason".to_owned(), json!(reason));
    }
    Ok(Some(Value::Object(body)))
}

/// The error code in a refusal body (`{"error":{"code"}}` or `{"code"}`),
/// only when it is a plain code.
pub fn refusal_code(body: &[u8]) -> Option<String> {
    if body.len() > MAX_ANSWER {
        return None;
    }
    let value: Value = serde_json::from_slice(body).ok()?;
    let code = value
        .get("error")
        .and_then(|error| error.get("code"))
        .or_else(|| value.get("code"))?
        .as_str()?;
    let plain = !code.is_empty()
        && code.len() <= 64
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    plain.then(|| code.to_owned())
}

/// The request id of a created region change: a string or a number at `id`
/// or `data.id`; anything else gives none.
pub fn request_id(body: &[u8]) -> Option<Value> {
    if body.len() > MAX_ANSWER {
        return None;
    }
    let value: Value = serde_json::from_slice(body).ok()?;
    let id = value
        .get("id")
        .or_else(|| value.get("data").and_then(|data| data.get("id")))?;
    (id.is_string() || id.is_number()).then(|| id.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_routes_use_operation_specific_success_statuses() {
        let cases = [
            (ENROLL, "POST", "/api/v5/mesh/device/enroll", 201),
            (DIRECTORY, "GET", "/api/v5/mesh/device/directory", 200),
            (CONFIG, "GET", "/api/v5/mesh/device/config", 200),
            (REPORT, "POST", "/api/v5/mesh/device/report", 204),
            (
                ADDRESS_REASSIGNMENT,
                "POST",
                "/api/v5/mesh/device/address-reassignment",
                204,
            ),
            (
                SUBNET_REQUEST,
                "POST",
                "/api/v5/mesh/device/subnet-request",
                202,
            ),
            (
                REGION_CHANGE,
                "POST",
                "/api/v5/mesh/device/region-change",
                201,
            ),
            (
                REGION_WITHDRAW,
                "DELETE",
                "/api/v5/mesh/device/region-change",
                204,
            ),
        ];
        for (endpoint, method, path, expected) in cases {
            assert_eq!((endpoint.method, endpoint.path), (method, path));
            for status in [200, 201, 202, 204] {
                let reply = if status == expected {
                    Reply::Success
                } else {
                    Reply::Unexpected
                };
                assert_eq!(endpoint.reply(status), reply, "{method} {path} {status}");
            }
            assert_eq!(endpoint.reply(401), Reply::CredentialRefused);
        }
    }

    #[test]
    fn enrollment_conflict_is_distinct_from_region_refusal_and_poll_failure() {
        assert_eq!(ENROLL.reply(409), Reply::CredentialRefused);
        assert_eq!(DIRECTORY.reply(409), Reply::CredentialRefused);
        assert_eq!(CONFIG.reply(409), Reply::Unexpected);
        assert_eq!(CONFIG.reply(503), Reply::Unexpected);
        assert_eq!(REPORT.reply(429), Reply::Unexpected);
        assert_eq!(ADDRESS_REASSIGNMENT.reply(409), Reply::Unexpected);
        assert_eq!(ADDRESS_REASSIGNMENT.reply(429), Reply::Unexpected);
        for status in [400, 404, 409, 413] {
            assert_eq!(REGION_CHANGE.reply(status), Reply::Refused);
        }
        for status in [404, 409] {
            assert_eq!(REGION_WITHDRAW.reply(status), Reply::Refused);
        }
        for status in [400, 413] {
            assert_eq!(REGION_WITHDRAW.reply(status), Reply::Unexpected);
        }
    }

    #[test]
    fn reply_readers_ignore_oversized_json() {
        let mut body = br#"{"data":{"id":7},"error":{"code":"mesh_conflict"}}"#.to_vec();
        body.resize(MAX_ANSWER + 1, b' ');
        assert_eq!(request_id(&body), None);
        assert_eq!(refusal_code(&body), None);
    }
}
