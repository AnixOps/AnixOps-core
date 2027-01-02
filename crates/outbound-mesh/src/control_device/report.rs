//! The device report envelope shared by the daemon and native callers.
//! Embedded callers provide selected evidence from their current managed
//! inventory, independent of either runtime's status wire format.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

#[cfg(feature = "mesh-native")]
use super::NativeStatus;
use super::{valid_region_code, valid_static_key, Rejection, MAX_NETWORKS, TAG_PREFIX};
use crate::config::valid_instance_id;
use crate::IpNet;

/// Embedded capabilities that can be reported by a native device. The
/// caller advertises only capabilities confirmed on the receiving runtime.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum NativeDeviceReportFeature {
    Mesh,
    MeshAddressAllocations,
    MeshNativeKeys,
    #[cfg(feature = "mesh-native")]
    #[serde(rename = "mesh_native_protocol_v1")]
    MeshNativeProtocolV1,
    MeshRegionInfo,
}

/// Evidence from an applied managed network of this device. The public key
/// can be available before admission, when `running` is still false.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeDeviceReportNetwork {
    pub id: String,
    pub running: bool,
    /// The effective local virtual interface address with its prefix. Omit
    /// it if the receiving runtime's applied address is unavailable.
    pub address: Option<String>,
    pub static_key: Option<String>,
    /// The kernel's native protocol status, when the network has a `native`
    /// section. Needs the `mesh_native_protocol_v1` feature.
    #[cfg(feature = "mesh-native")]
    #[serde(default)]
    pub native: Option<NativeStatus>,
}

/// The native status input. Extract it from the current runtime and its
/// accepted managed generation, without forwarding a raw snapshot.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeDeviceReport {
    pub instance_id: Option<String>,
    pub features: Vec<NativeDeviceReportFeature>,
    pub networks: Vec<NativeDeviceReportNetwork>,
}

/// Builds a bounded Control report with only native status and public keys.
/// Authentication of the request and proof that the input describes the
/// current accepted generation are the caller's responsibility.
pub fn native_report_body(report: &NativeDeviceReport) -> Result<Value, Rejection> {
    if report
        .instance_id
        .as_deref()
        .is_some_and(|id| !valid_instance_id(id))
    {
        return Err(Rejection::new("instance_id", "must be an instance ID"));
    }
    let features: BTreeSet<_> = report.features.iter().collect();
    if features.len() != report.features.len() {
        return Err(Rejection::new("features", "must not repeat a capability"));
    }
    if report.networks.len() > MAX_NETWORKS {
        return Err(Rejection::new("networks", "at most 64 networks"));
    }
    let mut ids = BTreeSet::new();
    let mut networks = Vec::with_capacity(report.networks.len());
    for (index, network) in report.networks.iter().enumerate() {
        let at = format!("networks[{index}]");
        if !valid_region_code(&network.id) || !ids.insert(&network.id) {
            return Err(Rejection::new(
                format!("{at}.id"),
                "must be a unique region code",
            ));
        }
        let mut entry = Map::new();
        entry.insert("id".to_owned(), json!(network.id));
        entry.insert("running".to_owned(), json!(network.running));
        if let Some(address) = &network.address {
            let canonical = IpNet::parse(address).is_some_and(|net| {
                format!("{}/{}", net.address(), net.prefix()) == address.as_str()
            });
            if !canonical {
                return Err(Rejection::new(
                    format!("{at}.address"),
                    "must be a canonical interface address with a prefix",
                ));
            }
            entry.insert("address".to_owned(), json!(address));
        }
        if let Some(key) = &network.static_key {
            if !valid_static_key(key) {
                return Err(Rejection::new(
                    format!("{at}.static_key"),
                    "must be a static public key",
                ));
            }
            entry.insert("static_key".to_owned(), json!(key));
        }
        #[cfg(feature = "mesh-native")]
        if let Some(native) = &network.native {
            if !report
                .features
                .contains(&NativeDeviceReportFeature::MeshNativeProtocolV1)
            {
                return Err(Rejection::new(
                    format!("{at}.native"),
                    "requires mesh_native_protocol_v1",
                ));
            }
            native.check(&format!("{at}.native"))?;
            entry.insert("native".to_owned(), json!(native));
        }
        networks.push(Value::Object(entry));
    }
    Ok(Value::Object(envelope(
        report.instance_id.as_deref(),
        networks,
        &report.features,
    )))
}

/// Adapts the daemon's own `GET /v1/mesh` status to the original standalone
/// device report. This trusted source already supplies reportable network
/// and probe fields, which are kept as-is for daemon compatibility.
pub fn daemon_report_body(status: &Value, features: &[&str], takeover: Option<&Value>) -> Value {
    let mut keys = BTreeMap::new();
    if let Some(list) = status.get("static_keys").and_then(Value::as_array) {
        for item in list {
            if let (Some(network), Some(key)) = (
                item.get("network").and_then(Value::as_str),
                item.get("static_key").and_then(Value::as_str),
            ) {
                if valid_static_key(key) {
                    keys.insert(network, key);
                }
            }
        }
    }
    let mut networks = Vec::new();
    if let Some(list) = status.get("networks").and_then(Value::as_array) {
        for item in list {
            let Value::Object(fields) = item else {
                continue;
            };
            let Some(tag) = fields.get("tag").and_then(Value::as_str) else {
                continue;
            };
            let Some(id) = tag
                .strip_prefix(TAG_PREFIX)
                .filter(|id| valid_region_code(id))
            else {
                continue;
            };
            let mut out = fields.clone();
            out.remove("tag");
            out.insert("id".to_owned(), json!(id));
            if let Some(key) = keys.get(tag) {
                out.insert("static_key".to_owned(), json!(key));
            }
            networks.push(Value::Object(out));
        }
    }
    let instance_id = status.get("instance_id").and_then(Value::as_str);
    let mut body = envelope(
        instance_id.filter(|id| valid_instance_id(id)),
        networks,
        features,
    );
    if let Some(probe) = status.get("region_probe").filter(|probe| !probe.is_null()) {
        body.insert("region_probe".to_owned(), probe.clone());
    }
    if let Some(takeover) = takeover {
        body.insert("takeover".to_owned(), takeover.clone());
    }
    Value::Object(body)
}

fn envelope<T: Serialize>(
    instance_id: Option<&str>,
    networks: Vec<Value>,
    features: &[T],
) -> Map<String, Value> {
    let mut body = Map::new();
    if let Some(id) = instance_id {
        body.insert("instance_id".to_owned(), json!(id));
    }
    body.insert("networks".to_owned(), Value::Array(networks));
    body.insert("features".to_owned(), json!(features));
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA=";

    #[test]
    fn native_report_submits_the_public_key_before_admission() {
        let report: NativeDeviceReport = serde_json::from_value(json!({
            "instance_id": "apple-1",
            "features": ["mesh", "mesh_native_keys"],
            "networks": [
                {"id": "eu", "running": false, "address": "10.30.0.5/24", "static_key": KEY},
                {"id": "cn", "running": true, "address": "fd00::a/64"}
            ]
        }))
        .unwrap();
        assert_eq!(
            native_report_body(&report).unwrap(),
            json!({
                "instance_id": "apple-1",
                "features": ["mesh", "mesh_native_keys"],
                "networks": [
                    {"id": "eu", "running": false, "address": "10.30.0.5/24", "static_key": KEY},
                    {"id": "cn", "running": true, "address": "fd00::a/64"}
                ]
            })
        );
        let empty = NativeDeviceReport {
            instance_id: None,
            features: vec![],
            networks: vec![],
        };
        assert_eq!(
            native_report_body(&empty).unwrap(),
            json!({"features": [], "networks": []})
        );
    }

    #[test]
    fn native_report_cannot_forward_raw_status_or_secrets() {
        for input in [
            json!({"networks": [], "features": [], "device_token": "fixture-token"}),
            json!({"networks": [{"id": "eu", "running": true, "private_key": KEY}], "features": []}),
            json!({"networks": [{"id": "eu", "running": true, "peers": []}], "features": []}),
            json!({"networks": [], "features": ["unreviewed_feature"]}),
        ] {
            assert!(serde_json::from_value::<NativeDeviceReport>(input).is_err());
        }
        let mut report = NativeDeviceReport {
            instance_id: None,
            features: vec![],
            networks: vec![NativeDeviceReportNetwork {
                id: "eu".to_owned(),
                running: false,
                address: None,
                static_key: Some("fixture-token".to_owned()),
                #[cfg(feature = "mesh-native")]
                native: None,
            }],
        };
        let error = native_report_body(&report).unwrap_err();
        assert_eq!(error.field, "networks[0].static_key");
        assert!(!error.to_string().contains("fixture-token"));
        report.networks[0].static_key = None;
        report.networks[0].address = Some("10.30.0.5".to_owned());
        assert_eq!(
            native_report_body(&report).unwrap_err().field,
            "networks[0].address"
        );
        report.networks[0].address = None;
        report.networks.push(report.networks[0].clone());
        assert_eq!(
            native_report_body(&report).unwrap_err().field,
            "networks[1].id"
        );
    }

    #[test]
    fn daemon_projection_preserves_its_existing_status_extensions() {
        let report = daemon_report_body(
            &json!({
                "instance_id": "-bad",
                "networks": [
                    {"tag": "mesh-eu", "id": "old", "peers": [{"latency_ms": 12}], "extra": 1},
                    {"tag": "manual", "running": true}
                ],
                "static_keys": [{"network": "mesh-eu", "static_key": KEY}],
                "region_probe": {"regions": []}
            }),
            &["mesh", "daemon-feature"],
            Some(&json!({"found": true})),
        );
        assert_eq!(
            report,
            json!({
                "networks": [{"id": "eu", "peers": [{"latency_ms": 12}], "extra": 1, "static_key": KEY}],
                "features": ["mesh", "daemon-feature"],
                "region_probe": {"regions": []},
                "takeover": {"found": true}
            })
        );
    }
}
