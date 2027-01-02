//! The native mesh protocol on the management API (feature `mesh-native`;
//! agent contract §7): the `native` section of `PUT /v1/mesh`, the
//! `/v1/mesh/native/` endpoints and the `native` member of the status.

use std::collections::BTreeMap;

use outbound_mesh::native_control::{self, NativeControl, NativeError, NativeSection};
use outbound_mesh::status::ManagedStatus;
use serde_json::{json, Map, Value};

use super::Mesh;
use crate::{Node, NodeError};

/// One endpoint under `/v1/mesh/native/`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NativeRoute {
    Request,
    Certificate,
    Graph,
    DeliverGraph,
}

impl NativeRoute {
    pub(crate) fn parse(method: &str, segments: &[&str]) -> Option<Self> {
        Some(match (method, segments) {
            ("POST", ["v1", "mesh", "native", "request"]) => Self::Request,
            ("PUT", ["v1", "mesh", "native", "certificate"]) => Self::Certificate,
            ("GET", ["v1", "mesh", "native", "graph"]) => Self::Graph,
            ("PUT", ["v1", "mesh", "native", "graph"]) => Self::DeliverGraph,
            _ => return None,
        })
    }
}

/// Takes the `native` member off one network item of a `PUT` and checks it.
/// Only a managed network has one.
pub(super) fn take_section(
    item: &mut Map<String, Value>,
    index: usize,
) -> Result<Option<NativeSection>, String> {
    let Some(value) = item.remove("native") else {
        return Ok(None);
    };
    let field = |object: &str, key: &str| {
        item.get(object)
            .and_then(|object| object.get(key))
            .and_then(Value::as_str)
    };
    if field("network", "kind").is_some_and(|kind| kind != "managed") {
        return Err(format!(
            "networks[{index}].native: only a managed network has it"
        ));
    }
    native_control::parse_section(&value, field("node", "role"))
        .map(Some)
        .map_err(|error| format!("networks[{index}].{error}"))
}

fn refusal(error: NativeError) -> NodeError {
    match error {
        NativeError::UnknownNetwork => NodeError::NotFound,
        NativeError::Invalid(message) => NodeError::Mesh(message),
        NativeError::Failed(message) => NodeError::MeshFailed(message),
    }
}

fn answer<T: serde::Serialize>(value: &T) -> Result<Value, NodeError> {
    serde_json::to_value(value).map_err(|error| NodeError::MeshFailed(error.to_string()))
}

impl Mesh {
    /// A section is refused by a mesh without a native plane. Having one is
    /// not listing `mesh_native_protocol_v1`: the control plane sends sections
    /// only to a kernel that lists it, tests send them to any that has one.
    pub(super) fn check_native(
        &self,
        sections: &BTreeMap<String, NativeSection>,
    ) -> Result<(), NodeError> {
        if sections.is_empty() || self.control.native().is_some() {
            Ok(())
        } else {
            Err(NodeError::Mesh(
                "native: this node does not run the native protocol".to_owned(),
            ))
        }
    }

    async fn native_call(
        &self,
        native: &dyn NativeControl,
        route: NativeRoute,
        query: &str,
        body: &[u8],
    ) -> Result<Value, NodeError> {
        // Not while the networks are being replaced.
        let _one_at_a_time = self.apply.lock().await;
        match route {
            NativeRoute::Request => {
                let parameters = native_control::parse_request(body).map_err(refusal)?;
                let request = native.request(parameters).await.map_err(refusal)?;
                Ok(native_control::request_answer(&request))
            }
            NativeRoute::Certificate => {
                let (network, bytes) = native_control::parse_certificate(body).map_err(refusal)?;
                let delivery = native.certificate(network, bytes).await.map_err(refusal)?;
                answer(&delivery)
            }
            NativeRoute::Graph => {
                let network = query
                    .split('&')
                    .find_map(|pair| pair.strip_prefix("network_id="))
                    .unwrap_or_default();
                let network = native_control::parse_network_id(network).map_err(refusal)?;
                let state = native.graph(network, None, Vec::new()).await;
                answer(&state.map_err(refusal)?)
            }
            NativeRoute::DeliverGraph => {
                let (network, manifest, pages) =
                    native_control::parse_graph(body).map_err(refusal)?;
                let state = native.graph(network, manifest, pages).await;
                answer(&state.map_err(refusal)?)
            }
        }
    }
}

impl Node {
    pub(crate) async fn mesh_native(
        &self,
        route: NativeRoute,
        query: &str,
        body: &[u8],
    ) -> Result<Value, NodeError> {
        let mesh = self.mesh.as_ref().ok_or(NodeError::MeshUnavailable)?;
        let native = mesh.control.native().ok_or(NodeError::MeshUnavailable)?;
        mesh.native_call(native, route, query, body).await
    }

    /// `status` as the API answers it: each network with a native section has
    /// its `native` member.
    pub(crate) async fn mesh_view(&self, status: &ManagedStatus) -> Value {
        let mut view = json!(status);
        let Some(native) = self.mesh.as_ref().and_then(|mesh| mesh.control.native()) else {
            return view;
        };
        let mut networks = native.status().await;
        let items = view.get_mut("networks").and_then(Value::as_array_mut);
        for item in items.into_iter().flatten() {
            let tag = item.get("tag").and_then(Value::as_str);
            let Some(state) = tag.and_then(|tag| networks.remove(tag)) else {
                continue;
            };
            if let Some(item) = item.as_object_mut() {
                item.insert("native".to_owned(), json!(state));
            }
        }
        view
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(kind: &str, native: Value) -> Vec<u8> {
        let network = json!({
            "tag": "mesh-cn",
            "config_version": 1,
            "network": {"name": "cn", "secret": "0123456789abcdef", "kind": kind},
            "node": {"address": "10.150.0.5/16", "role": "full"},
            "peers": [{ "server": "peer.example", "port": 40000 }],
            "native": native,
        });
        json!({ "networks": [network] }).to_string().into_bytes()
    }

    #[test]
    fn a_native_section_is_checked_and_only_for_managed_networks() {
        let active = json!({
            "state": "active",
            "network_id": "01".repeat(16),
            "ca_key_hash": "02".repeat(32),
            "listen_port": 11020,
        });
        let request = super::super::parse(&body("managed", active.clone())).unwrap();
        let NativeSection::Active(network) = request.native["mesh-cn"] else {
            panic!("not active");
        };
        assert_eq!((network.network_id, network.listen_port), ([1; 16], 11020));
        assert!(super::super::parse(&body("legacy", active.clone())).is_err());
        let mut unknown = active;
        unknown["static_private_key"] = json!("");
        assert!(super::super::parse(&body("managed", unknown)).is_err());
    }
}
