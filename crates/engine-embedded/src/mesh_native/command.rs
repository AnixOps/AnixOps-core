//! The `mesh_native_*` control requests of one network. Their bodies are those
//! of the node's management API (agent contract §7.4 and §7.7) with `cmd`.

use outbound_mesh::native_control::{
    parse_certificate, parse_graph, parse_network_id, parse_request, request_answer, NativeError,
};
use serde_json::{json, Value};

use super::{exchange, NativeMeshNetwork};

fn invalid() -> NativeError {
    NativeError::Invalid("invalid request body".to_owned())
}

/// The request without its `cmd`.
fn body(request: &[u8]) -> Result<Vec<u8>, NativeError> {
    let mut value: Value = serde_json::from_slice(request).map_err(|_| invalid())?;
    value.as_object_mut().ok_or_else(invalid)?.remove("cmd");
    serde_json::to_vec(&value).map_err(|_| invalid())
}

fn refusal(error: NativeError) -> Value {
    let (code, detail) = match error {
        NativeError::UnknownNetwork => ("not_found", "unknown network".to_owned()),
        NativeError::Invalid(detail) => ("invalid_argument", detail),
        NativeError::Failed(detail) => ("internal", detail),
    };
    json!({"ok": false, "error": {"code": code, "detail": detail}})
}

/// `value` with `"ok": true`.
fn accepted(value: impl serde::Serialize) -> Result<Value, NativeError> {
    let mut value = serde_json::to_value(value)
        .map_err(|_| NativeError::Failed("the answer cannot be encoded".to_owned()))?;
    if let Some(object) = value.as_object_mut() {
        object.insert("ok".to_owned(), Value::Bool(true));
    }
    Ok(value)
}

impl NativeMeshNetwork {
    /// Answers the control request `name`; `None` if it is not a native one.
    /// `mesh_native_graph_wanted` takes `{network_id}`.
    pub async fn command(&mut self, name: &str, request: &[u8]) -> Option<Value> {
        let answer = match name {
            "mesh_native_request" => self.request_command(request).await,
            "mesh_native_certificate" => self.certificate_command(request).await,
            "mesh_native_graph_wanted" => self.wanted_command(request).await,
            "mesh_native_graph_apply" => self.graph_command(request).await,
            _ => return None,
        };
        Some(answer.unwrap_or_else(refusal))
    }

    fn own(&self, network_id: [u8; 16]) -> Result<(), NativeError> {
        if network_id == self.config.network_id {
            Ok(())
        } else {
            Err(NativeError::UnknownNetwork)
        }
    }

    async fn request_command(&mut self, request: &[u8]) -> Result<Value, NativeError> {
        let parameters = parse_request(&body(request)?)?;
        self.own(parameters.network_id)?;
        let signed =
            exchange::request(&self.target(), parameters, &self.config.instance_id).await?;
        accepted(request_answer(&signed))
    }

    async fn certificate_command(&mut self, request: &[u8]) -> Result<Value, NativeError> {
        let (network_id, certificate) = parse_certificate(&body(request)?)?;
        self.own(network_id)?;
        accepted(exchange::certificate(&self.target(), certificate).await?)
    }

    async fn wanted_command(&mut self, request: &[u8]) -> Result<Value, NativeError> {
        let value: Value = serde_json::from_slice(request).map_err(|_| invalid())?;
        let id = value.get("network_id").and_then(Value::as_str);
        self.own(parse_network_id(id.ok_or_else(invalid)?)?)?;
        self.deliver_graph(None, Vec::new()).await
    }

    async fn graph_command(&mut self, request: &[u8]) -> Result<Value, NativeError> {
        let (network_id, manifest, pages) = parse_graph(&body(request)?)?;
        self.own(network_id)?;
        self.deliver_graph(manifest, pages).await
    }

    async fn deliver_graph(
        &mut self,
        manifest: Option<Vec<u8>>,
        pages: Vec<Vec<u8>>,
    ) -> Result<Value, NativeError> {
        let target = self.target();
        let reliable = (self.config.clock_reliable)();
        accepted(self.graphs.take(&target, manifest, pages, reliable).await?)
    }
}
