//! The native plane in the runtime's control channel (feature `mesh-native`):
//! the `mesh_native_*` commands, the `native` sections of a managed
//! generation and the `native` member of `mesh_status`. The networks are kept
//! by [`hub`].

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use outbound_mesh::control_device::NativeState;
use outbound_mesh::dns::message::Transport;
use outbound_mesh::outbound::control;
use outbound_mesh::outbound::name_book::{NameBook, OutsideNames};
use outbound_mesh::outbound::snapshot::TUNNEL_DNS_SERVERS;
use outbound_mesh::IpNet;
use serde_json::{json, Map, Value};

use super::{lock, MeshBinding, SLOT};
use crate::mesh_native::{hub, rows};

static BINDINGS: AtomicU64 = AtomicU64::new(1);
/// One generation at a time, from its check to its start.
static APPLYING: Mutex<()> = Mutex::new(());

/// The identity of one runtime's binding among the process's.
pub(super) struct Owner(pub(super) u64);

impl Default for Owner {
    fn default() -> Self {
        Self(BINDINGS.fetch_add(1, Ordering::Relaxed))
    }
}

fn error(code: &str, detail: &str) -> Value {
    json!({"ok": false, "error": {"code": code, "detail": detail}})
}

/// Whether a network outside the managed inventory runs `name`.
fn unmanaged(name: &str) -> bool {
    SLOT.current().is_some_and(|engine| {
        let networks = engine.registry().networks();
        networks
            .iter()
            .any(|state| state.settings.network_name == name && !state.device_managed)
    })
}

impl MeshBinding {
    /// Answers what the native plane takes; `None` leaves the request to the
    /// compatibility engine.
    pub(super) fn native_control(
        &self,
        name: &str,
        request: &[u8],
        managed_routing: bool,
    ) -> Option<Value> {
        match name {
            "mesh_native_request"
            | "mesh_native_certificate"
            | "mesh_native_graph_wanted"
            | "mesh_native_graph_apply" => Some(if !managed_routing {
                error(
                    "unsupported",
                    "a native network needs a running routed mesh tunnel",
                )
            } else if request.len() > crate::control::MAX_RELOAD_REQUEST_LEN {
                error("invalid_argument", "the request is too long")
            } else {
                hub::command(name, request)
            }),
            "mesh_apply_managed_generation" if managed_routing => self.native_apply(request),
            "mesh_save_network" => {
                let value: Value = serde_json::from_slice(request).ok()?;
                let network = value["config"]["network"]["name"].as_str()?;
                hub::holds(network).then(|| {
                    error(
                        "managed_owner_conflict",
                        "the network runs the native protocol",
                    )
                })
            }
            _ => None,
        }
    }

    /// A generation with native sections: the engines that change stop, the
    /// compatibility engine takes the rest, then the native networks start.
    fn native_apply(&self, request: &[u8]) -> Option<Value> {
        let state_dir = self.state_dir.as_deref().map(Path::new);
        let generation = match rows::split(request, state_dir) {
            Ok(generation) => generation?,
            Err((code, detail)) => return Some(error(code, detail)),
        };
        if generation
            .wanted
            .iter()
            .any(|row| unmanaged(&row.settings.network_name))
        {
            return Some(error(
                "managed_owner_conflict",
                "a mesh owner or network conflicts with the managed inventory",
            ));
        }
        let _applying = lock(&APPLYING);
        // A refused or repeated generation must not move any plane.
        let current = control::parse(br#"{"cmd":"mesh_managed_generation"}"#)?;
        let current = self.run("mesh_managed_generation", current, true);
        let fresh = current["epoch"].as_str() == Some(generation.epoch.as_str())
            && current["revision"].as_u64() == Some(generation.expected_revision);
        if fresh {
            // The rows that run natively are not in what the compatibility
            // engine gets: the whole inventory is checked first.
            let Some(engine) = SLOT.current() else {
                return Some(error(
                    "engine_unavailable",
                    "the mesh engine is not running",
                ));
            };
            let whole = control::parse(&generation.whole)?;
            let claimed = match control::vet_generation(whole, engine.registry()) {
                Ok(claimed) => claimed,
                Err(refusal) => return Some(refusal),
            };
            // Captured whatever the start does: what an active network
            // claims never leaves by another outbound.
            if !self.captured.write().capture_published(&claimed) {
                return Some(error(
                    "resource_exhausted",
                    "managed tunnel route history is full",
                ));
            }
            if let Err(detail) = hub::before_generation(generation.wanted.clone()) {
                hub::restore();
                return Some(error("internal", &detail));
            }
        }
        let compat = control::parse(&generation.compat)?;
        let answer = self.run("mesh_apply_managed_generation", compat, true);
        if fresh && answer["ok"] == true {
            hub::after_generation(self.owner.0, generation.wanted);
        } else if fresh {
            hub::restore();
        }
        Some(answer)
    }

    /// Adds the native networks to a `mesh_status` answer, capturing their
    /// routes like the managed ones.
    pub(super) fn native_status(&self, answer: &mut Value) -> bool {
        if answer.get("networks").is_none() {
            return true;
        }
        let Some(report) = hub::report() else {
            return true;
        };
        if !self.captured.write().capture_published(&report.routes) {
            return false;
        }
        merge(answer, &report);
        true
    }
}

/// The answer to a query for an intranet name, from the native and the other
/// networks at once: they may share a suffix.
pub(super) fn answer_dns(native: &[OutsideNames], message: &[u8]) -> Option<Vec<u8>> {
    match SLOT.current() {
        Some(engine) => {
            let names = engine.registry().names();
            names.answer_with(native, message, Transport::Udp)
        }
        None => NameBook::default().answer_with(native, message, Transport::Udp),
    }
}

fn merge(answer: &mut Value, report: &hub::Report) {
    for (name, status) in &report.networks {
        let native = json!(status);
        let state = match status.state {
            NativeState::Active => "joined",
            NativeState::Failed => "failed",
            _ => "joining",
        };
        if let Some(items) = answer["networks"].as_array_mut() {
            match items.iter_mut().find(|item| item["id"] == name.as_str()) {
                Some(item) => item["native"] = native.clone(),
                None => items.push(json!({
                    "id": name, "name": name, "state": state,
                    "deviceManaged": true, "native": native,
                })),
            }
        }
        if answer["network"]["id"] == name.as_str() {
            answer["network"]["native"] = native;
        }
    }
    let Some(tunnel) = answer.get_mut("tunnel").and_then(Value::as_object_mut) else {
        return;
    };
    append(tunnel, "routes", report.routes.iter().map(IpNet::to_string));
    let version = tunnel.get("routesVersion").and_then(Value::as_u64);
    tunnel.insert(
        "routesVersion".to_owned(),
        json!(version.unwrap_or_default() + report.version),
    );
    if !report.domains.is_empty() {
        let dns = tunnel.entry("dns").or_insert(Value::Null);
        if dns.is_null() {
            *dns = json!({"servers": TUNNEL_DNS_SERVERS, "matchDomains": []});
        }
        if let Some(dns) = dns.as_object_mut() {
            append(dns, "matchDomains", report.domains.iter().cloned());
        }
    }
}

/// Adds the texts the list of `key` does not have.
fn append(object: &mut Map<String, Value>, key: &str, texts: impl Iterator<Item = String>) {
    if let Some(list) = object.get_mut(key).and_then(Value::as_array_mut) {
        for text in texts {
            let text = Value::String(text);
            if !list.contains(&text) {
                list.push(text);
            }
        }
    }
}
