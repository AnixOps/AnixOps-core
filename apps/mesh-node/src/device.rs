//! What a device without an Agent exchanges with Control
//! (`docs/deploy/mesh-device.md`, anix-control `agent-contract.md` §4).
//!
//! The device reads its own membership and reports state and latency
//! (requirement R31). An answer with any field beyond the fixed
//! set is refused as a whole, so Control can never send an instruction
//! through it. The networks it accepts are turned into the same
//! `PUT /v1/mesh` body an Agent sends to the kernel, and its report is the
//! Agent's `mesh.status` payload, so admission (`native_keys`), held
//! networks and failure codes behave the same on both paths.
//!
//! Everything here is pure: the transport and the service loop use it.
//! A [`Rejection`] names the field and the rule, never a value, because a
//! value may be a network secret or a token.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use outbound_mesh::control_device::{
    self, ReplySections, REGION_PROBE_FEATURE, REGION_REQUEST_FEATURE,
};
pub use outbound_mesh::control_device::{
    config_file, device_token, enroll_request, enroll_token, kernel_body, region_request,
    valid_region_code, valid_static_key, Config, Enrolled, Network, Rejection, Sections,
    MAX_ANSWER, MAX_LATENCIES, MAX_NETWORKS, MAX_REGION_REASON, MAX_TOKEN, NETWORK_FIELDS,
    TAG_PREFIX,
};
use outbound_mesh::region::request::RequestState;
use serde_json::{json, Map, Value};

use crate::takeover::{Action, Manifest, TakeoverError};

fn reply_sections(regions: bool) -> ReplySections {
    if regions {
        ReplySections::from_features(&[REGION_PROBE_FEATURE, REGION_REQUEST_FEATURE])
    } else {
        ReplySections::default()
    }
}

pub fn parse_config(body: &[u8], regions: bool) -> Result<Config, Rejection> {
    control_device::parse_config(body, reply_sections(regions))
}

pub fn parse_enrolled(body: &[u8], regions: bool) -> Result<Enrolled, Rejection> {
    control_device::parse_enrolled(body, reply_sections(regions))
}

/// Highest latency in milliseconds Control accepts.
pub const MAX_LATENCY_MS: f64 = 600_000.0;

/// Interval between two reads of the configuration and two reports.
pub const INTERVAL: Duration = Duration::from_secs(60);

/// Longest wait after failures or a `Retry-After`.
pub const MAX_WAIT: Duration = Duration::from_secs(600);

/// A kernel instance id: 1-64 ASCII letters, digits or '-', starting with a
/// letter or digit.
pub fn valid_instance_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

/// `--control`: `https://host[:port]`, nothing else. A trailing '/' is
/// dropped; the answer has none.
pub fn control_url(text: &str) -> Result<String, Rejection> {
    let refuse = |rule| Err(Rejection::new("control", rule));
    let Some(rest) = text.strip_prefix("https://") else {
        return refuse("must start with https://");
    };
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty() {
        return refuse("needs a host");
    }
    if authority
        .bytes()
        .any(|b| matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\') || !b.is_ascii_graphic())
    {
        return refuse("must be https://host[:port] without path, query or user");
    }
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let Some((address, after)) = inner.split_once(']') else {
            return refuse("an IPv6 host needs a closing ]");
        };
        if address.parse::<std::net::Ipv6Addr>().is_err() {
            return refuse("the bracketed host must be an IPv6 address");
        }
        match after {
            "" => (address, None),
            _ => match after.strip_prefix(':') {
                Some(port) => (address, Some(port)),
                None => return refuse("only :port may follow the host"),
            },
        }
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    if host.is_empty() {
        return refuse("needs a host");
    }
    if let Some(port) = port {
        let valid = !port.is_empty()
            && port.bytes().all(|b| b.is_ascii_digit())
            && matches!(port.parse::<u32>(), Ok(1..=65535));
        if !valid {
            return refuse("the port must be 1-65535");
        }
    }
    Ok(format!("https://{authority}"))
}

/// `--latency CODE=MS`.
pub fn latency(text: &str) -> Result<(String, f64), Rejection> {
    let Some((code, ms)) = text.split_once('=') else {
        return Err(Rejection::new("latency", "must be CODE=MS"));
    };
    if !valid_region_code(code) {
        return Err(Rejection::new("latency", "the region code is invalid"));
    }
    match ms.parse::<f64>() {
        Ok(ms) if ms.is_finite() && (0.0..=MAX_LATENCY_MS).contains(&ms) => {
            Ok((code.to_owned(), ms))
        }
        _ => Err(Rejection::new(
            "latency",
            "milliseconds must be a number from 0 to 600000",
        )),
    }
}

/// Most networks in one `subnet-request`.
pub const MAX_SUBNET_REQUEST: usize = 16;

/// The `POST /api/v5/mesh/device/subnet-request` body: the local networks
/// a full node asks to advertise, for an administrator to approve. Each
/// must be an intranet network written with its host bits clear (it is not
/// rounded, so the request is what the owner typed); none is a withdrawal.
pub fn subnet_request(cidrs: &[String]) -> Result<Value, Rejection> {
    if cidrs.len() > MAX_SUBNET_REQUEST {
        return Err(Rejection::new("cidr", "at most 16 networks"));
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(cidrs.len());
    for (index, text) in cidrs.iter().enumerate() {
        let field = format!("cidr[{index}]");
        let Some(cidr) = crate::net::Cidr::parse(text) else {
            return Err(Rejection::new(
                field,
                "must be an address with a prefix length",
            ));
        };
        if cidr.network() != cidr.address {
            return Err(Rejection::new(field, "has host bits set"));
        }
        if !crate::net::is_intranet(&cidr) {
            return Err(Rejection::new(field, "is outside the intranet ranges"));
        }
        let canonical = cidr.network_text();
        if !seen.insert(canonical.clone()) {
            return Err(Rejection::new(field, "is given twice"));
        }
        out.push(canonical);
    }
    Ok(json!({ "cidrs": out }))
}

/// The networks Control approved for this device: the union of the
/// accepted networks' `subnets.advertise`, sorted, without repeats.
pub fn approved_advertise(networks: &[Network]) -> Vec<String> {
    let mut out = BTreeSet::new();
    for network in networks {
        if let Some(subnets) = network.advertised_subnets() {
            out.extend(subnets.map(str::to_string));
        }
    }
    out.into_iter().collect()
}

/// The `device-config` output: the firewall view, plus at the top level
/// (next to `data`) whether region measurement is on (`regions`, from
/// `device.json`; false when that file is missing). Nothing else of
/// `device.json` is passed on, never the device key.
pub fn device_config_output(config: &Config, regions: bool) -> Value {
    let mut out = firewall_view(config);
    if let Some(map) = out.as_object_mut() {
        map.insert("regions".to_owned(), Value::Bool(regions));
        // The region state for the web interface: only with region
        // measurement on (otherwise the program ignores both fields).
        let (current, requests) = if regions {
            (current_region(config), region_requests(config))
        } else {
            (Value::Null, Vec::new())
        };
        map.insert("region".to_owned(), current);
        map.insert("region_requests".to_owned(), Value::Array(requests));
    }
    out
}

/// The current region code (`region.current` of the configuration), or
/// null when there is none or it is not a region code.
fn current_region(config: &Config) -> Value {
    config
        .region
        .as_ref()
        .and_then(|region| region.get("current"))
        .and_then(Value::as_str)
        .filter(|code| valid_region_code(code))
        .map_or(Value::Null, |code| json!(code))
}

/// The non-null `region_request` of every network, with the network's id
/// as `network`: `id`, `region`, `state` (`pending` or `rejected`),
/// `reason` and `reject_reason`. Requests that do not pass the check are
/// left out.
fn region_requests(config: &Config) -> Vec<Value> {
    config
        .networks
        .iter()
        .filter_map(|network| {
            let request = network.region_request()?;
            let state = match request.state {
                RequestState::Pending => "pending",
                RequestState::Rejected => "rejected",
            };
            Some(json!({
                "network": network.id,
                "id": request.id,
                "region": request.region,
                "state": state,
                "reason": request.reason,
                "reject_reason": request.reject_reason,
            }))
        })
        .collect()
}

/// What the OpenWrt firewall needs of `config.json`, in the same shape
/// (`{"data":{"networks":[…]}}`): per network its `role`, its `listen`
/// entries (`transport` and `port` only) and `subnets.advertise`. Nothing
/// else is copied, so that no key, secret or address reaches the caller.
pub fn firewall_view(config: &Config) -> Value {
    let networks: Vec<Value> = config
        .networks
        .iter()
        .map(|network| {
            let mut out = Map::new();
            if let Some(role) = network.role() {
                out.insert("role".to_owned(), json!(role));
            }
            if let Some(listen) = network.listen_entries() {
                let entries: Vec<Value> = listen
                    .iter()
                    .filter_map(Value::as_object)
                    .map(|entry| {
                        let mut kept = Map::new();
                        for key in ["transport", "port"] {
                            if let Some(value) = entry.get(key) {
                                kept.insert(key.to_owned(), value.clone());
                            }
                        }
                        Value::Object(kept)
                    })
                    .collect();
                out.insert("listen".to_owned(), Value::Array(entries));
            }
            if let Some(advertise) = network.advertised_subnets() {
                let cidrs: Vec<&str> = advertise.collect();
                out.insert("subnets".to_owned(), json!({ "advertise": cidrs }));
            }
            Value::Object(out)
        })
        .collect();
    json!({ "data": { "networks": networks } })
}

/// Whether the network of the current region `current` (a region code)
/// carries a pending `region_request`: the same rule the management API
/// applies, so the region section holds back its suggestion meanwhile.
pub fn request_pending(config: &Config, current: &str) -> bool {
    config
        .networks
        .iter()
        .find(|network| network.id == current)
        .and_then(Network::region_request)
        .is_some_and(|request| request.state == RequestState::Pending)
}

/// Most names `takeover.stopped` lists.
pub const MAX_TAKEOVER_STOPPED: usize = 64;
/// Longest name in `takeover.stopped`, in bytes.
pub const MAX_TAKEOVER_NAME: usize = 256;

/// The `takeover` object of a report from the takeover record: `None` (the
/// key is left out) without a record or when no step is left, otherwise
/// `{"found", "stopped", "error"}`. `stopped` names the services, startup
/// entries and processes the record stopped, deduplicated and sorted (at
/// most 64, each at most 256 bytes). An unreadable record gives a fixed
/// text: the error detail and paths never leave the device.
pub fn takeover_summary(manifest: &Result<Option<Manifest>, TakeoverError>) -> Option<Value> {
    let manifest = match manifest {
        Ok(Some(manifest)) => manifest,
        Ok(None) => return None,
        Err(_) => {
            return Some(json!({
                "found": true,
                "stopped": [],
                "error": "takeover record unreadable",
            }))
        }
    };
    if manifest.steps.is_empty() {
        return None;
    }
    let stopped: BTreeSet<String> = manifest
        .steps
        .iter()
        .filter_map(|step| match &step.action {
            Action::SystemdStop { unit } => Some(unit.clone()),
            Action::ScriptStop { name, .. }
            | Action::WinServiceStop { name }
            | Action::TaskEnd { name } => Some(name.clone()),
            Action::LaunchdBootout { label, .. } => Some(label.clone()),
            Action::Terminate { pid, .. } => Some(format!("process {pid}")),
            _ => None,
        })
        .map(|name| truncate_name(&name, MAX_TAKEOVER_NAME).to_owned())
        .collect();
    let stopped: Vec<String> = stopped.into_iter().take(MAX_TAKEOVER_STOPPED).collect();
    Some(json!({ "found": true, "stopped": stopped, "error": "" }))
}

fn truncate_name(name: &str, max: usize) -> &str {
    if name.len() <= max {
        return name;
    }
    let mut end = max;
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    &name[..end]
}

/// The report body from the local managed mesh's state (the `GET /v1/mesh`
/// answer): each network's `tag` becomes its region `id`, its static key is
/// attached by network name, and the kernel's `features` go on top.
/// Region requests are not reported: a device asks through its own
/// endpoint (`region-request`). A network whose tag is not `mesh-<region code>` is left out.
/// A non-null `region_probe` of the status (appendix D.9.2) goes on top
/// verbatim: the panel refuses a malformed suggestion, so it is never
/// rewritten here.
pub fn report_body(status: &Value, features: &[&str], takeover: Option<&Value>) -> Value {
    let mut keys = BTreeMap::new();
    if let Some(list) = status.get("static_keys").and_then(Value::as_array) {
        for item in list {
            if let (Some(network), Some(key)) = (
                item.get("network").and_then(Value::as_str),
                item.get("static_key").and_then(Value::as_str),
            ) {
                if valid_static_key(key) {
                    keys.insert(network.to_owned(), key.to_owned());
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
    let mut body = Map::new();
    if let Some(id) = status
        .get("instance_id")
        .and_then(Value::as_str)
        .filter(|id| valid_instance_id(id))
    {
        body.insert("instance_id".to_owned(), json!(id));
    }
    body.insert("networks".to_owned(), Value::Array(networks));
    body.insert("features".to_owned(), json!(features));
    if let Some(probe) = status.get("region_probe").filter(|probe| !probe.is_null()) {
        body.insert("region_probe".to_owned(), probe.clone());
    }
    if let Some(takeover) = takeover {
        body.insert("takeover".to_owned(), takeover.clone());
    }
    Value::Object(body)
}

/// Waits between reads and reports: [`INTERVAL`] while Control answers,
/// doubling after each failure up to [`MAX_WAIT`].
#[derive(Debug, Clone, Default)]
pub struct Backoff {
    failures: u32,
}

impl Backoff {
    pub fn succeeded(&mut self) {
        self.failures = 0;
    }

    /// Records a failure and returns the wait before the next attempt:
    /// 60, 120, 240, 480 seconds, then 10 minutes.
    pub fn failed(&mut self) -> Duration {
        self.failures = self.failures.saturating_add(1);
        self.wait()
    }

    /// The wait before the next attempt.
    pub fn wait(&self) -> Duration {
        let shift = self.failures.saturating_sub(1).min(4);
        INTERVAL.saturating_mul(1 << shift).min(MAX_WAIT)
    }
}

/// `Retry-After` of a 429, in seconds only (a date is ignored), at most
/// [`MAX_WAIT`].
pub fn retry_after(header: Option<&str>) -> Option<Duration> {
    let seconds: u64 = header?.trim().parse().ok()?;
    Some(Duration::from_secs(seconds).min(MAX_WAIT))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    fn network(id: &str) -> Value {
        json!({
            "id": id,
            "name": format!("mesh-{id}"),
            "kind": "managed",
            "native_keys": [KEY],
            "secret": "s3cret-value",
            "secure_mode": true,
            "cipher": "aes-gcm",
            "address": "10.150.128.9/16",
            "role": "access",
            "listen": [],
            "peers": [{ "server": "edge-1.example.com", "port": 11010, "transport": "tcp" }],
            "subnets": { "accept": [], "advertise": [] },
            "routing": { "policy": "latency", "paths": [] },
            "dns": { "enabled": true, "suffix": "mesh.internal", "names": [], "resolver_address": "10.150.255.254" }
        })
    }

    fn config(networks: Vec<Value>) -> Vec<u8> {
        serde_json::to_vec(&json!({ "data": { "networks": networks } })).expect("json")
    }

    #[test]
    fn the_firewall_view_keeps_only_role_listen_and_advertised_subnets() {
        let mut full = network("cn");
        full["role"] = json!("full");
        full["listen"] = json!([
            { "transport": "tcp", "port": 11010, "address": "0.0.0.0" },
            { "transport": "udp" },
            "not an object"
        ]);
        full["subnets"]["advertise"] = json!(["192.168.1.0/24", 5]);
        let both = config(vec![full, network("eu")]);
        let accepted = parse_config(&both, false).expect("accepted");
        let view = firewall_view(&accepted);
        assert_eq!(
            view,
            json!({ "data": { "networks": [
                {
                    "role": "full",
                    "listen": [{ "transport": "tcp", "port": 11010 }, { "transport": "udp" }],
                    "subnets": { "advertise": ["192.168.1.0/24"] }
                },
                { "role": "access", "listen": [], "subnets": { "advertise": [] } }
            ] } })
        );
        let text = view.to_string();
        for secret in ["s3cret-value", "edge-1", "native_keys", "10.150"] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
        let none = Config {
            networks: Vec::new(),
            region: None,
        };
        let empty = json!({ "data": { "networks": [] } });
        assert_eq!(firewall_view(&none), empty);
    }

    #[test]
    fn the_device_config_output_adds_only_the_regions_switch() {
        let accepted = parse_config(&config(vec![network("cn")]), false).expect("accepted");
        let off = device_config_output(&accepted, false);
        let on = device_config_output(&accepted, true);
        assert_eq!(off["regions"], json!(false));
        assert_eq!(on["regions"], json!(true));
        assert_eq!(off["data"], firewall_view(&accepted)["data"]);
        assert_eq!(on["data"], off["data"]);
        let mut keys: Vec<_> = on.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, ["data", "region", "region_requests", "regions"]);
        assert_eq!(on["region"], Value::Null);
        assert_eq!(on["region_requests"], json!([]));
    }

    #[test]
    fn the_device_config_output_carries_the_region_state_only_when_regions_are_on() {
        let mut cn = network("cn");
        cn["region_request"] = json!({ "id": "42", "region": "eu", "state": "rejected",
            "reason": "moved", "reject_reason": null });
        let mut eu = network("eu");
        eu["region_request"] = Value::Null;
        let body = serde_json::to_vec(&json!({ "data": {
            "networks": [cn, eu],
            "region": { "current": "cn", "basis": "admin" }
        } }))
        .expect("json");
        let accepted = parse_config(&body, true).expect("accepted");
        let on = device_config_output(&accepted, true);
        assert_eq!(on["region"], json!("cn"));
        assert_eq!(
            on["region_requests"],
            json!([{ "network": "cn", "id": "42", "region": "eu", "state": "rejected",
                "reason": "moved", "reject_reason": "" }])
        );
        assert!(!on.to_string().contains("s3cret-value"), "{on}");
        let off = device_config_output(&accepted, false);
        assert_eq!(off["region"], Value::Null);
        assert_eq!(off["region_requests"], json!([]));
    }

    #[test]
    fn a_config_with_the_fixed_fields_is_accepted() {
        let networks = parse_config(&config(vec![network("cn"), network("eu")]), false)
            .expect("valid")
            .networks;
        let ids: Vec<_> = networks.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(ids, ["cn", "eu"]);
        assert!(parse_config(&config(vec![]), false)
            .expect("empty")
            .networks
            .is_empty());
    }

    #[test]
    fn any_other_field_refuses_the_whole_answer() {
        let mut extra = network("cn");
        extra["host_groups"] = json!([]);
        let rejection = parse_config(&config(vec![extra]), false).expect_err("refused");
        assert_eq!(rejection.field, "data.networks[0].host_groups");

        let mut command = network("cn");
        command["exec"] = json!("rm -rf /");
        assert!(parse_config(&config(vec![command]), false).is_err());

        let top = serde_json::to_vec(&json!({ "data": { "networks": [] }, "takeover": {} }))
            .expect("json");
        assert_eq!(
            parse_config(&top, false).expect_err("refused").field,
            "answer.takeover"
        );
        let data =
            serde_json::to_vec(&json!({ "data": { "networks": [], "run": true } })).expect("json");
        assert_eq!(
            parse_config(&data, false).expect_err("refused").field,
            "data.<unknown>"
        );
    }

    #[test]
    fn a_rejection_never_repeats_a_value() {
        let mut wrong = network("cn");
        wrong["secret"] = json!(42);
        let mut unknown = network("cn");
        unknown["s3cret-value"] = json!(1);
        for item in [wrong, network("CN")] {
            let rejection = parse_config(&config(vec![item]), false).expect_err("refused");
            assert!(!rejection.to_string().contains("s3cret-value"));
            assert!(!rejection.to_string().contains("42"));
        }
        let refusal = parse_config(&config(vec![unknown]), false).expect_err("refused");
        assert_eq!(refusal.field, "data.networks[0].<unknown>");
        assert!(!refusal.to_string().contains("s3cret-value"));
    }

    #[test]
    fn networks_must_be_managed_region_networks() {
        let mut legacy = network("cn");
        legacy["kind"] = json!("legacy");
        let mut renamed = network("cn");
        renamed["name"] = json!("other");
        let mut missing = network("cn");
        missing.as_object_mut().expect("object").remove("secret");
        let mut bad_key = network("cn");
        bad_key["native_keys"] = json!(["short"]);
        for (item, field) in [
            (legacy, "data.networks[0].kind"),
            (renamed, "data.networks[0].name"),
            (missing, "data.networks[0].secret"),
            (bad_key, "data.networks[0].native_keys"),
            (network("-cn"), "data.networks[0].id"),
        ] {
            assert_eq!(
                parse_config(&config(vec![item]), false)
                    .expect_err("refused")
                    .field,
                field
            );
        }
        let twice =
            parse_config(&config(vec![network("cn"), network("cn")]), false).expect_err("refused");
        assert_eq!(twice.field, "data.networks[1].id");
        let many: Vec<Value> = (0..65).map(|i| network(&format!("r{i}"))).collect();
        assert!(parse_config(&config(many), false).is_err());
    }

    #[test]
    fn answers_that_are_too_large_or_not_json_are_refused() {
        assert!(parse_config(b"not json", false).is_err());
        let mut large = config(vec![network("cn")]);
        large.resize(MAX_ANSWER + 1, b' ');
        assert_eq!(
            parse_config(&large, false).expect_err("refused").rule,
            "larger than 1 MiB"
        );
    }

    #[test]
    fn an_enrolment_answer_gives_the_device_and_its_networks() {
        let body = serde_json::to_vec(&json!({ "data": {
            "device_id": 5,
            "device_token": "msd_abc",
            "config": { "networks": [network("cn")] }
        }}))
        .expect("json");
        let enrolled = parse_enrolled(&body, false).expect("valid");
        assert_eq!(enrolled.device_id, 5);
        assert_eq!(enrolled.device_token, "msd_abc");
        assert_eq!(enrolled.config.networks.len(), 1);

        for data in [
            json!({ "device_id": 0, "device_token": "msd_abc", "config": { "networks": [] } }),
            json!({ "device_id": 5, "device_token": "mse_abc", "config": { "networks": [] } }),
            json!({ "device_id": 5, "device_token": "msd_abc", "config": { "networks": [], "x": 1 } }),
            json!({ "device_id": 5, "device_token": "msd_abc", "config": { "networks": [] }, "x": 1 }),
        ] {
            let body = serde_json::to_vec(&json!({ "data": data })).expect("json");
            assert!(parse_enrolled(&body, false).is_err());
        }
    }

    #[test]
    fn the_kernel_body_is_the_agents_layered_form() {
        let mut node = network("cn");
        let allocations = json!({
            "subnet": "10.150.0.0/16",
            "valid_until": 0,
            "entries": [{"address": "10.150.128.9", "allocated": true}],
        });
        node["address_allocations"] = allocations.clone();
        let accepted = parse_config(&config(vec![node]), false).expect("valid");
        let kept = parse_config(&config_file(&accepted), false).expect("valid");
        let kept_body = kernel_body(&kept.networks, Sections::default());
        assert!(kept_body["networks"][0]
            .get("address_allocations")
            .is_none());
        let networks = accepted.networks;
        let body = kernel_body(&networks, Sections::from_features(&["mesh_dns"]));
        let item = &body["networks"][0];
        assert_eq!(item["tag"], "mesh-cn");
        assert_eq!(item["type"], "mesh");
        assert_eq!(item["config_version"], 1);
        assert_eq!(item["network"]["name"], "mesh-cn");
        assert_eq!(item["network"]["kind"], "managed");
        assert_eq!(item["network"]["native_keys"], json!([KEY]));
        assert_eq!(item["network"]["cipher"], "aes-gcm");
        assert_eq!(item["node"]["address"], "10.150.128.9/16");
        assert_eq!(item["node"]["role"], "access");
        assert!(
            item["node"].get("listen").is_none(),
            "an empty listen list is left out"
        );
        assert_eq!(item["peers"][0]["port"], 11010);
        assert_eq!(item["address_allocations"], allocations);
        assert!(item.get("id").is_none());
        assert!(item["dns"].get("resolver_address").is_none());
        assert_eq!(item["dns"]["suffix"], "mesh.internal");

        let with_resolver = kernel_body(
            &networks,
            Sections::from_features(&["mesh_dns", "mesh_resolver_address"]),
        );
        assert_eq!(
            with_resolver["networks"][0]["dns"]["resolver_address"],
            "10.150.255.254"
        );
        let without_dns = kernel_body(&networks, Sections::default());
        assert!(without_dns["networks"][0].get("dns").is_none());
        assert_eq!(
            kernel_body(&[], Sections::default()),
            json!({ "networks": [] })
        );
    }

    fn manifest_of(actions: Vec<Action>) -> Result<Option<Manifest>, TakeoverError> {
        let steps = actions
            .into_iter()
            .map(|action| crate::takeover::Step {
                action,
                at: 1,
                run: 1,
            })
            .collect();
        Ok(Some(Manifest {
            manifest_version: crate::takeover::MANIFEST_VERSION,
            steps,
            runs: 1,
            forgotten: Vec::new(),
        }))
    }

    fn stop(unit: &str) -> Action {
        Action::SystemdStop {
            unit: unit.to_owned(),
        }
    }

    #[test]
    fn takeover_summary_is_left_out_without_steps() {
        assert_eq!(takeover_summary(&Ok(None)), None);
        assert_eq!(takeover_summary(&manifest_of(Vec::new())), None);
    }

    #[test]
    fn takeover_summary_lists_what_was_stopped() {
        let terminate: Action = serde_json::from_value(json!({
            "action": "terminate", "pid": 42, "exe": "/usr/bin/x", "argv": ["x", "--secret"],
            "env": [], "cwd": null, "restart": false, "killed": false
        }))
        .expect("terminate");
        let summary = takeover_summary(&manifest_of(vec![
            stop("a.service"),
            stop("a.service"),
            Action::ScriptStop {
                name: "b".to_owned(),
                script: "/etc/init.d/b".to_owned(),
                openrc: false,
            },
            terminate,
            Action::SystemdDisable {
                unit: "c".to_owned(),
                previous: "enabled".to_owned(),
            },
        ]));
        assert_eq!(
            summary,
            Some(json!({
                "found": true,
                "stopped": ["a.service", "b", "process 42"],
                "error": ""
            }))
        );
    }

    #[test]
    fn takeover_summary_hides_the_error_detail() {
        let summary = takeover_summary(&Err(TakeoverError::Manifest("/secret/path".to_owned())));
        assert_eq!(
            summary,
            Some(json!({
                "found": true,
                "stopped": [],
                "error": "takeover record unreadable"
            }))
        );
    }

    #[test]
    fn takeover_summary_is_bounded() {
        let many = (0..70).map(|n| stop(&format!("s{n:02}.service"))).collect();
        let summary = takeover_summary(&manifest_of(many)).expect("summary");
        let list = summary["stopped"].as_array().expect("list");
        assert_eq!(list.len(), 64);
        assert_eq!(list[0], "s00.service");

        let long = "名".repeat(100);
        let summary = takeover_summary(&manifest_of(vec![stop(&long)])).expect("summary");
        let name = summary["stopped"][0].as_str().expect("name");
        assert!(name.len() <= 256);
        assert_eq!(name.len(), 255);
        assert!(long.starts_with(name));
    }

    #[test]
    fn the_report_maps_tags_back_to_regions_with_their_keys() {
        let status = json!({
            "instance_id": "2f6d7c1e-0b8a",
            "networks": [
                { "tag": "mesh-cn", "running": true, "error": "", "address": "10.150.128.9/16", "peers": [] },
                { "tag": "other", "running": true }
            ],
            "static_keys": [{ "network": "mesh-cn", "static_key": KEY }, { "network": "mesh-eu", "static_key": "bad" }],
            "region_requests": [{ "id": "r1", "network": "mesh-cn", "region": "eu", "reason": "" }]
        });
        let takeover = json!({ "found": true, "stopped": ["svc"], "error": "" });
        let body = report_body(&status, &["mesh", "mesh_native_keys"], Some(&takeover));
        assert_eq!(body["instance_id"], "2f6d7c1e-0b8a");
        assert_eq!(body["networks"].as_array().expect("list").len(), 1);
        assert_eq!(body["networks"][0]["id"], "cn");
        assert!(body["networks"][0].get("tag").is_none());
        assert_eq!(body["networks"][0]["static_key"], KEY);
        assert_eq!(body["features"], json!(["mesh", "mesh_native_keys"]));
        assert_eq!(body["takeover"], takeover);
        assert!(body.get("region_requests").is_none());

        let anonymous = report_body(&json!({ "instance_id": "-bad", "networks": [] }), &[], None);
        assert!(anonymous.get("instance_id").is_none());
        assert!(anonymous.get("takeover").is_none());
    }

    #[test]
    fn static_keys_are_32_bytes_of_padded_base64() {
        assert!(valid_static_key(KEY));
        assert!(valid_static_key(
            "q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA="
        ));
        assert!(
            !valid_static_key("q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJB="),
            "unused bits set"
        );
        assert!(!valid_static_key(
            "q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA"
        ));
        assert!(!valid_static_key(
            "q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRW-JA="
        ));
    }

    #[test]
    fn the_control_address_is_https_host_and_port_only() {
        assert_eq!(
            control_url("https://panel.example.com").expect("ok"),
            "https://panel.example.com"
        );
        assert_eq!(
            control_url("https://panel.example.com/").expect("ok"),
            "https://panel.example.com"
        );
        assert_eq!(
            control_url("https://10.0.0.1:8443").expect("ok"),
            "https://10.0.0.1:8443"
        );
        assert_eq!(
            control_url("https://[2001:db8::1]:443").expect("ok"),
            "https://[2001:db8::1]:443"
        );
        for bad in [
            "http://panel.example.com",
            "https://",
            "https://panel.example.com/api",
            "https://user@panel.example.com",
            "https://panel.example.com?x=1",
            "https://panel.example.com:0",
            "https://panel.example.com:70000",
            "https://panel.example.com:",
            "https://:443",
            "https://[not-v6]:443",
            "https://panel example.com",
        ] {
            assert!(control_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn tokens_and_latencies_are_checked() {
        assert_eq!(enroll_token("  mse_abc\n").expect("ok"), "mse_abc");
        let long = format!("mse_{}", "a".repeat(253));
        for bad in ["", "mse_", "msd_abc", "mse_a b", long.as_str()] {
            assert!(enroll_token(bad).is_err(), "{bad}");
        }
        assert_eq!(device_token("msd_x\n").expect("ok"), "msd_x");
        assert!(device_token("mse_x").is_err());

        assert_eq!(latency("cn=35.2").expect("ok"), ("cn".to_owned(), 35.2));
        for bad in [
            "cn",
            "CN=1",
            "cn=-1",
            "cn=600001",
            "cn=NaN",
            "cn=inf",
            "c=1",
        ] {
            assert!(latency(bad).is_err(), "{bad}");
        }
        let many: BTreeMap<String, f64> = (0..65).map(|i| (format!("r{i}"), 1.0)).collect();
        assert!(enroll_request("mse_a", "k", &many, &[]).is_err());
        let body = enroll_request("mse_a", "k", &BTreeMap::new(), &["mesh"]).expect("ok");
        assert!(body.get("static_key").is_none());
        assert_eq!(body["latencies"], json!({}));
    }

    #[test]
    fn subnet_requests_take_intranet_networks_as_written() {
        let cidrs = |list: &[&str]| list.iter().map(|c| c.to_string()).collect::<Vec<_>>();
        assert_eq!(
            subnet_request(&cidrs(&["192.168.1.0/24", "fd00:1::/64"])).expect("ok"),
            json!({ "cidrs": ["192.168.1.0/24", "fd00:1::/64"] })
        );
        assert_eq!(
            subnet_request(&[]).expect("withdraw"),
            json!({ "cidrs": [] })
        );
        for (bad, rule) in [
            ("192.168.1.5/24", "has host bits set"),
            ("8.8.8.0/24", "is outside the intranet ranges"),
            ("192.168.1.0", "must be an address with a prefix length"),
            ("10.0.0.0/33", "must be an address with a prefix length"),
        ] {
            assert_eq!(subnet_request(&cidrs(&[bad])).expect_err(bad).rule, rule);
        }
        assert_eq!(
            subnet_request(&cidrs(&["10.1.0.0/16", "10.1.0.0/16"]))
                .expect_err("twice")
                .field,
            "cidr[1]"
        );
        let many: Vec<String> = (0..17).map(|i| format!("10.{i}.0.0/16")).collect();
        assert!(subnet_request(&many).is_err());
    }

    #[test]
    fn approved_networks_are_the_union_of_advertise() {
        let mut cn = network("cn");
        cn["subnets"]["advertise"] = json!(["192.168.2.0/24", "192.168.1.0/24"]);
        let mut eu = network("eu");
        eu["subnets"]["advertise"] = json!(["192.168.1.0/24"]);
        let networks = parse_config(&config(vec![cn, eu]), false)
            .expect("valid")
            .networks;
        assert_eq!(
            approved_advertise(&networks),
            ["192.168.1.0/24", "192.168.2.0/24"]
        );
        assert!(approved_advertise(&[]).is_empty());
    }

    #[test]
    fn failures_back_off_to_ten_minutes_and_success_resets() {
        let mut backoff = Backoff::default();
        assert_eq!(backoff.wait(), INTERVAL);
        let waits: Vec<u64> = (0..6).map(|_| backoff.failed().as_secs()).collect();
        assert_eq!(waits, [60, 120, 240, 480, 600, 600]);
        backoff.succeeded();
        assert_eq!(backoff.wait(), INTERVAL);
        assert_eq!(retry_after(Some(" 30 ")), Some(Duration::from_secs(30)));
        assert_eq!(retry_after(Some("99999")), Some(MAX_WAIT));
        assert_eq!(retry_after(Some("Wed, 21 Oct 2026 07:28:00 GMT")), None);
        assert_eq!(retry_after(None), None);
    }

    #[test]
    fn the_config_file_reads_back_as_written() {
        let config_of = |networks| Config {
            networks,
            region: None,
        };
        let networks = parse_config(&config(vec![network("cn"), network("eu")]), false)
            .unwrap()
            .networks;
        let kept = config_of(networks);
        assert_eq!(parse_config(&config_file(&kept), false).unwrap(), kept);
        let empty = config_of(Vec::new());
        assert_eq!(parse_config(&config_file(&empty), false).unwrap(), empty);
        assert!(!String::from_utf8(config_file(&empty))
            .unwrap()
            .contains("region"));

        let with_region = Config {
            region: Some(json!({ "current": "cn", "directory": null })),
            ..kept
        };
        let text = config_file(&with_region);
        assert_eq!(parse_config(&text, true).unwrap(), with_region);
        assert!(parse_config(&text, false).is_err());
    }

    fn config_with_region(region: Value) -> Vec<u8> {
        serde_json::to_vec(&json!({ "data": { "networks": [network("cn")], "region": region } }))
            .expect("json")
    }

    #[test]
    fn a_region_is_accepted_only_when_regions_are_on() {
        let region = json!({ "current": "cn" });
        let body = config_with_region(region.clone());
        assert_eq!(
            parse_config(&body, false).expect_err("refused").field,
            "data.region"
        );
        assert_eq!(
            parse_config(&body, true).expect("valid").region,
            Some(region)
        );
        assert_eq!(
            parse_config(&config_with_region(Value::Null), true)
                .expect("null")
                .region,
            None
        );
        assert_eq!(
            parse_config(&config(vec![network("cn")]), true)
                .expect("absent")
                .region,
            None
        );
        for bad in [json!("cn"), json!(5), json!([]), json!(true)] {
            let rejection = parse_config(&config_with_region(bad), true).expect_err("refused");
            assert_eq!(rejection.field, "data.region");
            assert_eq!(rejection.rule, "must be an object or null");
        }

        let enrolled = |region: Value| {
            serde_json::to_vec(&json!({ "data": {
                "device_id": 5,
                "device_token": "msd_abc",
                "config": { "networks": [], "region": region }
            }}))
            .expect("json")
        };
        let body = enrolled(json!({ "current": null }));
        assert!(parse_enrolled(&body, false).is_err());
        assert_eq!(
            parse_enrolled(&body, true).expect("valid").config.region,
            Some(json!({ "current": null }))
        );
        assert_eq!(
            parse_enrolled(&enrolled(json!(1)), true)
                .expect_err("refused")
                .field,
            "data.config.region"
        );
    }

    #[test]
    fn the_report_carries_the_region_probe_verbatim() {
        let probe = json!({ "suggestion": { "to": "eu", "odd": [1, 2] }, "x": null });
        let status = json!({ "networks": [], "region_probe": probe });
        assert_eq!(report_body(&status, &[], None)["region_probe"], probe);
        for status in [
            json!({ "networks": [], "region_probe": null }),
            json!({ "networks": [] }),
        ] {
            assert!(report_body(&status, &[], None)
                .get("region_probe")
                .is_none());
        }
    }

    fn request(state: &str) -> Value {
        json!({ "id": "rq-1", "region": "eu", "state": state, "reason": "closer", "reject_reason": null })
    }

    fn with_request(id: &str, value: Value) -> Value {
        let mut item = network(id);
        item["region_request"] = value;
        item
    }

    #[test]
    fn a_region_request_is_accepted_only_with_regions_on() {
        for value in [request("pending"), request("rejected"), Value::Null] {
            let body = config(vec![with_request("cn", value)]);
            assert!(parse_config(&body, true).is_ok());
            let rejection = parse_config(&body, false).expect_err("refused");
            assert_eq!(rejection.field, "data.networks[0].region_request");
        }
    }

    #[test]
    fn a_bad_region_request_is_refused() {
        let body = config(vec![with_request("cn", request("approved"))]);
        let rejection = parse_config(&body, true).expect_err("refused");
        assert_eq!(rejection.field, "data.networks[0].region_request.state");
        let body = config(vec![with_request("cn", json!("pending"))]);
        assert!(parse_config(&body, true).is_err());
    }

    #[test]
    fn a_region_request_is_kept_in_the_file_and_left_out_of_the_kernel_body() {
        let body = config(vec![with_request("cn", request("pending"))]);
        let kept = parse_config(&body, true).unwrap();
        assert_eq!(parse_config(&config_file(&kept), true).unwrap(), kept);
        let text =
            serde_json::to_string(&kernel_body(&kept.networks, Sections::default())).expect("json");
        assert!(!text.contains("region_request"));
    }

    #[test]
    fn only_the_current_regions_pending_request_counts() {
        let body = config(vec![
            with_request("cn", request("pending")),
            with_request("eu", request("rejected")),
            network("us"),
        ]);
        let config = parse_config(&body, true).unwrap();
        assert!(request_pending(&config, "cn"));
        assert!(!request_pending(&config, "eu"));
        assert!(!request_pending(&config, "us"));
        assert!(!request_pending(&config, "ap"));
    }

    #[test]
    fn region_request_arguments_are_checked() {
        assert_eq!(region_request(None, None, true), Ok(None));
        assert_eq!(
            region_request(Some("eu"), None, false),
            Ok(Some(json!({ "region": "eu" })))
        );
        assert_eq!(
            region_request(Some("eu"), Some("closer"), false),
            Ok(Some(json!({ "region": "eu", "reason": "closer" })))
        );
        let long = "a".repeat(501);
        let fine = "é".repeat(500);
        assert!(region_request(Some("eu"), Some(&fine), false).is_ok());
        for (region, reason, withdraw) in [
            (Some("eu"), None, true),
            (None, Some("x"), true),
            (None, None, false),
            (Some("EU"), None, false),
            (Some("eu"), Some(long.as_str()), false),
        ] {
            assert!(region_request(region, reason, withdraw).is_err());
        }
    }
}
