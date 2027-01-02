//! `GET` / `PUT /v1/mesh`: the managed mesh networks a node agent runs on
//! this node (`docs/architecture/mesh-status.md`, "节点程序管理 API").
//!
//! The node program installs an [`outbound_mesh::status::MeshControl`] with
//! [`crate::Node::with_mesh`]; without one the kernel does not list `mesh`
//! in its features and both endpoints answer 404.
//!
//! `PUT` takes `{"networks": [MeshConfig + "tag"]}`: each item is the
//! network's `config_version` 1 config (`docs/architecture/mesh-module.md`)
//! with a `tag` of `mesh-<region code>` beside it. The list replaces the
//! running networks as a whole; `{"networks": []}` stops them all. A border
//! node's body also carries a top-level `backbone` section
//! (`docs/protocols/intranet-mesh-appendix.md` B) whose `region` names one
//! of the networks by its tag `mesh-<region>`; without it the backbone
//! stops. A top-level `region` object (appendix D.9.1: current region,
//! directory, probe responder) is taken only when the mesh lists
//! `mesh_region_probe`; its `current` must name one of the networks. A
//! network's `region_request` (D.7 item 3: the panel's answer to this
//! node's region change request) is taken only when the mesh lists
//! `mesh_region_request_state`; a pending one holds back the region change
//! suggestion. One
//! invalid item refuses the whole body with 400 and nothing
//! changes. Neither the network secret nor a backbone link parameter ever
//! appears in an answer: refusals name the item or field and the rule, not
//! the values.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use outbound_mesh::address_allocations::FEATURE as ADDRESS_ALLOCATIONS_FEATURE;
use outbound_mesh::backbone::BackboneConfig;
use outbound_mesh::legacy_forwarding::wire::{self as forwarding_wire, DecodedPair};
use outbound_mesh::region::directory::RegionSection;
use outbound_mesh::region::request::RegionRequest;
use outbound_mesh::status::{
    has_bidirectional_config, valid_tag, ApplyError, ManagedBackbone, ManagedNetwork,
    ManagedStatus, MeshControl, OverrideError, SubnetRoute, BIDIRECTIONAL_FEATURE,
    BIDIRECTIONAL_UNSUPPORTED, MAX_MANAGED_NETWORKS, TAG_PREFIX,
};
use outbound_mesh::{IpNet, MeshConfig};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Map, Value};

use crate::NodeError;

mod forwarding;
#[cfg(feature = "mesh-native")]
mod native;
#[cfg(feature = "mesh-native")]
pub(crate) use native::NativeRoute;

/// The feature a mesh lists when it takes a `backbone` section.
pub const BACKBONE_FEATURE: &str = "mesh_backbone";

/// The refusal of a `backbone` section on a mesh that does not list
/// [`BACKBONE_FEATURE`].
pub const BACKBONE_DISABLED: &str = "backbone_disabled";

/// The field that would open the waypoint code (spec §17.2): a custom path,
/// or relaying as a waypoint for others.
pub fn waypoint_field(settings: &outbound_mesh::MeshSettings) -> Option<&'static str> {
    if !settings.paths.is_empty() {
        Some("routing.paths")
    } else if settings.waypoint_relay {
        Some("node.waypoint_relay")
    } else {
        None
    }
}

/// Listed only while host groups are enabled (`mesh_host_groups` in the node
/// configuration, on by default since kernel 0.4.0).
pub const HOST_GROUPS_FEATURE: &str = "mesh_host_groups";

/// The refusal of a body whose networks carry `host_groups` while host
/// groups are off.
pub const HOST_GROUPS_DISABLED: &str = "host_groups_disabled";

/// Listed only while custom paths are enabled (`mesh_paths` in the node
/// configuration, on by default since kernel 0.4.0).
pub const PATHS_FEATURE: &str = "mesh_paths";

/// The refusal of a body with `routing.paths` while custom paths are off.
pub const PATHS_DISABLED: &str = "paths_disabled";

/// Listed by a build with the `profile-auto-address` feature: a user-added
/// network may leave `node.address` empty (spec section 15.10.3).
#[cfg(feature = "profile-auto-address")]
pub const AUTO_ADDRESS_FEATURE: &str = "mesh_auto_address";

/// `features` and, in a build with the `profile-auto-address` feature,
/// [`AUTO_ADDRESS_FEATURE`].
#[cfg(feature = "profile-auto-address")]
fn with_auto_address(mut features: Vec<&'static str>) -> Vec<&'static str> {
    if !features.contains(&AUTO_ADDRESS_FEATURE) {
        features.push(AUTO_ADDRESS_FEATURE);
    }
    features
}

#[cfg(not(feature = "profile-auto-address"))]
fn with_auto_address(features: Vec<&'static str>) -> Vec<&'static str> {
    features
}

/// The installed mesh, with the lock that keeps `PUT`s one at a time.
pub(crate) struct Mesh {
    control: Arc<dyn MeshControl>,
    /// `true` once [`Mesh::stop_all`] ran: no `PUT` starts networks again.
    apply: tokio::sync::Mutex<bool>,
}

impl Mesh {
    pub(crate) fn new(control: Arc<dyn MeshControl>) -> Self {
        Self {
            control,
            apply: tokio::sync::Mutex::new(false),
        }
    }

    /// The mesh's own features and, in a build with `mesh-native` whose mesh
    /// has a native plane, `mesh_native_protocol_v1`.
    pub(crate) fn features(&self) -> Vec<&'static str> {
        #[allow(unused_mut)]
        let mut features = with_auto_address(self.control.features());
        #[cfg(feature = "mesh-native")]
        if self.control.native().is_some() {
            features.push(outbound_mesh::control_device::NATIVE_PROTOCOL_FEATURE);
        }
        features
    }

    /// Without [`REGION_FEATURE`] listed (`mesh_regions` off) the answer
    /// has no `region_probe`, whatever the mesh reports.
    pub(crate) fn status(&self) -> ManagedStatus {
        self.gated(self.control.status())
    }

    fn gated(&self, mut status: ManagedStatus) -> ManagedStatus {
        if !self.features().contains(&REGION_FEATURE) {
            status.region_probe = None;
        }
        status
    }

    /// Parses and saves a `PUT /v1/mesh/subnet_route` body; answers the
    /// status after it. One at a time with `PUT /v1/mesh`.
    pub(crate) async fn set_subnet_route(&self, body: &[u8]) -> Result<ManagedStatus, NodeError> {
        let (tag, subnet, route) = parse_subnet_route(body).map_err(NodeError::Mesh)?;
        let _one_at_a_time = self.apply.lock().await;
        self.control
            .set_subnet_route(tag, subnet, route)
            .await
            .map_err(|error| match error {
                OverrideError::UnknownNetwork => NodeError::NotFound,
                OverrideError::Invalid(message) => NodeError::Mesh(message),
                OverrideError::Failed(message) => NodeError::MeshFailed(message),
            })?;
        Ok(self.status())
    }

    /// Parses, validates and applies a `PUT /v1/mesh` body.
    pub(crate) async fn apply(
        &self,
        body: &[u8],
        management_authorized: bool,
    ) -> Result<ManagedStatus, NodeError> {
        // A node that does not list the backbone never becomes a border
        // node: the whole body is refused and nothing changes. This looks at
        // the raw body before `parse`, so an invalid backbone section is
        // still refused as disabled, not as a validation error. The switch
        // is fixed when the node is built, so reading `features()` here,
        // before taking the PUT lock, is not a race; `ManagedMesh::apply`
        // checks its own `backbone_enabled` again. If the switch ever
        // becomes changeable at runtime, both gates must read the same
        // state under the PUT lock.
        let features = self.features();
        let backbone_off = !features.contains(&BACKBONE_FEATURE);
        if backbone_off {
            if let Ok(object) = serde_json::from_slice::<BTreeMap<String, &RawValue>>(body) {
                if object
                    .get("backbone")
                    .is_some_and(|value| value.get() != "null")
                {
                    return Err(NodeError::Mesh(format!(
                        "{BACKBONE_DISABLED}: backbone: this node does not run a backbone ({BACKBONE_FEATURE} is not listed)"
                    )));
                }
            }
        }
        let bidirectional =
            features.contains(&PATHS_FEATURE) && features.contains(&BIDIRECTIONAL_FEATURE);
        let request = parse_with_bidirectional(body, bidirectional).map_err(NodeError::Mesh)?;
        if !request.legacy_forwarding.is_empty() {
            if !management_authorized {
                return Err(NodeError::Mesh(
                    "legacy_forwarding: authenticated management request required".into(),
                ));
            }
            if !features.contains(&forwarding_wire::FEATURE) {
                return Err(NodeError::Mesh(
                    "legacy_forwarding_disabled: forwarding is unavailable on this build".into(),
                ));
            }
        }
        // Defense in depth: the same refusal on the parsed request.
        if request.backbone.is_some() && backbone_off {
            return Err(NodeError::Mesh(format!(
                "{BACKBONE_DISABLED}: backbone: this node does not run a backbone ({BACKBONE_FEATURE} is not listed)"
            )));
        }
        if !features.contains(&ADDRESS_ALLOCATIONS_FEATURE) {
            if let Some(index) = request
                .networks
                .iter()
                .position(|network| network.settings.address_allocations.is_some())
            {
                return Err(NodeError::Mesh(format!(
                    "networks[{index}].address_allocations: {ADDRESS_ALLOCATIONS_FEATURE} is not listed"
                )));
            }
        }
        // Likewise for custom paths: a node that does not list them takes
        // neither `routing.paths` nor `node.waypoint_relay`, so the waypoint
        // code stays closed to the network; the running networks stay as
        // they are.
        if !features.contains(&PATHS_FEATURE) {
            if let Some(field) = request
                .networks
                .iter()
                .find_map(|network| waypoint_field(&network.settings))
            {
                return Err(NodeError::Mesh(format!(
                    "{PATHS_DISABLED}: {field}: this node does not apply custom paths ({PATHS_FEATURE} is not listed)"
                )));
            }
        }
        // And for host groups: a node that does not list them takes no
        // network with a non-empty `host_groups`, so no group range is
        // advertised, routed or answered in DNS.
        if !features.contains(&HOST_GROUPS_FEATURE) {
            if let Some(index) = request
                .networks
                .iter()
                .position(|network| !network.settings.host_groups.is_empty())
            {
                return Err(NodeError::Mesh(format!(
                    "{HOST_GROUPS_DISABLED}: networks[{index}].host_groups: this node does not apply host groups ({HOST_GROUPS_FEATURE} is not listed)"
                )));
            }
        }
        // And for regions: a node that does not list them takes no
        // `region` object (not even `null`), so neither the measurement
        // nor the probe responder starts; the running networks stay.
        let region = match request.region {
            Some(_) if !features.contains(&REGION_FEATURE) => {
                return Err(NodeError::Mesh(format!(
                    "{REGIONS_DISABLED}: region: this node does not run regions ({REGION_FEATURE} is not listed)"
                )))
            }
            region => region,
        };
        // A network's `region_request` (not even `null`) likewise needs its
        // feature, which the same switch lists.
        if let Some(index) = request.region_request_at {
            if !features.contains(&REGION_REQUEST_FEATURE) {
                return Err(NodeError::Mesh(format!(
                    "{REGIONS_DISABLED}: networks[{index}].region_request: this node does not take region request states ({REGION_REQUEST_FEATURE} is not listed)"
                )));
            }
        }
        #[cfg(feature = "mesh-native")]
        self.check_native(&request.native)?;
        let stopped = self.apply.lock().await;
        if *stopped {
            return Err(NodeError::MeshFailed("the node is shutting down".into()));
        }
        #[cfg(feature = "mesh-native")]
        if let Some(native) = self.control.native() {
            native.set_sections(request.native);
        }
        let status = self
            .control
            .apply_with_legacy_forwarding(
                request.networks,
                request.backbone,
                request.legacy_forwarding,
            )
            .await
            .map_err(|error| match error {
                ApplyError::Invalid(message) => NodeError::Mesh(message),
                ApplyError::Failed(message) => NodeError::MeshFailed(message),
            })?;
        if !self.features().contains(&REGION_FEATURE) {
            return Ok(self.gated(status));
        }
        self.control.set_region(region.flatten()).await;
        Ok(self.status())
    }

    /// Stops every network for good, as the node program shuts down: each
    /// first withdraws its subnet advertisements and closes a few seconds
    /// later (spec §15.7 rule 6). Later `PUT`s are refused.
    pub(crate) async fn stop_all(&self) {
        let mut stopped = self.apply.lock().await;
        *stopped = true;
        let _ = self
            .control
            .apply_with_legacy_forwarding(Vec::new(), None, Vec::new())
            .await;
        // The measurement task and the border responder end with the node.
        if self.features().contains(&REGION_FEATURE) {
            self.control.set_region(None).await;
        }
    }
}

/// The feature that makes the top-level `region` object acceptable. Listed
/// only while regions are enabled (`mesh_regions` in the node
/// configuration, on by default since kernel 0.4.0).
pub use outbound_mesh::control_device::REGION_PROBE_FEATURE as REGION_FEATURE;

/// The feature that makes a network's `region_request` acceptable
/// (appendix D.7 item 3). Listed with [`REGION_FEATURE`], under the same
/// switch.
pub use outbound_mesh::control_device::REGION_REQUEST_FEATURE;

/// The refusal of a top-level `region` object, or of a network's
/// `region_request`, while regions are off.
pub const REGIONS_DISABLED: &str = "regions_disabled";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubnetRouteBody {
    tag: String,
    cidr: String,
    route: SubnetRoute,
}

/// Validates a `PUT /v1/mesh/subnet_route` body.
pub fn parse_subnet_route(body: &[u8]) -> Result<(String, IpNet, SubnetRoute), String> {
    let body: SubnetRouteBody = serde_json::from_slice(body)
        .map_err(|error| format!("invalid request body: {}", describe(&error)))?;
    if !valid_tag(&body.tag) {
        return Err("tag must be mesh-<region code>".to_owned());
    }
    let subnet = Some(&body.cidr)
        .filter(|cidr| cidr.contains('/'))
        .and_then(|cidr| IpNet::parse(cidr))
        .filter(|net| net.prefix() > 0)
        .ok_or_else(|| "cidr must be a network such as 192.168.10.0/24".to_owned())?;
    Ok((body.tag, subnet.trunc(), body.route))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PutBody<'a> {
    networks: Vec<Map<String, Value>>,
    #[serde(default)]
    backbone: Option<Value>,
    /// `Some(Value::Null)` for `"region": null`, unlike a missing key.
    #[serde(default, deserialize_with = "present")]
    region: Option<Value>,
    #[serde(borrow)]
    legacy_forwarding: Option<&'a RawValue>,
}

fn present<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

/// A validated `PUT /v1/mesh` body.
pub struct MeshRequest {
    pub networks: Vec<ManagedNetwork>,
    /// The border node's backbone; `None` when the body has none.
    pub backbone: Option<ManagedBackbone>,
    /// The `region` object: `None` when the body has no such key,
    /// `Some(None)` for `null`. Its `request_pending` is set when the
    /// network of the current region carries a pending `region_request`.
    pub region: Option<Option<RegionSection>>,
    /// The index of the first network with a `region_request` key (`null`
    /// included); `None` when no network has one.
    pub region_request_at: Option<usize>,
    /// Checked declarations for this full replacement. Empty represents
    /// omission, null or an explicit empty replacement.
    pub legacy_forwarding: Vec<DecodedPair>,
    /// The `native` sections, by tag.
    #[cfg(feature = "mesh-native")]
    pub native: BTreeMap<String, outbound_mesh::native_control::NativeSection>,
}

/// Validates a `PUT /v1/mesh` body: every item, unique tags and unique
/// network names, and the `backbone` section with its region network.
/// Error messages carry no values from the body.
pub fn parse(body: &[u8]) -> Result<MeshRequest, String> {
    parse_with_bidirectional(body, false)
}

fn parse_with_bidirectional(body: &[u8], bidirectional: bool) -> Result<MeshRequest, String> {
    let raw = body;
    let body: PutBody<'_> = serde_json::from_slice(raw)
        .map_err(|error| format!("invalid request body: {}", describe(&error)))?;
    if body
        .legacy_forwarding
        .is_some_and(|section| section.get().len() > forwarding_wire::MAX_BYTES)
    {
        return Err("legacy_forwarding: section exceeds 64 KiB".into());
    }
    if body.networks.len() > MAX_MANAGED_NETWORKS {
        return Err(format!(
            "at most {MAX_MANAGED_NETWORKS} mesh networks are allowed"
        ));
    }
    // 同名父字段可能覆盖整段授权，不能根据转换后的字段决定是否检查。
    forwarding::require_unique_keys(raw).map_err(|_| {
        if body.legacy_forwarding.is_some() {
            "legacy_forwarding: network settings must have unique keys"
        } else {
            "组网请求中的字段名不得重复"
        }
    })?;
    if !bidirectional && body.networks.iter().any(has_bidirectional_config) {
        return Err(BIDIRECTIONAL_UNSUPPORTED.into());
    }
    let mut tags = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut declared = BTreeMap::new();
    let mut networks = Vec::with_capacity(body.networks.len());
    let mut region_request_at = None;
    let mut pending = BTreeSet::new();
    #[cfg(feature = "mesh-native")]
    let mut native_sections = BTreeMap::new();
    for (index, mut item) in body.networks.into_iter().enumerate() {
        let tag = match item.remove("tag") {
            Some(Value::String(tag)) if valid_tag(&tag) => tag,
            _ => {
                return Err(format!(
                    "networks[{index}]: tag must be mesh-<region code> (2-16 lowercase letters, digits or '-', starting with a letter)"
                ))
            }
        };
        if !tags.insert(tag.clone()) {
            return Err(format!("networks[{index}]: tag {tag} is used twice"));
        }
        if body.legacy_forwarding.is_some() {
            if let Some(kind) = forwarding::declared_kind(&item) {
                declared.insert(tag.clone(), kind);
            }
        }
        // Not part of the network's configuration: it never changes how
        // the network runs.
        if let Some(value) = item.remove("region_request") {
            region_request_at.get_or_insert(index);
            let at = format!("networks[{index}].region_request");
            let request =
                RegionRequest::from_value(&value, &at).map_err(|error| error.to_string())?;
            if request.is_some_and(|request| request.pending()) {
                pending.insert(tag.clone());
            }
        }
        #[cfg(feature = "mesh-native")]
        if let Some(section) = native::take_section(&mut item, index)? {
            native_sections.insert(tag.clone(), section);
        }
        let config: MeshConfig = serde_json::from_value(Value::Object(item))
            .map_err(|error| format!("networks[{index}] ({tag}): {}", describe(&error)))?;
        // Takes the empty address of an automatic network only in a build
        // with the `profile-auto-address` feature.
        let settings = config
            .validate_host()
            .map_err(|reason| format!("networks[{index}] ({tag}): {reason}"))?;
        if !names.insert(settings.network_name.clone()) {
            return Err(format!(
                "networks[{index}] ({tag}): network.name is used by another network"
            ));
        }
        networks.push(ManagedNetwork { tag, settings });
    }
    let backbone = match body.backbone {
        None | Some(Value::Null) => None,
        Some(value) => Some(parse_backbone(value, &tags)?),
    };
    let region = match body.region {
        None => None,
        Some(value) => {
            let tags: Vec<&str> = tags.iter().map(String::as_str).collect();
            let mut section =
                RegionSection::from_value(&value, &tags).map_err(|error| error.to_string())?;
            if let Some(section) = &mut section {
                section.request_pending = section
                    .current
                    .as_ref()
                    .is_some_and(|code| pending.contains(&format!("{TAG_PREFIX}{code}")));
            }
            Some(section)
        }
    };
    let legacy_forwarding = match body.legacy_forwarding {
        None => Vec::new(),
        Some(section) => forwarding_wire::decode(section.get(), &networks, &declared)
            .map_err(|reason| format!("legacy_forwarding: {reason}"))?,
    };
    Ok(MeshRequest {
        networks,
        backbone,
        region,
        region_request_at,
        legacy_forwarding,
        #[cfg(feature = "mesh-native")]
        native: native_sections,
    })
}

/// The `backbone` section: its own rules (appendix B) and a network tagged
/// `mesh-<region>` in the same body.
fn parse_backbone(value: Value, tags: &BTreeSet<String>) -> Result<ManagedBackbone, String> {
    let config: BackboneConfig =
        serde_json::from_value(value).map_err(|error| format!("backbone: {}", describe(&error)))?;
    let settings = config.validate().map_err(|error| error.to_string())?;
    if !tags.contains(&format!("{TAG_PREFIX}{}", settings.region)) {
        return Err(
            "backbone.region: networks must hold the region network, tagged mesh-<region>".into(),
        );
    }
    Ok(ManagedBackbone {
        links: config.links(),
        settings,
    })
}

/// A JSON error without the offending value: a mistyped secret must not be
/// echoed. Field names and syntax positions are safe; everything else gets
/// a fixed text.
fn describe(error: &serde_json::Error) -> String {
    let text = error.to_string();
    // Not "unknown variant": it repeats the value, which may be a secret
    // written into the wrong field.
    let names_only = ["unknown field", "missing field", "duplicate field"]
        .iter()
        .any(|prefix| text.starts_with(prefix));
    if names_only || error.is_syntax() || error.is_eof() {
        text
    } else if error.line() > 0 {
        format!(
            "a value has the wrong type or is out of range at line {} column {}",
            error.line(),
            error.column()
        )
    } else {
        "a value has the wrong type or is out of range".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SECRET: &str = "s3cret-value-never-echoed";

    #[test]
    fn a_subnet_route_body_is_checked() {
        let parse = |value: Value| parse_subnet_route(value.to_string().as_bytes());
        let (tag, subnet, route) =
            parse(json!({"tag": "mesh-cn", "cidr": "192.168.10.7/24", "route": "mesh"})).unwrap();
        assert_eq!(tag, "mesh-cn");
        assert_eq!(subnet, IpNet::parse("192.168.10.0/24").unwrap());
        assert_eq!(route, SubnetRoute::Mesh);
        assert_eq!(
            parse(json!({"tag": "mesh-cn", "cidr": "fd00::/64", "route": "local"}))
                .unwrap()
                .2,
            SubnetRoute::Local
        );
        for bad in [
            json!({"tag": "cn", "cidr": "192.168.10.0/24", "route": "mesh"}),
            json!({"tag": "mesh-cn", "cidr": "192.168.10.0", "route": "mesh"}),
            json!({"tag": "mesh-cn", "cidr": "0.0.0.0/0", "route": "mesh"}),
            json!({"tag": "mesh-cn", "cidr": "192.168.10.0/24", "route": "both"}),
            json!({"tag": "mesh-cn", "cidr": "192.168.10.0/24"}),
            json!({"tag": "mesh-cn", "cidr": "192.168.10.0/24", "route": "mesh", "x": 1}),
        ] {
            assert!(parse(bad.clone()).is_err(), "{bad}");
        }
    }

    fn network(tag: &str, name: &str) -> Value {
        json!({
            "tag": tag,
            "config_version": 1,
            "network": {"name": name, "secret": SECRET},
            "node": {"address": "10.150.0.5/16", "role": "full", "listen": [{"transport": "tcp", "port": 11010}]},
            "peers": [{"server": "203.0.113.10", "port": 11010, "transport": "tcp"}]
        })
    }

    /// The empty `node.address` of a user-added network (automatic address)
    /// is taken only by a build with the `profile-auto-address` feature; a
    /// fixed address is taken by every build.
    #[test]
    fn an_empty_address_follows_the_release_gate() {
        let item = json!({
            "tag": "mesh-aa",
            "config_version": 1,
            "network": {"name": "willow", "secret": SECRET, "kind": "legacy"},
            "node": {"address": "", "role": "access", "instance_id": "device-1"},
            "peers": [{"server": "203.0.113.10", "port": 11010, "transport": "tcp"}]
        });
        let body = json!({"networks": [item]}).to_string();
        assert_eq!(
            parse(body.as_bytes()).is_ok(),
            cfg!(feature = "profile-auto-address")
        );
        let fixed = json!({"networks": [network("mesh-aa", "willow")]}).to_string();
        assert!(parse(fixed.as_bytes()).is_ok());
    }

    #[test]
    fn duplicate_waypoint_fields_are_rejected_before_applying_a_replacement() {
        let mut item = network("mesh-aa", "willow");
        item["node"]["bidirectional_waypoint"] = json!({"enabled": false, "grants": []});
        let body = json!({"networks": [item]}).to_string();
        assert!(parse_with_bidirectional(body.as_bytes(), true).is_ok());
        let duplicate = body.replace(r#""grants":[]"#, r#""grants":[{}],"grants":[]"#);
        let error = parse_with_bidirectional(duplicate.as_bytes(), true)
            .err()
            .unwrap();
        assert_eq!(error, "组网请求中的字段名不得重复");
    }

    fn put_region(networks: Vec<Value>, region: Value) -> Result<MeshRequest, String> {
        parse(&serde_json::to_vec(&json!({ "networks": networks, "region": region })).unwrap())
    }

    #[test]
    fn takes_a_region_object_with_its_current_network() {
        let directory = json!({ "version": 1, "preferred": null, "regions": [] });
        let request = put_region(
            vec![network("mesh-eu", "eu")],
            json!({ "current": "eu", "basis": "latency", "directory": directory }),
        )
        .unwrap();
        let region = request.region.expect("present").expect("not null");
        assert_eq!(region.current.as_deref(), Some("eu"));
        assert!(region.directory.is_some());
        let request = put_region(vec![], Value::Null).unwrap();
        assert_eq!(request.region, Some(None));
        assert!(parse(br#"{"networks": []}"#).unwrap().region.is_none());
        let error = match put_region(
            vec![network("mesh-ap", "ap")],
            json!({ "current": "eu", "basis": "admin" }),
        ) {
            Err(error) => error,
            Ok(_) => panic!("accepted"),
        };
        assert!(error.starts_with("region.current"), "{error}");
        let error = match put_region(
            vec![],
            json!({ "current": null, "basis": null, "secret": SECRET }),
        ) {
            Err(error) => error,
            Ok(_) => panic!("accepted"),
        };
        assert!(!error.contains(SECRET), "{error}");
    }

    fn put(networks: Vec<Value>) -> Result<Vec<ManagedNetwork>, String> {
        parse(&serde_json::to_vec(&json!({ "networks": networks })).unwrap())
            .map(|request| request.networks)
    }

    fn backbone() -> Value {
        json!({
            "id": 11,
            "region": "eu",
            "members": [
                { "id": 11, "region": "eu", "link": { "kind": "k" } },
                { "id": 21, "region": "ap", "link": { "kind": "k", "params": { "key": SECRET } } }
            ]
        })
    }

    fn put_with(networks: Vec<Value>, backbone: Value) -> Result<MeshRequest, String> {
        parse(&serde_json::to_vec(&json!({ "networks": networks, "backbone": backbone })).unwrap())
    }

    /// The refusal of a body that must be refused. (`ManagedNetwork` has
    /// no `Debug`: it holds the secret, so `unwrap_err` is not available.)
    fn refused(networks: Vec<Value>) -> String {
        match put(networks) {
            Ok(_) => panic!("the body was accepted"),
            Err(error) => error,
        }
    }

    #[test]
    fn takes_the_dns_section() {
        let mut item = network("mesh-cn", "mesh-cn");
        item["dns"] = json!({
            "enabled": true,
            "names": [
                {"name": "web.cn", "address": "10.150.0.7"},
                {"name": "pub.cn", "address": "8.8.8.8"}
            ],
            "resolver_address": "10.150.255.254"
        });
        let networks = put(vec![item]).unwrap();
        let dns = &networks[0].settings.dns;
        assert!(dns.enabled);
        assert_eq!(dns.names.len(), 1);
        assert_eq!(dns.refused.len(), 1);
        assert_eq!(
            dns.resolver_address,
            Some("10.150.255.254".parse().unwrap())
        );
    }

    #[test]
    fn takes_several_networks_in_order() {
        let networks = put(vec![
            network("mesh-cn", "mesh-cn"),
            network("mesh-eu", "mesh-eu"),
        ])
        .unwrap();
        let tags: Vec<_> = networks.iter().map(|n| n.tag.as_str()).collect();
        assert_eq!(tags, ["mesh-cn", "mesh-eu"]);
        assert_eq!(networks[1].settings.network_name, "mesh-eu");
    }

    #[test]
    fn an_empty_list_stops_everything() {
        assert!(put(Vec::new()).unwrap().is_empty());
    }

    #[test]
    fn refuses_a_missing_or_malformed_tag() {
        let mut untagged = network("mesh-cn", "a");
        untagged.as_object_mut().unwrap().remove("tag");
        assert!(refused(vec![untagged]).contains("networks[0]: tag"));
        for tag in [json!("cn"), json!("mesh-CN"), json!(7), json!("")] {
            let mut item = network("mesh-cn", "a");
            item["tag"] = tag;
            assert!(put(vec![item]).is_err());
        }
    }

    #[test]
    fn refuses_duplicate_tags_and_names() {
        let error = refused(vec![network("mesh-cn", "a"), network("mesh-cn", "b")]);
        assert!(error.starts_with("networks[1]"), "{error}");
        let error = refused(vec![network("mesh-cn", "a"), network("mesh-eu", "a")]);
        assert!(error.contains("network.name"), "{error}");
    }

    #[test]
    fn refuses_unknown_fields_and_invalid_configs() {
        let mut item = network("mesh-cn", "a");
        item["not_a_field"] = json!([]);
        assert!(refused(vec![item]).contains("unknown field"));
        let mut item = network("mesh-cn", "a");
        item["dns"] = json!({"enabled": true, "other": 1});
        assert!(refused(vec![item]).contains("unknown field"));
        // A bad suffix refuses the whole body; a bad name entry does not.
        let mut item = network("mesh-cn", "a");
        item["dns"] = json!({"enabled": true, "suffix": "example.com"});
        assert!(refused(vec![item]).contains("dns suffix"));
        let mut item = network("mesh-cn", "a");
        item["config_version"] = json!(2);
        assert!(put(vec![item]).is_err());
        assert!(parse(br#"{"networks": [], "extra": 1}"#).is_err());
        assert!(parse(b"{}").is_err());
        assert!(parse(b"not json").is_err());
    }

    #[test]
    fn refuses_too_many_networks() {
        let networks = (0..=MAX_MANAGED_NETWORKS)
            .map(|i| network(&format!("mesh-r{i}"), &format!("n{i}")))
            .collect();
        assert!(refused(networks).contains("at most"));
    }

    #[test]
    fn refusals_never_echo_the_secret() {
        // A secret of the wrong type, a secret next to an invalid field, and
        // an empty network name: none of the answers may carry the value.
        let mut wrong_type = network("mesh-cn", "a");
        wrong_type["network"]["secret"] = json!([SECRET]);
        let mut bad_cipher = network("mesh-cn", "a");
        bad_cipher["network"]["cipher"] = json!(SECRET);
        let empty_name = network("mesh-cn", "");
        for item in [wrong_type, bad_cipher, empty_name] {
            let error = refused(vec![item]);
            assert!(!error.contains(SECRET), "{error}");
        }
        let mut tag_as_secret = network("mesh-cn", "a");
        tag_as_secret["tag"] = json!(SECRET);
        assert!(!refused(vec![tag_as_secret]).contains(SECRET));
    }

    #[test]
    fn takes_a_backbone_with_its_region_network() {
        let request = put_with(vec![network("mesh-eu", "eu")], backbone()).unwrap();
        let backbone = request.backbone.expect("backbone");
        assert_eq!(backbone.settings.id, 11);
        assert_eq!(backbone.links[1].0, 21);
        assert_eq!(backbone.links[1].1.params["key"], SECRET);
        assert!(put_with(vec![network("mesh-eu", "eu")], Value::Null)
            .unwrap()
            .backbone
            .is_none());
        assert!(put(vec![network("mesh-eu", "eu")]).is_ok());
    }

    #[test]
    fn refuses_a_backbone_without_its_region_network_or_with_bad_fields() {
        let error = match put_with(vec![network("mesh-ap", "ap")], backbone()) {
            Ok(_) => panic!("accepted"),
            Err(error) => error,
        };
        assert!(error.starts_with("backbone.region"), "{error}");

        let mut extra = backbone();
        extra["members"][1]["link"]["secret"] = json!(SECRET);
        let mut wrong_type = backbone();
        wrong_type["members"][1]["link"]["kind"] = json!([SECRET]);
        let mut bad_region = backbone();
        bad_region["region"] = json!("EU");
        for (body, path) in [
            (extra, "backbone"),
            (wrong_type, "backbone"),
            (bad_region, "backbone.region"),
        ] {
            let error = match put_with(vec![network("mesh-eu", "eu")], body) {
                Ok(_) => panic!("accepted"),
                Err(error) => error,
            };
            assert!(error.starts_with(path), "{error}");
            assert!(!error.contains(SECRET), "{error}");
        }
    }
}
