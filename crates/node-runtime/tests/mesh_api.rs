//! `GET` / `PUT /v1/mesh` the way a node agent uses them (networkcore issue
//! #300), against a stand-in for the mesh: the feature flag, whole-body
//! replacement, refusal of invalid bodies without applying anything, and no
//! secret in any answer. Peer addresses are documentation addresses only.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use node_runtime::{api, default_registry, Node};
use outbound_mesh::legacy_forwarding::wire::{DecodedPair, FEATURE as LEGACY_FORWARDING_FEATURE};
use outbound_mesh::status::{
    Alert, AlertCode, ApplyError, BoxFuture, ManagedBackbone, ManagedNetwork, ManagedNetworkStatus,
    ManagedPeer, ManagedStatus, MeshControl, RegionProbeStatus,
};
use outbound_mesh::IpNet;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TIMEOUT: Duration = Duration::from_secs(10);
const TOKEN: &str = "test-token";
const SECRET: &str = "region-secret-never-answered";
const INSTANCE_ID: &str = "2f6d7c1e-0b8a-4c55-9e0e-6a1f3b9d2c10";

/// Runs what it is given: every network starts, except one whose network
/// name is `refuse`, which is reported as refused to start. Records every
/// applied list (tags and secrets) so tests can tell what reached the mesh.
#[derive(Default)]
struct FakeMesh {
    running: Mutex<ManagedStatus>,
    applied: Mutex<Vec<Vec<(String, String)>>>,
    /// The backbone ID of every applied request, `None` without one.
    backbones: Mutex<Vec<Option<u32>>>,
    /// Does not list `mesh_backbone`, as a node with the backbone off.
    no_backbone: bool,
    /// Lists `mesh_region_probe`, as a node with regions on.
    regions: bool,
    /// Lists `mesh_host_groups`, as a node with host groups on.
    host_groups: bool,
    paths: bool,
    bidirectional: bool,
    applied_waypoints: Mutex<Vec<(bool, usize, bool)>>,
    /// Lists `mesh_address_allocations` when the controller takes evidence.
    address_allocations: bool,
    /// Accepts the legacy forwarding contract.
    legacy_forwarding: bool,
    /// Bridge IDs received together with each replacement.
    forwarding_pairs: Mutex<Vec<Vec<u64>>>,
    /// Reports a `region_probe` whatever it was handed, so that a test can
    /// tell the management API keeps it out while regions are off.
    reports_probe: bool,
    /// Every `set_region` call: whether it carried a region object.
    regions_set: Mutex<Vec<bool>>,
    /// Every `set_region` call with an object: its `request_pending`.
    pending_set: Mutex<Vec<bool>>,
}

impl MeshControl for FakeMesh {
    fn features(&self) -> Vec<&'static str> {
        let mut features = if self.no_backbone {
            vec!["mesh", "mesh_dns"]
        } else {
            vec!["mesh", "mesh_dns", "mesh_backbone"]
        };
        if self.regions {
            features.push("mesh_region_probe");
            features.push("mesh_region_request_state");
        }
        if self.host_groups {
            features.push("mesh_host_groups");
        }
        if self.paths {
            features.push("mesh_paths");
        }
        if self.bidirectional {
            features.push("mesh_path_bidirectional");
        }
        if self.address_allocations {
            features.push("mesh_address_allocations");
        }
        if self.legacy_forwarding {
            features.push(LEGACY_FORWARDING_FEATURE);
        }
        features
    }

    fn status(&self) -> ManagedStatus {
        let mut status = self.running.lock().unwrap().clone();
        if self.reports_probe {
            status.region_probe = Some(RegionProbeStatus::default());
        }
        status
    }

    fn set_region(
        &self,
        region: Option<outbound_mesh::region::directory::RegionSection>,
    ) -> BoxFuture<'_, ()> {
        self.regions_set.lock().unwrap().push(region.is_some());
        if let Some(region) = &region {
            self.pending_set
                .lock()
                .unwrap()
                .push(region.request_pending);
        }
        Box::pin(async {})
    }

    fn apply(
        &self,
        networks: Vec<ManagedNetwork>,
        backbone: Option<ManagedBackbone>,
    ) -> BoxFuture<'_, Result<ManagedStatus, ApplyError>> {
        Box::pin(async move {
            self.backbones
                .lock()
                .unwrap()
                .push(backbone.as_ref().map(|backbone| backbone.settings.id));
            self.applied.lock().unwrap().push(
                networks
                    .iter()
                    .map(|n| (n.tag.clone(), (*n.settings.network_secret).clone()))
                    .collect(),
            );
            for network in &networks {
                let settings = &network.settings;
                let waypoint = &settings.bidirectional_waypoint;
                self.applied_waypoints.lock().unwrap().push((
                    waypoint.enabled,
                    waypoint.grants().len(),
                    settings.paths.iter().any(|path| path.bidirectional),
                ));
            }
            let status = ManagedStatus {
                instance_id: INSTANCE_ID.into(),
                networks: networks.iter().map(network_status).collect(),
                static_keys: Vec::new(),
                backbone: None,
                alerts: Vec::new(),
                region_probe: None,
            };
            *self.running.lock().unwrap() = status.clone();
            Ok(status)
        })
    }

    fn apply_with_legacy_forwarding(
        &self,
        networks: Vec<ManagedNetwork>,
        backbone: Option<ManagedBackbone>,
        pairs: Vec<DecodedPair>,
    ) -> BoxFuture<'_, Result<ManagedStatus, ApplyError>> {
        Box::pin(async move {
            self.forwarding_pairs.lock().unwrap().push(
                pairs
                    .into_iter()
                    .map(|pair| pair.bridge_id.0.get())
                    .collect(),
            );
            self.apply(networks, backbone).await
        })
    }
}

fn network_status(network: &ManagedNetwork) -> ManagedNetworkStatus {
    if network.settings.network_name == "refuse" {
        let mut status = ManagedNetworkStatus::stopped(&network.tag, "tcp port 11010 in use");
        status.alerts.push(Alert {
            code: AlertCode::StartRefused,
            address: None,
            peer: String::new(),
            detail: "tcp port 11010 in use".into(),
        });
        return status;
    }
    ManagedNetworkStatus {
        tag: network.tag.clone(),
        running: true,
        error: String::new(),
        address: Some(network.settings.address),
        forward_secrecy: network.settings.security.has_forward_secrecy(),
        failure: None,
        peers: vec![ManagedPeer {
            address: "10.150.0.1".parse().unwrap(),
            subnets: vec![IpNet::parse("192.168.10.0/24").unwrap()],
            via: Vec::new(),
            hops: 1,
            latency_ms: Some(12),
            forward_secrecy: true,
            path_state: "auto",
            unreachable: None,
        }],
        rejected_advertisements: 0,
        overlaps: Vec::new(),
        alerts: Vec::new(),
        names: Vec::new(),
        refused_names: Vec::new(),
        paths: Vec::new(),
        external_bridge: None,
        host_groups: Vec::new(),
        address_acquisition: None,
    }
}

async fn start_api(mesh: Option<Arc<FakeMesh>>) -> SocketAddr {
    let mut node = Node::new(default_registry(), false);
    if let Some(mesh) = mesh {
        node = node.with_mesh(mesh);
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(api::serve(listener, Arc::new(node), TOKEN.to_owned()));
    addr
}

#[tokio::test]
async fn legacy_forwarding_requires_capability_and_replaces_with_the_networks() {
    let plan: Value =
        serde_json::from_str(include_str!("fixtures/r30-forwarding-v1.json")).unwrap();
    let disabled = Arc::new(FakeMesh::default());
    let api = start_api(Some(disabled.clone())).await;
    let (status, response, _) = call(api, "PUT", "/v1/mesh", Some(plan.clone())).await;
    assert_eq!(status, 400);
    assert!(response.contains("legacy_forwarding_disabled"));
    assert!(disabled.applied.lock().unwrap().is_empty());

    let enabled = Arc::new(FakeMesh {
        legacy_forwarding: true,
        ..FakeMesh::default()
    });
    let local = Node::new(default_registry(), false).with_mesh(enabled.clone());
    let err = local
        .apply_mesh(plan.to_string().as_bytes())
        .await
        .unwrap_err();
    assert!(err
        .to_string()
        .contains("authenticated management request required"));
    assert!(enabled.forwarding_pairs.lock().unwrap().is_empty());
    let api = start_api(Some(enabled.clone())).await;
    let (status, _, _) =
        call_with_token(api, "PUT", "/v1/mesh", Some(plan.clone()), "bad-token").await;
    assert_eq!(status, 401);
    assert!(enabled.forwarding_pairs.lock().unwrap().is_empty());
    let ids = &plan["legacy_forwarding"]["pairs"][0]["bridge_id"];
    let id = ids
        .as_str()
        .unwrap()
        .strip_prefix("bridge-")
        .unwrap()
        .parse::<u64>()
        .unwrap();
    let (status, response, _) = call(api, "PUT", "/v1/mesh", Some(plan)).await;
    assert_eq!(status, 200, "{response}");
    let (status, response, _) = call(api, "PUT", "/v1/mesh", Some(json!({"networks": []}))).await;
    assert_eq!(status, 200, "{response}");
    assert_eq!(
        *enabled.forwarding_pairs.lock().unwrap(),
        [vec![id], vec![]]
    );
}

/// One HTTP request; returns the status, the raw body and the JSON body.
async fn call(
    api: SocketAddr,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (u16, String, Value) {
    call_with_token(api, method, path, body, TOKEN).await
}

async fn call_with_token(
    api: SocketAddr,
    method: &str,
    path: &str,
    body: Option<Value>,
    token: &str,
) -> (u16, String, Value) {
    let body = body.map(|body| body.to_string()).unwrap_or_default();
    call_raw(api, method, path, &body, token).await
}

async fn call_raw(
    api: SocketAddr,
    method: &str,
    path: &str,
    body: &str,
    token: &str,
) -> (u16, String, Value) {
    let mut stream = TcpStream::connect(api).await.unwrap();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: node\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(TIMEOUT, stream.read_to_end(&mut response))
        .await
        .expect("api timed out")
        .unwrap();
    let response = String::from_utf8(response).unwrap();
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, body.to_owned(), serde_json::from_str(body).unwrap())
}

fn network(tag: &str, name: &str, address: &str) -> Value {
    json!({
        "tag": tag,
        "config_version": 1,
        "network": {"name": name, "secret": SECRET, "secure_mode": true, "cipher": "aes-gcm"},
        "node": {
            "address": address,
            "role": "full",
            "listen": [{"transport": "tcp", "port": 11010}, {"transport": "udp", "port": 11010}]
        },
        "peers": [{"server": "203.0.113.10", "port": 11010, "transport": "tcp"}],
        "subnets": {"accept": [], "advertise": []},
        "routing": {"policy": "latency", "paths": []}
    })
}

fn features(status: &Value) -> Vec<String> {
    status["features"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f.as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_forwarding_decode_never_enables_or_applies_a_nonempty_grant() {
    let mesh = Arc::new(FakeMesh::default());
    let api = start_api(Some(mesh.clone())).await;
    let body: Value =
        serde_json::from_str(include_str!("fixtures/r30-forwarding-v1.json")).unwrap();
    let (_, _, status) = call(api, "GET", "/v1/status", None).await;
    assert!(!features(&status).contains(&"mesh_legacy_forwarding_v1".to_owned()));
    let (status, _, _) = call_with_token(api, "PUT", "/v1/mesh", None, "incorrect").await;
    assert_eq!(status, 401);
    assert!(mesh.applied.lock().unwrap().is_empty());

    let mut base = body.clone();
    base.as_object_mut().unwrap().remove("legacy_forwarding");
    for clear in [
        None,
        Some(Value::Null),
        Some(json!({"version":1,"pairs":[]})),
    ] {
        let mut clear_body = base.clone();
        if let Some(clear) = clear {
            clear_body["legacy_forwarding"] = clear;
        }
        let (status, _, response) = call(api, "PUT", "/v1/mesh", Some(clear_body)).await;
        assert_eq!(status, 200, "{response}");
        assert_eq!(response["networks"].as_array().unwrap().len(), 2);
        assert!(response.get("legacy_forwarding").is_none());
    }
    let (status, raw, error) = call(api, "PUT", "/v1/mesh", Some(body)).await;
    assert_eq!(status, 400);
    assert!(error["error"]
        .as_str()
        .unwrap()
        .starts_with("legacy_forwarding_disabled"));
    assert!(!raw.contains("fixture-only"));
    let applied = mesh.applied.lock().unwrap();
    assert_eq!(applied.len(), 3);
    assert!(applied.iter().all(|networks| networks.len() == 2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_mesh_the_kernel_does_not_offer_it() {
    let api = start_api(None).await;
    let (status, _, body) = call(api, "GET", "/v1/status", None).await;
    assert_eq!(status, 200);
    assert!(!features(&body).contains(&"mesh".to_owned()));
    let (status, _, _) = call(api, "GET", "/v1/mesh", None).await;
    assert_eq!(status, 404);
    let put = json!({"networks": [network("mesh-cn", "mesh-cn", "10.150.0.5/16")]});
    let (status, raw, _) = call(api, "PUT", "/v1/mesh", Some(put)).await;
    assert_eq!(status, 404);
    assert!(!raw.contains(SECRET));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_agent_replaces_and_reads_its_networks() {
    let mesh = Arc::new(FakeMesh::default());
    let api = start_api(Some(mesh.clone())).await;

    let (status, _, body) = call(api, "GET", "/v1/status", None).await;
    assert_eq!(status, 200);
    let listed = features(&body);
    assert!(listed.contains(&"mesh".to_owned()));
    assert!(listed.contains(&"mesh_dns".to_owned()));
    assert!(listed.contains(&"qos".to_owned()), "base features stay");

    // A border node: two regions at once, one of which cannot start.
    let put = json!({"networks": [
        network("mesh-cn", "mesh-cn", "10.150.0.5/16"),
        network("mesh-eu", "refuse", "10.151.0.5/16"),
    ]});
    let (status, raw, body) = call(api, "PUT", "/v1/mesh", Some(put)).await;
    assert_eq!(status, 200, "{body}");
    assert!(!raw.contains(SECRET), "the answer carries the secret");
    assert_eq!(body["instance_id"], json!(INSTANCE_ID));
    let cn = &body["networks"][0];
    assert_eq!(cn["tag"], json!("mesh-cn"));
    assert_eq!(cn["running"], json!(true));
    assert_eq!(cn["error"], json!(""));
    assert_eq!(cn["address"], json!("10.150.0.5/16"));
    assert_eq!(cn["forward_secrecy"], json!(true));
    assert_eq!(
        cn["peers"],
        json!([{"address": "10.150.0.1", "subnets": ["192.168.10.0/24"], "via": [], "hops": 1, "latency_ms": 12, "forward_secrecy": true, "path_state": "auto", "unreachable": null}])
    );
    assert_eq!(cn["paths"], json!([]));
    assert_eq!(cn["rejected_advertisements"], json!(0));
    assert_eq!(cn["overlaps"], json!([]));
    let eu = &body["networks"][1];
    assert_eq!(eu["running"], json!(false));
    assert_eq!(eu["alerts"][0]["code"], json!("start_refused"));

    // The secret reached the mesh, and only the mesh.
    assert_eq!(
        mesh.applied.lock().unwrap().last().unwrap(),
        &vec![
            ("mesh-cn".to_owned(), SECRET.to_owned()),
            ("mesh-eu".to_owned(), SECRET.to_owned())
        ]
    );

    // GET answers the same as the PUT did.
    let (status, raw, got) = call(api, "GET", "/v1/mesh", None).await;
    assert_eq!(status, 200);
    assert!(!raw.contains(SECRET));
    assert_eq!(got, body);

    // An empty list stops everything.
    let (status, _, body) = call(api, "PUT", "/v1/mesh", Some(json!({"networks": []}))).await;
    assert_eq!(status, 200);
    assert_eq!(body["networks"], json!([]));
    assert_eq!(body["instance_id"], json!(INSTANCE_ID));
    assert_eq!(mesh.applied.lock().unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_invalid_network_refuses_the_whole_body() {
    let mesh = Arc::new(FakeMesh::default());
    let api = start_api(Some(mesh.clone())).await;

    let mut bad_address = network("mesh-eu", "mesh-eu", "10.151.0.5/16");
    bad_address["node"]["address"] = json!("not an address");
    let mut bad_cipher = network("mesh-eu", "mesh-eu", "10.151.0.5/16");
    bad_cipher["network"]["cipher"] = json!(SECRET);
    let mut untagged = network("mesh-eu", "mesh-eu", "10.151.0.5/16");
    untagged.as_object_mut().unwrap().remove("tag");
    let bodies = [
        json!({"networks": [network("mesh-cn", "mesh-cn", "10.150.0.5/16"), bad_address]}),
        json!({"networks": [network("mesh-cn", "mesh-cn", "10.150.0.5/16"), bad_cipher]}),
        json!({"networks": [network("mesh-cn", "mesh-cn", "10.150.0.5/16"), untagged]}),
        json!({"networks": [
            network("mesh-cn", "mesh-cn", "10.150.0.5/16"),
            network("mesh-cn", "mesh-eu", "10.151.0.5/16")
        ]}),
        json!({"networks": [network("mesh-cn", "mesh-cn", "10.150.0.5/16")], "takeover": {}}),
        json!({}),
    ];
    for body in bodies {
        let (status, raw, answer) = call(api, "PUT", "/v1/mesh", Some(body)).await;
        assert_eq!(status, 400, "{answer}");
        assert!(answer["error"].is_string());
        assert!(!raw.contains(SECRET), "{raw}");
    }
    assert!(
        mesh.applied.lock().unwrap().is_empty(),
        "a refused body reached the mesh"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn address_allocations_are_applied_only_when_listed_in_features() {
    let mut cn = network("mesh-cn", "mesh-cn", "10.150.0.5/16");
    cn["address_allocations"] = json!({
        "subnet": "10.150.0.0/16", "valid_until": 0,
        "entries": [{"address": "10.150.0.8", "allocated": false}],
    });
    for supported in [false, true] {
        let mesh = Arc::new(FakeMesh {
            address_allocations: supported,
            ..Default::default()
        });
        let api = start_api(Some(mesh.clone())).await;
        let put = json!({"networks": [cn.clone()]});
        let (status, raw, body) = call(api, "PUT", "/v1/mesh", Some(put)).await;
        assert_eq!(
            mesh.applied.lock().unwrap().len(),
            if supported { 1 } else { 0 }
        );
        assert!(!raw.contains(SECRET));
        if supported {
            assert_eq!(status, 200, "{body}");
            assert!(!raw.contains("address_allocations"));
        } else {
            assert_eq!(status, 400, "{body}");
            assert!(raw.contains("mesh_address_allocations"));
            assert!(!raw.contains("10.150.0.8"));
        }
    }
}

fn backbone(region: &str) -> Value {
    json!({
        "id": 11,
        "region": region,
        "members": [
            {"id": 11, "region": region, "link": {"kind": "line"}},
            {"id": 21, "region": "ap", "link": {"kind": "line", "params": {"key": SECRET}}}
        ],
        "policy": {"deny_link": [["cn", "eu"]]}
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_border_node_takes_its_backbone_with_the_region_network() {
    let mesh = Arc::new(FakeMesh::default());
    let api = start_api(Some(mesh.clone())).await;

    // Refused as a whole, without echoing a link parameter: no region
    // network for the backbone, an unknown field, a bad region.
    let mut unknown = backbone("cn");
    unknown["members"][1]["link"]["extra"] = json!(SECRET);
    let mut bad_region = backbone("cn");
    bad_region["region"] = json!("CN");
    for (networks, section) in [
        (
            vec![network("mesh-eu", "mesh-eu", "10.151.0.5/16")],
            backbone("cn"),
        ),
        (
            vec![network("mesh-cn", "mesh-cn", "10.150.0.5/16")],
            unknown,
        ),
        (
            vec![network("mesh-cn", "mesh-cn", "10.150.0.5/16")],
            bad_region,
        ),
    ] {
        let body = json!({"networks": networks, "backbone": section});
        let (status, raw, answer) = call(api, "PUT", "/v1/mesh", Some(body)).await;
        assert_eq!(status, 400, "{answer}");
        assert!(answer["error"].as_str().unwrap().starts_with("backbone"));
        assert!(!raw.contains(SECRET), "{raw}");
    }
    assert!(mesh.backbones.lock().unwrap().is_empty());

    let body = json!({
        "networks": [network("mesh-cn", "mesh-cn", "10.150.0.5/16")],
        "backbone": backbone("cn")
    });
    let (status, raw, answer) = call(api, "PUT", "/v1/mesh", Some(body)).await;
    assert_eq!(status, 200, "{answer}");
    assert!(!raw.contains(SECRET), "{raw}");
    assert_eq!(answer["backbone"], Value::Null);
    let body = json!({"networks": [network("mesh-cn", "mesh-cn", "10.150.0.5/16")]});
    let (status, _, _) = call(api, "PUT", "/v1/mesh", Some(body)).await;
    assert_eq!(status, 200);
    assert_eq!(*mesh.backbones.lock().unwrap(), [Some(11), None]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_region_object_needs_the_region_probe_feature() {
    let mesh = Arc::new(FakeMesh::default());
    let api = start_api(Some(mesh.clone())).await;
    let body = json!({
        "networks": [network("mesh-cn", "mesh-cn", "10.150.0.5/16")],
        "region": { "current": "cn", "basis": "admin", "directory": null }
    });
    let (status, raw, answer) = call(api, "PUT", "/v1/mesh", Some(body)).await;
    assert_eq!(status, 400, "{answer}");
    assert!(
        answer["error"]
            .as_str()
            .unwrap()
            .starts_with("regions_disabled: region"),
        "{answer}"
    );
    assert!(!raw.contains(SECRET), "{raw}");
    assert!(mesh.applied.lock().unwrap().is_empty());
    assert!(mesh.regions_set.lock().unwrap().is_empty());
}

fn grouped(tag: &str, name: &str, address: &str) -> Value {
    let mut network = network(tag, name, address);
    network["host_groups"] = json!([
        {"cidr": "10.127.1.0/24", "gateway": "gw-a", "backup_gateway": "gw-b"}
    ]);
    network
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_with_host_groups_off_refuses_them_and_keeps_its_networks() {
    let mesh = Arc::new(FakeMesh::default());
    let api = start_api(Some(mesh.clone())).await;
    let (_, _, status) = call(api, "GET", "/v1/status", None).await;
    assert!(!features(&status).contains(&"mesh_host_groups".to_owned()));

    let body = json!({"networks": [network("mesh-cn", "mesh-cn", "10.150.0.5/16")]});
    let (status, _, before) = call(api, "PUT", "/v1/mesh", Some(body)).await;
    assert_eq!(status, 200, "{before}");

    // A valid body whose second network carries a group: refused as a
    // whole, nothing reaches the mesh, the running network stays.
    let body = json!({"networks": [
        network("mesh-cn", "mesh-cn", "10.150.0.5/16"),
        grouped("mesh-eu", "mesh-eu", "10.151.0.5/16")
    ]});
    let (status, raw, answer) = call(api, "PUT", "/v1/mesh", Some(body)).await;
    assert_eq!(status, 400, "{answer}");
    assert!(
        answer["error"]
            .as_str()
            .unwrap()
            .starts_with("host_groups_disabled: networks[1].host_groups"),
        "{answer}"
    );
    assert!(!raw.contains(SECRET), "{raw}");
    assert_eq!(mesh.applied.lock().unwrap().len(), 1);
    let (status, _, after) = call(api, "GET", "/v1/mesh", None).await;
    assert_eq!(status, 200);
    assert_eq!(after, before);

    // An empty list is no group: taken.
    let mut empty = network("mesh-cn", "mesh-cn", "10.150.0.5/16");
    empty["host_groups"] = json!([]);
    let (status, _, answer) =
        call(api, "PUT", "/v1/mesh", Some(json!({"networks": [empty]}))).await;
    assert_eq!(status, 200, "{answer}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_with_host_groups_on_takes_them() {
    let mesh = Arc::new(FakeMesh {
        host_groups: true,
        ..FakeMesh::default()
    });
    let api = start_api(Some(mesh.clone())).await;
    let (_, _, status) = call(api, "GET", "/v1/status", None).await;
    assert!(features(&status).contains(&"mesh_host_groups".to_owned()));
    let body = json!({"networks": [grouped("mesh-cn", "mesh-cn", "10.150.0.5/16")]});
    let (status, _, answer) = call(api, "PUT", "/v1/mesh", Some(body)).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(mesh.applied.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_with_regions_off_refuses_the_object_and_gives_no_region_probe() {
    let mesh = Arc::new(FakeMesh {
        reports_probe: true,
        ..FakeMesh::default()
    });
    let api = start_api(Some(mesh.clone())).await;
    let (_, _, status) = call(api, "GET", "/v1/status", None).await;
    assert!(!features(&status).contains(&"mesh_region_probe".to_owned()));

    let body = json!({"networks": [network("mesh-cn", "mesh-cn", "10.150.0.5/16")]});
    let (status, _, before) = call(api, "PUT", "/v1/mesh", Some(body)).await;
    assert_eq!(status, 200, "{before}");
    assert_eq!(before["region_probe"], Value::Null, "{before}");

    // With an object, and with `null`: refused as a whole, nothing reaches
    // the mesh, the running network stays.
    for region in [
        json!({ "current": "cn", "basis": "admin", "directory": null }),
        Value::Null,
    ] {
        let body = json!({
            "networks": [network("mesh-cn", "mesh-cn", "10.150.0.5/16")],
            "region": region
        });
        let (status, raw, answer) = call(api, "PUT", "/v1/mesh", Some(body)).await;
        assert_eq!(status, 400, "{answer}");
        assert!(
            answer["error"]
                .as_str()
                .unwrap()
                .starts_with("regions_disabled"),
            "{answer}"
        );
        assert!(!raw.contains(SECRET), "{raw}");
    }
    assert_eq!(mesh.applied.lock().unwrap().len(), 1);
    assert!(mesh.regions_set.lock().unwrap().is_empty());
    let (status, _, after) = call(api, "GET", "/v1/mesh", None).await;
    assert_eq!(status, 200);
    assert_eq!(after["region_probe"], Value::Null, "{after}");
    assert_eq!(after, before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_with_regions_on_takes_the_object_and_gives_its_region_probe() {
    let mesh = Arc::new(FakeMesh {
        regions: true,
        reports_probe: true,
        ..FakeMesh::default()
    });
    let api = start_api(Some(mesh.clone())).await;
    let (_, _, status) = call(api, "GET", "/v1/status", None).await;
    assert!(features(&status).contains(&"mesh_region_probe".to_owned()));
    let body = json!({
        "networks": [network("mesh-cn", "mesh-cn", "10.150.0.5/16")],
        "region": { "current": "cn", "basis": "admin", "directory": null }
    });
    let (status, _, answer) = call(api, "PUT", "/v1/mesh", Some(body)).await;
    assert_eq!(status, 200, "{answer}");
    assert!(answer["region_probe"].is_object(), "{answer}");
    assert_eq!(*mesh.regions_set.lock().unwrap(), [true]);
    let (_, _, after) = call(api, "GET", "/v1/mesh", None).await;
    assert!(after["region_probe"].is_object(), "{after}");
}

fn requesting(tag: &str, name: &str, address: &str, request: Value) -> Value {
    let mut network = network(tag, name, address);
    network["region_request"] = request;
    network
}

fn request(state: &str) -> Value {
    json!({ "id": "7", "region": "eu", "state": state, "reason": "PRIVATE-REASON", "reject_reason": "" })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_with_regions_off_refuses_a_region_request_and_keeps_its_networks() {
    let mesh = Arc::new(FakeMesh::default());
    let api = start_api(Some(mesh.clone())).await;
    let (_, _, status) = call(api, "GET", "/v1/status", None).await;
    assert!(!features(&status).contains(&"mesh_region_request_state".to_owned()));
    let body = json!({"networks": [network("mesh-cn", "mesh-cn", "10.150.0.5/16")]});
    let (status, _, before) = call(api, "PUT", "/v1/mesh", Some(body)).await;
    assert_eq!(status, 200, "{before}");
    // With a request, and with `null`: refused as a whole.
    for value in [request("pending"), Value::Null] {
        let body = json!({"networks": [
            network("mesh-cn", "mesh-cn", "10.150.0.5/16"),
            requesting("mesh-eu", "mesh-eu", "10.151.0.5/16", value)
        ]});
        let (status, raw, answer) = call(api, "PUT", "/v1/mesh", Some(body)).await;
        assert_eq!(status, 400, "{answer}");
        assert!(
            answer["error"]
                .as_str()
                .unwrap()
                .starts_with("regions_disabled: networks[1].region_request"),
            "{answer}"
        );
        assert!(!raw.contains(SECRET), "{raw}");
        assert!(!raw.contains("PRIVATE-REASON"), "{raw}");
    }
    assert_eq!(mesh.applied.lock().unwrap().len(), 1);
    let (_, _, after) = call(api, "GET", "/v1/mesh", None).await;
    assert_eq!(after, before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pending_request_of_the_current_region_holds_the_suggestion_back() {
    let mesh = Arc::new(FakeMesh {
        regions: true,
        ..FakeMesh::default()
    });
    let api = start_api(Some(mesh.clone())).await;
    let (_, _, status) = call(api, "GET", "/v1/status", None).await;
    assert!(features(&status).contains(&"mesh_region_request_state".to_owned()));
    let region = json!({ "current": "cn", "basis": "latency", "directory": null });
    let cases = [
        // The current region's network: pending holds it back.
        (
            requesting("mesh-cn", "mesh-cn", "10.150.0.5/16", request("pending")),
            true,
        ),
        (
            requesting("mesh-cn", "mesh-cn", "10.150.0.5/16", request("rejected")),
            false,
        ),
        (
            requesting("mesh-cn", "mesh-cn", "10.150.0.5/16", Value::Null),
            false,
        ),
        (network("mesh-cn", "mesh-cn", "10.150.0.5/16"), false),
    ];
    for (current, _) in &cases {
        let body = json!({"networks": [current], "region": region});
        let (status, raw, answer) = call(api, "PUT", "/v1/mesh", Some(body)).await;
        assert_eq!(status, 200, "{answer}");
        assert!(!raw.contains("PRIVATE-REASON"), "{raw}");
    }
    // Another region's network: not the current one.
    let body = json!({"networks": [
        network("mesh-cn", "mesh-cn", "10.150.0.5/16"),
        requesting("mesh-eu", "mesh-eu", "10.151.0.5/16", request("pending"))
    ], "region": region});
    let (status, _, answer) = call(api, "PUT", "/v1/mesh", Some(body)).await;
    assert_eq!(status, 200, "{answer}");
    let mut expected: Vec<bool> = cases.iter().map(|(_, pending)| *pending).collect();
    expected.push(false);
    assert_eq!(*mesh.pending_set.lock().unwrap(), expected);
    // A request never reaches the network's configuration.
    assert_eq!(mesh.applied.lock().unwrap().len(), 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_region_request_names_its_field_only() {
    let mesh = Arc::new(FakeMesh {
        regions: true,
        ..FakeMesh::default()
    });
    let api = start_api(Some(mesh.clone())).await;
    let mut bad = request("approved");
    bad["reason"] = json!("PRIVATE-REASON");
    let body = json!({"networks": [requesting("mesh-cn", "mesh-cn", "10.150.0.5/16", bad)]});
    let (status, raw, answer) = call(api, "PUT", "/v1/mesh", Some(body)).await;
    assert_eq!(status, 400, "{answer}");
    assert!(
        answer["error"]
            .as_str()
            .unwrap()
            .starts_with("networks[0].region_request.state"),
        "{answer}"
    );
    assert!(!raw.contains("PRIVATE-REASON"), "{raw}");
    assert!(!raw.contains(SECRET), "{raw}");
    assert!(mesh.applied.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_with_the_backbone_off_refuses_the_section_and_keeps_its_networks() {
    let mesh = Arc::new(FakeMesh {
        no_backbone: true,
        ..FakeMesh::default()
    });
    let api = start_api(Some(mesh.clone())).await;
    let (_, _, status) = call(api, "GET", "/v1/status", None).await;
    assert!(features(&status).contains(&"mesh".to_owned()));
    assert!(!features(&status).contains(&"mesh_backbone".to_owned()));

    let body = json!({"networks": [network("mesh-cn", "mesh-cn", "10.150.0.5/16")]});
    let (status, _, before) = call(api, "PUT", "/v1/mesh", Some(body)).await;
    assert_eq!(status, 200, "{before}");

    // A valid body with a backbone: refused as a whole with its own code,
    // nothing reaches the mesh, the running network stays.
    let body = json!({
        "networks": [network("mesh-cn", "mesh-cn", "10.150.0.5/16")],
        "backbone": backbone("cn")
    });
    let (status, raw, answer) = call(api, "PUT", "/v1/mesh", Some(body)).await;
    assert_eq!(status, 400, "{answer}");
    assert!(
        answer["error"]
            .as_str()
            .unwrap()
            .starts_with("backbone_disabled"),
        "{answer}"
    );
    assert!(!raw.contains(SECRET), "{raw}");
    assert_eq!(*mesh.backbones.lock().unwrap(), [None]);
    assert_eq!(mesh.applied.lock().unwrap().len(), 1);
    let (status, _, after) = call(api, "GET", "/v1/mesh", None).await;
    assert_eq!(status, 200);
    assert_eq!(after, before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_invalid_backbone_section_is_refused_as_disabled_when_off() {
    let mesh = Arc::new(FakeMesh {
        no_backbone: true,
        ..FakeMesh::default()
    });
    let api = start_api(Some(mesh.clone())).await;

    // The section is invalid, but the node does not run a backbone: the
    // answer is the disabled code, not a validation error, and nothing
    // reaches the mesh.
    let body = json!({
        "networks": [network("mesh-cn", "mesh-cn", "10.150.0.5/16")],
        "backbone": {"id": 0, "region": "", "members": []}
    });
    let (status, _, answer) = call(api, "PUT", "/v1/mesh", Some(body)).await;
    assert_eq!(status, 400, "{answer}");
    assert!(
        answer["error"]
            .as_str()
            .unwrap()
            .starts_with("backbone_disabled"),
        "{answer}"
    );
    assert!(mesh.backbones.lock().unwrap().is_empty());
    assert!(mesh.applied.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_with_custom_paths_off_refuses_them_and_keeps_its_networks() {
    // FakeMesh does not list mesh_paths, as a node with the switch off.
    let mesh = Arc::new(FakeMesh::default());
    let api = start_api(Some(mesh.clone())).await;
    let (_, _, status) = call(api, "GET", "/v1/status", None).await;
    assert!(!features(&status).contains(&"mesh_paths".to_owned()));

    let body = json!({"networks": [network("mesh-cn", "mesh-cn", "10.150.0.5/16")]});
    let (status, _, before) = call(api, "PUT", "/v1/mesh", Some(body)).await;
    assert_eq!(status, 200, "{before}");

    // A valid body whose network carries a path: refused as a whole,
    // nothing reaches the mesh, the running network stays.
    let mut routed = network("mesh-cn", "mesh-cn", "10.150.0.5/16");
    routed["routing"]["paths"] = json!([{"to_peer": "10.150.0.7", "via": ["10.150.0.3"]}]);
    let (status, raw, answer) =
        call(api, "PUT", "/v1/mesh", Some(json!({"networks": [routed]}))).await;
    assert_eq!(status, 400, "{answer}");
    assert!(
        answer["error"]
            .as_str()
            .unwrap()
            .starts_with("paths_disabled"),
        "{answer}"
    );
    assert!(!raw.contains(SECRET), "{raw}");
    // Relaying as a waypoint for others opens the same code: refused too.
    let mut relaying = network("mesh-cn", "mesh-cn", "10.150.0.5/16");
    relaying["node"]["waypoint_relay"] = json!(true);
    let (status, _, answer) = call(
        api,
        "PUT",
        "/v1/mesh",
        Some(json!({"networks": [relaying]})),
    )
    .await;
    assert_eq!(status, 400, "{answer}");
    assert!(
        answer["error"]
            .as_str()
            .unwrap()
            .starts_with("paths_disabled: node.waypoint_relay"),
        "{answer}"
    );
    assert_eq!(mesh.applied.lock().unwrap().len(), 1);
    let (status, _, after) = call(api, "GET", "/v1/mesh", None).await;
    assert_eq!(status, 200);
    assert_eq!(after, before);
    check_bidirectional_replacement(routed).await;
}

async fn check_bidirectional_replacement(mut routed: Value) {
    let mesh = Arc::new(FakeMesh {
        paths: true,
        bidirectional: true,
        ..FakeMesh::default()
    });
    let api = start_api(Some(mesh.clone())).await;
    let (_, _, status) = call(api, "GET", "/v1/status", None).await;
    let listed = features(&status);
    assert!(listed.iter().any(|name| name == "mesh_path_bidirectional"));

    let key = outbound_mesh::config::encode_key(&[3; 32]);
    let target = routed["routing"]["paths"][0]["to_peer"].clone();
    routed["routing"]["paths"][0]["bidirectional"] = json!(true);
    routed["node"]["relay"] = json!(true);
    routed["node"]["waypoint_relay"] = json!(true);
    routed["node"]["bidirectional_waypoint"] = json!({
        "enabled": true, "grants": [{"member_key": key, "to_peer": target}]
    });
    let put = json!({"networks": [routed]});
    let incomplete = Arc::new(FakeMesh {
        bidirectional: true,
        ..FakeMesh::default()
    });
    let off = start_api(Some(incomplete.clone())).await;
    let (status, raw, error) = call(off, "PUT", "/v1/mesh", Some(put.clone())).await;
    assert_eq!(status, 400);
    assert_eq!(error["error"], "mesh_path_bidirectional_unsupported");
    assert!(!raw.contains(&key));
    assert!(incomplete.applied.lock().unwrap().is_empty());

    let (status, raw, before) = call(api, "PUT", "/v1/mesh", Some(put)).await;
    assert_eq!(status, 200);
    assert!(!raw.contains(&key) && !raw.contains("grants"));
    let mut invalid = routed.clone();
    invalid["tag"] = json!("mesh-bb");
    invalid["network"]["name"] = json!("birch");
    routed["node"]
        .as_object_mut()
        .unwrap()
        .remove("bidirectional_waypoint");
    routed["routing"]["paths"] = json!([]);
    // 若只检查转换后的对象，后一个 node 会覆盖前一个并清空授权。
    let clear = json!({"networks": [routed]});
    let ambiguous = clear.to_string().replacen(
        r#""node":"#,
        r#""node":{"bidirectional_waypoint":{"enabled":true}},"node":"#,
        1,
    );
    let (status, raw, _) = call_raw(api, "PUT", "/v1/mesh", &ambiguous, TOKEN).await;
    assert_eq!(status, 400);
    assert!(!raw.contains(SECRET));
    for grant in [
        json!({"member_key": "invalid", "to_peer": target}),
        json!({"member_key": key, "to_peer": "192.0.2.22"}),
        json!({"member_key": key, "to_peer": null}),
        json!({"member_key": key, "unexpected": key}),
    ] {
        invalid["node"]["bidirectional_waypoint"]["grants"] = json!([grant]);
        let body = json!({"networks": [routed, invalid]});
        let (status, raw, _) = call(api, "PUT", "/v1/mesh", Some(body)).await;
        assert_eq!(status, 400);
        assert!(!raw.contains(&key) && !raw.contains(SECRET));
    }
    let (_, raw, after) = call(api, "GET", "/v1/mesh", None).await;
    assert_eq!(before, after);
    assert!(!raw.contains(&key) && !raw.contains("grants"));
    let (status, _, _) = call(api, "PUT", "/v1/mesh", Some(clear)).await;
    assert_eq!(status, 200);
    assert_eq!(
        *mesh.applied_waypoints.lock().unwrap(),
        [(true, 1, true), (false, 0, false)]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bidirectional_fields_require_separate_managed_support() {
    let mesh = Arc::new(FakeMesh {
        paths: true,
        ..FakeMesh::default()
    });
    let api = start_api(Some(mesh.clone())).await;
    let (_, _, status) = call(api, "GET", "/v1/status", None).await;
    let listed = features(&status);
    assert!(listed.iter().any(|name| name == "mesh_paths"));
    assert!(!listed.iter().any(|name| name == "mesh_path_bidirectional"));
    let (_, _, before) = call(api, "GET", "/v1/mesh", None).await;
    let base = network("mesh-aa", "willow", "192.0.2.10/24");
    for flag in [json!(true), json!(false), Value::Null] {
        let mut routed = base.clone();
        routed["routing"]["paths"] = json!([{
            "to_peer": "192.0.2.30", "via": ["192.0.2.20"], "bidirectional": flag
        }]);
        let positional_path = json!(["192.0.2.30", null, ["192.0.2.20"], flag]);
        let mut path_array = base.clone();
        path_array["routing"]["paths"] = json!([positional_path]);
        let mut routing_array = base.clone();
        routing_array["routing"] = json!(["latency", null, routed["routing"]["paths"]]);
        let mut waypoint = base.clone();
        waypoint["node"]["bidirectional_waypoint"] = json!({"enabled": flag, "grants": []});
        let mut node_array = base.clone();
        node_array["node"] = json!([]);
        for item in [routed, path_array, routing_array, waypoint, node_array] {
            let body = json!({"networks": [network("mesh-bb", "birch", "198.51.100.1/24"), item]});
            let (status, raw, answer) = call(api, "PUT", "/v1/mesh", Some(body)).await;
            assert_eq!(status, 400);
            assert_eq!(answer["error"], "mesh_path_bidirectional_unsupported");
            assert!(!raw.contains(SECRET));
        }
    }
    assert!(mesh.applied.lock().unwrap().is_empty());
    let (_, _, after) = call(api, "GET", "/v1/mesh", None).await;
    assert_eq!(before, after);
}
