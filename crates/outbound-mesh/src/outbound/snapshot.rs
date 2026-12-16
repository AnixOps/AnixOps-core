//! 根据网络配置和驱动 [`Snapshot`] 生成嵌入式引擎的 `mesh_status`。
//! 区域字段来自 `region_info`（规范 §15.6 规则 8），嵌入式引擎无骨干链路。
//! 接口合同允许省略暂无数据的字段。

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::SystemTime;

use serde_json::{json, Map, Value};

use crate::config::{
    encode_key, Cipher, ExternalRoute, HostGroup, MeshSettings, NetworkKind, RegionInfo, Role,
    SecurityMode,
};
use crate::dns::Names;
use crate::driver::{Member, Snapshot};
use crate::net::IpNet;
use crate::node::RefusalInfo;

use super::host::{overlap_source_value, HostSource};
use super::Failure;

/// The snapshot format this module writes (`statusVersion`).
pub const STATUS_VERSION: u32 = 1;

/// Where a saved network stands, as the engine sees it.
pub struct NetworkView<'a> {
    pub settings: &'a MeshSettings,
    /// `None` when the network is not joined.
    pub joined: Option<Joined<'a>>,
    /// The node's static public key in the network; `None` in the default
    /// mode.
    pub static_key: Option<[u8; 32]>,
    /// Owned by the device-managed generation (`mesh_apply_managed_generation`):
    /// the local paths and policy commands refuse it.
    pub device_managed: bool,
}

/// A joined network: whether its driver runs, why it stopped, and its
/// latest snapshot.
pub struct Joined<'a> {
    pub running: bool,
    pub failure: Option<Failure>,
    pub snapshot: &'a Snapshot,
}

/// The engine-wide `tunnel` object: shared by every network's snapshot.
pub struct Tunnel<'a> {
    pub routes: &'a [IpNet],
    pub routes_version: u64,
    /// `tunnel.dns.matchDomains`; `tunnel.dns` is `null` when empty.
    pub dns_domains: &'a [String],
    /// What other interfaces of this machine carry, to name the cause of a
    /// subnet kept local (`subnets[].overlapSource`).
    pub host_sources: &'a [HostSource],
}

/// 隧道内部的解析服务地址，IPv4 在前。内网查询不得发往外部。
pub const TUNNEL_DNS_SERVERS: [&str; 2] = ["198.18.0.2", "fd00::53"];

/// `tunnel.dns`: `null` while no network answers names.
fn tunnel_dns(domains: &[String]) -> Value {
    if domains.is_empty() {
        return Value::Null;
    }
    json!({"servers": TUNNEL_DNS_SERVERS, "matchDomains": domains})
}

/// 仅运行中的网络提供已启用的名称列表。
fn running_names<'a>(view: &NetworkView<'a>) -> Option<&'a Names> {
    let joined = view.joined.as_ref().filter(|joined| joined.running)?;
    let snapshot: &'a Snapshot = joined.snapshot;
    snapshot.names.as_deref().filter(|names| names.enabled())
}

/// 停止的网络只列出配置中跳过的名称。隧道合并不同网络的名称，
/// 因此按网络标识列出同名应答，不区分各网络的域名后缀（R28）。
fn names(view: &NetworkView<'_>, networks: &[NetworkView<'_>]) -> (Value, Value) {
    if !view.settings.dns.enabled {
        return (json!([]), json!([]));
    }
    let Some(own) = running_names(view) else {
        return (json!([]), json!(view.settings.dns.refused));
    };
    // Each other network's query names, once per snapshot.
    let mut others: Vec<(&str, BTreeSet<String>)> = networks
        .iter()
        .filter(|other| other.settings.network_name != view.settings.network_name)
        .filter_map(|other| {
            running_names(other)
                .map(|names| (other.settings.network_name.as_str(), names.queries()))
        })
        .collect();
    others.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let entries = own
        .entries()
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            let queries = own.queries_of(index);
            let elsewhere: Vec<&str> = others
                .iter()
                .filter(|(_, answered)| queries.iter().any(|query| answered.contains(query)))
                .map(|(network, _)| *network)
                .collect();
            let mut value = json!(entry);
            if !elsewhere.is_empty() {
                value["duplicate"] = Value::Bool(true);
                value["duplicateNetworks"] = json!(elsewhere);
            }
            value
        })
        .collect();
    (Value::Array(entries), json!(own.refused()))
}

/// `network.state` (snapshot «取值»).
pub fn state(view: &NetworkView<'_>) -> &'static str {
    let Some(joined) = &view.joined else {
        return "not_joined";
    };
    match joined.failure {
        // A managed network waiting for its key list is not joined yet;
        // nor is a saved network of another device ID than the profile's.
        Some(Failure::NativeKeysPending | Failure::InstanceIdChanged) => "not_joined",
        Some(_) => "failed",
        None if !joined.running => "joining",
        None if joined.snapshot.neighbours.is_empty() => "joining",
        None => "joined",
    }
}

/// The whole snapshot for `view`, listing every saved network in
/// `networks`.
pub fn snapshot(
    view: &NetworkView<'_>,
    networks: &[NetworkView<'_>],
    tunnel: &Tunnel<'_>,
) -> Value {
    snapshot_at(view, networks, tunnel, SystemTime::now())
}

fn snapshot_at(
    view: &NetworkView<'_>,
    networks: &[NetworkView<'_>],
    tunnel: &Tunnel<'_>,
    now: SystemTime,
) -> Value {
    let empty = Snapshot::default();
    let current = view
        .joined
        .as_ref()
        .map_or(&empty, |joined| joined.snapshot);
    let (names, refused_names) = names(view, networks);
    let bridging = bridging_members(current, view.settings);
    json!({
        "statusVersion": STATUS_VERSION,
        "networks": networks
            .iter()
            .map(|other| json!({
                "id": other.settings.network_name,
                "name": other.settings.network_name,
                "state": state(other),
            }))
            .collect::<Vec<_>>(),
        "network": network(view),
        "self": own(view, now),
        "members": known(current)
            .map(|member| member_value(member, current, view, &bridging, now))
            .collect::<Vec<_>>(),
        "subnets": subnets(current, view.settings, tunnel.host_sources),
        "regions": regions(current, view.settings),
        "links": [],
        "paths": paths(current),
        "refusedAdvertisements": current.rejected_advertisements,
        "names": names,
        "refusedNames": refused_names,
        "tunnel": {
            "routes": tunnel.routes.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "routesVersion": tunnel.routes_version,
            "dns": tunnel_dns(tunnel.dns_domains),
        },
    })
}

fn network(view: &NetworkView<'_>) -> Value {
    let settings = view.settings;
    let security = match (settings.security, settings.cipher) {
        (SecurityMode::ForwardSecrecy, _) => "forward_secrecy",
        (_, Cipher::None) => "none",
        _ => "standard",
    };
    let kind = match settings.kind {
        NetworkKind::Managed => "managed",
        NetworkKind::Legacy => "legacy",
    };
    // A legacy network in the secure mode is made of reference nodes; a
    // managed one admits only listed keys (spec §8.3.1, §19.2 rule 5).
    let limitations: Vec<&str> = if settings.kind == NetworkKind::Legacy
        && settings.security == SecurityMode::ForwardSecrecy
    {
        vec!["reference_peers"]
    } else {
        Vec::new()
    };
    json!({
        "id": settings.network_name,
        "name": settings.network_name,
        "state": state(view),
        "security": security,
        "kind": kind,
        "limitations": limitations,
        "failure": failure(view),
        "joining": joining(view),
        // Read-only: `true` for a network of the device-managed generation,
        // which `mesh_set_paths` and `mesh_set_policy` refuse.
        "deviceManaged": view.device_managed,
        "bidirectionalWaypointEnabled": settings.bidirectional_waypoint.enabled,
        "routingPolicy": match settings.route_policy {
            crate::config::RoutePolicy::Hops => "hops",
            crate::config::RoutePolicy::Latency => "latency",
        },
        // The names this device uses: the network's `dns` section, with
        // the local `mesh_set_dns` override applied.
        "dnsSuffix": settings.dns.suffix,
        "dnsEnabled": settings.dns.enabled,
    })
}

/// `network.failure`: what keeps the network from running first, then a
/// refused peer (snapshot «取值», `network.failure`).
fn failure(view: &NetworkView<'_>) -> Value {
    let Some(joined) = &view.joined else {
        return Value::Null;
    };
    match joined.failure {
        Some(Failure::NativeKeysPending) => {
            let detail = match &view.settings.native_keys {
                Some(keys) if !keys.is_empty() => "self_missing",
                _ => "empty",
            };
            json!({"code": "native_keys_pending", "detail": detail})
        }
        Some(Failure::PortInUse) => json!({
            "code": "port_in_use",
            "detail": listen_text(view.settings),
        }),
        Some(failure) => json!({"code": failure.code(), "detail": ""}),
        None => {
            let snapshot = joined.snapshot;
            if let Some(info) = snapshot.join_refusal() {
                refused(info)
            } else if let Some(peer) = snapshot.not_native {
                json!({"code": "peer_not_native", "detail": peer.to_string()})
            } else {
                // Unencrypted traffic from a peer while a neighbour is up
                // is not a failure: the snapshot has no `alerts` field, so
                // only the stderr warning shows it.
                Value::Null
            }
        }
    }
}

/// A handshake that did not complete, or unencrypted traffic without a
/// neighbour, as `network.failure`: `detail` is the peer's address (empty when unknown).
fn refused(info: RefusalInfo) -> Value {
    json!({
        "code": info.kind.code(),
        "detail": info.remote.map(|address| address.to_string()).unwrap_or_default(),
    })
}

fn listen_text(settings: &MeshSettings) -> String {
    settings
        .listen
        .iter()
        .map(|listen| format!("{:?} {}", listen.transport, listen.port).to_lowercase())
        .collect::<Vec<_>>()
        .join(", ")
}

/// `network.joining` while the network is joined but has no neighbour.
fn joining(view: &NetworkView<'_>) -> Value {
    match &view.joined {
        Some(joined) if state(view) == "joining" => json!({
            "stage": "connecting",
            "peersConnected": joined.snapshot.neighbours.len(),
        }),
        _ => Value::Null,
    }
}

fn own(view: &NetworkView<'_>, now: SystemTime) -> Value {
    let settings = view.settings;
    let mut own = Map::new();
    // The device's instance ID (`node.instance_id`) of the chosen
    // network, the same in every network that has one; `null` for a
    // network configured without it. The instance ID on the wire changes
    // at every start.
    own.insert("id".into(), json!(settings.instance_id));
    own.insert("name".into(), json!(settings.hostname));
    own.insert(
        "role".into(),
        json!(match settings.role {
            Role::Full => "server",
            Role::Access => "client",
        }),
    );
    own.insert(
        "address".into(),
        json!(settings.address.address().to_string()),
    );
    if let Some(allocated) = settings
        .address_allocations
        .as_ref()
        .and_then(|evidence| evidence.allocated(settings.address.address(), now))
    {
        own.insert("addressManaged".into(), json!(allocated));
    }
    own.insert(
        "addressV6".into(),
        json!(settings.address_v6.map(|net| net.address().to_string())),
    );
    own.insert("relay".into(), json!(settings.relay));
    if let Some(info) = &settings.region_info {
        own.insert("region".into(), json!(info.code));
    }
    own.insert(
        "advertised".into(),
        json!(settings
            .advertise_subnets
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()),
    );
    own.insert(
        "staticKey".into(),
        json!(view.static_key.as_ref().map(encode_key)),
    );
    // This node's NAT (spec §20.1): `null` until a running node has a
    // snapshot.
    if let Some(nat) = view
        .joined
        .as_ref()
        .and_then(|joined| joined.snapshot.nat.as_ref())
    {
        own.insert(
            "nat".into(),
            json!({
                "type": nat.class,
                "code": nat.code,
                "mappedV4": nat.mapped_v4.map(|address| address.to_string()),
                "mappedV6": nat.mapped_v6.map(|address| address.to_string()),
                "checkedAt": nat.checked_at,
            }),
        );
    }
    Value::Object(own)
}

/// The members whose route information arrived: only they have an `id`
/// that stays the same for the rest of their run, so the others are left
/// out until it arrives.
fn known(current: &Snapshot) -> impl Iterator<Item = &Member> {
    current
        .members
        .iter()
        .filter(|member| !member.instance.is_empty())
}

/// A member's `id`: its instance ID on the wire, the same for one run of
/// that member. A relay not (yet) known by it is named by its node ID.
fn member_id(member: &Member) -> String {
    if member.instance.is_empty() {
        format!("node-{}", member.peer_id)
    } else {
        member.instance.clone()
    }
}

/// The member `id` of the known member with this virtual address, or the
/// address itself when no member has it now (`mesh-status.md`, `paths[]`).
fn address_id(current: &Snapshot, address: IpAddr) -> String {
    known(current)
        .find(|member| member.addresses.contains(&address))
        .map_or_else(|| address.to_string(), member_id)
}

/// `paths[]`: the custom paths in configuration order, members named by
/// their `id` (`mesh-status.md`, `paths[]`).
fn paths(current: &Snapshot) -> Vec<Value> {
    current
        .paths
        .iter()
        .map(|path| {
            let target = match &path.target {
                crate::config::PathTarget::Peer(address) => {
                    json!({ "peer": address_id(current, *address) })
                }
                crate::config::PathTarget::Subnet(subnet) => {
                    json!({ "subnet": subnet.to_string() })
                }
            };
            let mut value = json!({
                "id": path.id,
                "target": target,
                "bidirectional": path.bidirectional,
                "via": path.via.iter().map(|&ip| address_id(current, ip)).collect::<Vec<_>>(),
                "state": path.state,
                "unreachable": path.unreachable.map(|address| address_id(current, address)),
                "reason": path.reason.map(crate::waypoint::Reason::as_str),
            });
            if let Some(destinations) = &path.destinations {
                value["destinationStates"] = destinations
                    .iter()
                    .map(|item| {
                        json!({
                            "gateway": item.gateway.map(|address| address_id(current, address)),
                            "state": item.state,
                            "reason": item.reason.map(crate::waypoint::Reason::as_str),
                            "unreachable": item.unreachable.map(|address| address_id(current, address)),
                            "count": item.count,
                        })
                    })
                    .collect();
            }
            value
        })
        .collect()
}

fn member_value(
    member: &Member,
    current: &Snapshot,
    view: &NetworkView<'_>,
    bridging: &BTreeSet<u32>,
    now: SystemTime,
) -> Value {
    let id_of = |peer: u32| {
        current
            .members
            .iter()
            .find(|other| other.peer_id == peer)
            .map_or_else(|| format!("node-{peer}"), member_id)
    };
    let mut path: Vec<String> = member.via.iter().map(|peer| id_of(*peer)).collect();
    path.push(member_id(member));
    let address = member.addresses.first().copied();
    let mut value = json!({
        "id": member_id(member),
        "name": member.hostname,
        "state": "online",
        "address": address.map(|address| address.to_string()),
        "connection": if member.via.is_empty() { "direct" } else { "relay" },
        "hops": member.via.len(),
        "transport": member.transport,
        "latencyMs": member.latency_ms,
        "path": path,
        "pathState": member.path_state,
        "unreachable": member.unreachable.map(|address| address_id(current, address)),
        "subnets": member.subnets.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "bridgesExternal": bridging.contains(&member.peer_id),
    });
    let live = matches!(&view.joined, Some(j) if j.running && j.failure.is_none());
    if let Some(key) = member.authenticated_static_key.filter(|_| live) {
        value["authenticatedStaticKey"] = json!(encode_key(&key.0));
    }
    // 无直连尝试记录时省略该字段（§20.2）。
    if let Some(direct) = &member.direct {
        value["direct"] = json!({
            "state": direct.state,
            "reason": direct.reason,
            "failures": direct.failures,
        });
        // How the connection that is up came up, when this node knows.
        if let Some(method) = direct.method {
            value["direct"]["method"] = json!(method);
        }
    }
    // 仅根据区域配置标出边界节点。
    if is_border(view.settings, member) {
        value["role"] = json!("border");
    }
    if let Some(allocated) = view
        .settings
        .address_allocations
        .as_ref()
        .and_then(|evidence| evidence.allocated(address?, now))
    {
        value["addressManaged"] = json!(allocated);
    }
    value
}

/// Whether the member is a border node of this region: one of its virtual
/// addresses is listed in `region_info.border_addresses`.
fn is_border(settings: &MeshSettings, member: &Member) -> bool {
    settings.region_info.as_ref().is_some_and(|info| {
        member.addresses.iter().any(|address| match address {
            IpAddr::V4(address) => info.border_addresses.contains(address),
            IpAddr::V6(_) => false,
        })
    })
}

/// `subnets[].kind` (`mesh-status.md`, «取值»): the first that holds of
/// ① the cidr equals a configured `host_groups[].cidr`, ② it equals a
/// configured `external_routes[].cidr`, ③ `summary` when `region_info` is
/// configured, the advertiser in use is a border node of this region
/// ([`is_border`]) and the cidr is outside this network's virtual subnets,
/// ④ otherwise `lan` (which is also how a client shows a missing kind).
/// Without `region_info` no member is known as a border node, so ③ never
/// holds. Only the cidr is compared: the configured instance IDs cannot be matched to
/// members on the wire, so this is a display label, never an identity.
enum SubnetKind<'a> {
    HostGroup(&'a HostGroup),
    External(&'a ExternalRoute),
    Summary,
    Lan,
}

fn subnet_kind<'a>(settings: &'a MeshSettings, current: &Snapshot, cidr: &IpNet) -> SubnetKind<'a> {
    if let Some(group) = settings
        .host_groups
        .iter()
        .find(|group| group.cidr == *cidr)
    {
        return SubnetKind::HostGroup(group);
    }
    if let Some(route) = settings
        .external_routes
        .iter()
        .find(|route| route.cidr == *cidr)
    {
        return SubnetKind::External(route);
    }
    // Rule ③: advertised by a border node, outside this network and inside
    // another region's directory subnet. Anything else a border node
    // advertises (for instance as a legacy bridge) is a lan.
    if let Some(info) = &settings.region_info {
        if advertisers(current, cidr)
            .first()
            .is_some_and(|member| is_border(settings, member))
            && !settings
                .virtual_subnets()
                .iter()
                .any(|subnet| subnet.covers(cidr))
            && summary_region(info, cidr).is_some_and(|code| code != info.code)
        {
            return SubnetKind::Summary;
        }
    }
    SubnetKind::Lan
}

/// The directory region whose subnet contains the cidr, the longest prefix
/// when several do: `subnets[].region` of a `summary` subnet.
fn summary_region<'a>(info: &'a RegionInfo, cidr: &IpNet) -> Option<&'a str> {
    info.directory
        .iter()
        .filter(|entry| entry.subnet.covers(cidr))
        .max_by_key(|entry| entry.subnet.prefix())
        .map(|entry| entry.code.as_str())
}

/// The top-level `regions`: this region first, then every other one the
/// directory or a summary subnet names, by code bytewise. Empty without
/// `region_info`.
fn regions(current: &Snapshot, settings: &MeshSettings) -> Vec<Value> {
    let Some(info) = &settings.region_info else {
        return Vec::new();
    };
    let mut prefixes: BTreeMap<&str, BTreeSet<IpNet>> = BTreeMap::new();
    let mut summarised: BTreeSet<&str> = BTreeSet::new();
    for entry in &info.directory {
        if entry.code != info.code {
            prefixes
                .entry(&entry.code)
                .or_default()
                .insert(entry.subnet);
        }
    }
    for cidr in advertised(current) {
        if !matches!(subnet_kind(settings, current, &cidr), SubnetKind::Summary) {
            continue;
        }
        if let Some(code) = summary_region(info, &cidr).filter(|code| *code != info.code) {
            prefixes.entry(code).or_default().insert(cidr);
            summarised.insert(code);
        }
    }
    let mut borders: Vec<String> = known(current)
        .filter(|member| is_border(settings, member))
        .map(member_id)
        .collect();
    borders.sort();
    let mut out = vec![json!({
        "code": info.code,
        "name": "",
        "local": true,
        "prefixes": [settings.address.trunc().to_string()],
        "borders": borders,
        "remoteBorders": [],
        "reachable": true,
    })];
    out.extend(prefixes.into_iter().map(|(code, nets)| {
        json!({
            "code": code,
            "name": "",
            "local": false,
            "prefixes": nets.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "borders": [],
            "remoteBorders": [],
            "reachable": if summarised.contains(code) { json!(true) } else { Value::Null },
        })
    }));
    out
}

/// Every subnet's advertisers, the one in use first (spec §15.2,
/// `RouteTable::lookup_by`): the fewest hops away whatever the path policy
/// (`Member::fewest_hops`), then the smallest node ID.
fn advertisers<'a>(current: &'a Snapshot, cidr: &IpNet) -> Vec<&'a Member> {
    let mut advertisers: Vec<&Member> = known(current)
        .filter(|member| member.subnets.contains(cidr))
        .collect();
    advertisers.sort_by_key(|member| (member.fewest_hops, member.peer_id));
    advertisers
}

/// The subnets the members advertise, each once, in order.
fn advertised(current: &Snapshot) -> Vec<IpNet> {
    let mut cidrs: Vec<IpNet> = known(current)
        .flat_map(|member| member.subnets.iter().copied())
        .collect();
    cidrs.sort();
    cidrs.dedup();
    cidrs
}

/// Node IDs of the members that are the advertiser in use of a subnet of
/// kind `external` (`members[].bridgesExternal`).
fn bridging_members(current: &Snapshot, settings: &MeshSettings) -> BTreeSet<u32> {
    advertised(current)
        .iter()
        .filter(|cidr| {
            matches!(
                subnet_kind(settings, current, cidr),
                SubnetKind::External(_)
            )
        })
        .filter_map(|cidr| {
            advertisers(current, cidr)
                .first()
                .map(|member| member.peer_id)
        })
        .collect()
}

/// Every subnet a member advertises, with its advertisers. The one in use
/// is the one the driver sends to ([`advertisers`]). `route` is `mesh`
/// only for a subnet the driver routes into the mesh now, the ones
/// `tunnel.routes` lists; every other subnet stays on this machine's own
/// networks. `kind` and its fields come from the settings
/// ([`subnet_kind`]) and change nothing else.
fn subnets(current: &Snapshot, settings: &MeshSettings, sources: &[HostSource]) -> Vec<Value> {
    advertised(current)
        .into_iter()
        .map(|cidr| {
            let advertisers = advertisers(current, &cidr);
            let routed = current.local_networks_read && current.system_routes.contains(&cidr);
            let overlaps = current.overlaps.contains(&cidr);
            let local_overlap = overlaps && !current.foreign_overlaps.contains(&cidr);
            let mut value = json!({
                "cidr": cidr.to_string(),
                "advertisers": advertisers
                    .iter()
                    .enumerate()
                    .map(|(index, member)| json!({
                        "member": member_id(member),
                        "inUse": index == 0,
                    }))
                    .collect::<Vec<_>>(),
                "latencyMs": advertisers.first().and_then(|member| member.latency_ms),
                "path": advertisers.first().map(|member| {
                    let mut path: Vec<String> = member
                        .via
                        .iter()
                        .map(|peer| {
                            current
                                .members
                                .iter()
                                .find(|other| other.peer_id == *peer)
                                .map_or_else(|| format!("node-{peer}"), member_id)
                        })
                        .collect();
                    path.push(member_id(member));
                    path
                }),
                "state": "ok",
                "overlaps": overlaps,
                "localOverlap": local_overlap,
                "overlapSource": overlap_source_value(&cidr, overlaps, local_overlap, sources),
                "route": if routed { "mesh" } else { "local" },
            });
            value["region"] = json!(settings.region_info.as_ref().map(|info| info.code.clone()));
            match subnet_kind(settings, current, &cidr) {
                SubnetKind::HostGroup(group) => {
                    value["kind"] = json!("host_group");
                    value["hostGroup"] = json!({
                        "gateway": group.gateway,
                        "backupGateway": group.backup_gateway,
                    });
                }
                SubnetKind::External(route) => {
                    value["kind"] = json!("external");
                    value["bridge"] = json!(route.bridge);
                    value["name"] = json!(route.name);
                }
                SubnetKind::Summary => {
                    value["kind"] = json!("summary");
                    value["region"] = json!(settings
                        .region_info
                        .as_ref()
                        .and_then(|info| summary_region(info, &cidr)));
                }
                SubnetKind::Lan => value["kind"] = json!("lan"),
            }
            value
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MeshConfig;
    use crate::paths::PathStatus;

    fn settings(kind: &str, secure: bool) -> MeshSettings {
        let config: MeshConfig = serde_json::from_value(json!({
            "config_version": 1,
            "network": {"name": "office", "secret": "s3cr3t", "kind": kind, "secure_mode": secure},
            "node": {"address": "10.144.0.2/24", "role": "access", "hostname": "laptop"},
            "peers": [{"server": "127.0.0.1", "port": 1}],
        }))
        .unwrap();
        config.validate().unwrap()
    }

    fn net(text: &str) -> IpNet {
        IpNet::parse(text).unwrap()
    }

    fn member(peer_id: u32, address: &str, subnets: &[&str], via: Vec<u32>) -> Member {
        Member {
            peer_id,
            authenticated_static_key: None,
            instance: format!("00000000-0000-0000-0000-{peer_id:012}"),
            hostname: Some(format!("host-{peer_id}")),
            addresses: vec![address.parse().unwrap()],
            subnets: subnets.iter().map(|s| net(s)).collect(),
            hops: via.len() as u32 + 1,
            fewest_hops: via.len() as u32 + 1,
            latency_ms: via.is_empty().then_some(12),
            transport: via.is_empty().then_some("tcp"),
            via,
            path_state: "auto",
            unreachable: None,
            direct: None,
        }
    }

    #[test]
    fn snapshots_match_only_the_displayed_address_and_omit_expired_evidence() {
        use crate::address_allocations::AddressAllocationsConfig;
        use std::sync::Arc;
        use std::time::{Duration, UNIX_EPOCH};

        let mut settings = settings("managed", true);
        let at = |seconds| UNIX_EPOCH + Duration::from_secs(seconds);
        let section = json!({
            "subnet": "10.144.0.0/24",
            "valid_until": 700,
            "entries": [
                {"address": "10.144.0.2", "allocated": true},
                {"address": "10.144.0.5", "allocated": false},
                {"address": "10.144.0.7", "allocated": true},
            ],
        });
        let mut has_ipv6_first = member(7, "fd00::7", &[], vec![]);
        has_ipv6_first.addresses.push("10.144.0.7".parse().unwrap());
        let current = Snapshot {
            members: vec![
                member(5, "10.144.0.5", &[], vec![]),
                member(6, "10.144.0.6", &[], vec![]),
                has_ipv6_first,
            ],
            ..Snapshot::default()
        };
        let tunnel = Tunnel {
            routes: &[],
            routes_version: 0,
            dns_domains: &[],
            host_sources: &[],
        };
        let read = |settings: &MeshSettings, now| {
            let view = NetworkView {
                device_managed: false,
                settings,
                joined: Some(Joined {
                    running: true,
                    failure: None,
                    snapshot: &current,
                }),
                static_key: None,
            };
            snapshot_at(&view, std::slice::from_ref(&view), &tunnel, now)
        };
        assert!(read(&settings, at(600))["self"]
            .get("addressManaged")
            .is_none());
        let evidence = serde_json::from_value::<AddressAllocationsConfig>(section)
            .unwrap()
            .validate(settings.kind, settings.address, at(600))
            .unwrap();
        settings.address_allocations = Some(Arc::new(evidence));
        let value = read(&settings, at(699));
        assert_eq!(value["self"]["addressManaged"], true);
        assert_eq!(value["members"][0]["addressManaged"], false);
        assert!(value["members"][1].get("addressManaged").is_none());
        assert_eq!(value["members"][2]["address"], "fd00::7");
        assert!(value["members"][2].get("addressManaged").is_none());
        assert!(value.get("address_allocations").is_none());
        let expired = read(&settings, at(700));
        assert!(expired["self"].get("addressManaged").is_none());
        assert!(expired["members"][0].get("addressManaged").is_none());
    }

    #[test]
    fn names_are_listed_with_their_duplicates_in_other_networks() {
        use std::sync::Arc;

        use crate::dns::{ConfiguredName, DnsSettings, MemberNames, RefusedName, RefusedReason};

        fn dns(suffix: &str, region: &str, panel: &[(&str, &str, &str)]) -> DnsSettings {
            DnsSettings {
                enabled: true,
                suffix: suffix.to_owned(),
                region: Some(region.to_owned()),
                names: panel
                    .iter()
                    .map(|(label, region, address)| ConfiguredName {
                        label: (*label).to_owned(),
                        region: (*region).to_owned(),
                        address: address.parse().unwrap(),
                    })
                    .collect(),
                ..DnsSettings::default()
            }
        }
        fn names(settings: &DnsSettings, subnet: &str, members: &[(&str, &str)]) -> Arc<Names> {
            let subnets = [net(subnet)];
            let members: Vec<MemberNames> = members
                .iter()
                .map(|(hostname, address)| MemberNames {
                    hostname: Some((*hostname).to_owned()),
                    addresses: vec![address.parse().unwrap()],
                    subnets: Vec::new(),
                })
                .collect();
            Arc::new(Names::build(
                settings,
                &crate::dns::NetworkView {
                    virtual_subnets: &subnets,
                    host_groups: &[],
                    local_addresses: &[],
                    own_hostname: None,
                    members: &members,
                },
            ))
        }
        fn snapshot_of(names: Arc<Names>) -> Snapshot {
            Snapshot {
                names: Some(names),
                ..Snapshot::default()
            }
        }
        fn view<'a>(
            settings: &'a MeshSettings,
            snapshot: &'a Snapshot,
            running: bool,
        ) -> NetworkView<'a> {
            NetworkView {
                device_managed: false,
                settings,
                joined: Some(Joined {
                    running,
                    failure: None,
                    snapshot,
                }),
                static_key: None,
            }
        }
        let named = |name: &str, dns: &DnsSettings| {
            let mut settings = settings("legacy", false);
            settings.network_name = name.to_owned();
            settings.dns = dns.clone();
            settings
        };

        // office: region lon. `cam.lon` has one address inside the network
        // and one outside it, so it is not answerable as a whole but its
        // first address is answered.
        let mut office_dns = dns(
            "mesh.internal",
            "lon",
            &[
                ("cam", "lon", "10.144.0.41"),
                ("cam", "lon", "10.147.0.5"),
                ("backup", "ber", "10.144.0.50"),
                ("backup", "par", "10.144.0.51"),
            ],
        );
        let refused = RefusedName {
            name: "bad.lon".to_owned(),
            address: "8.8.8.8".to_owned(),
            reason: RefusedReason::NotIntranet,
        };
        office_dns.refused.push(refused.clone());
        let office = named("office", &office_dns);
        let mut office_now = snapshot_of(names(
            &office_dns,
            "10.144.0.0/24",
            &[
                ("printer", "10.144.0.9"),
                ("nas", "10.144.0.20"),
                ("solo", "10.144.0.30"),
                ("router", "10.144.0.1"),
            ],
        ));
        office_now.members.push(Member {
            hostname: Some("printer".into()),
            ..member(9, "10.144.0.9", &[], Vec::new())
        });
        // lab: the same suffix and region give both networks the same
        // full names. The printers also share an address across snapshots.
        let lab_dns = dns("mesh.internal", "lon", &[]);
        let lab = named("lab", &lab_dns);
        let mut lab_now = snapshot_of(names(
            &lab_dns,
            "10.144.0.0/15",
            &[("printer", "10.144.0.9"), ("cam", "10.145.0.41")],
        ));
        lab_now.members.push(Member {
            hostname: Some("printer".into()),
            ..member(19, "10.144.0.9", &[], Vec::new())
        });
        // paris: same suffix, region par. Its `printer.par` shares the
        // short name and the bare name with office's `printer.lon`; its
        // `solo.ber` (no `solo` in par) only the short name `solo.<suffix>`.
        let paris_dns = dns("mesh.internal", "par", &[("solo", "ber", "10.148.0.30")]);
        let paris = named("paris", &paris_dns);
        let paris_now = snapshot_of(names(
            &paris_dns,
            "10.148.0.0/24",
            &[("printer", "10.148.0.9")],
        ));
        // home: another suffix, region lon. Only the bare name `nas` is
        // shared, since a bare name is answered under every suffix.
        let home_dns = dns("home.internal", "lon", &[]);
        let home = named("home", &home_dns);
        let home_now = snapshot_of(names(&home_dns, "10.146.0.0/24", &[("nas", "10.146.0.20")]));
        // attic: names off, so it answers nothing.
        let mut attic_dns = dns("mesh.internal", "lon", &[]);
        attic_dns.enabled = false;
        let attic = named("attic", &attic_dns);
        let attic_now = snapshot_of(names(
            &attic_dns,
            "10.149.0.0/24",
            &[("router", "10.149.0.1")],
        ));

        let tunnel = Tunnel {
            routes: &[],
            routes_version: 1,
            dns_domains: &[],
            host_sources: &[],
        };
        let entry = |value: &Value, name: &str| {
            value["names"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["name"] == name)
                .cloned()
                .unwrap()
        };
        // Not sorted by id: `duplicateNetworks` is.
        let views = [
            view(&office, &office_now, true),
            view(&paris, &paris_now, true),
            view(&lab, &lab_now, true),
            view(&home, &home_now, true),
            view(&attic, &attic_now, true),
        ];
        let value = snapshot(&views[0], &views, &tunnel);
        let printer = entry(&value, "printer.lon");
        assert_eq!(printer["source"], "member");
        assert_eq!(printer["addresses"], json!(["10.144.0.9"]));
        assert_eq!(printer["duplicate"], true);
        assert_eq!(printer["duplicateNetworks"], json!(["lab", "paris"]));
        assert!(printer.get("memberId").is_none());
        let office_member = &value["members"][0];
        let lab_value = snapshot(&views[2], &views, &tunnel);
        let lab_member = &lab_value["members"][0];
        assert_eq!(value["network"]["id"], "office");
        assert_eq!(lab_value["network"]["id"], "lab");
        assert_eq!(office_member["address"], printer["addresses"][0]);
        assert_eq!(lab_member["address"], office_member["address"]);
        assert_ne!(lab_member["id"], office_member["id"]);
        let cam = entry(&value, "cam.lon");
        assert_eq!(cam["source"], "panel");
        assert_eq!(cam["answerable"], false);
        assert_eq!(cam["duplicate"], true);
        assert_eq!(cam["duplicateNetworks"], json!(["lab"]));
        for name in ["backup.ber", "backup.par"] {
            let backup = entry(&value, name);
            assert_eq!(backup["duplicate"], true);
            assert!(backup.get("duplicateNetworks").is_none());
        }
        assert_eq!(
            entry(&value, "nas.lon")["duplicateNetworks"],
            json!(["home"])
        );
        assert_eq!(
            entry(&value, "solo.lon")["duplicateNetworks"],
            json!(["paris"])
        );
        let router = entry(&value, "router.lon");
        assert_eq!(router["duplicate"], false);
        assert!(router.get("duplicateNetworks").is_none());
        assert_eq!(value["refusedNames"], json!([refused]));
        // From the other side alike.
        let value = snapshot(&views[1], &views, &tunnel);
        assert_eq!(
            entry(&value, "printer.par")["duplicateNetworks"],
            json!(["lab", "office"])
        );
        assert_eq!(
            entry(&value, "solo.ber")["duplicateNetworks"],
            json!(["office"])
        );
        let value = snapshot(&views[3], &views, &tunnel);
        assert_eq!(
            entry(&value, "nas.lon")["duplicateNetworks"],
            json!(["office"])
        );
        // A network that does not run answers nothing: no duplicate.
        let views = [
            view(&office, &office_now, true),
            view(&lab, &lab_now, false),
        ];
        let value = snapshot(&views[0], &views, &tunnel);
        assert_eq!(entry(&value, "printer.lon")["duplicate"], false);
        // `cam.lon` stays a duplicate within office (two panel addresses),
        // but no other network shares it.
        let cam = entry(&value, "cam.lon");
        assert_eq!(cam["duplicate"], true);
        assert!(cam.get("duplicateNetworks").is_none());
        // Not running itself: no names, only what its config skipped.
        let views = [
            view(&office, &office_now, false),
            view(&lab, &lab_now, true),
        ];
        let value = snapshot(&views[0], &views, &tunnel);
        assert_eq!(value["names"], json!([]));
        assert_eq!(value["refusedNames"], json!([refused]));
        // Names off: both lists empty.
        let mut quiet = office.clone();
        quiet.dns.enabled = false;
        let views = [view(&quiet, &office_now, true)];
        let value = snapshot(&views[0], &views, &tunnel);
        assert_eq!(value["names"], json!([]));
        assert_eq!(value["refusedNames"], json!([]));
    }

    #[test]
    fn a_saved_network_not_joined() {
        let settings = settings("legacy", false);
        let view = NetworkView {
            device_managed: false,
            settings: &settings,
            joined: None,
            static_key: None,
        };
        let tunnel = Tunnel {
            routes: &[],
            routes_version: 1,
            dns_domains: &[],
            host_sources: &[],
        };
        let value = snapshot(&view, std::slice::from_ref(&view), &tunnel);
        assert_eq!(value["statusVersion"], 1);
        assert_eq!(
            value["networks"],
            json!([{"id": "office", "name": "office", "state": "not_joined"}])
        );
        assert_eq!(value["network"]["state"], "not_joined");
        assert_eq!(value["network"]["security"], "standard");
        assert_eq!(value["network"]["kind"], "legacy");
        assert_eq!(value["network"]["limitations"], json!([]));
        assert_eq!(value["network"]["failure"], Value::Null);
        assert_eq!(value["self"]["role"], "client");
        assert_eq!(value["self"]["address"], "10.144.0.2");
        assert_eq!(value["self"]["staticKey"], Value::Null);
        assert_eq!(value["self"]["id"], Value::Null);
        assert_eq!(value["members"], json!([]));
        assert_eq!(value["tunnel"]["dns"], Value::Null);
    }

    #[test]
    fn the_advertiser_in_use_is_the_fewest_hops_away_whatever_the_policy() {
        let settings = settings("legacy", false);
        // By the latency policy node 9 is reached in three hops, but it is
        // one hop away at the fewest; node 3 is two hops away either way.
        let current = Snapshot {
            members: vec![
                member(3, "10.144.0.3", &["192.168.10.0/24"], vec![5]),
                Member {
                    fewest_hops: 1,
                    ..member(9, "10.144.0.9", &["192.168.10.0/24"], vec![3, 5])
                },
            ],
            ..Snapshot::default()
        };
        let view = NetworkView {
            device_managed: false,
            settings: &settings,
            joined: Some(Joined {
                running: true,
                failure: None,
                snapshot: &current,
            }),
            static_key: None,
        };
        let tunnel = Tunnel {
            routes: &[],
            routes_version: 1,
            dns_domains: &[],
            host_sources: &[],
        };
        let value = snapshot(&view, std::slice::from_ref(&view), &tunnel);
        let advertisers = &value["subnets"][0]["advertisers"];
        assert_eq!(
            advertisers[0]["member"],
            "00000000-0000-0000-0000-000000000009"
        );
        assert_eq!(advertisers[0]["inUse"], true);
        assert_eq!(advertisers[1]["inUse"], false);
    }

    #[test]
    fn custom_paths_name_members_by_id() {
        let settings = settings("managed", true);
        let key = [7; 32];
        let three = member(3, "10.144.0.3", &[], Vec::new());
        let nine = Member {
            authenticated_static_key: Some(crate::driver::MemberStaticKey(key)),
            path_state: "fallback",
            unreachable: Some("10.144.0.3".parse().unwrap()),
            direct: Some(crate::driver::DirectInfo {
                state: "backoff",
                reason: Some("all_candidates_failed"),
                failures: 2,
                method: None,
            }),
            ..member(9, "10.144.0.9", &[], vec![3])
        };
        let current = Snapshot {
            neighbours: vec![3],
            members: vec![three, nine],
            paths: vec![
                PathStatus {
                    bidirectional: false,
                    id: "peer:10.144.0.9".into(),
                    target: crate::config::PathTarget::Peer("10.144.0.9".parse().unwrap()),
                    via: vec!["10.144.0.3".parse().unwrap()],
                    state: "fallback",
                    reason: Some(crate::waypoint::Reason::NoEcho),
                    unreachable: Some("10.144.0.3".parse().unwrap()),
                    destinations: None,
                },
                PathStatus {
                    bidirectional: false,
                    id: "subnet:192.168.5.0/24".into(),
                    target: crate::config::PathTarget::Subnet(net("192.168.5.0/24")),
                    // No member has this address now: shown as it is.
                    via: vec!["10.144.0.77".parse().unwrap()],
                    state: "pending",
                    reason: None,
                    unreachable: None,
                    destinations: None,
                },
            ],
            ..Snapshot::default()
        };
        let mut view = NetworkView {
            device_managed: false,
            settings: &settings,
            joined: Some(Joined {
                running: true,
                failure: None,
                snapshot: &current,
            }),
            static_key: None,
        };
        let tunnel = Tunnel {
            routes: &[],
            routes_version: 0,
            dns_domains: &[],
            host_sources: &[],
        };
        let value = snapshot(&view, std::slice::from_ref(&view), &tunnel);
        let id = |peer: u32| format!("00000000-0000-0000-0000-{peer:012}");
        assert_eq!(
            value["paths"],
            json!([
                {"id": "peer:10.144.0.9", "target": {"peer": id(9)}, "via": [id(3)],
                 "bidirectional": false, "state": "fallback", "unreachable": id(3), "reason": "no_echo"},
                {"id": "subnet:192.168.5.0/24", "target": {"subnet": "192.168.5.0/24"},
                 "via": ["10.144.0.77"], "state": "pending", "unreachable": null,
                 "bidirectional": false, "reason": null},
            ])
        );
        assert_eq!(value["members"][0]["pathState"], "auto");
        assert!(value["members"][0].get("authenticatedStaticKey").is_none());
        assert_eq!(value["members"][0]["unreachable"], Value::Null);
        assert_eq!(value["members"][1]["pathState"], "fallback");
        let encoded = json!(encode_key(&key));
        assert_eq!(value["members"][1]["authenticatedStaticKey"], encoded);
        // 仅有直连尝试记录的成员包含 `direct`。
        assert_eq!(
            value["members"][1]["direct"],
            json!({"state": "backoff", "reason": "all_candidates_failed", "failures": 2})
        );
        assert!(value["members"][0].get("direct").is_none());
        assert_eq!(value["members"][1]["unreachable"], id(3));
        for (running, failure) in [(false, None), (true, Some(Failure::Stopped))] {
            let joined = view.joined.as_mut().unwrap();
            joined.running = running;
            joined.failure = failure;
            let stale = snapshot(&view, std::slice::from_ref(&view), &tunnel);
            assert_eq!(stale["members"][1]["id"], id(9));
            assert!(stale["members"][1].get("authenticatedStaticKey").is_none());
        }
    }

    #[test]
    fn a_joined_network_lists_members_paths_and_subnets() {
        let mut settings = settings("legacy", true);
        settings.instance_id = Some("device-1".into());
        let unknown = Member {
            instance: String::new(),
            ..member(12, "10.144.0.12", &["172.16.0.0/16"], Vec::new())
        };
        let current = Snapshot {
            neighbours: vec![3],
            instance: "11111111-2222-3333-4444-555555555555".into(),
            members: vec![
                member(
                    3,
                    "10.144.0.3",
                    &["192.168.10.0/24", "10.30.0.0/16"],
                    Vec::new(),
                ),
                member(
                    9,
                    "10.144.0.9",
                    &["192.168.10.0/24", "192.168.1.0/24"],
                    vec![3],
                ),
                unknown,
            ],
            system_routes: vec![net("192.168.10.0/24")],
            local_networks_read: true,
            overlaps: vec![net("192.168.1.0/24")],
            not_native: None,
            rejected_advertisements: 2,
            ..Snapshot::default()
        };
        let view = NetworkView {
            device_managed: false,
            settings: &settings,
            joined: Some(Joined {
                running: true,
                failure: None,
                snapshot: &current,
            }),
            static_key: Some([1; 32]),
        };
        // `Registry::tunnel_routes` gives them.
        let routes = [net("10.144.0.0/24"), net("192.168.10.0/24")];
        let domains = ["mesh.internal".to_owned(), "144.10.in-addr.arpa".to_owned()];
        let tunnel = Tunnel {
            routes: &routes,
            routes_version: 4,
            dns_domains: &domains,
            host_sources: &[],
        };
        let value = snapshot(&view, std::slice::from_ref(&view), &tunnel);
        assert_eq!(
            value["tunnel"]["dns"],
            json!({
                "servers": ["198.18.0.2", "fd00::53"],
                "matchDomains": ["mesh.internal", "144.10.in-addr.arpa"],
            })
        );
        assert_eq!(value["network"]["state"], "joined");
        assert_eq!(value["network"]["security"], "forward_secrecy");
        assert_eq!(value["network"]["limitations"], json!(["reference_peers"]));
        assert_eq!(value["network"]["joining"], Value::Null);
        assert_eq!(value["self"]["id"], "device-1");
        // A member whose route information has not arrived is left out.
        assert_eq!(value["members"].as_array().unwrap().len(), 2);
        assert_eq!(value["self"]["name"], "laptop");
        assert_eq!(
            value["self"]["staticKey"],
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
        );
        // A direct member shows its link transport and round-trip time; a
        // relayed one has no transport (this fixture gives it no latency).
        assert_eq!(value["members"][0]["transport"], "tcp");
        assert_eq!(value["members"][0]["latencyMs"], 12);
        assert_eq!(value["members"][1]["transport"], Value::Null);
        assert_eq!(value["members"][1]["latencyMs"], Value::Null);
        let far = &value["members"][1];
        assert!(far.get("domain").is_none());
        assert!(far.get("duplicateOf").is_none());
        assert_eq!(far["address"], "10.144.0.9");
        assert_eq!(far["connection"], "relay");
        assert_eq!(far["hops"], 1);
        assert_eq!(far["latencyMs"], Value::Null);
        assert_eq!(
            far["path"],
            json!([
                "00000000-0000-0000-0000-000000000003",
                "00000000-0000-0000-0000-000000000009"
            ])
        );
        assert_eq!(value["members"][0]["connection"], "direct");
        assert_eq!(value["members"][0]["name"], "host-3");
        let subnets = value["subnets"].as_array().unwrap();
        let lan = subnets
            .iter()
            .find(|s| s["cidr"] == "192.168.10.0/24")
            .unwrap();
        assert_eq!(lan["route"], "mesh");
        assert_eq!(lan["advertisers"][0]["inUse"], true);
        assert_eq!(
            lan["advertisers"][0]["member"],
            "00000000-0000-0000-0000-000000000003"
        );
        assert_eq!(lan["advertisers"][1]["inUse"], false);
        let home = subnets
            .iter()
            .find(|s| s["cidr"] == "192.168.1.0/24")
            .unwrap();
        assert_eq!(home["route"], "local");
        assert_eq!(home["localOverlap"], true);
        // No source was read: the field is there and empty.
        assert_eq!(home["overlapSource"], Value::Null);
        // Not overlapping, but not routed either (for instance beyond
        // `routing.system_routes`): it is not in the tunnel, so not `mesh`.
        let beyond = subnets
            .iter()
            .find(|s| s["cidr"] == "10.30.0.0/16")
            .unwrap();
        assert_eq!(beyond["route"], "local");
        assert_eq!(beyond["localOverlap"], false);
        assert!(!subnets.iter().any(|s| s["cidr"] == "172.16.0.0/16"));
        assert_eq!(value["refusedAdvertisements"], 2);
        assert_eq!(
            value["tunnel"]["routes"],
            json!(["10.144.0.0/24", "192.168.10.0/24"])
        );
        assert_eq!(value["tunnel"]["routesVersion"], 4);
    }

    #[test]
    fn region_info_gives_border_roles_summary_subnets_and_regions() {
        use crate::config::{RegionEntry, RegionInfo};

        let mut settings = settings("legacy", false);
        settings.region_info = Some(RegionInfo {
            code: "eu".into(),
            directory: vec![
                RegionEntry {
                    code: "eu".into(),
                    subnet: net("10.144.0.0/24"),
                },
                RegionEntry {
                    code: "ap".into(),
                    subnet: net("10.150.0.0/16"),
                },
                RegionEntry {
                    code: "am".into(),
                    subnet: net("10.160.0.0/16"),
                },
            ],
            border_addresses: vec!["10.144.0.3".parse().unwrap()],
        });
        let current = Snapshot {
            neighbours: vec![3],
            members: vec![
                // The border node advertises the other region's range and
                // a business subnet of it, plus a legacy range and a business
                // range of no directory region (it also bridges a legacy
                // network), and a slice of this network's own subnet.
                member(
                    3,
                    "10.144.0.3",
                    &[
                        "10.150.0.0/16",
                        "10.150.7.0/24",
                        "192.168.1.0/24",
                        "10.144.0.0/16",
                        "10.144.0.128/25",
                    ],
                    Vec::new(),
                ),
                // Not a border node: the same range from it is a lan.
                member(9, "10.144.0.9", &["10.170.0.0/16"], vec![3]),
            ],
            ..Snapshot::default()
        };
        let tunnel = Tunnel {
            routes: &[],
            routes_version: 1,
            dns_domains: &[],
            host_sources: &[],
        };
        let build = |settings: &MeshSettings| {
            let view = NetworkView {
                device_managed: false,
                settings,
                joined: Some(Joined {
                    running: true,
                    failure: None,
                    snapshot: &current,
                }),
                static_key: None,
            };
            snapshot(&view, std::slice::from_ref(&view), &tunnel)
        };
        let value = build(&settings);
        assert_eq!(value["self"]["region"], "eu");
        assert_eq!(value["members"][0]["role"], "border");
        assert!(value["members"][1].get("role").is_none());
        let subnet = |cidr: &str| {
            value["subnets"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["cidr"] == cidr)
                .unwrap()
                .clone()
        };
        let summary = subnet("10.150.0.0/16");
        assert_eq!(summary["kind"], "summary");
        assert_eq!(summary["region"], "ap");
        // The longest directory prefix names the region.
        assert_eq!(subnet("10.150.7.0/24")["kind"], "summary");
        assert_eq!(subnet("10.150.7.0/24")["region"], "ap");
        // A border node's ranges outside every other region's directory
        // subnet are lan, not summary: a business range, a legacy range
        // that is not in the directory, and a slice of the own region's
        // subnet (listed in the directory, but under the own code).
        for cidr in ["192.168.1.0/24", "10.144.0.0/16", "10.144.0.128/25"] {
            assert_eq!(subnet(cidr)["kind"], "lan", "{cidr}");
        }
        // A lan carries this network's own region, never `null` here.
        assert_eq!(subnet("192.168.1.0/24")["region"], "eu");
        assert_eq!(subnet("10.144.0.0/16")["region"], "eu");
        let lan = subnet("10.170.0.0/16");
        assert_eq!(lan["kind"], "lan");
        assert_eq!(lan["region"], "eu");
        assert_eq!(value["links"], json!([]));
        assert!(value["self"].get("backbone").is_none());
        let id3 = format!("00000000-0000-0000-0000-{:012}", 3);
        assert_eq!(
            value["regions"],
            json!([
                {
                    "code": "eu", "name": "", "local": true,
                    "prefixes": ["10.144.0.0/24"], "borders": [id3],
                    "remoteBorders": [], "reachable": true,
                },
                {
                    "code": "am", "name": "", "local": false,
                    "prefixes": ["10.160.0.0/16"], "borders": [],
                    "remoteBorders": [], "reachable": null,
                },
                {
                    "code": "ap", "name": "", "local": false,
                    "prefixes": ["10.150.0.0/16", "10.150.7.0/24"], "borders": [],
                    "remoteBorders": [], "reachable": true,
                },
            ])
        );

        // Without `region_info` nothing is known of regions or borders.
        let plain = self::settings("legacy", false);
        let value = build(&plain);
        assert!(value["self"].get("region").is_none());
        assert!(value["members"]
            .as_array()
            .unwrap()
            .iter()
            .all(|m| m.get("role").is_none()));
        assert!(value["subnets"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["kind"] == "lan" && s["region"] == Value::Null));
        assert_eq!(value["regions"], json!([]));
        assert_eq!(value["links"], json!([]));
    }

    #[test]
    fn subnet_kinds_follow_the_configured_host_groups_then_external_routes() {
        let mut settings = settings("legacy", false);
        settings.host_groups = vec![HostGroup {
            cidr: net("10.30.0.0/16"),
            gateway: "gw-a".into(),
            backup_gateway: None,
        }];
        settings.external_routes = vec![
            ExternalRoute {
                cidr: net("192.168.10.0/24"),
                bridge: "bridge-3".into(),
                name: Some("外部网络".into()),
            },
            // The host group comes first (rule ①).
            ExternalRoute {
                cidr: net("10.30.0.0/16"),
                bridge: "bridge-x".into(),
                name: None,
            },
            // Configured but advertised by nobody: not listed.
            ExternalRoute {
                cidr: net("100.100.0.0/16"),
                bridge: "bridge-y".into(),
                name: None,
            },
        ];
        let current = Snapshot {
            neighbours: vec![3],
            members: vec![
                member(
                    3,
                    "10.144.0.3",
                    &["192.168.10.0/24", "10.30.0.0/16"],
                    Vec::new(),
                ),
                // Also advertises the external range, but is not in use.
                member(
                    9,
                    "10.144.0.9",
                    &["192.168.10.0/24", "192.168.1.0/24"],
                    vec![3],
                ),
            ],
            overlaps: vec![net("192.168.10.0/24")],
            ..Snapshot::default()
        };
        let view = NetworkView {
            device_managed: false,
            settings: &settings,
            joined: Some(Joined {
                running: true,
                failure: None,
                snapshot: &current,
            }),
            static_key: None,
        };
        let tunnel = Tunnel {
            routes: &[],
            routes_version: 1,
            dns_domains: &[],
            host_sources: &[],
        };
        let value = snapshot(&view, std::slice::from_ref(&view), &tunnel);
        let subnet = |cidr: &str| {
            value["subnets"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["cidr"] == cidr)
                .unwrap()
                .clone()
        };
        let external = subnet("192.168.10.0/24");
        assert_eq!(external["kind"], "external");
        assert_eq!(external["bridge"], "bridge-3");
        assert_eq!(external["name"], "外部网络");
        assert!(external.get("hostGroup").is_none());
        // Labels do not route: local networks were not read, so the range
        // stays local and its overlap with this machine is still reported.
        assert_eq!(external["route"], "local");
        assert_eq!(external["overlaps"], true);
        let group = subnet("10.30.0.0/16");
        assert_eq!(group["kind"], "host_group");
        assert_eq!(
            group["hostGroup"],
            json!({"gateway": "gw-a", "backupGateway": null})
        );
        assert!(group.get("bridge").is_none());
        let lan = subnet("192.168.1.0/24");
        assert_eq!(lan["kind"], "lan");
        assert!(lan.get("bridge").is_none() && lan.get("name").is_none());
        assert!(!value["subnets"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["cidr"] == "100.100.0.0/16"));
        // Only the advertiser in use of an external subnet bridges it.
        assert_eq!(value["members"][0]["bridgesExternal"], true);
        assert_eq!(value["members"][1]["bridgesExternal"], false);

        // Without the sections every subnet is `lan` and nobody bridges.
        let plain = self::settings("legacy", false);
        let view = NetworkView {
            settings: &plain,
            ..view
        };
        let value = snapshot(&view, std::slice::from_ref(&view), &tunnel);
        assert!(value["subnets"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["kind"] == "lan" && s.get("bridge").is_none()));
        assert!(value["members"]
            .as_array()
            .unwrap()
            .iter()
            .all(|m| m["bridgesExternal"] == false));
    }

    #[test]
    fn failures_follow_the_snapshot_contract() {
        let settings = settings("managed", true);
        let current = Snapshot {
            not_native: Some(44),
            neighbours: vec![3],
            ..Snapshot::default()
        };
        let view = |failure, running| NetworkView {
            device_managed: false,
            settings: &settings,
            joined: Some(Joined {
                running,
                failure,
                snapshot: &current,
            }),
            static_key: Some([2; 32]),
        };
        let waiting = view(Some(Failure::NativeKeysPending), false);
        assert_eq!(state(&waiting), "not_joined");
        assert_eq!(
            failure(&waiting),
            json!({"code": "native_keys_pending", "detail": "empty"})
        );
        let refused = view(None, true);
        assert_eq!(state(&refused), "joined");
        assert_eq!(
            failure(&refused),
            json!({"code": "peer_not_native", "detail": "44"})
        );
        assert_eq!(state(&view(Some(Failure::Stopped), false)), "failed");
        assert_eq!(state(&view(None, false)), "joining");
    }

    #[test]
    fn unencrypted_traffic_is_a_failure_only_without_a_neighbour() {
        use crate::link::Refusal;
        let settings = settings("legacy", false);
        let plain = RefusalInfo {
            kind: Refusal::UnencryptedRefused,
            remote: Some("192.0.2.9:40000".parse().unwrap()),
        };
        let failure_of = |snapshot: &Snapshot| {
            failure(&NetworkView {
                device_managed: false,
                settings: &settings,
                joined: Some(Joined {
                    running: true,
                    failure: None,
                    snapshot,
                }),
                static_key: None,
            })
        };
        // A neighbour is up: the network works, no failure.
        let joined = Snapshot {
            neighbours: vec![3],
            refusal: Some(plain),
            ..Snapshot::default()
        };
        assert_eq!(failure_of(&joined), Value::Null);
        // No neighbour: the same code as the other refusals.
        let alone = Snapshot {
            refusal: Some(plain),
            ..Snapshot::default()
        };
        assert_eq!(
            failure_of(&alone),
            json!({"code": "unencrypted_refused", "detail": "192.0.2.9:40000"})
        );
        // The record expired: nothing.
        assert_eq!(failure_of(&Snapshot::default()), Value::Null);
    }

    #[test]
    fn no_secret_is_in_the_snapshot() {
        let mut settings = settings("managed", true);
        settings.private_key = Some(Box::new(zeroize::Zeroizing::new([7; 32])));
        let view = NetworkView {
            device_managed: false,
            settings: &settings,
            joined: None,
            static_key: Some([2; 32]),
        };
        let tunnel = Tunnel {
            routes: &[],
            routes_version: 1,
            dns_domains: &[],
            host_sources: &[],
        };
        let text = snapshot(&view, std::slice::from_ref(&view), &tunnel).to_string();
        assert!(!text.contains("s3cr3t"));
        assert!(!text.contains(&encode_key(&[7; 32])));
    }
}
