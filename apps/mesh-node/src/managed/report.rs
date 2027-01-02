//! The status one managed network reports: its network and bridge fields and the running instance's snapshot.

use super::*;
use mesh_bridge::apply::ALERT_APPLY_FAILED;
use mesh_bridge::apply::ALERT_IPV6_FORWARDING_OFF;
use outbound_mesh::config::GatewayRole;
use outbound_mesh::config::PathTarget;
use outbound_mesh::dns::Names;
use outbound_mesh::status::ExternalBridgeStatus;
use outbound_mesh::status::HostGroupState;
use outbound_mesh::status::ManagedDestination;
use outbound_mesh::status::ManagedNetworkStatus;
use outbound_mesh::status::ManagedPath;
use outbound_mesh::status::ManagedPathTarget;
use outbound_mesh::status::ManagedPeer;
use outbound_mesh::status::NetworkFailure;
use outbound_mesh::waypoint::Reason;
use std::net::IpAddr;
use std::time::SystemTime;

pub(super) fn network_status(instance: &Instance) -> ManagedNetworkStatus {
    fn failure(code: FailureCode, detail: &str) -> Option<NetworkFailure> {
        Some(NetworkFailure {
            code,
            detail: detail.to_owned(),
        })
    }
    fn start_refused(detail: &str) -> Alert {
        Alert {
            code: AlertCode::StartRefused,
            address: None,
            peer: String::new(),
            detail: detail.to_owned(),
        }
    }
    let mut status = ManagedNetworkStatus::stopped(instance.tag.clone(), "");
    // Skipped entries are known from the configuration alone, also while
    // the network waits or was refused.
    if instance.settings.dns.enabled {
        status.refused_names = instance.settings.dns.refused.clone();
    }
    status.forward_secrecy = instance.settings.security.has_forward_secrecy();
    match &instance.state {
        State::Waiting(detail) => {
            status.error = "native_keys_pending".to_owned();
            status.failure = failure(FailureCode::NativeKeysPending, detail);
        }
        State::Refused(code, detail) => {
            status.error.clone_from(detail);
            status.failure = failure(*code, detail);
            status.alerts.push(start_refused(detail));
            // Nothing of a bridge stays for a network that did not start.
            status.external_bridge = Some(None);
        }
        State::Running(running) => {
            if let Some(exit) = lock(&running.exit).clone() {
                status.error.clone_from(&exit);
                status.failure = failure(FailureCode::StartRefused, &exit);
                status.alerts.push(start_refused(&exit));
            } else if running.task.is_finished() {
                status.error = "stopped".to_owned();
            } else {
                let snapshot = running.snapshot.borrow();
                fill_running(
                    &mut status,
                    &instance.settings,
                    &snapshot,
                    running.started.elapsed(),
                    &running.withheld,
                );
                status
                    .alerts
                    .extend(running.host_alerts.alert(&running.withheld));
                status.alerts.extend(running.group_alert.iter().cloned());
            }
            // The rules stay until the network is stopped or replaced.
            bridge_status(&mut status, running.bridge.as_ref());
        }
        State::Native(running) => running.describe(&mut status, &instance.settings),
    }
    status
}

/// `externalBridge` and the bridge's alerts of a started network: `null`
/// without a bridge.
pub(super) fn bridge_status(status: &mut ManagedNetworkStatus, bridge: Option<&Bridge>) {
    let Some(bridge) = bridge else {
        status.external_bridge = Some(None);
        return;
    };
    status.external_bridge = Some(bridge.status().map(|applied| ExternalBridgeStatus {
        allow_digest: applied.allow_digest.clone(),
        allow_count: applied.allow_count,
        routes_digest: applied.routes_digest.clone(),
        applied_at: applied.applied_at.clone(),
    }));
    for alert in bridge.alerts() {
        let code = match alert.code {
            ALERT_APPLY_FAILED => AlertCode::ExternalBridgeApplyFailed,
            ALERT_IPV6_FORWARDING_OFF => AlertCode::ExternalBridgeIpv6ForwardingOff,
            _ => continue,
        };
        status.alerts.push(Alert {
            code,
            address: None,
            peer: String::new(),
            detail: alert.detail,
        });
    }
}

/// The status of a running network from its driver's snapshot, `up` after
/// it started.
pub(super) fn fill_running(
    status: &mut ManagedNetworkStatus,
    settings: &MeshSettings,
    snapshot: &Snapshot,
    up: Duration,
    withheld: &[IpNet],
) {
    status.running = true;
    status.address = Some(settings.address);
    crate::auto_host::report(status, settings, snapshot);
    let address_of = |peer: u32| -> Option<IpAddr> {
        snapshot
            .members
            .iter()
            .find(|member| member.peer_id == peer)
            .and_then(|member| member.addresses.first().copied())
    };
    status.peers = snapshot
        .members
        .iter()
        .filter_map(|member| {
            Some(ManagedPeer {
                address: *member.addresses.first()?,
                subnets: member.subnets.clone(),
                via: member
                    .via
                    .iter()
                    .filter_map(|&relay| address_of(relay))
                    .collect(),
                hops: member.hops,
                latency_ms: member.latency_ms,
                forward_secrecy: status.forward_secrecy,
                path_state: member.path_state,
                unreachable: member.unreachable,
            })
        })
        .collect();
    status.paths = snapshot
        .paths
        .iter()
        .map(|path| ManagedPath {
            bidirectional: path.bidirectional,
            id: path.id.clone(),
            target: match path.target {
                PathTarget::Peer(address) => ManagedPathTarget::Peer(address),
                PathTarget::Subnet(net) => ManagedPathTarget::Subnet(net.to_string()),
            },
            via: path.via.clone(),
            state: path.state,
            unreachable: path.unreachable,
            reason: path.reason.map(Reason::as_str),
            destination_states: path.destinations.as_ref().map(|states| {
                states
                    .iter()
                    .map(|item| ManagedDestination {
                        gateway: item.gateway,
                        state: item.state,
                        reason: item.reason.map(Reason::as_str),
                        unreachable: item.unreachable,
                        count: item.count,
                    })
                    .collect()
            }),
        })
        .collect();
    // One reason, the more pressing first: a refusal (handshake that did
    // not complete, or unencrypted traffic) while no peer is up, then no
    // configured peer reached, then a refused member. Unencrypted traffic
    // with a neighbour is an alert below (docs/architecture/mesh-status.md).
    let unreachable =
        !settings.peers.is_empty() && snapshot.neighbours.is_empty() && up >= UNREACHABLE_AFTER;
    status.failure = if let Some(info) = snapshot.join_refusal() {
        Some(NetworkFailure::refused(info))
    } else if unreachable {
        Some(NetworkFailure {
            code: FailureCode::UnreachablePeers,
            detail: settings.peers.len().to_string(),
        })
    } else {
        snapshot.not_native.map(|peer| NetworkFailure {
            code: FailureCode::PeerNotNative,
            detail: peer.to_string(),
        })
    };
    status.rejected_advertisements = snapshot.rejected_advertisements;
    status.overlaps.clone_from(&snapshot.overlaps);
    status.alerts = snapshot
        .address_conflicts
        .iter()
        .map(|&(peer_id, address)| {
            let member = snapshot
                .members
                .binary_search_by_key(&peer_id, |member| member.peer_id)
                .ok()
                .map(|index| &snapshot.members[index]);
            let detail = member
                .and_then(|member| member.hostname.as_deref())
                .filter(|hostname| !hostname.is_empty())
                .map(|hostname| format!("node_id={peer_id}, hostname={}", hostname.escape_debug()))
                .unwrap_or_else(|| format!("node_id={peer_id}"));
            Alert {
                code: AlertCode::AddressConflict,
                address: Some(address),
                peer: member
                    .filter(|member| member.instance != "00000000-0000-0000-0000-000000000000")
                    .map(|member| member.instance.clone())
                    .unwrap_or_default(),
                detail,
            }
        })
        .chain(snapshot.foreign_overlaps.iter().map(|subnet| Alert {
            code: AlertCode::ForeignRouteOverlap,
            address: None,
            peer: String::new(),
            detail: subnet.to_string(),
        }))
        .collect();
    if let Some(evidence) = &settings.address_allocations {
        let now = SystemTime::now();
        status.alerts.extend(
            status
                .peers
                .iter()
                .filter(|peer| evidence.allocated(peer.address, now) == Some(false))
                .map(|peer| Alert {
                    code: AlertCode::AddressUnmanaged,
                    address: Some(peer.address),
                    peer: String::new(),
                    detail: String::new(),
                }),
        );
    }
    name_status(status, settings, snapshot.names.as_deref());
    // The groups this node serves: `settings` is the instance's, whose
    // `withheld_groups` is empty, so every group shows.
    status.host_groups = settings
        .gateway_groups()
        .into_iter()
        .map(|(group, role)| HostGroupState {
            cidr: group.cidr,
            role: match role {
                GatewayRole::Gateway => "gateway",
                GatewayRole::Backup => "backup",
            },
            advertising: snapshot.advertising.contains(&group.cidr),
            withheld: withheld.contains(&group.cidr),
        })
        .collect();
    if snapshot.left_out_subnets > 0 {
        status.alerts.push(Alert {
            code: AlertCode::SubnetsLeftOut,
            address: None,
            peer: String::new(),
            detail: format!(
                "{} advertised prefixes are not sent: route information has no room left for them",
                snapshot.left_out_subnets
            ),
        });
    }
    // Unencrypted traffic dropped while a neighbour is up: the network
    // works, so it is an alert and not `network.failure`
    // (docs/architecture/mesh-status.md).
    if let Some(info) = snapshot.unencrypted_refusal() {
        status.alerts.push(Alert {
            code: AlertCode::UnencryptedRefused,
            address: None,
            peer: String::new(),
            detail: info
                .remote
                .map(|address| address.to_string())
                .unwrap_or_default(),
        });
    }
    for peer in &snapshot.refused_key_changes {
        status.alerts.push(Alert {
            code: AlertCode::PeerKeyChanged,
            address: address_of(*peer),
            peer: String::new(),
            detail: peer.to_string(),
        });
    }
    if snapshot.counters.oversize_rpc > 0 {
        status.alerts.push(Alert {
            code: AlertCode::RpcOversize,
            address: None,
            peer: String::new(),
            detail: snapshot.counters.oversize_rpc.to_string(),
        });
    }
    if snapshot.system_routes_truncated > 0 {
        status.alerts.push(Alert {
            code: AlertCode::SystemRoutesTruncated,
            address: None,
            peer: String::new(),
            detail: snapshot.system_routes_truncated.to_string(),
        });
    }
    let counters = &snapshot.counters;
    let oversize = |detail: String| Alert {
        code: AlertCode::SyncOversize,
        address: None,
        peer: String::new(),
        detail,
    };
    if let Some((peer, bytes)) = snapshot.sync_oversize.received {
        status.alerts.push(oversize(format!(
            "received: route sync of at least {bytes} bytes from neighbour {peer} over the \
             8 MiB limit ({} received over the limit)",
            counters.oversize_calls
        )));
    }
    if !snapshot.sync_oversize.undelivered.is_empty() {
        let peers: Vec<String> = snapshot
            .sync_oversize
            .undelivered
            .iter()
            .map(ToString::to_string)
            .collect();
        status.alerts.push(oversize(format!(
            "undelivered: connection graph not taken by node {} within 120 s, sync session \
             closed; may also come from the link or the neighbour ({} sessions closed, {} \
             error answers)",
            peers.join(", "),
            counters.graph_timeouts,
            counters.sync_errors
        )));
    }
    if counters.refused_at_capacity > 0 || counters.refused_over_budget > 0 {
        status.alerts.push(oversize(format!(
            "capacity: node table full ({} entries) or information budget (16 MiB) reached; \
             {} refused or evicted at the table limit, {} refused over the budget",
            outbound_mesh::route::sync::MAX_NODES,
            counters.refused_at_capacity,
            counters.refused_over_budget
        )));
    }
    if counters.cut_graphs > 0 {
        status.alerts.push(oversize(format!(
            "cut: connection graph sent without its farthest rows {} times, past the graph \
             limits or halved for delivery; the rows left out are sent again",
            counters.cut_graphs
        )));
    }
}

/// The name list and its alerts, on either plane.
pub(super) fn name_status(
    status: &mut ManagedNetworkStatus,
    settings: &MeshSettings,
    names: Option<&Names>,
) {
    let Some(names) = names else {
        return;
    };
    // Names only while they are on (spec §15.9.2 item 8).
    if names.enabled() {
        status.names = names.entries().to_vec();
        status.refused_names = names.refused().to_vec();
    }
    // The panel's resolver address is this node's own: it is not
    // intercepted (spec §15.9.2 item 8).
    if names.resolver_conflict() {
        status.alerts.push(Alert {
            code: AlertCode::ResolverAddressConflict,
            address: settings.dns.resolver_address,
            peer: String::new(),
            detail: String::new(),
        });
    }
    let left_out = names.reverse_zones_truncated();
    if left_out > 0 {
        status.alerts.push(Alert {
            code: AlertCode::ReverseZonesTruncated,
            address: None,
            peer: String::new(),
            detail: left_out.to_string(),
        });
    }
}
