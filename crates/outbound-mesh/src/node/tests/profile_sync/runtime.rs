//! Automatic addresses of a user-added network on running nodes (spec
//! §15.10.3 items 1-5), with documentation addresses.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use super::*;
use crate::profile_address::{Reason, Status};

struct StateDir(PathBuf);

impl StateDir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "mesh-auto-address-test-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for StateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config(address: &str, extra: serde_json::Value) -> MeshConfig {
    let mut node = serde_json::json!({
        "address": address,
        "role": "full",
        "instance_id": "device-a",
    });
    for (key, value) in extra.as_object().unwrap() {
        node[key] = value.clone();
    }
    serde_json::from_value(serde_json::json!({
        "config_version": 1,
        "network": {"name": "sample", "secret": "sample-secret", "kind": "legacy"},
        "node": node,
        "peers": [{"server": "peer.example", "port": 40000}],
    }))
    .expect("config parses")
}

fn auto_settings(directory: &Path, extra: serde_json::Value) -> MeshSettings {
    crate::scope::admit_documentation_networks();
    let mut settings = config("", extra).validate_profile_auto().unwrap();
    settings.auto_address.as_mut().unwrap().state_dir = Some(directory.to_path_buf());
    settings
}

fn state(node: &Node) -> Option<Status> {
    node.profile_status()
}

/// An automatic node and a fixed Profile member, not yet connected.
fn pair(directory: &Path, peer: &str, extra: serde_json::Value) -> Net {
    let mut fixed = profile_settings(peer);
    fixed.instance_id = Some("device-b".into());
    let mut net = Net::with(vec![auto_settings(directory, extra), fixed]);
    net.nodes[0].start_profile_addresses(net.now);
    assert!(net.nodes[1].enable_profile_sync());
    net
}

/// Ticks until Data is open on node 0, at most `limit` times.
fn run_until_open(net: &mut Net, limit: u32) -> bool {
    for _ in 0..limit {
        if !net.nodes[0].data_closed() {
            return true;
        }
        net.tick(Duration::from_secs(1));
    }
    !net.nodes[0].data_closed()
}

fn chosen(net: &Net) -> IpNet {
    net.nodes[0].settings().address
}

fn cidr() -> serde_json::Value {
    serde_json::json!({"auto_network": "192.0.2.0/28"})
}

#[test]
fn an_empty_address_needs_the_profile_gate_and_an_eligible_node() {
    crate::scope::admit_documentation_networks();
    assert!(config("", serde_json::json!({})).validate().is_err());
    let settings = config("", cidr()).validate_profile_auto().unwrap();
    assert!(settings.local_addresses().is_empty());
    assert!(settings.virtual_subnets().is_empty());
    assert!(settings.auto_pending(true));

    let mut managed = config("", serde_json::json!({}));
    managed.network.kind = NetworkKind::Managed;
    assert!(managed.validate_profile_auto().is_err());
    for extra in [
        serde_json::json!({"waypoint_relay": true}),
        serde_json::json!({"auto_network": "192.0.2.3/28"}),
        serde_json::json!({"auto_network": "2001:db8::/124"}),
    ] {
        assert!(config("", extra).validate_profile_auto().is_err());
    }
    // A range without an automatic address is a mistake, not a hint.
    let fixed = config("192.0.2.5/24", cidr());
    assert!(fixed.validate_profile_auto().is_err());
}

#[test]
fn without_members_the_cidr_must_be_given_even_though_no_session_is_pending() {
    let directory = StateDir::new();
    let mut net = Net::with(vec![auto_settings(&directory.0, serde_json::json!({}))]);
    net.nodes[0].start_profile_addresses(net.now);
    for _ in 0..5 {
        net.tick(Duration::from_secs(1));
    }
    let node = &mut net.nodes[0];
    // The barrier alone is trivially complete without neighbours.
    assert!(node.profile_initial_sync_ready());
    assert!(node.data_closed());
    assert_eq!(
        state(node),
        Some(Status::Acquiring {
            reason: Reason::NeedRange
        })
    );
    assert!(node.own_info().ipv4.is_none());
}

#[test]
fn an_explicit_cidr_completes_without_neighbours() {
    let directory = StateDir::new();
    let mut net = Net::with(vec![auto_settings(&directory.0, cidr())]);
    net.nodes[0].start_profile_addresses(net.now);
    assert!(run_until_open(&mut net, 10));
    let node = &net.nodes[0];
    assert_eq!(state(node), Some(Status::Ready));
    assert_eq!(node.settings().address.trunc().to_string(), "192.0.2.0/28");
    let address = chosen(&net).address().to_string();
    assert_eq!(node.own_info().ipv4.map(|ip| ip.to_string()), Some(address));
}

#[test]
fn a_prefix_claimed_by_another_local_instance_closes_profile_data() {
    let directory = StateDir::new();
    let mut net = Net::with(vec![auto_settings(&directory.0, cidr())]);
    net.nodes[0].start_profile_addresses(net.now);
    assert!(run_until_open(&mut net, 10));

    let claimed = chosen(&net).trunc();
    net.nodes[0].set_local_networks_with_claims(&[], &[claimed]);
    net.tick(Duration::from_secs(1));
    assert!(net.nodes[0].data_closed());
    assert_eq!(
        state(&net.nodes[0]),
        Some(Status::Acquiring {
            reason: Reason::Exhausted
        })
    );
    assert!(net.nodes[0].own_info().ipv4.is_none());

    net.nodes[0].set_local_networks_with_claims(&[], &[]);
    assert!(run_until_open(&mut net, 10));
    assert_eq!(state(&net.nodes[0]), Some(Status::Ready));
}

#[test]
fn data_stays_closed_until_the_barrier_and_then_uses_a_free_address() {
    let directory = StateDir::new();
    let mut net = pair(&directory.0, "192.0.2.1/28", serde_json::json!({}));
    net.link(0, 1);
    net.settle();
    let packet = [0u8; 20];
    let now = net.now;
    assert!(net.nodes[0].data_closed());
    assert!(net.nodes[0].send_ip(&packet, now).is_err());
    assert!(run_until_open(&mut net, 30));
    let address = chosen(&net);
    assert_eq!(address.trunc().to_string(), "192.0.2.0/28");
    assert_ne!(address.address().to_string(), "192.0.2.1");
    assert_eq!(state(&net.nodes[0]), Some(Status::Ready));
}

#[test]
fn members_keep_their_addresses_shown_while_this_node_chooses_its_own() {
    let directory = StateDir::new();
    // An intranet address: the route table's own scope check applies to it.
    let mut net = pair(&directory.0, "10.144.0.1/28", serde_json::json!({}));
    net.link(0, 1);
    net.settle();
    // Route information is sent by a tick.
    net.tick(Duration::from_secs(1));
    let peer = net.nodes[1].id();
    let node = &net.nodes[0];
    assert!(node.data_closed());
    assert!(node.peer_info(peer).is_some());
    // The route table refuses the address: there is no subnet to hold it.
    let accepted = node.route_table().peer(PeerId(peer));
    let accepted = accepted.map(|view| view.addresses.to_vec());
    let accepted = accepted.unwrap_or_default();
    assert!(accepted.is_empty());
    assert_eq!(
        node.shown_addresses(peer, accepted),
        ["10.144.0.1".parse::<std::net::IpAddr>().unwrap()]
    );
    assert!(run_until_open(&mut net, 30));
}

#[test]
fn a_restart_keeps_the_saved_address() {
    let learn = |directory: &Path, peer: &str| {
        let mut net = pair(directory, peer, serde_json::json!({}));
        net.link(0, 1);
        net.settle();
        assert!(run_until_open(&mut net, 30));
        chosen(&net)
    };
    // What the device would pick with nothing saved.
    let first = learn(&StateDir::new().0, "192.0.2.1/28");
    // The same device, the first choice taken: it saves another address.
    let directory = StateDir::new();
    let taken = first.address().to_string() + "/28";
    let saved = learn(&directory.0, &taken);
    assert_ne!(saved.address(), first.address());
    // After the restart the first choice is free again and still not used.
    let peer = ["192.0.2.1", "192.0.2.2", "192.0.2.3"]
        .into_iter()
        .find(|host| *host != saved.address().to_string() && *host != first.address().to_string())
        .unwrap();
    let again = learn(&directory.0, &format!("{peer}/28"));
    assert_eq!(again.address(), saved.address());
}

#[test]
fn a_conflicting_fixed_claim_closes_data_and_selects_again() {
    let directory = StateDir::new();
    let mut net = pair(&directory.0, "192.0.2.1/28", serde_json::json!({}));
    net.link(0, 1);
    net.settle();
    assert!(run_until_open(&mut net, 30));
    let first = chosen(&net);

    // The fixed member now announces the address the terminal holds.
    let now = net.now;
    let mut info = net.nodes[1].sync.own().clone();
    info.ipv4 = Some(first.address().to_string().parse().unwrap());
    info.network_length = 28;
    net.nodes[1].sync.set_own(info, now);
    let mut closed = false;
    for _ in 0..30 {
        net.tick(Duration::from_secs(1));
        closed |= net.nodes[0].data_closed();
        if closed {
            break;
        }
    }
    assert!(closed, "Data must close when the address is claimed");
    assert!(run_until_open(&mut net, 60));
    assert_ne!(chosen(&net).address(), first.address());
    assert_eq!(state(&net.nodes[0]), Some(Status::Ready));
}

#[test]
fn a_node_without_identity_or_state_directory_never_opens_data() {
    crate::scope::admit_documentation_networks();
    let mut settings = config("", cidr()).validate_profile_auto().unwrap();
    settings.auto_address.as_mut().unwrap().state_dir = None;
    settings.instance_id = None;
    let mut net = Net::with(vec![settings]);
    net.nodes[0].start_profile_addresses(net.now);
    for _ in 0..5 {
        net.tick(Duration::from_secs(1));
    }
    assert!(net.nodes[0].data_closed());
    assert_eq!(
        state(&net.nodes[0]),
        Some(Status::Acquiring {
            reason: Reason::Unavailable
        })
    );
}

#[test]
fn a_fixed_member_that_serves_snapshots_lets_the_terminal_start() {
    let directory = StateDir::new();
    let mut fixed = profile_settings("192.0.2.1/28");
    fixed.instance_id = Some("device-b".into());
    let mut net = Net::with(vec![
        auto_settings(&directory.0, serde_json::json!({})),
        fixed,
    ]);
    net.nodes[0].start_profile_addresses(net.now);
    assert!(net.nodes[1].serve_profile_snapshots());
    net.link(0, 1);
    net.settle();
    assert!(run_until_open(&mut net, 30));
    assert_eq!(state(&net.nodes[0]), Some(Status::Ready));
}

#[test]
fn a_fixed_member_without_snapshots_is_not_taken_for_a_verified_legacy_one() {
    let directory = StateDir::new();
    let mut fixed = profile_settings("192.0.2.1/28");
    fixed.instance_id = Some("device-b".into());
    let mut net = Net::with(vec![
        auto_settings(&directory.0, serde_json::json!({})),
        fixed,
    ]);
    net.nodes[0].start_profile_addresses(net.now);
    net.link(0, 1);
    net.settle();
    assert!(!run_until_open(&mut net, 30));
    assert!(net.nodes[0].data_closed());
    assert_eq!(
        state(&net.nodes[0]),
        Some(Status::Acquiring {
            reason: Reason::InitialSync
        })
    );
}

#[test]
fn only_a_profile_network_serves_snapshots_and_only_before_connections() {
    let mut managed = profile_settings("192.0.2.1/28");
    managed.kind = NetworkKind::Managed;
    let mut net = Net::with(vec![managed, profile_settings("192.0.2.2/28")]);
    assert!(!net.nodes[0].serve_profile_snapshots());
    assert!(!net.nodes[0].sync.profile_sync_enabled());
    net.link(0, 1);
    assert!(!net.nodes[1].serve_profile_snapshots());
}

/// Ticks until Data closes on node 0, at most `limit` times.
fn run_until_closed(net: &mut Net, limit: u32) -> bool {
    for _ in 0..limit {
        net.tick(Duration::from_secs(1));
        if net.nodes[0].data_closed() {
            return true;
        }
    }
    false
}

#[test]
fn a_rebuilt_session_closes_data_of_an_installed_address() {
    let directory = StateDir::new();
    let mut net = pair(&directory.0, "192.0.2.1/28", serde_json::json!({}));
    net.link(0, 1);
    net.settle();
    assert!(run_until_open(&mut net, 30));
    assert!(net.nodes[0].profile_initial_sync_holds());

    net.nodes[0].sync.invalidate_profile_peer(101);
    assert!(!net.nodes[0].profile_initial_sync_holds());
    assert!(run_until_closed(&mut net, 3), "Data must close at once");
    // Reopening goes through the full barrier again.
    assert!(run_until_open(&mut net, 60));
    assert_eq!(state(&net.nodes[0]), Some(Status::Ready));
}

#[test]
fn a_parallel_link_closes_data_of_an_installed_address() {
    let directory = StateDir::new();
    let mut net = pair(&directory.0, "192.0.2.1/28", serde_json::json!({}));
    net.link(0, 1);
    net.settle();
    assert!(run_until_open(&mut net, 30));
    assert!(net.nodes[0].profile_initial_sync_holds());

    net.link(0, 1);
    net.settle();
    assert!(!net.nodes[0].profile_initial_sync_holds());
    assert!(run_until_closed(&mut net, 3), "Data must close at once");
    assert!(run_until_open(&mut net, 60));
    assert_eq!(state(&net.nodes[0]), Some(Status::Ready));
}
