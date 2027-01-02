//! Source checks, access rules and the flow table against the reference cases
//! (V16, V17, V24; mesh-native §4.5 and §12).

use std::collections::BTreeMap;
use std::net::IpAddr;

use mesh_native_core::authorization::PeerAuthorization;
use mesh_native_core::{MonoMs, WallTime};
use mesh_native_graph::{AccessList, AccessQuery, Action, Prefix, Role, Rule, BACKBONE_GROUP};
use mesh_native_node::{
    AccessFilter, FlowLimits, LocalPolicy, PacketDrop, PeerDirectory, PeerGrant, PeerRecord,
    SourceIndex,
};

const CASES: &str = include_str!("vectors/access.tsv");
/// This node. It is in group 10 and also serves 10.8.0.0/24.
const ME: u32 = 1;
/// A border node: it carries the other region, 10.2.0.0/16.
const BORDER: u32 = 4;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn prefix(text: &str) -> Prefix {
    let (address, length) = text.split_once('/').unwrap();
    let mut bytes = [0; 16];
    let family = match ip(address) {
        IpAddr::V4(v4) => {
            bytes[..4].copy_from_slice(&v4.octets());
            4
        }
        IpAddr::V6(v6) => {
            bytes = v6.octets();
            6
        }
    };
    Prefix::new(family, length.parse().unwrap(), bytes).unwrap()
}

fn rule(protocol: u8, source_group: Option<u16>, ports: &[u16]) -> Rule {
    Rule {
        action: Action::Allow,
        protocol,
        forwarded_ok: false,
        src_groups: source_group.into_iter().collect(),
        dst_groups: Vec::new(),
        src_prefixes: Vec::new(),
        dst_prefixes: Vec::new(),
        ports: ports.iter().map(|&port| (port, port)).collect(),
    }
}

fn forwarded(protocol: u8, source: &str, destinations: &[&str], ports: &[u16]) -> Rule {
    Rule {
        forwarded_ok: true,
        src_prefixes: vec![prefix(source)],
        dst_prefixes: destinations.iter().map(|text| prefix(text)).collect(),
        ..rule(protocol, None, ports)
    }
}

fn rules() -> AccessList {
    let telnet = Rule {
        action: Action::Deny,
        ..rule(6, None, &[23])
    };
    let dns = Rule {
        dst_groups: vec![10],
        ..rule(17, Some(20), &[53])
    };
    AccessList {
        default_allow: false,
        rules: vec![
            telnet,
            dns,
            rule(6, Some(20), &[22, 80]),
            rule(1, Some(20), &[]),
            forwarded(6, "192.168.7.0/24", &["10.1.0.1/32"], &[443]),
            forwarded(0, "10.2.0.0/16", &["10.1.0.1/32", "10.8.0.0/24"], &[]),
            rule(17, Some(0), &[5000]),
        ],
    }
}

/// Peer `n` has the address 10.1.0.n; 2 also has fd00::2.
fn grant(peer: u32) -> PeerGrant {
    let vaddr4 = [10, 1, 0, peer as u8];
    let mut vaddr6 = [0; 16];
    let mut allowed_src = vec![prefix(&format!("10.1.0.{peer}/32"))];
    if peer == 2 {
        vaddr6[0] = 0xfd;
        vaddr6[15] = 2;
        allowed_src.push(prefix("fd00::2/128"));
    }
    // The gateway also speaks for the hosts behind it.
    if peer == 3 {
        allowed_src.push(prefix("192.168.7.0/24"));
    }
    PeerGrant {
        generation: 1,
        static_key_hash: [0; 16],
        certificate_not_after: u64::MAX,
        role: Role::Full,
        groups: if peer == 5 {
            Vec::new()
        } else {
            vec![peer as u16 * 10]
        },
        allowed_src,
        vaddr4,
        vaddr6,
    }
}

fn local() -> LocalPolicy {
    let mut vaddr6 = [0; 16];
    vaddr6[0] = 0xfd;
    vaddr6[15] = 1;
    LocalPolicy {
        node_id: ME,
        groups: vec![10],
        vaddr4: [10, 1, 0, 1],
        vaddr6,
        advertise: vec![prefix("10.8.0.0/24")],
        certificate_mismatch: false,
    }
}

struct Network(AccessList);

impl PeerDirectory for Network {
    fn network_id(&self) -> [u8; 16] {
        [0; 16]
    }

    fn graph_version(&self) -> u64 {
        1
    }

    fn now(&self, wall: WallTime, _monotonic: MonoMs) -> WallTime {
        wall
    }

    fn peer(&self, _node_id: u32) -> Option<PeerRecord> {
        None
    }

    fn may_relay(&self, _node_id: u32) -> bool {
        false
    }

    fn node_by_static_key(&self, _static_public: &[u8; 32]) -> Option<u32> {
        None
    }

    fn authorize(&self, _request: PeerAuthorization<'_>, _now_secs: u64) -> Option<PeerGrant> {
        None
    }

    fn permits(&self, _node_id: u32, _grant: &PeerGrant) -> bool {
        false
    }

    fn local(&self, _node_id: u32, _certificate: &[u8]) -> Option<LocalPolicy> {
        Some(local())
    }

    fn carries(&self, node_id: u32, address: IpAddr) -> bool {
        node_id == BORDER && prefix("10.2.0.0/16").covers(address)
    }

    fn routes(&self, node_id: u32, address: IpAddr) -> bool {
        let advertised = match node_id {
            ME => Some("10.8.0.0/24"),
            3 => Some("192.168.7.0/24"),
            _ => None,
        };
        address == ip(&format!("10.1.0.{node_id}"))
            || advertised.is_some_and(|text| prefix(text).covers(address))
            || self.carries(node_id, address)
    }

    fn access_list(&self) -> &AccessList {
        &self.0
    }

    fn fill_sources(&self, _sources: &mut SourceIndex) {}
}

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn decide(
    filter: &mut AccessFilter,
    network: &Network,
    policy: Option<&LocalPolicy>,
    (now, direction, peer): (MonoMs, &str, u32),
    packet: &[u8],
) -> Result<(), PacketDrop> {
    if direction == "out" {
        let checked = filter.outbound(network, peer, packet)?;
        filter.track(now, &checked)
    } else {
        filter.inbound(now, network, policy, (peer, &grant(peer)), packet)
    }
}

#[test]
fn reference_cases_are_decided_as_written() {
    let network = Network(rules());
    let policy = local();
    let mut filters: BTreeMap<&str, AccessFilter> = BTreeMap::new();
    for (line, row) in CASES.lines().enumerate().skip(1) {
        let fields: Vec<&str> = row.split('\t').collect();
        let [scenario, millis, direction, peer, packet, expected] = fields[..] else {
            panic!("line {line}");
        };
        let limits = if scenario == "limits" {
            FlowLimits {
                entries: 4,
                per_peer: 3,
                new_per_second: 2,
            }
        } else {
            FlowLimits::DESKTOP
        };
        let filter = filters
            .entry(scenario)
            .or_insert_with(|| AccessFilter::new(limits));
        let step = (
            MonoMs(millis.parse().unwrap()),
            direction,
            peer.parse().unwrap(),
        );
        let policy = (scenario != "nopolicy").then_some(&policy);
        let decision = decide(filter, &network, policy, step, &bytes(packet));
        let decision = decision.map_or_else(|drop| format!("{drop:?}"), |()| "ok".into());
        assert_eq!(decision, expected, "line {}", line + 1);
    }
}

fn udp(from: u8, to: u8, ports: (u16, u16)) -> Vec<u8> {
    let mut packet = vec![0; 28];
    packet[0] = 0x45;
    packet[3] = 28;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&[10, 1, 0, from]);
    packet[16..20].copy_from_slice(&[10, 1, 0, to]);
    packet[20..22].copy_from_slice(&ports.0.to_be_bytes());
    packet[22..24].copy_from_slice(&ports.1.to_be_bytes());
    packet[25] = 8;
    packet
}

#[test]
fn a_forgotten_peer_loses_its_flows_and_no_other_does() {
    let network = Network(rules());
    let policy = local();
    let mut filter = AccessFilter::new(FlowLimits::DESKTOP);
    let now = MonoMs(0);
    for peer in [2, 3, 5] {
        for port in [50_000, 50_001] {
            let packet = udp(1, peer, (port, 9_999));
            let step = (now, "out", u32::from(peer));
            decide(&mut filter, &network, None, step, &packet).unwrap();
        }
    }
    filter.forget(3);
    assert_eq!(filter.flows(), 4);
    for (peer, expected) in [(2, Ok(())), (3, Err(PacketDrop::Denied)), (5, Ok(()))] {
        let packet = udp(peer, 1, (9_999, 50_001));
        let step = (now, "in", u32::from(peer));
        let decision = decide(&mut filter, &network, Some(&policy), step, &packet);
        assert_eq!(decision, expected, "peer {peer}");
    }
}

/// Backbone packets have no session: the reserved group, always forwarded.
#[test]
fn backbone_packets_match_only_forwarded_rules_of_the_reserved_group() {
    let query = AccessQuery {
        source: ip("10.2.5.5"),
        destination: ip("10.1.0.1"),
        protocol: Some(17),
        destination_port: Some(5000),
        icmp_type: None,
        source_groups: &[BACKBONE_GROUP],
        destination_groups: &[10],
        forwarded: true,
    };
    assert!(rules().permits(&query));
    let mut narrowed = rules();
    for rule in &mut narrowed.rules {
        rule.src_groups = vec![20];
    }
    assert!(!narrowed.permits(&query));
    let open = AccessList {
        default_allow: true,
        rules: Vec::new(),
    };
    assert!(!open.permits(&query));
}
