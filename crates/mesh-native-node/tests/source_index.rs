//! Acceptance cases for the source index: port rebinding, squatted
//! registrations, members behind one address, and the capacity bounds.

use mesh_native_core::admission::{AdmissionConfig, Known, Resources, Source, SourceClassifier};
use mesh_native_core::MonoMs;
use mesh_native_node::{SourceIndex, VERIFIED_PER_MEMBER};
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;

const IP: &str = "192.0.2.15";

fn at(port: u16) -> SocketAddr {
    SocketAddr::new(IP.parse().unwrap(), port)
}

fn ip() -> IpAddr {
    IP.parse().unwrap()
}

fn slot(value: u32) -> NonZeroU32 {
    NonZeroU32::new(value).unwrap()
}

fn udp(index: &SourceIndex, port: u16) -> Known {
    index.classify(Source::Udp(at(port)))
}

fn index(members: &[(u32, &[SocketAddr])]) -> SourceIndex {
    let mut index = SourceIndex::new(8);
    index.set_members(members.iter().map(|&(id, list)| (id, list.to_vec())));
    index
}

#[test]
fn a_rebound_port_keeps_its_member() {
    let mut index = index(&[(7, &[]), (8, &[])]);
    assert!(index.set_session(slot(1), 7, at(4000)));
    assert_eq!(udp(&index, 4001), Known::Member(7));

    assert!(index.set_session(slot(2), 8, at(5000)));
    assert_eq!(udp(&index, 4000), Known::Member(7));
    assert_eq!(udp(&index, 5000), Known::Member(8));
    assert_eq!(udp(&index, 6000), Known::Shared(ip()));

    // Moving a session replaces its endpoint.
    assert!(index.set_session(slot(2), 8, "192.0.2.16:5000".parse().unwrap()));
    assert_eq!(udp(&index, 6000), Known::Member(7));
}

#[test]
fn an_earlier_session_endpoint_stays_verified() {
    let mut index = index(&[(7, &[at(4000)]), (8, &[at(5000)])]);
    assert_eq!(udp(&index, 6000), Known::Shared(ip()));
    assert!(index.set_session(slot(1), 7, at(4000)));
    index.remove_session(slot(1));
    assert_eq!(udp(&index, 6000), Known::Member(7));
}

#[test]
fn a_translated_or_connected_port_verifies_the_registered_ip() {
    let mut index = index(&[(7, &[at(4000)]), (9, &[at(4000)])]);
    // Seen only on a NAT port or a TCP source port, never on its listen port.
    assert!(index.set_session(slot(1), 7, at(61000)));
    index.remove_session(slot(1));
    assert_eq!(udp(&index, 62000), Known::Member(7));
    // A second member proved at the same IP makes it shared.
    assert!(index.set_session(slot(2), 9, at(63000)));
    index.remove_session(slot(2));
    assert_eq!(udp(&index, 62000), Known::Shared(ip()));
}

#[test]
fn squatting_a_registration_gains_nothing() {
    let mut index = index(&[(7, &[at(4000)]), (9, &[at(4000)])]);
    assert_eq!(udp(&index, 4000), Known::Shared(ip()));
    assert!(index.record_verified(7, ip()));
    assert_eq!(udp(&index, 4000), Known::Member(7));
    assert_eq!(udp(&index, 4999), Known::Member(7));
    // The squatter proves only an address of its own.
    assert!(index.record_verified(9, "192.0.2.99".parse().unwrap()));
    assert_eq!(udp(&index, 4000), Known::Member(7));
}

#[test]
fn only_enabled_members_are_known() {
    let mut index = index(&[(7, &[at(4000)])]);
    assert!(index.set_session(slot(1), 7, at(4000)));
    let forwarded = Source::Forwarded {
        peer: 7,
        session: 1,
        src_node: 9,
    };
    assert_eq!(index.classify(forwarded), Known::Member(7));
    index.set_members([(8, Vec::new())]);
    assert_eq!(index.classify(forwarded), Known::Unknown);
    assert_eq!(udp(&index, 4000), Known::Unknown);
}

#[test]
fn an_ipv4_mapped_source_matches_its_ipv4_endpoint() {
    let index = index(&[(7, &[at(4000)])]);
    let mapped = Source::Tcp("[::ffff:192.0.2.15]:9000".parse().unwrap());
    assert_eq!(index.classify(mapped), Known::Member(7));
}

#[test]
fn session_slots_are_bounded() {
    let mut index = SourceIndex::new(2);
    index.set_members([(7, Vec::new())]);
    assert!(index.set_session(slot(1), 7, at(1)));
    assert!(index.set_session(slot(2), 7, at(2)));
    assert!(!index.set_session(slot(3), 7, at(3)));
    assert!(index.set_session(slot(2), 7, at(4)));
    index.remove_session(slot(1));
    assert!(index.set_session(slot(3), 7, at(3)));
}

#[test]
fn verified_addresses_are_bounded_and_registered_ones_survive() {
    let on = |host: u8| SocketAddr::new(IpAddr::from([198, 51, 100, host]), 4000);
    let known = |index: &SourceIndex, host| index.classify(Source::Udp(on(host)));
    let mut index = index(&[(7, &[on(1)])]);
    assert!(index.record_verified(7, on(1).ip()));
    let last = 2 * VERIFIED_PER_MEMBER as u8 + 2;
    for host in 2..=last {
        assert!(index.record_verified(7, on(host).ip()));
    }
    index.set_members([(7, vec![on(1)]), (8, vec![on(1)])]);
    assert_eq!(known(&index, 1), Known::Member(7));
    // Host 2 was evicted, so registering it proves nothing; the newest stayed.
    index.set_members([(7, vec![on(2)]), (8, vec![on(2)])]);
    assert_eq!(known(&index, 2), Known::Shared(on(2).ip()));
    index.set_members([(7, vec![on(last)]), (8, vec![on(last)])]);
    assert_eq!(known(&index, last), Known::Member(7));
}

/// Admits one fragment and reports whether it took a reserved slot.
fn admit(
    resources: &mut Resources,
    index: &SourceIndex,
    address: &str,
    held: &mut Vec<mesh_native_core::admission::SlotPermit>,
) -> bool {
    let source = Source::Udp(address.parse().unwrap());
    let permit = resources
        .admit_slot(MonoMs(0), source, index.classify(source), true)
        .unwrap();
    let reserved = permit.is_reserved();
    held.push(permit);
    reserved
}

#[test]
fn a_member_with_many_addresses_holds_at_most_its_cap() {
    let addresses = ["192.0.2.1:1", "192.0.2.2:1", "192.0.2.3:1"];
    let mut index = SourceIndex::new(0);
    index.set_members([(7, addresses.map(|a| a.parse::<SocketAddr>().unwrap()))]);
    let mut resources = Resources::new(AdmissionConfig::DESKTOP);
    let mut held = Vec::new();
    let reserved = addresses.map(|a| admit(&mut resources, &index, a, &mut held));
    assert_eq!(reserved, [true, true, false]);
}

#[test]
fn members_behind_shared_addresses_stay_within_the_shared_group() {
    let addresses: [SocketAddr; 5] =
        [1, 2, 3, 4, 5].map(|host| SocketAddr::new(IpAddr::from([192, 0, 2, host]), 1));
    let mut index = SourceIndex::new(0);
    index.set_members([(7, addresses), (8, addresses)]);
    let mut resources = Resources::new(AdmissionConfig::DESKTOP);
    let mut held = Vec::new();
    let mut take = |address: &str| admit(&mut resources, &index, address, &mut held);
    assert!(take("192.0.2.1:1"));
    assert!(!take("192.0.2.1:2"), "one reserved slot per shared address");
    assert!(take("192.0.2.2:1"));
    assert!(take("192.0.2.3:1"));
    assert!(take("192.0.2.4:1"));
    assert!(!take("192.0.2.5:1"), "the shared group is full");
}

#[test]
fn a_connection_source_port_never_matches_a_session_exactly() {
    let mut index = index(&[(7, &[]), (8, &[at(9000)])]);
    assert!(index.set_session(slot(1), 7, at(4000)));
    assert!(index.record_verified(8, at(9000).ip()));
    assert_eq!(udp(&index, 4000), Known::Member(7));
    assert_eq!(
        index.classify(Source::Tcp(at(4000))),
        Known::Shared(at(4000).ip())
    );
}
