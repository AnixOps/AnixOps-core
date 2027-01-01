//! Contract for §3.7 source classification. The including test crate declares a
//! `source_classification` module that provides `EndpointEvidence`: the reference
//! in the core, and an adapter over the production index in the networking crate.

use super::source_classification::EndpointEvidence;
use mesh_native_core::admission::{Known, Source, SourceClassifier};
use std::net::SocketAddr;

#[test]
fn rebinding_combines_session_and_registration_verification() {
    let prior: SocketAddr = "192.0.2.15:5353".parse().unwrap();
    let other: SocketAddr = "192.0.2.15:5354".parse().unwrap();
    let rebound: SocketAddr = "192.0.2.15:5355".parse().unwrap();
    let ip = prior.ip();
    let udp = Source::Udp(rebound);
    let mut evidence = EndpointEvidence {
        sessions: &[(prior, 7), (other, 7)],
        registered: &[(ip, 9, false)],
        ..EndpointEvidence::default()
    };
    assert_eq!(evidence.classify(udp), Known::Member(7));

    let same_owner = [(ip, 7, true), (ip, 8, false)];
    evidence.registered = &same_owner;
    assert_eq!(evidence.classify(udp), Known::Member(7));

    let split_verification = [(ip, 7, false), (ip, 8, true)];
    evidence.registered = &split_verification;
    assert_eq!(evidence.classify(udp), Known::Shared(ip));
    assert_eq!(evidence.classify(Source::Udp(prior)), Known::Member(7));
    assert_eq!(evidence.classify(Source::Tcp(rebound)), Known::Shared(ip));
    assert_eq!(evidence.classify(Source::Quic(rebound)), Known::Shared(ip));

    evidence.sessions = &[];
    assert_eq!(evidence.classify(udp), Known::Member(8));
    let both_verified = [(ip, 7, true), (ip, 8, true)];
    evidence.registered = &both_verified;
    assert_eq!(evidence.classify(udp), Known::Shared(ip));

    let sessions = [(prior, 7), (other, 8)];
    evidence.sessions = &sessions;
    let unverified = [(ip, 7, false), (ip, 8, false)];
    evidence.registered = &unverified;
    assert_eq!(evidence.classify(udp), Known::Shared(ip));
    assert_eq!(evidence.classify(Source::Udp(prior)), Known::Member(7));
}

#[test]
fn conflicting_exact_sessions_keep_the_shared_ip() {
    let address: SocketAddr = "192.0.2.15:5353".parse().unwrap();
    let registrations = [(address.ip(), 9, true)];
    let same_member = [(address, 7), (address, 7)];
    let mut evidence = EndpointEvidence {
        sessions: &same_member,
        registered: &registrations,
        ..EndpointEvidence::default()
    };
    assert_eq!(evidence.classify(Source::Udp(address)), Known::Member(7));

    let conflicting_members = [(address, 7), (address, 8)];
    evidence.sessions = &conflicting_members;
    assert_eq!(
        evidence.classify(Source::Udp(address)),
        Known::Shared(address.ip())
    );
}

#[test]
fn forwarded_classification_uses_authenticated_link_peer() {
    let enabled = EndpointEvidence {
        enabled_relay_peers: &[7],
        ..EndpointEvidence::default()
    };
    let disabled = EndpointEvidence::default();
    for claimed in [4, 9, 12] {
        let source = Source::Forwarded {
            peer: 7,
            session: 3,
            src_node: claimed,
        };
        assert_eq!(enabled.classify(source), Known::Member(7));
        assert_eq!(disabled.classify(source), Known::Unknown);
    }
}

#[test]
fn only_matching_registrations_contribute_to_the_direct_bucket() {
    let addr: SocketAddr = "192.0.2.10:1234".parse().unwrap();
    let other: SocketAddr = "192.0.2.11:1234".parse().unwrap();
    let registered = [(addr.ip(), 7, false), (addr.ip(), 7, false)];
    let mut evidence = EndpointEvidence {
        registered: &registered,
        ..EndpointEvidence::default()
    };
    assert_eq!(evidence.classify(Source::Udp(other)), Known::Unknown);
    assert_eq!(evidence.classify(Source::Udp(addr)), Known::Member(7));

    let ambiguous = [(addr.ip(), 7, false), (addr.ip(), 8, false)];
    evidence.registered = &ambiguous;
    assert_eq!(
        evidence.classify(Source::Udp(addr)),
        Known::Shared(addr.ip())
    );
}
