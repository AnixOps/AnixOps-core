use super::hot_updates::running_instance_with;
use super::*;
use outbound_mesh::config::{AutoAddress, AutoFamily};

use crate::managed::subnets::{clash, in_use};

fn net(text: &str) -> IpNet {
    IpNet::parse(text).unwrap()
}

/// What the settings of an automatic IPv4 address are until the node
/// installs one: the placeholder address and the family marked pending.
fn automatic(name: &str) -> MeshSettings {
    let mut settings = settings();
    settings.network_name = name.into();
    settings.address = net("0.0.0.0/32");
    settings.auto_address = Some(AutoAddress {
        v4: Some(AutoFamily {
            network: None,
            installed: false,
        }),
        v6: None,
        state_dir: None,
    });
    settings
}

/// A fixed network; 10.144.x is an overlay range, not a test range.
fn fixed(address: &str) -> MeshSettings {
    let mut settings = settings();
    settings.address = net(address);
    settings
}

fn holding(own: &[&str]) -> Snapshot {
    Snapshot {
        own_networks: own.iter().map(|text| net(text)).collect(),
        ..Snapshot::default()
    }
}

#[tokio::test]
async fn two_automatic_networks_are_not_refused_for_the_placeholder() {
    // Neither node has installed an address yet: they occupy nothing.
    let (first, _) = running_instance_with("a", automatic("a"), Snapshot::default());
    assert!(in_use(&first).is_empty());
    let second = automatic("b");
    assert_eq!(clash(&second, &in_use(&first)), None);
    // Once the first holds a range, a second automatic network still
    // starts: its own address is not chosen yet.
    let (first, _) = running_instance_with("a", automatic("a"), holding(&["10.144.0.9/24"]));
    assert_eq!(in_use(&first), [net("10.144.0.9/24")]);
    assert_eq!(clash(&second, &in_use(&first)), None);
}

#[tokio::test]
async fn the_range_an_automatic_network_picked_counts_as_taken() {
    let (picked, _) = running_instance_with("a", automatic("a"), holding(&["10.144.0.9/24"]));
    let occupied = in_use(&picked);
    assert_eq!(
        clash(&fixed("10.144.0.77/24"), &occupied),
        Some((FailureCode::RouteOverlap, "10.144.0.0/24".to_owned()))
    );
    // A larger fixed subnet that contains the picked range overlaps too.
    assert_eq!(
        clash(&fixed("10.144.1.1/16"), &occupied),
        Some((FailureCode::RouteOverlap, "10.144.0.0/16".to_owned()))
    );
    assert_eq!(
        clash(&fixed("10.144.0.9/24"), &occupied),
        Some((FailureCode::AddressInUse, "10.144.0.9".to_owned()))
    );
    assert_eq!(clash(&fixed("10.150.0.5/16"), &occupied), None);
}

#[tokio::test]
async fn a_fixed_network_keeps_occupying_its_own_subnet() {
    let (running, _) = running_instance_with("a", fixed("10.150.0.5/16"), Snapshot::default());
    assert_eq!(in_use(&running), [net("10.150.0.5/16")]);
    // An automatic network that picked inside it is not special.
    let (other, _) = running_instance_with("b", automatic("b"), holding(&["10.150.9.1/24"]));
    assert_eq!(
        clash(&fixed("10.150.0.5/16"), &in_use(&other)),
        Some((FailureCode::RouteOverlap, "10.150.0.0/16".to_owned()))
    );
}
