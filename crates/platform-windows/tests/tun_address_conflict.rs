//! Real Wintun adapters whose addresses collide. Needs administrator rights and the
//! `wintun.dll` named by `ANIXOPS_TEST_WINTUN_DLL`, so the test is ignored by default.
#![cfg(windows)]

use platform_windows::tun::{WindowsTun, WindowsTunSettings};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

fn dll() -> PathBuf {
    PathBuf::from(std::env::var_os("ANIXOPS_TEST_WINTUN_DLL").expect("wintun.dll path"))
}

fn settings(name: &str, guid: u128) -> WindowsTunSettings {
    WindowsTunSettings {
        adapter_name: name.to_owned(),
        adapter_guid: Some(guid),
        require_physical: false,
        routes: Some(Vec::new()),
        block_outside_dns: false,
        // A documentation range, so nothing on the machine already holds it, and no DNS
        // or IPv6 changes to the machine running the test.
        ipv4: (Ipv4Addr::new(198, 51, 100, 1), 30),
        dns: Ipv4Addr::new(198, 51, 100, 2),
        ipv6: None,
        dns6: None,
        announce_dns: false,
        ..WindowsTunSettings::default()
    }
}

#[test]
#[ignore = "needs administrator rights and wintun.dll"]
fn an_address_held_by_another_adapter_is_reported_then_usable_once_freed() {
    let holder = settings(
        "AnixOps Test Holder",
        0x7b2f_1d0a_52c4_4e4e_9a61_0d8e_33b1_0001,
    );
    let wanted = settings("AnixOps Test", 0x7b2f_1d0a_52c4_4e4e_9a61_0d8e_33b1_0002);
    let first = WindowsTun::open(&holder, &dll()).expect("the first adapter");

    // The holder stays: the error names it instead of a failed address removal.
    let error = match WindowsTun::open(&wanted, &dll()) {
        Ok(_) => panic!("two adapters took the same address"),
        Err(error) => error.to_string(),
    };
    assert!(error.contains("already in use"), "{error}");
    assert!(error.contains("AnixOps Test Holder"), "{error}");

    // The holder goes away while the second adapter is being set up: it opens.
    let closing = thread::spawn(move || {
        thread::sleep(Duration::from_secs(1));
        drop(first);
    });
    let second = WindowsTun::open(&wanted, &dll()).expect("the address was freed in time");
    closing.join().expect("the closing thread");
    drop(second);
}

/// Windows reports an address held elsewhere as added and leaves the adapter without it.
#[test]
#[ignore = "needs administrator rights and wintun.dll"]
fn an_added_address_held_by_another_adapter_is_an_error() {
    let shared: Ipv6Addr = "2001:db8:51::1".parse().expect("an address");
    let holder = WindowsTunSettings {
        ipv6: Some((shared, 126)),
        ..settings(
            "AnixOps Test Holder",
            0x7b2f_1d0a_52c4_4e4e_9a61_0d8e_33b1_0003,
        )
    };
    let wanted = WindowsTunSettings {
        ipv4: (Ipv4Addr::new(198, 51, 100, 5), 30),
        dns: Ipv4Addr::new(198, 51, 100, 6),
        ..settings("AnixOps Test", 0x7b2f_1d0a_52c4_4e4e_9a61_0d8e_33b1_0004)
    };
    let mut first = WindowsTun::open(&holder, &dll()).expect("the first adapter");
    let extra = [(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), 24)];
    first
        .set_extra_addresses(&extra)
        .expect("the extra address");

    // The adapter's own IPv6 address: an adapter that captures nothing opens without it.
    let same_ipv6 = WindowsTunSettings {
        ipv6: Some((shared, 126)),
        ..wanted.clone()
    };
    drop(WindowsTun::open(&same_ipv6, &dll()).expect("the mesh-style adapter"));
    // One that captures everything does not (it fails before any route is added).
    let same_ipv6 = WindowsTunSettings {
        routes: None,
        ..same_ipv6
    };
    let error = match WindowsTun::open(&same_ipv6, &dll()) {
        Ok(_) => panic!("two adapters took the same IPv6 address"),
        Err(error) => error.to_string(),
    };
    assert!(error.contains("AnixOps Test Holder"), "{error}");

    // An extra address; the free one after it is still added.
    let mut second = WindowsTun::open(&wanted, &dll()).expect("the second adapter");
    let free = (IpAddr::V4(Ipv4Addr::new(203, 0, 113, 200)), 32);
    let error = second
        .set_extra_addresses(&[extra[0], free])
        .expect_err("two adapters took the same extra address")
        .to_string();
    assert!(error.contains("already in use"), "{error}");
    assert_eq!(second.extra_addresses(), [free]);

    drop(first);
    second
        .set_extra_addresses(&extra)
        .expect("the freed address");
}
