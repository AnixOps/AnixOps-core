//! Temporary experiment, not for merging.
#![cfg(windows)]
use platform_windows::tun::{WindowsTun, WindowsTunSettings};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::process::Command;

fn settings(name: &str, guid: u128, last: u8) -> WindowsTunSettings {
    WindowsTunSettings {
        adapter_name: name.to_owned(),
        adapter_guid: Some(guid),
        require_physical: false,
        routes: Some(Vec::new()),
        block_outside_dns: false,
        ipv4: (Ipv4Addr::new(198, 51, 100, last), 30),
        dns: Ipv4Addr::new(198, 51, 100, last + 1),
        ipv6: Some((Ipv6Addr::new(0xfd00, 0x5151, 0, 0, 0, 0, 0, 1), 126)),
        dns6: None,
        announce_dns: false,
        ..WindowsTunSettings::default()
    }
}

fn dump(when: &str) {
    let out = Command::new("powershell")
        .args(["-NoProfile", "-Command",
            "Get-NetIPAddress | Where-Object { $_.InterfaceAlias -like 'Diag*' } | ForEach-Object { \"$($_.InterfaceAlias) $($_.IPAddress) $($_.AddressState)\" }"])
        .output()
        .unwrap();
    eprintln!("DIAG {when}:\n{}", String::from_utf8_lossy(&out.stdout));
}

#[test]
#[ignore]
fn the_same_address_on_two_adapters() {
    let dll = PathBuf::from(std::env::var_os("ANIXOPS_TEST_WINTUN_DLL").unwrap());
    let mut a = WindowsTun::open(&settings("DiagA", 0x11aa, 1), &dll).expect("A");
    let b = WindowsTun::open(&settings("DiagB", 0x22bb, 5), &dll);
    eprintln!("DIAG B with A's IPv6: {:?}", b.as_ref().map(|_| "ok").map_err(|e| e.to_string()));
    dump("after open");
    let mut b = b.expect("B");
    let extra: [(IpAddr, u8); 2] = [
        (IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), 24),
        (IpAddr::V6(Ipv6Addr::new(0xfd00, 0x6262, 0, 0, 0, 0, 0, 7)), 64),
    ];
    for (index, one) in extra.iter().enumerate() {
        eprintln!("DIAG A extra {index}: {:?}", a.set_extra_addresses(&extra[index..=index]).map_err(|e| e.to_string()));
        eprintln!("DIAG B extra {index} ({one:?}): {:?}", b.set_extra_addresses(&extra[index..=index]).map_err(|e| e.to_string()));
        dump("after extra");
    }
}
