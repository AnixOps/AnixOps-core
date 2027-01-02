//! Temporary reproduction of the "address could not be removed (87)" flake. Not for merging.
#![cfg(windows)]
use platform_windows::tun::{WindowsTun, WindowsTunSettings};
use std::path::PathBuf;
use std::time::{Duration, Instant};

fn dll() -> PathBuf {
    PathBuf::from(std::env::var("DIAG_WINTUN").unwrap())
}

fn open(tag: &str, settings: &WindowsTunSettings) -> Option<WindowsTun> {
    let started = Instant::now();
    match WindowsTun::open(settings, &dll()) {
        Ok(tun) => Some(tun),
        Err(error) => {
            eprintln!("DIAG FAIL {tag} after {:?}: {error}", started.elapsed());
            None
        }
    }
}

fn settings() -> WindowsTunSettings {
    WindowsTunSettings {
        require_physical: false,
        routes: Some(Vec::new()),
        block_outside_dns: false,
        ..WindowsTunSettings::default()
    }
}

#[test]
#[ignore]
fn reopen_many_times() {
    let count: u32 = std::env::var("DIAG_COUNT").unwrap().parse().unwrap();
    let mut failures = 0;
    let mut rounds = 0;
    let begin = Instant::now();
    while rounds < count && begin.elapsed() < Duration::from_secs(35 * 60) {
        let started = Instant::now();
        let first = open(&format!("round {rounds}"), &settings());
        failures += u32::from(first.is_none());
        let opened = started.elapsed();
        std::thread::sleep(Duration::from_millis(u64::from(rounds % 5) * 20));
        let dropping = Instant::now();
        drop(first);
        if rounds < 5 || rounds % 25 == 0 {
            eprintln!("DIAG round {rounds}: open {opened:?} drop {:?}", dropping.elapsed());
        }
        rounds += 1;
    }
    eprintln!("DIAG summary: {failures} failures in {rounds} reopen rounds");
}

#[test]
#[ignore]
fn second_adapter_with_the_same_address() {
    let first = open("first", &settings());
    let other = WindowsTunSettings {
        adapter_name: "AnixOps Diag".into(),
        adapter_guid: Some(0x7b2f_1d0a_52c4_4e4e_9a61_0d8e_33b1_0001),
        ..settings()
    };
    let second = open("second, other GUID", &other);
    eprintln!("DIAG second opened: {}", second.is_some());
    drop(second);
    let same = open("second, same GUID", &settings());
    eprintln!("DIAG same-guid opened: {}", same.is_some());
    drop(same);
    drop(first);
}
