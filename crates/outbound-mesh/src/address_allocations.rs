//! Short-lived Control evidence for the displayed addresses of a managed network (R29).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Deserialize;

use crate::config::NetworkKind;
use crate::net::IpNet;

/// A sender may include `address_allocations` only when the receiver lists this name.
pub const FEATURE: &str = "mesh_address_allocations";

/// The 1024 addresses in a Control peer report plus the device's own allocation.
const MAX_ENTRIES: usize = 1025;
const MAX_VALIDITY_SECONDS: u64 = 180;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressAllocationsConfig {
    subnet: String,
    valid_until: u64,
    entries: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    address: String,
    allocated: bool,
}

/// Validated allocation evidence. It classifies virtual addresses for display.
#[derive(Debug)]
pub struct AddressAllocations {
    valid_until: u64,
    deadline: Option<Instant>,
    expired: AtomicBool,
    entries: BTreeMap<Ipv4Addr, bool>,
}

impl PartialEq for AddressAllocations {
    fn eq(&self, other: &Self) -> bool {
        self.valid_until == other.valid_until && self.entries == other.entries
    }
}

impl Eq for AddressAllocations {}

impl AddressAllocationsConfig {
    pub(crate) fn validate(
        self,
        kind: NetworkKind,
        own: IpNet,
        now: SystemTime,
    ) -> Result<AddressAllocations, &'static str> {
        let received = Instant::now();
        if kind != NetworkKind::Managed {
            return Err("mesh address_allocations needs a managed network");
        }
        let subnet = IpNet::parse(&self.subnet)
            .filter(|subnet| subnet.is_ipv4() && subnet.to_string() == self.subnet)
            .ok_or("mesh address_allocations.subnet must be a canonical IPv4 subnet")?;
        if subnet != own.trunc() {
            return Err("mesh address_allocations.subnet must equal the virtual IPv4 subnet");
        }
        if self.entries.len() > MAX_ENTRIES {
            return Err("mesh address_allocations.entries lists too many addresses");
        }
        let mut entries = BTreeMap::new();
        for entry in self.entries {
            let address: Ipv4Addr = entry.address.parse().map_err(|_| {
                "mesh address_allocations.entries.address must be a bare IPv4 address"
            })?;
            if !subnet.is_host(IpAddr::V4(address)) {
                return Err(
                    "mesh address_allocations.entries.address must be a host in the virtual subnet",
                );
            }
            if entries.insert(address, entry.allocated).is_some() {
                return Err("mesh address_allocations.entries lists an address twice");
            }
        }
        // Clock skew and stale evidence must not block network configuration.
        let deadline = UNIX_EPOCH
            .checked_add(Duration::from_secs(self.valid_until))
            .filter(|_| is_current(self.valid_until, now))
            .and_then(|expiry| expiry.duration_since(now).ok())
            .and_then(|remaining| received.checked_add(remaining));
        Ok(AddressAllocations {
            valid_until: self.valid_until,
            deadline,
            expired: AtomicBool::new(false),
            entries,
        })
    }
}

impl AddressAllocations {
    /// Whether Control explicitly classified the displayed address in its
    /// allocation table. There is no evidence for its owner or for missing entries.
    pub fn allocated(&self, address: IpAddr, now: SystemTime) -> Option<bool> {
        self.allocated_at(address, now, Instant::now())
    }

    fn allocated_at(&self, address: IpAddr, now: SystemTime, instant: Instant) -> Option<bool> {
        let IpAddr::V4(address) = address else {
            return None;
        };
        if instant >= self.deadline? || unix_seconds(now).is_some_and(|now| now >= self.valid_until)
        {
            self.expired.store(true, Ordering::Relaxed);
            return None;
        }
        if self.expired.load(Ordering::Relaxed) || !is_current(self.valid_until, now) {
            return None;
        }
        self.entries.get(&address).copied()
    }
}

fn is_current(valid_until: u64, now: SystemTime) -> bool {
    unix_seconds(now)
        .is_some_and(|now| valid_until > now && valid_until - now <= MAX_VALIDITY_SECONDS)
}

fn unix_seconds(now: SystemTime) -> Option<u64> {
    now.duration_since(UNIX_EPOCH)
        .ok()
        .map(|time| time.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    #[test]
    fn only_bounded_evidence_for_hosts_in_this_managed_network_is_accepted() {
        let now = UNIX_EPOCH + Duration::from_secs(600);
        let own = IpNet::parse("10.150.0.5/16").unwrap();
        let input = json!({
            "subnet": "10.150.0.0/16",
            "valid_until": 780,
            "entries": [{"address": "10.150.0.5", "allocated": true}],
        });
        let validate = |value: Value, kind| {
            serde_json::from_value::<AddressAllocationsConfig>(value)
                .unwrap()
                .validate(kind, own, now)
        };
        assert!(validate(input.clone(), NetworkKind::Managed).is_ok());
        assert!(validate(input.clone(), NetworkKind::Legacy).is_err());
        for (key, value) in [
            ("subnet", json!("10.150.0.5/16")),
            ("subnet", json!("10.150.0.0/24")),
            ("subnet", json!("fd00::/64")),
            (
                "entries",
                json!(vec![input["entries"][0].clone(); MAX_ENTRIES + 1]),
            ),
            ("entries", json!([input["entries"][0], input["entries"][0]])),
        ] {
            let mut invalid = input.clone();
            invalid[key] = value;
            assert!(validate(invalid, NetworkKind::Managed).is_err(), "{key}");
        }
        for address in [
            "10.150.0.0",
            "10.150.255.255",
            "10.151.0.5",
            "10.150.0.5/32",
            "fd00::5",
        ] {
            let mut invalid = input.clone();
            invalid["entries"][0]["address"] = json!(address);
            assert!(
                validate(invalid, NetworkKind::Managed).is_err(),
                "{address}"
            );
        }
        let mut invalid = input;
        invalid["entries"][0]["node_id"] = json!("member");
        assert!(serde_json::from_value::<AddressAllocationsConfig>(invalid).is_err());
    }

    #[test]
    fn an_expired_or_implausibly_distant_deadline_is_unknown_and_does_not_reactivate() {
        let at = |seconds| UNIX_EPOCH + Duration::from_secs(seconds);
        let own = IpNet::parse("10.150.0.5/16").unwrap();
        for valid_until in [600, 781] {
            let input: AddressAllocationsConfig = serde_json::from_value(json!({
                "subnet": "10.150.0.0/16",
                "valid_until": valid_until,
                "entries": [{"address": "10.150.0.5", "allocated": true}],
            }))
            .unwrap();
            let evidence = input.validate(NetworkKind::Managed, own, at(600)).unwrap();
            for time in [599, 600, 601] {
                assert_eq!(evidence.allocated(own.address(), at(time)), None);
            }
        }
    }

    #[test]
    fn a_backward_clock_correction_cannot_revive_expired_evidence() {
        let at = |seconds| UNIX_EPOCH + Duration::from_secs(seconds);
        let own = IpNet::parse("10.150.0.5/16").unwrap();
        let evidence = || {
            let input: AddressAllocationsConfig = serde_json::from_value(json!({
                "subnet": "10.150.0.0/16", "valid_until": 700,
                "entries": [{"address": "10.150.0.5", "allocated": true}],
            }))
            .unwrap();
            input.validate(NetworkKind::Managed, own, at(600)).unwrap()
        };
        let wall = evidence();
        let early = wall.deadline.unwrap() - Duration::from_secs(1);
        assert_eq!(wall.allocated_at(own.address(), at(699), early), Some(true));
        assert_eq!(wall.allocated_at(own.address(), at(700), early), None);
        assert_eq!(wall.allocated_at(own.address(), at(699), early), None);
        let elapsed = evidence();
        assert_eq!(
            elapsed.allocated_at(own.address(), at(699), elapsed.deadline.unwrap()),
            None
        );
    }
}
