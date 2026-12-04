//! Drives the real nftables and `/proc/sys` for
//! `.github/scripts/mesh-bridge-netns.sh`, which runs it inside a network
//! namespace on a CI runner. Not shipped.
//!
//! ```text
//! bridge-netns apply  MESH_IF CONFIG_JSON VIRTUAL_SUBNET LOCAL_ADDRESS
//! bridge-netns remove MESH_IF
//! bridge-netns counters MESH_IF
//! bridge-netns cleanup
//! bridge-netns probe
//! ```
//!
//! `apply` keeps the rules and forwarding after it exits (the script
//! removes them with `remove`), and prints the status and alerts as JSON.

use std::num::{NonZeroU32, NonZeroU64};
use std::process::ExitCode;
use std::sync::Arc;

use mesh_bridge::apply::Host;
use mesh_bridge::legacy_ownership::{self, Family, Journal, OwnerRecord, Scope};
use mesh_bridge::legacy_rules::{Direction, Link};
use mesh_bridge::{Bridge, ExternalBridgeConfig, Forwarding, HostDir, SystemHost};
use outbound_mesh::IpNet;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let host: Arc<dyn Host> = Arc::new(SystemHost);
    let forwarding = Forwarding::new(host.clone());
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["apply", mesh_if, config, subnet, local] => {
            let config: ExternalBridgeConfig = match serde_json::from_str(config) {
                Ok(config) => config,
                Err(error) => return fail(&format!("config: {error}")),
            };
            let checked = match config.validate() {
                Ok(checked) => checked,
                Err(error) => return fail(&format!("{}: {error}", error.reason())),
            };
            let subnet = IpNet::parse(subnet).expect("virtual subnet");
            let local = local.parse().expect("local address");
            let mut bridge =
                Bridge::new(host, forwarding.clone(), mesh_if).expect("mesh interface");
            if let Err(error) = bridge.apply(&checked, &[subnet], &[local]) {
                return fail(&error.to_string());
            }
            let alerts: Vec<&str> = bridge.alerts().iter().map(|alert| alert.code).collect();
            println!(
                "{}",
                serde_json::json!({ "status": bridge.status(), "alerts": alerts })
            );
            // Keep the rules and the forwarding switch for the script.
            std::mem::forget(bridge);
            std::mem::forget(forwarding);
            ExitCode::SUCCESS
        }
        ["remove", mesh_if] => {
            let script = mesh_bridge::ruleset::render_removal(mesh_if);
            match host.nft(&["-f", "-"], Some(&script)) {
                Ok(_) => ExitCode::SUCCESS,
                Err(error) => fail(&error.to_string()),
            }
        }
        ["counters", mesh_if] => {
            let table = mesh_bridge::ruleset::table_name(mesh_if);
            let json = match host.nft(&["-j", "list", "counters", "table", "inet", &table], None) {
                Ok(json) => json,
                Err(error) => return fail(&error.to_string()),
            };
            match mesh_bridge::apply::parse_counters(&json) {
                Ok(counters) => {
                    println!("{} {}", counters.source_denied, counters.inbound_denied);
                    ExitCode::SUCCESS
                }
                Err(error) => fail(&error.to_string()),
            }
        }
        ["probe"] => match mesh_bridge::probe(host.as_ref()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => fail(&error.to_string()),
        },
        [operation @ ("migration-apply" | "migration-revoke"), dir, before, left, after, right] => {
            let ingress = Link {
                name: before,
                index: left.parse::<NonZeroU32>().expect("ingress interface"),
            };
            let egress = Link {
                name: after,
                index: right.parse::<NonZeroU32>().expect("egress interface"),
            };
            match migration_rules(
                Arc::clone(&host),
                Arc::new(HostDir::at(*dir)),
                ingress,
                egress,
                *operation == "migration-apply",
            ) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => fail(&error.to_string()),
            }
        }
        ["migration-owned"] => match owned_migration_nat(host.as_ref()) {
            Ok(count) => {
                println!("{count}");
                ExitCode::SUCCESS
            }
            Err(error) => fail(&error.to_string()),
        },
        ["migration-recover", dir] => {
            let dir = HostDir::at(*dir);
            match mesh_bridge::lock::acquire_waiting(&dir)
                .and_then(|_lock| mesh_bridge::legacy_apply::recover(host.as_ref(), &dir))
            {
                Ok(true) => ExitCode::SUCCESS,
                Ok(false) => fail("no migration recovery journal"),
                Err(error) => fail(&error.to_string()),
            }
        }
        ["cleanup"] => match mesh_bridge::cleanup_all(host.as_ref()) {
            Ok(removed) => {
                println!("{removed}");
                ExitCode::SUCCESS
            }
            Err(error) => fail(&error.to_string()),
        },
        _ => fail("usage: bridge-netns apply|remove|counters|cleanup ..."),
    }
}

const OWNER: NonZeroU64 = NonZeroU64::new(42).unwrap();

fn migration_rules(
    host: Arc<dyn Host>,
    dir: Arc<HostDir>,
    ingress: Link<'_>,
    egress: Link<'_>,
    activate: bool,
) -> std::io::Result<()> {
    let _lock = mesh_bridge::lock::acquire_waiting(&dir)?;
    let sources = [IpNet::parse("10.150.0.2/32").unwrap()];
    let destinations = [IpNet::parse("100.100.0.5/32").unwrap()];
    let legacy_local = [IpNet::parse("100.100.0.1/32").unwrap()];
    let managed_local = [IpNet::parse("10.150.0.1/32").unwrap()];
    let journal = Journal::new(
        legacy_ownership::network_namespace()?,
        activate
            .then(|| OwnerRecord {
                owner: OWNER,
                scope: Scope {
                    bridge_id: NonZeroU64::new(1).unwrap(),
                    managed_id: NonZeroU64::new(2).unwrap(),
                    legacy_id: NonZeroU64::new(3).unwrap(),
                    managed_tag: "mesh-fixture".into(),
                    legacy_tag: "mesh-old".into(),
                    direction: legacy_ownership::Direction::ToManaged,
                    family: Family::Ipv4,
                },
                sources: sources.to_vec(),
                translated_destinations: destinations.to_vec(),
                terminal_destinations: destinations.to_vec(),
            })
            .into_iter()
            .collect(),
    )?;
    let directions = [
        Direction {
            ingress,
            egress,
            sources: &sources,
            destinations: if activate { &destinations } else { &[] },
            protected: &destinations,
            local_delivery: &legacy_local,
            translated: if activate { &destinations } else { &[] },
            nat_v4: activate.then_some(OWNER),
            nat_v6: None,
        },
        Direction {
            ingress: egress,
            egress: ingress,
            sources: &destinations,
            destinations: if activate { &sources } else { &[] },
            protected: &sources,
            local_delivery: &managed_local,
            translated: &[],
            nat_v4: None,
            nat_v6: None,
        },
    ];
    let pending = mesh_bridge::legacy_apply::install(
        Arc::clone(&host),
        Arc::clone(&dir),
        &directions,
        journal,
    )?;
    mesh_bridge::legacy_rules::verify_local_delivery_guards(host.as_ref(), &directions)?;
    if !activate && Journal::read(&dir)?.records().is_empty() {
        return Err(std::io::Error::other(
            "retiring migration owner vanished before finalization",
        ));
    }
    // This fixture has no overlay driver or advertised routes. The node
    // runtime must receive the driver's withdrawal acknowledgment here.
    pending.finish()
}

fn owned_migration_nat(host: &dyn Host) -> std::io::Result<usize> {
    use mesh_bridge::conntrack::{select_migration_nat, AF_INET};

    let flows = host.conntrack_flows()?;
    let sources = [IpNet::parse("10.150.0.2/32").unwrap()];
    let destinations = [IpNet::parse("100.100.0.5/32").unwrap()];
    let selected = select_migration_nat(&flows, OWNER, AF_INET, &sources, &destinations)?;
    Ok(selected.len())
}

fn fail(detail: &str) -> ExitCode {
    eprintln!("{detail}");
    ExitCode::FAILURE
}
