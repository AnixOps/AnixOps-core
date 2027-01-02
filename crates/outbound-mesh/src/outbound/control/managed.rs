//! `mesh_apply_managed_generation`: the arguments as the registry takes them.

use serde_json::Value;

use super::super::registry::{ManagedApply, RegistryError, MAX_MANAGED_NETWORKS};
use super::{error, refused, ManagedArgs};
#[cfg(feature = "mesh-native")]
use super::{Command, Registry, Request};
#[cfg(feature = "mesh-native")]
use crate::IpNet;

pub(super) fn checked(args: ManagedArgs) -> Result<ManagedApply, Value> {
    let ManagedArgs {
        epoch,
        owner,
        expected_revision,
        request_id,
        retire,
        networks,
        ..
    } = args;
    if networks.len() > MAX_MANAGED_NETWORKS {
        return Err(refused(RegistryError::InvalidManagedInventory));
    }
    let networks = networks
        .into_iter()
        .map(|row| {
            row.config
                .validate()
                .map(|settings| (row.id, settings))
                .map_err(|detail| error("invalid_argument", detail))
        })
        .collect::<Result<_, _>>()?;
    let apply = ManagedApply {
        epoch,
        owner,
        expected_revision,
        request_id,
        retire,
        networks,
    };
    apply.validate().map_err(refused)?;
    Ok(apply)
}

/// Checks a generation that is the next one as applying it would, and changes
/// nothing: the ranges its networks claim, or the refusal. For a caller that
/// runs some of the networks itself and must not move them for a generation
/// that is refused.
#[cfg(feature = "mesh-native")]
pub fn vet_generation(request: Request, registry: &Registry) -> Result<Vec<IpNet>, Value> {
    match request {
        Request::Command(Command::ApplyManaged(args)) => {
            let apply = checked(*args)?;
            registry.vet_managed(&apply).map_err(refused)?;
            let networks = apply.networks.iter();
            Ok(networks
                .flat_map(|(_, settings)| settings.virtual_subnets())
                .collect())
        }
        Request::Invalid(detail) => Err(error("invalid_argument", &detail)),
        _ => Err(error("invalid_argument", "not a managed generation")),
    }
}

#[cfg(all(test, feature = "mesh-native"))]
mod tests {
    use serde_json::{json, Value};

    use super::super::{answer, parse, vet_generation};
    use crate::config::encode_key;
    use crate::outbound::registry::Registry;

    fn row(id: &str, address: &str) -> Value {
        json!({"id": id, "config": {
            "config_version": 1,
            "network": {
                "name": id, "secret": "s3cr3t", "kind": "managed", "native_keys": [],
            },
            "node": {
                "address": address, "role": "access", "instance_id": "device-1",
                "private_key": encode_key(&[7; 32]),
            },
            "peers": [{"server": "127.0.0.1", "port": 1}],
        }})
    }

    #[test]
    fn vetting_a_generation_refuses_what_applying_would_and_changes_nothing() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let registry = Registry::new(runtime.handle().clone());
        let run = |request: &Value| {
            let request = parse(request.to_string().as_bytes()).unwrap();
            answer(request, Some(&registry))
        };
        let vet = |request: &Value| {
            vet_generation(parse(request.to_string().as_bytes()).unwrap(), &registry)
        };
        let epoch = run(&json!({"cmd": "mesh_managed_generation"}))["epoch"].clone();
        let apply = |owner: &str, revision: u64, id: &str, networks: Value| {
            json!({
                "cmd": "mesh_apply_managed_generation", "epoch": epoch, "owner": owner,
                "expected_revision": revision, "request_id": id, "networks": networks,
            })
        };
        let first = apply("owner", 0, "a", json!([row("eu", "10.82.0.2/24")]));
        assert_eq!(vet(&first).unwrap().len(), 1);
        assert!(registry.networks().is_empty());
        assert_eq!(run(&first), json!({"ok": true, "revision": 1}));

        let both = json!([row("eu", "10.82.0.2/24"), row("us", "10.83.0.2/24")]);
        assert_eq!(vet(&apply("owner", 1, "b", both.clone())).unwrap().len(), 2);
        let mut keyless = both.clone();
        keyless[1]["config"]["node"]
            .as_object_mut()
            .unwrap()
            .remove("private_key");
        for (refusal, code) in [
            (
                apply("other", 1, "b", both.clone()),
                "managed_owner_conflict",
            ),
            (
                apply("owner", 0, "b", both.clone()),
                "managed_revision_conflict",
            ),
            (apply("owner", 1, "a", both), "managed_revision_conflict"),
            (apply("owner", 1, "b", keyless), "invalid_argument"),
        ] {
            assert_eq!(vet(&refusal).unwrap_err()["error"]["code"], code);
            assert_eq!(run(&refusal)["error"]["code"], code);
        }
        assert_eq!(registry.networks().len(), 1);
    }
}
