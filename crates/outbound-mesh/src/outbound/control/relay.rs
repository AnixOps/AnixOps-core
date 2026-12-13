//! `mesh_set_relay`: the relaying switch of one network (spec §14.2).

use serde::de::IgnoredAny;
use serde::Deserialize;

use super::Command;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayArgs {
    #[allow(dead_code)]
    cmd: IgnoredAny,
    network: String,
    enabled: bool,
}

/// The arguments of `mesh_set_relay`: `network` and a boolean `enabled`.
pub(super) fn parse(request: &[u8]) -> Result<Command, serde_json::Error> {
    serde_json::from_slice::<RelayArgs>(request).map(|args| Command::SetRelay {
        network: args.network,
        enabled: args.enabled,
    })
}

#[cfg(all(test, not(any(target_os = "ios", target_os = "android"))))]
mod tests {
    use serde_json::{json, Value};

    use super::super::{answer, parse as parse_request, Request};
    use crate::outbound::registry::Registry;

    fn config(name: &str, role: &str, extra: Value) -> Value {
        let mut node = json!({"address": "10.82.0.2/24", "role": role});
        node["instance_id"] = json!("device-1");
        for (key, value) in extra.as_object().unwrap() {
            node[key] = value.clone();
        }
        json!({
            "config_version": 1,
            "network": {"name": name, "secret": "s3cr3t", "kind": "legacy"},
            "node": node,
            "peers": [{"server": "127.0.0.1", "port": 1}],
        })
    }

    /// The configuration of the `office` network with `waypoint_relay`.
    fn waypoint(enabled: bool) -> Value {
        config("office", "full", json!({"waypoint_relay": enabled}))
    }

    fn run(registry: &Registry, request: Value) -> Value {
        answer(
            parse_request(request.to_string().as_bytes()).expect("a mesh command"),
            Some(registry),
        )
    }

    fn save(registry: &Registry, config: Value) {
        let request = json!({"cmd": "mesh_save_network", "config": config});
        assert_eq!(run(registry, request), json!({"ok": true}));
    }

    fn set(registry: &Registry, network: &str, enabled: bool) -> Value {
        let request = json!({"cmd": "mesh_set_relay", "network": network, "enabled": enabled});
        run(registry, request)
    }

    fn relaying(registry: &Registry, network: &str) -> bool {
        let request = json!({"cmd": "mesh_status", "network": network});
        let status = run(registry, request);
        status["self"]["relay"].as_bool().expect("self.relay")
    }

    fn code(answer: &Value) -> &str {
        answer["error"]["code"].as_str().unwrap_or("")
    }

    fn detail(answer: &Value) -> &str {
        answer["error"]["detail"].as_str().unwrap_or("")
    }

    /// A runtime that is never driven: drivers spawned on it never run.
    fn registry() -> (tokio::runtime::Runtime, Registry) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let registry = Registry::new(runtime.handle().clone());
        (runtime, registry)
    }

    #[test]
    fn the_arguments_are_a_network_and_a_boolean() {
        let parsed = |request: Value| parse_request(request.to_string().as_bytes());
        let valid = json!({"cmd": "mesh_set_relay", "network": "a", "enabled": false});
        assert!(matches!(parsed(valid), Some(Request::Command(_))));
        for request in [
            json!({"cmd": "mesh_set_relay"}),
            json!({"cmd": "mesh_set_relay", "network": "a"}),
            json!({"cmd": "mesh_set_relay", "enabled": true}),
            json!({"cmd": "mesh_set_relay", "network": "a", "enabled": "yes"}),
            json!({"cmd": "mesh_set_relay", "network": "a", "enabled": 1}),
            json!({"cmd": "mesh_set_relay", "network": 1, "enabled": true}),
            json!({"cmd": "mesh_set_relay", "network": "a", "enabled": true, "extra": 1}),
        ] {
            assert!(
                matches!(parsed(request.clone()), Some(Request::Invalid(_))),
                "{request}"
            );
        }
    }

    #[test]
    fn a_full_node_switches_relaying_and_the_snapshot_follows() {
        let (_runtime, registry) = registry();
        save(&registry, config("office", "full", json!({})));
        assert!(relaying(&registry, "office"));
        assert_eq!(set(&registry, "office", false), json!({"ok": true}));
        assert!(!relaying(&registry, "office"));
        assert_eq!(set(&registry, "office", true), json!({"ok": true}));
        assert!(relaying(&registry, "office"));
        assert_eq!(code(&set(&registry, "elsewhere", false)), "not_found");
    }

    #[test]
    fn a_running_instance_takes_the_value_and_a_later_one_starts_with_it() {
        let (_runtime, registry) = registry();
        save(&registry, config("office", "full", json!({})));
        assert_eq!(set(&registry, "office", false), json!({"ok": true}));
        let request = json!({"cmd": "mesh_join", "network": "office"});
        assert_eq!(run(&registry, request), json!({"ok": true}));
        let instance = || {
            registry
                .networks()
                .into_iter()
                .find_map(|network| network.instance)
                .expect("the network is joined")
        };
        // The instance started with the local value, not the configured one.
        assert!(!instance().relay());
        assert_eq!(set(&registry, "office", true), json!({"ok": true}));
        assert!(instance().relay());
        assert_eq!(set(&registry, "office", false), json!({"ok": true}));
        assert!(!instance().relay());
    }

    #[test]
    fn an_access_node_refuses_and_keeps_its_state() {
        let (_runtime, registry) = registry();
        save(&registry, config("phone", "access", json!({})));
        for enabled in [true, false] {
            let refused = set(&registry, "phone", enabled);
            assert_eq!(code(&refused), "invalid_argument");
            assert_eq!(detail(&refused), "mesh access nodes do not relay");
            assert!(!relaying(&registry, "phone"));
        }
    }

    #[test]
    fn switching_off_is_refused_while_waypoint_relay_is_on_and_on_never_changes_it() {
        let (_runtime, registry) = registry();
        save(&registry, waypoint(true));
        let refused = set(&registry, "office", false);
        assert_eq!(code(&refused), "invalid_argument");
        assert!(detail(&refused).contains("waypoint_relay"));
        assert!(relaying(&registry, "office"));
        // Switching on is accepted and leaves `waypoint_relay` as it was.
        assert_eq!(set(&registry, "office", true), json!({"ok": true}));
        assert!(relaying(&registry, "office"));
        assert!(registry.networks()[0].settings.waypoint_relay);
        // Once the configuration has it off, relaying can go off.
        save(&registry, waypoint(false));
        assert_eq!(set(&registry, "office", false), json!({"ok": true}));
        assert!(!relaying(&registry, "office"));
        assert!(!registry.networks()[0].settings.waypoint_relay);
    }

    #[test]
    fn the_local_value_stays_until_the_configured_value_changes() {
        let (_runtime, registry) = registry();
        save(&registry, config("office", "full", json!({})));
        assert_eq!(set(&registry, "office", false), json!({"ok": true}));
        // The same configuration again keeps it.
        save(&registry, config("office", "full", json!({})));
        assert!(!relaying(&registry, "office"));
        // A new configured value replaces it, in either direction.
        save(&registry, config("office", "full", json!({"relay": false})));
        assert!(!relaying(&registry, "office"));
        assert_eq!(set(&registry, "office", true), json!({"ok": true}));
        assert!(relaying(&registry, "office"));
        save(&registry, config("office", "full", json!({"relay": true})));
        assert!(relaying(&registry, "office"));
        // A configuration that turns `waypoint_relay` on drops a local off.
        assert_eq!(set(&registry, "office", false), json!({"ok": true}));
        save(&registry, waypoint(true));
        assert!(relaying(&registry, "office"));
    }
}
