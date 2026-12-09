//! The `mesh_*` control commands of the embedded engine
//! (`docs/architecture/mesh-status.md`, 命令), answered from the engine's
//! [`Registry`]. The caller owns the engine's lifetime: it hands a registry
//! to [`execute`] for the commands that need the engine, and `None` when no
//! engine runs.
//!
//! Every answer is JSON: `{"ok": true}`, the snapshot for `mesh_status`, or
//! `{"ok": false, "error": {"code", "detail"}}`.

use serde::de::IgnoredAny;
use serde::Deserialize;
use serde_json::{json, Value};

use super::registry::{
    DnsOverride, ManagedApply, NetworkState, Registry, RegistryError, MAX_MANAGED_NETWORKS,
};
use super::snapshot::{self, Joined, NetworkView, Tunnel};
use crate::config::PathConfig;
use crate::driver::Snapshot;
use crate::{IpNet, MeshConfig, MeshSettings, RoutePolicy};

/// The commands of kernel 0.3 this module answers. Every other `mesh_*`
/// command answers `unsupported`.
pub enum Command {
    Status {
        network: Option<String>,
    },
    Join {
        network: String,
    },
    Leave {
        network: String,
    },
    Remove {
        network: String,
    },
    /// Read straight from the request into the config, whose secret and
    /// private key are wiped when dropped: no copy of them stays in an
    /// intermediate JSON value.
    Save {
        config: Box<MeshConfig>,
    },
    ManagedGeneration,
    ApplyManaged(Box<ManagedArgs>),
    SetSubnetRoute {
        network: String,
        cidr: String,
        route: Route,
    },
    /// `mesh_set_dns`: `network` `None` for every network.
    SetDns {
        network: Option<String>,
        enabled: bool,
        suffix: Option<String>,
    },
    /// `mesh_set_paths`: the list of custom paths of one network, in the
    /// form of `routing.paths`; checked against that network's settings
    /// when it is applied.
    SetPaths {
        network: String,
        paths: Vec<PathConfig>,
    },
    /// `mesh_set_policy`: the route policy of one network.
    SetPolicy {
        network: String,
        policy: RoutePolicy,
    },
}

/// The command name of a request; every other field is skipped unread.
#[derive(Deserialize)]
struct Head {
    #[serde(default)]
    cmd: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusArgs {
    #[allow(dead_code)]
    cmd: IgnoredAny,
    #[serde(default)]
    network: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkArgs {
    #[allow(dead_code)]
    cmd: IgnoredAny,
    network: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SaveArgs {
    #[allow(dead_code)]
    cmd: IgnoredAny,
    config: Box<MeshConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedGenerationArgs {
    #[allow(dead_code)]
    cmd: IgnoredAny,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedArgs {
    #[allow(dead_code)]
    cmd: IgnoredAny,
    epoch: String,
    owner: String,
    expected_revision: u64,
    request_id: String,
    #[serde(default)]
    retire: bool,
    networks: Vec<ManagedNetworkArgs>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedNetworkArgs {
    id: String,
    config: MeshConfig,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubnetRouteArgs {
    #[allow(dead_code)]
    cmd: IgnoredAny,
    network: String,
    cidr: String,
    route: Route,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DnsArgs {
    #[allow(dead_code)]
    cmd: IgnoredAny,
    #[serde(default)]
    network: Option<String>,
    enabled: bool,
    #[serde(default)]
    suffix: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PathsArgs {
    #[allow(dead_code)]
    cmd: IgnoredAny,
    network: String,
    paths: Vec<PathConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyArgs {
    #[allow(dead_code)]
    cmd: IgnoredAny,
    network: String,
    policy: RoutePolicy,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Route {
    Local,
    Mesh,
}

/// What a `mesh_*` request asks for.
pub enum Request {
    /// One of [`Command`].
    Command(Command),
    /// A command of this table this engine does not run (a later kernel
    /// version).
    Unsupported(String),
    /// A known command with missing or malformed arguments.
    Invalid(String),
}

/// The commands [`parse`] knows but leaves to [`Request::Unsupported`].
const UNSUPPORTED: &[&str] = &[
    "mesh_set_relay",
    "mesh_set_host_mode",
    "mesh_advertise",
    "mesh_withdraw",
    "mesh_request_region",
    "mesh_withdraw_region_request",
    "mesh_join_credential",
];

/// Every `mesh_*` command the engine runs, that is, answers with something
/// other than `unsupported`: the commands [`parse`] reads plus
/// `mesh_engine_stop`, which the caller (the embedded engine) answers. The
/// embedded engine reports this list as `capabilities.mesh_commands`
/// (`docs/architecture/mesh-status.md`). A command in [`UNSUPPORTED`] is not
/// listed.
pub const COMMANDS: &[&str] = &[
    "mesh_status",
    "mesh_join",
    "mesh_leave",
    "mesh_remove_network",
    "mesh_save_network",
    "mesh_managed_generation",
    "mesh_apply_managed_generation",
    "mesh_set_subnet_route",
    "mesh_set_dns",
    "mesh_set_paths",
    "mesh_set_policy",
    "mesh_engine_stop",
];

/// The `cmd` of a request that is a JSON object; `None` for any other
/// request. Every other field is skipped unread, nested values included.
pub fn command_name(request: &[u8]) -> Option<String> {
    // An object only: the derived readers would also take an array.
    if request.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    serde_json::from_slice::<Head>(request).ok()?.cmd
}

/// Reads `request` when its `cmd` is a `mesh_*` command other than
/// `mesh_engine_stop` (which the caller answers); `None` otherwise,
/// including for a request that is not a JSON object.
pub fn parse(request: &[u8]) -> Option<Request> {
    let name = command_name(request)?;
    if !name.starts_with("mesh_") || name == "mesh_engine_stop" {
        return None;
    }
    if UNSUPPORTED.contains(&name.as_str()) {
        return Some(Request::Unsupported(name));
    }
    let command = match name.as_str() {
        "mesh_status" => {
            serde_json::from_slice::<StatusArgs>(request).map(|args| Command::Status {
                network: args.network,
            })
        }
        "mesh_join" => serde_json::from_slice::<NetworkArgs>(request).map(|args| Command::Join {
            network: args.network,
        }),
        "mesh_leave" => serde_json::from_slice::<NetworkArgs>(request).map(|args| Command::Leave {
            network: args.network,
        }),
        "mesh_remove_network" => {
            serde_json::from_slice::<NetworkArgs>(request).map(|args| Command::Remove {
                network: args.network,
            })
        }
        "mesh_save_network" => {
            serde_json::from_slice::<SaveArgs>(request).map(|args| Command::Save {
                config: args.config,
            })
        }
        "mesh_managed_generation" => serde_json::from_slice::<ManagedGenerationArgs>(request)
            .map(|_| Command::ManagedGeneration),
        "mesh_apply_managed_generation" => serde_json::from_slice::<ManagedArgs>(request)
            .map(|args| Command::ApplyManaged(Box::new(args))),
        "mesh_set_subnet_route" => {
            serde_json::from_slice::<SubnetRouteArgs>(request).map(|args| Command::SetSubnetRoute {
                network: args.network,
                cidr: args.cidr,
                route: args.route,
            })
        }
        "mesh_set_dns" => serde_json::from_slice::<DnsArgs>(request).map(|args| Command::SetDns {
            network: args.network,
            enabled: args.enabled,
            suffix: args.suffix,
        }),
        "mesh_set_paths" => {
            serde_json::from_slice::<PathsArgs>(request).map(|args| Command::SetPaths {
                network: args.network,
                paths: args.paths,
            })
        }
        "mesh_set_policy" => {
            serde_json::from_slice::<PolicyArgs>(request).map(|args| Command::SetPolicy {
                network: args.network,
                policy: args.policy,
            })
        }
        _ => return Some(Request::Unsupported(name)),
    };
    Some(match command {
        Ok(command) => Request::Command(command),
        // The parser's message may quote the request: only the command is
        // named.
        Err(_) => Request::Invalid(format!(
            "{name}: arguments missing, unknown or of the wrong type"
        )),
    })
}

impl Command {
    /// Whether the command adds a network or starts one, so that the caller
    /// starts the engine for it; the others need a running engine.
    pub fn starts_engine(&self) -> bool {
        matches!(
            self,
            Self::Save { .. } | Self::Join { .. } | Self::ManagedGeneration
        )
    }
}

/// The answer to `request`; `registry` is `None` when no engine runs.
pub fn answer(request: Request, registry: Option<&Registry>) -> Value {
    answer_with(request, |_| registry)
}

/// The answer to `request`, with the engine looked up only once the
/// arguments are checked: `engine(starts)` gives the registry, `starts`
/// telling whether the command may start the engine for it
/// ([`Command::starts_engine`]). A malformed request therefore starts no
/// engine.
pub fn answer_with<E>(request: Request, engine: impl FnOnce(bool) -> Option<E>) -> Value
where
    E: std::ops::Deref<Target = Registry>,
{
    answer_with_managed_routes(request, engine, |_| Ok(()))
}

/// Reasons to withhold a route publication from a tunnel.
pub enum ManagedRouteCaptureError {
    UnroutedTunnel,
    HistoryFull,
}

/// Captures the managed routes of the same publication before a platform can
/// install the returned routes. An error refuses the status snapshot.
pub fn answer_with_managed_routes<E>(
    request: Request,
    engine: impl FnOnce(bool) -> Option<E>,
    capture: impl FnOnce(&[IpNet]) -> Result<(), ManagedRouteCaptureError>,
) -> Value
where
    E: std::ops::Deref<Target = Registry>,
{
    let command = match request {
        Request::Unsupported(name) => {
            return error("unsupported", &format!("{name} is not supported"))
        }
        Request::Invalid(detail) => return error("invalid_argument", &detail),
        Request::Command(command) => command,
    };
    if let Command::Status { network } = &command {
        let registry = engine(false);
        return match registry.as_deref() {
            Some(registry) => status(registry, network.as_deref(), capture),
            None if network.is_some() => refused(RegistryError::NotFound),
            None => empty_status(0),
        };
    }
    let starts = command.starts_engine();
    let command = match check(command) {
        Ok(command) => command,
        Err(answer) => return answer,
    };
    let registry = engine(starts);
    execute(command, starts, registry.as_deref(), capture)
}

/// A command whose arguments were checked: the config of
/// `mesh_save_network` validated, the `cidr` of `mesh_set_subnet_route`
/// read. Checked before the engine is looked at, so that a malformed
/// request answers `invalid_argument` whether an engine runs or not.
enum Checked {
    Join(String),
    Leave(String),
    Remove(String),
    ManagedGeneration,
    ApplyManaged(ManagedApply),
    Save(Box<MeshSettings>),
    SetSubnetRoute(String, IpNet, Route),
    SetDns(Option<String>, DnsOverride),
    /// Checked against the network's settings by the registry, which holds
    /// them.
    SetPaths(String, Vec<PathConfig>),
    SetPolicy(String, RoutePolicy),
}

fn check(command: Command) -> Result<Checked, Value> {
    Ok(match command {
        Command::Status { .. } => unreachable!("answered before it is checked"),
        Command::Join { network } => Checked::Join(network),
        Command::Leave { network } => Checked::Leave(network),
        Command::Remove { network } => Checked::Remove(network),
        Command::Save { config } => match (*config).validate() {
            Ok(settings) => Checked::Save(Box::new(settings)),
            Err(detail) => return Err(error("invalid_argument", detail)),
        },
        Command::ManagedGeneration => Checked::ManagedGeneration,
        Command::ApplyManaged(args) => {
            let ManagedArgs {
                epoch,
                owner,
                expected_revision,
                request_id,
                retire,
                networks,
                ..
            } = *args;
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
            Checked::ApplyManaged(apply)
        }
        Command::SetSubnetRoute {
            network,
            cidr,
            route,
        } => {
            // `IpNet` equality compares networks only: the address is
            // compared apart, as the config checks do.
            let Some(cidr) =
                IpNet::parse(&cidr).filter(|net| net.trunc().address() == net.address())
            else {
                return Err(error(
                    "invalid_argument",
                    "cidr is not a network with its host bits zero",
                ));
            };
            Checked::SetSubnetRoute(network, cidr, route)
        }
        Command::SetDns {
            network,
            enabled,
            suffix,
        } => {
            // The rule of the config's `dns.suffix` (spec §15.9.2 item 1).
            let suffix = suffix
                .map(|suffix| {
                    crate::dns::normalize_suffix(&suffix).ok_or_else(|| {
                        error(
                            "invalid_argument",
                            "suffix must lie under internal with at least two labels",
                        )
                    })
                })
                .transpose()?;
            Checked::SetDns(network, DnsOverride { enabled, suffix })
        }
        Command::SetPaths { network, paths } => Checked::SetPaths(network, paths),
        Command::SetPolicy { network, policy } => Checked::SetPolicy(network, policy),
    })
}

fn execute(
    command: Checked,
    starts: bool,
    registry: Option<&Registry>,
    capture: impl FnOnce(&[IpNet]) -> Result<(), ManagedRouteCaptureError>,
) -> Value {
    let Some(registry) = registry else {
        // The caller could not start the engine, or no engine runs.
        return refused(if starts {
            RegistryError::Closed
        } else {
            RegistryError::NotFound
        });
    };
    let result = match command {
        Checked::ManagedGeneration => {
            return match registry.managed_generation() {
                Ok((epoch, revision)) => json!({"ok": true, "epoch": epoch, "revision": revision}),
                Err(error) => refused(error),
            }
        }
        Checked::ApplyManaged(apply) => {
            return match registry.apply_managed_capturing(apply, |ranges| {
                capture(ranges).map_err(|cause| match cause {
                    ManagedRouteCaptureError::UnroutedTunnel => {
                        RegistryError::ManagedUnroutedTunnel
                    }
                    ManagedRouteCaptureError::HistoryFull => RegistryError::ManagedRouteHistoryFull,
                })
            }) {
                Ok(revision) => json!({"ok": true, "revision": revision}),
                Err(error) => refused(error),
            }
        }
        Checked::Join(network) => registry.join(&network),
        Checked::Leave(network) => registry.leave(&network),
        Checked::Remove(network) => registry.remove(&network),
        Checked::Save(settings) => registry.save(*settings),
        Checked::SetSubnetRoute(network, cidr, route) => {
            registry.set_route_override(&network, cidr, route == Route::Mesh)
        }
        Checked::SetDns(network, dns) => registry.set_dns(network.as_deref(), dns),
        Checked::SetPaths(network, paths) => registry.set_paths(&network, paths),
        Checked::SetPolicy(network, policy) => registry.set_route_policy(&network, policy),
    };
    match result {
        Ok(()) => json!({"ok": true}),
        // The engine stopped meanwhile: it holds no network any more.
        Err(RegistryError::Closed) if !starts => refused(RegistryError::NotFound),
        Err(refusal) => refused(refusal),
    }
}

fn error(code: &str, detail: &str) -> Value {
    json!({"ok": false, "error": {"code": code, "detail": detail}})
}

fn refused(refusal: RegistryError) -> Value {
    let (code, detail) = refusal.answer();
    error(code, detail)
}

/// The snapshot when the engine holds no network.
fn empty_status(routes_version: u64) -> Value {
    json!({
        "statusVersion": snapshot::STATUS_VERSION,
        "networks": [],
        "network": Value::Null,
        "self": Value::Null,
        "members": [],
        "subnets": [],
        "refusedAdvertisements": 0,
        "names": [],
        "refusedNames": [],
        "tunnel": {"routes": [], "routesVersion": routes_version, "dns": Value::Null},
    })
}

/// One network as the snapshot sees it, collected from the registry before
/// anything is serialized: the registry's lock is released by then, and
/// each driver snapshot is a copy.
struct Collected {
    state: NetworkState,
    /// `None` when the network is not joined.
    joined: Option<(bool, Option<crate::outbound::Failure>, Snapshot)>,
    static_key: Option<[u8; 32]>,
}

fn collect(state: NetworkState) -> Collected {
    // A retired instance is the one being replaced: it runs no more.
    let instance = state
        .instance
        .clone()
        .filter(|instance| !instance.is_retired());
    let joined = state.joined.then(|| match &instance {
        Some(instance) => {
            let (running, failure) = instance.state();
            let current = instance.snapshot().borrow().clone();
            (running, failure.or(state.failure), current)
        }
        None => (false, state.failure, Snapshot::default()),
    });
    let static_key = instance
        .filter(|_| state.settings.security == crate::config::SecurityMode::ForwardSecrecy)
        .map(|instance| instance.static_public_key());
    Collected {
        state,
        joined,
        static_key,
    }
}

/// `mesh_status`: the snapshot of `network`; without it, of the first
/// running network, else of the first joined one not stopped for its
/// device ID, else of the first saved one. Which network that is changes
/// as networks start and stop: a client shows a chosen network by name.
fn status(
    registry: &Registry,
    network: Option<&str>,
    capture: impl FnOnce(&[IpNet]) -> Result<(), ManagedRouteCaptureError>,
) -> Value {
    let _read = registry.published();
    let collected: Vec<Collected> = registry.networks().into_iter().map(collect).collect();
    if collected.is_empty() {
        return match network {
            Some(_) => refused(RegistryError::NotFound),
            None => empty_status(registry.routes_version(&[], &[])),
        };
    }
    let views: Vec<NetworkView<'_>> = collected
        .iter()
        .map(|network| NetworkView {
            settings: &network.state.settings,
            joined: network
                .joined
                .as_ref()
                .map(|(running, failure, snapshot)| Joined {
                    running: *running,
                    failure: *failure,
                    snapshot,
                }),
            static_key: network.static_key,
            device_managed: network.state.device_managed,
        })
        .collect();
    let chosen = match network {
        Some(name) => views
            .iter()
            .position(|view| view.settings.network_name == name),
        // A running network first, then a joined one that is not stopped
        // for its device ID (it would show the old identity), else the
        // first saved one.
        None => views
            .iter()
            .position(|view| view.joined.as_ref().is_some_and(|joined| joined.running))
            .or_else(|| {
                views.iter().position(|view| {
                    view.joined.as_ref().is_some_and(|joined| {
                        joined.failure != Some(crate::outbound::Failure::InstanceIdChanged)
                    })
                })
            })
            .or(Some(0)),
    };
    let Some(chosen) = chosen else {
        return refused(RegistryError::NotFound);
    };
    let (routes, managed) = registry.tunnel_routes_with_managed();
    if let Err(cause) = capture(&managed) {
        return match cause {
            ManagedRouteCaptureError::UnroutedTunnel => error(
                "unsupported",
                "managed routes require a running routed mesh tunnel",
            ),
            ManagedRouteCaptureError::HistoryFull => {
                error("resource_exhausted", "managed tunnel route history is full")
            }
        };
    }
    let domains = registry.dns_domains_locked();
    let host_sources = registry.host_sources();
    let routes_version = registry.routes_version(&routes, &domains);
    drop(_read);
    snapshot::snapshot(
        &views[chosen],
        &views,
        &Tunnel {
            routes: &routes,
            routes_version,
            dns_domains: &domains,
            host_sources: &host_sources,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::encode_key;

    #[test]
    fn commands_lists_exactly_the_commands_that_run() {
        for name in COMMANDS.iter().filter(|name| **name != "mesh_engine_stop") {
            let request = serde_json::to_vec(&json!({"cmd": name})).unwrap();
            assert!(
                !matches!(parse(&request), Some(Request::Unsupported(_))),
                "{name} is listed but not run"
            );
        }
        for name in UNSUPPORTED {
            assert!(!COMMANDS.contains(name), "{name} is listed but unsupported");
        }
    }

    #[test]
    fn empty_live_registry_advances_the_tunnel_routes_version() {
        let (_runtime, registry) = registry();
        let status = || run(Some(&registry), json!({"cmd": "mesh_status"}));
        assert_eq!(
            run(None, json!({"cmd": "mesh_status"}))["tunnel"]["routesVersion"],
            0
        );
        let epoch =
            run(Some(&registry), json!({"cmd": "mesh_managed_generation"}))["epoch"].clone();
        let mut managed = config("office", "10.82.0.2/24", "managed");
        let key = crate::secure::noise::KeyPair::from_private_ref(&[7; 32]);
        managed["node"]["private_key"] = json!(encode_key(&[7; 32]));
        managed["network"]["native_keys"] = json!([encode_key(&key.public())]);
        let apply =
            |epoch: &Value, expected_revision, request_id: &str, networks: &Value, retire| {
                run(
                    Some(&registry),
                    json!({
                        "cmd": "mesh_apply_managed_generation", "epoch": epoch, "owner": "owner",
                        "expected_revision": expected_revision, "request_id": request_id,
                        "networks": networks, "retire": retire,
                    }),
                )
            };
        let included = json!([{"id":"office-id", "config":managed}]);
        assert_eq!(apply(&epoch, 0, "enroll", &included, false)["ok"], true);
        let before = status();
        assert_eq!(before["tunnel"]["routes"], json!(["10.82.0.0/24"]));
        assert_eq!(apply(&epoch, 1, "retire", &json!([]), true)["ok"], true);
        let empty = status();
        assert_eq!(empty["tunnel"]["routes"], json!([]));
        let epoch =
            run(Some(&registry), json!({"cmd": "mesh_managed_generation"}))["epoch"].clone();
        assert_eq!(
            apply(&epoch, 2, "enroll-again", &included, false)["ok"],
            true
        );
        let after = status();
        assert_eq!(after["tunnel"]["routes"], before["tunnel"]["routes"]);
        assert_eq!(
            empty["tunnel"]["routesVersion"].as_u64().unwrap(),
            before["tunnel"]["routesVersion"].as_u64().unwrap() + 1
        );
        assert_eq!(
            after["tunnel"]["routesVersion"].as_u64().unwrap(),
            empty["tunnel"]["routesVersion"].as_u64().unwrap() + 1
        );
    }

    #[test]
    fn managed_generation_validates_then_replaces_only_owned_networks() {
        let (_runtime, registry) = registry();
        let registry = &registry;
        let run = |registry, request| run(Some(registry), request);
        let manual = config("manual", "10.81.0.2/24", "legacy");
        assert_eq!(
            run(
                registry,
                json!({"cmd": "mesh_save_network", "config": manual})
            ),
            json!({"ok": true})
        );

        let generation = run(registry, json!({"cmd": "mesh_managed_generation"}));
        let epoch = generation["epoch"].as_str().unwrap();
        let item = |id: &str, name: &str, address: &str| {
            let mut managed = config(name, address, "managed");
            managed["node"]["private_key"] = json!(encode_key(&[7; 32]));
            managed["network"]["native_keys"] = json!([]);
            json!({"id": id, "config": managed})
        };
        let a = item("id-a", "office", "10.82.0.2/24");
        let b = item("id-b", "lab", "10.83.0.2/24");
        let apply = |revision, request_id: &str, retire, networks: Value| {
            json!({
                "cmd": "mesh_apply_managed_generation",
                "epoch": epoch,
                "expected_revision": revision,
                "owner": "owner-1",
                "request_id": request_id,
                "retire": retire,
                "networks": networks,
            })
        };
        let start = apply(0, "apply-1", false, json!([a, b]));
        assert_eq!(
            run(registry, start.clone()),
            json!({"ok": true, "revision": 1})
        );
        assert_eq!(run(registry, start), json!({"ok": true, "revision": 1}));
        let instance = |name: &str| {
            registry
                .networks()
                .into_iter()
                .find(|row| row.settings.network_name == name)
                .unwrap()
                .instance
                .unwrap()
        };
        let old = instance("office");
        assert!(registry
            .route_for("10.82.0.3".parse().unwrap())
            .unwrap()
            .1
            .is_some());
        assert_eq!(
            old.state().1,
            Some(crate::outbound::Failure::NativeKeysPending)
        );
        let manual_old = instance("manual");
        // `deviceManaged` tells the owned networks from the saved one.
        let device_managed = |name: &str| {
            run(registry, json!({"cmd": "mesh_status", "network": name}))["network"]
                ["deviceManaged"]
                .clone()
        };
        assert!(device_managed("office").as_bool().unwrap());
        assert!(device_managed("lab").as_bool().unwrap());
        assert!(!device_managed("manual").as_bool().unwrap());
        assert_eq!(
            run(registry, apply(0, "stale", false, json!([])))["error"]["code"],
            "managed_revision_conflict"
        );
        assert_eq!(
            run(
                registry,
                apply(
                    1,
                    "duplicate-id",
                    false,
                    json!([a, item("id-a", "other", "10.84.0.2/24")])
                )
            )["error"]["code"],
            "invalid_argument"
        );
        assert_eq!(
            run(
                registry,
                apply(
                    1,
                    "duplicate-name",
                    false,
                    json!([a, item("id-x", "office", "10.84.0.2/24")])
                )
            )["error"]["code"],
            "invalid_argument"
        );
        let mut invalid = item("id-x", "other", "10.84.0.2/24");
        for (section, key) in [
            ("network", "native_keys"),
            ("node", "private_key"),
            ("node", "instance_id"),
        ] {
            let value = invalid["config"][section]
                .as_object_mut()
                .unwrap()
                .remove(key)
                .unwrap();
            assert_eq!(
                run(registry, apply(1, "invalid", false, json!([a, invalid])))["error"]["code"],
                "invalid_argument"
            );
            invalid["config"][section][key] = value;
        }
        assert_eq!(
            run(
                registry,
                apply(
                    1,
                    "overlap",
                    false,
                    json!([a, item("id-m", "manual", "10.81.0.2/24")])
                )
            )["error"]["code"],
            "managed_owner_conflict"
        );
        assert_eq!(
            run(
                registry,
                json!({"cmd":"mesh_remove_network", "network":"office"})
            )["error"]["code"],
            "managed_owner_conflict"
        );
        let profile: MeshConfig =
            serde_json::from_value(config("office", "10.82.0.2/24", "legacy")).unwrap();
        assert_eq!(
            registry.commit(vec![profile.validate().unwrap()]),
            Err(RegistryError::ManagedOwnerConflict)
        );

        assert_eq!(
            run(registry, apply(1, "apply-2", false, json!([a]))),
            json!({"ok": true, "revision": 2})
        );
        assert!(std::sync::Arc::ptr_eq(&old, &instance("office")));
        assert!(registry.network_for("10.83.0.3".parse().unwrap()).is_none());
        let retire = apply(2, "retire", true, json!([]));
        assert_eq!(
            run(registry, retire.clone()),
            json!({"ok": true, "revision": 3})
        );
        assert_eq!(run(registry, retire), json!({"ok": true, "revision": 3}));
        assert!(old.is_retired());
        assert!(std::sync::Arc::ptr_eq(&manual_old, &instance("manual")));
        assert_eq!(
            run(registry, apply(3, "late", false, json!([a])))["error"]["code"],
            "managed_revision_conflict"
        );
    }

    /// Each network's name, flags and running instance count.
    type NetworkState = Vec<(String, bool, bool, usize)>;

    /// Everything a refused generation must leave alone: the generation
    /// counter, each network's flags and running instance, the routing
    /// table, and the stored receipt (probed by replaying the last request).
    fn managed_state(registry: &Registry) -> (Value, NetworkState, Vec<bool>) {
        let mut networks: Vec<_> = registry
            .networks()
            .into_iter()
            .map(|row| {
                (
                    row.settings.network_name.clone(),
                    row.joined,
                    row.saved,
                    row.instance
                        .as_ref()
                        .map_or(0, |instance| std::sync::Arc::as_ptr(instance) as usize),
                )
            })
            .collect();
        networks.sort();
        let routed = ["10.81.0.3", "10.82.0.3", "10.83.0.3"]
            .map(|address| registry.network_for(address.parse().unwrap()).is_some())
            .to_vec();
        (
            run(Some(registry), json!({"cmd": "mesh_managed_generation"})),
            networks,
            routed,
        )
    }

    #[test]
    fn a_refused_managed_generation_leaves_the_registry_untouched() {
        let (_runtime, registry) = registry();
        let registry = &registry;
        let manual = config("manual", "10.81.0.2/24", "legacy");
        assert_eq!(
            run(
                Some(registry),
                json!({"cmd": "mesh_save_network", "config": manual})
            ),
            json!({"ok": true})
        );
        let epoch = run(Some(registry), json!({"cmd": "mesh_managed_generation"}))["epoch"]
            .as_str()
            .unwrap()
            .to_owned();
        let item = |id: &str, name: &str, address: &str| {
            let mut managed = config(name, address, "managed");
            managed["node"]["private_key"] = json!(encode_key(&[7; 32]));
            managed["network"]["native_keys"] = json!([]);
            json!({"id": id, "config": managed})
        };
        let a = item("id-a", "office", "10.82.0.2/24");
        let b = item("id-b", "lab", "10.83.0.2/24");
        let apply = |epoch: &str, owner: &str, revision: u64, request_id: &str, networks: Value| {
            json!({
                "cmd": "mesh_apply_managed_generation",
                "epoch": epoch,
                "expected_revision": revision,
                "owner": owner,
                "request_id": request_id,
                "retire": false,
                "networks": networks,
            })
        };
        // Sends a request, reporting how often and with which ranges the
        // route capture was asked.
        let send = |request: Value, capture: Result<(), ManagedRouteCaptureError>| {
            let mut captured = Vec::new();
            let answer = answer_with_managed_routes(
                parse(request.to_string().as_bytes()).expect("a mesh command"),
                |_| Some(registry),
                |ranges| {
                    captured.push(ranges.len());
                    capture
                },
            );
            (answer, captured)
        };
        let first = apply(&epoch, "owner-1", 0, "apply-1", json!([a]));
        let (answer, captured) = send(first.clone(), Ok(()));
        assert_eq!(answer, json!({"ok": true, "revision": 1}));
        assert_eq!(captured, vec![1]);
        let before = managed_state(registry);
        assert!(before.2[1] && !before.2[2]);

        // Refused before the route capture is consulted.
        let zeros = "0".repeat(32);
        let refusals = [
            (
                "another owner at the right epoch and revision",
                apply(&epoch, "owner-2", 1, "other-owner", json!([a])),
                "managed_owner_conflict",
            ),
            (
                "an epoch of the right form that is not the current one",
                apply(&zeros, "owner-1", 1, "wrong-epoch", json!([a])),
                "managed_revision_conflict",
            ),
            (
                "an epoch of the wrong form",
                apply("not-hex", "owner-1", 1, "bad-epoch", json!([a])),
                "invalid_argument",
            ),
            (
                "a stale revision",
                apply(&epoch, "owner-1", 0, "stale", json!([a])),
                "managed_revision_conflict",
            ),
            (
                "a revision from the future",
                apply(&epoch, "owner-1", 9, "future", json!([a])),
                "managed_revision_conflict",
            ),
            (
                "the request id of the last request with other content",
                apply(&epoch, "owner-1", 0, "apply-1", json!([a, b])),
                "managed_revision_conflict",
            ),
            (
                "a range of a network the owner does not manage",
                apply(
                    &epoch,
                    "owner-1",
                    1,
                    "overlap",
                    json!([a, item("id-m", "manual", "10.81.0.2/24")]),
                ),
                "managed_owner_conflict",
            ),
            (
                "an invalid inventory",
                apply(
                    &epoch,
                    "owner-1",
                    1,
                    "invalid",
                    json!([a, item("id-a", "other", "10.84.0.2/24")]),
                ),
                "invalid_argument",
            ),
        ];
        for (why, request, expected) in refusals {
            let (answer, captured) = send(request, Ok(()));
            assert_eq!(code(&answer), expected, "{why}");
            assert!(captured.is_empty(), "{why}: the capture ran");
            assert!(managed_state(registry) == before, "{why}: state changed");
        }
        // The capture is the last step that can fail: its failures leave the
        // registry as it was, and the refused request leaves no receipt.
        let adding = apply(&epoch, "owner-1", 1, "add-lab", json!([a, b]));
        for (capture, expected) in [
            (ManagedRouteCaptureError::HistoryFull, "resource_exhausted"),
            (ManagedRouteCaptureError::UnroutedTunnel, "unsupported"),
        ] {
            let (answer, captured) = send(adding.clone(), Err(capture));
            assert_eq!(code(&answer), expected);
            assert_eq!(captured, vec![2]);
            assert!(managed_state(registry) == before);
            assert!(registry.network_for("10.83.0.3".parse().unwrap()).is_none());
        }
        // The last applied request still replays as itself.
        let (answer, captured) = send(first, Ok(()));
        assert_eq!(answer, json!({"ok": true, "revision": 1}));
        assert!(captured.is_empty());
        assert!(managed_state(registry) == before);

        // And the same request is accepted once the capture can succeed.
        let (answer, _) = send(adding, Ok(()));
        assert_eq!(answer, json!({"ok": true, "revision": 2}));
        assert!(registry.network_for("10.83.0.3".parse().unwrap()).is_some());
    }

    fn config(name: &str, address: &str, kind: &str) -> Value {
        json!({
            "config_version": 1,
            "network": {"name": name, "secret": "s3cr3t", "kind": kind},
            "node": {"address": address, "role": "access", "instance_id": "device-1"},
            "peers": [{"server": "127.0.0.1", "port": 1}],
        })
    }

    /// A runtime that is never driven: drivers spawned on it never run, so
    /// the tests open no socket.
    fn registry() -> (tokio::runtime::Runtime, Registry) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let registry = Registry::new(runtime.handle().clone());
        (runtime, registry)
    }

    fn run(registry: Option<&Registry>, request: Value) -> Value {
        answer(
            parse(request.to_string().as_bytes()).expect("a mesh command"),
            registry,
        )
    }

    fn code(answer: &Value) -> &str {
        answer["error"]["code"].as_str().unwrap_or("")
    }

    #[test]
    fn only_mesh_commands_other_than_the_engine_stop_are_parsed_here() {
        let parsed = |request: Value| parse(request.to_string().as_bytes());
        assert!(parsed(json!({"cmd": "traffic"})).is_none());
        assert!(parsed(json!({"cmd": "mesh_engine_stop"})).is_none());
        assert!(parsed(json!({"no": "cmd"})).is_none());
        // `mesh_` elsewhere than in the command does not make it a mesh
        // request.
        assert!(parsed(json!({"cmd": "traffic", "note": "mesh_status"})).is_none());
        assert!(parsed(json!({"cmd": 7, "mesh_status": true})).is_none());
        assert!(parse(b"mesh_status").is_none());
        assert!(parse(b"[\"mesh_status\"]").is_none());
        // Deep nesting is refused, never taken as a command: the command
        // name is read past it without recursing, the arguments are not.
        let deep = format!(
            "{{\"cmd\":\"mesh_status\",\"x\":{}{}}}",
            "[".repeat(10_000),
            "]".repeat(10_000)
        );
        assert!(matches!(parse(deep.as_bytes()), Some(Request::Invalid(_))));
        let deep = format!(
            "{{\"cmd\":\"mesh_status\",\"network\":{}\"a\"{}}}",
            "[".repeat(10_000),
            "]".repeat(10_000)
        );
        assert!(matches!(parse(deep.as_bytes()), Some(Request::Invalid(_))));
        // A large request of another command is left alone.
        let large = format!(
            "{{\"cmd\":\"traffic\",\"pad\":\"{}\"}}",
            "mesh_".repeat(100_000)
        );
        assert!(parse(large.as_bytes()).is_none());
        for name in [
            "mesh_set_relay",
            "mesh_join_credential",
            "mesh_something_later",
        ] {
            let answer = run(None, json!({"cmd": name}));
            assert_eq!(code(&answer), "unsupported", "{name}");
        }
        for request in [
            json!({"cmd": "mesh_join"}),
            json!({"cmd": "mesh_join", "network": 1}),
            json!({"cmd": "mesh_leave", "network": "a", "extra": true}),
            json!({"cmd": "mesh_set_subnet_route", "network": "a", "cidr": "10.0.0.0/8", "route": "elsewhere"}),
            json!({"cmd": "mesh_set_dns"}),
            json!({"cmd": "mesh_set_dns", "enabled": "yes"}),
            json!({"cmd": "mesh_set_dns", "enabled": true, "suffix": 1}),
            json!({"cmd": "mesh_set_dns", "enabled": true, "region": "eu"}),
            json!({"cmd": "mesh_set_paths"}),
            json!({"cmd": "mesh_set_paths", "paths": []}),
            json!({"cmd": "mesh_set_paths", "network": "a"}),
            json!({"cmd": "mesh_set_paths", "network": "a", "paths": {}}),
            json!({"cmd": "mesh_set_paths", "network": "a", "paths": [{"via": 1}]}),
            json!({"cmd": "mesh_set_paths", "network": "a", "paths": [], "extra": 1}),
            json!({"cmd": "mesh_set_policy"}),
            json!({"cmd": "mesh_set_policy", "policy": "hops"}),
            json!({"cmd": "mesh_set_policy", "network": "a"}),
            json!({"cmd": "mesh_set_policy", "network": "a", "policy": "fastest"}),
            json!({"cmd": "mesh_set_policy", "network": "a", "policy": 1}),
            json!({"cmd": "mesh_set_policy", "network": "a", "policy": "Hops"}),
        ] {
            assert_eq!(
                code(&run(None, request.clone())),
                "invalid_argument",
                "{request}"
            );
        }
    }

    #[test]
    fn without_an_engine_the_status_is_empty_and_commands_find_nothing() {
        let status = run(None, json!({"cmd": "mesh_status"}));
        assert_eq!(status["statusVersion"], 1);
        assert_eq!(status["networks"], json!([]));
        assert_eq!(status["network"], Value::Null);
        assert_eq!(status["names"], json!([]));
        assert_eq!(status["refusedNames"], json!([]));
        let named = run(None, json!({"cmd": "mesh_status", "network": "office"}));
        assert_eq!(code(&named), "not_found");
        let left = run(None, json!({"cmd": "mesh_leave", "network": "office"}));
        assert_eq!(code(&left), "not_found");
    }

    #[test]
    fn a_saved_network_is_joined_left_and_removed_by_command() {
        let (_runtime, registry) = registry();
        let registry = Some(&registry);
        let saved = run(
            registry,
            json!({"cmd": "mesh_save_network", "config": config("office", "10.144.0.2/24", "legacy")}),
        );
        assert_eq!(saved, json!({"ok": true}));
        let status = run(registry, json!({"cmd": "mesh_status"}));
        assert_eq!(status["network"]["id"], "office");
        assert_eq!(status["self"]["id"], "device-1");
        assert_eq!(status["networks"].as_array().unwrap().len(), 1);
        assert_eq!(status["tunnel"]["routesVersion"], 1);
        // The answer never carries the secret.
        assert!(!status.to_string().contains("s3cr3t"));

        let left = run(registry, json!({"cmd": "mesh_leave", "network": "office"}));
        assert_eq!(left, json!({"ok": true}));
        let status = run(registry, json!({"cmd": "mesh_status", "network": "office"}));
        assert_eq!(status["network"]["state"], "not_joined");
        let joined = run(registry, json!({"cmd": "mesh_join", "network": "office"}));
        assert_eq!(joined, json!({"ok": true}));
        let status = run(registry, json!({"cmd": "mesh_status", "network": "office"}));
        assert_ne!(status["network"]["state"], "not_joined");

        let removed = run(
            registry,
            json!({"cmd": "mesh_remove_network", "network": "office"}),
        );
        assert_eq!(removed, json!({"ok": true}));
        let again = run(
            registry,
            json!({"cmd": "mesh_remove_network", "network": "office"}),
        );
        assert_eq!(code(&again), "not_found");
        let status = run(registry, json!({"cmd": "mesh_status"}));
        assert_eq!(status["networks"], json!([]));
    }

    #[test]
    fn a_bad_or_conflicting_config_is_refused_and_not_stored() {
        let (_runtime, registry) = registry();
        let registry = Some(&registry);
        let mut bad = config("office", "10.144.0.2/24", "legacy");
        bad["node"]["address"] = json!("not an address");
        let answer = run(registry, json!({"cmd": "mesh_save_network", "config": bad}));
        assert_eq!(code(&answer), "invalid_argument");
        let unknown = run(
            registry,
            json!({"cmd": "mesh_save_network", "config": {"config_version": 1, "surprise": 1}}),
        );
        assert_eq!(code(&unknown), "invalid_argument");

        // A managed network needs its key.
        let managed = run(
            registry,
            json!({"cmd": "mesh_save_network", "config": config("office", "10.144.0.2/24", "managed")}),
        );
        assert_eq!(code(&managed), "invalid_argument");
        assert!(managed["error"]["detail"]
            .as_str()
            .unwrap()
            .starts_with("private_key_required"));
        let mut keyed = config("office", "10.144.0.2/24", "managed");
        keyed["node"]["private_key"] = json!(encode_key(&[9; 32]));
        let answer = run(
            registry,
            json!({"cmd": "mesh_save_network", "config": keyed}),
        );
        assert_eq!(answer, json!({"ok": true}));

        // Another device ID than the saved network's.
        let mut other = config("lab", "10.145.0.2/24", "legacy");
        other["node"]["instance_id"] = json!("device-2");
        let answer = run(
            registry,
            json!({"cmd": "mesh_save_network", "config": other}),
        );
        assert_eq!(code(&answer), "invalid_argument");
        let status = run(registry, json!({"cmd": "mesh_status"}));
        assert_eq!(status["networks"].as_array().unwrap().len(), 1);
        // The private key is never given out.
        assert!(!status.to_string().contains(&encode_key(&[9; 32])));
    }

    #[test]
    fn malformed_arguments_are_refused_before_the_engine_is_looked_at() {
        let looked = std::cell::Cell::new(false);
        let (_runtime, registry) = registry();
        let ask = |request: Value| {
            answer_with(
                parse(request.to_string().as_bytes()).expect("a mesh command"),
                |_| {
                    looked.set(true);
                    Some(&registry)
                },
            )
        };
        let mut bad = config("office", "10.144.0.2/24", "legacy");
        bad["node"]["address"] = json!("not an address");
        // Over the peer limit: refused whole, nothing stored.
        let mut oversized = config("office", "10.144.0.2/24", "legacy");
        oversized["peers"] = Value::Array(
            (0..=crate::config::MAX_PEERS)
                .map(|port| json!({"server": "127.0.0.1", "port": port + 1}))
                .collect(),
        );
        for request in [
            json!({"cmd": "mesh_save_network", "config": bad}),
            json!({"cmd": "mesh_save_network", "config": oversized}),
            json!({"cmd": "mesh_set_subnet_route", "network": "office", "cidr": "10.0.0.1/8", "route": "mesh"}),
            json!({"cmd": "mesh_set_dns", "enabled": true, "suffix": "example.com"}),
            json!({"cmd": "mesh_set_dns", "network": "office", "enabled": true, "suffix": "internal"}),
        ] {
            assert_eq!(code(&ask(request.clone())), "invalid_argument", "{request}");
            assert!(!looked.get(), "{request}");
        }
        assert!(registry.networks().is_empty());
        // Without an engine, a malformed config is refused alike, and a
        // well-formed one finds no engine.
        let bad_without = run(
            None,
            json!({"cmd": "mesh_save_network", "config": {"config_version": 1}}),
        );
        assert_eq!(code(&bad_without), "invalid_argument");
        let good_without = run(
            None,
            json!({"cmd": "mesh_save_network", "config": config("office", "10.144.0.2/24", "legacy")}),
        );
        assert_eq!(code(&good_without), "engine_unavailable");
        // A well-formed command looks the engine up.
        let saved = ask(
            json!({"cmd": "mesh_save_network", "config": config("office", "10.144.0.2/24", "legacy")}),
        );
        assert_eq!(saved, json!({"ok": true}));
        assert!(looked.get());
    }

    #[test]
    fn the_status_does_not_default_to_a_network_stopped_for_its_device_id() {
        let (_runtime, registry) = registry();
        let saved = run(
            Some(&registry),
            json!({"cmd": "mesh_save_network", "config": config("a-old", "10.144.0.2/24", "legacy")}),
        );
        assert_eq!(saved, json!({"ok": true}));
        let mut current: MeshConfig =
            serde_json::from_value(config("b-new", "10.145.0.2/24", "legacy")).unwrap();
        current.node.instance_id = Some("device-2".into());
        registry.commit(vec![current.validate().unwrap()]).unwrap();
        let status = run(Some(&registry), json!({"cmd": "mesh_status"}));
        assert_eq!(status["network"]["id"], "b-new");
        assert_eq!(status["self"]["id"], "device-2");
        let old = run(
            Some(&registry),
            json!({"cmd": "mesh_status", "network": "a-old"}),
        );
        assert_eq!(old["network"]["state"], "not_joined");
        assert_eq!(old["network"]["failure"]["code"], "instance_id_changed");
    }

    #[test]
    fn the_status_defaults_to_a_running_network_before_a_failed_one() {
        let (_runtime, registry) = registry();
        let adopt = |value: Value| {
            serde_json::from_value::<MeshConfig>(value)
                .unwrap()
                .validate()
                .unwrap()
        };
        // Joined but not running: a managed network without its key.
        let failed = adopt(config("a-failed", "10.144.0.2/24", "managed"));
        let running = adopt(config("b-running", "10.145.0.2/24", "legacy"));
        registry.commit(vec![failed, running]).unwrap();
        let status = run(Some(&registry), json!({"cmd": "mesh_status"}));
        assert_eq!(status["network"]["id"], "b-running");
        let named = run(
            Some(&registry),
            json!({"cmd": "mesh_status", "network": "a-failed"}),
        );
        assert_eq!(named["network"]["failure"]["code"], "private_key_required");
    }

    #[test]
    fn a_subnet_route_override_is_kept_per_network() {
        let (_runtime, registry) = registry();
        let saved = run(
            Some(&registry),
            json!({"cmd": "mesh_save_network", "config": config("office", "10.144.0.2/24", "legacy")}),
        );
        assert_eq!(saved, json!({"ok": true}));
        let overrides = |registry: &Registry| registry.networks()[0].route_overrides.clone();
        let set = |route: &str, cidr: &str| {
            run(
                Some(&registry),
                json!({"cmd": "mesh_set_subnet_route", "network": "office", "cidr": cidr, "route": route}),
            )
        };
        assert_eq!(set("mesh", "192.168.10.0/24"), json!({"ok": true}));
        assert_eq!(set("mesh", "192.168.10.0/24"), json!({"ok": true}));
        assert_eq!(
            overrides(&registry),
            [IpNet::parse("192.168.10.0/24").unwrap()]
        );
        assert_eq!(code(&set("mesh", "192.168.10.1/24")), "invalid_argument");
        assert_eq!(code(&set("mesh", "fd00:10::1/64")), "invalid_argument");
        assert_eq!(set("mesh", "fd00:10::/64"), json!({"ok": true}));
        assert_eq!(set("local", "fd00:10::/64"), json!({"ok": true}));
        assert_eq!(set("local", "192.168.10.0/24"), json!({"ok": true}));
        assert!(overrides(&registry).is_empty());
        let unknown = run(
            Some(&registry),
            json!({"cmd": "mesh_set_subnet_route", "network": "lab", "cidr": "10.0.0.0/8", "route": "mesh"}),
        );
        assert_eq!(code(&unknown), "not_found");
        // At most 256 overrides per network; removing one makes room.
        for index in 0..256 {
            let cidr = format!("10.{}.{}.0/24", 200 + index / 256, index % 256);
            assert_eq!(set("mesh", &cidr), json!({"ok": true}), "{cidr}");
        }
        assert_eq!(code(&set("mesh", "10.201.0.0/24")), "invalid_argument");
        // Already listed: no new entry.
        assert_eq!(set("mesh", "10.200.0.0/24"), json!({"ok": true}));
        assert_eq!(set("local", "10.200.0.0/24"), json!({"ok": true}));
        assert_eq!(set("mesh", "10.201.0.0/24"), json!({"ok": true}));
        assert_eq!(overrides(&registry).len(), 256);
    }

    /// A saved network `office` (10.144.0.2/24) and the settings the
    /// commands below read back: the paths and the policy as reported, and
    /// as the running instance has them.
    fn paths_and_policy(registry: &Registry, name: &str) -> (usize, RoutePolicy) {
        let state = registry
            .networks()
            .into_iter()
            .find(|state| state.settings.network_name == name)
            .expect("a network of that name");
        let instance = state.instance.as_ref().expect("running");
        assert_eq!(instance.paths(), state.settings.paths, "{name}");
        assert_eq!(
            instance.route_policy(),
            state.settings.route_policy,
            "{name}"
        );
        (state.settings.paths.len(), state.settings.route_policy)
    }

    #[test]
    fn a_path_list_is_checked_and_kept_for_one_network() {
        let (_runtime, registry) = registry();
        for (name, address) in [("lab", "10.145.0.2/24"), ("office", "10.144.0.2/24")] {
            let saved = run(
                Some(&registry),
                json!({"cmd": "mesh_save_network", "config": config(name, address, "legacy")}),
            );
            assert_eq!(saved, json!({"ok": true}));
        }
        let set = |network: &str, paths: Value| {
            run(
                Some(&registry),
                json!({"cmd": "mesh_set_paths", "network": network, "paths": paths}),
            )
        };
        let one = json!([{"to_peer": "10.144.0.7", "via": ["10.144.0.3"]}]);
        assert_eq!(paths_and_policy(&registry, "office").0, 0);
        assert_eq!(set("office", one.clone()), json!({"ok": true}));
        assert_eq!(paths_and_policy(&registry, "office").0, 1);
        // Another network is not touched.
        assert_eq!(paths_and_policy(&registry, "lab").0, 0);
        // Refused lists keep the old one: an overlap with the virtual
        // subnet, an empty `via`, a node that is this one, two paths to one
        // target.
        for bad in [
            json!([{"to_subnet": "10.144.0.0/24", "via": ["10.144.0.3"]}]),
            json!([{"to_peer": "10.144.0.7", "via": []}]),
            json!([{"to_peer": "10.144.0.2", "via": ["10.144.0.3"]}]),
            json!([{"to_peer": "10.144.0.7"}]),
            json!([
                {"to_peer": "10.144.0.7", "via": ["10.144.0.3"]},
                {"to_peer": "10.144.0.7", "via": ["10.144.0.4"]},
            ]),
        ] {
            let answer = set("office", bad.clone());
            assert_eq!(code(&answer), "invalid_argument", "{bad}");
            assert_eq!(paths_and_policy(&registry, "office").0, 1, "{bad}");
        }
        assert_eq!(
            set("office", json!([{"to_peer": "10.144.0.7", "via": []}]))["error"]["detail"],
            "mesh path via is empty"
        );
        assert_eq!(code(&set("branch", one.clone())), "not_found");
        // Replaced as a whole, and `[]` removes every custom path.
        let two = json!([
            {"to_peer": "10.144.0.7", "via": ["10.144.0.3"]},
            {"to_subnet": "192.168.50.0/24", "via": ["10.144.0.4"]},
        ]);
        assert_eq!(set("office", two), json!({"ok": true}));
        assert_eq!(paths_and_policy(&registry, "office").0, 2);
        assert_eq!(set("office", json!([])), json!({"ok": true}));
        assert_eq!(paths_and_policy(&registry, "office").0, 0);
        // The override stays when the same network is saved again with the
        // same settings, and goes with the network.
        assert_eq!(set("office", one), json!({"ok": true}));
        let saved = run(
            Some(&registry),
            json!({"cmd": "mesh_save_network", "config": config("office", "10.144.0.2/24", "legacy")}),
        );
        assert_eq!(saved, json!({"ok": true}));
        assert_eq!(paths_and_policy(&registry, "office").0, 1);
        let removed = run(
            Some(&registry),
            json!({"cmd": "mesh_remove_network", "network": "office"}),
        );
        assert_eq!(removed, json!({"ok": true}));
        let saved = run(
            Some(&registry),
            json!({"cmd": "mesh_save_network", "config": config("office", "10.144.0.2/24", "legacy")}),
        );
        assert_eq!(saved, json!({"ok": true}));
        assert_eq!(paths_and_policy(&registry, "office").0, 0);
        // Without an engine, or without the network, nothing is found.
        let none = run(
            None,
            json!({"cmd": "mesh_set_paths", "network": "office", "paths": []}),
        );
        assert_eq!(code(&none), "not_found");
    }

    /// `config` with a `routing` section.
    fn routed_config(name: &str, address: &str, routing: Value) -> Value {
        let mut config = config(name, address, "legacy");
        config["routing"] = routing;
        config
    }

    #[test]
    fn a_save_that_changes_only_paths_or_policy_applies_without_a_restart() {
        let (_runtime, registry) = registry();
        let save = |routing: Value| {
            run(
                Some(&registry),
                json!({"cmd": "mesh_save_network", "config": routed_config("office", "10.144.0.2/24", routing)}),
            )
        };
        let instance = || {
            registry
                .networks()
                .into_iter()
                .find(|state| state.settings.network_name == "office")
                .and_then(|state| state.instance)
                .expect("running")
        };
        let one = json!([{"to_peer": "10.144.0.7", "via": ["10.144.0.3"]}]);
        let other = json!([{"to_peer": "10.144.0.8", "via": ["10.144.0.3"]}]);
        assert_eq!(save(json!({})), json!({"ok": true}));
        let first = instance();
        // Paths and policy changed: the same instance takes both.
        assert_eq!(
            save(json!({"policy": "latency", "paths": one})),
            json!({"ok": true})
        );
        assert!(std::sync::Arc::ptr_eq(&first, &instance()));
        assert!(!first.is_retired());
        assert_eq!(
            paths_and_policy(&registry, "office"),
            (1, RoutePolicy::Latency)
        );
        // A local override survives a save of the same configured values.
        let set = |request: Value| run(Some(&registry), request);
        assert_eq!(
            set(json!({"cmd": "mesh_set_paths", "network": "office", "paths": []})),
            json!({"ok": true})
        );
        assert_eq!(
            set(json!({"cmd": "mesh_set_policy", "network": "office", "policy": "hops"})),
            json!({"ok": true})
        );
        assert_eq!(
            paths_and_policy(&registry, "office"),
            (0, RoutePolicy::Hops)
        );
        assert_eq!(
            save(json!({"policy": "latency", "paths": one})),
            json!({"ok": true})
        );
        assert!(std::sync::Arc::ptr_eq(&first, &instance()));
        assert_eq!(
            paths_and_policy(&registry, "office"),
            (0, RoutePolicy::Hops)
        );
        // A new configured paths value replaces the local list only; the
        // policy override stays.
        assert_eq!(
            save(json!({"policy": "latency", "paths": other.clone()})),
            json!({"ok": true})
        );
        assert!(std::sync::Arc::ptr_eq(&first, &instance()));
        assert_eq!(
            paths_and_policy(&registry, "office"),
            (1, RoutePolicy::Hops)
        );
        assert_eq!(first.paths().len(), 1);
        // A new configured policy replaces the local policy only.
        assert_eq!(
            set(json!({"cmd": "mesh_set_paths", "network": "office", "paths": []})),
            json!({"ok": true})
        );
        assert_eq!(
            save(json!({"policy": "hops", "paths": other})),
            json!({"ok": true})
        );
        assert!(std::sync::Arc::ptr_eq(&first, &instance()));
        assert_eq!(
            paths_and_policy(&registry, "office"),
            (0, RoutePolicy::Hops)
        );
        // Both configured values changed again: both overrides go, with no
        // restart.
        assert_eq!(
            set(json!({"cmd": "mesh_set_policy", "network": "office", "policy": "latency"})),
            json!({"ok": true})
        );
        assert_eq!(
            save(json!({"policy": "latency", "paths": []})),
            json!({"ok": true})
        );
        assert!(std::sync::Arc::ptr_eq(&first, &instance()));
        assert_eq!(
            paths_and_policy(&registry, "office"),
            (0, RoutePolicy::Latency)
        );
        assert_eq!(
            run(
                Some(&registry),
                json!({"cmd": "mesh_save_network", "config": routed_config("office", "10.144.0.9/24", json!({"policy": "hops"}))}),
            ),
            json!({"ok": true})
        );
        assert!(first.is_retired());
        assert_eq!(
            paths_and_policy(&registry, "office"),
            (0, RoutePolicy::Hops)
        );
    }

    #[test]
    fn a_saved_path_list_that_the_new_settings_refuse_is_dropped() {
        let (_runtime, registry) = registry();
        let saved = |address: &str| {
            run(
                Some(&registry),
                json!({"cmd": "mesh_save_network", "config": config("office", address, "legacy")}),
            )
        };
        assert_eq!(saved("10.144.0.2/24"), json!({"ok": true}));
        let set = run(
            Some(&registry),
            json!({"cmd": "mesh_set_paths", "network": "office", "paths": [
                {"to_peer": "10.144.0.7", "via": ["10.144.0.3"]}
            ]}),
        );
        assert_eq!(set, json!({"ok": true}));
        // The network moves to another virtual subnet: the old target is
        // no node of it any more.
        assert_eq!(saved("10.150.0.2/24"), json!({"ok": true}));
        assert_eq!(paths_and_policy(&registry, "office").0, 0);
    }

    #[test]
    fn a_route_policy_is_kept_for_one_network_and_reported() {
        let (_runtime, registry) = registry();
        for (name, address) in [("lab", "10.145.0.2/24"), ("office", "10.144.0.2/24")] {
            let saved = run(
                Some(&registry),
                json!({"cmd": "mesh_save_network", "config": config(name, address, "legacy")}),
            );
            assert_eq!(saved, json!({"ok": true}));
        }
        let set = |network: &str, policy: &str| {
            run(
                Some(&registry),
                json!({"cmd": "mesh_set_policy", "network": network, "policy": policy}),
            )
        };
        let reported = |network: &str| {
            run(
                Some(&registry),
                json!({"cmd": "mesh_status", "network": network}),
            )["network"]["routingPolicy"]
                .clone()
        };
        assert_eq!(paths_and_policy(&registry, "office").1, RoutePolicy::Hops);
        assert_eq!(reported("office"), "hops");
        assert_eq!(
            run(
                Some(&registry),
                json!({"cmd": "mesh_status", "network": "office"}),
            )["network"]["deviceManaged"],
            false
        );
        assert_eq!(set("office", "latency"), json!({"ok": true}));
        assert_eq!(
            paths_and_policy(&registry, "office").1,
            RoutePolicy::Latency
        );
        assert_eq!(reported("office"), "latency");
        // Not another network.
        assert_eq!(paths_and_policy(&registry, "lab").1, RoutePolicy::Hops);
        assert_eq!(reported("lab"), "hops");
        assert_eq!(code(&set("branch", "hops")), "not_found");
        assert_eq!(set("office", "hops"), json!({"ok": true}));
        assert_eq!(reported("office"), "hops");
        // Kept across a save of the same settings.
        assert_eq!(set("office", "latency"), json!({"ok": true}));
        let saved = run(
            Some(&registry),
            json!({"cmd": "mesh_save_network", "config": config("office", "10.144.0.2/24", "legacy")}),
        );
        assert_eq!(saved, json!({"ok": true}));
        assert_eq!(reported("office"), "latency");
        let none = run(
            None,
            json!({"cmd": "mesh_set_policy", "network": "office", "policy": "hops"}),
        );
        assert_eq!(code(&none), "not_found");
    }

    #[test]
    fn a_dns_override_applies_to_one_network_or_to_all() {
        let (_runtime, registry) = registry();
        for (name, address) in [("lab", "10.145.0.2/24"), ("office", "10.144.0.2/24")] {
            let saved = run(
                Some(&registry),
                json!({"cmd": "mesh_save_network", "config": config(name, address, "legacy")}),
            );
            assert_eq!(saved, json!({"ok": true}));
        }
        let default_suffix = crate::dns::DnsSettings::default().suffix;
        // The `dns` in force of `name`: as reported, and as its instance
        // has it.
        let dns = |name: &str| {
            let state = registry
                .networks()
                .into_iter()
                .find(|state| state.settings.network_name == name)
                .expect("a network of that name");
            let instance = state.instance.as_ref().expect("running").dns();
            assert_eq!(instance, state.settings.dns, "{name}");
            (state.settings.dns.enabled, state.settings.dns.suffix)
        };
        let set = |request: Value| run(Some(&registry), request);
        assert_eq!(dns("office"), (false, default_suffix.clone()));
        let status = run(
            Some(&registry),
            json!({"cmd": "mesh_status", "network": "office"}),
        );
        assert_eq!(status["network"]["dnsEnabled"], false);
        // Every network.
        assert_eq!(
            set(json!({"cmd": "mesh_set_dns", "enabled": true})),
            json!({"ok": true})
        );
        assert_eq!(dns("lab"), (true, default_suffix.clone()));
        assert_eq!(dns("office"), (true, default_suffix.clone()));
        // One network, ahead of the override of every network; the suffix
        // is read as the config's is.
        assert_eq!(
            set(
                json!({"cmd": "mesh_set_dns", "network": "office", "enabled": false, "suffix": "Home.Internal."})
            ),
            json!({"ok": true})
        );
        assert_eq!(dns("office"), (false, "home.internal".to_owned()));
        assert_eq!(dns("lab"), (true, default_suffix.clone()));
        let status = run(
            Some(&registry),
            json!({"cmd": "mesh_status", "network": "office"}),
        );
        assert_eq!(status["network"]["dnsSuffix"], "home.internal");
        assert_eq!(status["network"]["dnsEnabled"], false);
        // A bad suffix or an unknown network changes nothing.
        assert_eq!(
            code(&set(
                json!({"cmd": "mesh_set_dns", "network": "office", "enabled": true, "suffix": "home.arpa"})
            )),
            "invalid_argument"
        );
        assert_eq!(
            code(&set(
                json!({"cmd": "mesh_set_dns", "network": "branch", "enabled": true})
            )),
            "not_found"
        );
        assert_eq!(dns("office"), (false, "home.internal".to_owned()));
        // Every network again: the override of one network goes.
        assert_eq!(
            set(json!({"cmd": "mesh_set_dns", "enabled": true, "suffix": "corp.internal"})),
            json!({"ok": true})
        );
        assert_eq!(dns("office"), (true, "corp.internal".to_owned()));
        assert_eq!(dns("lab"), (true, "corp.internal".to_owned()));
        // A network added later starts with it, and so does one whose
        // settings change.
        let saved = run(
            Some(&registry),
            json!({"cmd": "mesh_save_network", "config": config("branch", "10.146.0.2/24", "legacy")}),
        );
        assert_eq!(saved, json!({"ok": true}));
        assert_eq!(dns("branch"), (true, "corp.internal".to_owned()));
        let mut changed = config("office", "10.144.0.3/24", "legacy");
        changed["dns"] = json!({"enabled": false, "suffix": "office.internal"});
        let saved = run(
            Some(&registry),
            json!({"cmd": "mesh_save_network", "config": changed}),
        );
        assert_eq!(saved, json!({"ok": true}));
        assert_eq!(dns("office"), (true, "corp.internal".to_owned()));
        // Without an engine there is nothing to set.
        assert_eq!(
            code(&run(None, json!({"cmd": "mesh_set_dns", "enabled": true}))),
            "not_found"
        );
    }
}
