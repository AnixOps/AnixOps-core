//! Command-line entry of `anixops-mesh`.
//!
//! Output is JSON on standard output; errors are one JSON line on standard
//! error. Exit codes are listed in `docs/deploy/mesh-node.md`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use mesh_node::convert::ImportOptions;
use mesh_node::detect::{detect, Found, Origin};
use mesh_node::host::{Host, RealHost};
use mesh_node::import::import;
use mesh_node::profile::Profile;
use mesh_node::source::Invocation;
use mesh_node::takeover::{rollback_forgetting, takeover};

const USAGE: &str = "usage:
  anixops-mesh detect   --profile FILE
  anixops-mesh import   --profile FILE [--out-dir DIR] [--report FILE]
                        [--allow-unencrypted] [--address CIDR] [-- ARGS...]
  anixops-mesh takeover --profile FILE --state-dir DIR [--dry-run] [--report FILE]
  anixops-mesh rollback --state-dir DIR [--forget-process PID... --confirm] [--report FILE]
  anixops-mesh run      --config FILE [--interface NAME]
  anixops-mesh restore-host
  anixops-mesh host-dir
  anixops-mesh enroll   --control URL --token-file FILE --state-dir DIR
                        [--latency CODE=MS]... [--ca-file FILE] [--regions]
  anixops-mesh device   --state-dir DIR
  anixops-mesh device-status --state-dir DIR
  anixops-mesh device-config --state-dir DIR
  anixops-mesh subnet-request --state-dir DIR [--cidr CIDR]...
  anixops-mesh region-request --state-dir DIR --region CODE [--reason TEXT]
  anixops-mesh region-request --state-dir DIR --withdraw
  anixops-mesh capabilities
  anixops-mesh version";

/// Exit code for usage, profile and state errors.
const EXIT_USAGE: u8 = 2;

struct Options {
    profile: Option<PathBuf>,
    /// `run`: the mesh configuration.
    config: Option<PathBuf>,
    /// `run`: the virtual interface name.
    interface: Option<String>,
    out_dir: Option<PathBuf>,
    report: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    address: Option<String>,
    allow_unencrypted: bool,
    dry_run: bool,
    /// `rollback`: recorded processes the operator started again by hand.
    forget: Vec<u32>,
    confirm: bool,
    /// Arguments after `--`: import this command line instead of detecting.
    manual: Option<Vec<String>>,
    /// `enroll`: Control's address, the credential file, region latencies
    /// and a private CA.
    control: Option<String>,
    token_file: Option<PathBuf>,
    latencies: Vec<String>,
    ca_file: Option<PathBuf>,
    /// `enroll`: turn region measurement on.
    regions: bool,
    /// `subnet-request`: the networks asked for.
    cidrs: Vec<String>,
    /// `region-request`: the region asked for, the reason, and withdrawing.
    region: Option<String>,
    reason: Option<String>,
    withdraw: bool,
}

fn fail(kind: &str, detail: &str) -> ExitCode {
    eprintln!("{}", serde_json::json!({ "error": kind, "detail": detail }));
    ExitCode::from(EXIT_USAGE)
}

fn take(args: &[String], index: &mut usize, name: &str) -> Result<String, String> {
    let value = args
        .get(*index)
        .cloned()
        .ok_or_else(|| format!("{name} needs a value"))?;
    *index += 1;
    Ok(value)
}

fn parse(args: &[String]) -> Result<Options, String> {
    let mut options = Options {
        profile: None,
        config: None,
        interface: None,
        out_dir: None,
        report: None,
        state_dir: None,
        address: None,
        allow_unencrypted: false,
        dry_run: false,
        forget: Vec::new(),
        confirm: false,
        manual: None,
        control: None,
        token_file: None,
        latencies: Vec::new(),
        ca_file: None,
        regions: false,
        cidrs: Vec::new(),
        region: None,
        reason: None,
        withdraw: false,
    };
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        index += 1;
        match arg {
            "--profile" => options.profile = Some(PathBuf::from(take(args, &mut index, arg)?)),
            "--config" => options.config = Some(PathBuf::from(take(args, &mut index, arg)?)),
            "--interface" => options.interface = Some(take(args, &mut index, arg)?),
            "--out-dir" => options.out_dir = Some(PathBuf::from(take(args, &mut index, arg)?)),
            "--report" => options.report = Some(PathBuf::from(take(args, &mut index, arg)?)),
            "--state-dir" => {
                options.state_dir = Some(PathBuf::from(take(args, &mut index, arg)?));
            }
            "--address" => options.address = Some(take(args, &mut index, arg)?),
            "--allow-unencrypted" => options.allow_unencrypted = true,
            "--dry-run" => options.dry_run = true,
            "--forget-process" => {
                let value = take(args, &mut index, arg)?;
                options.forget.push(
                    value
                        .parse()
                        .map_err(|_| format!("{arg} needs a process id, not {value}"))?,
                );
            }
            "--confirm" => options.confirm = true,
            "--control" => options.control = Some(take(args, &mut index, arg)?),
            "--token-file" => {
                options.token_file = Some(PathBuf::from(take(args, &mut index, arg)?));
            }
            "--latency" => options.latencies.push(take(args, &mut index, arg)?),
            "--ca-file" => options.ca_file = Some(PathBuf::from(take(args, &mut index, arg)?)),
            "--regions" => options.regions = true,
            "--cidr" => options.cidrs.push(take(args, &mut index, arg)?),
            "--region" => options.region = Some(take(args, &mut index, arg)?),
            "--reason" => options.reason = Some(take(args, &mut index, arg)?),
            "--withdraw" => options.withdraw = true,
            "--" => {
                options.manual = Some(args[index..].to_vec());
                break;
            }
            other => return Err(format!("unknown option {other}")),
        }
    }
    Ok(options)
}

fn load_profile(host: &dyn Host, options: &Options) -> Result<Profile, ExitCode> {
    let Some(path) = &options.profile else {
        return Err(fail("usage", "--profile is required"));
    };
    let text = host
        .read_to_string(path)
        .map_err(|error| fail("profile", &format!("{}: {error}", path.display())))?;
    Profile::from_json(&text).map_err(|error| fail("profile", &error.to_string()))
}

fn emit(
    host: &dyn Host,
    report: &impl serde::Serialize,
    path: Option<&Path>,
) -> Result<(), ExitCode> {
    let text =
        serde_json::to_string_pretty(report).map_err(|error| fail("report", &error.to_string()))?;
    println!("{text}");
    if let Some(path) = path {
        host.write(path, text.as_bytes(), 0o600, None)
            .map_err(|error| fail("report", &format!("{}: {error}", path.display())))?;
    }
    Ok(())
}

/// Systems detection, takeover and rollback know: Linux, macOS, Windows.
fn platform_supported() -> bool {
    cfg!(any(target_os = "linux", target_os = "macos", windows))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn run_node(options: &Options) -> Result<ExitCode, ExitCode> {
    let Some(config) = &options.config else {
        return Err(fail("usage", "--config is required"));
    };
    match mesh_node::serve::run(config, options.interface.as_deref()) {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(failure) => {
            eprintln!("{}", failure.json());
            Err(ExitCode::from(failure.exit_code()))
        }
    }
}

/// One JSON line on standard error and the exit code of a failed device
/// command.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn report_exit(exit: mesh_node::device_run::Exit) -> ExitCode {
    eprintln!(
        "{}",
        serde_json::json!({ "error": exit.kind, "detail": exit.detail })
    );
    ExitCode::from(exit.code)
}

/// The device without the Agent: `enroll`, `device`, `device-status`,
/// `device-config`, `subnet-request`, `region-request`. Errors are one JSON
/// line on standard error with the exit code of `docs/deploy/mesh-device.md`.
///
/// On Linux the process first becomes the owner of the state directory when
/// root starts it on a directory of another user (`mesh_node::privdrop`).
/// What only root can read is read before that: the credential of `enroll`.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn run_device(command: &str, options: &Options) -> Result<ExitCode, ExitCode> {
    use mesh_node::device_run::{self, EnrollOptions, Exit};

    let state_dir = options
        .state_dir
        .clone()
        .unwrap_or_else(device_run::default_state_dir);
    #[cfg(windows)]
    if command == "device" {
        return device_service_windows(state_dir);
    }
    let credential = if command == "enroll" {
        let (Some(_), Some(token_file)) = (&options.control, &options.token_file) else {
            return Err(fail("usage", "--control and --token-file are required"));
        };
        let read = device_run::read_credential(token_file);
        Some(read.map_err(report_exit)?)
    } else {
        None
    };
    // `enter` must run before any thread or runtime is started: the
    // capability calls act on the calling thread only, and it refuses to
    // switch when another thread exists.
    #[cfg(target_os = "linux")]
    if let Some(device_command) = mesh_node::privdrop::Command::parse(command) {
        mesh_node::privdrop::enter(device_command, &state_dir).map_err(report_exit)?;
    }
    let result: Result<Option<serde_json::Value>, Exit> = match command {
        "enroll" => {
            let (Some(control), Some(credential)) = (&options.control, &credential) else {
                return Err(fail("usage", "--control and --token-file are required"));
            };
            device_run::enroll(&EnrollOptions {
                control,
                credential,
                state_dir: &state_dir,
                latencies: &options.latencies,
                ca_file: options.ca_file.as_deref(),
                regions: options.regions,
            })
            .map(Some)
        }
        "device" => device_run::device_service(&state_dir).map(|()| None),
        "device-status" => device_run::device_status(&state_dir).map(Some),
        "device-config" => device_run::device_config(&state_dir).map(Some),
        "region-request" => device_run::region_request(
            &state_dir,
            options.region.as_deref(),
            options.reason.as_deref(),
            options.withdraw,
        )
        .map(Some),
        _ => device_run::subnet_request(&state_dir, &options.cidrs).map(Some),
    };
    match result {
        Ok(Some(answer)) => {
            println!("{answer}");
            Ok(ExitCode::SUCCESS)
        }
        Ok(None) => Ok(ExitCode::SUCCESS),
        Err(exit) => Err(report_exit(exit)),
    }
}

/// Runs the node and returns its exit code, after writing why it stopped.
#[cfg(windows)]
fn node_exit_code(config: &Path, interface: Option<&str>) -> u8 {
    match mesh_node::serve::run(config, interface) {
        Ok(()) => 0,
        Err(failure) => {
            eprintln!("{}", failure.json());
            failure.exit_code()
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn run_device(_command: &str, _options: &Options) -> Result<ExitCode, ExitCode> {
    Err(fail(
        "platform",
        "the device without the Agent runs on Linux, macOS and Windows only",
    ))
}

/// `device` on Windows: runs as the service when the service manager
/// started it, in the console otherwise. Started as a service, what it
/// writes to standard error goes to `device.log` in the state directory
/// (see `mesh_node::device_log`), and a refused or missing token (exit
/// code 8) is reported to the service manager as a clean stop, so that the
/// recovery actions do not start it again until it is enrolled again.
#[cfg(windows)]
fn device_service_windows(state_dir: PathBuf) -> Result<ExitCode, ExitCode> {
    use mesh_node::device_run::{self, EXIT_TOKEN};

    fn body(state_dir: &Path) -> u8 {
        let code = match device_run::device_service(state_dir) {
            Ok(()) => 0,
            Err(exit) => {
                eprintln!(
                    "{}",
                    serde_json::json!({ "error": exit.kind, "detail": exit.detail })
                );
                exit.code
            }
        };
        // Firewall and translation removals of networks cut off at stop
        // run on threads of their own: let them finish before the process
        // ends, but not forever (the next start puts back what is left).
        if !mesh_node::forward_windows::finish_removals(std::time::Duration::from_secs(10)) {
            eprintln!("mesh: host changes still being removed at exit");
        }
        code
    }
    let service_dir = state_dir.clone();
    let code = mesh_node::service_windows::dispatch_with(
        move || {
            mesh_node::device_log::redirect_stderr(&service_dir);
            body(&service_dir)
        },
        &[EXIT_TOKEN],
    )
    .unwrap_or_else(|| body(&state_dir));
    if code == 0 {
        Ok(ExitCode::SUCCESS)
    } else {
        Err(ExitCode::from(code))
    }
}

/// On Windows the node runs as a service when the service manager started
/// it, and in the console otherwise.
#[cfg(windows)]
fn run_node(options: &Options) -> Result<ExitCode, ExitCode> {
    let Some(config) = options.config.clone() else {
        return Err(fail("usage", "--config is required"));
    };
    let interface = options.interface.clone();
    let service_config = config.clone();
    let service_interface = interface.clone();
    let code = mesh_node::service_windows::dispatch(move || {
        node_exit_code(&service_config, service_interface.as_deref())
    })
    .unwrap_or_else(|| node_exit_code(&config, interface.as_deref()));
    if code == 0 {
        Ok(ExitCode::SUCCESS)
    } else {
        Err(ExitCode::from(code))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn run_node(options: &Options) -> Result<ExitCode, ExitCode> {
    let _ = (&options.config, &options.interface);
    Err(fail(
        "platform",
        "the node runs on Linux, macOS and Windows only",
    ))
}

/// Puts back the forwarding, rules and translation a node that died left
/// on the host. The uninstallers run it after stopping the service.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn restore_host() -> Result<ExitCode, ExitCode> {
    let warnings =
        mesh_node::serve::restore_host().map_err(|error| fail("restore", &error.to_string()))?;
    println!(
        "{}",
        serde_json::json!({ "restored": true, "warnings": warnings })
    );
    Ok(ExitCode::SUCCESS)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn restore_host() -> Result<ExitCode, ExitCode> {
    Err(fail(
        "platform",
        "the node runs on Linux, macOS and Windows only",
    ))
}

/// Prints the host directory (the lock and the active mark live in it): the
/// same path the node program uses, `/run/anixops-mesh-host`, or
/// `/var/run/anixops-mesh-host` where there is no `/run` (OpenWrt). The init
/// script of such a host reads it to create the directory.
#[cfg(target_os = "linux")]
fn host_dir() -> Result<ExitCode, ExitCode> {
    println!("{}", mesh_bridge::hostdir::host_dir_path().display());
    Ok(ExitCode::SUCCESS)
}

#[cfg(not(target_os = "linux"))]
fn host_dir() -> Result<ExitCode, ExitCode> {
    Err(fail("platform", "the host directory exists on Linux only"))
}

/// `--region`, `--reason` and `--withdraw` belong to `region-request`
/// only; any other command refuses them rather than ignore them (a
/// mistyped `enroll --region eu` would otherwise enrol without measuring).
fn check_region_flags(command: &str, options: &Options) -> Result<(), String> {
    if command == "region-request" {
        return Ok(());
    }
    let given: Vec<&str> = [
        ("--region", options.region.is_some()),
        ("--reason", options.reason.is_some()),
        ("--withdraw", options.withdraw),
    ]
    .into_iter()
    .filter_map(|(name, set)| set.then_some(name))
    .collect();
    if given.is_empty() {
        return Ok(());
    }
    Err(format!(
        "{} only for region-request, not {command}",
        given.join(", ")
    ))
}

fn run(command: &str, options: &Options) -> Result<ExitCode, ExitCode> {
    check_region_flags(command, options).map_err(|detail| fail("usage", &detail))?;
    let host = RealHost::default();
    match command {
        "version" => {
            println!("{}", mesh_node::VERSION);
            Ok(ExitCode::SUCCESS)
        }
        "capabilities" => {
            println!(
                "{}",
                serde_json::json!({
                    "version": mesh_node::VERSION,
                    "commands": mesh_node::COMMANDS,
                    "detect_platforms": ["linux"],
                    "enroll_options": ["ca-file", "latency", "regions"],
                    "identity_switch": cfg!(target_os = "linux"),
                })
            );
            Ok(ExitCode::SUCCESS)
        }
        "run" => run_node(options),
        "restore-host" => restore_host(),
        "host-dir" => host_dir(),
        "enroll" | "device" | "device-status" | "device-config" | "subnet-request"
        | "region-request" => run_device(command, options),
        "detect" => {
            if !platform_supported() {
                return Err(fail(
                    "platform",
                    "detection is implemented for Linux, macOS and Windows only",
                ));
            }
            let profile = load_profile(&host, options)?;
            let found = detect(&host, &profile);
            let summary: Vec<_> = found.iter().map(Found::summary).collect();
            emit(&host, &summary, options.report.as_deref())?;
            Ok(ExitCode::SUCCESS)
        }
        "import" => {
            let profile = load_profile(&host, options)?;
            let found = match &options.manual {
                Some(args) => {
                    // A command line given by hand, with this process's own
                    // environment and working directory.
                    let env: BTreeMap<String, String> = std::env::vars()
                        .filter(|(name, _)| profile.wants_env(name))
                        .collect();
                    vec![Found {
                        origin: Origin::Process {
                            pid: std::process::id(),
                        },
                        program: None,
                        invocation: Some(Invocation {
                            args: args.clone(),
                            env,
                            cwd: std::env::current_dir()
                                .ok()
                                .map(|dir| dir.display().to_string()),
                        }),
                        processes: Vec::new(),
                        notes: Vec::new(),
                    }]
                }
                None => {
                    if !platform_supported() {
                        return Err(fail(
                            "platform",
                            "detection is implemented for Linux, macOS and Windows only; pass the command line after --",
                        ));
                    }
                    detect(&host, &profile)
                }
            };
            let import_options = ImportOptions {
                allow_unencrypted: options.allow_unencrypted,
                address: options.address.clone(),
            };
            let report = import(
                &host,
                &profile,
                &import_options,
                &found,
                options.out_dir.as_deref(),
            );
            emit(&host, &report, options.report.as_deref())?;
            Ok(ExitCode::from(
                u8::try_from(report.exit_code()).unwrap_or(1),
            ))
        }
        "takeover" => {
            if !platform_supported() {
                return Err(fail(
                    "platform",
                    "takeover is implemented for Linux, macOS and Windows only",
                ));
            }
            let profile = load_profile(&host, options)?;
            let Some(state) = &options.state_dir else {
                return Err(fail("usage", "--state-dir is required"));
            };
            let report = takeover(&host, &profile, state, options.dry_run)
                .map_err(|error| fail("takeover", &error.to_string()))?;
            emit(&host, &report, options.report.as_deref())?;
            Ok(ExitCode::from(
                u8::try_from(report.exit_code()).unwrap_or(1),
            ))
        }
        "rollback" => {
            if !platform_supported() {
                return Err(fail(
                    "platform",
                    "rollback is implemented for Linux, macOS and Windows only",
                ));
            }
            let Some(state) = &options.state_dir else {
                return Err(fail("usage", "--state-dir is required"));
            };
            if !options.forget.is_empty() && !options.confirm {
                return Err(fail(
                    "usage",
                    "--forget-process drops a recorded process without starting it; start it again by hand first, then add --confirm",
                ));
            }
            let report = rollback_forgetting(&host, state, &options.forget)
                .map_err(|error| fail("rollback", &error.to_string()))?;
            emit(&host, &report, options.report.as_deref())?;
            Ok(if report.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(7)
            })
        }
        other => Err(fail("usage", &format!("unknown command {other}\n{USAGE}"))),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((command, rest)) = args.split_first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(EXIT_USAGE);
    };
    if matches!(command.as_str(), "-h" | "--help" | "help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let options = match parse(rest) {
        Ok(options) => options,
        Err(error) => return fail("usage", &format!("{error}\n{USAGE}")),
    };
    match run(command, &options) {
        Ok(code) | Err(code) => code,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|a| (*a).to_owned()).collect()
    }

    #[test]
    fn region_flags_are_refused_outside_region_request() {
        for (command, flags) in [
            ("enroll", &["--region", "eu"][..]),
            ("enroll", &["--reason", "closer"]),
            ("device-status", &["--withdraw"]),
            (
                "subnet-request",
                &["--cidr", "10.0.0.0/24", "--region", "eu"],
            ),
            ("detect", &["--withdraw"]),
        ] {
            let options = parse(&args(flags)).unwrap();
            let error = check_region_flags(command, &options).unwrap_err();
            assert!(error.contains(command), "{error}");
        }
        let options = parse(&args(&["--region", "eu", "--withdraw"])).unwrap();
        let error = check_region_flags("enroll", &options).unwrap_err();
        assert!(error.starts_with("--region, --withdraw"), "{error}");
    }

    #[test]
    fn region_request_still_takes_its_flags() {
        for flags in [
            &["--region", "eu", "--reason", "closer"][..],
            &["--withdraw"],
            &["--region", "eu"],
        ] {
            let options = parse(&args(flags)).unwrap();
            assert!(check_region_flags("region-request", &options).is_ok());
        }
    }

    #[test]
    fn other_commands_without_region_flags_pass() {
        let options = parse(&args(&["--regions", "--control", "https://x"])).unwrap();
        assert!(check_region_flags("enroll", &options).is_ok());
    }
}
