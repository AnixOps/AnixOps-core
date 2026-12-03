//! The device without the Agent (requirements R31, R32, R35;
//! `docs/deploy/mesh-device.md`): `enroll`, the `device` service,
//! `subnet-request` and `device-status`. The checks and bodies are in
//! [`crate::device`]; this module does the I/O: the state directory, HTTPS
//! to Control ([`crate::https`]), the managed mesh of this process
//! ([`crate::managed`]) and the local status socket
//! ([`crate::local_status`]).
//!
//! The device reads its member configuration and reports. It can request a
//! replacement for its own conflicting access address. It takes no instructions
//! from Control (R31) and opens no listening port of its own
//! (R11). Tokens, credentials and network secrets never appear in logs,
//! errors or the status output.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use outbound_mesh::region::directory::{Directory, RegionSection};
use outbound_mesh::status::{
    valid_tag, AlertCode, ApplyError, ManagedNetwork, ManagedStatus, MeshControl,
};
use outbound_mesh::MeshConfig;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio::time::Instant;

use crate::device::{self, Backoff, Config, Rejection, Sections, INTERVAL, MAX_LATENCIES};
use crate::host::{Host, RealHost};
use crate::https::{Client, Response};
use crate::local_status;
use crate::managed::{ManagedMesh, FEATURES, REGION_PROBE_FEATURE, REGION_REQUEST_FEATURE};

/// The default state directory, apart from anixcore's so the two never
/// share an instance ID: `/var/lib/anixops-mesh/device` on Linux,
/// `/Library/Application Support/AnixOps/mesh/device` on macOS and
/// `%ProgramData%\AnixOps\Mesh\device` on Windows.
pub fn default_state_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/Library/Application Support/AnixOps/mesh/device")
    }
    #[cfg(windows)]
    {
        let program_data =
            std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
        PathBuf::from(program_data)
            .join("AnixOps")
            .join("Mesh")
            .join("device")
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        PathBuf::from("/var/lib/anixops-mesh/device")
    }
}

/// Exit codes (`docs/deploy/mesh-device.md`, "子命令").
pub const EXIT_OTHER: u8 = 1;
pub const EXIT_USAGE: u8 = 2;
pub const EXIT_TOKEN: u8 = 8;
pub const EXIT_UNREACHABLE: u8 = 9;
pub const EXIT_REFUSED: u8 = 10;

const ENROLL: &str = "/api/v5/mesh/device/enroll";
const CONFIG: &str = "/api/v5/mesh/device/config";
const REPORT: &str = "/api/v5/mesh/device/report";
const ADDRESS_REASSIGNMENT: &str = "/api/v5/mesh/device/address-reassignment";
const SUBNET_REQUEST: &str = "/api/v5/mesh/device/subnet-request";
const REGION_CHANGE: &str = "/api/v5/mesh/device/region-change";
const DIRECTORY: &str = "/api/v5/mesh/device/directory";
/// The takeover record's directory under the state directory.
const TAKEOVER_DIR: &str = "takeover";

/// Reports on a change come at most this often.
const CHANGE_INTERVAL: Duration = Duration::from_secs(10);
/// Wait before binding the status endpoint again.
const STATUS_RETRY: Duration = Duration::from_secs(10);
/// Longest credential file read.
const MAX_CREDENTIAL_FILE: u64 = 4096;

/// Why a command ends: its exit code, a kind and a detail without secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exit {
    pub code: u8,
    pub kind: &'static str,
    pub detail: String,
}

impl Exit {
    fn new(code: u8, kind: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            kind,
            detail: detail.into(),
        }
    }

    fn rejected(code: u8, kind: &'static str, rejection: &Rejection) -> Self {
        Self::new(code, kind, rejection.to_string())
    }
}

/// `device.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceFile {
    pub schema_version: u32,
    pub control: String,
    /// Missing until the first enrolment succeeds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<u64>,
    /// 32 random bytes, standard base64; kept for every later enrolment.
    pub device_key: String,
    /// Trust only this CA file instead of the built-in public roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    /// Regions on: the measurement and the `region` section (set by
    /// `enroll --regions`; off when missing).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub regions: bool,
}

/// The features this device lists: the kernel's, plus
/// `mesh_region_probe` and `mesh_region_request_state` when regions are on.
pub fn device_features(regions: bool) -> Vec<&'static str> {
    let mut features = FEATURES.to_vec();
    if regions {
        features.push(REGION_PROBE_FEATURE);
        features.push(REGION_REQUEST_FEATURE);
    }
    features
}

/// The files of a state directory.
struct State {
    dir: PathBuf,
}

impl State {
    fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
        }
    }

    fn device(&self) -> PathBuf {
        self.dir.join("device.json")
    }
    fn token(&self) -> PathBuf {
        self.dir.join("token")
    }
    fn config(&self) -> PathBuf {
        self.dir.join("config.json")
    }
    fn socket(&self) -> PathBuf {
        self.dir.join("status.sock")
    }
    fn lock(&self) -> PathBuf {
        self.dir.join("device.lock")
    }
    fn takeover_dir(&self) -> PathBuf {
        self.dir.join(TAKEOVER_DIR)
    }

    /// Creates the directory when it is missing: mode 0700, or on Windows
    /// open to SYSTEM and the administrators only. On Linux a directory
    /// made here is then opened to the socket's group for passing only
    /// (0710, [`local_status::share_new_dir`]); one that exists is left as
    /// it is.
    fn prepare(&self, host: &dyn Host) -> Result<(), Exit> {
        #[cfg(target_os = "linux")]
        let missing = matches!(
            std::fs::symlink_metadata(&self.dir),
            Err(error) if error.kind() == io::ErrorKind::NotFound
        );
        #[cfg(windows)]
        let created = {
            let _ = host;
            crate::win_security::create_state_dir(&self.dir)
        };
        #[cfg(not(windows))]
        let created = host.create_dir_all(&self.dir, 0o700);
        #[cfg(target_os = "linux")]
        let created = created.and_then(|()| {
            if missing {
                local_status::share_new_dir(&self.dir)
            } else {
                Ok(())
            }
        });
        created.map_err(|error| {
            Exit::new(
                EXIT_USAGE,
                "state",
                format!("{}: {error}", self.dir.display()),
            )
        })
    }

    /// A state file, `None` when it does not exist.
    fn read(&self, host: &dyn Host, path: &Path) -> Result<Option<Vec<u8>>, Exit> {
        match host.read_state(path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(Exit::new(
                EXIT_USAGE,
                "state",
                format!("{}: {error}", path.display()),
            )),
        }
    }

    fn write(&self, host: &dyn Host, path: &Path, contents: &[u8]) -> Result<(), Exit> {
        host.write_state(path, contents)
            .map_err(|error| Exit::new(EXIT_USAGE, "state", format!("{}: {error}", path.display())))
    }

    fn device_file(&self, host: &dyn Host) -> Result<Option<DeviceFile>, Exit> {
        let Some(bytes) = self.read(host, &self.device())? else {
            return Ok(None);
        };
        let file: DeviceFile = serde_json::from_slice(&bytes)
            .map_err(|_| Exit::new(EXIT_USAGE, "state", "device.json is not valid"))?;
        if file.schema_version != 1 || device::control_url(&file.control).is_err() {
            return Err(Exit::new(EXIT_USAGE, "state", "device.json is not valid"));
        }
        Ok(Some(file))
    }

    fn write_device_file(&self, host: &dyn Host, file: &DeviceFile) -> Result<(), Exit> {
        let text = serde_json::to_vec_pretty(file).unwrap_or_default();
        self.write(host, &self.device(), &text)
    }

    /// The device token; `None` when there is none or it is not valid.
    fn device_token(&self, host: &dyn Host) -> Result<Option<String>, Exit> {
        let Some(bytes) = self.read(host, &self.token())? else {
            return Ok(None);
        };
        Ok(std::str::from_utf8(&bytes)
            .ok()
            .and_then(|text| device::device_token(text).ok()))
    }

    /// The accepted configuration of `config.json`; empty when it is
    /// missing.
    fn config_kept(&self, host: &dyn Host, accept_region: bool) -> Result<Config, Exit> {
        match self.read(host, &self.config())? {
            Some(bytes) => {
                let bytes = if accept_region {
                    bytes
                } else {
                    strip_regions(bytes)
                };
                device::parse_config(&bytes, accept_region)
                    .map_err(|rejection| Exit::rejected(EXIT_USAGE, "state", &rejection))
            }
            None => Ok(Config {
                networks: Vec::new(),
                region: None,
            }),
        }
    }
}

/// With regions off, a stored `region` and the networks' `region_request`
/// are ignored (logged once as `region_ignored`), not a failure.
fn strip_regions(bytes: Vec<u8>) -> Vec<u8> {
    let Ok(mut value) = serde_json::from_slice::<Value>(&bytes) else {
        return bytes;
    };
    let mut stripped = false;
    if let Some(data) = value.get_mut("data").and_then(Value::as_object_mut) {
        stripped |= data.remove("region").is_some();
        if let Some(networks) = data.get_mut("networks").and_then(Value::as_array_mut) {
            for network in networks.iter_mut().filter_map(Value::as_object_mut) {
                stripped |= network.remove("region_request").is_some();
            }
        }
    }
    if !stripped {
        return bytes;
    }
    log("region_ignored", json!({}));
    serde_json::to_vec(&value).unwrap_or(bytes)
}

/// How long the process waits for blocking tasks once the service has stopped.
const RUNTIME_SHUTDOWN: Duration = Duration::from_secs(5);

fn runtime() -> Result<tokio::runtime::Runtime, Exit> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|error| Exit::new(EXIT_OTHER, "runtime", error.to_string()))
}

fn client(file: &DeviceFile) -> Result<Client, Exit> {
    Client::new(&file.control, file.ca_file.as_deref())
        .map_err(|error| Exit::new(EXIT_USAGE, "control", error.to_string()))
}

/// A credential from a file: at most 4 KiB. `enroll` reads it before the
/// process changes identity (a file only root can read, written by the
/// installer or the web interface), then hands the text over.
pub fn read_credential(path: &Path) -> Result<String, Exit> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(MAX_CREDENTIAL_FILE).read_to_string(&mut text))
        .map_err(|error| {
            Exit::new(
                EXIT_USAGE,
                "token_file",
                format!("{}: {error}", path.display()),
            )
        })?;
    Ok(text)
}

/// A new device key: 32 bytes from the system's randomness.
fn new_device_key() -> Result<String, Exit> {
    let mut key = [0u8; 32];
    SystemRandom::new()
        .fill(&mut key)
        .map_err(|_| Exit::new(EXIT_OTHER, "random", "system randomness is unavailable"))?;
    Ok(outbound_mesh::config::encode_key(&key))
}

/// The error code in a refusal body (`{"error":{"code"}}` or `{"code"}`),
/// only when it is a plain code.
pub fn refusal_code(body: &[u8]) -> Option<String> {
    let value: Value = serde_json::from_slice(body).ok()?;
    let code = value
        .get("error")
        .and_then(|error| error.get("code"))
        .or_else(|| value.get("code"))?
        .as_str()?;
    let plain = !code.is_empty()
        && code.len() <= 64
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    plain.then(|| code.to_owned())
}

fn log(event: &str, fields: Value) {
    let mut line = Map::new();
    line.insert("event".to_owned(), json!(event));
    if let Value::Object(fields) = fields {
        line.extend(fields);
    }
    eprintln!("{}", Value::Object(line));
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// `seconds` since the Unix epoch as RFC 3339 in UTC.
pub fn rfc3339(seconds: u64) -> String {
    let days = seconds / 86_400;
    let rest = seconds % 86_400;
    // Days to a civil date (proleptic Gregorian), after H. Hinnant.
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// The managed networks of a `PUT /v1/mesh` body, checked as the kernel
/// checks them (`node-runtime` `mesh::parse`). Errors name the item and
/// the rule, never a value.
pub fn managed_networks(body: &Value) -> Result<Vec<ManagedNetwork>, String> {
    let items = body
        .get("networks")
        .and_then(Value::as_array)
        .ok_or("networks must be a list")?;
    let mut out = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let Value::Object(item) = item else {
            return Err(format!("networks[{index}] must be an object"));
        };
        let mut item = item.clone();
        item.remove("type");
        let tag = match item.remove("tag") {
            Some(Value::String(tag)) if valid_tag(&tag) => tag,
            _ => return Err(format!("networks[{index}]: tag is not valid")),
        };
        let config: MeshConfig = serde_json::from_value(Value::Object(item)).map_err(|error| {
            let text = error.to_string();
            let names_only = ["unknown field", "missing field", "duplicate field"]
                .iter()
                .any(|prefix| text.starts_with(prefix));
            if names_only {
                format!("networks[{index}] ({tag}): {text}")
            } else {
                format!("networks[{index}] ({tag}): a value has the wrong type or is out of range")
            }
        })?;
        let settings = config
            .validate()
            .map_err(|reason| format!("networks[{index}] ({tag}): {reason}"))?;
        out.push(ManagedNetwork { tag, settings });
    }
    Ok(out)
}

/// The kernel's check of a `region` object, plus the device's own rule: a
/// device never runs a probe responder (D.9.3 gives it to border nodes
/// only), so a `responder` refuses the whole object.
pub fn device_region_section(
    value: &Value,
    tags: &[&str],
) -> Result<Option<RegionSection>, Rejection> {
    let section = RegionSection::from_value(value, tags)
        .map_err(|invalid| Rejection::new(invalid.field, invalid.rule))?;
    if section.as_ref().is_some_and(|s| s.responder.is_some()) {
        return Err(Rejection::new(
            "region.responder",
            "not accepted on a device",
        ));
    }
    Ok(section)
}

/// The `region` of `config` after the kernel's and the device's checks, or
/// why it is refused. Pure: nothing is applied or touched, and [`apply`]
/// calls it before it hands any network to the mesh.
fn checked_region(config: &Config) -> Result<Option<RegionSection>, String> {
    let Some(region) = &config.region else {
        return Ok(None);
    };
    let tags: Vec<String> = config
        .networks
        .iter()
        .map(|network| format!("{}{}", device::TAG_PREFIX, network.id))
        .collect();
    let tags: Vec<&str> = tags.iter().map(String::as_str).collect();
    let mut section =
        device_region_section(region, &tags).map_err(|rejection| format!("region: {rejection}"))?;
    if let Some(section) = &mut section {
        // A pending request on the current region holds back the
        // suggestion, as `PUT /v1/mesh` does.
        section.request_pending = section
            .current
            .as_deref()
            .is_some_and(|current| device::request_pending(config, current));
    }
    Ok(section)
}

/// Runs `config` on `mesh`: a `region` the kernel refuses stops everything
/// before any network is applied; the region is handed over after the
/// networks, as the management API does.
async fn apply(mesh: &ManagedMesh, config: &Config) -> Result<(), String> {
    let body = device::kernel_body(&config.networks, Sections::default());
    let section = checked_region(config)?;
    let managed = managed_networks(&body)?;
    mesh.apply(managed, None)
        .await
        .map(|_| ())
        .map_err(|error| match error {
            ApplyError::Invalid(message) | ApplyError::Failed(message) => message,
        })?;
    MeshControl::set_region(mesh, section).await;
    Ok(())
}

/// The latencies Control takes from a measurement: valid region codes and
/// finite values from 0 to 600000 ms, at most 64 (the lowest when there
/// are more).
fn measured_latencies(measured: BTreeMap<String, f64>) -> BTreeMap<String, f64> {
    let mut kept: Vec<(String, f64)> = measured
        .into_iter()
        .filter(|(code, ms)| {
            device::valid_region_code(code)
                && ms.is_finite()
                && (0.0..=device::MAX_LATENCY_MS).contains(ms)
        })
        .collect();
    if kept.len() > MAX_LATENCIES {
        kept.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        kept.truncate(MAX_LATENCIES);
    }
    kept.into_iter().collect()
}

/// Longest time the measurement of an enrolment may take; at its end the
/// regions measured so far are kept (`round::MAX_PROBE_TARGETS` is sized
/// to fit it).
const MEASURE_LIMIT: Duration = Duration::from_secs(60);

/// Why a directory answer gives no directory.
#[derive(Debug, PartialEq, Eq)]
enum DirectoryFailure {
    /// 401 or 409: the credential is refused.
    Credential(u16),
    /// Anything else: enrolment goes on without latencies; the `kind` is
    /// logged.
    Unavailable(String),
}

/// The directory in an answer, or why there is none.
fn directory_outcome(status: u16, body: &[u8]) -> Result<Directory, DirectoryFailure> {
    let unavailable = |kind: &str| DirectoryFailure::Unavailable(kind.to_owned());
    match status {
        200 => {}
        401 | 409 => return Err(DirectoryFailure::Credential(status)),
        status => return Err(DirectoryFailure::Unavailable(status.to_string())),
    }
    if body.len() > device::MAX_ANSWER {
        return Err(unavailable("invalid_directory"));
    }
    let answer: Value =
        serde_json::from_slice(body).map_err(|_| unavailable("invalid_directory"))?;
    let data = match &answer {
        Value::Object(top) if top.len() == 1 => top.get("data"),
        _ => None,
    }
    .ok_or_else(|| unavailable("invalid_directory"))?;
    Directory::from_value(data).map_err(|_| unavailable("invalid_directory"))
}

/// The directory in an answer to the directory request, or why there is
/// none; a failed request is `transport`, or `timeout` when it ran out of
/// time.
fn directory_result(answer: io::Result<Response>) -> Result<Directory, DirectoryFailure> {
    match answer {
        Ok(response) => directory_outcome(response.status, &response.body),
        Err(error) if error.kind() == io::ErrorKind::TimedOut => {
            Err(DirectoryFailure::Unavailable("timeout".to_owned()))
        }
        Err(_) => Err(DirectoryFailure::Unavailable("transport".to_owned())),
    }
}

/// Whether `enroll` asks for the directory and measures: only with regions
/// on and no `--latency` given. Otherwise no directory request is made.
fn wants_measurement(regions: bool, latencies_given: bool) -> bool {
    regions && !latencies_given
}

/// Measures the regions of the panel's directory once (`enroll --regions`
/// without `--latency`). The one-time credential only reads here; it is
/// not consumed. Only a refused credential fails: any other problem
/// (status, transport, time-out, directory) is logged as
/// `directory_unavailable` and enrolment goes on without latencies.
fn measure_regions(client: &Client, credential: &str) -> Result<BTreeMap<String, f64>, Exit> {
    let runtime = runtime()?;
    let unavailable = |kind: &str| {
        log("directory_unavailable", json!({ "kind": kind }));
        Ok(BTreeMap::new())
    };
    let answer = runtime.block_on(client.request("GET", DIRECTORY, Some(credential), None));
    let directory = match directory_result(answer) {
        Ok(directory) => directory,
        Err(DirectoryFailure::Credential(status)) => {
            return Err(Exit::new(
                EXIT_TOKEN,
                "credential_refused",
                format!("Control answered {status}"),
            ))
        }
        Err(DirectoryFailure::Unavailable(kind)) => return unavailable(&kind),
    };
    log(
        "measuring_regions",
        json!({ "regions": directory.regions.len() }),
    );
    // On the time limit the border nodes finished by then still count.
    let result = runtime.block_on(outbound_mesh::region::round::measure_within(
        &directory,
        MEASURE_LIMIT,
    ));
    if result.skipped > 0 || result.timed_out {
        log(
            "measure_partial",
            json!({
                "skipped": result.skipped,
                "timed_out": result.timed_out,
                "measured": result.regions.len(),
            }),
        );
    }
    Ok(measured_latencies(result.latencies()))
}

/// Options of `enroll`.
pub struct EnrollOptions<'a> {
    pub control: &'a str,
    /// The credential's text, as [`read_credential`] returns it.
    pub credential: &'a str,
    pub state_dir: &'a Path,
    pub latencies: &'a [String],
    pub ca_file: Option<&'a Path>,
    /// Regions on (`--regions`): stored in `device.json`.
    pub regions: bool,
}

/// `enroll`: joins with a one-time credential and keeps the device token
/// and the first configuration. Returns the device id.
pub fn enroll(options: &EnrollOptions<'_>) -> Result<Value, Exit> {
    let host = RealHost::default();
    let credential = device::enroll_token(options.credential)
        .map_err(|rejection| Exit::rejected(EXIT_USAGE, "usage", &rejection))?;
    let control = device::control_url(options.control)
        .map_err(|rejection| Exit::rejected(EXIT_USAGE, "usage", &rejection))?;
    let mut latencies = BTreeMap::new();
    for text in options.latencies {
        let (region, ms) = device::latency(text)
            .map_err(|rejection| Exit::rejected(EXIT_USAGE, "usage", &rejection))?;
        latencies.insert(region, ms);
    }
    let ca_file = match options.ca_file {
        Some(path) => Some(std::fs::canonicalize(path).map_err(|error| {
            Exit::new(
                EXIT_USAGE,
                "ca_file",
                format!("{}: {error}", path.display()),
            )
        })?),
        None => None,
    };
    let state = State::new(options.state_dir);
    state.prepare(&host)?;
    // The device key is made once and kept, also when an enrolment fails,
    // so that a retry after a lost answer uses the same key.
    let device_key = match state.device_file(&host)? {
        Some(file) => file.device_key,
        None => new_device_key()?,
    };
    let mut file = DeviceFile {
        schema_version: 1,
        control,
        device_id: None,
        device_key,
        ca_file,
        regions: options.regions,
    };
    state.write_device_file(&host, &file)?;
    let client = client(&file)?;
    if wants_measurement(file.regions, !latencies.is_empty()) {
        latencies = measure_regions(&client, &credential)?;
    }
    let features = device_features(file.regions);
    let body = device::enroll_request(&credential, &file.device_key, &latencies, &features)
        .map_err(|rejection| Exit::rejected(EXIT_USAGE, "usage", &rejection))?;
    let body = serde_json::to_vec(&body).unwrap_or_default();
    let response = runtime()?
        .block_on(client.request("POST", ENROLL, None, Some(&body)))
        .map_err(|error| Exit::new(EXIT_UNREACHABLE, "unreachable", error.to_string()))?;
    match response.status {
        201 => {}
        401 | 409 => {
            return Err(Exit::new(
                EXIT_TOKEN,
                "credential_refused",
                format!("Control answered {}", response.status),
            ))
        }
        status => {
            return Err(Exit::new(
                EXIT_UNREACHABLE,
                "unexpected_answer",
                format!("Control answered {status}"),
            ))
        }
    }
    let enrolled = device::parse_enrolled(&response.body, file.regions)
        .map_err(|rejection| Exit::rejected(EXIT_UNREACHABLE, "invalid_answer", &rejection))?;
    let mut enrolled = enrolled;
    // The credential is consumed now: a region the kernel would refuse is
    // dropped (the device then runs without it) rather than failing.
    if let Some(region) = &enrolled.config.region {
        let tags: Vec<String> = enrolled
            .config
            .networks
            .iter()
            .map(|network| format!("{}{}", device::TAG_PREFIX, network.id))
            .collect();
        let tags: Vec<&str> = tags.iter().map(String::as_str).collect();
        if let Err(rejection) = device_region_section(region, &tags) {
            log(
                "region_rejected",
                json!({ "field": rejection.field, "rule": rejection.rule }),
            );
            enrolled.config.region = None;
        }
    }
    file.device_id = Some(enrolled.device_id);
    state.write_device_file(&host, &file)?;
    state.write(&host, &state.token(), enrolled.device_token.as_bytes())?;
    state.write(
        &host,
        &state.config(),
        &device::config_file(&enrolled.config),
    )?;
    Ok(json!({
        "ok": true,
        "device_id": enrolled.device_id,
        "networks": enrolled.config.networks.len(),
    }))
}

/// `subnet-request`: asks Control to let this full node advertise
/// `cidrs` (none withdraws the request).
pub fn subnet_request(state_dir: &Path, cidrs: &[String]) -> Result<Value, Exit> {
    let host = RealHost::default();
    let body = device::subnet_request(cidrs)
        .map_err(|rejection| Exit::rejected(EXIT_USAGE, "usage", &rejection))?;
    let state = State::new(state_dir);
    let file = state
        .device_file(&host)?
        .ok_or_else(|| Exit::new(EXIT_TOKEN, "not_enrolled", "the device is not enrolled"))?;
    let token = state
        .device_token(&host)?
        .ok_or_else(|| Exit::new(EXIT_TOKEN, "token_missing", "the device has no valid token"))?;
    let client = client(&file)?;
    let body = serde_json::to_vec(&body).unwrap_or_default();
    let response = runtime()?
        .block_on(client.request("POST", SUBNET_REQUEST, Some(&token), Some(&body)))
        .map_err(|error| Exit::new(EXIT_UNREACHABLE, "unreachable", error.to_string()))?;
    match response.status {
        202 => Ok(json!({ "ok": true })),
        401 => Err(Exit::new(
            EXIT_TOKEN,
            "token_refused",
            "Control answered 401",
        )),
        400 | 409 => Err(Exit::new(
            EXIT_REFUSED,
            "refused",
            refusal_code(&response.body).unwrap_or_else(|| format!("http_{}", response.status)),
        )),
        status => Err(Exit::new(
            EXIT_UNREACHABLE,
            "unexpected_answer",
            format!("Control answered {status}"),
        )),
    }
}

/// `region-request`: asks Control to move this device to `region`, or
/// withdraws its request (`withdraw`). Needs regions on.
pub fn region_request(
    state_dir: &Path,
    region: Option<&str>,
    reason: Option<&str>,
    withdraw: bool,
) -> Result<Value, Exit> {
    let host = RealHost::default();
    let body = device::region_request(region, reason, withdraw)
        .map_err(|rejection| Exit::rejected(EXIT_USAGE, "usage", &rejection))?;
    let state = State::new(state_dir);
    let file = state
        .device_file(&host)?
        .ok_or_else(|| Exit::new(EXIT_TOKEN, "not_enrolled", "the device is not enrolled"))?;
    let token = state
        .device_token(&host)?
        .ok_or_else(|| Exit::new(EXIT_TOKEN, "token_missing", "the device has no valid token"))?;
    if !file.regions {
        return Err(Exit::new(
            EXIT_USAGE,
            "regions_off",
            "enroll with --regions first",
        ));
    }
    let client = client(&file)?;
    let (method, payload, expected) = match &body {
        Some(body) => (
            "POST",
            Some(serde_json::to_vec(body).unwrap_or_default()),
            201,
        ),
        None => ("DELETE", None, 204),
    };
    let response = runtime()?
        .block_on(client.request(method, REGION_CHANGE, Some(&token), payload.as_deref()))
        .map_err(|error| Exit::new(EXIT_UNREACHABLE, "unreachable", error.to_string()))?;
    if response.status == expected {
        let mut answer = json!({ "ok": true });
        if body.is_some() {
            if let Some(id) = request_id(&response.body) {
                answer["id"] = id;
            }
        }
        return Ok(answer);
    }
    match response.status {
        401 => Err(Exit::new(
            EXIT_TOKEN,
            "token_refused",
            "Control answered 401",
        )),
        400 | 404 | 409 | 413 if body.is_some() => Err(refused(&response)),
        404 | 409 if body.is_none() => Err(refused(&response)),
        status => Err(Exit::new(
            EXIT_UNREACHABLE,
            "unexpected_answer",
            format!("Control answered {status}"),
        )),
    }
}

fn refused(response: &Response) -> Exit {
    Exit::new(
        EXIT_REFUSED,
        "refused",
        refusal_code(&response.body).unwrap_or_else(|| format!("http_{}", response.status)),
    )
}

/// The request id of a created region change: a string or a number at `id`
/// or `data.id`; anything else gives none.
fn request_id(body: &[u8]) -> Option<Value> {
    if body.len() > device::MAX_ANSWER {
        return None;
    }
    let value: Value = serde_json::from_slice(body).ok()?;
    let id = value
        .get("id")
        .or_else(|| value.get("data").and_then(|data| data.get("id")))?;
    (id.is_string() || id.is_number()).then(|| id.clone())
}

/// `device-status`: the service's snapshot through the local socket.
pub fn device_status(state_dir: &Path) -> Result<Value, Exit> {
    local_status::query(&State::new(state_dir).socket())
        .map_err(|error| Exit::new(EXIT_OTHER, "not_running", error.to_string()))
}

/// `device-config`: what the OpenWrt firewall needs of `config.json` (see
/// [`device::firewall_view`]); a device that has no configuration yet gets
/// an empty network list. The file is read through the checked state
/// directory, without following a link, only as a regular file and at most
/// 1 MiB, and checked again as the service checks it. The top-level
/// `regions` says whether region measurement is on: the one value taken
/// from `device.json`, read the same way (false when the file is missing or not valid);
/// the rest of that file, the device key above all, is never printed.
pub fn device_config(state_dir: &Path) -> Result<Value, Exit> {
    let host = RealHost::default();
    let state = State::new(state_dir);
    // A device.json that is missing, unreadable or not valid counts as
    // regions off: the firewall's rules do not depend on it, and a broken
    // file is the service's own problem (it refuses to start on it).
    let regions = state
        .device_file(&host)
        .ok()
        .flatten()
        .is_some_and(|file| file.regions);
    let config = state.config_kept(&host, true)?;
    Ok(device::device_config_output(&config, regions))
}

/// What the service shares with the status socket.
#[derive(Debug, Default)]
struct Shared {
    last_config: Option<u64>,
    last_report: Option<u64>,
    /// `ok`, `unreachable` or `rejected`.
    control_state: &'static str,
    advertise: Vec<String>,
}

/// How a request to Control went.
enum Outcome {
    /// The expected answer.
    Done(Response),
    /// 401: the token is no longer valid.
    TokenRefused,
    /// Try again after this wait.
    Later(Duration),
}

fn classify(answer: io::Result<Response>, expected: u16, backoff: &mut Backoff) -> Outcome {
    match answer {
        Ok(response) if response.status == expected => {
            backoff.succeeded();
            Outcome::Done(response)
        }
        Ok(response) if response.status == 401 => Outcome::TokenRefused,
        Ok(response) if response.status == 429 => {
            let wait = backoff.failed();
            Outcome::Later(device::retry_after(response.retry_after.as_deref()).unwrap_or(wait))
        }
        Ok(response) => {
            log("control_error", json!({ "status": response.status }));
            Outcome::Later(backoff.failed())
        }
        Err(error) => {
            log(
                "control_unreachable",
                json!({ "detail": error.to_string() }),
            );
            Outcome::Later(backoff.failed())
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct AddressClaim {
    region: String,
    address: Ipv4Addr,
}

#[derive(Default)]
struct AddressReassignment {
    /// A current grant comes only from an authenticated GET accepted by the device.
    supported_until: Option<Instant>,
    next_attempt: Option<Instant>,
    /// History only for currently assigned access addresses, at most MAX_NETWORKS.
    attempts: BTreeMap<AddressClaim, AddressAttempt>,
}

enum AddressAttempt {
    Retry {
        backoff: Backoff,
        not_before: Instant,
    },
    /// Control accepted the request. An unchanged configuration cannot reopen it.
    Accepted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AddressReply {
    RefreshConfig,
    TokenRefused,
    Deferred,
}

impl AddressReassignment {
    fn configure(&mut self, supported: bool, config: &Config, now: Instant) {
        self.supported_until = supported.then_some(now + INTERVAL);
        self.attempts.retain(|claim, _| {
            config.networks.iter().any(|network| {
                network.id == claim.region
                    && network
                        .access_address()
                        .is_some_and(|(address, _)| address == claim.address)
            })
        });
    }

    fn begin(
        &mut self,
        config: &Config,
        status: &ManagedStatus,
        now: Instant,
    ) -> Option<AddressClaim> {
        if self.supported_until.is_none_or(|until| now >= until)
            || self.next_attempt.is_some_and(|next| now < next)
        {
            return None;
        }
        for network in &config.networks {
            let Some((address, prefix)) = network.access_address() else {
                continue;
            };
            let conflict = status.networks.iter().any(|live| {
                live.tag.strip_prefix(device::TAG_PREFIX) == Some(network.id.as_str())
                    && live.running
                    && live.address.is_some_and(|configured| {
                        configured.address() == IpAddr::V4(address) && configured.prefix() == prefix
                    })
                    && live.alerts.iter().any(|alert| {
                        alert.code == AlertCode::AddressConflict
                            && alert.address == Some(IpAddr::V4(address))
                    })
            });
            if !conflict {
                continue;
            }

            let claim = AddressClaim {
                region: network.id.clone(),
                address,
            };
            if self.attempts.get(&claim).is_none_or(|attempt| {
                matches!(attempt, AddressAttempt::Retry { not_before, .. } if now >= *not_before)
            }) {
                self.next_attempt = Some(now + INTERVAL);
                return Some(claim);
            }
        }
        None
    }

    fn finish(
        &mut self,
        claim: AddressClaim,
        answer: io::Result<Response>,
        now: Instant,
    ) -> AddressReply {
        let retry_after = match answer {
            Ok(response) if response.status == 204 => {
                self.attempts.insert(claim, AddressAttempt::Accepted);
                self.supported_until = None;
                return AddressReply::RefreshConfig;
            }
            Ok(response) if response.status == 401 => return AddressReply::TokenRefused,
            Ok(response) => {
                log(
                    "address_reassignment_deferred",
                    json!({ "status": response.status }),
                );
                if response.status == 429 {
                    device::retry_after(response.retry_after.as_deref())
                } else {
                    None
                }
            }
            Err(_) => {
                log("address_reassignment_unreachable", json!({}));
                None
            }
        };
        let mut backoff = match self.attempts.remove(&claim) {
            Some(AddressAttempt::Retry { backoff, .. }) => backoff,
            _ => Backoff::default(),
        };
        let wait = backoff.failed().max(retry_after.unwrap_or_default());
        if let Some(retry_after) = retry_after {
            self.next_attempt = Some(now + retry_after.max(INTERVAL));
        }
        self.attempts.insert(
            claim,
            AddressAttempt::Retry {
                backoff,
                not_before: now + wait,
            },
        );
        AddressReply::Deferred
    }
}

/// What a report says, without the figures that change all the time
/// (peer latencies): a change of it is reported early.
pub fn report_shape(report: &Value) -> Value {
    let mut shape = report.clone();
    if let Some(networks) = shape.get_mut("networks").and_then(Value::as_array_mut) {
        for network in networks {
            if let Some(peers) = network.get_mut("peers").and_then(Value::as_array_mut) {
                for peer in peers {
                    if let Value::Object(fields) = peer {
                        fields.remove("latency_ms");
                    }
                }
            }
        }
    }
    shape
}

/// The `takeover` part of a report from the record under the state
/// directory (a missing directory or file gives `None`). An unreadable
/// record is logged once per process.
fn takeover_report(host: &dyn Host, state: &State, logged: &mut bool) -> Option<Value> {
    let manifest = crate::takeover::load_manifest(host, &state.takeover_dir());
    if manifest.is_err() && !*logged {
        *logged = true;
        log("takeover_unreadable", json!({}));
    }
    device::takeover_summary(&manifest)
}

/// 0-5 seconds, so that devices do not ask at the same moment.
fn jitter() -> Duration {
    let mut bytes = [0u8; 2];
    let _ = SystemRandom::new().fill(&mut bytes);
    Duration::from_millis(u64::from(u16::from_le_bytes(bytes)) % 5001)
}

/// `device`: the service. Returns when a stop signal comes; ends with
/// [`EXIT_TOKEN`] when the device has no valid token or Control refuses it.
pub fn device_service(state_dir: &Path) -> Result<(), Exit> {
    let host = RealHost::default();
    let state = State::new(state_dir);
    let file = state
        .device_file(&host)?
        .ok_or_else(|| Exit::new(EXIT_TOKEN, "not_enrolled", "the device is not enrolled"))?;
    let token = state
        .device_token(&host)?
        .ok_or_else(|| Exit::new(EXIT_TOKEN, "token_missing", "the device has no valid token"))?;
    let config = state.config_kept(&host, file.regions)?;
    let client = client(&file)?;
    match host.try_lock(
        &state.lock(),
        &format!("anixops-mesh device {}", std::process::id()),
    ) {
        Ok(true) => {}
        Ok(false) => {
            return Err(Exit::new(
                EXIT_OTHER,
                "busy",
                "another device service runs on this state directory",
            ))
        }
        Err(error) => return Err(Exit::new(EXIT_USAGE, "state", error.to_string())),
    }
    let runtime = runtime()?;
    let result = runtime.block_on(serve(&host, &state, file, token, config, client));
    // Dropping a runtime waits for every `spawn_blocking` task, so a host
    // undo that hangs would block the exit; give up on it after a while.
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN);
    host.unlock(&state.lock());
    result
}

async fn serve(
    host: &dyn Host,
    state: &State,
    file: DeviceFile,
    token: String,
    mut config: Config,
    client: Client,
) -> Result<(), Exit> {
    // macOS: forwarding and pf rules a run that died left go back at once,
    // not only when a network that forwards starts (cheap: a file lock).
    // Windows waits for such a network, since recovering takes the host
    // lock for the life of the process (docs/deploy/mesh-device.md).
    #[cfg(target_os = "macos")]
    {
        let mut report = crate::serve::HostReport::default();
        let _ = crate::serve::recover_host_once(&mut report);
        for (kind, detail) in &report.warnings {
            eprintln!("mesh: {kind}: {detail}");
        }
    }
    let mesh = Arc::new(
        ManagedMesh::open(&state.dir)
            .map_err(|error| Exit::new(EXIT_OTHER, "mesh", error.to_string()))?
            .with_regions(file.regions),
    );
    let shared = Arc::new(Mutex::new(Shared {
        control_state: "ok",
        advertise: device::approved_advertise(&config.networks),
        ..Shared::default()
    }));
    // The kept configuration runs even while Control cannot be reached.
    let mut configuration_applied = match apply(&mesh, &config).await {
        Ok(()) => true,
        Err(detail) => {
            log(
                "config_rejected",
                json!({ "source": "config.json", "detail": detail }),
            );
            false
        }
    };
    // The status endpoint is bound again every 10 seconds while it cannot
    // be (on Windows another program may hold the pipe name while the
    // service was stopped); the networks run either way.
    {
        let mesh = Arc::clone(&mesh);
        let shared = Arc::clone(&shared);
        let device_id = file.device_id;
        let control = file.control.clone();
        let answer = move || snapshot(&mesh, &shared, device_id, &control);
        let socket = state.socket();
        tokio::spawn(async move {
            let mut logged = false;
            loop {
                match local_status::bind(&socket) {
                    Ok(listener) => {
                        if logged {
                            log("status_socket_bound", json!({}));
                        }
                        local_status::serve(listener, answer.clone()).await;
                        return;
                    }
                    Err(error) => {
                        if !logged {
                            log("status_socket", json!({ "detail": error.to_string() }));
                            logged = true;
                        }
                        tokio::time::sleep(STATUS_RETRY).await;
                    }
                }
            }
        });
    }
    let stop_requested = stop_signal()?;
    tokio::pin!(stop_requested);
    let mut config_backoff = Backoff::default();
    let mut report_backoff = Backoff::default();
    let mut reassignment = AddressReassignment::default();
    let mut next_config = Instant::now();
    let mut next_report = Instant::now() + CHANGE_INTERVAL;
    let mut last_report_at: Option<Instant> = None;
    let mut last_shape = Value::Null;
    let mut check = tokio::time::interval(CHANGE_INTERVAL);
    let features = device_features(file.regions);
    let features_query = features.join(",");
    let mut takeover_logged = false;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(next_config) => {
                let answer = client
                    .request("GET", &format!("{CONFIG}?features={features_query}"), Some(&token), None)
                    .await;
                match classify(answer, 200, &mut config_backoff) {
                    Outcome::Done(response) => {
                        let received_at = Instant::now();
                        let now = now_unix();
                        let rejected = match device::parse_config(&response.body, file.regions) {
                            Ok(fresh) if fresh == config => false,
                            Ok(fresh) => match apply(&mesh, &fresh).await {
                                Ok(()) => {
                                    if let Err(exit) = state.write(host, &state.config(), &device::config_file(&fresh)) {
                                        log("config_not_saved", json!({ "detail": exit.detail }));
                                    }
                                    config = fresh;
                                    configuration_applied = true;
                                    false
                                }
                                Err(detail) => {
                                    log("config_rejected", json!({ "detail": detail }));
                                    // Back to what ran before.
                                    configuration_applied = apply(&mesh, &config).await.is_ok();
                                    true
                                }
                            },
                            Err(rejection) => {
                                log("config_rejected", json!({ "field": rejection.field, "rule": rejection.rule }));
                                true
                            }
                        };
                        reassignment.configure(
                            response.address_reassignment && !rejected && configuration_applied,
                            &config,
                            received_at,
                        );
                        let mut shared = lock(&shared);
                        shared.last_config = Some(now);
                        shared.control_state = if rejected { "rejected" } else { "ok" };
                        shared.advertise = device::approved_advertise(&config.networks);
                        next_config = Instant::now() + INTERVAL + jitter();
                    }
                    Outcome::TokenRefused => return token_refused(host, state, &mesh).await,
                    Outcome::Later(wait) => {
                        reassignment.supported_until = None;
                        lock(&shared).control_state = "unreachable";
                        next_config = Instant::now() + wait;
                    }
                }
            }
            _ = tokio::time::sleep_until(next_report) => {
                let status = serde_json::to_value(mesh.status()).unwrap_or(Value::Null);
                let takeover = takeover_report(host, state, &mut takeover_logged);
                let report = device::report_body(&status, &features, takeover.as_ref());
                let body = serde_json::to_vec(&report).unwrap_or_default();
                let answer = client.request("POST", REPORT, Some(&token), Some(&body)).await;
                match classify(answer, 204, &mut report_backoff) {
                    Outcome::Done(_) => {
                        last_shape = report_shape(&report);
                        last_report_at = Some(Instant::now());
                        lock(&shared).last_report = Some(now_unix());
                        next_report = Instant::now() + INTERVAL;
                    }
                    Outcome::TokenRefused => return token_refused(host, state, &mesh).await,
                    Outcome::Later(wait) => {
                        lock(&shared).control_state = "unreachable";
                        next_report = Instant::now() + wait;
                    }
                }
            }
            _ = check.tick() => {
                // A change goes out early, at most every 10 seconds, while
                // Control answers.
                let live = mesh.status();
                let status = serde_json::to_value(&live).unwrap_or(Value::Null);
                let takeover = takeover_report(host, state, &mut takeover_logged);
                let shape = report_shape(&device::report_body(&status, &features, takeover.as_ref()));
                let quiet = last_report_at.is_none_or(|at| at.elapsed() >= CHANGE_INTERVAL);
                if shape != last_shape && quiet && report_backoff.wait() == INTERVAL {
                    next_report = next_report.min(Instant::now());
                }
                if let Some(claim) = reassignment.begin(&config, &live, Instant::now()) {
                    let body = serde_json::to_vec(&claim).expect("region and IPv4 serialize as JSON");
                    let answer = tokio::select! {
                        answer = client.request("POST", ADDRESS_REASSIGNMENT, Some(&token), Some(&body)) => answer,
                        () = &mut stop_requested => return stop(state, &mesh).await,
                    };
                    match reassignment.finish(claim, answer, Instant::now()) {
                        AddressReply::RefreshConfig => next_config = Instant::now(),
                        AddressReply::TokenRefused => return token_refused(host, state, &mesh).await,
                        AddressReply::Deferred => {}
                    }
                }
            }
            () = &mut stop_requested => return stop(state, &mesh).await,
        }
    }
}

/// Resolves on SIGTERM or SIGINT (launchd and systemd stop with SIGTERM).
#[cfg(unix)]
fn stop_signal() -> Result<impl std::future::Future<Output = ()>, Exit> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut terminate = signal(SignalKind::terminate())
        .map_err(|error| Exit::new(EXIT_OTHER, "signal", error.to_string()))?;
    let mut interrupt = signal(SignalKind::interrupt())
        .map_err(|error| Exit::new(EXIT_OTHER, "signal", error.to_string()))?;
    Ok(async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    })
}

/// Resolves on Ctrl+C, or when the service manager stops the service.
#[cfg(windows)]
fn stop_signal() -> Result<impl std::future::Future<Output = ()>, Exit> {
    Ok(async {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            () = crate::service_windows::stop_requested() => {}
        }
    })
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The status socket's answer.
fn snapshot(
    mesh: &ManagedMesh,
    shared: &Mutex<Shared>,
    device_id: Option<u64>,
    control: &str,
) -> Value {
    let shared = lock(shared);
    json!({
        "ok": true,
        "device": {
            "device_id": device_id,
            "control": control,
            "last_config": shared.last_config.map(rfc3339),
            "last_report": shared.last_report.map(rfc3339),
            "control_state": shared.control_state,
            "advertise": shared.advertise,
        },
        "mesh": serde_json::to_value(mesh.status()).unwrap_or(Value::Null),
    })
}

async fn stop(state: &State, mesh: &ManagedMesh) -> Result<(), Exit> {
    let _ = mesh.apply(Vec::new(), None).await;
    let _ = std::fs::remove_file(state.socket());
    log("stopped", json!({}));
    Ok(())
}

/// Control refused the token: the networks stop, the token goes, and the
/// service ends with [`EXIT_TOKEN`] until an administrator issues a new
/// credential.
async fn token_refused(host: &dyn Host, state: &State, mesh: &ManagedMesh) -> Result<(), Exit> {
    let _ = mesh.apply(Vec::new(), None).await;
    let _ = host.remove_file(&state.token());
    let _ = std::fs::remove_file(state.socket());
    Err(Exit::new(
        EXIT_TOKEN,
        "token_refused",
        "Control refused the device token; enroll again",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use outbound_mesh::status::{Alert, ManagedNetworkStatus};
    use outbound_mesh::IpNet;

    const OLD_ADDRESS: &str = "10.150.0.8/16";

    fn access_config(role: Option<&str>, address: &str) -> Config {
        let mut entry = json!({
            "id": "eu", "name": "mesh-eu", "kind": "managed",
            "secret": "test-network-secret", "secure_mode": true, "address": address,
        });
        if let Some(role) = role {
            entry["role"] = json!(role);
        }
        device::parse_config(
            &serde_json::to_vec(&json!({"data": {"networks": [entry]}})).unwrap(),
            false,
        )
        .unwrap()
    }

    fn conflict_status(address: &str, alert_address: &str) -> ManagedStatus {
        let mut live = ManagedNetworkStatus::stopped("mesh-eu", "");
        live.running = true;
        live.address = IpNet::parse(address);
        live.alerts.push(Alert {
            code: AlertCode::AddressConflict,
            address: Some(alert_address.parse().unwrap()),
            peer: String::new(),
            detail: String::new(),
        });
        ManagedStatus {
            networks: vec![live],
            ..ManagedStatus::default()
        }
    }

    fn reassignment_response(status: u16) -> Response {
        Response {
            status,
            retry_after: None,
            address_reassignment: false,
            body: Vec::new(),
        }
    }

    #[test]
    fn reassignment_posts_only_the_live_own_access_address() {
        let now = Instant::now();
        let config = access_config(Some("access"), OLD_ADDRESS);
        let live = conflict_status(OLD_ADDRESS, "10.150.0.8");
        let mut reassignment = AddressReassignment::default();
        reassignment.configure(true, &config, now);
        assert_eq!(
            serde_json::to_value(reassignment.begin(&config, &live, now).unwrap()).unwrap(),
            json!({ "region": "eu", "address": "10.150.0.8" }),
        );

        let mut stopped = live.clone();
        stopped.networks[0].running = false;
        let mut other_region = live.clone();
        other_region.networks[0].tag = "mesh-us".into();
        let mut non_conflict = live.clone();
        non_conflict.networks[0].alerts[0].code = AlertCode::AddressUnmanaged;
        let mut third_observer = live.clone();
        third_observer.networks[0].alerts.clear();
        third_observer.alerts = live.networks[0].alerts.clone();
        for status in [
            stopped,
            other_region,
            non_conflict,
            third_observer,
            conflict_status(OLD_ADDRESS, "10.150.0.9"),
            conflict_status(OLD_ADDRESS, "fd00::8"),
            conflict_status("10.150.0.8/24", "10.150.0.8"),
            conflict_status("10.150.0.9/16", "10.150.0.8"),
            conflict_status("10.150.0.9/16", "10.150.0.9"),
        ] {
            let mut reassignment = AddressReassignment::default();
            reassignment.configure(true, &config, now);
            assert!(reassignment.begin(&config, &status, now).is_none());
        }
        for role in [Some("full"), None] {
            let ineligible = access_config(role, OLD_ADDRESS);
            let mut reassignment = AddressReassignment::default();
            reassignment.configure(true, &ineligible, now);
            assert!(reassignment.begin(&ineligible, &live, now).is_none());
        }
    }

    #[test]
    fn reassignment_needs_fresh_support_and_limits_attempts() {
        let now = Instant::now();
        let config = access_config(Some("access"), OLD_ADDRESS);
        let live = conflict_status(OLD_ADDRESS, "10.150.0.8");
        let mut reassignment = AddressReassignment::default();
        assert!(reassignment.begin(&config, &live, now).is_none());
        reassignment.configure(true, &config, now);
        assert!(reassignment.begin(&config, &live, now + INTERVAL).is_none());
        reassignment.configure(false, &config, now + INTERVAL);
        assert!(reassignment.begin(&config, &live, now + INTERVAL).is_none());

        let first = now + INTERVAL;
        reassignment.configure(true, &config, first);
        let claim = reassignment.begin(&config, &live, first).unwrap();
        assert_eq!(
            reassignment.finish(claim, Ok(reassignment_response(409)), first),
            AddressReply::Deferred,
        );
        let second = first + INTERVAL;
        reassignment.configure(true, &config, second - Duration::from_secs(1));
        assert!(reassignment
            .begin(&config, &live, second - Duration::from_secs(1))
            .is_none());
        let retry = reassignment.begin(&config, &live, second).unwrap();
        assert_eq!(
            reassignment.finish(retry, Err(io::Error::from(io::ErrorKind::TimedOut)), second),
            AddressReply::Deferred,
        );
        let later = second + INTERVAL;
        reassignment.configure(true, &config, later);
        assert!(reassignment.begin(&config, &live, later).is_none());
        // A persistent conflict can recover after transient 409s or an outage.
        // Every retry still needs a fresh authenticated config and live evidence.
        let mut at = later + INTERVAL;
        for quiet in [240, 480, 600, 600] {
            assert!(reassignment.begin(&config, &live, at).is_none());
            reassignment.configure(true, &config, at);
            let retry = reassignment.begin(&config, &live, at).unwrap();
            assert_eq!(
                reassignment.finish(retry, Ok(reassignment_response(409)), at),
                AddressReply::Deferred,
            );
            at += Duration::from_secs(quiet);
            let just_before = at - Duration::from_secs(1);
            reassignment.configure(true, &config, just_before);
            assert!(reassignment.begin(&config, &live, just_before).is_none());
            reassignment.configure(false, &config, just_before);
        }
    }

    #[test]
    fn successful_reassignment_refreshes_without_reposting_an_old_conflict() {
        let now = Instant::now();
        let old = access_config(Some("access"), OLD_ADDRESS);
        let live = conflict_status(OLD_ADDRESS, "10.150.0.8");
        let mut reassignment = AddressReassignment::default();
        reassignment.configure(true, &old, now);
        let claim = reassignment.begin(&old, &live, now).unwrap();
        assert_eq!(
            reassignment.finish(claim, Ok(reassignment_response(204)), now),
            AddressReply::RefreshConfig,
        );
        assert!(reassignment.supported_until.is_none());

        let later = now + INTERVAL;
        reassignment.configure(true, &old, later);
        assert!(reassignment.begin(&old, &live, later).is_none());
        let new = access_config(Some("access"), "10.150.0.12/16");
        reassignment.configure(true, &new, later);
        assert!(reassignment.attempts.is_empty());
        assert!(reassignment.begin(&new, &live, later).is_none());
    }

    #[test]
    fn only_401_from_reassignment_refuses_the_device_token() {
        let now = Instant::now();
        let config = access_config(Some("access"), OLD_ADDRESS);
        let live = conflict_status(OLD_ADDRESS, "10.150.0.8");
        for (status, expected) in [
            (401, AddressReply::TokenRefused),
            (403, AddressReply::Deferred),
            (404, AddressReply::Deferred),
            (407, AddressReply::Deferred),
            (429, AddressReply::Deferred),
            (503, AddressReply::Deferred),
        ] {
            let mut reassignment = AddressReassignment::default();
            reassignment.configure(true, &config, now);
            let claim = reassignment.begin(&config, &live, now).unwrap();
            let mut response = reassignment_response(status);
            response.retry_after = Some("240".into());
            assert_eq!(reassignment.finish(claim, Ok(response), now), expected);
            if status == 429 {
                assert_eq!(
                    reassignment.next_attempt,
                    Some(now + Duration::from_secs(240))
                );
            }
        }
    }

    #[test]
    fn times_are_written_in_utc() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_795_640_400), "2026-11-25T21:00:00Z");
        assert_eq!(rfc3339(4_107_542_399), "2100-02-28T23:59:59Z");
    }

    #[test]
    fn refusal_codes_are_taken_only_when_plain() {
        assert_eq!(
            refusal_code(br#"{"error":{"code":"mesh_conflict","message":"x"}}"#).as_deref(),
            Some("mesh_conflict")
        );
        assert_eq!(
            refusal_code(br#"{"code":"invalid_request"}"#).as_deref(),
            Some("invalid_request")
        );
        assert_eq!(refusal_code(br#"{"error":{"code":"Has Spaces"}}"#), None);
        assert_eq!(refusal_code(b"not json"), None);
    }

    #[test]
    fn latencies_do_not_count_as_a_change() {
        let report = |latency: u64, running: bool| {
            json!({
                "networks": [{
                    "id": "cn",
                    "running": running,
                    "peers": [{ "address": "10.150.0.1", "latency_ms": latency }],
                }],
            })
        };
        assert_eq!(
            report_shape(&report(10, true)),
            report_shape(&report(99, true))
        );
        assert_ne!(
            report_shape(&report(10, true)),
            report_shape(&report(10, false))
        );
    }

    #[test]
    fn device_networks_become_the_kernels_managed_networks() {
        let body = json!({ "networks": [{
            "tag": "mesh-cn",
            "type": "mesh",
            "config_version": 1,
            "network": { "name": "mesh-cn", "secret": "s3cret-value", "secure_mode": true, "kind": "managed", "native_keys": [] },
            "node": { "address": "10.150.128.9/16" },
            "peers": [{ "server": "edge-1.example.com", "port": 11010, "transport": "tcp" }],
        }]});
        let networks = managed_networks(&body).unwrap();
        assert_eq!(networks.len(), 1);
        assert_eq!(networks[0].tag, "mesh-cn");
        let mut bad = body.clone();
        bad["networks"][0]["tag"] = json!("cn");
        assert!(managed_networks(&bad).is_err());
        let mut typo = body.clone();
        typo["networks"][0]["network"]["secret"] = json!(12345);
        let error = managed_networks(&typo).err().unwrap();
        assert!(!error.contains("12345"), "{error}");
    }

    #[test]
    fn the_device_file_keeps_its_fields() {
        let file = DeviceFile {
            schema_version: 1,
            control: "https://panel.example.com".to_owned(),
            device_id: Some(5),
            device_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
            ca_file: None,
            regions: false,
        };
        let text = serde_json::to_string(&file).unwrap();
        assert_eq!(
            text,
            r#"{"schema_version":1,"control":"https://panel.example.com","device_id":5,"device_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}"#
        );
        assert_eq!(serde_json::from_str::<DeviceFile>(&text).unwrap(), file);
        assert!(serde_json::from_str::<DeviceFile>(
            r#"{"schema_version":1,"control":"x","device_key":"k","extra":1}"#
        )
        .is_err());
    }

    #[test]
    fn regions_add_the_probe_feature() {
        assert_eq!(device_features(false), FEATURES);
        let on = device_features(true);
        assert_eq!(on.len(), FEATURES.len() + 2);
        assert_eq!(on[FEATURES.len()], REGION_PROBE_FEATURE);
        assert_eq!(on[FEATURES.len() + 1], REGION_REQUEST_FEATURE);
        assert_eq!(on[..FEATURES.len()], *FEATURES);
    }

    fn directory_body() -> Vec<u8> {
        br#"{"data":{"version":1,"regions":[]}}"#.to_vec()
    }

    #[test]
    fn directory_answers_map_to_directories_or_degrade() {
        assert!(directory_outcome(200, &directory_body()).is_ok());
        let degraded = |status, body: &[u8]| {
            matches!(
                directory_outcome(status, body),
                Err(DirectoryFailure::Unavailable(_))
            )
        };
        assert!(degraded(200, br#"{"data":{"version":9}}"#));
        assert!(degraded(404, b""));
        assert!(degraded(500, b""));
        assert!(degraded(200, b"not json"));
        assert!(degraded(
            200,
            br#"{"data":{"version":1,"regions":[]},"extra":1}"#
        ));
        let mut large = directory_body();
        large.resize(device::MAX_ANSWER + 1, b' ');
        assert!(degraded(200, &large));
        for status in [401, 409] {
            assert!(matches!(
                directory_outcome(status, b""),
                Err(DirectoryFailure::Credential(s)) if s == status
            ));
        }
        assert_eq!(
            directory_outcome(404, b"").err(),
            Some(DirectoryFailure::Unavailable("404".to_owned()))
        );
    }

    #[test]
    fn a_device_refuses_a_responder() {
        let tags = ["mesh-eu"];
        let plain = json!({ "current": "eu", "basis": "admin", "responder": null });
        assert!(device_region_section(&plain, &tags).unwrap().is_some());
        let absent = json!({ "current": "eu", "basis": "admin" });
        assert!(device_region_section(&absent, &tags).is_ok());
        let border = json!({ "current": "eu", "basis": "admin",
            "responder": { "listen": ["0.0.0.0:11013"] } });
        let rejection = device_region_section(&border, &tags).unwrap_err();
        assert_eq!(rejection.field, "region.responder");
        assert_eq!(rejection.rule, "not accepted on a device");
        let unknown = json!({ "current": "us", "basis": "admin" });
        assert_eq!(
            device_region_section(&unknown, &tags).unwrap_err().field,
            "region.current"
        );
    }

    #[test]
    fn a_stored_region_is_ignored_with_regions_off() {
        let stored = serde_json::to_vec(&json!({ "data": {
            "region": { "current": null, "basis": null },
            "networks": [{ "id": "cn", "region_request": null, "name": "mesh-cn" }]
        }}))
        .unwrap();
        let stripped: Value = serde_json::from_slice(&strip_regions(stored)).unwrap();
        assert!(stripped["data"].get("region").is_none());
        assert!(stripped["data"]["networks"][0]
            .get("region_request")
            .is_none());
        assert_eq!(stripped["data"]["networks"][0]["id"], "cn");
        let plain = br#"{"data":{"networks":[]}}"#.to_vec();
        assert_eq!(strip_regions(plain.clone()), plain);
    }

    #[test]
    fn a_created_region_change_gives_its_id_when_plain() {
        assert_eq!(request_id(br#"{"id":"r1"}"#), Some(json!("r1")));
        assert_eq!(request_id(br#"{"data":{"id":7}}"#), Some(json!(7)));
        assert_eq!(request_id(br#"{"id":{"a":1}}"#), None);
        assert_eq!(request_id(b"not json"), None);
        assert_eq!(request_id(b""), None);
    }

    #[test]
    fn the_regions_switch_is_kept_only_when_on() {
        let mut file = DeviceFile {
            schema_version: 1,
            control: "https://panel.example.com".to_owned(),
            device_id: None,
            device_key: "k".to_owned(),
            ca_file: None,
            regions: true,
        };
        let text = serde_json::to_string(&file).unwrap();
        assert!(text.ends_with(r#""regions":true}"#), "{text}");
        assert_eq!(serde_json::from_str::<DeviceFile>(&text).unwrap(), file);
        file.regions = false;
        assert!(!serde_json::to_string(&file).unwrap().contains("regions"));
        let old: DeviceFile = serde_json::from_str(
            r#"{"schema_version":1,"control":"https://panel.example.com","device_key":"k"}"#,
        )
        .unwrap();
        assert!(!old.regions);
    }

    #[test]
    fn measured_latencies_keep_valid_entries_and_the_lowest_64() {
        let map: BTreeMap<String, f64> = [
            ("cn", 35.0),
            ("eu", 0.0),
            ("us", 600_000.0),
            ("BAD", 1.0),
            ("x", 1.0),
            ("nan", f64::NAN),
            ("inf", f64::INFINITY),
            ("slow", 600_001.0),
            ("neg", -1.0),
        ]
        .into_iter()
        .map(|(code, ms)| (code.to_owned(), ms))
        .collect();
        let kept = measured_latencies(map);
        let codes: Vec<_> = kept.keys().map(String::as_str).collect();
        assert_eq!(codes, ["cn", "eu", "us"]);

        let many: BTreeMap<String, f64> = (0..70)
            .map(|i| (format!("r{i:02}"), f64::from(100 - i)))
            .collect();
        let kept = measured_latencies(many);
        assert_eq!(kept.len(), MAX_LATENCIES);
        assert!(kept.values().all(|ms| *ms <= 100.0 - 6.0));
        assert!(!kept.contains_key("r00"));
        assert!(kept.contains_key("r69"));
    }

    #[test]
    fn transport_errors_and_timeouts_degrade_with_their_kind() {
        let kind = |error: io::Error| match directory_result(Err(error)) {
            Err(DirectoryFailure::Unavailable(kind)) => kind,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            kind(io::Error::new(io::ErrorKind::TimedOut, "request timed out")),
            "timeout"
        );
        assert_eq!(
            kind(io::Error::new(io::ErrorKind::ConnectionRefused, "refused")),
            "transport"
        );
        assert_eq!(
            kind(io::Error::new(io::ErrorKind::UnexpectedEof, "eof")),
            "transport"
        );
        let answered = |status| {
            directory_result(Ok(Response {
                status,
                retry_after: None,
                address_reassignment: false,
                body: directory_body(),
            }))
        };
        assert!(answered(200).is_ok());
        assert_eq!(answered(409).err(), Some(DirectoryFailure::Credential(409)));
    }

    #[test]
    fn no_directory_is_requested_with_regions_off_or_latencies_given() {
        assert!(!wants_measurement(false, false));
        assert!(!wants_measurement(false, true));
        assert!(!wants_measurement(true, true));
        assert!(wants_measurement(true, false));
    }

    #[test]
    fn a_refused_region_stops_before_any_network_is_applied() {
        // `apply` calls `checked_region` first and returns its error before
        // `mesh.apply`, so a refusal here means no network is applied. The
        // check is pure, so no mesh (and no host) is involved.
        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let network = json!({
            "id": "eu", "name": "mesh-eu", "kind": "managed",
            "native_keys": [key], "secret": "s3cret-value", "secure_mode": true,
            "cipher": "aes-gcm", "address": "10.150.128.9/16", "role": "access",
            "listen": [],
            "peers": [{ "server": "edge-1.example.com", "port": 11010, "transport": "tcp" }],
            "subnets": { "accept": [], "advertise": [] },
            "routing": { "policy": "latency", "paths": [] },
            "dns": { "enabled": true, "suffix": "mesh.internal", "names": [], "resolver_address": "10.150.255.254" }
        });
        let config = |region: Value| {
            let body = serde_json::to_vec(&json!({ "data": {
                "networks": [network.clone()], "region": region,
            }}))
            .unwrap();
            device::parse_config(&body, true).expect("config")
        };
        // No network carries this region.
        let error =
            checked_region(&config(json!({ "current": "us", "basis": "admin" }))).unwrap_err();
        assert!(error.starts_with("region: region.current"), "{error}");
        // A device never runs a responder.
        let error = checked_region(&config(json!({ "current": "eu", "basis": "admin",
            "responder": { "listen": ["0.0.0.0:11013"] } })))
        .unwrap_err();
        assert!(error.starts_with("region: region.responder"), "{error}");
        // A good region passes.
        let good = checked_region(&config(json!({ "current": "eu", "basis": "admin" })));
        assert!(good.unwrap().is_some());
    }
}
