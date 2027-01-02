//! Transport-free C adapter for the shared mesh device codec.
//! Successful enrollment and configuration results can contain secrets. Failures
//! return only an import error code and an empty buffer.

use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};

use outbound_mesh::config::encode_key;
use outbound_mesh::control_device::{
    self as codec, Config, Endpoint, NativeContent, NativeDeviceReport, Reply, ReplySections,
    Sections,
};
use outbound_mesh::region::directory::Directory;
use serde::Deserialize;
use serde_json::{json, Value};

use super::{
    NetworkCoreImportBuffer, NETWORKCORE_IMPORT_ERR_INTERNAL_ERROR,
    NETWORKCORE_IMPORT_ERR_INVALID_ARGUMENT, NETWORKCORE_IMPORT_ERR_PANIC_CAUGHT,
    NETWORKCORE_IMPORT_ERR_TOO_LARGE, NETWORKCORE_IMPORT_ERR_UNRECOGNIZED,
    NETWORKCORE_IMPORT_ERR_UNSUPPORTED, NETWORKCORE_IMPORT_OK,
};

pub const NETWORKCORE_MESH_DEVICE_CODEC_VERSION: u32 = 2;
pub const NETWORKCORE_MESH_DEVICE_ENDPOINT: u32 = 1;
pub const NETWORKCORE_MESH_DEVICE_ENROLL_REQUEST: u32 = 2;
pub const NETWORKCORE_MESH_DEVICE_DIRECTORY: u32 = 3;
pub const NETWORKCORE_MESH_DEVICE_ENROLLED: u32 = 4;
pub const NETWORKCORE_MESH_DEVICE_CONFIG: u32 = 5;
pub const NETWORKCORE_MESH_DEVICE_REPORT_REQUEST: u32 = 6;
pub const NETWORKCORE_MESH_DEVICE_NATIVE_PARAMETERS: u32 = 7;
pub const NETWORKCORE_MESH_DEVICE_NATIVE_HEAD: u32 = 8;
pub const NETWORKCORE_MESH_DEVICE_NATIVE_CONTENT: u32 = 9;
pub const NETWORKCORE_MESH_DEVICE_NATIVE_GRAPH_NOTICE: u32 = 10;

const MAX_ARGS: usize = 16 * 1024;
const MAX_FEATURES: usize = 64;
const MAX_FEATURE_NAME: usize = 64;
const MAX_LATENCY_MS: f64 = 600_000.0;

#[no_mangle]
pub extern "C" fn networkcore_import_mesh_device_codec_version() -> u32 {
    NETWORKCORE_MESH_DEVICE_CODEC_VERSION
}

/// Encodes a request, inspects an endpoint or decodes a response as described
/// in the C header. Raw response bytes go directly to the shared codec.
/// The report request takes typed local evidence in the body.
///
/// # Safety
/// Nonempty input pointers must denote readable bytes for their corresponding
/// lengths. `out` must be valid, writable storage for one buffer and must
/// not overlap either input. The result, including an empty buffer on
/// failure, is released once with `networkcore_import_free_buffer`.
#[no_mangle]
pub unsafe extern "C" fn networkcore_import_mesh_device_codec(
    operation: u32,
    args: *const u8,
    args_len: usize,
    body: *const u8,
    body_len: usize,
    out: *mut NetworkCoreImportBuffer,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if out.is_null() {
            return NETWORKCORE_IMPORT_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: the caller guarantees writable, disjoint storage.
        unsafe { out.write(NetworkCoreImportBuffer::from_vec(Vec::new())) };
        if args_len > MAX_ARGS || body_len > codec::MAX_ANSWER {
            return NETWORKCORE_IMPORT_ERR_TOO_LARGE;
        }
        if (args.is_null() && args_len != 0) || (body.is_null() && body_len != 0) {
            return NETWORKCORE_IMPORT_ERR_INVALID_ARGUMENT;
        }
        let args = if args_len == 0 {
            &[]
        } else {
            // SAFETY: checked length and null; the caller guarantees readable bytes.
            unsafe { std::slice::from_raw_parts(args, args_len) }
        };
        let body = if body_len == 0 {
            &[]
        } else {
            // SAFETY: checked length and null; the caller guarantees readable bytes.
            unsafe { std::slice::from_raw_parts(body, body_len) }
        };
        let value = match dispatch(operation, args, body) {
            Ok(value) => value,
            Err(code) => return code,
        };
        let Ok(bytes) = serde_json::to_vec(&value) else {
            return NETWORKCORE_IMPORT_ERR_INTERNAL_ERROR;
        };
        if bytes.len() > codec::MAX_ANSWER {
            return NETWORKCORE_IMPORT_ERR_TOO_LARGE;
        }
        // SAFETY: the caller guarantees writable storage; the placeholder is empty.
        unsafe { out.write(NetworkCoreImportBuffer::from_vec(bytes)) };
        NETWORKCORE_IMPORT_OK
    }))
    .unwrap_or(NETWORKCORE_IMPORT_ERR_PANIC_CAUGHT)
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum DeviceEndpoint {
    Directory,
    Enroll,
    Config,
    Report,
    AddressReassignment,
    SubnetRequest,
    RegionChange,
    RegionWithdraw,
    NativeParameters,
    NativeCertificateRequest,
    NativeCertificate,
    NativeWithdraw,
    NativeHead,
    NativeManifest,
    NativePage,
}

impl DeviceEndpoint {
    fn spec(self) -> Endpoint {
        match self {
            Self::Directory => codec::DIRECTORY,
            Self::Enroll => codec::ENROLL,
            Self::Config => codec::CONFIG,
            Self::Report => codec::REPORT,
            Self::AddressReassignment => codec::ADDRESS_REASSIGNMENT,
            Self::SubnetRequest => codec::SUBNET_REQUEST,
            Self::RegionChange => codec::REGION_CHANGE,
            Self::RegionWithdraw => codec::REGION_WITHDRAW,
            Self::NativeParameters => codec::NATIVE_PARAMETERS,
            Self::NativeCertificateRequest => codec::NATIVE_CERTIFICATE_REQUEST,
            Self::NativeCertificate => codec::NATIVE_CERTIFICATE,
            Self::NativeWithdraw => codec::NATIVE_WITHDRAW,
            Self::NativeHead => codec::NATIVE_HEAD,
            Self::NativeManifest => codec::NATIVE_MANIFEST,
            Self::NativePage => codec::NATIVE_PAGE,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EndpointArgs {
    endpoint: DeviceEndpoint,
    status: Option<u16>,
    network_id: Option<String>,
    hash: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkArgs {
    network_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContentArgs {
    network_id: String,
    kind: NativeContent,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollArgs {
    token: String,
    device_key: String,
    #[serde(default)]
    latencies: BTreeMap<String, f64>,
    features: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigurationArgs {
    reply_features: Vec<String>,
    runtime_features: Vec<String>,
}

fn arguments<T: serde::de::DeserializeOwned>(args: &[u8]) -> Result<T, i32> {
    serde_json::from_slice(args).map_err(|_| NETWORKCORE_IMPORT_ERR_INVALID_ARGUMENT)
}

fn features(features: &[String]) -> Result<Vec<&str>, i32> {
    if features.len() > MAX_FEATURES
        || features.iter().any(|name| {
            name.is_empty()
                || name.len() > MAX_FEATURE_NAME
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        })
    {
        return Err(NETWORKCORE_IMPORT_ERR_INVALID_ARGUMENT);
    }
    Ok(features.iter().map(String::as_str).collect())
}

fn directory_regions(directory: &Directory) -> Vec<Value> {
    directory
        .regions
        .iter()
        .map(|region| {
            let borders: Vec<_> = region
                .borders
                .iter()
                .map(|border| {
                    json!({
                        "name": border.name,
                        "probe": border.probe.to_string(),
                        "key": encode_key(&border.key)
                    })
                })
                .collect();
            json!({
                "code": region.code, "subnet": region.subnet.to_string(), "borders": borders
            })
        })
        .collect()
}

fn project_region(config: &Config) -> Result<Value, i32> {
    let Some(region) = &config.region else {
        return Ok(Value::Null);
    };
    let tags: Vec<_> = config
        .networks
        .iter()
        .map(|network| format!("{}{}", codec::TAG_PREFIX, network.id))
        .collect();
    let tags: Vec<_> = tags.iter().map(String::as_str).collect();
    let Some(region) = codec::device_region_section(region, &tags)
        .map_err(|_| NETWORKCORE_IMPORT_ERR_UNRECOGNIZED)?
    else {
        return Ok(Value::Null);
    };
    let directory = if let Some(directory) = region.directory {
        // The standing directory operation can show a region with no usable
        // borders, but an actionable region config must pass the kernel's
        // directory parser again. The wire requires at least one border.
        if directory
            .regions
            .iter()
            .any(|region| region.borders.is_empty())
        {
            return Err(NETWORKCORE_IMPORT_ERR_UNRECOGNIZED);
        }
        let mut wire = json!({"version": 1, "regions": directory_regions(&directory)});
        if let Some(preferred) = directory.preferred {
            wire["preferred"] = json!(preferred);
        }
        wire
    } else {
        Value::Null
    };
    // request_pending is derived by the daemon/management apply path and
    // is not a field in the kernel's wire region object.
    Ok(json!({
        "current": region.current, "basis": region.basis.map(|basis| basis.as_str()),
        "directory": directory
    }))
}

fn project(config: Config, sections: Sections) -> Result<Value, i32> {
    let region = project_region(&config)?;
    let networks = config
        .networks
        .into_iter()
        .map(|network| {
            let config = codec::kernel_config(&network, sections)
                .map_err(|_| NETWORKCORE_IMPORT_ERR_UNSUPPORTED)?;
            Ok(json!({ "id": network.id, "config": config }))
        })
        .collect::<Result<Vec<_>, i32>>()?;
    Ok(json!({ "networks": networks, "region": region }))
}

fn dispatch(operation: u32, args: &[u8], body: &[u8]) -> Result<Value, i32> {
    match operation {
        NETWORKCORE_MESH_DEVICE_ENDPOINT if body.is_empty() => {
            let args: EndpointArgs = arguments(args)?;
            let spec = args.endpoint.spec();
            let outcome = args.status.map(|status| match spec.reply(status) {
                Reply::Success => "success",
                Reply::CredentialRefused => "credential_refused",
                Reply::Refused => "refused",
                Reply::Pending => "pending",
                _ => "unexpected",
            });
            let path = codec::endpoint_path(spec, args.network_id.as_deref(), args.hash.as_deref())
                .map_err(|_| NETWORKCORE_IMPORT_ERR_INVALID_ARGUMENT)?;
            Ok(json!({
                "method": spec.method, "path": path,
                "sends_body": spec.sends_body(), "outcome": outcome
            }))
        }
        NETWORKCORE_MESH_DEVICE_ENROLL_REQUEST if body.is_empty() => {
            let args: EnrollArgs = arguments(args)?;
            let token = codec::enroll_token(&args.token)
                .map_err(|_| NETWORKCORE_IMPORT_ERR_INVALID_ARGUMENT)?;
            if !codec::valid_static_key(&args.device_key)
                || args.latencies.iter().any(|(region, millis)| {
                    !codec::valid_region_code(region) || !(0.0..=MAX_LATENCY_MS).contains(millis)
                })
            {
                return Err(NETWORKCORE_IMPORT_ERR_INVALID_ARGUMENT);
            }
            codec::enroll_request(
                &token,
                &args.device_key,
                &args.latencies,
                &features(&args.features)?,
            )
            .map_err(|_| NETWORKCORE_IMPORT_ERR_INVALID_ARGUMENT)
        }
        NETWORKCORE_MESH_DEVICE_DIRECTORY if args.is_empty() => {
            let directory =
                codec::parse_directory(body).map_err(|_| NETWORKCORE_IMPORT_ERR_UNRECOGNIZED)?;
            Ok(json!({
                "preferred": directory.preferred, "regions": directory_regions(&directory),
                "rejected": directory.rejected
            }))
        }
        NETWORKCORE_MESH_DEVICE_ENROLLED | NETWORKCORE_MESH_DEVICE_CONFIG => {
            let args: ConfigurationArgs = arguments(args)?;
            let reply = features(&args.reply_features)?;
            let runtime = features(&args.runtime_features)?;
            if !reply.contains(&"mesh_native_keys") || !runtime.contains(&"mesh_native_keys") {
                // Without a negotiated feature and runtime support, an empty
                // inventory is not authority to withdraw an existing one.
                return Err(NETWORKCORE_IMPORT_ERR_UNSUPPORTED);
            }
            let reply = ReplySections::from_features(&reply);
            let sections = Sections::from_features(&runtime);
            if operation == NETWORKCORE_MESH_DEVICE_ENROLLED {
                let enrolled = codec::parse_enrolled(body, reply)
                    .map_err(|_| NETWORKCORE_IMPORT_ERR_UNRECOGNIZED)?;
                Ok(json!({
                    "device_id": enrolled.device_id,
                    "device_token": enrolled.device_token,
                    "config": project(enrolled.config, sections)?
                }))
            } else {
                let config = codec::parse_config(body, reply)
                    .map_err(|_| NETWORKCORE_IMPORT_ERR_UNRECOGNIZED)?;
                project(config, sections)
            }
        }
        NETWORKCORE_MESH_DEVICE_REPORT_REQUEST => {
            let args: Value = arguments(args)?;
            if !args.as_object().is_some_and(serde_json::Map::is_empty) {
                return Err(NETWORKCORE_IMPORT_ERR_INVALID_ARGUMENT);
            }
            let report: NativeDeviceReport = serde_json::from_slice(body)
                .map_err(|_| NETWORKCORE_IMPORT_ERR_INVALID_ARGUMENT)?;
            codec::native_report_body(&report).map_err(|_| NETWORKCORE_IMPORT_ERR_INVALID_ARGUMENT)
        }
        NETWORKCORE_MESH_DEVICE_NATIVE_PARAMETERS => {
            let args: NetworkArgs = arguments(args)?;
            codec::parse_native_parameters(&args.network_id, body)
                .map_err(|_| NETWORKCORE_IMPORT_ERR_UNRECOGNIZED)
        }
        NETWORKCORE_MESH_DEVICE_NATIVE_HEAD if args.is_empty() => {
            codec::parse_native_head(body).map_err(|_| NETWORKCORE_IMPORT_ERR_UNRECOGNIZED)
        }
        NETWORKCORE_MESH_DEVICE_NATIVE_CONTENT => {
            let args: ContentArgs = arguments(args)?;
            codec::native_content(&args.network_id, args.kind, body)
                .map_err(|_| NETWORKCORE_IMPORT_ERR_UNRECOGNIZED)
        }
        NETWORKCORE_MESH_DEVICE_NATIVE_GRAPH_NOTICE if args.is_empty() => {
            let graphs: Vec<_> = std::str::from_utf8(body)
                .ok()
                .and_then(|value| codec::parse_graph_notice(value).ok())
                .ok_or(NETWORKCORE_IMPORT_ERR_UNRECOGNIZED)?
                .into_iter()
                .map(|(id, version)| json!({ "network_id": id, "version": version }))
                .collect();
            Ok(json!({ "graphs": graphs }))
        }
        _ => Err(NETWORKCORE_IMPORT_ERR_INVALID_ARGUMENT),
    }
}
