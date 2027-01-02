//! The `native` sections of a managed generation (agent contract §7.4 and
//! §7.7): each is taken off its network, with the two private keys the host
//! adds, and the rows that run natively are left out of what the
//! compatibility engine applies.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use mesh_native_engine::state::stored_native;
use outbound_mesh::native_control::{parse_section, NativeSection};
use outbound_mesh::{MeshConfig, MeshSettings};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

/// The longest request, that of the mesh commands.
const MAX_REQUEST: usize = crate::control::MAX_RELOAD_REQUEST_LEN;

/// A static key and a signing seed.
type KeyPair = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct Keys {
    pub static_key: Zeroizing<[u8; 32]>,
    pub sign_seed: Zeroizing<[u8; 32]>,
    /// The pair a static key rotation replaces, while the host holds it.
    pub previous: Option<KeyPair>,
}

/// One row with a `native` section.
#[derive(Clone)]
pub(crate) struct Wanted {
    pub id: String,
    /// The row's directory under the state directory.
    pub dir: PathBuf,
    pub section: NativeSection,
    /// Empty for `off`.
    pub keys: Keys,
    pub settings: MeshSettings,
}

pub(crate) struct Generation {
    /// The request without the sections.
    pub whole: Vec<u8>,
    /// The request without the sections and without the active rows.
    pub compat: Vec<u8>,
    pub epoch: String,
    pub expected_revision: u64,
    pub wanted: Vec<Wanted>,
}

type Refused = (&'static str, &'static str);

const BAD: Refused = ("invalid_argument", "invalid native network");

fn key(native: &mut Map<String, Value>, name: &str) -> Option<Zeroizing<[u8; 32]>> {
    let Value::String(text) = native.remove(name)? else {
        return None;
    };
    let text = Zeroizing::new(text);
    let bytes = Zeroizing::new(STANDARD.decode(text.as_bytes()).ok()?);
    Some(Zeroizing::new(bytes.as_slice().try_into().ok()?))
}

/// Takes the host's keys out of a section: its two, and during a rotation the
/// two previous ones, both or neither.
fn keys(native: &mut Map<String, Value>) -> Option<Keys> {
    let rotating = ["previous_static_private_key", "previous_sign_private_key"]
        .iter()
        .any(|name| native.contains_key(*name));
    let static_key = key(native, "static_private_key");
    let sign_seed = key(native, "sign_private_key");
    let old_static = key(native, "previous_static_private_key");
    let old_seed = key(native, "previous_sign_private_key");
    let previous = old_static.zip(old_seed);
    if rotating && previous.is_none() {
        return None;
    }
    Some(Keys {
        static_key: static_key?,
        sign_seed: sign_seed?,
        previous,
    })
}

fn safe_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Whether the row of this directory has a network stored as native.
fn was_native(row: &Path) -> Result<bool, Refused> {
    let unreadable = ("internal", "the native state cannot be read");
    let networks = match std::fs::read_dir(row) {
        Ok(networks) => networks,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(unreadable),
    };
    for network in networks {
        let dir = network.map_err(|_| unreadable)?.path();
        if stored_native(&dir).map_err(|_| unreadable)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Takes the section off one row; `Ok(None)` for a row without one.
fn row(item: &mut Value, state_dir: Option<&Path>) -> Result<Option<Wanted>, Refused> {
    let id = item["id"]
        .as_str()
        .filter(|id| safe_id(id))
        .map(str::to_owned);
    let native = item
        .get_mut("config")
        .and_then(Value::as_object_mut)
        .and_then(|config| config.remove("native"));
    let dir = id
        .as_ref()
        .zip(state_dir)
        .map(|(id, root)| root.join("native").join(id));
    // Only `off` leaves the native plane (§13.9).
    let stored = match &dir {
        Some(dir) => was_native(dir),
        None => Ok(false),
    };
    let Some(mut native) = native else {
        if stored? {
            return Err((
                "invalid_argument",
                "native_section_missing: the network runs the native protocol",
            ));
        }
        return Ok(None);
    };
    let keys = native.as_object_mut().and_then(keys);
    let config = &item["config"];
    if config["network"]["kind"].as_str() != Some("managed") {
        return Err(BAD);
    }
    let section = parse_section(&native, config["node"]["role"].as_str()).map_err(|_| BAD)?;
    let settings = serde_json::from_value::<MeshConfig>(config.clone())
        .ok()
        .and_then(|config| config.validate().ok())
        .ok_or(BAD)?;
    let Some(id) = id else {
        return Err(BAD);
    };
    let Some(dir) = dir else {
        if section == NativeSection::Off {
            return Ok(None);
        }
        return Err(("unsupported", "the native protocol needs mesh_state_dir"));
    };
    if section != NativeSection::Off && (keys.is_none() || settings.instance_id.is_none()) {
        return Err((
            "invalid_argument",
            "a native network needs its two private keys and node.instance_id",
        ));
    }
    let section = match section {
        NativeSection::Preparing(network) if stored? => NativeSection::Active(network),
        section => section,
    };
    Ok(Some(Wanted {
        id,
        dir,
        section,
        keys: keys.unwrap_or_default(),
        settings,
    }))
}

/// `Ok(None)` for a request with nothing native in it, which goes on as it is.
pub(crate) fn split(
    request: &[u8],
    state_dir: Option<&Path>,
) -> Result<Option<Generation>, Refused> {
    if request.len() > MAX_REQUEST {
        return Ok(None);
    }
    let Ok(mut value) = serde_json::from_slice::<Value>(request) else {
        return Ok(None);
    };
    let epoch = value["epoch"].as_str().unwrap_or_default().to_owned();
    let expected_revision = value["expected_revision"].as_u64().unwrap_or_default();
    let Some(items) = value.get_mut("networks").and_then(Value::as_array_mut) else {
        return Ok(None);
    };
    let mut wanted = Vec::new();
    let mut whole = Vec::new();
    let mut compat = Vec::new();
    let mut names = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for mut item in std::mem::take(items) {
        let name = item["config"]["network"]["name"]
            .as_str()
            .map(str::to_owned);
        if name.is_some_and(|name| !names.insert(name)) {
            return Err(("invalid_argument", "two networks of one name"));
        }
        let row = row(&mut item, state_dir)?;
        let active = matches!(
            row.as_ref().map(|row| row.section),
            Some(NativeSection::Active(_))
        );
        if let Some(row) = row {
            if !ids.insert(row.id.clone()) {
                return Err(BAD);
            }
            wanted.push(row);
        }
        if !active {
            compat.push(item.clone());
        }
        whole.push(item);
    }
    *items = whole;
    let whole = serde_json::to_vec(&value).map_err(|_| BAD)?;
    value["networks"] = Value::Array(compat);
    let compat = serde_json::to_vec(&value).map_err(|_| BAD)?;
    Ok(Some(Generation {
        whole,
        compat,
        epoch,
        expected_revision,
        wanted,
    }))
}
