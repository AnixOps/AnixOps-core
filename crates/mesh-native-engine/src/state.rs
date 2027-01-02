//! What a managed network keeps on disk for the native mesh protocol
//! (feature `mesh-native`; `docs/protocols/mesh-native.md`): this node's two
//! keys, the pinned network CA, its certificate, the plane the network runs on
//! and, through [`Store`](mesh_native_host::Store), the adopted graph and the
//! replay state. One directory per network, readable by the owner only.
//!
//! State that is there but cannot be read is an error and stays as it is: a
//! new key, an unpinned CA or a return to the compatibility plane would each
//! be a silent downgrade.

mod trust;

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Write};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use mesh_native_core::asymmetric::X25519Secret;
use mesh_native_core::symmetric::blake2s_hash;
use mesh_native_core::SecretBytes;
use mesh_native_graph::{Certificate, Enrollment};
use mesh_native_host::{enroll_request, EnrollParameters, EnrollRequest, PlaneSelection, Signer};
use mesh_native_node::{LocalIdentity, LocalKey};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair};
use zeroize::Zeroizing;

pub use trust::Loaded;

/// The X25519 private key, then the Ed25519 seed.
const KEYS: &str = "keys";
/// The network ID, the hash of the CA key, then the lowest graph version and
/// the reference time of the first enrollment (little endian).
const PIN: &str = "pin";
/// The certificate in use.
const CERTIFICATE: &str = "certificate";
/// A renewed one that is not in use yet.
const RENEWED: &str = "certificate-next";
const PLANE: &str = "plane";
const PLANE_ACTIVE: &[u8] = b"active";
const PLANE_COMPAT: &[u8] = b"compat";

#[derive(Debug)]
pub enum StateError {
    Io(io::Error),
    /// The named record is there and not understood, or is missing although
    /// others that are only written after it are there.
    Damaged(&'static str),
    /// The enrollment names another network or CA than the pinned one.
    Pinned,
    /// The certificate is not for this node's keys and network, or is no newer
    /// than the held one.
    Certificate,
    /// The control plane expects a renewal and this node holds no certificate:
    /// fetch the current one, or have the identity reset (§2.9).
    IdentityLost,
    /// The control plane reset this identity: the held keys must not be used
    /// for it again (§2.9).
    IdentityReset,
}

/// A pinned network id and CA key hash.
type Pinned = ([u8; 16], [u8; 32]);

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "native mesh state: {error}"),
            Self::Damaged(name) => write!(f, "native mesh state: {name} is damaged"),
            Self::Pinned => f.write_str("native mesh state: another network or CA is pinned"),
            Self::Certificate => f.write_str("native mesh state: certificate refused"),
            Self::IdentityLost => f.write_str("native mesh state: no certificate to renew"),
            Self::IdentityReset => f.write_str("native mesh state: the identity was reset"),
        }
    }
}

impl std::error::Error for StateError {}

impl From<io::Error> for StateError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// One network's directory and keys.
pub struct NetworkState {
    dir: PathBuf,
    static_secret: Zeroizing<[u8; 32]>,
    signing: Ed25519KeyPair,
}

/// A record, `None` if it was never written.
fn read(dir: &Path, name: &str) -> io::Result<Option<Vec<u8>>> {
    match std::fs::read(dir.join(name)) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Whether any of the records was ever written.
fn any(dir: &Path, names: &[&str]) -> io::Result<bool> {
    for name in names {
        if dir.join(name).try_exists()? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Replaces a record whole and durably: a temporary file renamed over it.
pub fn write(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    let temporary = dir.join(format!("{name}.tmp"));
    let _ = std::fs::remove_file(&temporary);
    let written = (|| -> io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        // On Windows the file takes the access list of the state directory.
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&temporary, dir.join(name))?;
        // The rename itself must survive a power loss.
        #[cfg(unix)]
        std::fs::File::open(dir)?.sync_all()?;
        // Directories cannot be flushed; flushing the renamed file again
        // writes out the metadata.
        #[cfg(windows)]
        file.sync_all()?;
        Ok(())
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written
}

/// Creates the directory, open to the owner only (on Windows to SYSTEM and the
/// administrators, whatever the directory above allows).
fn create_dir(dir: &Path) -> io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    #[cfg(windows)]
    platform_windows::state_dir::create_state_dir(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        // The keys inside must survive a power loss.
        if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::File::open(parent)?.sync_all()?;
        }
    }
    Ok(())
}

/// The keys the host holds, by state directory: they are never written there.
static SUPPLIED: Mutex<BTreeMap<PathBuf, Zeroizing<Vec<u8>>>> = Mutex::new(BTreeMap::new());

/// Uses the host's two private keys (X25519 private key and Ed25519 seed,
/// agent contract §7.7) for the state in `dir`, for as long as the process
/// runs. A stored certificate that is not for these keys is dropped: the host
/// replaced them, and the next request enrolls anew. No engine of `dir` may
/// run while the keys change.
pub fn supply_keys(
    dir: &Path,
    static_key: &[u8; 32],
    sign_seed: &[u8; 32],
) -> Result<(), StateError> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(64));
    bytes.extend_from_slice(static_key);
    bytes.extend_from_slice(sign_seed);
    SUPPLIED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(dir.to_path_buf(), bytes);
    let state = NetworkState::open(dir)?;
    let public = (state.static_public(), state.sign_public());
    let mut foreign = false;
    for name in [CERTIFICATE, RENEWED] {
        if let Some((certificate, _)) = state.certificate(name)? {
            let fields = certificate.fields();
            foreign |= (fields.static_pub, fields.sign_pub) != public;
        }
    }
    if foreign {
        // The renewed one first: alone it would read as damaged state.
        for name in [RENEWED, CERTIFICATE] {
            match std::fs::remove_file(dir.join(name)) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error.into()),
                _ => {}
            }
        }
    }
    Ok(())
}

/// Whether the state in `dir` has the native plane stored. Reads only: nothing
/// is made, and no keys are needed.
pub fn stored_native(dir: &Path) -> io::Result<bool> {
    Ok(read(dir, PLANE)?.as_deref() == Some(PLANE_ACTIVE))
}

/// Gives a stored native plane up when the control plane says `off`, which
/// needs no keys. No engine of `dir` may run.
pub fn give_up_plane(dir: &Path) -> io::Result<()> {
    if stored_native(dir)? {
        write(dir, PLANE, PLANE_COMPAT)?;
    }
    Ok(())
}

/// The supplied keys, or the stored ones, made on first use.
fn keys(dir: &Path) -> Result<Zeroizing<Vec<u8>>, StateError> {
    let supplied = SUPPLIED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(dir)
        .cloned();
    if let Some(bytes) = supplied {
        return Ok(bytes);
    }
    if let Some(bytes) = read(dir, KEYS)? {
        return Ok(Zeroizing::new(bytes));
    }
    // Every other record is written after the keys: someone removed them.
    if any(dir, &[PIN, CERTIFICATE, RENEWED, PLANE, trust::TRUST])? || any(dir, &trust::RUNNING)? {
        return Err(StateError::Damaged(KEYS));
    }
    let mut bytes = Zeroizing::new(vec![0_u8; 64]);
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| io::Error::other("no system randomness"))?;
    write(dir, KEYS, &bytes)?;
    Ok(bytes)
}

impl NetworkState {
    pub fn open(dir: &Path) -> Result<Self, StateError> {
        create_dir(dir)?;
        let bytes = keys(dir)?;
        let damaged = || StateError::Damaged(KEYS);
        if bytes.len() != 64 {
            return Err(damaged());
        }
        let mut static_secret = Zeroizing::new([0; 32]);
        static_secret.copy_from_slice(&bytes[..32]);
        let signing = Ed25519KeyPair::from_seed_unchecked(&bytes[32..]).map_err(|_| damaged())?;
        Ok(Self {
            dir: dir.to_path_buf(),
            static_secret,
            signing,
        })
    }

    fn secret(&self) -> X25519Secret {
        X25519Secret::from_bytes(&SecretBytes::from_ref(&self.static_secret))
    }

    pub fn static_public(&self) -> [u8; 32] {
        self.secret().public_key()
    }

    pub fn sign_public(&self) -> [u8; 32] {
        let mut public = [0; 32];
        public.copy_from_slice(self.signing.public_key().as_ref());
        public
    }

    /// An Ed25519 signature with this node's signing key.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let mut signature = [0; 64];
        signature.copy_from_slice(self.signing.sign(message).as_ref());
        signature
    }

    /// The trust anchors pinned by the first enrollment, `None` before it.
    pub fn enrollment(&self) -> Result<Option<Enrollment>, StateError> {
        let Some(bytes) = read(&self.dir, PIN)? else {
            return Ok(None);
        };
        let split = || -> Option<Enrollment> {
            let (network_id, rest) = bytes.split_first_chunk::<16>()?;
            let (ca_key_hash, rest) = rest.split_first_chunk::<32>()?;
            let (version, rest) = rest.split_first_chunk::<8>()?;
            let time: [u8; 8] = rest.try_into().ok()?;
            Some(Enrollment {
                network_id: *network_id,
                ca_key_hash: *ca_key_hash,
                min_graph_version: u64::from_le_bytes(*version),
                root: None,
                ref_time: u64::from_le_bytes(time),
            })
        };
        split().map(Some).ok_or(StateError::Damaged(PIN))
    }

    /// The pinned network and CA key hash.
    fn pinned(&self) -> Result<Option<Pinned>, StateError> {
        Ok(self
            .enrollment()?
            .map(|held| (held.network_id, held.ca_key_hash)))
    }

    /// Pins the network CA on first use. Later enrollment parameters must name
    /// the same network, and the pinned CA or one the accepted graph lists
    /// (§2.9); the pin itself never changes.
    pub fn pin(&self, enrollment: &Enrollment) -> Result<(), StateError> {
        let named = enrollment.ca_key_hash;
        match self.pinned()? {
            Some((network, _)) if network != enrollment.network_id => Err(StateError::Pinned),
            Some((_, held)) if held == named || self.lists_ca(&named)? => Ok(()),
            Some(_) => Err(StateError::Pinned),
            // Both are only taken under a pin.
            None if any(&self.dir, &[CERTIFICATE, RENEWED, trust::TRUST])? => {
                Err(StateError::Damaged(PIN))
            }
            None => {
                let bytes = [
                    &enrollment.network_id[..],
                    &named[..],
                    &enrollment.min_graph_version.to_le_bytes(),
                    &enrollment.ref_time.to_le_bytes(),
                ]
                .concat();
                Ok(write(&self.dir, PIN, &bytes)?)
            }
        }
    }

    /// Whether the accepted graph lists the CA key with this hash.
    fn lists_ca(&self, hash: &[u8; 32]) -> Result<bool, StateError> {
        let state = self.trust_state()?;
        Ok(state
            .ca_keys
            .keys()
            .any(|key| blake2s_hash(&[key.as_slice()]).as_array() == hash))
    }

    /// A stored certificate, decoded, with its bytes.
    fn certificate(
        &self,
        name: &'static str,
    ) -> Result<Option<(Certificate, Vec<u8>)>, StateError> {
        let Some(bytes) = read(&self.dir, name)? else {
            return Ok(None);
        };
        let certificate = Certificate::decode(&bytes).map_err(|_| StateError::Damaged(name))?;
        Ok(Some((certificate, bytes)))
    }

    /// The renewed certificate, if it is newer than the one in use.
    fn renewed(&self) -> Result<Option<(Certificate, Vec<u8>)>, StateError> {
        let used = self
            .certificate(CERTIFICATE)?
            .map(|(held, _)| held.fields().generation);
        let renewed = self.certificate(RENEWED)?;
        if renewed.is_some() && used.is_none() {
            return Err(StateError::Damaged(CERTIFICATE));
        }
        Ok(renewed.filter(|(next, _)| Some(next.fields().generation) > used))
    }

    /// The newest certificate, in use or not.
    fn newest(&self) -> Result<Option<(Certificate, Vec<u8>)>, StateError> {
        match self.renewed()? {
            Some(renewed) => Ok(Some(renewed)),
            None => self.certificate(CERTIFICATE),
        }
    }

    /// Takes a certificate the control plane delivered. While the native plane
    /// is active a renewed one is kept beside the one in use, which goes on
    /// until the graph lets the other take over (§2.6): see
    /// [`Self::renewed_identity`].
    pub fn set_certificate(&self, bytes: &[u8]) -> Result<(), StateError> {
        let certificate = Certificate::decode(bytes).map_err(|_| StateError::Certificate)?;
        let fields = certificate.fields();
        let pinned = self.pinned()?.map(|(network, _)| network);
        if pinned != Some(fields.network_id)
            || fields.static_pub != self.static_public()
            || fields.sign_pub != self.sign_public()
            || fields.node_id == 0
        {
            return Err(StateError::Certificate);
        }
        let newest = self.newest()?;
        if let Some((held, held_bytes)) = &newest {
            if held_bytes == bytes {
                return Ok(());
            }
            if fields.generation <= held.fields().generation {
                return Err(StateError::Certificate);
            }
        }
        let name = if newest.is_some() && self.plane()?.is_active() {
            RENEWED
        } else {
            CERTIFICATE
        };
        Ok(write(&self.dir, name, bytes)?)
    }

    fn identity_of(
        &self,
        certificate: &Certificate,
        bytes: Vec<u8>,
    ) -> Result<LocalIdentity, StateError> {
        let fields = certificate.fields();
        let node_id = NonZeroU32::new(fields.node_id).ok_or(StateError::Damaged(CERTIFICATE))?;
        Ok(LocalIdentity {
            node_id,
            network_id: fields.network_id,
            current: LocalKey {
                secret: self.secret(),
                certificate: bytes,
            },
            previous: None,
        })
    }

    /// What a [`mesh_native_host::Host`] is opened as, once there is a
    /// certificate.
    pub fn identity(&self) -> Result<Option<LocalIdentity>, StateError> {
        self.certificate(CERTIFICATE)?
            .map(|(certificate, bytes)| self.identity_of(&certificate, bytes))
            .transpose()
    }

    /// The renewed identity for [`mesh_native_host::Host::stage_identity`],
    /// after [`Self::set_certificate`] and again after every start.
    pub fn renewed_identity(&self) -> Result<Option<LocalIdentity>, StateError> {
        self.renewed()?
            .map(|(certificate, bytes)| self.identity_of(&certificate, bytes))
            .transpose()
    }

    /// Records [`mesh_native_host::HostOutput::IdentitySwitched`]: the renewed
    /// certificate of this generation is the one in use.
    pub fn identity_switched(&self, generation: u32) -> Result<(), StateError> {
        let Some((certificate, bytes)) = self.renewed()? else {
            return Ok(());
        };
        if certificate.fields().generation != generation {
            return Ok(());
        }
        write(&self.dir, CERTIFICATE, &bytes)?;
        // One that stays is no newer and therefore ignored.
        let _ = std::fs::remove_file(self.dir.join(RENEWED));
        Ok(())
    }

    /// The signed enrollment or renewal request (§2.9) for the generation
    /// after the newest held one, under the pinned CA. `ts` is as in
    /// [`EnrollRequest`].
    pub fn request(
        &self,
        parameters: &EnrollParameters,
        instance_id: &str,
        ts: u64,
    ) -> Result<Vec<u8>, StateError> {
        let pinned = self.pinned()?.map(|(network, _)| network);
        if pinned != Some(parameters.network_id) {
            return Err(StateError::Pinned);
        }
        let held = self
            .newest()?
            .map(|(certificate, _)| certificate.fields().generation);
        let renewal = parameters.credential_id == [0; 16];
        let held = match held {
            Some(_) if !renewal => return Err(StateError::IdentityReset),
            None if renewal => return Err(StateError::IdentityLost),
            held => held.unwrap_or(0),
        };
        let request = EnrollRequest {
            instance_id,
            static_pub: self.static_public(),
            sign_pub: self.sign_public(),
            requested_generation: held.checked_add(1).ok_or(StateError::Certificate)?,
            ts,
        };
        let sign = |message: &[u8]| self.sign(message);
        let signer: Signer<'_> = &sign;
        enroll_request(parameters, &request, signer, None).ok_or(StateError::Certificate)
    }

    /// The plane the network ran on when last stored. A network that stored it
    /// as native never starts on the compatibility plane until the control
    /// plane says `off` (§13.9).
    pub fn plane(&self) -> Result<PlaneSelection, StateError> {
        match read(&self.dir, PLANE)?.as_deref() {
            // It is stored before the native plane first runs.
            None if any(&self.dir, &trust::RUNNING)? => Err(StateError::Damaged(PLANE)),
            None | Some(PLANE_COMPAT) => Ok(PlaneSelection::restore(false)),
            Some(PLANE_ACTIVE) => Ok(PlaneSelection::restore(true)),
            Some(_) => Err(StateError::Damaged(PLANE)),
        }
    }

    pub fn save_plane(&self, selection: &PlaneSelection) -> Result<(), StateError> {
        let bytes = if selection.is_active() {
            PLANE_ACTIVE
        } else {
            PLANE_COMPAT
        };
        Ok(write(&self.dir, PLANE, bytes)?)
    }
}

#[cfg(test)]
mod tests;
