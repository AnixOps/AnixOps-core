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

use std::fmt;
use std::io::{self, Write};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use mesh_native_core::asymmetric::X25519Secret;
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
/// The network ID, then the hash of the CA key.
const PIN: &str = "pin";
const CERTIFICATE: &str = "certificate";
const PLANE: &str = "plane";
const PLANE_ACTIVE: &[u8] = b"active";
const PLANE_COMPAT: &[u8] = b"compat";

#[derive(Debug)]
pub enum StateError {
    Io(io::Error),
    /// The named record is there and not understood, or is missing although
    /// others depend on it.
    Damaged(&'static str),
    /// The enrollment names another network or CA than the pinned one.
    Pinned,
    /// The certificate is not for this node's keys and network, or is older
    /// than the held one.
    Certificate,
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "native mesh state: {error}"),
            Self::Damaged(name) => write!(f, "native mesh state: {name} is damaged"),
            Self::Pinned => f.write_str("native mesh state: another network or CA is pinned"),
            Self::Certificate => f.write_str("native mesh state: certificate refused"),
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

/// Replaces a record whole and durably: a temporary file renamed over it.
fn write(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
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
        Ok(())
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written
}

fn create_dir(dir: &Path) -> io::Result<()> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

/// The stored keys, made on first use.
fn keys(dir: &Path) -> Result<Zeroizing<Vec<u8>>, StateError> {
    if let Some(bytes) = read(dir, KEYS)? {
        return Ok(Zeroizing::new(bytes));
    }
    // A certificate or an active plane without keys: someone removed them.
    if read(dir, CERTIFICATE)?.is_some() || read(dir, PLANE)?.is_some() {
        return Err(StateError::Damaged(KEYS));
    }
    let mut bytes = Zeroizing::new(vec![0; 64]);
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

    /// The pinned network and CA key hash.
    fn pinned(&self) -> Result<Option<([u8; 16], [u8; 32])>, StateError> {
        let Some(bytes) = read(&self.dir, PIN)? else {
            return Ok(None);
        };
        let split = || -> Option<([u8; 16], [u8; 32])> {
            let network: [u8; 16] = bytes.get(..16)?.try_into().ok()?;
            let ca: [u8; 32] = bytes.get(16..)?.try_into().ok()?;
            Some((network, ca))
        };
        split().map(Some).ok_or(StateError::Damaged(PIN))
    }

    /// Pins the network CA on first use; later enrollment parameters must
    /// name the same network and CA.
    pub fn pin(&self, enrollment: &Enrollment) -> Result<(), StateError> {
        let named = (enrollment.network_id, enrollment.ca_key_hash);
        match self.pinned()? {
            Some(held) if held == named => Ok(()),
            Some(_) => Err(StateError::Pinned),
            None => {
                let bytes = [&named.0[..], &named.1[..]].concat();
                Ok(write(&self.dir, PIN, &bytes)?)
            }
        }
    }

    /// The held certificate, decoded, with its bytes.
    fn held(&self) -> Result<Option<(Certificate, Vec<u8>)>, StateError> {
        let Some(bytes) = read(&self.dir, CERTIFICATE)? else {
            return Ok(None);
        };
        let certificate =
            Certificate::decode(&bytes).map_err(|_| StateError::Damaged(CERTIFICATE))?;
        Ok(Some((certificate, bytes)))
    }

    /// Takes a certificate the control plane delivered. The graph, not this,
    /// says when it is used (§2.6).
    pub fn set_certificate(&self, bytes: &[u8]) -> Result<(), StateError> {
        let certificate = Certificate::decode(bytes).map_err(|_| StateError::Certificate)?;
        let fields = certificate.fields();
        let pinned = self.pinned()?.map(|(network, _)| network);
        let older = self
            .held()?
            .is_some_and(|(held, _)| fields.generation < held.fields().generation);
        if pinned != Some(fields.network_id)
            || fields.static_pub != self.static_public()
            || fields.sign_pub != self.sign_public()
            || fields.node_id == 0
            || older
        {
            return Err(StateError::Certificate);
        }
        Ok(write(&self.dir, CERTIFICATE, bytes)?)
    }

    /// What a [`mesh_native_host::Host`] runs as, once there is a certificate.
    pub fn identity(&self) -> Result<Option<LocalIdentity>, StateError> {
        let Some((certificate, bytes)) = self.held()? else {
            return Ok(None);
        };
        let fields = certificate.fields();
        let node_id = NonZeroU32::new(fields.node_id).ok_or(StateError::Damaged(CERTIFICATE))?;
        Ok(Some(LocalIdentity {
            node_id,
            network_id: fields.network_id,
            current: LocalKey {
                secret: self.secret(),
                certificate: bytes,
            },
            previous: None,
        }))
    }

    /// The signed enrollment or renewal request (§2.9) for the generation
    /// after the held one. `ts` is as in [`EnrollRequest`].
    pub fn request(
        &self,
        parameters: &EnrollParameters,
        instance_id: &str,
        ts: u64,
    ) -> Result<Vec<u8>, StateError> {
        let pinned = self.pinned()?.map(|(network, _)| network);
        if pinned.is_some_and(|network| network != parameters.network_id) {
            return Err(StateError::Pinned);
        }
        let held = self
            .held()?
            .map_or(0, |(certificate, _)| certificate.fields().generation);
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
