//! Automatic addresses on a standalone node (spec section 15.10.3): where
//! the saved address is kept, and how the interface follows the address the
//! kernel installs. Only IPv4 on Linux is supported; other hosts refuse such
//! a configuration, and so does a build without the
//! `outbound-mesh/profile-auto-address` feature (`MeshConfig::validate_host`).

use std::io;
use std::path::{Path, PathBuf};

use outbound_mesh::driver::Snapshot;
use outbound_mesh::{IpNet, MeshSettings};

use crate::serve::Failure;
use crate::tun::Tun;

/// The private directory of the saved address: next to the configuration,
/// like the static key (`<configuration>.addr`).
pub fn state_dir(config: &Path) -> PathBuf {
    let mut name = config.file_name().unwrap_or_default().to_os_string();
    name.push(".addr");
    config.with_file_name(name)
}

/// Gives a configuration with an automatic address its state directory;
/// any other configuration is left as it is.
pub fn prepare(settings: &mut MeshSettings, config: &Path) -> Result<(), Failure> {
    let Some(auto) = settings.auto_address.as_mut() else {
        return Ok(());
    };
    if !cfg!(target_os = "linux") || auto.v6.is_some() {
        return Err(Failure::Config(
            "an automatic address is supported for IPv4 on Linux only".into(),
        ));
    }
    let dir = state_dir(config);
    create_private(&dir)
        .and_then(|()| check_private(&dir))
        .map_err(|error| Failure::Other(format!("{}: {error}", dir.display())))?;
    auto.state_dir = Some(dir);
    Ok(())
}

#[cfg(unix)]
fn create_private(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

/// The directory must be a real one (no symbolic link), owned by this user
/// and closed to everyone else.
#[cfg(unix)]
fn check_private(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = std::fs::symlink_metadata(dir)?;
    if !meta.is_dir() {
        return Err(io::Error::other("not a plain directory"));
    }
    // SAFETY: geteuid has no preconditions and cannot fail.
    if meta.uid() != unsafe { libc::geteuid() } {
        return Err(io::Error::other("not owned by the node's user"));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::other(
            "must not be accessible to others (mode 0700)",
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_private(_dir: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(not(unix))]
fn create_private(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)
}

/// Makes the interface carry the address the node installed, or none while
/// it has withdrawn it. Only an automatic address moves after startup (a
/// fixed one is set once), so a node with a fixed address never follows.
pub struct Follower {
    enabled: bool,
    /// What the interface carries now.
    applied: Option<IpNet>,
}

impl Follower {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            applied: None,
        }
    }

    #[cfg(target_os = "linux")]
    pub fn follow(&mut self, device: &Tun, snapshot: &Snapshot) {
        use std::net::IpAddr;

        if !self.enabled {
            return;
        }
        let wanted = snapshot
            .own_networks
            .iter()
            .find(|net| net.is_ipv4())
            .copied();
        if wanted == self.applied {
            return;
        }
        let address = wanted.and_then(|net| match net.address() {
            IpAddr::V4(address) => Some((address, net.prefix())),
            IpAddr::V6(_) => None,
        });
        match device.set_ipv4(address) {
            Ok(()) => self.applied = wanted,
            Err(error) => crate::serve::warn("address", &error.to_string()),
        }
    }

    /// Other hosts never run an automatic address (see [`prepare`]).
    #[cfg(not(target_os = "linux"))]
    pub fn follow(&mut self, _device: &Tun, _snapshot: &Snapshot) {
        let _ = (self.enabled, &self.applied);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(address: &str) -> String {
        serde_json::json!({
            "config_version": 1,
            "network": { "name": "office", "secret": "s3cret", "kind": "legacy" },
            "node": { "address": address, "role": "full", "instance_id": "device-1" },
            "peers": [{ "server": "peer.example", "port": 40000 }],
        })
        .to_string()
    }

    #[test]
    fn the_state_directory_is_next_to_the_configuration() {
        assert_eq!(
            state_dir(Path::new("/etc/mesh/office.json")),
            Path::new("/etc/mesh/office.json.addr")
        );
    }

    #[test]
    fn a_fixed_address_needs_no_state_directory() {
        let mut settings = crate::serve::settings_from_json(&text("10.144.144.5/24")).unwrap();
        prepare(&mut settings, Path::new("/nonexistent/office.json")).unwrap();
        assert!(settings.auto_address.is_none());
    }

    #[test]
    fn an_automatic_address_follows_the_release_gate() {
        let dir = std::env::temp_dir().join(format!("auto-host-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("office.json");
        match crate::serve::settings_from_json(&text("")) {
            // A release build refuses the empty address.
            Err(_) => {
                #[cfg(feature = "profile-auto-address")]
                panic!("a build with the auto-address profile must accept the empty address");
            }
            Ok(mut settings) if cfg!(target_os = "linux") => {
                prepare(&mut settings, &config).unwrap();
                let auto = settings.auto_address.unwrap();
                assert_eq!(
                    auto.state_dir.as_deref(),
                    Some(state_dir(&config).as_path())
                );
                assert!(state_dir(&config).is_dir());
            }
            Ok(mut settings) => assert!(prepare(&mut settings, &config).is_err()),
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_state_directory_must_be_private_and_not_a_link() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = std::env::temp_dir().join(format!("auto-host-dir-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let open = dir.join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(check_private(&open).is_err());
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(check_private(&open).is_ok());
        let link = dir.join("link");
        symlink(&open, &link).unwrap();
        assert!(check_private(&link).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
