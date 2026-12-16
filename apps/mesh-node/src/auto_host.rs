//! Automatic addresses on a standalone node (spec section 15.10.3): where
//! the saved address is kept, and how the interface follows the address the
//! kernel installs. Only IPv4 on Linux is supported; other hosts refuse such
//! a configuration, and so does a build without the
//! `outbound-mesh/profile-auto-address` feature (`MeshConfig::validate_host`).

use std::borrow::Cow;
use std::path::{Path, PathBuf};

use outbound_mesh::driver::Snapshot;
use outbound_mesh::profile_address::{Reason, Status};
use outbound_mesh::status::{FailureCode, ManagedNetworkStatus};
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
    prepare_in(settings, state_dir(config))
}

fn prepare_in(settings: &mut MeshSettings, dir: PathBuf) -> Result<(), Failure> {
    let Some(auto) = settings.auto_address.as_mut() else {
        return Ok(());
    };
    if !cfg!(target_os = "linux") || auto.v6.is_some() {
        return Err(Failure::Config(
            "an automatic address is supported for IPv4 on Linux only".into(),
        ));
    }
    outbound_mesh::profile_address::ensure_private(&dir)
        .map_err(|error| Failure::Other(format!("{}: {error}", dir.display())))?;
    auto.state_dir = Some(dir);
    Ok(())
}

/// The settings a managed network (`PUT /v1/mesh`) starts with: a network
/// with an automatic address gets its private state directory `dir`, made
/// here, in a copy; the instance keeps the requested settings, so that a
/// later apply compares against what was asked for. Any other network runs
/// with its settings as they are. The refusal is the network's start failure.
pub fn for_managed<'a>(
    settings: &'a MeshSettings,
    dir: &Path,
) -> Result<Cow<'a, MeshSettings>, (FailureCode, String)> {
    if settings.auto_address.is_none() {
        return Ok(Cow::Borrowed(settings));
    }
    let mut prepared = settings.clone();
    prepare_in(&mut prepared, dir.to_path_buf())
        .map_err(|failure| (FailureCode::StartRefused, failure.detail().to_owned()))?;
    Ok(Cow::Owned(prepared))
}

/// The interface's address families of a managed network.
pub fn interface_addresses(
    settings: &MeshSettings,
) -> Result<crate::tun::InterfaceAddresses, (FailureCode, String)> {
    crate::tun::addresses(
        settings.address.address(),
        settings.address.prefix(),
        settings
            .address_v6
            .map(|address| (address.address(), address.prefix())),
    )
    .ok_or_else(|| {
        (
            FailureCode::StartRefused,
            "virtual address families are wrong".to_owned(),
        )
    })
}

/// What `GET /v1/mesh` adds for a running network with an automatic
/// address: the address the node installed now (none until then, and again
/// when it withdraws it) and how far the acquisition is. A network that
/// reports nothing yet is waiting for its initial sync.
pub fn report(status: &mut ManagedNetworkStatus, settings: &MeshSettings, snapshot: &Snapshot) {
    let Some(auto) = &settings.auto_address else {
        return;
    };
    if auto.v4.is_some() {
        status.address = snapshot
            .own_networks
            .iter()
            .find(|net| net.is_ipv4())
            .copied();
    }
    status.address_acquisition = Some(snapshot.address_acquisition.unwrap_or(Status::Acquiring {
        reason: Reason::InitialSync,
    }));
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
    fn a_managed_network_with_a_fixed_address_runs_as_asked() {
        let settings = crate::serve::settings_from_json(&text("10.144.144.5/24")).unwrap();
        let prepared = for_managed(&settings, Path::new("/nonexistent/addr")).unwrap();
        assert!(matches!(prepared, Cow::Borrowed(_)));
        let mut status = ManagedNetworkStatus::stopped("mesh-cn", "");
        status.address = Some(settings.address);
        report(&mut status, &settings, &Snapshot::default());
        assert_eq!(status.address, Some(settings.address));
        assert!(status.address_acquisition.is_none());
    }

    /// Needs a build that accepts the empty address.
    #[cfg(feature = "profile-auto-address")]
    #[test]
    fn a_managed_automatic_network_gets_a_private_directory_and_reports_its_address() {
        let settings = crate::serve::settings_from_json(&text("")).unwrap();
        let dir = std::env::temp_dir().join(format!("auto-managed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = dir.join("addr").join("office");
        let prepared = for_managed(&settings, &state);
        if !cfg!(target_os = "linux") {
            assert_eq!(
                prepared.err().map(|error| error.0),
                Some(FailureCode::StartRefused)
            );
            return;
        }
        let prepared = prepared.unwrap();
        assert_eq!(
            prepared.auto_address.as_ref().unwrap().state_dir.as_deref(),
            Some(state.as_path())
        );
        assert!(state.is_dir());
        // The requested settings stay as they were.
        assert!(settings.auto_address.as_ref().unwrap().state_dir.is_none());
        std::fs::remove_dir_all(&dir).unwrap();

        let mut status = ManagedNetworkStatus::stopped("mesh-cn", "");
        report(&mut status, &settings, &Snapshot::default());
        assert_eq!(status.address, None);
        assert_eq!(
            status.address_acquisition,
            Some(Status::Acquiring {
                reason: Reason::InitialSync
            })
        );
        let installed = IpNet::parse("10.144.144.7/24").unwrap();
        let snapshot = Snapshot {
            own_networks: vec![installed],
            address_acquisition: Some(Status::Ready),
            ..Snapshot::default()
        };
        report(&mut status, &settings, &snapshot);
        assert_eq!(status.address, Some(installed));
        assert_eq!(status.address_acquisition, Some(Status::Ready));
    }

    /// Needs a build that accepts the empty address.
    #[cfg(all(feature = "profile-auto-address", unix))]
    #[test]
    fn a_state_directory_that_is_not_private_refuses_the_network() {
        use std::os::unix::fs::PermissionsExt;

        let settings = crate::serve::settings_from_json(&text("")).unwrap();
        let dir = std::env::temp_dir().join(format!("auto-open-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let refused = for_managed(&settings, &dir).err().unwrap();
        assert_eq!(refused.0, FailureCode::StartRefused);
        assert!(!refused.1.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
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
}
