//! The host-wide mesh lock (recheck of spec #357, Y2), shared by the
//! external bridge and the Linux subnet router (spec §15.12 item 9,
//! `docs/architecture/mesh-module.md`).
//!
//! Bridge tables are host-wide, and the start-up cleanup deletes every one
//! carrying our mark. A second node program on the same host would delete
//! the first one's tables without either noticing, so a node takes this
//! lock before its start-up cleanup and holds it while it runs. A node that
//! cannot take it does not declare [`crate::FEATURE`], does not clean up
//! and raises [`LOCK_HELD_ALERT`].
//!
//! The lock is `flock` on [`LOCK_NAME`] in the host directory
//! ([`crate::hostdir`]); the kernel releases it when the process ends, so a
//! crash leaves no stale lock. A host directory that is not fit counts as
//! "cannot take the lock" ([`crate::hostdir::cannot_take`]).
//!
//! Compatibility with the versions before the host directory (legacy paths
//! read through 0.4.x, removed in 0.5.0): the old bare lock file
//! [`crate::hostdir::legacy_lock_path`] is taken after the new lock, and holding needs
//! both, so an older node and a newer one still exclude each other. When the
//! old file does not exist and this process may not or cannot create it
//! (root in a host directory of a non-root user never creates it; a process
//! that is not root gets `EACCES` in `/run`), only the new lock is used. An
//! old file that exists but cannot be opened is "cannot take the lock".
//!
//! Every way of not getting the lock is `WouldBlock` (another process holds
//! it) or [`crate::hostdir::refused`] with the reason, never a plain error,
//! so that callers always raise `*_lock_held` with the reason as detail: a
//! lock file that belongs to another user (`EACCES`), a link in its place,
//! a failing `flock`. A root process that creates the lock file in a
//! directory of a service user hands it over to that user
//! ([`crate::hostdir::judge_owner`]), so root taking and releasing the lock
//! never locks the service user out.

use std::io;
use std::time::Duration;

pub use crate::hostdir::{
    legacy_lock_path, legacy_mark_path, HostDir, LEGACY_LOCK_NAME, LEGACY_MARK_NAME, LOCK_NAME,
    MARK_NAME,
};

/// Where the lock lives, for messages: [`LOCK_NAME`] in
/// [`crate::hostdir::host_dir_path`].
pub fn lock_path() -> std::path::PathBuf {
    crate::hostdir::host_dir_path().join(LOCK_NAME)
}

/// Says bridge tables may be installed on this host: written before a
/// node program installs its first bridge, removed once a cleanup removed
/// every table carrying our mark. Host-wide and under `/run` (`/var/run`
/// where there is no `/run`) like the tables themselves, so both go at
/// reboot, and any node program that sees it (bridges on or off, whatever
/// its state directory) cleans up under the lock before it brings up a mesh
/// interface whose name a left table might still match. For messages:
/// [`MARK_NAME`] in the host directory.
pub fn active_mark_path() -> std::path::PathBuf {
    crate::hostdir::host_dir_path().join(MARK_NAME)
}

/// How often the host lock is tried at start-up, and how long apart: a
/// node program with bridges off holds it only for its start-up cleanup,
/// so a second program starting at the same moment waits that long rather
/// than run its whole life without the lock (recheck of #395, R1).
pub const LOCK_ATTEMPTS: u32 = 10;
/// See [`LOCK_ATTEMPTS`].
pub const LOCK_RETRY: Duration = Duration::from_millis(200);

/// Raised when another process holds the lock, or the host directory is
/// not fit.
pub const LOCK_HELD_ALERT: &str = "external_bridge_lock_held";

/// Held while it lives; dropping it releases the lock.
#[derive(Debug)]
pub struct HostLock {
    /// The new lock first, then the old one when it applies.
    #[cfg(target_os = "linux")]
    _files: Vec<std::fs::File>,
}

#[cfg(target_os = "linux")]
fn flock(file: &std::fs::File, name: &str) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: `file` owns a valid descriptor for this call.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!("{name} is held by another process"),
            ));
        }
        return Err(crate::hostdir::refused(format!(
            "{name} cannot be locked: {error}"
        )));
    }
    Ok(())
}

impl HostLock {
    /// Takes the lock in `dir` without waiting: the new lock, then the old
    /// one. `WouldBlock` means another process holds one of them; an error
    /// for which [`crate::hostdir::cannot_take`] is true means the host
    /// directory, the lock file or the old lock file is not fit. Not
    /// supported outside
    /// Linux.
    #[cfg(target_os = "linux")]
    pub fn acquire(dir: &HostDir) -> io::Result<Self> {
        let new = dir
            .open_file(LOCK_NAME, crate::hostdir::Access::Lock)
            .map_err(|error| {
                if crate::hostdir::cannot_take(&error) {
                    error
                } else {
                    // Another user's file (`EACCES`), a link, a full disk:
                    // whatever the cause, the reason goes into the alert.
                    crate::hostdir::refused(format!("{}: {error}", dir.lock_path().display()))
                }
            })?;
        flock(&new, &dir.lock_path().display().to_string())?;
        let mut files = vec![new];
        if let Some(old) = dir.legacy_lock_file()? {
            let name = dir
                .legacy()
                .map_or_else(String::new, |legacy| legacy.lock.display().to_string());
            flock(&old, &name)?;
            files.push(old);
        }
        Ok(Self { _files: files })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn acquire(_dir: &HostDir) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the external bridge runs on Linux only",
        ))
    }
}

/// Takes the lock in `dir`, waiting for a holder that is about to let go:
/// [`HostLock::acquire`] up to [`LOCK_ATTEMPTS`] times, [`LOCK_RETRY`]
/// apart, retrying only on `WouldBlock`.
pub fn acquire_waiting(dir: &HostDir) -> io::Result<HostLock> {
    let mut attempt = 1;
    loop {
        match HostLock::acquire(dir) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock && attempt < LOCK_ATTEMPTS => {
                attempt += 1;
                std::thread::sleep(LOCK_RETRY);
            }
            result => return result,
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::hostdir::tests::private_dir;
    use crate::hostdir::{cannot_take, Legacy};

    #[test]
    fn a_second_holder_is_refused_until_the_first_lets_go() {
        let path = private_dir("lock");
        let dir = HostDir::at(&path);
        let first = HostLock::acquire(&dir).unwrap();
        // flock locks belong to the open file, so a second open in the same
        // process conflicts just as another process would.
        let second = HostLock::acquire(&dir).unwrap_err();
        assert_eq!(second.kind(), io::ErrorKind::WouldBlock);
        assert!(cannot_take(&second));
        drop(first);
        let again = HostLock::acquire(&dir).unwrap();
        drop(again);
        std::fs::remove_dir_all(&path).unwrap();
    }

    fn legacy_of(path: &std::path::Path) -> Legacy {
        Legacy {
            lock: path.join("old.lock"),
            mark: path.join("old-mark"),
        }
    }

    #[test]
    fn holding_needs_the_new_lock_then_the_old_one() {
        let path = private_dir("legacy-order");
        let dir = HostDir::at(&path).with_legacy(legacy_of(&path));
        // The old lock exists and another process (an older node) holds it.
        let old = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.join("old.lock"))
            .unwrap();
        flock(&old, "old").unwrap();
        let error = HostLock::acquire(&dir).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert!(error.to_string().contains("old.lock"), "{error}");
        // The new lock was not kept: it is free again once the old goes.
        drop(old);
        let held = HostLock::acquire(&dir).unwrap();
        // While both are held, neither a new nor an old holder gets in.
        let plain = HostDir::at(&path);
        assert_eq!(
            HostLock::acquire(&plain).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(held);
        std::fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn an_old_lock_that_cannot_be_opened_is_cannot_take() {
        let path = private_dir("legacy-bad");
        // A directory where the old lock should be: it exists, is no
        // regular file and cannot be locked.
        let legacy = legacy_of(&path);
        std::fs::create_dir(&legacy.lock).unwrap();
        let dir = HostDir::at(&path).with_legacy(legacy);
        let error = HostLock::acquire(&dir).unwrap_err();
        assert!(cannot_take(&error), "{error}");
        assert!(error.to_string().contains("old.lock"), "{error}");
        std::fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn a_missing_old_lock_that_may_not_be_created_leaves_only_the_new_one() {
        // Root can create it; only a user that cannot checks the fallback.
        // SAFETY: `geteuid` has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let path = private_dir("legacy-missing");
        let legacy = Legacy {
            lock: "/anixops-no-such-lock".into(),
            mark: path.join("old-mark"),
        };
        let dir = HostDir::at(&path).with_legacy(legacy);
        let held = HostLock::acquire(&dir).unwrap();
        drop(held);
        std::fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn a_lock_file_that_cannot_be_opened_is_cannot_take_with_the_path() {
        use std::os::unix::fs::PermissionsExt;
        // Root opens anything.
        // SAFETY: `geteuid` has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let path = private_dir("lock-eacces");
        std::fs::write(path.join(LOCK_NAME), "").unwrap();
        std::fs::set_permissions(path.join(LOCK_NAME), std::fs::Permissions::from_mode(0o000))
            .unwrap();
        let error = HostLock::acquire(&HostDir::at(&path)).unwrap_err();
        assert!(cannot_take(&error), "{error}");
        assert!(error.to_string().contains(LOCK_NAME), "{error}");
        std::fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn a_link_in_place_of_the_lock_is_cannot_take() {
        let path = private_dir("lock-link");
        std::os::unix::fs::symlink("/etc/passwd", path.join(LOCK_NAME)).unwrap();
        let error = HostLock::acquire(&HostDir::at(&path)).unwrap_err();
        assert!(cannot_take(&error), "{error}");
        std::fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn the_lock_root_took_and_released_is_the_service_users() {
        use std::os::unix::fs::MetadataExt;
        // The service user cannot be simulated without changing user, so
        // this checks what decides it: the file belongs to the directory's
        // owner, mode 0600, and root can take it again.
        // SAFETY: `geteuid` has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        // CI greps for this line to prove the root branch ran.
        eprintln!("root branch: the_lock_root_took_and_released_is_the_service_users");
        const SERVICE: u32 = 65534;
        let path = private_dir("lock-root");
        std::os::unix::fs::chown(&path, Some(SERVICE), Some(SERVICE)).unwrap();
        // The old lock is not created by root here.
        let legacy = legacy_of(&path);
        let dir = HostDir::at(&path).with_legacy(legacy.clone());
        let held = HostLock::acquire(&dir).unwrap();
        drop(held);
        let meta = std::fs::metadata(path.join(LOCK_NAME)).unwrap();
        assert_eq!((meta.uid(), meta.gid()), (SERVICE, SERVICE));
        assert!(!legacy.lock.exists(), "root must not create the old lock");
        drop(HostLock::acquire(&dir).unwrap());
        std::fs::remove_dir_all(&path).unwrap();
    }
}
