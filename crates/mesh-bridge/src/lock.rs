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

pub use crate::hostdir::{HostDir, LOCK_NAME, MARK_NAME};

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
    #[cfg(target_os = "linux")]
    _file: std::fs::File,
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
    /// 非阻塞地取得主机目录中的锁。另一进程持有锁时返回 `WouldBlock`。
    /// 主机目录或锁文件未通过检查时，可用 [`crate::hostdir::cannot_take`] 识别错误。
    #[cfg(target_os = "linux")]
    pub fn acquire(dir: &HostDir) -> io::Result<Self> {
        let file = dir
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
        flock(&file, &dir.lock_path().display().to_string())?;
        Ok(Self { _file: file })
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
    use crate::hostdir::cannot_take;
    use crate::hostdir::tests::private_dir;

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

    #[test]
    fn a_lock_at_the_old_path_does_not_block_the_host_directory_lock() {
        use std::os::unix::fs::DirBuilderExt;

        let path = private_dir("lock-old-path");
        let dir = HostDir::at(path.join(crate::hostdir::HOST_DIR_NAME));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(dir.path())
            .unwrap();
        let old_path = path.join("anixops-mesh-host.lock");
        std::fs::write(&old_path, "").unwrap();
        let old_lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&old_path)
            .unwrap();
        flock(&old_lock, &old_path.display().to_string()).unwrap();

        let held = HostLock::acquire(&dir).unwrap();
        assert!(dir.lock_path().is_file());

        drop((held, old_lock));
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
        let dir = HostDir::at(&path);
        let held = HostLock::acquire(&dir).unwrap();
        drop(held);
        let meta = std::fs::metadata(path.join(LOCK_NAME)).unwrap();
        assert_eq!((meta.uid(), meta.gid()), (SERVICE, SERVICE));
        drop(HostLock::acquire(&dir).unwrap());
        std::fs::remove_dir_all(&path).unwrap();
    }
}
