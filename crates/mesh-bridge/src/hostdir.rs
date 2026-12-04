//! The host directory (spec §15.12 item 9, "主机目录"): the one place the
//! host-wide lock and the active mark live.
//!
//! Both used to be bare files in `/run`, where any local user could have
//! planted a link or a file of their own. They now sit in a directory that
//! only this program's user (or root) may write:
//!
//! - The OpenWrt init script pre-creates it as root, mode 0700, owned by
//!   the service user. On other Linux a root process creates it itself
//!   (0700, owned by root). A process that is not root never creates it;
//!   a missing directory then counts as "cannot take the lock".
//! - It is opened with `O_NOFOLLOW | O_DIRECTORY` and checked with `fstat`
//!   on the open descriptor: a directory, not writable by group or others,
//!   owned by this process's effective user, unless that is root. Anything
//!   else counts as "cannot take the lock", with the reason as the alert
//!   detail ([`refused`], [`cannot_take`]).
//! - Every file inside is reached through that descriptor (`openat`,
//!   `unlinkat`, `fstatat`) with `O_NOFOLLOW` and must be a regular file
//!   with exactly one link, owned by this process's effective user or by the
//!   directory's owner. Nothing is truncated before those checks passed (no
//!   `O_TRUNC`), so a link the directory's owner planted to some other file
//!   of root's changes nothing.
//! - A root process that creates a file in a directory owned by someone
//!   else hands the new file to that owner (`fchown` to the directory's uid
//!   and gid), so that the service user of an OpenWrt host can open what
//!   root made. A file root left behind earlier is handed over the same way.
//!   See [`judge_owner`].
//!
//! Compatibility with the versions before the host directory (legacy paths
//! read through 0.4.x, removed in 0.5.0): the old bare files
//! [`legacy_lock_path`] and [`legacy_mark_path`] are still honoured, see
//! [`Legacy`]. Root does not create the old lock when the host directory
//! belongs to someone else ([`legacy_create_allowed`]).
//!
//! The directory is opened on first use, not when a [`HostDir`] is made, so
//! a node program that never needs the host (bridges off, no mark, no
//! router) touches nothing.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
use std::sync::{Arc, Mutex};

/// The host directory's name, under [`run_base`].
pub const HOST_DIR_NAME: &str = "anixops-mesh-host";
/// The lock file inside the host directory.
pub const LOCK_NAME: &str = "host.lock";
/// The active mark inside the host directory.
pub const MARK_NAME: &str = "bridge-active";
/// The name of the lock of the versions before the host directory, under
/// [`run_base`], still taken after the new one (legacy paths read through
/// 0.4.x, removed in 0.5.0).
pub const LEGACY_LOCK_NAME: &str = "anixops-mesh-host.lock";
/// The name of the active mark of the versions before the host directory,
/// under [`run_base`], still treated as a leftover (legacy paths read through
/// 0.4.x, removed in 0.5.0).
pub const LEGACY_MARK_NAME: &str = "anixops-mesh-bridge-active";

/// The runtime base directory, as a pure rule: `/run` when it is a directory,
/// otherwise `/var/run` (OpenWrt has no `/run`; `/var` is a link to `/tmp`
/// and `/var/run` is on tmpfs).
pub fn run_base_for(run_is_dir: bool) -> &'static Path {
    Path::new(if run_is_dir { "/run" } else { "/var/run" })
}

/// The runtime base directory of this machine: `/run` when it is a directory
/// (a link to one counts), otherwise `/var/run`.
pub fn run_base() -> PathBuf {
    let run_is_dir = std::fs::metadata("/run").is_ok_and(|meta| meta.is_dir());
    run_base_for(run_is_dir).to_path_buf()
}

/// The host directory of this machine: [`HOST_DIR_NAME`] under [`run_base`].
pub fn host_dir_path() -> PathBuf {
    run_base().join(HOST_DIR_NAME)
}

/// The old bare lock file of this machine: [`LEGACY_LOCK_NAME`] under
/// [`run_base`].
pub fn legacy_lock_path() -> PathBuf {
    run_base().join(LEGACY_LOCK_NAME)
}

/// The old bare active mark of this machine: [`LEGACY_MARK_NAME`] under
/// [`run_base`].
pub fn legacy_mark_path() -> PathBuf {
    run_base().join(LEGACY_MARK_NAME)
}

/// The reason this process cannot take the host lock; carried inside an
/// [`io::Error`] so that callers tell it from a plain failure.
#[derive(Debug)]
struct Unavailable(String);

impl fmt::Display for Unavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Unavailable {}

/// An error that counts as "cannot take the lock" (spec §15.12 item 9):
/// the message is the alert detail.
pub fn refused(reason: impl Into<String>) -> io::Error {
    io::Error::other(Unavailable(reason.into()))
}

/// Whether `error` means "cannot take the lock": another process holds it
/// (`WouldBlock`), or the host directory or the old lock file is not fit
/// ([`refused`]).
pub fn cannot_take(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::WouldBlock
        || error
            .get_ref()
            .is_some_and(|inner| inner.is::<Unavailable>())
}

/// How a file in the host directory is opened. Always without following a
/// link, mode 0600 when created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Read only; the file must exist.
    Read,
    /// Write, create when missing, truncate (after the file passed the
    /// checks; never through `O_TRUNC`).
    Replace,
    /// Write, create when missing, keep the content.
    Touch,
    /// Read and write, create when missing, keep the content (the lock).
    Lock,
}

/// The files the versions before the host directory used, taken along until
/// 0.5.0 removes them.
#[derive(Clone, Debug)]
pub struct Legacy {
    /// The old lock: taken after the new one; holding needs both.
    pub lock: PathBuf,
    /// The old mark: a leftover to clean up, deleted after a successful
    /// cleanup.
    pub mark: PathBuf,
}

impl Legacy {
    /// [`legacy_lock_path`] and [`legacy_mark_path`].
    pub fn host() -> Self {
        let base = run_base();
        Self {
            lock: base.join(LEGACY_LOCK_NAME),
            mark: base.join(LEGACY_MARK_NAME),
        }
    }
}

/// The host directory, opened and checked on first use.
#[derive(Debug)]
pub struct HostDir {
    path: PathBuf,
    legacy: Option<Legacy>,
    /// The checked descriptor, once opened; a failure is not remembered.
    #[cfg(target_os = "linux")]
    opened: Mutex<Option<Arc<std::os::fd::OwnedFd>>>,
}

impl HostDir {
    /// The host's directory [`host_dir_path`], with the legacy files.
    pub fn host() -> Self {
        Self::at(host_dir_path()).with_legacy(Legacy::host())
    }

    /// A directory at `path` without the legacy files; tests and tools.
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            legacy: None,
            #[cfg(target_os = "linux")]
            opened: Mutex::new(None),
        }
    }

    /// Takes the legacy files along.
    #[must_use]
    pub fn with_legacy(mut self, legacy: Legacy) -> Self {
        self.legacy = Some(legacy);
        self
    }

    /// Where the directory is.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Where the lock file is, for messages.
    pub fn lock_path(&self) -> PathBuf {
        self.path.join(LOCK_NAME)
    }

    /// Where the active mark is, for messages.
    pub fn mark_path(&self) -> PathBuf {
        self.path.join(MARK_NAME)
    }

    /// The legacy files, if they are honoured.
    pub fn legacy(&self) -> Option<&Legacy> {
        self.legacy.as_ref()
    }

    /// Whether an active mark is there: the new one, or a legacy one. A
    /// directory that cannot be opened has none; nothing is created.
    pub fn has_mark(&self) -> bool {
        self.new_mark_exists()
            || self
                .legacy
                .as_ref()
                .is_some_and(|legacy| std::fs::symlink_metadata(&legacy.mark).is_ok())
    }
}

#[cfg(test)]
mod run_base_tests {
    use super::*;

    #[test]
    fn run_is_used_when_it_is_a_directory() {
        assert_eq!(run_base_for(true), Path::new("/run"));
        assert_eq!(
            run_base_for(true).join(HOST_DIR_NAME),
            Path::new("/run/anixops-mesh-host")
        );
        assert_eq!(
            run_base_for(true).join(LEGACY_LOCK_NAME),
            Path::new("/run/anixops-mesh-host.lock")
        );
        assert_eq!(
            run_base_for(true).join(LEGACY_MARK_NAME),
            Path::new("/run/anixops-mesh-bridge-active")
        );
    }

    #[test]
    fn var_run_is_used_when_run_is_not_a_directory() {
        assert_eq!(run_base_for(false), Path::new("/var/run"));
        assert_eq!(
            run_base_for(false).join(HOST_DIR_NAME),
            Path::new("/var/run/anixops-mesh-host")
        );
        assert_eq!(
            run_base_for(false).join(LEGACY_LOCK_NAME),
            Path::new("/var/run/anixops-mesh-host.lock")
        );
        assert_eq!(
            run_base_for(false).join(LEGACY_MARK_NAME),
            Path::new("/var/run/anixops-mesh-bridge-active")
        );
    }
}

/// What to do about the owner of a file in the host directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// Fine as it is.
    Keep,
    /// Root made (or left) it in a directory of someone else: hand it to
    /// this uid and gid.
    Chown(u32, u32),
    /// Neither this process nor the directory's owner owns it.
    Refuse,
}

/// The ownership rule of the host directory, as a pure function so that it
/// can be tested without changing user. `file_uid` must be `euid` or the
/// directory's owner `dir_uid`; when `claim` is set (the file is written or
/// locked, not just read) and this is root in a directory of someone else,
/// a file that is not yet the owner's goes to `dir_uid:dir_gid`.
pub fn judge_owner(euid: u32, dir_uid: u32, dir_gid: u32, file_uid: u32, claim: bool) -> Owner {
    if file_uid != euid && file_uid != dir_uid {
        return Owner::Refuse;
    }
    if claim && euid == 0 && dir_uid != 0 && file_uid != dir_uid {
        Owner::Chown(dir_uid, dir_gid)
    } else {
        Owner::Keep
    }
}

/// Whether this process may create the old lock file when it is missing:
/// not root in a host directory of a non-root owner. There the old lock
/// would be root's 0600 file in `/run`, which the service user could never
/// open (`EACCES`), and the service user cannot create one itself; a node
/// that finds no old lock uses the new lock only. A missing old lock is
/// therefore never created by root on such a host, and one that exists but
/// cannot be opened (a non-root process meeting root's file) is "cannot take
/// the lock", with the path in the alert detail.
pub fn legacy_create_allowed(euid: u32, dir_uid: u32) -> bool {
    !(euid == 0 && dir_uid != 0)
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::CString;
    use std::fs::File;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use std::sync::Arc;

    use super::{judge_owner, legacy_create_allowed, refused, Access, HostDir, Owner};

    fn euid() -> u32 {
        // SAFETY: `geteuid` has no preconditions and cannot fail.
        unsafe { libc::geteuid() }
    }

    fn c_string(text: &std::ffi::OsStr) -> io::Result<CString> {
        CString::new(text.as_bytes()).map_err(|_| {
            refused(format!(
                "{}: the path holds a NUL byte",
                text.to_string_lossy()
            ))
        })
    }

    /// Opens `path` as the host directory and checks it; creates it first
    /// when it is missing, `create` is set and this process is root.
    fn open_dir(path: &Path, create: bool) -> io::Result<OwnedFd> {
        let c_path = c_string(path.as_os_str())?;
        let euid = euid();
        let mut made = false;
        let fd = loop {
            // SAFETY: `c_path` is a NUL-terminated string that outlives the
            // call; the flags are plain constants.
            let raw = unsafe {
                libc::open(
                    c_path.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if raw >= 0 {
                // SAFETY: `open` returned a new descriptor that nothing else owns.
                break unsafe { OwnedFd::from_raw_fd(raw) };
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ENOENT) {
                return Err(refused(format!(
                    "{}: cannot open it as a directory without following a link: {error}",
                    path.display()
                )));
            }
            if !create || euid != 0 {
                return Err(refused(format!(
                    "{} does not exist and only root creates it (the OpenWrt init script \
                     creates it for the service user)",
                    path.display()
                )));
            }
            if made {
                return Err(refused(format!("{}: {error}", path.display())));
            }
            // SAFETY: as for `open`; `mkdir` does not follow a link at the
            // end of the path, it fails with EEXIST, and the open above
            // then refuses the link.
            if unsafe { libc::mkdir(c_path.as_ptr(), 0o700) } != 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::EEXIST) {
                    return Err(refused(format!(
                        "{}: cannot create it: {error}",
                        path.display()
                    )));
                }
            }
            made = true;
        };
        let file = File::from(fd);
        let meta = file
            .metadata()
            .map_err(|error| refused(format!("{}: {error}", path.display())))?;
        if !meta.is_dir() {
            return Err(refused(format!("{} is not a directory", path.display())));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(refused(format!(
                "{} is writable by group or others (mode {:o}); it must be 0700",
                path.display(),
                meta.mode() & 0o7777
            )));
        }
        if meta.uid() != euid && euid != 0 {
            return Err(refused(format!(
                "{} belongs to uid {}, not to this process (uid {euid})",
                path.display(),
                meta.uid()
            )));
        }
        Ok(OwnedFd::from(file))
    }

    fn invalid(message: String) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, message)
    }

    /// The file is a regular file with exactly one link.
    fn check_regular(meta: &std::fs::Metadata, name: &str) -> io::Result<()> {
        if !meta.is_file() {
            return Err(invalid(format!("{name} is not a regular file")));
        }
        if meta.nlink() != 1 {
            return Err(invalid(format!(
                "{name} has {} hard links; it must have exactly one",
                meta.nlink()
            )));
        }
        Ok(())
    }

    /// The owner and gid of an open directory.
    fn dir_owner(dir: &OwnedFd) -> io::Result<(u32, u32)> {
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `dir` is a valid descriptor and `stat` is room for one
        // `struct stat`.
        if unsafe { libc::fstat(dir.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fstat` succeeded and filled it in.
        let stat = unsafe { stat.assume_init() };
        Ok((stat.st_uid, stat.st_gid))
    }

    /// Checks an opened file in the host directory (regular, one link,
    /// owner) and hands it over to the directory's owner when root made it.
    fn vet(file: &File, name: &str, euid: u32, dir: (u32, u32), claim: bool) -> io::Result<()> {
        let meta = file.metadata()?;
        check_regular(&meta, name)?;
        match judge_owner(euid, dir.0, dir.1, meta.uid(), claim) {
            Owner::Keep => Ok(()),
            Owner::Refuse => Err(invalid(format!(
                "{name} belongs to uid {}, neither to this process (uid {euid}) nor to the \
                 owner of the host directory (uid {}); if root left it, delete it as root \
                 or run `anixops-mesh restore-host` as root",
                meta.uid(),
                dir.0
            ))),
            Owner::Chown(uid, gid) => {
                // SAFETY: `file` owns a valid descriptor for this call.
                if unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } != 0 {
                    let error = io::Error::last_os_error();
                    return Err(io::Error::new(
                        error.kind(),
                        format!("{name}: cannot hand it to uid {uid}: {error}"),
                    ));
                }
                Ok(())
            }
        }
    }

    /// Opens `path` (not relative to a directory) without following a link
    /// and checks that it is a regular file.
    fn open_path(path: &Path, flags: libc::c_int) -> io::Result<File> {
        let c_path = c_string(path.as_os_str())?;
        let mode: libc::c_uint = 0o600;
        // SAFETY: `c_path` is NUL-terminated and outlives the call; the mode
        // is the variadic argument `open` reads with O_CREAT.
        let raw = unsafe {
            libc::open(
                c_path.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                mode,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `open` returned a new descriptor that nothing else owns.
        let file = unsafe { File::from_raw_fd(raw) };
        // The old files sit in `/run`, owned by root or by this process.
        let meta = file.metadata()?;
        let name = path.display().to_string();
        check_regular(&meta, &name)?;
        if meta.uid() != euid() && meta.uid() != 0 {
            return Err(invalid(format!(
                "{name} belongs to uid {}, neither to this process nor to root",
                meta.uid()
            )));
        }
        Ok(file)
    }

    impl HostDir {
        fn dir(&self, create: bool) -> io::Result<Arc<OwnedFd>> {
            let mut slot = self.opened.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(fd) = slot.as_ref() {
                return Ok(Arc::clone(fd));
            }
            let fd = Arc::new(open_dir(&self.path, create)?);
            *slot = Some(Arc::clone(&fd));
            Ok(fd)
        }

        /// Opens `name` in the host directory through the checked
        /// descriptor, without following a link; the file must be regular, have
        /// one link and belong to this process or the directory's owner (see
        /// [`judge_owner`]). Opens (and, for root, creates) the directory
        /// first.
        pub fn open_file(&self, name: &str, access: Access) -> io::Result<File> {
            let dir = self.dir(true)?;
            let owner = dir_owner(&dir)?;
            let c_name = c_string(std::ffi::OsStr::new(name))?;
            let mut flags = libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
            flags |= match access {
                Access::Read => libc::O_RDONLY,
                Access::Replace => libc::O_WRONLY | libc::O_CREAT,
                Access::Touch => libc::O_WRONLY | libc::O_CREAT,
                Access::Lock => libc::O_RDWR | libc::O_CREAT,
            };
            let mode: libc::c_uint = 0o600;
            // SAFETY: `dir` is a valid directory descriptor, `c_name` is
            // NUL-terminated and both outlive the call.
            let raw = unsafe { libc::openat(dir.as_raw_fd(), c_name.as_ptr(), flags, mode) };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `openat` returned a new descriptor that nothing else owns.
            let file = unsafe { File::from_raw_fd(raw) };
            vet(
                &file,
                &self.path.join(name).display().to_string(),
                euid(),
                owner,
                access != Access::Read,
            )?;
            if access == Access::Replace {
                // Only now: the file is ours, regular and has one link.
                file.set_len(0)?;
            }
            Ok(file)
        }

        /// Atomically replaces a state file in the checked directory.
        /// The caller holds the host lock and serializes writes to this name.
        /// The `.next` sibling is reserved for an interrupted replacement.
        pub fn replace_state_file(&self, name: &str, contents: &[u8]) -> io::Result<()> {
            use std::io::Write as _;

            if name.is_empty()
                || name.len() > 64
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            {
                return Err(invalid("invalid host state filename".to_owned()));
            }
            let dir = self.dir(true)?;
            let owner = dir_owner(&dir)?;
            let target = c_string(std::ffi::OsStr::new(name))?;
            let pending_name = format!("{name}.next");
            let pending = c_string(std::ffi::OsStr::new(&pending_name))?;
            match self.remove_file(&pending_name) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            let flags =
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            // SAFETY: dir and the checked relative filename outlive openat.
            let raw = unsafe {
                libc::openat(
                    dir.as_raw_fd(),
                    pending.as_ptr(),
                    flags,
                    0o600 as libc::c_uint,
                )
            };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: openat returned a fresh, exclusively owned descriptor.
            let mut file = unsafe { File::from_raw_fd(raw) };
            let result = (|| {
                vet(&file, &pending_name, euid(), owner, true)?;
                file.write_all(contents)?;
                file.sync_all()?;
                // SAFETY: both names are relative to the same still-open directory.
                let renamed = unsafe {
                    libc::renameat(
                        dir.as_raw_fd(),
                        pending.as_ptr(),
                        dir.as_raw_fd(),
                        target.as_ptr(),
                    )
                };
                if renamed != 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: dir is a valid, readable directory descriptor.
                if unsafe { libc::fsync(dir.as_raw_fd()) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            })();
            if result.is_err() {
                let _ = self.remove_file(&pending_name);
            }
            result
        }

        /// Removes `name` from the host directory (`unlinkat`); a link is
        /// removed, not followed.
        pub fn remove_file(&self, name: &str) -> io::Result<()> {
            let dir = self.dir(true)?;
            let c_name = c_string(std::ffi::OsStr::new(name))?;
            // SAFETY: as for `openat` above.
            if unsafe { libc::unlinkat(dir.as_raw_fd(), c_name.as_ptr(), 0) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        pub(super) fn new_mark_exists(&self) -> bool {
            let Ok(dir) = self.dir(false) else {
                return false;
            };
            let Ok(c_name) = c_string(std::ffi::OsStr::new(super::MARK_NAME)) else {
                return false;
            };
            let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: `dir` is a valid descriptor, `c_name` is NUL-terminated
            // and `stat` is room for one `struct stat`.
            unsafe {
                libc::fstatat(
                    dir.as_raw_fd(),
                    c_name.as_ptr(),
                    stat.as_mut_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                ) == 0
            }
        }

        /// The old lock file, opened for taking: `None` when legacy files
        /// are not honoured, or the file does not exist and this process may
        /// not or cannot create it ([`legacy_create_allowed`]; a process that
        /// is not root gets `EACCES` in `/run`). A file that exists but
        /// cannot be opened (a non-root process meeting root's file), or is
        /// not fit, is [`refused`] with the path and the way out.
        pub fn legacy_lock_file(&self) -> io::Result<Option<File>> {
            let Some(legacy) = &self.legacy else {
                return Ok(None);
            };
            let path = &legacy.lock;
            let refuse = |error: io::Error| {
                let hint = if matches!(error.raw_os_error(), Some(libc::EACCES | libc::EPERM)) {
                    "; it belongs to another user (root, typically): delete it as root"
                } else {
                    ""
                };
                refused(format!("the old lock {}: {error}{hint}", path.display()))
            };
            match open_path(path, libc::O_RDWR) {
                Ok(file) => return Ok(Some(file)),
                Err(error) if error.raw_os_error() != Some(libc::ENOENT) => {
                    return Err(refuse(error))
                }
                Err(_) => {}
            }
            let dir = self.dir(false)?;
            if !legacy_create_allowed(euid(), dir_owner(&dir)?.0) {
                return Ok(None);
            }
            match open_path(path, libc::O_RDWR | libc::O_CREAT) {
                Ok(file) => Ok(Some(file)),
                Err(error)
                    if matches!(
                        error.raw_os_error(),
                        Some(libc::EACCES | libc::EPERM | libc::EROFS)
                    ) =>
                {
                    Ok(None)
                }
                Err(error) => Err(refuse(error)),
            }
        }

        /// The old mark, opened for reading: `None` when legacy files are
        /// not honoured or there is none. One that exists but cannot be read
        /// (a process that is not root meeting root's 0600 file) is an error
        /// that says so and names the way out: root's `restore-host` reads,
        /// cleans and deletes it.
        pub fn legacy_mark_file(&self) -> io::Result<Option<File>> {
            let Some(legacy) = &self.legacy else {
                return Ok(None);
            };
            match open_path(&legacy.mark, libc::O_RDONLY) {
                Ok(file) => Ok(Some(file)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(io::Error::new(
                    error.kind(),
                    format!(
                        "the old active mark {} cannot be read: {error}; a process that is \
                         not root cannot clean it up: run `anixops-mesh restore-host` as \
                         root, or delete it",
                        legacy.mark.display()
                    ),
                )),
            }
        }

        /// Deletes the old mark; one that is not there counts as deleted.
        pub fn remove_legacy_mark(&self) -> io::Result<()> {
            let Some(legacy) = &self.legacy else {
                return Ok(());
            };
            match std::fs::remove_file(&legacy.mark) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
                _ => Ok(()),
            }
        }
    }
}

/// Outside Linux there is no host directory: the lock and the mark are
/// Linux only, and every operation says so.
#[cfg(not(target_os = "linux"))]
impl HostDir {
    fn unsupported<T>() -> io::Result<T> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the external bridge runs on Linux only",
        ))
    }

    /// See the Linux version.
    pub fn open_file(&self, _name: &str, _access: Access) -> io::Result<std::fs::File> {
        Self::unsupported()
    }

    /// See the Linux version.
    pub fn remove_file(&self, _name: &str) -> io::Result<()> {
        Self::unsupported()
    }

    /// See the Linux version.
    pub fn replace_state_file(&self, _name: &str, _contents: &[u8]) -> io::Result<()> {
        Self::unsupported()
    }

    fn new_mark_exists(&self) -> bool {
        false
    }

    /// See the Linux version.
    pub fn legacy_lock_file(&self) -> io::Result<Option<std::fs::File>> {
        Self::unsupported()
    }

    /// See the Linux version.
    pub fn legacy_mark_file(&self) -> io::Result<Option<std::fs::File>> {
        Ok(None)
    }

    /// See the Linux version.
    pub fn remove_legacy_mark(&self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) mod tests {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    use super::*;

    /// A fresh directory under the temp dir, mode 0700, owned by the test
    /// user; its path.
    pub(crate) fn private_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mesh-hostdir-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        dir
    }

    fn euid() -> u32 {
        // SAFETY: `geteuid` has no preconditions.
        unsafe { libc::geteuid() }
    }

    #[test]
    fn a_private_directory_is_accepted_and_files_open_inside_it() {
        let path = private_dir("ok");
        let dir = HostDir::at(&path);
        assert!(!dir.has_mark());
        dir.open_file(MARK_NAME, Access::Touch).unwrap();
        assert!(dir.has_mark());
        assert!(path.join(MARK_NAME).is_file());
        dir.remove_file(MARK_NAME).unwrap();
        assert!(!dir.has_mark());
        std::fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn state_replacement_ignores_a_stale_partial_write() {
        use std::os::unix::fs::symlink;

        let path = private_dir("atomic-mark");
        let dir = HostDir::at(&path);
        let name = "migration-state";
        dir.replace_state_file(name, b"previous").unwrap();
        let target = path.join(name);
        let other = path.join("other");
        std::fs::write(&other, b"kept").unwrap();
        symlink(&other, path.join("migration-state.next")).unwrap();
        assert!(dir.replace_state_file("../bad", b"bad").is_err());
        dir.replace_state_file(name, b"replacement").unwrap();
        assert_eq!(std::fs::read(target).unwrap(), b"replacement");
        assert_eq!(std::fs::read(other).unwrap(), b"kept");
        assert!(!path.join("migration-state.next").exists());
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn a_group_or_other_writable_directory_is_refused() {
        for mode in [0o770, 0o707, 0o777] {
            let path = private_dir(&format!("writable-{mode:o}"));
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let error = HostDir::at(&path)
                .open_file(LOCK_NAME, Access::Lock)
                .unwrap_err();
            assert!(cannot_take(&error), "{mode:o}: {error}");
            assert!(error.to_string().contains("writable"), "{error}");
            std::fs::remove_dir_all(&path).unwrap();
        }
    }

    #[test]
    fn a_link_in_place_of_the_directory_is_refused() {
        let target = private_dir("link-target");
        let link = std::env::temp_dir().join(format!("mesh-hostdir-{}-link", std::process::id()));
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let error = HostDir::at(&link)
            .open_file(LOCK_NAME, Access::Lock)
            .unwrap_err();
        assert!(cannot_take(&error), "{error}");
        std::fs::remove_file(&link).unwrap();
        std::fs::remove_dir_all(&target).unwrap();
    }

    #[test]
    fn a_plain_file_in_place_of_the_directory_is_refused() {
        let path = std::env::temp_dir().join(format!("mesh-hostdir-{}-file", std::process::id()));
        std::fs::write(&path, "").unwrap();
        let error = HostDir::at(&path)
            .open_file(LOCK_NAME, Access::Lock)
            .unwrap_err();
        assert!(cannot_take(&error), "{error}");
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_missing_directory_is_made_by_root_only() {
        let path =
            std::env::temp_dir().join(format!("mesh-hostdir-{}-missing", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        let dir = HostDir::at(&path);
        assert!(!dir.has_mark(), "looking does not create it");
        assert!(!path.exists());
        let result = dir.open_file(LOCK_NAME, Access::Lock);
        if euid() == 0 {
            result.unwrap();
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "no access for group or others");
            std::fs::remove_dir_all(&path).unwrap();
        } else {
            let error = result.unwrap_err();
            assert!(cannot_take(&error), "{error}");
            assert!(
                !path.exists(),
                "a process that is not root never creates it"
            );
        }
    }

    #[test]
    fn a_directory_of_another_user_is_refused_unless_this_is_root() {
        // Only checkable when a directory owned by someone else exists: `/`
        // is root's and 0755, so it passes the mode check and fails the
        // owner check for every user but root.
        let dir = HostDir::at("/");
        if euid() == 0 {
            return;
        }
        let error = dir.open_file(LOCK_NAME, Access::Read).unwrap_err();
        assert!(cannot_take(&error), "{error}");
        assert!(error.to_string().contains("uid"), "{error}");
    }

    #[test]
    fn a_link_or_a_non_regular_file_inside_is_refused() {
        let path = private_dir("inside");
        let dir = HostDir::at(&path);
        std::os::unix::fs::symlink("/etc/passwd", path.join(MARK_NAME)).unwrap();
        assert!(dir.open_file(MARK_NAME, Access::Read).is_err());
        assert!(dir.open_file(MARK_NAME, Access::Replace).is_err());
        assert!(dir.has_mark(), "a link counts as a leftover");
        dir.remove_file(MARK_NAME).unwrap();
        assert!(
            std::path::Path::new("/etc/passwd").exists(),
            "the link, not its target"
        );
        std::fs::create_dir(path.join(LOCK_NAME)).unwrap();
        let error = dir.open_file(LOCK_NAME, Access::Read).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        std::fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn the_owner_rule_is_euid_or_directory_owner_and_root_hands_files_over() {
        // (euid, dir uid, dir gid, file uid, claim)
        // A service user in its own directory.
        assert_eq!(judge_owner(100, 100, 7, 100, true), Owner::Keep);
        // Root's file in the service user's directory: root hands it over
        // when it writes or locks, leaves it alone when it only reads.
        assert_eq!(judge_owner(0, 100, 7, 0, true), Owner::Chown(100, 7));
        assert_eq!(judge_owner(0, 100, 7, 0, false), Owner::Keep);
        // Already the directory owner's: nothing to do for root.
        assert_eq!(judge_owner(0, 100, 7, 100, true), Owner::Keep);
        // Root in its own directory.
        assert_eq!(judge_owner(0, 0, 0, 0, true), Owner::Keep);
        // The service user meeting root's file, or anybody else's.
        assert_eq!(judge_owner(100, 100, 7, 0, true), Owner::Refuse);
        assert_eq!(judge_owner(100, 100, 7, 200, false), Owner::Refuse);
        assert_eq!(judge_owner(0, 100, 7, 200, true), Owner::Refuse);
    }

    #[test]
    fn root_never_creates_the_old_lock_in_a_directory_of_someone_else() {
        assert!(!legacy_create_allowed(0, 100));
        assert!(legacy_create_allowed(0, 0));
        // A process that is not root may try (and gets EACCES in `/run`).
        assert!(legacy_create_allowed(100, 100));
    }

    #[test]
    fn a_hard_link_is_refused_and_never_truncated() {
        for access in [Access::Read, Access::Replace, Access::Touch, Access::Lock] {
            let path = private_dir(&format!("hardlink-{access:?}"));
            let dir = HostDir::at(&path);
            let other = path.join("other");
            std::fs::write(&other, "keep me").unwrap();
            std::fs::hard_link(&other, path.join(MARK_NAME)).unwrap();
            let error = dir.open_file(MARK_NAME, access).unwrap_err();
            assert_eq!(
                error.kind(),
                io::ErrorKind::InvalidData,
                "{access:?}: {error}"
            );
            assert!(error.to_string().contains("hard link"), "{error}");
            assert_eq!(
                std::fs::read_to_string(&other).unwrap(),
                "keep me",
                "{access:?} must not truncate or change the target"
            );
            std::fs::remove_dir_all(&path).unwrap();
        }
    }

    #[test]
    fn replace_truncates_a_regular_file_with_one_link() {
        let path = private_dir("replace");
        let dir = HostDir::at(&path);
        std::fs::write(path.join(MARK_NAME), "old content").unwrap();
        let file = dir.open_file(MARK_NAME, Access::Replace).unwrap();
        assert_eq!(file.metadata().unwrap().len(), 0);
        std::fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn root_hands_new_files_to_the_directory_owner() {
        use std::os::unix::fs::MetadataExt;
        if euid() != 0 {
            return;
        }
        // CI greps for this line to prove the root branch ran.
        eprintln!("root branch: root_hands_new_files_to_the_directory_owner");
        const SERVICE: u32 = 65534;
        let path = private_dir("root-chown");
        std::os::unix::fs::chown(&path, Some(SERVICE), Some(SERVICE)).unwrap();
        let dir = HostDir::at(&path);
        // A file root creates is the service user's, mode 0600.
        let lock = dir.open_file(LOCK_NAME, Access::Lock).unwrap();
        let meta = lock.metadata().unwrap();
        assert_eq!((meta.uid(), meta.gid()), (SERVICE, SERVICE));
        assert_eq!(meta.mode() & 0o777, 0o600);
        // A root-owned file left earlier is handed over when written or
        // locked, and left alone when only read.
        std::fs::write(path.join(MARK_NAME), "").unwrap();
        dir.open_file(MARK_NAME, Access::Read).unwrap();
        assert_eq!(std::fs::metadata(path.join(MARK_NAME)).unwrap().uid(), 0);
        let mark = dir.open_file(MARK_NAME, Access::Replace).unwrap();
        assert_eq!(mark.metadata().unwrap().uid(), SERVICE);
        // A file of a third user is refused, not taken over.
        std::fs::write(path.join("third"), "").unwrap();
        std::os::unix::fs::chown(path.join("third"), Some(4242), None).unwrap();
        let error = dir.open_file("third", Access::Lock).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
        assert_eq!(std::fs::metadata(path.join("third")).unwrap().uid(), 4242);
        std::fs::remove_dir_all(&path).unwrap();
    }
}
