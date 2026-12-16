//! The private directory of a saved automatic address (spec §15.10.3
//! item 3): created for the node's user alone, never a link.

use std::io;
use std::path::Path;

/// Creates `dir` (and its parents) closed to everyone but the node's user,
/// then checks it: a real directory (no symbolic link), owned by this user
/// and not accessible to others (mode 0700). A directory that is open to
/// others is refused, not repaired.
pub fn ensure_private(dir: &Path) -> io::Result<()> {
    create(dir)?;
    check(dir)
}

#[cfg(unix)]
fn create(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

#[cfg(not(unix))]
fn create(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)
}

#[cfg(unix)]
fn check(dir: &Path) -> io::Result<()> {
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
fn check(_dir: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("private-dir-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_state_directory_must_be_private_and_not_a_link() {
        let dir = scratch("link");
        let open = dir.join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(ensure_private(&open).is_err());
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(ensure_private(&open).is_ok());
        let link = dir.join("link");
        symlink(&open, &link).unwrap();
        assert!(ensure_private(&link).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_missing_directory_is_made_with_its_parents_and_closed() {
        let dir = scratch("made");
        let made = dir.join("a").join("b");
        ensure_private(&made).unwrap();
        let mode = std::fs::metadata(&made).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
