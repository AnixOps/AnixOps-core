//! The content of the host-wide active mark ([`MARK_NAME`] in the host
//! directory, [`crate::hostdir`]) and the cleanup that goes with it.
//!
//! The external bridge and the Linux subnet router both write the mark
//! before they install their first table and remove it once a cleanup left
//! nothing behind. Besides saying "our tables may be on this host", it
//! carries what a cleanup must still do after a crash:
//!
//! - the tracked connections an earlier cleanup could not delete
//!   ([`MarkContent::pending`]);
//! - whether IPv4 forwarding was off before a node switched it on
//!   ([`MarkContent::ipv4_forward_was_off`]), so that a later cleanup can
//!   put it back instead of taking the leftover 1 for the original value.
//!
//! Keeping the format and the cleanup in one place means the bridge and the
//! router cannot disagree about what a mark holds. All functions here
//! expect the caller to hold the host-wide lock ([`crate::lock`]).
//!
//! The mark is reached only through the checked host directory
//! ([`HostDir`]). New versions write only the new mark; a legacy mark
//! ([`crate::hostdir::legacy_mark_path`], read through 0.4.x, removed in
//! 0.5.0) counts as a
//! leftover: [`cleanup`] reads it with the new one and deletes it after a
//! successful cleanup.

use std::io;
use std::sync::Mutex;

use outbound_mesh::IpNet;

use crate::apply::{cleanup_marked, FlowLists, Host, IPV4_FORWARD};
use crate::hostdir::{legacy_mark_path, Access, HostDir, MARK_NAME};

/// Largest active mark read back: it holds the lists of tracked
/// connections still to be deleted.
const MAX_MARK_BYTES: u64 = 4 << 20;

/// What the mark holds, in memory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MarkContent {
    /// The tracked connections a cleanup could not delete yet (recheck of
    /// #395, L3).
    pub pending: Vec<FlowLists>,
    /// IPv4 forwarding was off when the node recorded it, before it
    /// switched forwarding on; a cleanup writes 0 back.
    pub ipv4_forward_was_off: bool,
    /// Tables were removed without their lists being read: tracked
    /// connections set up through them may remain. The error text; the
    /// mark is kept until an operator removes it.
    pub lost: Option<String>,
}

/// The mark as it is written: empty, or this JSON. A mark without the flag
/// is byte-identical to the one written before the flag existed, and those
/// still parse.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredMark {
    pending: Vec<StoredLists>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    ipv4_forward_was_off: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lost: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredLists {
    sources: Vec<String>,
    destinations: Vec<String>,
}

/// Reads the mark; an empty one gives the default content. A missing mark
/// is `NotFound`: whether that means "nothing to do" is the caller's call.
pub fn read(dir: &HostDir) -> io::Result<MarkContent> {
    parse(dir.open_file(MARK_NAME, Access::Read)?)
}

/// The content of an open mark file.
fn parse(file: std::fs::File) -> io::Result<MarkContent> {
    use std::io::Read as _;
    let mut text = String::new();
    file.take(MAX_MARK_BYTES + 1).read_to_string(&mut text)?;
    if text.len() as u64 > MAX_MARK_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the mark is too long",
        ));
    }
    if text.trim().is_empty() {
        return Ok(MarkContent::default());
    }
    let stored: StoredMark = serde_json::from_str(&text)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let parse = |texts: &[String]| -> io::Result<Vec<IpNet>> {
        texts
            .iter()
            .map(|text| {
                IpNet::parse(text).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, format!("not a network: {text}"))
                })
            })
            .collect()
    };
    let pending = stored
        .pending
        .iter()
        .map(|lists| Ok((parse(&lists.sources)?, parse(&lists.destinations)?)))
        .collect::<io::Result<_>>()?;
    Ok(MarkContent {
        pending,
        ipv4_forward_was_off: stored.ipv4_forward_was_off,
        lost: stored.lost,
    })
}

/// Replaces the mark's content, creating the mark when it is missing, and
/// syncs it.
pub fn write(dir: &HostDir, content: &MarkContent) -> io::Result<()> {
    use std::io::Write as _;
    let texts = |nets: &[IpNet]| -> Vec<String> { nets.iter().map(ToString::to_string).collect() };
    let stored = StoredMark {
        pending: content
            .pending
            .iter()
            .map(|(sources, destinations)| StoredLists {
                sources: texts(sources),
                destinations: texts(destinations),
            })
            .collect(),
        ipv4_forward_was_off: content.ipv4_forward_was_off,
        lost: content.lost.clone(),
    };
    let text = serde_json::to_vec(&stored).map_err(io::Error::other)?;
    let mut file = dir.open_file(MARK_NAME, Access::Replace)?;
    file.write_all(&text)?;
    file.sync_all()
}

/// Serialises the read-modify-write of the mark inside this process: several
/// networks stop, start and give forwarding back at the same time, and each
/// would otherwise write back what it read, losing the others' changes.
/// Across processes the host-wide lock does that job.
static UPDATE: Mutex<()> = Mutex::new(());

/// Reads the mark, lets `change` edit its content, and writes it back when
/// the content changed or the mark was missing, all under the process-wide
/// update lock. A missing mark counts as an empty one and is created. An
/// unreadable mark is an error and is not written over, since that would
/// lose what it records.
pub fn update<T>(dir: &HostDir, change: impl FnOnce(&mut MarkContent) -> T) -> io::Result<T> {
    modify(dir, true, change).map(|done| done.expect("the mark is created when missing"))
}

/// [`update`] for a mark that is there: a missing mark is left missing and
/// `change` does not run (`None`).
pub fn update_existing<T>(
    dir: &HostDir,
    change: impl FnOnce(&mut MarkContent) -> T,
) -> io::Result<Option<T>> {
    modify(dir, false, change)
}

fn modify<T>(
    dir: &HostDir,
    create: bool,
    change: impl FnOnce(&mut MarkContent) -> T,
) -> io::Result<Option<T>> {
    let _serial = UPDATE.lock().unwrap_or_else(|e| e.into_inner());
    let (content, existed) = match read(dir) {
        Ok(content) => (content, true),
        Err(error) if error.kind() == io::ErrorKind::NotFound && create => {
            (MarkContent::default(), false)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut changed = content.clone();
    let done = change(&mut changed);
    if !existed || changed != content {
        write(dir, &changed)?;
    }
    Ok(Some(done))
}

/// Writes the mark before a table is installed; what it holds stays.
pub fn touch(dir: &HostDir) -> io::Result<()> {
    dir.open_file(MARK_NAME, Access::Touch)
        .and_then(|file| file.sync_all())
}

/// Removes every bridge and router table on the host and the tracked
/// connections the mark lists, puts IPv4 forwarding back to 0 when the mark
/// says it was off, then removes the mark. Returns how many tables went;
/// printing it is the caller's job.
///
/// When tables were removed without their lists being read (now or in an
/// earlier run, recorded as `lost`), the mark stays and the error persists
/// until an operator removes the mark by hand. A `lost` record in a legacy
/// mark is carried into the new mark first; the old mark is deleted only
/// after the new one holds it.
///
/// A legacy mark is read with the new one (what it lists is done too) and
/// deleted last. When it cannot be deleted (no permission) the tables are
/// gone and the error says so; the old mark stays, so the next start
/// cleans up again.
///
/// When something is left, the mark stays, with the connections still to be
/// deleted written into it. An unreadable mark does not keep the tables:
/// they go, and the mark stays with the error, since its connections and
/// its forwarding record are not known. Forwarding is put back last, after
/// the tables and connections are gone, so that a failure to write it
/// leaves the mark (without its pending lists, which are done) for the next
/// cleanup to try again.
pub fn cleanup(host: &dyn Host, dir: &HostDir) -> io::Result<usize> {
    let (mut content, mut unreadable) = match read(dir) {
        Ok(content) => (content, None),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (MarkContent::default(), None),
        Err(error) => (MarkContent::default(), Some(error)),
    };
    match dir
        .legacy_mark_file()
        .and_then(|file| file.map(parse).transpose())
    {
        Ok(Some(old)) => {
            content.pending.extend(old.pending);
            content.ipv4_forward_was_off |= old.ipv4_forward_was_off;
            content.lost = content.lost.or(old.lost);
        }
        Ok(None) => {}
        Err(error) => {
            if unreadable.is_none() {
                unreadable = Some(error);
            }
        }
    }
    let count = match cleanup_marked(host, &content.pending) {
        Ok(count) => count,
        Err(failure) => {
            if unreadable.is_none() {
                let rest = MarkContent {
                    pending: failure.pending,
                    ipv4_forward_was_off: content.ipv4_forward_was_off,
                    lost: failure.lost.or(content.lost),
                };
                if let Err(error) = write(dir, &rest) {
                    return Err(io::Error::new(
                        failure.error.kind(),
                        format!(
                            "{}; and the mark could not keep the rest: {error}",
                            failure.error
                        ),
                    ));
                }
            }
            return Err(failure.error);
        }
    };
    if let Some(error) = unreadable {
        return Err(io::Error::new(
            error.kind(),
            format!("bridge tables removed, but the active mark could not be read: {error}"),
        ));
    }
    if content.ipv4_forward_was_off {
        if let Err(error) = host.write_sysctl(IPV4_FORWARD, "0") {
            let rest = MarkContent {
                pending: Vec::new(),
                ipv4_forward_was_off: true,
                lost: content.lost.clone(),
            };
            return Err(match write(dir, &rest) {
                Ok(()) => io::Error::new(
                    error.kind(),
                    format!("IPv4 forwarding could not be switched off again: {error}"),
                ),
                Err(write_error) => io::Error::new(
                    error.kind(),
                    format!(
                        "IPv4 forwarding could not be switched off again: {error}; \
                         and the mark could not be rewritten: {write_error}"
                    ),
                ),
            });
        }
    }
    if let Some(lost) = &content.lost {
        // What was pending is done and forwarding is back; only the unread
        // tables remain, so the mark keeps just that. A `lost` that came
        // from a legacy mark is now in the new mark (written and synced
        // first), so the old mark may go; if it cannot, it stays and holds
        // the same record.
        let message = format!(
            "bridge tables were removed without reading their lists; tracked connections set up through them may remain until the mark {} (and {}, if present) is removed by hand (docs/manual-intervention.md): {lost}",
            dir.mark_path().display(),
            legacy_mark_path().display()
        );
        let rest = MarkContent {
            lost: Some(lost.clone()),
            ..MarkContent::default()
        };
        return Err(match write(dir, &rest) {
            Ok(()) => {
                let _ = dir.remove_legacy_mark();
                io::Error::other(message)
            }
            Err(error) => io::Error::other(format!(
                "{message}; and the mark could not keep the rest: {error}"
            )),
        });
    }
    match dir.remove_file(MARK_NAME) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    if let Err(error) = dir.remove_legacy_mark() {
        return Err(io::Error::new(
            error.kind(),
            format!(
                "bridge tables removed, but the old active mark {} could not \
                 be deleted; it is cleaned up again at the next start (a process that is not \
                 root cannot delete a root-owned one: run `anixops-mesh restore-host` as root): {error}",
                legacy_mark_path().display()
            ),
        ));
    }
    Ok(count)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::apply::tests::FakeHost;
    use crate::conntrack::test_flow;

    use crate::hostdir::tests::private_dir;
    use crate::hostdir::Legacy;

    /// A host directory in a fresh private temp directory.
    fn mark_path(name: &str) -> HostDir {
        HostDir::at(private_dir(&format!("mark-{name}")))
    }

    fn remove(dir: &HostDir) {
        let _ = std::fs::remove_dir_all(dir.path());
    }

    fn net(text: &str) -> IpNet {
        IpNet::parse(text).unwrap()
    }

    fn lists() -> FlowLists {
        (vec![net("10.144.0.0/24")], vec![net("192.168.10.0/24")])
    }

    #[test]
    fn the_content_round_trips_with_and_without_the_flag() {
        let mark = mark_path("round-trip");
        for flag in [false, true] {
            let content = MarkContent {
                pending: vec![lists()],
                ipv4_forward_was_off: flag,
                lost: None,
            };
            write(&mark, &content).unwrap();
            assert_eq!(read(&mark).unwrap(), content);
            let text = std::fs::read_to_string(mark.mark_path()).unwrap();
            assert_eq!(text.contains("ipv4_forward_was_off"), flag);
        }
        // Without the flag the bytes are those written before it existed.
        write(&mark, &MarkContent::default()).unwrap();
        assert_eq!(
            std::fs::read(mark.mark_path()).unwrap(),
            br#"{"pending":[]}"#
        );
        remove(&mark);
    }

    #[test]
    fn an_empty_mark_and_an_old_mark_parse() {
        let mark = mark_path("old");
        std::fs::write(mark.mark_path(), "").unwrap();
        assert_eq!(read(&mark).unwrap(), MarkContent::default());
        std::fs::write(
            mark.mark_path(),
            r#"{"pending":[{"sources":["10.144.0.0/24"],"destinations":["192.168.10.0/24"]}]}"#,
        )
        .unwrap();
        let content = read(&mark).unwrap();
        assert_eq!(content.pending, vec![lists()]);
        assert!(!content.ipv4_forward_was_off);
        touch(&mark).unwrap();
        assert_eq!(read(&mark).unwrap(), content, "touch keeps the content");
        remove(&mark);
    }

    #[test]
    fn a_missing_mark_is_not_found_and_unknown_fields_are_refused() {
        let mark = mark_path("refused");
        assert_eq!(read(&mark).unwrap_err().kind(), io::ErrorKind::NotFound);
        for text in [
            r#"{"pending":[],"other":1}"#,
            r#"{"pending":[{"sources":[],"destinations":[],"x":1}]}"#,
            r#"{"pending":[{"sources":["nope"],"destinations":[]}]}"#,
            "not the mark",
        ] {
            std::fs::write(mark.mark_path(), text).unwrap();
            assert_eq!(
                read(&mark).unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "{text}"
            );
        }
        remove(&mark);
    }

    #[test]
    fn cleanup_puts_forwarding_back_only_when_the_mark_says_so() {
        let mark = mark_path("forwarding");
        let host = FakeHost::with_forwarding("1", "0");
        write(&mark, &MarkContent::default()).unwrap();
        assert_eq!(cleanup(host.as_ref(), &mark).unwrap(), 0);
        assert_eq!(host.v4(), "1", "no record, no change");
        assert!(!mark.mark_path().exists());

        write(
            &mark,
            &MarkContent {
                pending: Vec::new(),
                ipv4_forward_was_off: true,
                lost: None,
            },
        )
        .unwrap();
        assert_eq!(cleanup(host.as_ref(), &mark).unwrap(), 0);
        assert_eq!(host.v4(), "0");
        assert!(!mark.mark_path().exists());

        // No mark at all: nothing recorded, nothing changed.
        host.sysctl
            .lock()
            .unwrap()
            .insert(IPV4_FORWARD.into(), "1".into());
        assert_eq!(cleanup(host.as_ref(), &mark).unwrap(), 0);
        assert_eq!(host.v4(), "1");
        remove(&mark);
    }

    #[test]
    fn update_creates_a_missing_mark_and_keeps_what_it_holds() {
        let mark = mark_path("update");
        update(&mark, |_| ()).unwrap();
        assert_eq!(read(&mark).unwrap(), MarkContent::default());
        update(&mark, |content| content.pending.push(lists())).unwrap();
        update(&mark, |content| content.ipv4_forward_was_off = true).unwrap();
        let content = read(&mark).unwrap();
        assert_eq!(content.pending, vec![lists()]);
        assert!(content.ipv4_forward_was_off);
        std::fs::write(mark.mark_path(), "not the mark").unwrap();
        assert!(update(&mark, |_| ()).is_err());
        assert_eq!(std::fs::read(mark.mark_path()).unwrap(), b"not the mark");
        remove(&mark);
    }

    #[test]
    fn update_existing_leaves_a_missing_mark_missing() {
        let mark = mark_path("update-existing");
        assert_eq!(update_existing(&mark, |_| 1).unwrap(), None);
        assert!(!mark.mark_path().exists());
        write(&mark, &MarkContent::default()).unwrap();
        assert_eq!(update_existing(&mark, |_| 1).unwrap(), Some(1));
        remove(&mark);
    }

    #[test]
    fn cleanup_counts_the_tables_it_removed() {
        let mark = mark_path("count");
        let host = FakeHost::with_forwarding("1", "0");
        let host_dyn: Arc<dyn Host> = host.clone();
        let mut router = crate::Router::new(
            host_dyn.clone(),
            crate::Forwarding::new(host_dyn),
            "anixmesh0",
        )
        .unwrap();
        router
            .apply(&[net("10.144.0.0/24")], &[net("192.168.10.0/24")], &[])
            .unwrap();
        std::mem::forget(router);
        touch(&mark).unwrap();
        assert_eq!(cleanup(host.as_ref(), &mark).unwrap(), 1);
        assert!(host.tables.lock().unwrap().is_empty());
        assert!(!mark.mark_path().exists());
        remove(&mark);
    }

    #[test]
    fn a_failed_conntrack_deletion_keeps_the_mark_with_the_pending_lists() {
        let mark = mark_path("pending");
        let host = FakeHost::with_forwarding("1", "0");
        write(
            &mark,
            &MarkContent {
                pending: vec![lists()],
                ipv4_forward_was_off: true,
                lost: None,
            },
        )
        .unwrap();
        host.flows.lock().unwrap().push(test_flow(
            "10.144.0.5".parse().unwrap(),
            "192.168.10.9".parse().unwrap(),
        ));
        *host.fail_conntrack.lock().unwrap() = true;
        let error = cleanup(host.as_ref(), &mark).unwrap_err();
        assert!(error.to_string().starts_with("conntrack:"), "{error}");
        let kept = read(&mark).unwrap();
        assert_eq!(kept.pending, vec![lists()]);
        assert!(kept.ipv4_forward_was_off, "the record survives");
        assert_eq!(host.v4(), "1", "forwarding waits for the connections");

        // The next attempt finishes everything.
        *host.fail_conntrack.lock().unwrap() = false;
        assert_eq!(cleanup(host.as_ref(), &mark).unwrap(), 0);
        assert!(host.flows.lock().unwrap().is_empty());
        assert_eq!(host.v4(), "0");
        assert!(!mark.mark_path().exists());
        remove(&mark);
    }

    #[test]
    fn lost_lists_keep_the_mark_and_round_trip() {
        let mark = mark_path("lost");
        let content = MarkContent {
            pending: Vec::new(),
            ipv4_forward_was_off: false,
            lost: Some("list failed".into()),
        };
        write(&mark, &content).unwrap();
        assert_eq!(read(&mark).unwrap(), content);
        // Without `lost` the bytes carry no such field.
        write(&mark, &MarkContent::default()).unwrap();
        assert!(!std::fs::read_to_string(mark.mark_path())
            .unwrap()
            .contains("lost"));

        write(&mark, &content).unwrap();
        let host = FakeHost::with_forwarding("1", "0");
        let error = cleanup(host.as_ref(), &mark).unwrap_err();
        assert!(error.to_string().contains("removed by hand"), "{error}");
        assert_eq!(read(&mark).unwrap(), content, "the mark keeps `lost`");
        remove(&mark);
    }

    #[test]
    fn a_lost_record_in_an_old_mark_moves_into_the_new_mark() {
        let dir = with_old_mark("old-lost", |path| path.join("old-mark"));
        let old = dir.legacy().unwrap().mark.clone();
        std::fs::write(&old, r#"{"pending":[],"lost":"list failed"}"#).unwrap();
        let host = FakeHost::with_forwarding("1", "0");
        let error = cleanup(host.as_ref(), &dir).unwrap_err();
        assert!(error.to_string().contains("removed by hand"), "{error}");
        assert_eq!(read(&dir).unwrap().lost.as_deref(), Some("list failed"));
        assert!(!old.exists(), "deleted once the new mark holds the record");
        assert!(dir.has_mark());
        remove(&dir);
    }

    #[test]
    fn an_unreadable_mark_stays_with_the_error() {
        let mark = mark_path("garbled");
        std::fs::write(mark.mark_path(), "not the mark").unwrap();
        let host = FakeHost::with_forwarding("1", "0");
        assert_eq!(
            cleanup(host.as_ref(), &mark).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(std::fs::read(mark.mark_path()).unwrap(), b"not the mark");
        remove(&mark);
    }

    fn with_old_mark(
        name: &str,
        mark: impl FnOnce(&std::path::Path) -> std::path::PathBuf,
    ) -> HostDir {
        let path = private_dir(&format!("mark-{name}"));
        let legacy = Legacy {
            lock: path.join("old.lock"),
            mark: mark(&path),
        };
        HostDir::at(&path).with_legacy(legacy)
    }

    #[test]
    fn an_old_mark_is_a_leftover_that_a_cleanup_reads_and_deletes() {
        let dir = with_old_mark("old-mark", |path| path.join("old-mark"));
        let old = dir.legacy().unwrap().mark.clone();
        assert!(!dir.has_mark());
        std::fs::write(&old, r#"{"pending":[],"ipv4_forward_was_off":true}"#).unwrap();
        assert!(dir.has_mark(), "the old mark counts");
        let host = FakeHost::with_forwarding("1", "0");
        assert_eq!(cleanup(host.as_ref(), &dir).unwrap(), 0);
        assert_eq!(host.v4(), "0", "what the old mark recorded is done");
        assert!(!old.exists(), "deleted after the cleanup");
        assert!(
            !dir.mark_path().exists(),
            "new versions write only the new mark"
        );
        assert!(!dir.has_mark());
        remove(&dir);
    }

    #[test]
    fn an_old_mark_that_cannot_be_deleted_is_reported_and_kept_for_the_next_start() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: `geteuid` has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return; // root may delete anything
        }
        let dir = with_old_mark("old-mark-kept", |path| path.join("sub").join("old-mark"));
        let old = dir.legacy().unwrap().mark.clone();
        let sub = old.parent().unwrap().to_owned();
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(&old, "").unwrap();
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o500)).unwrap();
        let host = FakeHost::with_forwarding("1", "0");
        let error = cleanup(host.as_ref(), &dir).unwrap_err();
        assert!(error.to_string().contains("old active mark"), "{error}");
        assert!(old.exists());
        assert!(dir.has_mark(), "the next start cleans up again");
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(cleanup(host.as_ref(), &dir).unwrap(), 0);
        assert!(!old.exists());
        remove(&dir);
    }
}
