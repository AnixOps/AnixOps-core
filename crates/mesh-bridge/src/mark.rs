//! The content of the host-wide active mark
//! ([`crate::lock::ACTIVE_MARK_PATH`]) and the cleanup that goes with it.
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

use std::io;
use std::path::Path;
use std::sync::Mutex;

use outbound_mesh::IpNet;

use crate::apply::{cleanup_marked, FlowLists, Host, IPV4_FORWARD};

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

/// Opens the mark without following a link, as [`touch`] writes it.
fn open_mark(mark: &Path, options: &mut std::fs::OpenOptions) -> io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    // `libc` is a dependency on Linux only, which is where marks are used.
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    options.open(mark)
}

/// Reads the mark; an empty one gives the default content. A missing mark
/// is `NotFound`: whether that means "nothing to do" is the caller's call.
pub fn read(mark: &Path) -> io::Result<MarkContent> {
    use std::io::Read as _;
    let mut text = String::new();
    open_mark(mark, std::fs::OpenOptions::new().read(true))?
        .take(MAX_MARK_BYTES + 1)
        .read_to_string(&mut text)?;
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
pub fn write(mark: &Path, content: &MarkContent) -> io::Result<()> {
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
    let mut file = open_mark(
        mark,
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true),
    )?;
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
pub fn update<T>(mark: &Path, change: impl FnOnce(&mut MarkContent) -> T) -> io::Result<T> {
    modify(mark, true, change).map(|done| done.expect("the mark is created when missing"))
}

/// [`update`] for a mark that is there: a missing mark is left missing and
/// `change` does not run (`None`).
pub fn update_existing<T>(
    mark: &Path,
    change: impl FnOnce(&mut MarkContent) -> T,
) -> io::Result<Option<T>> {
    modify(mark, false, change)
}

fn modify<T>(
    mark: &Path,
    create: bool,
    change: impl FnOnce(&mut MarkContent) -> T,
) -> io::Result<Option<T>> {
    let _serial = UPDATE.lock().unwrap_or_else(|e| e.into_inner());
    let (content, existed) = match read(mark) {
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
        write(mark, &changed)?;
    }
    Ok(Some(done))
}

/// Writes the mark before a table is installed; what it holds stays.
pub fn touch(mark: &Path) -> io::Result<()> {
    open_mark(
        mark,
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false),
    )
    .and_then(|file| file.sync_all())
}

/// Removes every bridge and router table on the host and the tracked
/// connections the mark lists, puts IPv4 forwarding back to 0 when the mark
/// says it was off, then removes the mark. Returns how many tables went;
/// printing it is the caller's job.
///
/// When tables were removed without their lists being read (now or in an
/// earlier run, recorded as `lost`), the mark stays and the error persists
/// until an operator removes the mark by hand.
///
/// When something is left, the mark stays, with the connections still to be
/// deleted written into it. An unreadable mark does not keep the tables:
/// they go, and the mark stays with the error, since its connections and
/// its forwarding record are not known. Forwarding is put back last, after
/// the tables and connections are gone, so that a failure to write it
/// leaves the mark (without its pending lists, which are done) for the next
/// cleanup to try again.
pub fn cleanup(host: &dyn Host, mark: &Path) -> io::Result<usize> {
    let (content, unreadable) = match read(mark) {
        Ok(content) => (content, None),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (MarkContent::default(), None),
        Err(error) => (MarkContent::default(), Some(error)),
    };
    let count = match cleanup_marked(host, &content.pending) {
        Ok(count) => count,
        Err(failure) => {
            if unreadable.is_none() {
                let rest = MarkContent {
                    pending: failure.pending,
                    ipv4_forward_was_off: content.ipv4_forward_was_off,
                    lost: failure.lost.or(content.lost),
                };
                if let Err(error) = write(mark, &rest) {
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
            return Err(match write(mark, &rest) {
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
        // tables remain, so the mark keeps just that.
        let message = format!(
            "bridge tables were removed without reading their lists; tracked connections set up through them may remain until the mark {} is removed by hand (docs/manual-intervention.md): {lost}",
            mark.display()
        );
        let rest = MarkContent {
            lost: Some(lost.clone()),
            ..MarkContent::default()
        };
        return Err(match write(mark, &rest) {
            Ok(()) => io::Error::other(message),
            Err(error) => io::Error::other(format!(
                "{message}; and the mark could not keep the rest: {error}"
            )),
        });
    }
    match std::fs::remove_file(mark) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    Ok(count)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use super::*;
    use crate::apply::tests::FakeHost;
    use crate::conntrack::test_flow;

    fn mark_path(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("mesh-bridge-mark-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("active")
    }

    fn remove(mark: &Path) {
        let _ = std::fs::remove_dir_all(mark.parent().unwrap());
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
            let text = std::fs::read_to_string(&mark).unwrap();
            assert_eq!(text.contains("ipv4_forward_was_off"), flag);
        }
        // Without the flag the bytes are those written before it existed.
        write(&mark, &MarkContent::default()).unwrap();
        assert_eq!(std::fs::read(&mark).unwrap(), br#"{"pending":[]}"#);
        remove(&mark);
    }

    #[test]
    fn an_empty_mark_and_an_old_mark_parse() {
        let mark = mark_path("old");
        std::fs::write(&mark, "").unwrap();
        assert_eq!(read(&mark).unwrap(), MarkContent::default());
        std::fs::write(
            &mark,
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
            std::fs::write(&mark, text).unwrap();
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
        assert!(!mark.exists());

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
        assert!(!mark.exists());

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
        std::fs::write(&mark, "not the mark").unwrap();
        assert!(update(&mark, |_| ()).is_err());
        assert_eq!(std::fs::read(&mark).unwrap(), b"not the mark");
        remove(&mark);
    }

    #[test]
    fn update_existing_leaves_a_missing_mark_missing() {
        let mark = mark_path("update-existing");
        assert_eq!(update_existing(&mark, |_| 1).unwrap(), None);
        assert!(!mark.exists());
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
        assert!(!mark.exists());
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
        assert!(!mark.exists());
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
        assert!(!std::fs::read_to_string(&mark).unwrap().contains("lost"));

        write(&mark, &content).unwrap();
        let host = FakeHost::with_forwarding("1", "0");
        let error = cleanup(host.as_ref(), &mark).unwrap_err();
        assert!(error.to_string().contains("removed by hand"), "{error}");
        assert_eq!(read(&mark).unwrap(), content, "the mark keeps `lost`");
        remove(&mark);
    }

    #[test]
    fn an_unreadable_mark_stays_with_the_error() {
        let mark = mark_path("garbled");
        std::fs::write(&mark, "not the mark").unwrap();
        let host = FakeHost::with_forwarding("1", "0");
        assert_eq!(
            cleanup(host.as_ref(), &mark).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(std::fs::read(&mark).unwrap(), b"not the mark");
        remove(&mark);
    }
}
