//! Identity switch of the device commands on Linux (`docs/deploy/mesh-device.md`,
//! "运行身份").
//!
//! The device commands (`device`, `enroll`, `device-status`,
//! `subnet-request`, `region-request`, `device-config`) take a state
//! directory. When root starts one on a state directory that belongs to
//! another user, the process becomes that user before it opens the
//! directory, so that what it reads and writes there is done with that
//! user's rights and a compromised process cannot rewrite the system,
//! install itself or read other services' secrets. Only `device` keeps a
//! capability: `CAP_NET_ADMIN`, which the virtual interface, its addresses
//! and routes need ([`crate::tun`]); it is also made inheritable and
//! ambient, so that the `nft` child of the subnet router has it too under
//! `no_new_privs`. A state directory that belongs to root
//! (or does not exist yet) leaves the process as it is.
//!
//! The decision ([`decide`]) and the capability sets ([`Command::kept`],
//! [`cap_data`]) are pure and tested; the switch itself ([`enter`]) is a
//! fixed sequence of system calls in which every step must succeed. A
//! failure is an error exit: the process never goes on as root.

use std::io;
use std::path::Path;

use crate::device_run::{Exit, EXIT_OTHER, EXIT_USAGE};

/// `CAP_NET_ADMIN` (linux/capability.h).
pub const CAP_NET_ADMIN: u32 = 12;

// prctl(2) options. Written out here: they are the same on every
// architecture, and the libc crate does not carry all of them for every
// libc.
const PR_SET_KEEPCAPS: libc::c_int = 8;
const PR_CAPBSET_READ: libc::c_int = 23;
const PR_CAPBSET_DROP: libc::c_int = 24;
const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
const PR_GET_NO_NEW_PRIVS: libc::c_int = 39;
const PR_CAP_AMBIENT: libc::c_int = 47;
const PR_CAP_AMBIENT_IS_SET: libc::c_ulong = 1;
const PR_CAP_AMBIENT_RAISE: libc::c_ulong = 2;
const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;

/// `_LINUX_CAPABILITY_VERSION_3`: two 32-bit words per set.
const CAPABILITY_VERSION_3: u32 = 0x2008_0522;

/// The device commands that take a state directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Device,
    Enroll,
    DeviceStatus,
    SubnetRequest,
    RegionRequest,
    DeviceConfig,
}

impl Command {
    /// The command of a subcommand name; `None` for the others.
    pub fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "device" => Self::Device,
            "enroll" => Self::Enroll,
            "device-status" => Self::DeviceStatus,
            "subnet-request" => Self::SubnetRequest,
            "region-request" => Self::RegionRequest,
            "device-config" => Self::DeviceConfig,
            _ => return None,
        })
    }

    /// The capabilities (a bit set, bit `n` is capability `n`) the process
    /// keeps after the switch: `CAP_NET_ADMIN` for `device`, none for the
    /// others. `CAP_NET_BIND_SERVICE` is not kept: Control gives every
    /// network the port 11010 (anix-control `internal/meshregion`), so no
    /// listener needs a port below 1024.
    pub fn kept(self) -> u64 {
        match self {
            Self::Device => 1 << CAP_NET_ADMIN,
            _ => 0,
        }
    }
}

/// What `lstat` shows of the state directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observed {
    /// Not there (or not to be looked at: the later open reports it).
    Missing,
    /// A directory of this owner.
    Directory { uid: u32 },
    /// A link or anything that is not a directory, of this owner.
    NotDirectory { uid: u32 },
}

/// What to do before the state directory is opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Go on as the process is.
    Stay,
    /// Become `uid` and keep the capability set `kept`.
    Switch { uid: u32, kept: u64 },
    /// Refuse, with the reason.
    Refuse(String),
}

/// The rule: a missing directory or one of root changes nothing; a link or
/// file of another user is refused; a directory of another user is
/// switched to when the process is root, and left alone when it already
/// is that user (or someone else, which the checks of the open refuse as
/// before).
pub fn decide(observed: Observed, euid: u32, command: Command) -> Decision {
    match observed {
        Observed::Missing => Decision::Stay,
        Observed::Directory { uid: 0 } | Observed::NotDirectory { uid: 0 } => Decision::Stay,
        Observed::NotDirectory { .. } => {
            Decision::Refuse("the state directory must not be a link".to_owned())
        }
        Observed::Directory { uid } if euid == 0 => Decision::Switch {
            uid,
            kept: command.kept(),
        },
        Observed::Directory { .. } => Decision::Stay,
    }
}

/// `lstat` of the state directory.
fn observe(dir: &Path) -> Observed {
    use std::os::unix::fs::MetadataExt;
    let Ok(metadata) = std::fs::symlink_metadata(dir) else {
        return Observed::Missing;
    };
    let uid = metadata.uid();
    if metadata.is_dir() {
        Observed::Directory { uid }
    } else {
        Observed::NotDirectory { uid }
    }
}

/// One of the three sets of a capability word pair, as `capset(2)` takes
/// them.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CapData {
    pub effective: u32,
    pub permitted: u32,
    pub inheritable: u32,
}

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: libc::c_int,
}

/// The `capset(2)` data of the set `kept`: permitted, effective and
/// inheritable hold exactly it (all empty when nothing is kept). The
/// inheritable set is what lets the kept capability go on to a child
/// process through the ambient set ([`raise_ambient`]).
pub fn cap_data(kept: u64) -> [CapData; 2] {
    let word = |bits: u32| CapData {
        effective: bits,
        permitted: bits,
        inheritable: bits,
    };
    [word(kept as u32), word((kept >> 32) as u32)]
}

fn failure(step: &str, detail: impl std::fmt::Display) -> Exit {
    Exit {
        code: EXIT_OTHER,
        kind: "privilege",
        detail: format!("{step}: {detail}"),
    }
}

fn last_error(step: &str) -> Exit {
    failure(step, io::Error::last_os_error())
}

fn prctl(option: libc::c_int, a: libc::c_ulong, b: libc::c_ulong) -> libc::c_int {
    let unused: libc::c_ulong = 0;
    // SAFETY: the options used here take integers only.
    unsafe { libc::prctl(option, a, b, unused, unused) }
}

/// How many capabilities the kernel has (the first number
/// `PR_CAPBSET_READ` refuses), at most 64.
fn capability_count() -> u32 {
    let mut count = 0;
    while count < 64 && prctl(PR_CAPBSET_READ, libc::c_ulong::from(count), 0) >= 0 {
        count += 1;
    }
    count
}

/// The primary group of `uid`; `None` when there is no password entry.
fn primary_group(uid: u32) -> Option<u32> {
    let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let mut buffer = vec![0u8; 1024];
    loop {
        // SAFETY: valid pointers; the buffer outlives the call and `entry`
        // is read only when the call reports a match.
        let status = unsafe {
            libc::getpwuid_r(
                uid,
                entry.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            )
        };
        if status == libc::ERANGE && buffer.len() < 1 << 20 {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }
        if status != 0 || result.is_null() {
            return None;
        }
        // SAFETY: the call filled `entry`.
        return Some(unsafe { entry.assume_init() }.pw_gid);
    }
}

fn set_capabilities(kept: u64) -> Result<(), Exit> {
    let header = CapHeader {
        version: CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = cap_data(kept);
    let header: *const CapHeader = &header;
    // SAFETY: the structures are what capset(2) takes for version 3.
    let status = unsafe { libc::syscall(libc::SYS_capset, header, data.as_ptr()) };
    if status != 0 {
        return Err(last_error("capset"));
    }
    Ok(())
}

fn get_capabilities() -> Result<[CapData; 2], Exit> {
    let header = CapHeader {
        version: CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapData::default(); 2];
    let header: *const CapHeader = &header;
    // SAFETY: the structures are what capget(2) fills for version 3.
    let status = unsafe { libc::syscall(libc::SYS_capget, header, data.as_mut_ptr()) };
    if status != 0 {
        return Err(last_error("capget"));
    }
    Ok(data)
}

/// Removes every capability but `kept` from the bounding set. Needs
/// `CAP_SETPCAP`, so it runs while the process is still root.
fn restrict_bounding_set(kept: u64) -> Result<(), Exit> {
    for capability in 0..capability_count() {
        if kept & (1 << capability) != 0 {
            continue;
        }
        let bit = libc::c_ulong::from(capability);
        let present = prctl(PR_CAPBSET_READ, bit, 0);
        if present < 0 {
            return Err(last_error("PR_CAPBSET_READ"));
        }
        if present == 1 && prctl(PR_CAPBSET_DROP, bit, 0) != 0 {
            return Err(last_error("PR_CAPBSET_DROP"));
        }
    }
    Ok(())
}

fn clear_ambient() -> Result<(), Exit> {
    if prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0) != 0 {
        let error = io::Error::last_os_error();
        // Kernels before 4.3 have no ambient set: nothing to clear.
        if error.raw_os_error() != Some(libc::EINVAL) {
            return Err(failure("PR_CAP_AMBIENT_CLEAR_ALL", error));
        }
    }
    Ok(())
}

/// Puts every capability of `kept` into the ambient set, so that a child
/// process (the `nft` program the subnet router runs) has it too although
/// it is not a set-user-id program and `no_new_privs` is set. Needs the
/// capabilities in both the permitted and the inheritable set, which
/// [`set_capabilities`] has just made so. Nothing is raised for a command
/// that keeps nothing.
fn raise_ambient(kept: u64) -> Result<(), Exit> {
    for capability in 0..64u32 {
        if kept & (1 << capability) != 0
            && prctl(
                PR_CAP_AMBIENT,
                PR_CAP_AMBIENT_RAISE,
                libc::c_ulong::from(capability),
            ) != 0
        {
            return Err(last_error("PR_CAP_AMBIENT_RAISE"));
        }
    }
    Ok(())
}

/// The sequence, in this order (design `openwrt-privilege-drop.md` §3):
/// look up the group; drop the bounding set and the ambient set while the
/// process can still do it; keep the permitted set across the user change
/// (`device` only); `setgroups(0)`, `setgid`, `setuid`; set the
/// capabilities to exactly `kept` and raise them into the ambient set; no
/// new privileges; check the result.
fn switch(uid: u32, kept: u64) -> Result<(), Exit> {
    // The calls below act on the calling thread only: with another thread
    // alive, it would keep root's bounding set and lack no_new_privs.
    let status = match std::fs::read_to_string("/proc/self/status") {
        Ok(text) => text,
        Err(error) => return Err(failure("thread check", error)),
    };
    if thread_count(&status) != Some(1) {
        return Err(failure(
            "thread check",
            "the process is not single-threaded; the identity switch must run first",
        ));
    }
    let gid = primary_group(uid).ok_or_else(|| Exit {
        code: EXIT_USAGE,
        kind: "state",
        detail: format!("uid {uid} has no password entry"),
    })?;
    restrict_bounding_set(kept)?;
    clear_ambient()?;
    if kept != 0 && prctl(PR_SET_KEEPCAPS, 1, 0) != 0 {
        return Err(last_error("PR_SET_KEEPCAPS"));
    }
    // SAFETY: plain system calls; a null list with size 0 empties the
    // supplementary groups.
    if unsafe { libc::setgroups(0, std::ptr::null()) } != 0 {
        return Err(last_error("setgroups"));
    }
    // SAFETY: as above.
    if unsafe { libc::setgid(gid) } != 0 {
        return Err(last_error("setgid"));
    }
    // SAFETY: as above.
    if unsafe { libc::setuid(uid) } != 0 {
        return Err(last_error("setuid"));
    }
    // The user change cleared the effective set; the permitted set (kept
    // across it for `device`) is now cut to exactly what stays.
    set_capabilities(kept)?;
    if kept != 0 && prctl(PR_SET_KEEPCAPS, 0, 0) != 0 {
        return Err(last_error("PR_SET_KEEPCAPS"));
    }
    raise_ambient(kept)?;
    if prctl(PR_SET_NO_NEW_PRIVS, 1, 0) != 0 {
        return Err(last_error("PR_SET_NO_NEW_PRIVS"));
    }
    verify(uid, gid, kept)
}

/// What the process must look like after the switch; any difference is an
/// error.
fn verify(uid: u32, gid: u32, kept: u64) -> Result<(), Exit> {
    let wrong = |what: &str| failure("self-check", what);
    let (mut real, mut effective, mut saved) = (0, 0, 0);
    // SAFETY: valid pointers.
    if unsafe { libc::getresuid(&mut real, &mut effective, &mut saved) } != 0 {
        return Err(last_error("getresuid"));
    }
    if (real, effective, saved) != (uid, uid, uid) {
        return Err(wrong("the user ids are not all the target user"));
    }
    // SAFETY: valid pointers.
    if unsafe { libc::getresgid(&mut real, &mut effective, &mut saved) } != 0 {
        return Err(last_error("getresgid"));
    }
    if (real, effective, saved) != (gid, gid, gid) {
        return Err(wrong("the group ids are not all the target group"));
    }
    // SAFETY: a size of 0 only counts.
    if unsafe { libc::getgroups(0, std::ptr::null_mut()) } != 0 {
        return Err(wrong("supplementary groups are left"));
    }
    // SAFETY: plain system call; it must be refused.
    if unsafe { libc::setuid(0) } == 0 {
        return Err(wrong("the process can become root again"));
    }
    if get_capabilities()? != cap_data(kept) {
        return Err(wrong("capability sets differ from the expected"));
    }
    for capability in 0..capability_count() {
        let bit = libc::c_ulong::from(capability);
        let expected = i32::from(kept & (1 << capability) != 0);
        if prctl(PR_CAPBSET_READ, bit, 0) != expected {
            return Err(wrong("the bounding set is not the expected one"));
        }
        // An error here means a kernel without the ambient set, which is
        // fine for a capability that must not be in it.
        let ambient = prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, bit);
        if ambient == 1 && kept & (1 << capability) == 0 {
            return Err(wrong("the ambient set holds more than the kept set"));
        }
        if ambient != 1 && kept & (1 << capability) != 0 {
            return Err(wrong("the ambient set lacks the kept set"));
        }
    }
    if prctl(PR_GET_NO_NEW_PRIVS, 0, 0) != 1 {
        return Err(wrong("no_new_privs is not set"));
    }
    Ok(())
}

/// The `Threads:` value of a `/proc/<pid>/status` text.
fn thread_count(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Threads:"))
        .and_then(|value| value.trim().parse().ok())
}

/// Called after the command line is read and before the state directory
/// is opened (and after anything only root can read has been read).
pub fn enter(command: Command, state_dir: &Path) -> Result<(), Exit> {
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    match decide(observe(state_dir), euid, command) {
        Decision::Stay => Ok(()),
        Decision::Refuse(detail) => Err(Exit {
            code: EXIT_USAGE,
            kind: "state",
            detail: format!("{}: {detail}", state_dir.display()),
        }),
        Decision::Switch { uid, kept } => switch(uid, kept),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Command; 6] = [
        Command::Device,
        Command::Enroll,
        Command::DeviceStatus,
        Command::SubnetRequest,
        Command::RegionRequest,
        Command::DeviceConfig,
    ];

    #[test]
    fn a_missing_or_root_directory_changes_nothing() {
        for command in ALL {
            for euid in [0, 1000] {
                assert_eq!(decide(Observed::Missing, euid, command), Decision::Stay);
                assert_eq!(
                    decide(Observed::Directory { uid: 0 }, euid, command),
                    Decision::Stay
                );
                // The later open refuses a link of root, as before.
                assert_eq!(
                    decide(Observed::NotDirectory { uid: 0 }, euid, command),
                    Decision::Stay
                );
            }
        }
    }

    #[test]
    fn root_on_a_directory_of_another_user_switches() {
        for command in ALL {
            assert_eq!(
                decide(Observed::Directory { uid: 123 }, 0, command),
                Decision::Switch {
                    uid: 123,
                    kept: command.kept()
                }
            );
        }
    }

    #[test]
    fn the_owner_already_running_it_is_left_alone() {
        for command in ALL {
            assert_eq!(
                decide(Observed::Directory { uid: 123 }, 123, command),
                Decision::Stay
            );
            // Another user than the owner: the open's own checks refuse.
            assert_eq!(
                decide(Observed::Directory { uid: 123 }, 456, command),
                Decision::Stay
            );
        }
    }

    #[test]
    fn a_link_or_file_of_another_user_is_refused() {
        for command in ALL {
            for euid in [0, 123, 456] {
                assert!(matches!(
                    decide(Observed::NotDirectory { uid: 123 }, euid, command),
                    Decision::Refuse(_)
                ));
            }
        }
    }

    #[test]
    fn only_device_keeps_a_capability_and_it_is_net_admin_alone() {
        for command in ALL {
            let expected = if command == Command::Device {
                1u64 << 12
            } else {
                0
            };
            assert_eq!(command.kept(), expected, "{command:?}");
        }
        // CAP_NET_BIND_SERVICE (10) is not among them.
        assert_eq!(Command::Device.kept() & (1 << 10), 0);
    }

    #[test]
    fn the_thread_count_is_read_from_the_status_text() {
        let text = "Name:\tx\nThreads:\t1\nSigQ:\t0/1\n";
        assert_eq!(thread_count(text), Some(1));
        assert_eq!(thread_count("Threads:\t12\n"), Some(12));
        assert_eq!(thread_count("Name:\tx\n"), None);
        assert_eq!(thread_count("Threads:\tmany\n"), None);
        assert_eq!(thread_count(""), None);
    }

    #[test]
    fn subcommand_names_map_to_commands() {
        let parse = Command::parse;
        assert_eq!(parse("device"), Some(Command::Device));
        assert_eq!(parse("device-config"), Some(Command::DeviceConfig));
        assert_eq!(parse("device-status"), Some(Command::DeviceStatus));
        assert_eq!(parse("enroll"), Some(Command::Enroll));
        assert_eq!(parse("subnet-request"), Some(Command::SubnetRequest));
        assert_eq!(parse("region-request"), Some(Command::RegionRequest));
        assert_eq!(parse("run"), None);
        assert_eq!(parse("takeover"), None);
    }

    #[test]
    fn the_capability_data_holds_exactly_the_kept_set() {
        let none = cap_data(0);
        assert_eq!(none, [CapData::default(); 2]);
        let net_admin = cap_data(Command::Device.kept());
        assert_eq!(
            net_admin[0],
            CapData {
                effective: 1 << 12,
                permitted: 1 << 12,
                inheritable: 1 << 12
            }
        );
        assert_eq!(net_admin[1], CapData::default());
        let high = cap_data(1 << 40);
        assert_eq!(high[0], CapData::default());
        assert_eq!(high[1].permitted, 1 << 8);
        assert_eq!(high[1].effective, 1 << 8);
        assert_eq!(high[1].inheritable, 1 << 8);
    }
}
