//! The real Windows process table, read for a child we start.

use super::{Host, RealHost, Signal};
use std::process::Command;

#[test]
fn a_child_process_is_read_exactly() {
    let dir = std::env::temp_dir().join(format!("mesh-node-proc-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut child = Command::new("cmd.exe")
        .args(["/d", "/c", "ping -n 30 127.0.0.1 >nul"])
        .env("MESH_NODE_TEST", "a b=c")
        .current_dir(&dir)
        .spawn()
        .unwrap();
    let host = RealHost::default();
    let pid = child.id();
    assert!(host.list_pids().unwrap().contains(&pid));
    let info = host.process_info(pid).unwrap();
    let exe = info.exe.unwrap().to_ascii_lowercase();
    assert!(exe.ends_with(r"\cmd.exe"), "{exe}");
    assert_eq!(info.argv[1..], ["/d", "/c", "ping -n 30 127.0.0.1 >nul"]);
    assert!(
        info.environ
            .contains(&("MESH_NODE_TEST".to_string(), "a b=c".to_string())),
        "names read: {:?}",
        info.environ
            .iter()
            .map(|(name, _)| name)
            .collect::<Vec<_>>()
    );
    let cwd = info.cwd.unwrap().to_ascii_lowercase();
    let expected = dir.display().to_string().to_ascii_lowercase();
    assert_eq!(cwd.trim_end_matches('\\'), expected.trim_end_matches('\\'));
    assert_eq!(info.ppid, Some(std::process::id()));
    // Run by the same account as this test.
    let own = host.process_info(std::process::id()).unwrap();
    assert!(info.sid.is_some());
    assert_eq!(info.sid, own.sid);

    assert!(host.signal(pid, Signal::Kill).unwrap());
    child.wait().unwrap();
    // Our handle keeps the ended process's object; let it go.
    drop(child);
    assert_eq!(
        host.process_info(pid).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
    assert!(!host.signal(pid, Signal::Kill).unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}

fn icacls(args: &[&str]) {
    let status = Command::new("icacls.exe").args(args).status().unwrap();
    assert!(status.success(), "icacls {args:?}");
}

#[test]
fn state_directories_must_be_closed_to_other_accounts() {
    let host = RealHost::default();
    // Under the user's profile: owned by and open to this account.
    let open = std::env::temp_dir().join(format!("mesh-node-state-{}", std::process::id()));
    std::fs::create_dir_all(&open).unwrap();
    let error = host
        .write_state(&open.join("takeover.json"), b"{}")
        .unwrap_err();
    assert_eq!(
        error.kind(),
        std::io::ErrorKind::PermissionDenied,
        "{error}"
    );
    let _ = std::fs::remove_dir_all(&open);

    // Under ProgramData, owned by and open to the administrators and
    // the system only, as the installer leaves it.
    let program_data = std::env::var_os("ProgramData").unwrap();
    let closed =
        std::path::Path::new(&program_data).join(format!("mesh-node-state-{}", std::process::id()));
    std::fs::create_dir_all(&closed).unwrap();
    let path = closed.display().to_string();
    icacls(&[&path, "/setowner", "*S-1-5-32-544"]);
    icacls(&[
        &path,
        "/inheritance:r",
        "/grant:r",
        "*S-1-5-18:(OI)(CI)F",
        "*S-1-5-32-544:(OI)(CI)F",
    ]);
    let file = closed.join("takeover.json");
    host.write_state(&file, b"{\"a\":1}").unwrap();
    assert_eq!(host.read_state(&file).unwrap(), b"{\"a\":1}");
    assert!(host
        .try_lock(&closed.join("takeover.lock"), "test")
        .unwrap());
    host.unlock(&closed.join("takeover.lock"));

    // Another account allowed to write there: refused.
    icacls(&[&path, "/grant", "*S-1-5-32-545:(OI)(CI)M"]);
    let error = host.read_state(&file).unwrap_err();
    assert_eq!(
        error.kind(),
        std::io::ErrorKind::PermissionDenied,
        "{error}"
    );
    icacls(&[&path, "/remove:g", "*S-1-5-32-545"]);
    host.read_state(&file).unwrap();

    // A junction on the way: refused.
    let junction = std::path::Path::new(&program_data)
        .join(format!("mesh-node-junction-{}", std::process::id()));
    let status = Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(&junction)
        .arg(&closed)
        .status()
        .unwrap();
    assert!(status.success());
    let error = host
        .read_state(&junction.join("takeover.json"))
        .unwrap_err();
    assert_eq!(
        error.kind(),
        std::io::ErrorKind::PermissionDenied,
        "{error}"
    );
    let _ = std::fs::remove_dir(&junction);
    let _ = std::fs::remove_dir_all(&closed);
}
