#!/usr/bin/env python3
"""Keep the cargo-fuzz workspaces' Cargo.lock consistent with the root Cargo.lock.

Every crates/*/fuzz/Cargo.toml is its own cargo workspace with a checked-in lockfile
(docs/ci-cd-policy.md). The lock must resolve every crates.io/git package shared with the
root lock to the root's version, and record the current workspace version and dependency
sets of the path crates.

  check  verify each fuzz lock (cargo metadata --locked, consistency with the root lock)
  sync   regenerate each fuzz lock from the root lock, keeping fuzz-only pins, then check
"""

import subprocess
import sys
import tomllib
from pathlib import Path

FIX = "python3 .github/scripts/fuzz_lockfiles.py sync"


def locked_sources(lock_text):
    """Return {(name, version, source)} for every package that has a registry/git source."""
    packages = tomllib.loads(lock_text).get("package", [])
    return {(p["name"], p["version"], p["source"]) for p in packages if "source" in p}


def lock_names(lock_text):
    return {p["name"] for p in tomllib.loads(lock_text).get("package", [])}


def inconsistent_packages(fuzz_lock_text, root_lock_text):
    """Fuzz lock packages that share a name with the root lock but differ in version or source.

    Packages absent from the root lock (fuzz-only) are allowed.
    """
    root_names = lock_names(root_lock_text)
    root_sources = locked_sources(root_lock_text)
    return sorted(
        entry
        for entry in locked_sources(fuzz_lock_text)
        if entry[0] in root_names and entry not in root_sources
    )


def fuzz_only_pins(fuzz_lock_text, root_lock_text):
    """Return {name: version} of sourced packages that the root lock does not contain."""
    root_names = lock_names(root_lock_text)
    return {name: version for name, version, _ in locked_sources(fuzz_lock_text) if name not in root_names}


def pins_to_restore(old_pins, new_text):
    """Return [(name, new_version, old_version)] for remembered pins that resolved differently."""
    current = {}
    for name, version, _ in locked_sources(new_text):
        current.setdefault(name, set()).add(version)
    restore = []
    for name, old in sorted(old_pins.items()):
        versions = current.get(name)
        if not versions or old in versions:
            continue
        for new in sorted(versions):
            restore.append((name, new, old))
    return restore


def fuzz_workspaces(root):
    return sorted(path.parent for path in Path(root).glob("crates/*/fuzz/Cargo.toml"))


def cargo(*args):
    return subprocess.run(["cargo", *args], capture_output=True, text=True, check=False)


def metadata(workspace, locked):
    flags = ["--locked"] if locked else []
    return cargo("metadata", *flags, "--format-version", "1", "--manifest-path", str(workspace / "Cargo.toml"))


def check_workspace(workspace, root_lock_text):
    """Return the list of problems of one fuzz workspace (empty when it is fine)."""
    lock = workspace / "Cargo.lock"
    if not lock.is_file():
        return [f"{lock} is missing; run `{FIX}` and commit it"]
    problems = []
    result = metadata(workspace, locked=True)
    if result.returncode != 0:
        detail = result.stderr.strip().splitlines()
        problems.append(
            f"{lock} is out of date (cargo metadata --locked failed: {detail[-1] if detail else 'no output'}); "
            f"run `{FIX}` and commit the result"
        )
    for name, version, source in inconsistent_packages(
        lock.read_text(encoding="utf-8"), root_lock_text
    ):
        problems.append(
            f"{lock} resolves {name} {version} ({source}), which the root Cargo.lock does not; "
            f"run `{FIX}` and commit the result"
        )
    return problems


def check(root):
    root_lock_text = (Path(root) / "Cargo.lock").read_text(encoding="utf-8")
    workspaces = fuzz_workspaces(root)
    if not workspaces:
        print("::error::no crates/*/fuzz/Cargo.toml found")
        return 1
    failed = False
    for workspace in workspaces:
        for problem in check_workspace(workspace, root_lock_text):
            print(f"::error file={workspace / 'Cargo.lock'}::{problem}")
            failed = True
    if not failed:
        print(f"{len(workspaces)} fuzz lockfile(s) are consistent with the root Cargo.lock")
    return 1 if failed else 0


def sync(root):
    root_lock = Path(root) / "Cargo.lock"
    root_lock_text = root_lock.read_text(encoding="utf-8")
    for workspace in fuzz_workspaces(root):
        lock = workspace / "Cargo.lock"
        old_pins = (
            fuzz_only_pins(lock.read_text(encoding="utf-8"), root_lock_text) if lock.is_file() else {}
        )
        lock.write_text(root_lock_text, encoding="utf-8", newline="")
        result = metadata(workspace, locked=False)
        if result.returncode != 0:
            print(f"::error file={lock}::cargo metadata failed: {result.stderr.strip()}")
            return 1
        for name, new, old in pins_to_restore(old_pins, lock.read_text(encoding="utf-8")):
            update = cargo(
                "update", "--manifest-path", str(workspace / "Cargo.toml"),
                "-p", f"{name}@{new}", "--precise", old,
            )
            if update.returncode != 0:
                print(f"::error file={lock}::cannot keep {name} at {old}: {update.stderr.strip()}")
                return 1
        print(f"synced {lock}")
    return check(root)


def main(argv):
    if len(argv) != 2 or argv[1] not in {"check", "sync"}:
        print(__doc__)
        return 2
    root = subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip()
    return check(root) if argv[1] == "check" else sync(root)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
