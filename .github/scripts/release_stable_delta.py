"""Allow only the Cargo workspace version and release notes to change after the RC."""

import re
import subprocess
import sys
import tomllib
from pathlib import PurePosixPath


def git(*args):
    return subprocess.check_output(["git", *args])


def read_blob(commit, path):
    return git("cat-file", "blob", f"{commit}:{path}").decode()


def is_fuzz_lock(path):
    parts = PurePosixPath(path).parts
    return len(parts) == 4 and parts[0] == "crates" and parts[2:] == ("fuzz", "Cargo.lock")


def fuzz_lock_paths(commit):
    paths = git("ls-tree", "-r", "--name-only", "-z", commit, "--", "crates").decode().split("\0")
    return sorted(path for path in paths if path and is_fuzz_lock(path))


def check_changed_paths(rc, stable):
    allowed = {b"Cargo.toml", b"Cargo.lock", b"CHANGELOG.md"}
    diff = git(
        "diff", "--raw", "-z", "--no-renames", "--ignore-submodules=none",
        rc, stable, "--",
    )
    records = diff.split(b"\0")[:-1]
    for details, path in zip(records[::2], records[1::2], strict=True):
        old_mode, new_mode, _, _, status = details[1:].split()
        if (
            (path not in allowed and not is_fuzz_lock(path.decode(errors="surrogateescape")))
            or status != b"M"
            or old_mode != new_mode
            or old_mode not in {b"100644", b"100755"}
        ):
            raise ValueError(f"unexpected tree change at {path.decode(errors='backslashreplace')!r}")


def check_manifest_bump(before, after, rc_version, stable_version):
    rc_manifest = tomllib.loads(before)
    stable_manifest = tomllib.loads(after)
    before_lines = before.splitlines(keepends=True)
    after_lines = after.splitlines(keepends=True)
    changes = [(old, new) for old, new in zip(before_lines, after_lines) if old != new]
    version_line = re.compile(rf'^(version[ \t]*=[ \t]*"){re.escape(rc_version)}(")')
    if (
        rc_manifest["workspace"]["package"]["version"] != rc_version
        or stable_manifest["workspace"]["package"]["version"] != stable_version
        or len(before_lines) != len(after_lines)
        or len(changes) != 1
        or version_line.sub(rf"\g<1>{stable_version}\g<2>", changes[0][0]) != changes[0][1]
    ):
        raise ValueError("Cargo.toml must contain only the workspace version bump")
    return rc_manifest


def inherited_workspace_packages(rc, manifest):
    packages = [manifest.get("package", {})]
    for member in manifest["workspace"]["members"]:
        member_manifest = PurePosixPath(member) / "Cargo.toml"
        packages.append(tomllib.loads(read_blob(rc, member_manifest))["package"])
    return {package["name"] for package in packages if package.get("version") == {"workspace": True}}


def replace_lock_line(section, before, after):
    pattern = rf"(?m)^{re.escape(before)}(?=\r?$)"
    section, updates = re.subn(pattern, lambda _: after, section)
    if updates != 1:
        raise ValueError("unexpected Cargo.lock layout in the published RC")
    return section


def expected_lockfile(before, inherited, rc_version, stable_version, partial=False):
    """Return the lockfile after the bump; partial lets a fuzz lock hold only some inheriting packages."""
    lockfile = tomllib.loads(before)
    packages = lockfile["package"]
    if partial:
        present = {
            package["name"]
            for package in packages
            if "source" not in package and package["version"] == rc_version
        }
        inherited = inherited & present
    # Match the Cargo-generated sections, keeping every byte outside of the
    # workspace package version and its version-qualified references.
    sections = re.split(r"(?m)(?=^\[\[package\]\]\r?$)", before)
    if len(sections) != len(packages) + 1:
        raise ValueError("unexpected Cargo.lock layout in the published RC")
    bumped = set()
    references = {f"{name} {rc_version}": f"{name} {stable_version}" for name in inherited}
    for index, package in enumerate(packages, start=1):
        section = sections[index]
        name = package["name"]
        if name in inherited and "source" not in package and package["version"] == rc_version:
            section = replace_lock_line(section, f'version = "{rc_version}"', f'version = "{stable_version}"')
            bumped.add(name)
        for dependency in package.get("dependencies", []):
            if dependency in references:
                section = replace_lock_line(section, f' "{dependency}",', f' "{references[dependency]}",')
        replacement = package.get("replace")
        if replacement in references:
            section = replace_lock_line(
                section, f'replace = "{replacement}"', f'replace = "{references[replacement]}"'
            )
        sections[index] = section
    if (not inherited and not partial) or bumped != inherited:
        raise ValueError("the published RC's Cargo.lock must record the RC version of each inheriting workspace package")
    return "".join(sections)


def check_stable_delta(rc, stable, rc_version, stable_version):
    check_changed_paths(rc, stable)
    rc_manifest = check_manifest_bump(
        read_blob(rc, "Cargo.toml"), read_blob(stable, "Cargo.toml"), rc_version, stable_version
    )
    inherited = inherited_workspace_packages(rc, rc_manifest)
    expected = expected_lockfile(read_blob(rc, "Cargo.lock"), inherited, rc_version, stable_version)
    if expected != read_blob(stable, "Cargo.lock"):
        raise ValueError("Cargo.lock must contain only the inherited workspace version updates")
    # Every cargo-fuzz lockfile of the RC must carry the same bump (none may stay stale).
    for path in fuzz_lock_paths(rc):
        expected = expected_lockfile(read_blob(rc, path), inherited, rc_version, stable_version, partial=True)
        if expected != read_blob(stable, path):
            raise ValueError(f"{path} must contain only the inherited workspace version updates")


if __name__ == "__main__":
    rc, stable, rc_tag, stable_tag = sys.argv[1:]
    try:
        check_stable_delta(rc, stable, rc_tag.removeprefix("v"), stable_tag.removeprefix("v"))
    except (KeyError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(
            f"::error::{stable_tag} may only update Cargo workspace versions and CHANGELOG.md "
            f"since {rc_tag}. Publish a new RC for other changes. {error}"
        )
