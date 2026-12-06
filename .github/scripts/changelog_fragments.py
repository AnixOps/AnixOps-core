#!/usr/bin/env python3
"""CHANGELOG fragments: PR check, release compile and prune (docs/release-strategy.md「更新日志片段」).

Every pull request adds one fragment file under changelog.d/ instead of editing CHANGELOG.md, so parallel pull
requests no longer conflict on the "Unreleased" section. The release-prep pull request compiles the fragments
into a "## vX.Y.Z[-rc.N] - YYYY-MM-DD" section (the section release-version-check.sh requires) and deletes them.

Usage:
  changelog_fragments.py check BASE_SHA HEAD_SHA     pull request check, run from the repository root
  changelog_fragments.py compile VERSION [--date YYYY-MM-DD] [--branch NAME]
  changelog_fragments.py prune NAME...               delete the named fragments (forward-sync to main)
"""

import argparse
import datetime
import os
import re
import subprocess
import sys

FRAGMENT_DIR = "changelog.d"
CHANGELOG = "CHANGELOG.md"
README = "README.md"

# File-name category -> CHANGELOG.md "###" heading; the order is the order inside a version section.
CATEGORIES = [
    ("upgrade", "从上一个小版本升级"),
    ("security", "Security"),
    ("added", "Added"),
    ("changed", "Changed"),
    ("fixed", "Fixed"),
    ("removed", "Removed"),
    ("mesh", "Mesh"),
    ("engine", "引擎"),
    ("release-process", "Release process"),
]
CATEGORY_ORDER = {key: index for index, (key, _) in enumerate(CATEGORIES)}
HEADINGS = dict(CATEGORIES)

FRAGMENT_NAME = re.compile(r"^(?P<id>[0-9]+|[a-z0-9][a-z0-9-]*)\.(?P<category>[a-z]+(?:-[a-z]+)*)\.md$")
VERSION = re.compile(r"^v(?P<minor>\d+\.\d+)\.\d+(?:-rc\.\d+)?$")
RELEASE_BRANCH = re.compile(r"^release/(?P<minor>\d+\.\d+)$")

# Pull requests that change these paths are user-visible and need a fragment. Cargo manifests and lock files
# alone (dependency bumps, version bumps) and Markdown files do not.
CODE_PREFIXES = ("crates/", "apps/", "third_party/")
NON_VISIBLE_NAMES = ("Cargo.toml", "Cargo.lock")


def parse_name(name):
    """Return (id, category) for a valid fragment file name, else None."""
    match = FRAGMENT_NAME.match(name)
    if not match or match.group("category") not in CATEGORY_ORDER:
        return None
    return match.group("id"), match.group("category")


def content_errors(text):
    if not text.strip():
        return ["is empty"]
    lines = [line for line in text.splitlines() if line.strip()]
    errors = []
    if not lines[0].startswith("- "):
        errors.append('must start with a "- " bullet, exactly as it appears in CHANGELOG.md')
    if any(line.lstrip().startswith("#") for line in lines):
        errors.append("must not contain headings; the category comes from the file name")
    return errors


def sort_key(name):
    ident, category = parse_name(name)
    number = (0, int(ident), ident) if ident.isdigit() else (1, 0, ident)
    return CATEGORY_ORDER[category], number


def unreleased_section(text):
    """The text from the '## Unreleased' heading up to the next '## ' heading ('' when there is none)."""
    lines = text.splitlines()
    start = next((i for i, line in enumerate(lines) if line.strip() == "## Unreleased"), None)
    if start is None:
        return ""
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")), len(lines))
    return "\n".join(lines[start:end]).strip()


TEST_DIRS = ("tests", "benches", "fuzz")


def is_test_path(path):
    """Test-only code under crates/ or apps/: tests/, benches/, fuzz/ segments, *_test.rs and tests.rs."""
    if not path.startswith(("crates/", "apps/")):
        return False
    parts = path.split("/")
    name = parts[-1]
    return any(part in TEST_DIRS for part in parts[:-1]) or name == "tests.rs" or name.endswith("_test.rs")


def is_code_path(path):
    if os.path.basename(path) in NON_VISIBLE_NAMES or path.endswith(".md") or is_test_path(path):
        return False
    return path.startswith(CODE_PREFIXES)


def git(*args, check=True):
    result = subprocess.run(["git", *args], capture_output=True, text=True, encoding="utf-8")
    if check and result.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {result.stderr.strip()}")
    return result


def git_show(rev, path):
    result = git("show", f"{rev}:{path}", check=False)
    return result.stdout if result.returncode == 0 else None


def check(base, head):
    """Return the list of errors for the pull request diff base...head."""
    # Compare against the merge base, not the base tip: a branch that is behind must not be blamed for what the base changed.
    base = git("merge-base", base, head).stdout.strip()
    if git_show(base, f"{FRAGMENT_DIR}/{README}") is None:
        print(f"notice: {FRAGMENT_DIR}/{README} does not exist on the base yet; fragment rules start after this change lands.")
        return []
    diff = git("diff", "--name-status", "--no-renames", f"{base}...{head}").stdout
    changes = [line.split("\t", 1) for line in diff.splitlines() if line]
    errors = []
    added_ok = 0
    deleted = 0
    code_paths = []
    for status, path in changes:
        if path.startswith(FRAGMENT_DIR + "/"):
            name = path[len(FRAGMENT_DIR) + 1:]
            if name == README:
                continue
            if status == "D":
                deleted += 1
                continue
            if "/" in name or parse_name(name) is None:
                known = ", ".join(key for key, _ in CATEGORIES)
                errors.append(f"{path}: name must be <PR number or slug>.<category>.md, category one of: {known}")
                continue
            problems = content_errors(git_show(head, path) or "")
            errors.extend(f"{path}: {problem}" for problem in problems)
            if status == "A" and not problems:
                added_ok += 1
        elif is_code_path(path):
            code_paths.append(path)
    release_prep = deleted > 0
    base_changelog = git_show(base, CHANGELOG) or ""
    head_changelog = git_show(head, CHANGELOG) or ""
    if unreleased_section(base_changelog) != unreleased_section(head_changelog) and not release_prep:
        errors.append(
            f"{CHANGELOG}: do not edit the Unreleased section; add a fragment under {FRAGMENT_DIR}/ "
            "(only a release-prep change that compiles and deletes fragments may touch it)"
        )
    if release_prep:
        if code_paths:
            errors.append(f"a release-prep change (deletes fragments) must not change code: {', '.join(code_paths[:5])}")
    elif code_paths and added_ok == 0:
        errors.append(
            f"user-visible change ({code_paths[0]}{' ...' if len(code_paths) > 1 else ''}) needs a new valid "
            f"fragment {FRAGMENT_DIR}/<PR number>.<category>.md; see {FRAGMENT_DIR}/{README}"
        )
    return errors


def list_fragments(directory):
    names = []
    errors = []
    for name in sorted(os.listdir(directory)):
        if name == README or name.startswith("."):
            continue
        path = os.path.join(directory, name)
        if parse_name(name) is None or not os.path.isfile(path):
            errors.append(f"{path}: not a valid fragment name")
            continue
        with open(path, encoding="utf-8") as handle:
            errors.extend(f"{path}: {problem}" for problem in content_errors(handle.read()))
        names.append(name)
    return sorted(names, key=sort_key), errors


def compile_fragments(version, date, changelog=CHANGELOG, directory=FRAGMENT_DIR, branch=None):
    """Move every fragment into a new version section; return the compiled file names."""
    match = VERSION.match(version)
    if not match:
        raise ValueError(f"version must look like v0.3.1 or v0.4.0-rc.1: {version}")
    branch_match = RELEASE_BRANCH.match(branch or "")
    if branch_match and branch_match.group("minor") != match.group("minor"):
        raise ValueError(f"{version} does not belong on branch {branch} (expects v{branch_match.group('minor')}.x)")
    names, errors = list_fragments(directory)
    if errors:
        raise ValueError("\n".join(errors))
    if not names:
        raise ValueError(f"no fragments in {directory}")
    with open(changelog, encoding="utf-8") as handle:
        text = handle.read()
    if re.search(rf"^## {re.escape(version)} - ", text, re.M):
        raise ValueError(f"{changelog} already has a section for {version}")
    groups = {}
    for name in names:
        with open(os.path.join(directory, name), encoding="utf-8") as handle:
            groups.setdefault(parse_name(name)[1], []).append(handle.read().strip())
    parts = [f"## {version} - {date}", ""]
    for key, heading in CATEGORIES:
        if key in groups:
            parts += [f"### {heading}", "", *groups[key], ""]
    section = "\n".join(parts) + "\n"
    lines = text.splitlines(keepends=True)
    unreleased = next((i for i, line in enumerate(lines) if line.strip() == "## Unreleased"), None)
    first = next((i for i in range(0 if unreleased is None else unreleased + 1, len(lines)) if lines[i].startswith("## ")), len(lines))
    lines.insert(first, section)
    with open(changelog, "w", encoding="utf-8") as handle:
        handle.write("".join(lines))
    for name in names:
        os.remove(os.path.join(directory, name))
    return names


def prune(names, directory=FRAGMENT_DIR):
    removed = []
    for name in names:
        name = os.path.basename(name)
        path = os.path.join(directory, name)
        if name != README and parse_name(name) and os.path.isfile(path):
            os.remove(path)
            removed.append(name)
    return removed


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    check_cmd = sub.add_parser("check")
    check_cmd.add_argument("base")
    check_cmd.add_argument("head")
    compile_cmd = sub.add_parser("compile")
    compile_cmd.add_argument("version")
    compile_cmd.add_argument("--date", default=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"))
    compile_cmd.add_argument("--branch", default=None)
    prune_cmd = sub.add_parser("prune")
    prune_cmd.add_argument("names", nargs="+")
    args = parser.parse_args(argv)
    try:
        if args.command == "check":
            errors = check(args.base, args.head)
            for error in errors:
                print(f"::error::{error}")
            if not errors:
                print("changelog fragment check passed")
            return 1 if errors else 0
        if args.command == "compile":
            names = compile_fragments(args.version, args.date, branch=args.branch)
            print(f"compiled {len(names)} fragments into {args.version}:")
            print("\n".join(names))
            return 0
        removed = prune(args.names)
        print(f"removed {len(removed)} fragments")
        return 0
    except (ValueError, RuntimeError) as error:
        print(f"::error::{error}")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
