#!/usr/bin/env python3
"""Pull request size hint (never fails): warn when a diff is large enough that it should be split.

Counts added plus deleted lines of `git diff -M BASE...HEAD`, excluding
  * pure renames (git -M reports them without hunks),
  * moved code: added lines whose stripped text also appears as a deleted line in the same pull request
    (and the matching deleted lines),
  * generated, lock, fixture and baseline files, and `changelog.d/`
    (the `[[exclude]]` patterns of .github/code-limits.toml plus the extra patterns below).
Over 800 lines it prints a `::warning` and appends a suggestion to `$GITHUB_STEP_SUMMARY`.

Usage: check-pr-size.py BASE HEAD | --self-test
"""
import fnmatch
import os
import subprocess
import sys
import tomllib

CONFIG = ".github/code-limits.toml"
THRESHOLD = 800
EXTRA_EXCLUDES = ("*.lock", "Cargo.lock", "changelog.d/*", ".github/code-limits.toml", "docs/dependency-register.md")


def parse_diff(diff):
    """Return {path: (added_texts, deleted_texts)} from a `-U0` unified diff."""
    files = {}
    old_path = new_path = None
    in_hunk = False
    for line in diff.splitlines():
        if line.startswith("diff --git "):
            old_path = new_path = None
            in_hunk = False
        elif line.startswith("@@"):
            in_hunk = True
        elif not in_hunk and line.startswith("--- "):
            old_path = line[4:].removeprefix("a/") if line[4:] != "/dev/null" else None
        elif not in_hunk and line.startswith("+++ "):
            new_path = line[4:].removeprefix("b/") if line[4:] != "/dev/null" else None
            path = new_path or old_path
            files.setdefault(path, ([], []))
        elif line.startswith("+") and (new_path or old_path):
            files[new_path or old_path][0].append(line[1:].strip())
        elif line.startswith("-") and (new_path or old_path):
            files[new_path or old_path][1].append(line[1:].strip())
    return files


def count_changes(files, excludes):
    kept = {path: texts for path, texts in files.items() if not any(fnmatch.fnmatchcase(path, pat) for pat in excludes)}
    added_all = {text for added, _ in kept.values() for text in added}
    deleted_all = {text for _, deleted in kept.values() for text in deleted}
    added = sum(1 for a, _ in kept.values() for text in a if text not in deleted_all)
    deleted = sum(1 for _, d in kept.values() for text in d if text not in added_all)
    return added, deleted


def self_test():
    diff = "\n".join([
        "diff --git a/a.rs b/a.rs", "--- a/a.rs", "+++ b/a.rs", "@@ -1,2 +1,3 @@",
        "-  moved();", "-gone();", "--- sql comment", "+  new1();", "+new2();", "+moved();",
        "diff --git a/old.rs b/new.rs", "similarity index 100%", "rename from old.rs", "rename to new.rs",
        "diff --git a/Cargo.lock b/Cargo.lock", "--- a/Cargo.lock", "+++ b/Cargo.lock", "@@ -1 +1 @@", "-x", "+y",
        "diff --git a/changelog.d/1.fix.md b/changelog.d/1.fix.md", "--- /dev/null", "+++ b/changelog.d/1.fix.md", "@@ -0,0 +1 @@", "+z",
        "diff --git a/gone.py b/gone.py", "--- a/gone.py", "+++ /dev/null", "@@ -1 +0,0 @@", "-bye",
    ])
    files = parse_diff(diff)
    assert set(files) == {"a.rs", "Cargo.lock", "changelog.d/1.fix.md", "gone.py"}, files
    added, deleted = count_changes(files, EXTRA_EXCLUDES)
    assert (added, deleted) == (2, 3), (added, deleted)  # new1, new2 added; gone, sql comment, bye deleted
    print("check-pr-size self-test ok")
    return 0


def main(argv):
    if argv[1:] == ["--self-test"]:
        return self_test()
    if len(argv) != 3:
        print(__doc__)
        return 2
    with open(CONFIG, "rb") as handle:
        config = tomllib.load(handle)
    excludes = [rule["pattern"] for rule in config.get("exclude", [])] + list(EXTRA_EXCLUDES)
    diff = subprocess.run(
        ["git", "diff", "--no-color", "-M", "-U0", f"{argv[1]}...{argv[2]}"],
        check=True, capture_output=True, text=True, errors="replace",
    ).stdout
    added, deleted = count_changes(parse_diff(diff), excludes)
    total = added + deleted
    print(f"pull request size: +{added} -{deleted} = {total} lines (moved code, renames, generated and fixture files excluded)")
    if total > THRESHOLD:
        message = f"this pull request changes {total} lines (+{added} -{deleted}), over {THRESHOLD}; consider splitting it into smaller pull requests"
        print(f"::warning::{message}")
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary:
            with open(summary, "a", encoding="utf-8") as handle:
                handle.write(f"### Pull request size\n\n{message}.\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
