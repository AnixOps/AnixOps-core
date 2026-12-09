#!/usr/bin/env python3
"""Code limits: file size and TODO markers (config: .github/code-limits.toml).

Source set: git-tracked files with a hand-written source extension, minus the `[[exclude]]` patterns.

File size
  * hard limit (default 1500 lines): a file above it fails unless it is listed in `[[oversize]]`.
  * a listed file above its baseline fails (only shrink); below it prints a notice with the new number;
    a listed file at or under the hard limit, or no longer in the source set, fails (remove the entry).
  * soft limit (default 800): `--soft BASE HEAD` emits `::warning` annotations for changed files over it
    (never fails).

TODO markers
  * TODO, FIXME, HACK and XXX must read `TODO(<owner>, <removal condition>)`.
  * Non-conforming markers are baselined per file in `[[todo_baseline]]`; a count may not grow,
    a smaller count prints a notice, a new file with a non-conforming marker fails.

Usage: check-code-limits.py [--soft BASE HEAD] | --self-test
"""
import fnmatch
import re
import subprocess
import sys
import tomllib

CONFIG = ".github/code-limits.toml"
MARKER = re.compile(r"\b(?:TODO|FIXME|HACK|XXX)\b(?!\.md)")
CONFORMING = re.compile(r"\b(?:TODO|FIXME|HACK|XXX)\([^(),]+,[^()]+\)")


def line_count(text):
    return len(text.splitlines())


def in_source_set(path, config):
    if not path.endswith(tuple(config["limits"]["extensions"])):
        return False
    return not any(fnmatch.fnmatchcase(path, rule["pattern"]) for rule in config.get("exclude", []))


def bad_markers(text):
    """Count marker occurrences that do not use the TODO(owner, condition) form."""
    count = 0
    for line in text.splitlines():
        covered = [m.span() for m in CONFORMING.finditer(line)]
        for marker in MARKER.finditer(line):
            if not any(start <= marker.start() < end for start, end in covered):
                count += 1
    return count


def evaluate(files, config):
    """files: {path: text} of the source set. Returns (errors, notices)."""
    errors, notices = [], []
    hard = config["limits"]["hard"]
    listed = {entry["path"]: entry for entry in config.get("oversize", [])}
    sizes = {path: line_count(text) for path, text in files.items()}
    for entry in config.get("oversize", []):
        missing = [key for key in ("path", "baseline", "owner", "deadline") if key not in entry]
        if missing:
            errors.append(f"::error file={CONFIG}::[[oversize]] entry {entry.get('path', '?')} lacks {', '.join(missing)}")

    for path, size in sorted(sizes.items()):
        entry = listed.get(path)
        if entry is None:
            if size > hard:
                errors.append(
                    f"::error file={path}::{path} has {size} lines, over the hard limit of {hard}; "
                    f"split it (an exception in {CONFIG} needs owner approval)"
                )
        elif size <= hard:
            errors.append(
                f"::error file={CONFIG}::{path} is down to {size} lines (limit {hard}); remove its [[oversize]] entry"
            )
        elif size > entry["baseline"]:
            errors.append(
                f"::error file={path}::{path} grew to {size} lines (baseline {entry['baseline']}); "
                f"an oversize file may only shrink, move new code into another file"
            )
        elif size < entry["baseline"]:
            notices.append(
                f"::notice file={CONFIG}::{path} shrank to {size} lines; record baseline = {size} (was {entry['baseline']})"
            )
    for path in sorted(set(listed) - set(sizes)):
        errors.append(f"::error file={CONFIG}::[[oversize]] lists {path}, which is not in the source set; remove the entry")

    baseline = {entry["path"]: entry["count"] for entry in config.get("todo_baseline", [])}
    counts = {path: bad_markers(text) for path, text in files.items()}
    for path, count in sorted(counts.items()):
        allowed = baseline.get(path, 0)
        if count > allowed:
            errors.append(
                f"::error file={path}::{path} has {count} marker(s) not in the form TODO(<owner>, <removal condition>) "
                f"(baseline {allowed}); write e.g. `TODO(kalijerry, remove after 1.0.0): ...`"
            )
        elif count < allowed:
            notices.append(f"::notice file={CONFIG}::{path} has {count} non-conforming marker(s); record count = {count} (was {allowed})")
    for path in sorted(set(baseline) - set(counts)):
        errors.append(f"::error file={CONFIG}::[[todo_baseline]] lists {path}, which is not in the source set; remove the entry")
    for path, count in sorted(baseline.items()):
        if path in counts and count == 0:
            errors.append(f"::error file={CONFIG}::[[todo_baseline]] for {path} has count 0; remove the entry")
    return errors, notices


def soft_warnings(files, changed, config):
    soft = config["limits"]["soft"]
    return [
        f"::warning file={path}::{path} has {line_count(files[path])} lines (soft limit {soft}); consider splitting it"
        for path in sorted(changed)
        if path in files and line_count(files[path]) > soft
    ]


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def load_files(config):
    files = {}
    for path in git("ls-files").splitlines():
        if in_source_set(path, config):
            try:
                with open(path, encoding="utf-8", errors="replace") as handle:
                    files[path] = handle.read()
            except (FileNotFoundError, IsADirectoryError):
                continue  # submodule gitlink or a path removed in the working tree
    return files


def self_test():
    config = {
        "limits": {"hard": 5, "soft": 3, "extensions": [".rs", ".py"]},
        "exclude": [{"pattern": "gen/*", "reason": "generated"}],
        "oversize": [
            {"path": p, "baseline": n, "owner": "o", "deadline": "d"} for p, n in (("big.rs", 8), ("fixed.rs", 7), ("gone.rs", 9))
        ],
        "todo_baseline": [{"path": "old.py", "count": 2}],
    }
    assert in_source_set("a/b.rs", config) and not in_source_set("a/b.md", config) and not in_source_set("gen/x.rs", config)
    assert bad_markers("// TODO(kalijerry, remove after 1.0.0): x\n") == 0
    assert bad_markers("// TODO: x\n// FIXME later\n") == 2
    assert bad_markers("see TODO.md and XXXX and TODOS\n") == 0
    assert bad_markers("// HACK(kalijerry): no condition\n") == 1
    assert bad_markers("x TODO(kalijerry, soon) and XXX\n") == 1
    six = "a\n" * 6

    def run(files, **edits):
        return evaluate(files, {**config, **edits})

    base = {"big.rs": "a\n" * 8, "fixed.rs": "a\n" * 7, "gone.rs": "a\n" * 9, "old.py": "# TODO x\n# HACK y\n"}
    errors, notices = run(base)
    assert not errors and not notices, (errors, notices)
    errors, _ = run(base, oversize=[{"path": "big.rs", "baseline": 8}, *config["oversize"][1:]])
    assert any("lacks owner, deadline" in e for e in errors)
    errors, _ = run({**base, "new.rs": six})
    assert len(errors) == 1 and "new.rs" in errors[0] and "hard limit" in errors[0]
    errors, _ = run({**base, "new.rs": "a\n" * 5})
    assert not errors
    errors, _ = run({**base, "big.rs": "a\n" * 9})
    assert len(errors) == 1 and "may only shrink" in errors[0]
    errors, notices = run({**base, "big.rs": "a\n" * 7})
    assert not errors and len(notices) == 1 and "baseline = 7" in notices[0]
    errors, _ = run({**base, "fixed.rs": "a\n" * 5})
    assert len(errors) == 1 and "remove its [[oversize]]" in errors[0]
    no_gone = {key: value for key, value in base.items() if key != "gone.rs"}
    errors, _ = run(no_gone)
    assert len(errors) == 1 and "gone.rs" in errors[0]
    errors, _ = run({**base, "old.py": "# TODO a\n# TODO b\n# TODO c\n"})
    assert len(errors) == 1 and "old.py" in errors[0]
    errors, notices = run({**base, "old.py": "# TODO a\n"})
    assert not errors and "count = 1" in notices[0]
    errors, _ = run({**base, "fresh.py": "# FIXME x\n"})
    assert len(errors) == 1 and "fresh.py" in errors[0]
    errors, _ = run({**base, "fresh.py": "# FIXME(kalijerry, remove after 1.0.0) x\n"})
    assert not errors
    warnings = soft_warnings({"a.rs": "a\n" * 4, "b.rs": "a\n" * 2}, ["a.rs", "b.rs", "c.rs"], config)
    assert len(warnings) == 1 and warnings[0].startswith("::warning file=a.rs::")
    print("check-code-limits self-test ok")
    return 0


def main(argv):
    if argv[1:] == ["--self-test"]:
        return self_test()
    soft = None
    if argv[1:2] == ["--soft"] and len(argv) == 4:
        soft = (argv[2], argv[3])
    elif len(argv) != 1:
        print(__doc__)
        return 2
    with open(CONFIG, "rb") as handle:
        config = tomllib.load(handle)
    files = load_files(config)
    errors, notices = evaluate(files, config)
    for line in notices + errors:
        print(line)
    if soft:
        changed = git("diff", "--name-only", "--diff-filter=ACMR", f"{soft[0]}...{soft[1]}").splitlines()
        for line in soft_warnings(files, changed, config):
            print(line)
    if errors:
        return 1
    print(f"code limits: {len(files)} source files checked, {len(config.get('oversize', []))} oversize exceptions, "
          f"{len(config.get('todo_baseline', []))} TODO baselines")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
