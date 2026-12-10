#!/usr/bin/env python3
"""Build artifact size budgets (blocking). Config: .github/artifact-budget.toml.

Every built artifact given on the command line must match an `[[artifact]]` entry (first match wins; a file
without an entry fails, so a new artifact cannot ship without a budget) and may not exceed its `max_bytes`.

A second check compares each artifact with the asset of the same name in the latest published GitHub release
(`gh api repos/<repo>/releases/latest`, version part of the name ignored): growth above `growth_limit_percent`
(10) fails unless the entry carries `release_growth_ok = "<release tag>"` for that very release. When the API
is not reachable (no `gh`, no token, network error) the release comparison is skipped, said so in the log,
and only the budget applies.

The budget file itself is checked: `max_bytes` above `baseline` plus 10 percent needs a `raise_reason` line,
and so does `release_growth_ok`.

Usage: check-artifact-budget.py FILE... | --self-test
"""
import fnmatch
import json
import math
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

BUDGET = ".github/artifact-budget.toml"
DEFAULT_REPO = "AnixOps/AnixOps-core"
HEADROOM = 1.10


def release_key(name):
    """Name without its version: packages `<pkg>_<version>_<rest>`, programs `anixops-mesh-<ci|vX.Y.Z>-<target>`."""
    m = re.match(r"^([^_]+)_(\d[^_]*)_(.+)$", name)
    if m:
        return f"{m.group(1)}_*_{m.group(3)}"
    m = re.match(r"^(anixops-mesh)-(?:ci|v\d[^-]*(?:-(?:alpha|beta|rc)\.\d+)?)-(.+)$", name)
    if m:
        return f"{m.group(1)}-*-{m.group(2)}"
    return None


def find_entry(name, entries):
    for entry in entries:
        if any(fnmatch.fnmatchcase(name, pattern) for pattern in entry["match"]):
            return entry
    return None


def validate_budget(config):
    errors = []
    for entry in config.get("artifact", []):
        label = entry.get("name", "?")
        missing = [key for key in ("name", "match", "max_bytes", "baseline", "source") if key not in entry]
        if missing:
            errors.append(f"::error file={BUDGET}::entry {label} lacks {', '.join(missing)}")
            continue
        if entry["max_bytes"] > math.ceil(entry["baseline"] * HEADROOM) + 1024 and not entry.get("raise_reason"):
            errors.append(
                f"::error file={BUDGET}::entry {label}: max_bytes {entry['max_bytes']} is more than 10% over the baseline "
                f"{entry['baseline']}; a raise needs a `raise_reason` line in the same pull request"
            )
        if entry.get("release_growth_ok") and not entry.get("raise_reason"):
            errors.append(f"::error file={BUDGET}::entry {label}: `release_growth_ok` needs a `raise_reason` line")
    return errors


def fetch_release(repo):
    """Return (tag, {key: size}) of the latest release, or (None, reason) when unreachable."""
    try:
        out = subprocess.run(
            ["gh", "api", f"repos/{repo}/releases/latest"], check=True, capture_output=True, text=True, timeout=60
        ).stdout
        data = json.loads(out)
        sizes = {}
        for asset in data.get("assets", []):
            key = release_key(asset["name"])
            if key and not asset["name"].endswith((".sha256", ".json")):
                sizes[key] = asset["size"]
        return data["tag_name"], sizes
    except (OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
        return None, f"{type(error).__name__}"


def evaluate(files, config, release):
    """files: {name: size}. release: (tag, {key: size}) or (None, reason). Returns (errors, rows)."""
    errors, rows = validate_budget(config), []
    entries = config.get("artifact", [])
    tag, release_sizes = release
    limit = config.get("growth_limit_percent", 10)
    for name, size in sorted(files.items()):
        entry = find_entry(name, entries)
        if entry is None:
            errors.append(f"::error::{name} has no entry in {BUDGET}; add one with max_bytes, baseline and the source of the number")
            continue
        status = "ok"
        if size > entry["max_bytes"]:
            status = "over budget"
            errors.append(
                f"::error::{name} is {size} bytes, over its budget of {entry['max_bytes']} ({entry['name']}). "
                f"Shrink it, or raise max_bytes in {BUDGET} in the same pull request with a `raise_reason` line "
                f"(OpenWrt devices have 32 MiB flash minimum: docs/deploy/openwrt.md)"
            )
        released = release_sizes.get(release_key(name)) if tag else None
        growth = ""
        if released:
            pct = (size - released) * 100.0 / released
            growth = f"{pct:+.1f}% vs {tag}"
            if pct > limit and entry.get("release_growth_ok") != tag:
                status = "grew"
                errors.append(
                    f"::error::{name} grew {pct:.1f}% ({released} -> {size} bytes) against {tag}, over {limit}%. "
                    f"Shrink it, or set release_growth_ok = \"{tag}\" with a `raise_reason` line on entry {entry['name']} in {BUDGET}"
                )
        rows.append((name, size, entry["max_bytes"], growth or "-", status))
    return errors, rows


def self_test():
    config = {
        "artifact": [
            {"name": "a", "match": ["anixops-mesh_*_x86_64.ipk"], "max_bytes": 1100, "baseline": 1000, "source": "s"},
            {"name": "p", "match": ["anixops-mesh-ci-x86_64-unknown-linux-musl"], "max_bytes": 5000, "baseline": 4000, "source": "s",
             "raise_reason": "r", "release_growth_ok": "v1.0.0"},
        ]
    }
    ok = ("v1.0.0", {"anixops-mesh_*_x86_64.ipk": 1050, "anixops-mesh-*-x86_64-unknown-linux-musl": 3000})
    errors, rows = evaluate({"anixops-mesh_0.2.0-r1_x86_64.ipk": 1090, "anixops-mesh-ci-x86_64-unknown-linux-musl": 4500}, config, ok)
    assert errors == [], errors  # 3.8% growth; program grew 50% but is waived for v1.0.0
    errors, _ = evaluate({"anixops-mesh_0.2.0-r1_x86_64.ipk": 1101}, config, ("v1.0.0", {}))
    assert len(errors) == 1 and "over its budget" in errors[0], errors
    errors, _ = evaluate({"anixops-mesh_0.2.0-r1_x86_64.ipk": 1090}, config, ("v1.0.0", {"anixops-mesh_*_x86_64.ipk": 900}))
    assert len(errors) == 1 and "grew" in errors[0], errors  # +21%
    errors, rows = evaluate({"anixops-mesh_0.2.0-r1_x86_64.ipk": 1090}, config, (None, "OSError"))
    assert errors == [] and rows[0][3] == "-", (errors, rows)  # API unreachable: budget only
    errors, _ = evaluate({"unknown-1.0.bin": 1}, config, (None, "x"))
    assert len(errors) == 1 and "no entry" in errors[0], errors
    bad = {"artifact": [{"name": "b", "match": ["x"], "max_bytes": 5000, "baseline": 1000, "source": "s"},
                        {"name": "c", "match": ["y"], "max_bytes": 1000, "baseline": 1000, "source": "s", "release_growth_ok": "v1"},
                        {"name": "d", "match": ["z"], "max_bytes": 1000}]}
    assert len(validate_budget(bad)) == 3, validate_budget(bad)
    assert release_key("anixops-mesh_0.5.1-r1_aarch64_cortex-a53.apk") == "anixops-mesh_*_aarch64_cortex-a53.apk"
    assert release_key("luci-app-anixops-mesh_0.5.1-r1_all.ipk") == "luci-app-anixops-mesh_*_all.ipk"
    assert release_key("anixops-mesh-keyring_0.2.0-r1_all.apk") == "anixops-mesh-keyring_*_all.apk"
    assert release_key("anixops-mesh-ci-arm-unknown-linux-musleabi") == "anixops-mesh-*-arm-unknown-linux-musleabi"
    assert release_key("anixops-mesh-v0.5.1-arm-unknown-linux-musleabi") == "anixops-mesh-*-arm-unknown-linux-musleabi"
    assert release_key("anixops-mesh-v0.5.2-rc.1-x86_64-unknown-linux-musl") == "anixops-mesh-*-x86_64-unknown-linux-musl"
    # The committed budget file must be well formed and cover the first-match order it documents.
    with open(Path(__file__).resolve().parents[2] / BUDGET, "rb") as handle:
        committed = tomllib.load(handle)
    assert validate_budget(committed) == [], validate_budget(committed)
    for sample in ("anixops-mesh_0.2.0-r1_arm_cortex-a7.ipk", "anixops-mesh_0.2.0-r1_arm_cortex-a7_neon-vfpv4.apk",
                   "anixops-mesh_0.2.0-r1_arm_mpcore.ipk", "anixops-mesh_0.2.0-r1_aarch64_generic.apk",
                   "anixops-mesh_0.2.0-r1_x86_64.apk", "luci-app-anixops-mesh_0.2.0-r1_all.ipk",
                   "anixops-mesh-keyring_0.2.0-r1_all.apk", "anixops-mesh-ci-armv7-unknown-linux-musleabihf"):
        assert find_entry(sample, committed["artifact"]) is not None, sample
    assert find_entry("anixops-mesh_0.2.0-r1_arm_cortex-a7.ipk", committed["artifact"])["max_bytes"] < \
        find_entry("anixops-mesh_0.2.0-r1_arm_cortex-a7_neon-vfpv4.ipk", committed["artifact"])["max_bytes"]
    print("check-artifact-budget self-test ok")
    return 0


def main(argv):
    if argv[1:] == ["--self-test"]:
        return self_test()
    paths = argv[1:]
    if not paths:
        print(__doc__)
        return 2
    with open(BUDGET, "rb") as handle:
        config = tomllib.load(handle)
    files = {}
    for path in paths:
        if not os.path.isfile(path):
            print(f"::error::{path} does not exist; the artifact was not built")
            return 1
        files[os.path.basename(path)] = os.path.getsize(path)
    release = fetch_release(os.environ.get("GITHUB_REPOSITORY") or DEFAULT_REPO)
    if release[0] is None:
        print(f"release comparison skipped: latest release not reachable ({release[1]}); only the budget in {BUDGET} applies")
    else:
        print(f"release comparison against {release[0]} ({len(release[1])} comparable assets)")
    errors, rows = evaluate(files, config, release)
    for name, size, budget, growth, status in rows:
        print(f"{name}: {size} bytes, budget {budget}, {growth}, {status}")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write("### Artifact size budget\n\n| Artifact | Bytes | Budget | Release | Result |\n| --- | --- | --- | --- | --- |\n")
            for name, size, budget, growth, status in rows:
                handle.write(f"| `{name}` | {size} | {budget} | {growth} | {status} |\n")
    for error in errors:
        print(error)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
