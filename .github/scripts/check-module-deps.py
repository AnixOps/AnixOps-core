#!/usr/bin/env python3
"""Module dependency direction: Cargo path dependencies must be allowed by docs/MAINTAINERS.md.

For every workspace member (apps/*, crates/*) each internal dependency (a path dependency, directly or
through `workspace = true`) in [dependencies], [build-dependencies], [dev-dependencies] and the same tables
under [target.*] must be listed in the "允许依赖" column of the member's row:
  * [dependencies] and [build-dependencies] need a name before the `仅测试：` marker,
  * [dev-dependencies] may be named on either side of it.
A module with `无` / `无（仅外部依赖）` may depend on no workspace module. Nothing may depend on itself.
Fix a failure by updating the MAINTAINERS row first, then Cargo.toml, in the same pull request.

Usage: check-module-deps.py | --self-test
"""
import os
import re
import subprocess
import sys
import tomllib

TABLE = "docs/MAINTAINERS.md"
ROOTS = ("apps", "crates")
TEST_ONLY = "仅测试："
KINDS = ("dependencies", "build-dependencies", "dev-dependencies")


def parse_rows(text):
    """Return {module: (runtime_allowed, test_only_allowed)} for apps/ and crates/ rows."""
    rows = {}
    for line in text.splitlines():
        if not line.startswith("| `"):
            continue
        cells = re.split(r"\s\|\s", line.strip().removeprefix("|").removesuffix("|").strip())
        if len(cells) != 7:
            continue
        match = re.fullmatch(r"`((?:%s)/[^/*`]+)(?:/\*\*)?`" % "|".join(ROOTS), cells[0].strip())
        if not match:
            continue
        runtime, _, tests = cells[3].partition(TEST_ONLY)
        names = lambda cell: set(re.findall(r"`([^`]+)`", cell))
        rows[match.group(1)] = (names(runtime), names(tests))
    return rows


def internal_deps(manifest, workspace_paths):
    """Yield (kind, dependency key, resolved dir) for path dependencies of one manifest.

    workspace_paths maps a [workspace.dependencies] key to its path (relative to the workspace root).
    """
    tables = [(kind, manifest.get(kind, {})) for kind in KINDS]
    for target in manifest.get("target", {}).values():
        tables += [(kind, target.get(kind, {})) for kind in KINDS]
    for kind, table in tables:
        for key, spec in table.items():
            if not isinstance(spec, dict):
                continue
            if spec.get("workspace") and key in workspace_paths:
                yield kind, key, workspace_paths[key]
            elif "path" in spec:
                yield kind, key, spec["path"]


def check(rows, manifests, workspace_paths):
    """manifests: {module: parsed Cargo.toml}. Returns a list of error lines."""
    errors = []
    for module, manifest in sorted(manifests.items()):
        if module not in rows:
            errors.append(f"::error file={TABLE}::{module} has no row in {TABLE}")
            continue
        runtime, tests = rows[module]
        for kind, key, path in internal_deps(manifest, workspace_paths):
            # Resolve relative to the member: "../x" and "crates/x" (workspace root) both end in the module directory.
            dep = path.rstrip("/").split("/")[-1]
            names = {n.split("/")[-1] for n in runtime}
            allowed = names | ({n.split("/")[-1] for n in tests} if kind == "dev-dependencies" else set())
            if dep == module.split("/")[-1]:
                continue
            if dep not in allowed:
                scope = "dev-dependencies are allowed in either list" if kind == "dev-dependencies" else f"{kind} must be in the first list, not under 仅测试"
                errors.append(
                    f"::error file={module}/Cargo.toml::{module} depends on `{dep}` ({kind}), which its row in {TABLE} does not allow "
                    f"({scope}); update the MAINTAINERS row first, with the reason, then Cargo.toml in the same pull request"
                )
    return errors


def load():
    root = tomllib.load(open("Cargo.toml", "rb"))
    workspace_paths = {
        key: spec["path"] for key, spec in root.get("workspace", {}).get("dependencies", {}).items()
        if isinstance(spec, dict) and "path" in spec
    }
    manifests = {}
    for member in root["workspace"]["members"]:
        with open(os.path.join(member, "Cargo.toml"), "rb") as handle:
            manifests[member] = tomllib.load(handle)
    return root, manifests, workspace_paths


def self_test():
    table = "\n".join([
        "| 路径 | a | b | 允许依赖 | c | d | e |",
        "| `crates/low/**` | x | y | 无（仅外部依赖） | 通用作业 | kalijerry | z |",
        "| `crates/mid/**` | x | y | `low`；仅测试：`other` | 通用作业 | kalijerry | z |",
        "| `apps/top/**` | x | `top run|check` | `mid`、`low` | 通用作业 | kalijerry | z |",
    ])
    rows = parse_rows(table)
    assert rows == {"crates/low": (set(), set()), "crates/mid": ({"low"}, {"other"}), "apps/top": ({"mid", "low"}, set())}, rows
    dep = lambda path, **kw: {"path": path, **kw}
    ok = {
        "crates/low": {},
        "crates/mid": {"dependencies": {"low": dep("../low")}, "dev-dependencies": {"other": dep("../other")}},
        "apps/top": {"dependencies": {"mid": {"workspace": True}}, "target": {"cfg(unix)": {"dependencies": {"low": dep("../../crates/low")}}}},
    }
    assert check(rows, ok, {"mid": "crates/mid"}) == []
    bad = {**ok, "crates/low": {"dependencies": {"mid": dep("../mid")}}}
    assert len(check(rows, bad, {})) == 1
    bad = {**ok, "crates/mid": {"dependencies": {"other": dep("../other")}}}
    errors = check(rows, bad, {})
    assert len(errors) == 1 and "dependencies" in errors[0]
    bad = {**ok, "apps/top": {"build-dependencies": {"x": dep("../../crates/x")}}}
    assert len(check(rows, bad, {})) == 1
    bad = {**ok, "apps/top": {"target": {"cfg(windows)": {"dependencies": {"x": {"workspace": True}}}}}}
    assert len(check(rows, bad, {"x": "crates/x"})) == 1
    assert len(check(rows, {**ok, "crates/new": {}}, {})) == 1
    print("check-module-deps self-test ok")
    return 0


def main(argv):
    if argv[1:] == ["--self-test"]:
        return self_test()
    if len(argv) != 1:
        print(__doc__)
        return 2
    with open(TABLE, encoding="utf-8") as handle:
        rows = parse_rows(handle.read())
    _, manifests, workspace_paths = load()
    errors = check(rows, manifests, workspace_paths)
    for line in errors:
        print(line)
    if errors:
        return 1
    count = sum(1 for m in manifests.values() for _ in internal_deps(m, workspace_paths))
    print(f"module dependencies: {len(manifests)} members, {count} internal dependencies, all allowed by {TABLE}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
