#!/usr/bin/env python3
"""New third-party dependency review: docs/dependency-register.md must list every direct dependency.

Direct third-party dependencies are collected from tracked manifests outside third_party/:
  * Cargo.toml: non-path entries of [dependencies], [build-dependencies], [dev-dependencies], their
    [target.*] variants and [workspace.dependencies]; `workspace = true` entries resolve to the workspace
    entry; a renamed dependency counts under its `package` name; each crate counts once,
  * go.mod: `require` lines without `// indirect`,
  * package.json: dependencies, devDependencies, optionalDependencies, peerDependencies,
  * Package.swift: `.package(url: ...)` entries.
The register is a table `| 生态 | 名称 | 使用方 | 许可证 | 理由 |`. A dependency without a row fails: add one with
licence and reason in the same pull request. Licence and advisory scanning stay with cargo-deny and
govulncheck. A row for a dependency that is no longer declared prints a notice.

Usage: check-dependency-register.py | --self-test
"""
import json
import re
import subprocess
import sys
import tomllib

REGISTER = "docs/dependency-register.md"
KINDS = ("dependencies", "build-dependencies", "dev-dependencies")


def cargo_deps(manifest):
    """Return {crate name: set(of kinds)} for third-party dependencies declared in one Cargo.toml."""
    found = {}
    workspace = manifest.get("workspace", {}).get("dependencies", {})
    tables = [(kind, manifest.get(kind, {})) for kind in KINDS]
    for target in manifest.get("target", {}).values():
        tables += [(kind, target.get(kind, {})) for kind in KINDS]
    tables.append(("workspace", workspace))
    for kind, table in tables:
        for key, spec in table.items():
            if isinstance(spec, dict):
                if spec.get("workspace"):
                    inherited = workspace.get(key)
                    if isinstance(inherited, dict) and "path" in inherited:
                        continue
                    spec = inherited if inherited is not None else spec
                if isinstance(spec, dict) and "path" in spec:
                    continue
            name = spec.get("package", key) if isinstance(spec, dict) else key
            found.setdefault(name, set()).add(kind)
    return found


def go_deps(text):
    found = set()
    in_block = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("require ("):
            in_block = True
        elif in_block and stripped == ")":
            in_block = False
        else:
            body = stripped.removeprefix("require ") if (in_block or stripped.startswith("require ")) else None
            if body and "// indirect" not in body and body.split():
                found.add(body.split()[0])
    return found


def npm_deps(text):
    data = json.loads(text)
    return {name for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies") for name in data.get(key, {})}


def swift_deps(text):
    return {m.group(1).removesuffix(".git").rstrip("/").split("/")[-1] for m in re.finditer(r'\.package\(\s*(?:name:\s*"[^"]*",\s*)?url:\s*"([^"]+)"', text)}


def parse_register(text):
    rows = {}
    for line in text.splitlines():
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) != 5 or cells[0] in ("生态", "") or set(cells[0]) <= set("-: "):
            continue
        rows[(cells[0].lower(), cells[1].strip("`"))] = cells
    return rows


def check(required, rows):
    """required: set of (ecosystem, name). Returns (errors, notices)."""
    errors, notices = [], []
    for eco, name in sorted(required - set(rows)):
        errors.append(
            f"::error file={REGISTER}::new direct {eco} dependency `{name}` has no row in {REGISTER}; "
            f"add `| {eco} | {name} | <used by> | <licence> | <reason> |` with its licence and the reason for adding it"
        )
    for key, cells in sorted(rows.items()):
        if key in required and (not cells[3] or not cells[4]):
            errors.append(f"::error file={REGISTER}::row for {key[0]} `{key[1]}` needs a licence and a reason")
    for eco, name in sorted(set(rows) - required):
        notices.append(f"::notice file={REGISTER}::row for {eco} `{name}` is no longer a declared direct dependency; remove it")
    return errors, notices


def collect():
    required = set()
    tracked = subprocess.run(["git", "ls-files"], check=True, capture_output=True, text=True).stdout.splitlines()
    for path in tracked:
        base = path.rsplit("/", 1)[-1]
        # third_party/ holds upstream code (the patched quinn-proto): its dependencies are not ours.
        if path.startswith("third_party/") or base not in ("Cargo.toml", "go.mod", "package.json", "Package.swift"):
            continue
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        if base == "Cargo.toml":
            required |= {("cargo", name) for name in cargo_deps(tomllib.loads(text))}
        elif base == "go.mod":
            required |= {("go", name) for name in go_deps(text)}
        elif base == "package.json":
            required |= {("npm", name) for name in npm_deps(text)}
        else:
            required |= {("swift", name) for name in swift_deps(text)}
    return required


def self_test():
    manifest = tomllib.loads("""
[workspace.dependencies]
serde = "1"
local = { path = "crates/local" }
[dependencies]
serde = { workspace = true }
local = { workspace = true }
tokio = { version = "1", features = ["x"] }
mine = { path = "../mine" }
renamed = { package = "real-name", version = "1" }
[target.'cfg(unix)'.dependencies]
libc = "0.2"
[dev-dependencies]
rand = "0.8"
[build-dependencies]
cc = "1"
""")
    assert set(cargo_deps(manifest)) == {"serde", "tokio", "real-name", "libc", "rand", "cc"}, cargo_deps(manifest)
    assert go_deps("module x\nrequire (\n\ta/b v1\n\tc/d v2 // indirect\n)\nrequire e/f v3\n") == {"a/b", "e/f"}
    assert npm_deps('{"dependencies":{"a":"1"},"devDependencies":{"b":"2"}}') == {"a", "b"}
    assert swift_deps('.package(url: "https://github.com/x/Foo.git", from: "1.0.0")') == {"Foo"}
    rows = parse_register("| 生态 | 名称 | 使用方 | 许可证 | 理由 |\n| --- | --- | --- | --- | --- |\n| cargo | serde | a | MIT | r |\n| cargo | old | a | MIT | r |\n| cargo | bare | a | | |\n")
    errors, notices = check({("cargo", "serde"), ("cargo", "new"), ("cargo", "bare")}, rows)
    assert len(errors) == 2 and "new" in errors[0] and "bare" in errors[1], errors
    assert len(notices) == 1 and "old" in notices[0]
    print("check-dependency-register self-test ok")
    return 0


def main(argv):
    if argv[1:] == ["--self-test"]:
        return self_test()
    if len(argv) != 1:
        print(__doc__)
        return 2
    with open(REGISTER, encoding="utf-8") as handle:
        rows = parse_register(handle.read())
    required = collect()
    errors, notices = check(required, rows)
    for line in notices + errors:
        print(line)
    if errors:
        return 1
    print(f"dependency register: {len(required)} direct third-party dependencies, all have a row in {REGISTER}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
