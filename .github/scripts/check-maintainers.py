#!/usr/bin/env python3
"""docs/MAINTAINERS.md must have one row for every top-level module directory.

A module is `<root>/<name>` for each root in ROOTS, taken from the files git tracks (a submodule counts).
A row names its module by a backticked path in the first column, `<root>/<name>` or `<root>/<name>/**`.
Fails when a module has no row, and when a row names a module that no longer exists.
"""
import re
import subprocess
import sys

ROOTS = ("apps", "crates", "third_party")
TABLE = "docs/MAINTAINERS.md"


def tracked_modules():
    out = subprocess.run(["git", "ls-files"], check=True, capture_output=True, text=True).stdout
    found = set()
    for path in out.splitlines():
        parts = path.split("/")
        if len(parts) >= 2 and parts[0] in ROOTS:
            found.add(parts[0] + "/" + parts[1])
    return found


def rows():
    named = set()
    with open(TABLE, encoding="utf-8") as handle:
        for line in handle:
            if not line.startswith("| `"):
                continue
            cell = line.split("|")[1]
            for token in re.findall(r"`([^`]+)`", cell):
                match = re.fullmatch(r"((?:%s)/[^/*{}\s]+)(?:/\*\*)?" % "|".join(map(re.escape, ROOTS)), token)
                if match:
                    named.add(match.group(1))
    return named


def main():
    modules = tracked_modules()
    named = rows()
    failed = False
    for module in sorted(modules - named):
        print(f"::error file={TABLE}::{module} has no row in {TABLE}; add one in the same pull request")
        failed = True
    for module in sorted(named - modules):
        print(f"::error file={TABLE}::{TABLE} has a row for {module}, which is not a tracked module; remove or fix it")
        failed = True
    if failed:
        return 1
    print(f"{TABLE}: {len(modules)} modules, every one has a row")
    return 0


if __name__ == "__main__":
    sys.exit(main())
