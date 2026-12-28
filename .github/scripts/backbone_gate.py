#!/usr/bin/env python3
"""Blocking release gate: closed-source backbone acceptance for the exact core commit.

Release tag (release-tag.sh) calls `backbone_gate.py verify SHA`. It requires a passing
closed-source repository "Mesh backbone end-to-end" run with release_candidate=true,
repeat=10, P01-P03 all passed in 10 rounds, and core_ref == core testbed commit == SHA.

The closed repository pins the released kernel on its main, and its RC workflow requires
core_ref to equal the pinned commit, so valid evidence comes from a branch whose only diff
from main is the kernel pin. The gate therefore compares main...head_sha: head_sha must
descend from the current main (status ahead/identical), every changed file must be a
modified (never added, removed or renamed) Cargo.toml or Cargo.lock (any directory), and the patch content of those files may only change
the core pin lines (rev/version; see check_patch), so the workflow, scenarios and test code are
byte-identical to main and the dependency graph cannot be forged on a branch. A file whose patch
is absent (GitHub omits large diffs) fails closed. The repository is private and its name is not kept in this public repo: it
comes from the BACKBONE_REPO repository secret (a secret, not a variable, so Actions logs mask it;
this repo is public and its logs are public), and the gate needs BACKBONE_TOKEN (a fine-grained
PAT with read-only "Actions" and read-only "Contents" on that repository). Without either the gate fails closed.
"""
import base64
import io
import json
import os
import re
import subprocess
import sys
import zipfile

WORKFLOW_PATH = ".github/workflows/mesh-backbone-e2e.yml"
ARTIFACT = "backbone-e2e-rc"
SCENARIOS = ("P01", "P02", "P03")
ROUNDS = 10
MAX_CANDIDATES = 60
MAIN = "main"
PIN_FILES = ("Cargo.toml", "Cargo.lock")
COMPARE_FILE_LIMIT = 300  # the compare API lists at most 300 files
SETUP = (
    "Set the repository secret BACKBONE_REPO (owner/name of the closed-source repository) and "
    "the repository secret BACKBONE_READ_TOKEN (a fine-grained PAT limited to that repository "
    "with both read-only Actions and read-only Contents permissions) in this repository's Actions settings."
)


class GateError(Exception):
    pass


def redact(text, repo):
    """Remove the closed-repository name (any case) from text bound for the public logs."""
    if not repo:
        return text
    return re.sub(re.escape(repo), "<closed-repo>", text, flags=re.IGNORECASE)


HEX40 = r"[0-9a-f]{40}"
REQ = r"[0-9A-Za-z.,<>=^~* +-]+"
# Cargo.toml: `name = { git = "URL", version = "REQ", rev = "<40 hex>" }`, or a bare `version = "REQ"`.
TOML_DEP = re.compile(rf'^([A-Za-z0-9_-]+) = \{{ git = "([^"\s]+)", version = "{REQ}", rev = "({HEX40})" \}}$')
TOML_VERSION = re.compile(rf'^version = "{REQ}"$')
# Cargo.lock: package `version`, and `source = "git+URL?rev=SHA#SHA"`. No checksum or name lines.
LOCK_VERSION = re.compile(rf'^version = "{REQ}"$')
LOCK_SOURCE = re.compile(rf'^source = "git\+([^"\s?#]+)\?rev=({HEX40})#({HEX40})"$')
LOCK_DEP = re.compile(r'^ "[A-Za-z0-9_.-]+( [0-9][0-9A-Za-z.+-]*)?",$')


HUNK = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def patch_lines(patch):
    """Yield (sign, text, file_line) for each diff line of a unified patch.

    file_line is the 1-based line number in the new file for "+", in the old file for "-",
    and None when the hunk header does not give it.
    """
    old = new = None
    for line in patch.split("\n"):
        if line.startswith("@@"):
            m = HUNK.match(line)
            old, new = (int(m.group(1)), int(m.group(2))) if m else (None, None)
            yield "@", "", None
        elif line[:1] == "+":
            yield "+", line[1:], new
            new = None if new is None else new + 1
        elif line[:1] == "-":
            yield "-", line[1:], old
            old = None if old is None else old + 1
        elif line[:1] == "\\":
            yield " ", line[1:], None
        elif line[:1] == " " or line == "":
            yield " ", line[1:], None
            old = None if old is None else old + 1
            new = None if new is None else new + 1
        else:
            yield "?", line, None


def lock_blocks(text):
    """Parse the [[package]] blocks of a Cargo.lock: ({line number: name}, {name: [source line or None]})."""
    blocks, block = [], None
    for number, line in enumerate(text.split("\n"), 1):
        if line.startswith("["):  # any table ends a block, so [[patch.unused]] is not part of one
            block = {"name": None, "source": None, "lines": []} if line == "[[package]]" else None
            if block:
                blocks.append(block)
        if block:
            block["lines"].append(number)
            if line.startswith('name = "'):
                block["name"] = line
            elif line.startswith('source = "'):
                block["source"] = line
    owners, sources = {}, {}
    for block in blocks:
        sources.setdefault(block["name"], []).append(block["source"])
        owners.update(dict.fromkeys(block["lines"], block["name"]))
    return owners, sources


def pinned_dep_line(sign, number, sha, contents):
    """Whether the changed line at `number` sits in a core package block whose pin this branch moves to sha.

    GitHub splits a long dependency list from its block's `source` line into separate hunks,
    so the block is read from the whole files instead: `contents` is (old text, new text).
    A name held by more than one package in either file is ambiguous and never accepted.
    """
    if contents is None or number is None:
        return False
    (old_names, old_sources), (new_names, new_sources) = (lock_blocks(text) for text in contents)
    name = (new_names if sign == "+" else old_names).get(number)
    before, after = old_sources.get(name, []), new_sources.get(name, [])
    if name is None or len(before) != 1 or len(after) != 1:
        return False
    old, new = (LOCK_SOURCE.match(source or "") for source in (before[0], after[0]))
    if not old or not new:
        return False
    return old.group(1) == new.group(1) and old.group(2) != sha and new.group(2) == sha and new.group(3) == sha


def check_patch(basename, patch, sha, lock_contents=None):
    """Return None when the patch only moves the core pin to sha, else the reason.

    The reason is public log text: it carries only a category and an ordinal change-line
    index, never patch content (crate names, dependency names, URLs).
    """
    if not isinstance(patch, str) or not patch:
        return "its patch is missing (large diff), so the change cannot be inspected"
    removed, added = [], []  # (kind, key) for each changed line, order irrelevant
    block_pinned = False
    in_deps = False
    dep_changes = 0
    changed = 0  # ordinal of the current +/- line
    contents = None
    for sign, text, number in patch_lines(patch):
        if sign == "?":
            return "the patch has an unrecognised line type"
        if sign == "@":
            block_pinned = in_deps = False
            continue
        if basename == "Cargo.lock":
            if text == "[[package]]":
                block_pinned = in_deps = False
            elif text == "dependencies = [":
                in_deps = True
            elif text == "]":
                in_deps = False
        if sign == " ":
            continue
        changed += 1
        bucket = added if sign == "+" else removed
        if basename == "Cargo.toml":
            m = TOML_DEP.match(text)
            if m:
                if sign == "+" and m.group(3) != sha:
                    return f"change line {changed} pins a rev other than the release commit"
                bucket.append(("dep", m.group(1), m.group(2)))
            elif TOML_VERSION.match(text):
                bucket.append(("version",))
            else:
                return f"change line {changed} is not a core pin line"
        else:
            m = LOCK_SOURCE.match(text)
            if m:
                if sign == "+" and (m.group(2) != sha or m.group(3) != sha):
                    return f"change line {changed} does not point at the release commit"
                block_pinned = True
                bucket.append(("source", m.group(1)))
            elif LOCK_VERSION.match(text):
                bucket.append(("version",))
            elif in_deps and block_pinned and LOCK_DEP.match(text):
                dep_changes += 1  # the pinned core crate's own dependency list, see docs
            elif not in_deps and LOCK_DEP.match(text) and lock_contents:
                # A hunk that does not show which block it is in: look in the whole files.
                contents = contents or lock_contents()
                if not pinned_dep_line(sign, number, sha, contents):
                    return f"change line {changed} is not a core pin line"
                dep_changes += 1
            else:
                return f"change line {changed} is not a core pin line"
    if len(added) != len(removed):
        return f"added and removed line counts differ ({len(added)} vs {len(removed)}); only replacements are allowed"
    if sorted(added) != sorted(removed):
        return "the replaced lines differ in more than the rev/version"
    if not added and not dep_changes:
        return "patch changes nothing recognisable"
    return None


def backbone_repo():
    repo = os.environ.get("BACKBONE_REPO", "").strip()
    if repo.count("/") != 1 or not all(repo.split("/")):
        raise GateError(f"BACKBONE_REPO is not set to owner/name, so backbone acceptance cannot be checked. {SETUP}")
    return repo


def gh_api(path, params=None, binary=False):
    """Call the GitHub REST API with `gh api` using the closed-repository read token."""
    token = os.environ.get("BACKBONE_TOKEN", "")
    env = {**os.environ, "GH_TOKEN": token}
    cmd = ["gh", "api", "--method", "GET", path]
    for key, value in (params or {}).items():
        cmd += ["-f", f"{key}={value}"]
    proc = subprocess.run(cmd, env=env, capture_output=True)
    if proc.returncode != 0:
        # Only the HTTP status leaves this function; the raw gh stderr and the API path
        # (which carries the repository name and ids) stay out of the public log.
        match = re.search(r"HTTP (\d{3})", proc.stderr.decode(errors="replace"))
        status = match.group(1) if match else "unknown"
        raise GateError(
            f"cannot read the closed-source repository (HTTP status {status}). The token may lack read "
            f"access to its Actions and Contents data. {SETUP}"
        )
    return proc.stdout if binary else json.loads(proc.stdout)


def file_text(api, repo, path, ref):
    """The content of a file of the closed repository, or None when the API does not return it."""
    data = api(f"repos/{repo}/contents/{path}", {"ref": ref})
    if not isinstance(data, dict) or data.get("encoding") != "base64" or not data.get("content"):
        return None
    return base64.b64decode(data["content"]).decode()


def check_artifact(zip_bytes, sha):
    """Return None when the artifact proves RC acceptance of sha, else the reason."""
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as archive:
            provenance = json.loads(archive.read("source-provenance.json"))
            data = json.loads(archive.read("backbone-e2e.json"))
    except (KeyError, ValueError, zipfile.BadZipFile) as exc:
        # exception type only: KeyError/ValueError text can carry archive entry names
        return f"artifact is unreadable ({type(exc).__name__}: backbone-e2e.json or source-provenance.json missing or malformed)"
    for field in ("core_ref", "core_testbed_commit", "networkcore_commit"):
        if provenance.get(field) != sha:
            return f"{field} does not match the release commit"
    expected = {(s, r) for s in SCENARIOS for r in range(1, ROUNDS + 1)}
    results = data.get("results", [])
    passed = {(x.get("id"), x.get("round")) for x in results if x.get("result") == "passed"}
    if data.get("pending") or len(results) != len(expected) or passed != expected:
        return "results are not exactly P01-P03 x 10 rounds, all passed, none pending"
    return None


def check_run(run, repo, api, sha):
    path = run.get("path", "")
    if path.split("@")[0] != WORKFLOW_PATH:
        return "wrong workflow"
    if (run.get("repository") or {}).get("full_name", "").lower() != repo.lower():
        return "wrong repository"
    if run.get("event") != "workflow_dispatch":
        return "not a manual dispatch"
    if run.get("status") != "completed" or run.get("conclusion") != "success":
        return "run is not completed successfully"
    head_sha = run.get("head_sha") or ""
    if len(head_sha) != 40:
        return "run has no head commit"
    cmp = api(f"repos/{repo}/compare/{MAIN}...{head_sha}")
    if cmp.get("status") not in ("ahead", "identical"):
        return f"run commit does not descend from the current {MAIN}; rerun from a branch rebased on {MAIN}"
    files = cmp.get("files")
    if not isinstance(files, list) or len(files) >= COMPARE_FILE_LIMIT:
        return "changed-file list is missing or truncated"
    bad = [f for f in files if f.get("status") != "modified" or f.get("previous_filename")]
    if bad:
        return f"{len(bad)} changed files are added, removed or renamed (only modified files are allowed)"
    extra = [f for f in files if f.get("filename", "").split("/")[-1] not in PIN_FILES]
    if extra:
        return f"{len(extra)} changed files are outside the pin set"
    for index, f in enumerate(files, 1):
        basename = f["filename"].split("/")[-1]
        def lock_contents(path=f["filename"]):
            base = (cmp.get("base_commit") or {}).get("sha") or MAIN
            texts = (file_text(api, repo, path, base), file_text(api, repo, path, head_sha))
            return None if None in texts else texts

        problem = check_patch(basename, f.get("patch"), sha, lock_contents)
        if problem:
            return f"{basename} file {index} of {len(files)}: {problem}"
    return None


def verify(sha, api=gh_api):
    if len(sha) != 40 or any(c not in "0123456789abcdef" for c in sha):
        raise GateError("the release SHA must be 40 lowercase hex characters")
    repo = backbone_repo()
    if not os.environ.get("BACKBONE_TOKEN") and api is gh_api:
        raise GateError(f"BACKBONE_TOKEN is not configured, so backbone acceptance cannot be checked. {SETUP}")
    listing = api(f"repos/{repo}/actions/artifacts", {"name": ARTIFACT, "per_page": 100})
    artifacts = [a for a in listing.get("artifacts", []) if not a.get("expired")]
    reasons = []
    for artifact in artifacts[:MAX_CANDIDATES]:
        run_id = (artifact.get("workflow_run") or {}).get("id")
        if not run_id:
            continue
        run = api(f"repos/{repo}/actions/runs/{run_id}")
        data = api(f"repos/{repo}/actions/artifacts/{artifact['id']}/zip", binary=True)
        problem = check_artifact(data, sha)
        if problem is None:
            problem = check_run(run, repo, api, sha)
            if problem is None:
                return run
        reasons.append(f"run {run_id}: {problem}")
    detail = "; ".join(reasons[:5]) if reasons else "no unexpired backbone-e2e-rc artifact exists"
    raise GateError(
        f"no passing closed-source 'Mesh backbone end-to-end' run for core commit {sha}. Dispatch it "
        f"from a closed-repository branch based on the current {MAIN} whose only change is the "
        f"Cargo pin to this commit, with release_candidate=true, repeat=10, only empty and "
        f"core_ref={sha}, and wait for it to succeed. Checked: {detail}"
    )


def main(argv):
    if len(argv) != 3 or argv[1] != "verify":
        print("usage: backbone_gate.py verify SHA", file=sys.stderr)
        return 2
    try:
        run = verify(argv[2])
    except GateError as exc:
        message = redact(str(exc), os.environ.get("BACKBONE_REPO", "").strip())
        print(f"::error::Backbone acceptance missing: {message}", file=sys.stderr)
        return 1
    except Exception as exc:  # fail closed; never echo the message or a traceback
        print(f"::error::Backbone acceptance check failed: unexpected {type(exc).__name__}", file=sys.stderr)
        return 1
    print(f"Backbone acceptance for {argv[2]}: closed-repository run {run['id']} (P01-P03, repeat=10)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
