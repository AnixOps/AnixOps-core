#!/usr/bin/env python3
"""Blocking release gate: closed-source backbone acceptance for the exact core commit.

Release tag (release-tag.sh) calls `backbone_gate.py verify SHA`. It requires a passing
AnixOps/anx "Mesh backbone end-to-end" run with release_candidate=true, repeat=10,
P01-P03 all passed in 10 rounds, and core_ref == core testbed commit == SHA.

The anx repository is private, so the gate needs ANX_BACKBONE_TOKEN (a fine-grained PAT
with read-only "Actions" on AnixOps/anx). Without it the gate fails closed.
"""
import io
import json
import os
import subprocess
import sys
import zipfile

ANX_REPO = "AnixOps/anx"
WORKFLOW_PATH = ".github/workflows/mesh-backbone-e2e.yml"
ARTIFACT = "backbone-e2e-rc"
SCENARIOS = ("P01", "P02", "P03")
ROUNDS = 10
MAX_CANDIDATES = 60
SETUP = (
    "Set the repository secret ANX_BACKBONE_READ_TOKEN in AnixOps/AnixOps-core to a "
    f"fine-grained PAT limited to {ANX_REPO} with read-only Actions permission."
)


class GateError(Exception):
    pass


def gh_api(path, params=None, binary=False):
    """Call the GitHub REST API with `gh api` using the anx read token."""
    token = os.environ.get("ANX_BACKBONE_TOKEN", "")
    env = {**os.environ, "GH_TOKEN": token}
    cmd = ["gh", "api", "--method", "GET", path]
    for key, value in (params or {}).items():
        cmd += ["-f", f"{key}={value}"]
    proc = subprocess.run(cmd, env=env, capture_output=True)
    if proc.returncode != 0:
        detail = proc.stderr.decode(errors="replace").strip()
        raise GateError(
            f"cannot read {ANX_REPO} ({path}): {detail}. The token may lack read access to its "
            f"Actions data. {SETUP}"
        )
    return proc.stdout if binary else json.loads(proc.stdout)


def check_artifact(zip_bytes, sha):
    """Return None when the artifact proves RC acceptance of sha, else the reason."""
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as archive:
            provenance = json.loads(archive.read("source-provenance.json"))
            data = json.loads(archive.read("backbone-e2e.json"))
    except (KeyError, ValueError, zipfile.BadZipFile) as exc:
        return f"artifact is unreadable ({exc})"
    for field in ("core_ref", "core_testbed_commit", "networkcore_commit"):
        if provenance.get(field) != sha:
            return f"{field} is {provenance.get(field)!r}, not {sha}"
    expected = {(s, r) for s in SCENARIOS for r in range(1, ROUNDS + 1)}
    results = data.get("results", [])
    passed = {(x.get("id"), x.get("round")) for x in results if x.get("result") == "passed"}
    if data.get("pending") or len(results) != len(expected) or passed != expected:
        return "results are not exactly P01-P03 x 10 rounds, all passed, none pending"
    return None


def check_run(run, anx_commit):
    if run.get("path", "").split("@")[0] != WORKFLOW_PATH:
        return "wrong workflow"
    if (run.get("repository") or {}).get("full_name") != ANX_REPO:
        return "wrong repository"
    if run.get("event") != "workflow_dispatch":
        return "not a manual dispatch"
    if run.get("status") != "completed" or run.get("conclusion") != "success":
        return f"run is {run.get('conclusion') or run.get('status')}"
    if run.get("head_sha") != anx_commit:
        return "run commit differs from the commit recorded in the evidence"
    return None


def verify(sha, api=gh_api):
    if len(sha) != 40 or any(c not in "0123456789abcdef" for c in sha):
        raise GateError("the release SHA must be 40 lowercase hex characters")
    if not os.environ.get("ANX_BACKBONE_TOKEN") and api is gh_api:
        raise GateError(f"ANX_BACKBONE_TOKEN is not configured, so backbone acceptance cannot be checked. {SETUP}")
    listing = api(f"repos/{ANX_REPO}/actions/artifacts", {"name": ARTIFACT, "per_page": 100})
    artifacts = [a for a in listing.get("artifacts", []) if not a.get("expired")]
    reasons = []
    for artifact in artifacts[:MAX_CANDIDATES]:
        run_id = (artifact.get("workflow_run") or {}).get("id")
        if not run_id:
            continue
        run = api(f"repos/{ANX_REPO}/actions/runs/{run_id}")
        data = api(f"repos/{ANX_REPO}/actions/artifacts/{artifact['id']}/zip", binary=True)
        problem = check_artifact(data, sha)
        if problem is None:
            try:
                provenance = json.loads(zipfile.ZipFile(io.BytesIO(data)).read("source-provenance.json"))
            except (KeyError, ValueError, zipfile.BadZipFile) as exc:
                reasons.append(f"run {run_id}: unreadable provenance ({exc})")
                continue
            problem = check_run(run, provenance.get("anx_commit"))
            if problem is None:
                return run
        reasons.append(f"run {run_id}: {problem}")
    detail = "; ".join(reasons[:5]) if reasons else "no unexpired backbone-e2e-rc artifact exists"
    raise GateError(
        f"no passing {ANX_REPO} 'Mesh backbone end-to-end' run for core commit {sha}. Dispatch it in "
        f"{ANX_REPO} with release_candidate=true, repeat=10, only empty and core_ref={sha}, and "
        f"wait for it to succeed. Checked: {detail}"
    )


def main(argv):
    if len(argv) != 3 or argv[1] != "verify":
        print("usage: backbone_gate.py verify SHA", file=sys.stderr)
        return 2
    try:
        run = verify(argv[2])
    except GateError as exc:
        print(f"::error::Backbone acceptance missing: {exc}", file=sys.stderr)
        return 1
    print(f"Backbone acceptance for {argv[2]}: {run['html_url']} (P01-P03, repeat=10)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
