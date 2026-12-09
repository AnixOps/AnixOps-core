#!/usr/bin/env python3
"""Offline fixtures for backbone_gate.py. No network or token needed."""
import io
import json
import os
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import backbone_gate as gate  # noqa: E402

SHA = "c" * 40
HEAD = "a" * 40
REPO = "example/closed"


def make_zip(sha=SHA, rounds=10, fail=None, pending=(), core_ref=None):
    results = [
        {"id": s, "round": r, "result": "failed" if (s, r) == fail else "passed", "seconds": 1.0}
        for s in gate.SCENARIOS
        for r in range(1, rounds + 1)
    ]
    prov = {"networkcore_commit": sha, "core_ref": core_ref or sha, "core_testbed_commit": sha}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("source-provenance.json", json.dumps(prov))
        z.writestr("backbone-e2e.json", json.dumps({"results": results, "pending": list(pending)}))
    return buf.getvalue()


def run(**kw):
    base = {"id": 7, "html_url": "https://example/run/7", "path": gate.WORKFLOW_PATH + "@refs/heads/main",
            "repository": {"full_name": REPO}, "event": "workflow_dispatch", "head_branch": "main",
            "status": "completed", "conclusion": "success", "head_sha": HEAD}
    base.update(kw)
    return base


def fake(zip_bytes, run_obj, expired=False, empty=False, compare="ahead"):
    def api(path, params=None, binary=False):
        if path.endswith("/actions/artifacts"):
            arts = [] if empty else [{"id": 1, "expired": expired, "workflow_run": {"id": 7}}]
            return {"artifacts": arts}
        if path.endswith("/zip"):
            return zip_bytes
        if "/compare/" in path:
            assert path.endswith(f"/compare/{HEAD}...main"), path
            return {"status": compare}
        return run_obj
    return api


def accepts(api, sha=SHA):
    try:
        gate.verify(sha, api)
        return True
    except gate.GateError:
        return False


def main():
    os.environ["BACKBONE_TOKEN"] = "x"
    os.environ["BACKBONE_REPO"] = REPO
    assert accepts(fake(make_zip(), run())), "good evidence rejected"
    assert not accepts(fake(make_zip(), run()), "d" * 40), "other core SHA accepted"
    assert not accepts(fake(make_zip(), run()), "ABC"), "bad SHA accepted"
    assert not accepts(fake(make_zip(sha="d" * 40), run())), "evidence for another SHA accepted"
    assert not accepts(fake(make_zip(core_ref="d" * 40), run())), "core_ref mismatch accepted"
    assert not accepts(fake(make_zip(rounds=9), run())), "repeat<10 accepted"
    assert not accepts(fake(make_zip(fail=("P02", 4)), run())), "a failed round accepted"
    assert not accepts(fake(make_zip(pending=["P04"]), run())), "pending scenario accepted"
    assert not accepts(fake(make_zip(), run(conclusion="failure"))), "failed run accepted"
    assert not accepts(fake(make_zip(), run(status="in_progress", conclusion=None))), "running run accepted"
    assert not accepts(fake(make_zip(), run(path=".github/workflows/other.yml"))), "other workflow accepted"
    assert not accepts(fake(make_zip(), run(event="pull_request"))), "non-dispatch run accepted"
    assert not accepts(fake(make_zip(), run(repository={"full_name": "x/y"}))), "other repo accepted"
    assert accepts(fake(make_zip(), run(), compare="identical")), "identical to main rejected"
    assert not accepts(fake(make_zip(), run(head_branch="feature/x"))), "non-main branch accepted"
    assert not accepts(fake(make_zip(), run(head_branch=None))), "missing branch accepted"
    assert not accepts(fake(make_zip(), run(path=gate.WORKFLOW_PATH + "@refs/heads/feature/x"))), "non-main workflow ref accepted"
    assert not accepts(fake(make_zip(), run(path=gate.WORKFLOW_PATH))), "workflow without ref accepted"
    assert not accepts(fake(make_zip(), run(), compare="diverged")), "head_sha not an ancestor of main accepted"
    assert not accepts(fake(make_zip(), run(), compare="behind")), "head_sha ahead of main accepted"
    assert not accepts(fake(make_zip(), run(), expired=True)), "expired artifact accepted"
    assert not accepts(fake(make_zip(), run(), empty=True)), "no artifact accepted"
    assert not accepts(fake(b"not a zip", run())), "garbage artifact accepted"
    del os.environ["BACKBONE_TOKEN"]
    try:
        gate.verify(SHA)
    except gate.GateError as exc:
        assert "BACKBONE_READ_TOKEN" in str(exc)
    else:
        raise AssertionError("missing token must fail closed")
    os.environ["BACKBONE_TOKEN"] = "x"
    del os.environ["BACKBONE_REPO"]
    try:
        gate.verify(SHA, fake(make_zip(), run()))
    except gate.GateError as exc:
        assert "BACKBONE_REPO" in str(exc)
    else:
        raise AssertionError("missing repo variable must fail closed")
    print("backbone_gate self-test passed")


if __name__ == "__main__":
    main()
