#!/usr/bin/env python3
"""Offline fixtures for backbone_gate.py. No network or token needed."""
import base64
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
    base = {"id": 7, "html_url": "https://example/run/7", "path": gate.WORKFLOW_PATH + "@refs/heads/claude/rc-pin",
            "repository": {"full_name": REPO}, "event": "workflow_dispatch", "head_branch": "claude/rc-pin",
            "status": "completed", "conclusion": "success", "head_sha": HEAD}
    base.update(kw)
    return base


OLD = "d" * 40
URL = "https://example.invalid/core.git"


def toml_line(name="engine-outbound", rev=SHA, req=">=0.2.0, <=0.5.2-rc.1", url=URL):
    return f'{name} = {{ git = "{url}", version = "{req}", rev = "{rev}" }}'


def toml_patch(minus=None, plus=None):
    minus = [toml_line(rev=OLD, req=">=0.2.0, <=0.4.1")] if minus is None else minus
    plus = [toml_line()] if plus is None else plus
    body = ["@@ -9,7 +9,7 @@ description = \"x\"", " [dependencies]", " ctor = \"0.2\""]
    body += ["-" + x for x in minus] + ["+" + x for x in plus] + [" other-crate = { path = \"../x\" }"]
    return "\n".join(body)


def lock_block(ver, rev, url=URL, deps=(), extra=()):
    lines = ["@@ -680,8 +680,8 @@ dependencies = [", " ", " [[package]]", ' name = "config-core"']
    lines += [f"-version = \"{ver[0]}\"", f"-source = \"git+{url[0]}?rev={rev[0]}#{rev[0]}\"",
              f"+version = \"{ver[1]}\"", f"+source = \"git+{url[1]}?rev={rev[1]}#{rev[1]}\""]
    lines += [" dependencies = [", ' "serde",']
    lines += ["+" + f' "{d}",' for d in deps] + list(extra) + [" ]"]
    return "\n".join(lines)


def lock_patch(**kw):
    base = dict(ver=("0.4.1", "0.5.2-rc.1"), rev=(OLD, SHA), url=(URL, URL))
    base.update(kw)
    return lock_block(**base)


def files(toml=None, lock=None):
    return [{"filename": "Cargo.lock", "status": "modified", "patch": lock_patch() if lock is None else lock},
            {"filename": "apps/x/Cargo.toml", "status": "modified", "patch": toml_patch() if toml is None else toml},
            {"filename": "Cargo.toml", "status": "modified", "patch": toml_patch()}]


PIN = files()


def fake(zip_bytes, run_obj, expired=False, empty=False, compare="ahead", files=PIN):
    def api(path, params=None, binary=False):
        if path.endswith("/actions/artifacts"):
            arts = [] if empty else [{"id": 1, "expired": expired, "workflow_run": {"id": 7}}]
            return {"artifacts": arts}
        if path.endswith("/zip"):
            return zip_bytes
        if "/compare/" in path:
            assert path.endswith(f"/compare/main...{HEAD}"), path
            out = {"status": compare}
            if files is not None:
                out["files"] = files
            return out
        return run_obj
    return api


def split_lock(owner_rev=SHA):
    """A dependency added far below its block's source line, so the two are in separate hunks."""
    block = ["[[package]]", 'name = "outbound-mesh"', 'version = "0.5.2"',
             f'source = "git+{URL}?rev={{rev}}#{{rev}}"', "dependencies = [", ' "a",', ' "b",', ' "c",', ' "d",', "]"]
    other = ["", "[[package]]", 'name = "tokio"', 'version = "1.0.0"', "dependencies = [", ' "x",', "]"]
    old = [x.format(rev=OLD) for x in block] + other
    new = [x.format(rev=owner_rev) for x in block] + other
    new.insert(9, ' "e",')
    patch = "\n".join(["@@ -2,4 +2,4 @@", ' name = "outbound-mesh"', ' version = "0.5.2"',
                       "-" + old[3], "+" + new[3], " dependencies = [",
                       "@@ -8,3 +8,4 @@", ' "c",', ' "d",', '+ "e",', " ]"])
    return patch, "\n".join(old), "\n".join(new)


def with_contents(patch, old, new):
    """A fake API that also serves the two Cargo.lock files."""
    inner = fake(make_zip(), run(), files=[{"filename": "Cargo.lock", "status": "modified", "patch": patch}])

    def api(path, params=None, binary=False):
        if "/contents/" in path:
            text = new if params["ref"] == HEAD else old
            return {"encoding": "base64", "content": base64.b64encode(text.encode()).decode()}
        return inner(path, params, binary)
    return api


def check_split_hunks():
    patch, old, new = split_lock()
    assert accepts(with_contents(patch, old, new)), "dependency of a pinned crate in its own hunk rejected"
    moved = patch.replace("@@ -8,3 +8,4 @@", "@@ -15,3 +16,4 @@")
    unpinned = new.replace(' "x",', ' "x",\n "e",')
    assert rejected(with_contents(moved, old, unpinned)), "dependency added to an unpinned block accepted"
    patch, old, new = split_lock(owner_rev="e" * 40)
    assert rejected(with_contents(patch, old, new)), "block pinned to another commit accepted"
    patch, old, new = split_lock()
    assert rejected(with_contents(patch, new, new)), "dependency edit without a moved pin accepted"
    copy = '\n[[package]]\nname = "outbound-mesh"\nversion = "9.0.0"\n'
    assert rejected(with_contents(patch, old + copy, new + copy)), "ambiguous package name accepted"
    unused = "\n[[patch.unused]]\n" + new.split("\n")[1] + "\n" + new.split("\n")[3].replace(SHA, "e" * 40)
    assert accepts(with_contents(patch, old + unused, new + unused)), "patch.unused table read as part of a package"


def accepts(api, sha=SHA):
    try:
        gate.verify(sha, api)
        return True
    except gate.GateError:
        return False


# Closed-repository content that fixtures carry: paths, crate and dependency names, git URLs.
# None of it may appear in an exception message or in the stderr of the gate's main().
SECRETS = ("crates/", "apps/", "lib.rs", "x.sh", "toml.sh", "engine-outbound", "evil", "config-core",
           "tokio", "other-crate", "serde", "libc", "example.invalid", "core.git", "secret-entry", "ctor")


def rejected(api, sha=SHA):
    """True when verify rejects; also asserts the failure text is free of closed-repo content."""
    import contextlib

    try:
        gate.verify(sha, api)
    except gate.GateError as exc:
        text = str(exc)
    else:
        return False
    old = gate.verify
    try:
        err = io.StringIO()
        gate.verify = lambda s, _old=old: _old(s, api)
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            gate.main(["backbone_gate.py", "verify", sha])
    finally:
        gate.verify = old
    for blob in (text, err.getvalue()):
        for secret in SECRETS:
            assert secret not in blob, f"{secret!r} leaked: {blob}"
    return True


def check_messages():
    """Failure text is category + count/ordinal only."""
    def why(api):
        try:
            gate.verify(SHA, api)
        except gate.GateError as exc:
            return str(exc)
        raise AssertionError("expected rejection")
    two = PIN + [{"filename": "crates/a/src/lib.rs", "status": "modified", "patch": toml_patch()},
                 {"filename": "crates/a/x.sh", "status": "modified", "patch": toml_patch()}]
    assert "2 changed files are outside the pin set" in why(fake(make_zip(), run(), files=two))
    gone = PIN + [{"filename": "crates/a/Cargo.toml", "status": "added", "patch": toml_patch()}]
    assert "1 changed files are added, removed or renamed" in why(fake(make_zip(), run(), files=gone))
    bad = files(toml=toml_patch([], ['build = "evil.rs"']))
    assert "Cargo.toml file 2 of 3: change line 1 is not a core pin line" in why(fake(make_zip(), run(), files=bad))
    lock = lock_patch(extra=['+checksum = "' + "0" * 64 + '"'])
    assert "Cargo.lock file 1 of 3: change line 5 is not a core pin line" in why(fake(make_zip(), run(), files=files(lock=lock)))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("secret-entry/lib.rs", "x")
    msg = why(fake(buf.getvalue(), run()))
    assert "KeyError" in msg and "secret-entry" not in msg, msg


def check_unexpected_exception():
    """An unexpected exception fails closed and only its type name reaches stderr."""
    import contextlib

    class Boom(RuntimeError):
        pass

    def boom(sha):
        raise Boom("cannot open crates/secret-core/src/lib.rs key=hunter2")
    real = gate.verify
    gate.verify = boom
    out, err = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = gate.main(["backbone_gate.py", "verify", SHA])
    finally:
        gate.verify = real
    assert code != 0, code
    assert err.getvalue().strip() == "::error::Backbone acceptance check failed: unexpected Boom", err.getvalue()
    assert out.getvalue() == "", out.getvalue()


def check_no_repo_in_output():
    """The public Actions logs must never contain the closed-repository name."""
    import contextlib
    import subprocess

    os.environ["BACKBONE_TOKEN"] = "x"
    os.environ["BACKBONE_REPO"] = REPO
    real_verify, real_run = gate.verify, subprocess.run

    def capture():
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = gate.main(["backbone_gate.py", "verify", SHA])
        return code, out.getvalue() + err.getvalue()

    try:
        # success line: run id only, no URL and no repo name
        gate.verify = lambda sha: run(html_url=f"https://github.com/{REPO}/actions/runs/7")
        code, text = capture()
        assert code == 0 and "closed-repository run 7" in text, text
        assert REPO not in text and "github.com" not in text, "success line leaks the repo"

        # failure line: GateError text that carries the repo (any case) is redacted
        def failing(sha):
            raise gate.GateError(f"cannot read {REPO.upper()} at repos/{REPO}/actions/runs/7")
        gate.verify = failing
        code, text = capture()
        assert code == 1 and REPO.lower() not in text.lower(), "error line leaks the repo"

        # gh api failure: path and stderr both carry the repo
        class Proc:
            returncode = 1
            stdout = b""
            stderr = f"HTTP 404: Not Found (https://api.github.com/repos/{REPO}/actions/runs)".encode()
        subprocess.run = lambda *a, **k: Proc()
        gate.verify = real_verify
        try:
            gate.gh_api(f"repos/{REPO}/actions/runs")
        except gate.GateError as exc:
            assert REPO not in str(exc), "gh api error leaks the repo"
        else:
            raise AssertionError("gh api failure must raise")
        code, text = capture()
        assert code == 1 and REPO not in text, "end-to-end failure output leaks the repo"
    finally:
        gate.verify, subprocess.run = real_verify, real_run


def main():
    os.environ["BACKBONE_TOKEN"] = "x"
    os.environ["BACKBONE_REPO"] = REPO
    assert accepts(fake(make_zip(), run())), "good evidence rejected"
    assert rejected(fake(make_zip(), run()), "d" * 40), "other core SHA accepted"
    assert rejected(fake(make_zip(), run()), "ABC"), "bad SHA accepted"
    assert rejected(fake(make_zip(sha="d" * 40), run())), "evidence for another SHA accepted"
    assert rejected(fake(make_zip(core_ref="d" * 40), run())), "core_ref mismatch accepted"
    assert rejected(fake(make_zip(rounds=9), run())), "repeat<10 accepted"
    assert rejected(fake(make_zip(fail=("P02", 4)), run())), "a failed round accepted"
    assert rejected(fake(make_zip(pending=["P04"]), run())), "pending scenario accepted"
    assert rejected(fake(make_zip(), run(conclusion="failure"))), "failed run accepted"
    assert rejected(fake(make_zip(), run(status="in_progress", conclusion=None))), "running run accepted"
    assert rejected(fake(make_zip(), run(path=".github/workflows/other.yml"))), "other workflow accepted"
    assert rejected(fake(make_zip(), run(event="pull_request"))), "non-dispatch run accepted"
    assert rejected(fake(make_zip(), run(repository={"full_name": "x/y"}))), "other repo accepted"
    assert accepts(fake(make_zip(), run(), compare="identical")), "identical to main rejected"
    assert accepts(fake(make_zip(), run(), files=[{"filename": "Cargo.toml", "status": "modified", "patch": toml_patch()}])), "pin-only rejected"
    assert accepts(fake(make_zip(), run(), compare="identical", files=[])), "identical rejected"
    assert accepts(fake(make_zip(), run(path=gate.WORKFLOW_PATH))), "workflow path without ref rejected"
    for extra in (".github/workflows/mesh-backbone-e2e.yml", ".github/scripts/x.sh", "crates/a/src/lib.rs", "Cargo.toml.sh"):
        assert rejected(fake(make_zip(), run(), files=PIN + [{"filename": extra, "status": "modified", "patch": toml_patch()}])), f"extra file {extra} accepted"
    for name, entry in {
        "renamed": {"filename": "crates/b/Cargo.toml", "previous_filename": "crates/a/Cargo.toml", "status": "renamed", "patch": toml_patch()},
        "renamed but marked modified": {"filename": "crates/b/Cargo.toml", "previous_filename": "crates/a/Cargo.toml", "status": "modified", "patch": toml_patch()},
        "added": {"filename": "crates/a/Cargo.toml", "status": "added", "patch": toml_patch()},
        "removed": {"filename": "crates/a/Cargo.toml", "status": "removed", "patch": toml_patch()},
        "copied": {"filename": "crates/b/Cargo.toml", "status": "copied", "patch": toml_patch()},
        "changed": {"filename": "crates/a/Cargo.toml", "status": "changed", "patch": toml_patch()},
        "no status": {"filename": "crates/a/Cargo.toml", "patch": toml_patch()},
    }.items():
        assert rejected(fake(make_zip(), run(), files=PIN + [entry])), f"{name} Cargo.toml accepted"
    # patch content: only the core pin lines (rev/version) may change
    assert accepts(fake(make_zip(), run(), files=files(lock=lock_patch(deps=["libc"])))), "core crate dep list in pinned block rejected"
    assert accepts(fake(make_zip(), run(), files=files(toml=toml_patch(["version = \"0.1.0\""], ["version = \"0.1.1\""])))), "bare version rejected"
    bad_toml = {
        "build added": toml_patch([], ['build = "evil.rs"']),
        "new dependency": toml_patch([], [toml_line(name="evil")]),
        "dependency replaced by other name": toml_patch([toml_line(name="a", rev=OLD)], [toml_line(name="b")]),
        "source url changed": toml_patch([toml_line(rev=OLD)], [toml_line(url="https://example.invalid/evil.git")]),
        "rev is not release sha": toml_patch([toml_line(rev=OLD)], [toml_line(rev="e" * 40)]),
        "unequal counts": toml_patch([toml_line(rev=OLD)], [toml_line(), toml_line(name="evil")]),
        "removal only": toml_patch([toml_line(rev=OLD)], []),
        "patch section": toml_patch([], ["[patch.crates-io]"]),
        "extra key": toml_patch([toml_line(rev=OLD)], [toml_line().replace(" }", ', features = ["x"] }')]),
    }
    for name, patch in bad_toml.items():
        assert rejected(fake(make_zip(), run(), files=files(toml=patch))), f"Cargo.toml {name} accepted"
    bad_lock = {
        "source url changed": lock_patch(url=(URL, "https://example.invalid/evil.git")),
        "rev is not release sha": lock_patch(rev=(OLD, "e" * 40)),
        "new package name": lock_patch(extra=['+ "x",', '+name = "evil"']),
        "dependency in unpinned block": "@@ -5,3 +5,4 @@\n [[package]]\n name = \"tokio\"\n dependencies = [\n+ \"evil\",\n ]\n",
        "checksum added": lock_patch(extra=['+checksum = "' + "0" * 64 + '"']),
        "unequal counts": lock_patch().replace('-version = "0.4.1"\n', ""),
        "registry source": lock_patch().replace(f"git+{URL}?rev={SHA}#{SHA}", "registry+https://example.invalid/index"),
    }
    for name, patch in bad_lock.items():
        assert rejected(fake(make_zip(), run(), files=files(lock=patch))), f"Cargo.lock {name} accepted"
    assert rejected(fake(make_zip(), run(), files=[{"filename": "Cargo.toml"}])), "missing patch accepted"
    assert rejected(fake(make_zip(), run(), files=[{"filename": "Cargo.toml", "status": "modified", "patch": ""}])), "empty patch accepted"
    assert rejected(fake(make_zip(), run(), files=PIN[:1] + [{"filename": "Cargo.toml"}])), "one missing patch accepted"
    assert rejected(fake(make_zip(), run(), compare="diverged")), "diverged accepted"
    assert rejected(fake(make_zip(), run(), compare="behind")), "behind accepted"
    assert rejected(fake(make_zip(), run(), files=None)), "missing files list accepted"
    assert rejected(fake(make_zip(), run(), files=[{"filename": "Cargo.toml", "status": "modified", "patch": toml_patch()}] * 300)), "truncated files list accepted"
    assert rejected(fake(make_zip(), run(head_sha="short"))), "bad head_sha accepted"
    assert rejected(fake(make_zip(), run(), expired=True)), "expired artifact accepted"
    assert rejected(fake(make_zip(), run(), empty=True)), "no artifact accepted"
    assert rejected(fake(b"not a zip", run())), "garbage artifact accepted"
    check_split_hunks()
    check_messages()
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
    check_no_repo_in_output()
    check_unexpected_exception()
    print("backbone_gate self-test passed")


if __name__ == "__main__":
    main()
