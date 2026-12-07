"""Hosted Core 0.5 release check. Run only after core05_baseline.py succeeds."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tomllib

from core05_baseline import BINARY, FILES, REPO, TAG, WORKFLOW, require, sha256
from lab import Lab, mesh_config, run
from scenarios import REACH, VA, VB, VC, WAN1, run_one, va

INTERFACE = "anixmesh0"
BRANCH = "refs/heads/release/0.5"


def build_identity(environ, sha, rehearsal=False):
    # A rehearsal is a manual dispatch of this repository on any branch other
    # than release/0.5; it never produces the release evidence (see main()).
    if rehearsal:
        require(environ.get("GITHUB_ACTIONS") == "true" and environ.get("GITHUB_REPOSITORY") == REPO
                and environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
                and environ.get("GITHUB_REF") != BRANCH
                and environ.get("GITHUB_REF", "").startswith("refs/heads/"),
                "a rehearsal is a first-party manual dispatch on a branch other than release/0.5")
    else:
        require(environ.get("GITHUB_ACTIONS") == "true" and environ.get("GITHUB_REPOSITORY") == REPO
                and environ.get("GITHUB_REF") == BRANCH and environ.get("GITHUB_EVENT_NAME") in
                ("push", "workflow_dispatch"), "run on the first-party release/0.5 push or dispatch")
    run_id = environ.get("GITHUB_RUN_ID", "")
    attempt = environ.get("GITHUB_RUN_ATTEMPT", "")
    require(all(re.fullmatch(r"[1-9][0-9]*", item) for item in (run_id, attempt))
            and re.fullmatch(r"[0-9a-f]{40}", sha), "invalid SHA, run ID or run attempt")
    return {"candidate_sha": sha, "run_id": run_id, "run_attempt": attempt}


def validate_candidate_version(version, rehearsal=False):
    if rehearsal:
        require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.]+)?", version),
                "rehearsal candidate must carry a semantic version")
        return
    require(re.fullmatch(r"0\.5\.(?:0|[1-9][0-9]*)(?:-rc\.[1-9][0-9]*)?", version),
            "candidate must be a Core 0.5 stable version or release candidate")


def load_baseline(directory):
    # Consume ONLY the success receipt of the immediately preceding network/
    # provenance step. Re-hash the bytes that will be passed to root.
    receipt = json.loads((directory / "baseline.json").read_bytes())
    require(receipt.get("schema") == "core-mesh-baseline-v1" and receipt.get("tag") == TAG
            and receipt.get("signer_workflow") == WORKFLOW
            and re.fullmatch(r"[0-9a-f]{40}", receipt.get("commit", ""))
            and type(receipt.get("release_id")) is int and receipt["release_id"] > 0
            and receipt.get("published_at") and set(receipt["assets"]) == set(FILES),
            "not a verified published Core v0.4.0 baseline receipt")
    for name in FILES:
        path = directory / name
        asset = receipt["assets"][name]
        require(path.is_file() and not path.is_symlink() and path.stat().st_size > 0
                and path.stat().st_size == asset["size"] and asset["digest"] == "sha256:" + sha256(path),
                f"verified baseline bytes changed: {name}")
        proof = json.loads((directory / f"{name}.verified.json").read_bytes())
        require(isinstance(proof, list) and proof, f"missing verified release provenance for {name}")
    return receipt


def validate_candidate(expected, mesh, core, marker):
    for name, binary in (("mesh", mesh), ("anixcore", core)):
        require(binary.is_file() and not binary.is_symlink() and binary.stat().st_size > 0,
                f"expected a regular {name} binary")
    checked = {**expected, "mesh_sha256": sha256(mesh), "anixcore_sha256": sha256(core)}
    require(json.loads(marker.read_bytes()) == checked, "candidate build differs from this SHA/run/attempt")
    return checked


@contextmanager
def subject_process(subject, binary, config):
    log_path = Path(subject.lab.workdir, "subject.stderr")
    args = subject.node_command([binary, "run", "--config", config, "--interface", INTERFACE])
    with log_path.open("wb") as log:
        process = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=log, start_new_session=True)
        try:
            yield process
            require(process.poll() is None, "subject exited before shutdown")
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=5)
    require(process.returncode == 0, f"unclean subject shutdown: {process.returncode}")


def assert_mesh_route(machine, local, remote):
    rows = json.loads(machine.exec(["ip", "-j", "-4", "address", "show", "dev", INTERFACE]).stdout)
    addresses = {(addr["local"], addr["prefixlen"]) for row in rows for addr in row["addr_info"]}
    require(addresses == {(local, 24)}, f"{machine.name}: missing or wrong mesh address")
    routes = json.loads(machine.exec(["ip", "-j", "-4", "route", "get", remote, "from", local]).stdout)
    require(len(routes) == 1 and routes[0].get("dev") == INTERFACE,
            f"{machine.name}: peer traffic bypassed the mesh TUN")


def upgrade(lab, previous, candidate, version, old_sha, candidate_sha):
    previous.chmod(0o700)  # GitHub CLI downloads an asset as non-executable; hashes were checked.
    peer, subject = lab.machine("peer"), lab.machine("subject")
    lab.segment("wan", WAN1)
    _, peer_address = lab.attach(peer, "wan", 1)
    lab.attach(subject, "wan", 2)
    members = ["peer", "subject"]
    peer_node = lab.node(peer, "peer", mesh_config(lab, "peer", "upgrade05", va(VA), members=members)).start()

    work = Path(lab.workdir)
    config = work / "installed.json"
    config.write_text(json.dumps(mesh_config(lab, "subject", "upgrade05", va(VB),
        members=members, peers=[(peer_address, "tcp")]), indent=2) + "\n", encoding="utf-8")
    config.chmod(0o600)
    installed = work / "anixops-mesh"
    backup = work / "pre-upgrade"
    backup.mkdir(mode=0o700)
    shutil.copy2(config, backup / config.name)
    shutil.copy2(previous, backup / installed.name)
    config_sha = sha256(backup / config.name)
    phases = []

    for phase, source, wanted_version, digest in (
        ("previous", previous, TAG.removeprefix("v"), old_sha),
        ("upgrade", candidate, version, candidate_sha),
        ("rollback", backup / installed.name, TAG.removeprefix("v"), old_sha),
    ):
        shutil.copy2(source, installed)
        if phase == "rollback":
            config.unlink()
            shutil.copy2(backup / config.name, config)
        require(sha256(installed) == digest and sha256(config) == config_sha,
                f"{phase}: installed binary or config does not match expected bytes")
        require(subject.exec([str(installed), "version"]).stdout.strip() == wanted_version,
                f"{phase}: unexpected installed version")
        with subject_process(subject, installed, config) as process:
            subject.reach(VA, REACH)
            peer.reach(VB, REACH)
            assert_mesh_route(subject, VB, VA)
            assert_mesh_route(peer, VA, VB)
            require(subject.ping(VA) and peer.ping(VB) and process.poll() is None and peer_node.alive(),
                    f"{phase}: failed fresh two-way traffic against unchanged published peer")
        links = json.loads(subject.exec(["ip", "-j", "link", "show"]).stdout)
        require(all(link["ifname"] != INTERFACE for link in links) and peer_node.alive()
                and not peer.ping(VB) and sha256(config) == config_sha,
                f"{phase}: stale connectivity, changed config or exited baseline peer")
        phases.append({"phase": phase, "version": wanted_version, "binary_sha256": digest,
                       "config_sha256": config_sha, "tun": "bidirectional", "stopped": "disconnected"})
    return phases


def verify_managed_paths(mesh, core):
    # Startup and a real management request with NO feature switches in config:
    # kernel_defaults=True keeps the five switches out of the written config, so
    # the candidate's own release defaults (all on) apply.
    # The positive test and its capability are separate from transport scenarios.
    lab = Lab(mesh, anixcore=core)
    failed = True
    try:
        machine = lab.machine("pathctrl")
        node = lab.managed(machine, "pathctrl", kernel_defaults=True)
        config = json.loads(Path(node.path).read_text(encoding="utf-8"))
        require(not [key for key in config if key.startswith("mesh_") and key != "mesh_state_dir"],
                f"the path check config must name no mesh_* switch: {sorted(config)}")
        node.start()
        status = node.call("GET", "/v1/status")
        require(status["status"] == 200 and "mesh_paths" in status["body"].get("features", []),
                "candidate does not advertise mesh_paths with the default config")
        network = mesh_config(lab, "pathctrl", "pathctrl", va(VA), members=["B", "C"],
                              top={"routing": {"paths": [{"to_peer": VB, "via": [VC]}]}})
        del network["node"]["private_key"]
        network["tag"] = "mesh-pathctrl"
        # Forward secrecy is on by default: the first PUT (without this node's
        # own key in native_keys) waits as native_keys_pending/self_missing and
        # the status then gives the node's key, which is listed, as the panel does.
        node.put_mesh({"networks": [network]})
        lab.keys["pathctrl"] = (None, node.static_key("pathctrl"))
        network["network"]["native_keys"] = [lab.key(member)[1] for member in ["pathctrl", "B", "C"]]
        node.put_mesh({"networks": [network]})
        node.wait_mesh(lambda report: any(net.get("running") for net in report.get("networks", [])),
                       REACH, "running network with a default-enabled path")
        node.put_mesh({"networks": []})
        failed = False
    finally:
        lab.close(failed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--mesh", type=Path, required=True)
    parser.add_argument("--anixcore", type=Path, required=True)
    parser.add_argument("--candidate-sha", required=True)
    parser.add_argument("--build-receipt", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--rehearsal", action="store_true",
                        help="manual dry run off release/0.5: same checks, receipt marked as a rehearsal")
    args = parser.parse_args()
    require(os.geteuid() == 0 and not args.results.exists(), "hosted lab needs root and a fresh receipt path")
    identity = build_identity(os.environ, args.candidate_sha, args.rehearsal)
    checkout = Path(__file__).resolve().parents[3]
    git = ["git", "-c", f"safe.directory={checkout}", "-C", str(checkout)]
    require(run([*git, "rev-parse", "HEAD"]).stdout.strip() == args.candidate_sha,
            "candidate SHA must match the exact checkout")
    version = tomllib.loads((checkout / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"]
    validate_candidate_version(version, args.rehearsal)
    baseline = load_baseline(args.baseline)
    built = validate_candidate(identity, args.mesh, args.anixcore, args.build_receipt)
    old_sha = baseline["assets"][BINARY]["digest"].removeprefix("sha256:")
    require(built["mesh_sha256"] != old_sha, "candidate is the previous release binary")
    previous = args.baseline / BINARY
    lab = Lab(previous)
    failed = True
    try:
        phases = upgrade(lab, previous, args.mesh, version, old_sha, built["mesh_sha256"])
        failed = False
    finally:
        lab.close(failed)
    verify_managed_paths(args.mesh, args.anixcore)
    paths = [run_one(args.mesh, sid, keep=False) for sid in ("P07", "P08")]
    require(all(result["result"] == "passed" for result in paths),
            f"candidate path forwarding/fallback verification failed: {paths}")
    receipt = {"schema": ("core05-mesh-upgrade-rollback-rehearsal-v1" if args.rehearsal
                          else "core05-mesh-upgrade-rollback-v1"), "candidate_version": version,
               "candidate_build": built, "baseline": baseline, "phases": phases,
               "managed_mesh_paths_default": "advertised and PUT network running",
               "candidate_standalone_path_scenarios": paths}
    with args.results.open("x", encoding="utf-8") as handle:
        json.dump(receipt, handle, indent=2)
        handle.write("\n")


if __name__ == "__main__":
    main()
