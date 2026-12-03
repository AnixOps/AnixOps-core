"""Rehearse Core 0.4 upgrade and rollback against published Core 0.3.0.

GitHub Actions supplies the published x86_64 musl asset and the static
candidate built from this checkout. The candidate build step records
candidate_sha, run_id, run_attempt and binary_sha256 in a JSON receipt.
Run with root in the hosted lab.
"""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tomllib

from lab import Lab, LabError, mesh_config, run


PREVIOUS_VERSION = "0.3.0"
PREVIOUS_TAG_OBJECT = "19701d49d0df13af5d75796ea490b7e79ce98554"
PREVIOUS_COMMIT = "6790d8675309d5d2cb719a5fcee4acca69735663"
PREVIOUS_ASSET = "anixops-mesh-v0.3.0-x86_64-unknown-linux-musl"
PREVIOUS_SHA256 = "71804112eed651f84bd419db9623f177e31d02f9cf2fd47a042b86ea61737534"
INTERFACE = "anixmesh0"
SUBJECT_IP = "10.144.1.2"
PEER_IP = "10.144.1.1"


def require(condition, message):
    if not condition:
        raise LabError(message)


def sha256(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


@contextmanager
def running_subject(machine, binary, config, phase):
    command = machine.node_command([binary, "run", "--config", config, "--interface", INTERFACE])
    with Path(machine.lab.workdir, f"{phase}.stderr").open("wb") as log:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=log, start_new_session=True)
        try:
            yield process
            require(process.poll() is None, f"{phase}: subject exited before shutdown")
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=5)
    require(process.returncode == 0, f"{phase}: subject shutdown exited {process.returncode}")


def assert_tun_path(machine, local, remote):
    interfaces = json.loads(machine.exec(["ip", "-j", "-4", "address", "show", "dev", INTERFACE]).stdout)
    addresses = {(entry["local"], entry["prefixlen"]) for link in interfaces for entry in link["addr_info"]}
    require(addresses == {(local, 24)}, f"{machine.name}: wrong virtual IPv4 address")
    routes = json.loads(machine.exec(["ip", "-j", "-4", "route", "get", remote, "from", local]).stdout)
    require(len(routes) == 1 and routes[0].get("dev") == INTERFACE,
            f"{machine.name}: peer IPv4 must route through {INTERFACE}")


def assert_disconnected(subject, peer):
    interfaces = json.loads(subject.exec(["ip", "-j", "link", "show"]).stdout)
    require(all(link["ifname"] != INTERFACE for link in interfaces), "previous subject TUN still exists")
    require(peer.alive(), "the unchanged v0.3.0 peer exited")
    require(not peer.machine.ping(SUBJECT_IP), "peer still reaches the stopped subject")


def exercise(lab, args, candidate_version, candidate_digest):
    subject, observer = lab.machine("subject"), lab.machine("peer")
    lab.segment("wan", "198.18.1")
    _, peer_underlay = lab.attach(observer, "wan", 1)
    lab.attach(subject, "wan", 2)
    members = ["subject", "peer"]
    # This is the managed TCP configuration used by Core v0.3.0's E01.
    peer = lab.node(observer, "peer", mesh_config(
        lab, "peer", "mesh-upgrade", f"{PEER_IP}/24", members=members)).start()
    config = Path(lab.workdir, "subject.json")
    fixture = mesh_config(lab, "subject", "mesh-upgrade", f"{SUBJECT_IP}/24",
                          members=members, peers=[(peer_underlay, "tcp")])
    config.write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")
    config.chmod(0o600)
    installed = Path(lab.workdir, "anixops-mesh")
    backup = Path(lab.workdir, "pre-upgrade")
    backup.mkdir(mode=0o700)
    shutil.copy2(config, backup / config.name)
    shutil.copy2(args.previous, backup / installed.name)
    config_sha = sha256(backup / config.name)
    phases = []

    for phase, binary, version, digest in (
        ("previous", args.previous, PREVIOUS_VERSION, PREVIOUS_SHA256),
        ("upgrade", args.candidate, candidate_version, candidate_digest),
        ("rollback", backup / installed.name, PREVIOUS_VERSION, PREVIOUS_SHA256),
    ):
        shutil.copy2(binary, installed)
        if phase == "rollback":
            config.unlink()
            shutil.copy2(backup / config.name, config)
        require(sha256(installed) == digest, f"{phase}: wrong installed binary")
        require(sha256(config) == config_sha, f"{phase}: config differs from pre-upgrade bytes")
        require(subject.exec([str(installed), "version"]).stdout.strip() == version,
                f"{phase}: unexpected installed version")

        with running_subject(subject, installed, config, phase) as process:
            subject.reach(PEER_IP, 45)
            observer.reach(SUBJECT_IP, 45)
            assert_tun_path(subject, SUBJECT_IP, PEER_IP)
            assert_tun_path(observer, PEER_IP, SUBJECT_IP)
            require(subject.ping(PEER_IP) and observer.ping(SUBJECT_IP),
                    f"{phase}: fresh bidirectional ICMP over the mesh failed")
            require(process.poll() is None and peer.alive(), f"{phase}: a mesh process exited")
        assert_disconnected(subject, peer)
        require(sha256(config) == config_sha, f"{phase}: node rewrote the input config")
        phases.append({"phase": phase, "version": version, "binary_sha256": digest,
                       "config_sha256": config_sha, "mesh": "bidirectional", "stopped": "disconnected"})

    return phases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous", type=Path, required=True, help=PREVIOUS_ASSET)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--candidate-sha", required=True)
    parser.add_argument("--build-receipt", type=Path, required=True, help="receipt from the candidate build step")
    parser.add_argument("--rehearsal", action="store_true", help="verify a preliminary build without 0.4 acceptance")
    parser.add_argument("--results", type=Path, required=True)
    args = parser.parse_args()
    if os.geteuid() != 0 or not args.candidate.is_file() or not args.previous.is_file():
        parser.error("root and both standalone Linux binaries are required")
    if args.results.exists():
        parser.error("use a new result path")

    lab = None
    failed = True
    try:
        run_id = os.environ.get("GITHUB_RUN_ID", "")
        attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "")
        require(all(re.fullmatch(r"[1-9][0-9]*", value) for value in (run_id, attempt)),
                "preserve GITHUB_RUN_ID and GITHUB_RUN_ATTEMPT from the hosted run")
        checkout = Path(__file__).resolve().parents[3]
        git = ["git", "-c", f"safe.directory={checkout}", "-C", str(checkout)]
        require(re.fullmatch(r"[0-9a-f]{40}", args.candidate_sha)
                and run([*git, "rev-parse", "HEAD"]).stdout.strip() == args.candidate_sha,
                "candidate SHA must match the checked-out commit")
        manifest = tomllib.loads((checkout / "Cargo.toml").read_text(encoding="utf-8"))
        candidate_version = manifest["workspace"]["package"]["version"]
        require(args.rehearsal or re.fullmatch(r"0\.4\.(?:0|[1-9][0-9]*)(?:-rc\.[1-9][0-9]*)?", candidate_version),
                "0.4 acceptance requires a Core 0.4 release or release candidate in Cargo.toml")
        require(sha256(args.previous) == PREVIOUS_SHA256, "published v0.3.0 binary digest differs")
        candidate_digest = sha256(args.candidate)
        require(candidate_digest != PREVIOUS_SHA256, "candidate is the prior release binary")
        build = {"candidate_sha": args.candidate_sha, "run_id": run_id,
                 "run_attempt": attempt, "binary_sha256": candidate_digest}
        require(json.loads(args.build_receipt.read_text(encoding="utf-8")) == build,
                "candidate binary does not match the exact checkout, run and attempt build receipt")
        lab = Lab(args.previous)
        phases = exercise(lab, args, candidate_version, candidate_digest)
        receipt = {
            "mode": "rehearsal" if args.rehearsal else "0.4 acceptance",
            "candidate_sha": args.candidate_sha,
            "run_id": run_id,
            "run_attempt": attempt,
            "candidate_build": build,
            "previous_tag": f"v{PREVIOUS_VERSION}",
            "previous_tag_object": PREVIOUS_TAG_OBJECT,
            "previous_commit": PREVIOUS_COMMIT,
            "previous_asset": PREVIOUS_ASSET,
            "phases": phases,
        }
        with args.results.open("x", encoding="utf-8") as handle:
            json.dump(receipt, handle, indent=2)
            handle.write("\n")
        failed = False
        print("Previous, upgrade and rollback all carried fresh bidirectional mesh traffic.")
    except (LabError, OSError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"::error::{error}", file=sys.stderr)
    finally:
        if lab is not None:
            lab.close(failed)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
