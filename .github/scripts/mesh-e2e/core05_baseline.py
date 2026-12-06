"""Pin the publicly released 0.4.0 mesh baseline; never run the downloaded program."""
import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

REPO = "AnixOps/AnixOps-core"
TAG = "v0.4.0"
REF = f"refs/tags/{TAG}"
TARGET = "x86_64-unknown-linux-musl"
BINARY = f"anixops-mesh-{TAG}-{TARGET}"
FILES = (BINARY, f"{BINARY}.sha256", f"{BINARY}.buildinfo.json")
WORKFLOW = f"{REPO}/.github/workflows/release.yml"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def gh(*args):
    return subprocess.run(["gh", *args], stdout=subprocess.PIPE, check=True).stdout


def lookup():
    release = json.loads(gh("api", f"repos/{REPO}/releases/tags/{TAG}"))
    commit = gh("api", f"repos/{REPO}/commits/{TAG}", "--jq", ".sha").decode().strip()
    require(re.fullmatch("[a-f0-9]{40}", commit), "invalid peeled release commit")
    require(release.get("tag_name") == TAG and release.get("draft") is False
            and release.get("prerelease") is False and bool(release.get("published_at"))
            and type(release.get("id")) is int and release["id"] > 0
            and release.get("html_url") == f"https://github.com/{REPO}/releases/tag/{TAG}",
            "the published, stable Core v0.4.0 release is required (not its RC or a tag alone)")
    assets = {}
    for name in FILES:
        matches = [asset for asset in release["assets"] if asset.get("name") == name]
        require(len(matches) == 1, f"expected exactly one published asset named {name}")
        asset = matches[0]
        require(asset.get("state") == "uploaded" and type(asset.get("id")) is int
                and asset["id"] > 0 and type(asset.get("size")) is int and asset["size"] > 0
                and re.fullmatch(r"sha256:[0-9a-f]{64}", asset.get("digest") or "")
                and asset.get("browser_download_url") == f"https://github.com/{REPO}/releases/download/{TAG}/{name}",
                f"incomplete or unexpected published asset: {name}")
        assets[name] = {"id": asset["id"], "size": asset["size"], "digest": asset["digest"]}
    return {"tag": TAG, "commit": commit, "release_id": release["id"],
            "published_at": release["published_at"], "assets": assets}


def verify(out):
    # Refuse existing paths, including prior attempts' receipts or leftovers.
    out.mkdir(mode=0o700)
    source = lookup()
    flags = [arg for name in FILES for arg in ("--pattern", name)]
    gh("release", "download", TAG, "--repo", REPO, "--dir", str(out), *flags)
    for name, asset in source["assets"].items():
        path = out / name
        require(path.stat().st_size == asset["size"] and f"sha256:{sha256(path)}" == asset["digest"],
                f"release asset size or digest mismatch: {name}")
    binary_sha = source["assets"][BINARY]["digest"].removeprefix("sha256:")
    require((out / FILES[1]).read_bytes() == f"{binary_sha}  {BINARY}\n".encode(),
            "published checksum does not name the exact binary and digest")
    info = json.loads((out / FILES[2]).read_bytes())
    expected = {"file": BINARY, "version": TAG, "target": TARGET, "commit_sha": source["commit"]}
    require(type(info.get("schema_version")) is int and info["schema_version"] == 1
            and all(info.get(key) == value for key, value in expected.items()),
            "build metadata does not identify the published tag's target, commit and binary")
    for name in FILES:
        # The signed source ref, commit, workflow and hosted runner are checked by gh,
        # not inferred from a checksum sidecar, asset metadata or buildinfo.
        proof = gh("attestation", "verify", str(out / name), "--repo", REPO,
                   "--signer-workflow", WORKFLOW, "--source-ref", REF,
                   "--source-digest", source["commit"], "--deny-self-hosted-runners",
                   "--predicate-type", "https://slsa.dev/provenance/v1", "--format", "json")
        verified = json.loads(proof)
        require(isinstance(verified, list) and verified, f"no verified attestation: {name}")
        (out / f"{name}.verified.json").write_bytes(proof)
    require(lookup() == source, "published release, tag or assets changed during verification")
    # The only completion marker. It describes a baseline, NEVER an upgrade receipt.
    with (out / "baseline.json").open("x", encoding="utf-8") as handle:
        json.dump({**source, "schema": "core-mesh-baseline-v1", "signer_workflow": WORKFLOW},
                  handle, sort_keys=True, indent=2)
        handle.write("\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new private directory on the hosted runner")
    verify(parser.parse_args().output)
