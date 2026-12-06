"""Offline tests of baseline policy and failure handling. No signed fixture or release evidence."""
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import core05_baseline as baseline


class BaselineTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.out = Path(self.tmp.name) / "baseline"
        self.commit = "a" * 40
        name = baseline.BINARY
        binary = b"synthetic bytes; never executable"
        digest = hashlib.sha256(binary).hexdigest()
        self.bytes = {
            name: binary,
            baseline.FILES[1]: f"{digest}  {name}\n".encode(),
            baseline.FILES[2]: json.dumps({"schema_version": 1, "file": name,
                "version": baseline.TAG, "target": baseline.TARGET, "commit_sha": self.commit}).encode(),
        }
        self.release = {"id": 12, "tag_name": baseline.TAG, "published_at": "2026-01-01T00:00:00Z",
                        "draft": False, "prerelease": False,
                        "html_url": f"https://github.com/{baseline.REPO}/releases/tag/{baseline.TAG}"}
        self.sync_assets()
        self.proofs = []
        self.fail_proof = None

    def sync_assets(self):
        self.release["assets"] = [{"id": i, "name": name, "size": len(data), "state": "uploaded",
            "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
            "browser_download_url": f"https://github.com/{baseline.REPO}/releases/download/{baseline.TAG}/{name}"}
            for i, (name, data) in enumerate(self.bytes.items(), start=1)]

    def fake_gh(self, *args):
        if args == ("api", f"repos/{baseline.REPO}/releases/tags/{baseline.TAG}"):
            return json.dumps(self.release).encode()
        if args == ("api", f"repos/{baseline.REPO}/commits/{baseline.TAG}", "--jq", ".sha"):
            return self.commit.encode()
        if args[:2] == ("release", "download"):
            patterns = [arg for name in baseline.FILES for arg in ("--pattern", name)]
            self.assertEqual(list(args[2:]), [baseline.TAG, "--repo", baseline.REPO,
                                              "--dir", str(self.out), *patterns])
            for name, data in self.bytes.items():
                (self.out / name).write_bytes(data)
            return b""
        if args[:2] == ("attestation", "verify"):
            path = Path(args[2])
            self.assertEqual(path.parent, self.out)
            self.assertEqual(args[3:], ("--repo", baseline.REPO, "--signer-workflow", baseline.WORKFLOW,
                "--source-ref", "refs/tags/v0.4.0", "--source-digest", self.commit,
                "--deny-self-hosted-runners", "--predicate-type", "https://slsa.dev/provenance/v1",
                "--format", "json"))
            self.proofs.append(path.name)
            if path.name == self.fail_proof:
                raise subprocess.CalledProcessError(1, "mock gh")
            return b'[{"test_double":true}]'
        self.fail(f"unexpected command: {args}")

    def run_verifier(self):
        with patch.object(baseline, "gh", side_effect=self.fake_gh):
            baseline.verify(self.out)

    def test_binds_all_three_assets(self):
        self.run_verifier()
        self.assertEqual(self.proofs, list(baseline.FILES))
        receipt = json.loads((self.out / "baseline.json").read_text())
        self.assertEqual(receipt["commit"], self.commit)
        self.assertEqual(receipt["release_id"], 12)
        self.assertEqual(receipt["schema"], "core-mesh-baseline-v1")

    def test_reject_wrong_release_or_missing_asset(self):
        for field, value in [("draft", True), ("prerelease", True), ("published_at", None),
                             ("tag_name", "v0.4.0-rc.1"), ("assets", self.release["assets"][:1]),
                             ("assets", self.release["assets"] * 2)]:
            with self.subTest(field=field), patch.dict(self.release, {field: value}), \
                    patch.object(baseline, "gh", side_effect=self.fake_gh), self.assertRaises(ValueError):
                baseline.lookup()

    def test_release_asset_digest_alone_is_not_enough(self):
        self.bytes[baseline.FILES[1]] = b"incorrect checksum, despite matching release metadata\n"
        self.sync_assets()
        with self.assertRaisesRegex(ValueError, "published checksum"):
            self.run_verifier()
        self.assertFalse((self.out / "baseline.json").exists())

    def test_tampered_binary(self):
        self.bytes[baseline.BINARY] += b"x"
        with self.assertRaisesRegex(ValueError, "asset size or digest"):
            self.run_verifier()
        self.assertFalse((self.out / "baseline.json").exists())

    def test_buildinfo_for_wrong_commit(self):
        self.commit = "b" * 40
        with self.assertRaisesRegex(ValueError, "build metadata"):
            self.run_verifier()
        self.assertFalse((self.out / "baseline.json").exists())

    def test_a_failed_attestation_never_creates_receipt(self):
        self.fail_proof = baseline.FILES[-1]
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_verifier()
        self.assertEqual(self.proofs, list(baseline.FILES))
        self.assertFalse((self.out / "baseline.json").exists())

    def test_changed_release_never_creates_receipt(self):
        def changed(*args):
            if self.proofs and args == ("api", f"repos/{baseline.REPO}/releases/tags/{baseline.TAG}"):
                self.release["id"] += 1
            return self.fake_gh(*args)
        with patch.object(baseline, "gh", side_effect=changed), self.assertRaisesRegex(ValueError, "changed"):
            baseline.verify(self.out)
        self.assertFalse((self.out / "baseline.json").exists())


if __name__ == "__main__":
    unittest.main()
