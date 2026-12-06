"""Offline input-contract tests only; never run binaries or namespaces."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

import core05_upgrade as gate
from core05_baseline import BINARY, FILES, REPO, TAG, WORKFLOW


class UpgradeInputTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.sha = "a" * 40
        self.env = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": REPO, "GITHUB_REF": gate.BRANCH,
                    "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "2"}

    def test_only_first_party_maintenance_branch_push_or_dispatch(self):
        self.assertEqual(gate.build_identity(self.env, self.sha),
                         {"candidate_sha": self.sha, "run_id": "123", "run_attempt": "2"})
        for key, value in [("GITHUB_REPOSITORY", "fork/fake"), ("GITHUB_REF", "refs/tags/v0.5.0"),
                           ("GITHUB_EVENT_NAME", "pull_request"), ("GITHUB_EVENT_NAME", "merge_group"),
                           ("GITHUB_ACTIONS", ""), ("GITHUB_RUN_ATTEMPT", "0")]:
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                gate.build_identity({**self.env, key: value}, self.sha)
        with self.assertRaises(ValueError):
            gate.build_identity(self.env, "not-a-sha")

    def test_candidate_version_excludes_other_lines_and_prerelease_types(self):
        for version in ("0.5.0", "0.5.0-rc.1", "0.5.1"):
            gate.validate_candidate_version(version)
        for version in ("0.4.9", "0.6.0", "0.5.00", "0.5.0-beta.1", "0.5.0-rc.0"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                gate.validate_candidate_version(version)

    def fake_baseline(self):
        receipt = {"schema": "core-mesh-baseline-v1", "tag": TAG, "commit": self.sha,
                   "release_id": 2, "signer_workflow": WORKFLOW, "published_at": "fixture", "assets": {}}
        for name in FILES:
            data = f"non-executable offline test fixture: {name}".encode()
            (self.root / name).write_bytes(data)
            (self.root / f"{name}.verified.json").write_text('[{"test_double":true}]')
            receipt["assets"][name] = {"size": len(data), "digest": "sha256:" + hashlib.sha256(data).hexdigest()}
        (self.root / "baseline.json").write_text(json.dumps(receipt))
        return receipt

    def test_consumer_rejects_missing_verifier_output_or_changed_bytes(self):
        with self.assertRaises(FileNotFoundError):
            gate.load_baseline(self.root)
        expected = self.fake_baseline()
        self.assertEqual(gate.load_baseline(self.root), expected)
        (self.root / f"{BINARY}.verified.json").write_text("[]")
        with self.assertRaisesRegex(ValueError, "missing verified"):
            gate.load_baseline(self.root)
        self.fake_baseline()
        mesh = self.root / BINARY
        mesh.write_bytes(b"!" + mesh.read_bytes()[1:])
        with self.assertRaisesRegex(ValueError, "baseline bytes changed"):
            gate.load_baseline(self.root)

    def test_consumer_rejects_wrong_attempt_or_swapped_candidate_build(self):
        mesh, core, receipt = (self.root / filename for filename in ("mesh", "anixcore", "build.json"))
        mesh.write_bytes(b"fixture mesh, never executable")
        core.write_bytes(b"fixture anixcore, never executable")
        identity = gate.build_identity(self.env, self.sha)
        expected = {**identity, "mesh_sha256": hashlib.sha256(mesh.read_bytes()).hexdigest(),
                    "anixcore_sha256": hashlib.sha256(core.read_bytes()).hexdigest()}
        receipt.write_text(json.dumps(expected))
        self.assertEqual(gate.validate_candidate(identity, mesh, core, receipt), expected)
        with self.assertRaisesRegex(ValueError, "differs"):
            gate.validate_candidate({**identity, "run_attempt": "3"}, mesh, core, receipt)
        with self.assertRaisesRegex(ValueError, "differs"):
            gate.validate_candidate(identity, core, mesh, receipt)


if __name__ == "__main__":
    unittest.main()
