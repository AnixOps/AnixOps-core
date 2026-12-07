"""Offline tests of the default-on drill's reply expectations. No lab, no root."""
import importlib.util
import unittest
from pathlib import Path

from managed_switches import rejected_bodies

spec = importlib.util.spec_from_file_location(
    "anixcore_upgrade_rollback", Path(__file__).with_name("anixcore-upgrade-rollback.py"))
drill = importlib.util.module_from_spec(spec)
spec.loader.exec_module(drill)

OK_EMPTY = {"status": 200, "body": {"networks": []}}
OK_EU = {"status": 200, "body": {"networks": [{"tag": "mesh-eu"}]}}
BACKBONE_400 = {"status": 400, "body": {"error": "backbone: missing field `id`"}}


def check(key, index, reply):
    drill.require_default_on_reply("v0.4.0", "t", key, index, "x_disabled", reply)


class DefaultOnReplyTest(unittest.TestCase):
    def test_every_rejected_body_has_an_expectation(self):
        for key in ("mesh_regions", "mesh_host_groups", "mesh_backbone", "mesh_paths"):
            for index, _ in enumerate(rejected_bodies(key)):
                self.assertIn((key, index), drill.DEFAULT_ON_EXPECTED)
        self.assertEqual(len(drill.DEFAULT_ON_EXPECTED),
                         sum(1 for key in ("mesh_regions", "mesh_host_groups", "mesh_backbone",
                                           "mesh_paths") for _ in rejected_bodies(key)))

    def test_exact_replies_pass(self):
        check("mesh_regions", 0, OK_EMPTY)
        check("mesh_regions", 1, OK_EU)
        check("mesh_host_groups", 0, OK_EU)
        check("mesh_paths", 0, OK_EU)
        check("mesh_backbone", 0, BACKBONE_400)

    def test_wrong_replies_fail(self):
        bad = [
            ("mesh_regions", 0, {"status": 500, "body": {"error": "boom"}}),
            ("mesh_regions", 0, {"status": 0, "body": ""}),
            ("mesh_regions", 0, {"status": 400, "body": {"error": "region: fields missing"}}),
            ("mesh_regions", 1, OK_EMPTY),
            ("mesh_regions", 1, {"status": 200, "body": {}}),
            ("mesh_backbone", 0, {"status": 200, "body": {"networks": []}}),
            ("mesh_backbone", 0, {"status": 400, "body": {"error": "backbone_disabled: backbone: x"}}),
            ("mesh_backbone", 0, {"status": 400, "body": {"error": "backbone: other"}}),
            ("mesh_backbone", 0, {"status": 400, "body": ""}),
            ("mesh_paths", 0, {"status": 400, "body": {"error": "paths_disabled: x"}}),
            ("mesh_host_groups", 0, OK_EMPTY),
        ]
        for key, index, reply in bad:
            with self.subTest(key=key, index=index, reply=reply):
                with self.assertRaises(drill.LabError):
                    check(key, index, reply)

    def test_baseline_guard(self):
        drill.require_baseline_reply({"status": 200, "body": {}}, "x")
        drill.require_baseline_reply({"status": 400, "body": {}}, "x")
        for status in (0, 500, 502, 599):
            with self.assertRaises(drill.LabError):
                drill.require_baseline_reply({"status": status, "body": ""}, "x")


if __name__ == "__main__":
    unittest.main()
