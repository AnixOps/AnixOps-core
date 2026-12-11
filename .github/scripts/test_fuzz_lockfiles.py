#!/usr/bin/env python3
"""Unit tests for fuzz_lockfiles.py (run by CI policy-fast: python3 .github/scripts/test_fuzz_lockfiles.py)."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fuzz_lockfiles as fl  # noqa: E402

REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def lock(*packages):
    out = ["version = 4\n"]
    for name, version, source in packages:
        out.append(f'\n[[package]]\nname = "{name}"\nversion = "{version}"\n')
        if source:
            out.append(f'source = "{source}"\nchecksum = "{"a" * 64}"\n')
    return "".join(out)


ROOT = lock(("app", "0.5.0", None), ("serde", "1.0.200", REGISTRY), ("serde", "0.9.0", REGISTRY))


class FuzzLockfilesTest(unittest.TestCase):
    def test_matching_versions_and_fuzz_only_are_consistent(self):
        fuzz = lock(("fuzz", "0.0.0", None), ("serde", "1.0.200", REGISTRY), ("arbitrary", "1.4.1", REGISTRY))
        self.assertEqual(fl.inconsistent_packages(fuzz, ROOT), [])

    def test_version_drift_is_reported(self):
        fuzz = lock(("serde", "1.0.199", REGISTRY))
        self.assertEqual(fl.inconsistent_packages(fuzz, ROOT), [("serde", "1.0.199", REGISTRY)])

    def test_source_change_is_reported(self):
        git = "git+https://example.invalid/serde#abc"
        self.assertEqual(
            fl.inconsistent_packages(lock(("serde", "1.0.200", git)), ROOT), [("serde", "1.0.200", git)]
        )

    def test_path_packages_are_not_compared(self):
        self.assertEqual(fl.inconsistent_packages(lock(("app", "0.4.0", None)), ROOT), [])

    def test_fuzz_only_pins(self):
        fuzz = lock(("fuzz", "0.0.0", None), ("serde", "1.0.200", REGISTRY), ("arbitrary", "1.4.1", REGISTRY))
        self.assertEqual(fl.fuzz_only_pins(fuzz, ROOT), {"arbitrary": {"1.4.1"}})

    def test_fuzz_only_pins_keep_every_version(self):
        fuzz = lock(("arbitrary", "0.4.7", REGISTRY), ("arbitrary", "1.4.1", REGISTRY))
        self.assertEqual(fl.fuzz_only_pins(fuzz, ROOT), {"arbitrary": {"0.4.7", "1.4.1"}})

    def test_pins_to_restore(self):
        new = lock(("arbitrary", "1.4.2", REGISTRY), ("libfuzzer-sys", "0.4.9", REGISTRY))
        pins = {"arbitrary": {"1.4.1"}, "libfuzzer-sys": {"0.4.9"}, "gone": {"1.0.0"}}
        self.assertEqual(fl.pins_to_restore(pins, new), [("arbitrary", "1.4.2", "1.4.1")])

    def test_pins_to_restore_with_two_versions(self):
        new = lock(("arbitrary", "0.4.7", REGISTRY), ("arbitrary", "1.4.2", REGISTRY))
        pins = {"arbitrary": {"0.4.7", "1.4.1"}}
        self.assertEqual(fl.pins_to_restore(pins, new), [("arbitrary", "1.4.2", "1.4.1")])

    def test_ambiguous_pins_are_refused(self):
        new = lock(("arbitrary", "0.4.8", REGISTRY), ("arbitrary", "1.4.2", REGISTRY))
        pins = {"arbitrary": {"0.4.7", "1.4.1"}}
        with self.assertRaises(ValueError):
            fl.pins_to_restore(pins, new)

if __name__ == "__main__":
    unittest.main()
