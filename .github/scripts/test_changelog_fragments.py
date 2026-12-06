#!/usr/bin/env python3
"""Unit tests for changelog_fragments.py (run by CI policy-fast: python3 .github/scripts/test_changelog_fragments.py)."""

import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import changelog_fragments as cf  # noqa: E402

CHANGELOG = "# Changelog\n\n## Unreleased\n\n## v0.3.0 - 2026-11-27\n\n### Added\n\n- old\n"


def write(root, path, text):
    full = os.path.join(root, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8") as handle:
        handle.write(text)


class Repo:
    def __init__(self, root):
        self.root = root
        self.git("init", "--quiet", "-b", "main")
        self.git("config", "user.name", "t")
        self.git("config", "user.email", "t@example.invalid")

    def git(self, *args):
        return subprocess.run(["git", "-C", self.root, *args], check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, message="c"):
        self.git("add", "-A")
        self.git("commit", "--quiet", "-m", message)
        return self.git("rev-parse", "HEAD")


class CheckTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Repo(self.tmp.name)
        write(self.tmp.name, "CHANGELOG.md", CHANGELOG)
        write(self.tmp.name, "changelog.d/README.md", "readme\n")
        write(self.tmp.name, "crates/a/src/lib.rs", "// a\n")
        self.base = self.repo.commit("base")
        self.repo.git("checkout", "--quiet", "-b", "pr")
        self.cwd = os.getcwd()
        os.chdir(self.tmp.name)
        self.addCleanup(os.chdir, self.cwd)

    def errors(self):
        head = self.repo.commit("pr")
        return cf.check(self.base, head)

    def test_code_without_fragment_fails(self):
        write(self.tmp.name, "crates/a/src/lib.rs", "// b\n")
        self.assertTrue(any("needs a new valid fragment" in e for e in self.errors()))

    def test_code_with_fragment_passes(self):
        write(self.tmp.name, "crates/a/src/lib.rs", "// b\n")
        write(self.tmp.name, "changelog.d/12.fixed.md", "- fix\n")
        self.assertEqual(self.errors(), [])

    def test_test_only_paths_need_no_fragment(self):
        for path in (
            "crates/a/tests/foo.rs", "crates/a/benches/b.rs", "crates/fuzz/targets/t.rs",
            "apps/x/tests/it.rs", "crates/a/src/tests.rs", "crates/a/src/foo_test.rs",
        ):
            self.assertTrue(cf.is_test_path(path), path)
            self.assertFalse(cf.is_code_path(path), path)
        self.assertFalse(cf.is_test_path("crates/a/src/lib.rs"))
        self.assertFalse(cf.is_test_path("third_party/x/tests/y.rs"))
        write(self.tmp.name, "crates/a/tests/foo.rs", "// t\n")
        write(self.tmp.name, "crates/a/src/foo_test.rs", "// t\n")
        self.assertEqual(self.errors(), [])
        write(self.tmp.name, "crates/a/src/lib.rs", "// real\n")
        self.assertTrue(any("needs a new valid fragment" in e for e in self.errors()))

    def test_unreleased_change_on_base_is_not_blamed_on_pr(self):
        # main moves on (a release-prep style change to Unreleased) while the PR branch stays behind.
        self.repo.git("checkout", "--quiet", "main")
        write(self.tmp.name, "CHANGELOG.md", CHANGELOG.replace("## Unreleased\n", "## Unreleased\n\n- from main\n"))
        self.base = self.repo.commit("main moves")
        self.repo.git("checkout", "--quiet", "pr")
        write(self.tmp.name, "docs/x.md", "x\n")
        self.assertEqual(self.errors(), [])

    def test_docs_and_manifests_need_no_fragment(self):
        write(self.tmp.name, "docs/x.md", "x\n")
        write(self.tmp.name, "crates/a/Cargo.toml", "[package]\n")
        write(self.tmp.name, "Cargo.lock", "# lock\n")
        self.assertEqual(self.errors(), [])

    def test_bad_name_category_and_content(self):
        write(self.tmp.name, "changelog.d/12.bogus.md", "- x\n")
        write(self.tmp.name, "changelog.d/13.fixed.md", "   \n")
        write(self.tmp.name, "changelog.d/14.added.md", "no bullet\n")
        write(self.tmp.name, "changelog.d/15.added.md", "- ok\n### Heading\n")
        write(self.tmp.name, "changelog.d/sub/16.added.md", "- x\n")
        errors = self.errors()
        self.assertEqual(len(errors), 5, errors)

    def test_invalid_fragment_does_not_satisfy_requirement(self):
        write(self.tmp.name, "crates/a/src/lib.rs", "// b\n")
        write(self.tmp.name, "changelog.d/12.fixed.md", "\n")
        self.assertTrue(any("needs a new valid fragment" in e for e in self.errors()))

    def test_direct_unreleased_edit_rejected(self):
        write(self.tmp.name, "CHANGELOG.md", CHANGELOG.replace("## Unreleased\n", "## Unreleased\n\n- direct\n"))
        self.assertTrue(any("Unreleased" in e for e in self.errors()))

    def test_edit_outside_unreleased_allowed(self):
        write(self.tmp.name, "CHANGELOG.md", CHANGELOG + "- more\n")
        self.assertEqual(self.errors(), [])

    def test_release_prep_allowed_but_not_with_code(self):
        write(self.tmp.name, "changelog.d/12.fixed.md", "- fix\n")
        self.repo.commit("frag")
        self.base = self.repo.git("rev-parse", "HEAD")
        os.remove(os.path.join(self.tmp.name, "changelog.d/12.fixed.md"))
        write(self.tmp.name, "CHANGELOG.md", CHANGELOG.replace("## v0.3.0", "## v0.3.1 - 2026-12-01\n\n- fix\n\n## v0.3.0"))
        self.assertEqual(self.errors(), [])
        write(self.tmp.name, "crates/a/src/lib.rs", "// c\n")
        self.assertTrue(any("release-prep" in e for e in self.errors()))

    def test_bootstrap_without_readme_on_base(self):
        self.repo.git("checkout", "--quiet", "main")
        self.repo.git("rm", "--quiet", "changelog.d/README.md")
        self.base = self.repo.commit("no readme")
        self.repo.git("checkout", "--quiet", "-b", "pr2")
        write(self.tmp.name, "crates/a/src/lib.rs", "// z\n")
        self.assertEqual(self.errors(), [])


class CompileTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name
        write(self.root, "CHANGELOG.md", CHANGELOG)
        self.changelog = os.path.join(self.root, "CHANGELOG.md")
        self.dir = os.path.join(self.root, "changelog.d")
        write(self.root, "changelog.d/README.md", "readme\n")

    def compile(self, version="v0.3.1", **kwargs):
        return cf.compile_fragments(version, "2026-12-01", self.changelog, self.dir, **kwargs)

    def test_order_and_cleanup(self):
        write(self.root, "changelog.d/10.fixed.md", "- fixed 10\n")
        write(self.root, "changelog.d/9.fixed.md", "- fixed 9\n")
        write(self.root, "changelog.d/zeta.fixed.md", "- fixed slug\n")
        write(self.root, "changelog.d/3.security.md", "- sec\n")
        write(self.root, "changelog.d/4.added.md", "- add a\n- add b\n")
        names = self.compile()
        self.assertEqual(names, ["3.security.md", "4.added.md", "9.fixed.md", "10.fixed.md", "zeta.fixed.md"])
        with open(self.changelog, encoding="utf-8") as handle:
            text = handle.read()
        expected = (
            "## Unreleased\n\n## v0.3.1 - 2026-12-01\n\n### Security\n\n- sec\n\n### Added\n\n- add a\n- add b\n\n"
            "### Fixed\n\n- fixed 9\n- fixed 10\n- fixed slug\n\n## v0.3.0 - 2026-11-27\n"
        )
        self.assertIn(expected, text)
        self.assertEqual(sorted(os.listdir(self.dir)), ["README.md"])

    def test_upgrade_notes_come_first_under_their_own_heading(self):
        write(self.root, "changelog.d/5.mesh.md", "- mesh\n")
        write(self.root, "changelog.d/6.upgrade.md", "- migrate\n")
        write(self.root, "changelog.d/7.security.md", "- sec\n")
        self.assertEqual(self.compile(), ["6.upgrade.md", "7.security.md", "5.mesh.md"])
        with open(self.changelog, encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn(
            "## v0.3.1 - 2026-12-01\n\n### 从上一个小版本升级\n\n- migrate\n\n### Security\n\n- sec\n\n### Mesh\n\n- mesh\n",
            text,
        )

    def test_refuses_without_fragments_or_duplicate_version_or_bad_input(self):
        with self.assertRaises(ValueError):
            self.compile()
        write(self.root, "changelog.d/1.added.md", "- a\n")
        with self.assertRaises(ValueError):
            self.compile("v0.3.0")
        with self.assertRaises(ValueError):
            self.compile("0.3.1")
        write(self.root, "changelog.d/2.nope.md", "- a\n")
        with self.assertRaises(ValueError):
            self.compile()
        self.assertTrue(os.path.exists(os.path.join(self.dir, "1.added.md")))

    def test_release_branch_version_match(self):
        write(self.root, "changelog.d/1.added.md", "- a\n")
        with self.assertRaises(ValueError):
            self.compile("v0.4.1", branch="release/0.3")
        self.assertEqual(self.compile("v0.3.1", branch="release/0.3"), ["1.added.md"])

    def test_prune(self):
        write(self.root, "changelog.d/1.added.md", "- a\n")
        write(self.root, "changelog.d/2.fixed.md", "- b\n")
        self.assertEqual(cf.prune(["1.added.md", "changelog.d/missing.fixed.md", "README.md"], self.dir), ["1.added.md"])
        self.assertEqual(sorted(os.listdir(self.dir)), ["2.fixed.md", "README.md"])


if __name__ == "__main__":
    unittest.main()
