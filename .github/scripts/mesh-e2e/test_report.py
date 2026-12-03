"""Exercise the release report gate with synthetic shard artifacts."""

import json
from pathlib import Path
import shutil
import tempfile
import unittest

from report import aggregate
from scenarios import ENABLED, pending_results


SHA = "abcde" * 8
RUN_ID = "123456"
ATTEMPT = "2"


class AggregateTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.pending = pending_results()
        self.expected = [
            {"id": sid, "round": number, "result": "passed", "seconds": number * 0.5}
            for number in range(1, 11)
            for sid in ENABLED
        ]

        for first in (7, 1, 9, 3, 5):
            shard = self.shard(first)
            shard.mkdir()
            self.write_source(first, SHA, RUN_ID, ATTEMPT, str(first))
            rows = [row for row in reversed(self.expected) if first <= row["round"] < first + 2]
            self.write_report(first, rows)

    def shard(self, first):
        return self.root / f"mesh-e2e-shard-{RUN_ID}-{ATTEMPT}-{first}"

    def write_source(self, first, *identity):
        (self.shard(first) / "source").write_text("\n".join(identity) + "\n", encoding="ascii")

    def write_report(self, first, rows):
        report = {"results": rows, "pending": self.pending}
        (self.shard(first) / "mesh-e2e.json").write_text(json.dumps(report), encoding="utf-8")

    def aggregate(self):
        return aggregate(self.root, SHA, RUN_ID, ATTEMPT)

    def test_complete_report_restores_original_order(self):
        self.assertEqual(self.aggregate(), {"results": self.expected, "pending": self.pending})

    def test_missing_shard_is_rejected(self):
        shutil.rmtree(self.shard(5))
        with self.assertRaisesRegex(ValueError, "missing shards"):
            self.aggregate()

    def test_extra_shard_from_prior_attempt_is_rejected(self):
        shutil.copytree(self.shard(5), self.root / f"mesh-e2e-shard-{RUN_ID}-1-5")
        with self.assertRaisesRegex(ValueError, "unexpected shards: .+mesh-e2e-shard"):
            self.aggregate()

    def test_missing_result_is_rejected(self):
        rows = [row for row in self.expected[1:] if row["round"] in (1, 2)]
        self.write_report(1, rows)
        with self.assertRaisesRegex(ValueError, "missing results"):
            self.aggregate()

    def test_duplicate_result_is_rejected(self):
        rows = [row for row in self.expected if row["round"] in (1, 2)]
        self.write_report(1, rows + [rows[0]])
        with self.assertRaisesRegex(ValueError, "duplicate .* round 1"):
            self.aggregate()

    def test_failed_result_is_rejected(self):
        rows = [dict(row) for row in self.expected if row["round"] in (1, 2)]
        rows[0]["result"] = "failed"
        self.write_report(1, rows)
        with self.assertRaisesRegex(ValueError, "did not pass"):
            self.aggregate()

    def test_wrong_receipt_is_rejected(self):
        receipts = (
            ("f" * 40, RUN_ID, ATTEMPT, "1"),
            (SHA, "123457", ATTEMPT, "1"),
            (SHA, RUN_ID, "1", "1"),
            (SHA, RUN_ID, ATTEMPT, "3"),
        )
        for identity in receipts:
            with self.subTest(identity=identity):
                self.write_source(1, *identity)
                with self.assertRaisesRegex(ValueError, "wrong source, workflow attempt or first round"):
                    self.aggregate()

    def test_out_of_shard_round_is_rejected(self):
        rows = [dict(row) for row in self.expected if row["round"] in (1, 2)]
        rows[0]["round"] = 3
        self.write_report(1, rows)
        with self.assertRaisesRegex(ValueError, "unexpected scenario or round"):
            self.aggregate()


if __name__ == "__main__":
    unittest.main()
