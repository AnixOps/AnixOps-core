"""Summarize namespace results and validate the manual ten-round report."""

import argparse
import json
import math
from pathlib import Path

from scenarios import ENABLED, pending_results


ROUND_COUNT = 10
ROUNDS_PER_SHARD = 2
FIRST_ROUNDS = range(1, ROUND_COUNT + 1, ROUNDS_PER_SHARD)
REPORT_NAME = "mesh-e2e.json"


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def aggregate(shards, sha, run_id, attempt):
    """Return the old report shape only for the complete passing run."""
    expected = {f"mesh-e2e-shard-{run_id}-{attempt}-{first}" for first in FIRST_ROUNDS}
    actual = {entry.name for entry in shards.iterdir()}
    if actual != expected:
        raise ValueError(f"missing shards: {sorted(expected - actual)}; unexpected shards: {sorted(actual - expected)}")

    pending = pending_results()
    rows = {}
    for first in FIRST_ROUNDS:
        shard = shards / f"mesh-e2e-shard-{run_id}-{attempt}-{first}"
        identity = (shard / "source").read_text(encoding="ascii").splitlines()
        if identity != [sha, run_id, attempt, str(first)]:
            raise ValueError(f"{shard.name}: wrong source, workflow attempt or first round")
        report = load(shard / REPORT_NAME)
        if not isinstance(report, dict) or report.get("pending") != pending or not isinstance(report.get("results"), list):
            raise ValueError(f"{shard.name}: invalid report or pending scenarios")

        rounds = range(first, first + ROUNDS_PER_SHARD)
        for row in report["results"]:
            if not isinstance(row, dict):
                raise ValueError(f"{shard.name}: invalid result row")
            sid, number = row.get("id"), row.get("round")
            if not isinstance(sid, str) or sid not in ENABLED or type(number) is not int or number not in rounds:
                raise ValueError(f"{shard.name}: unexpected scenario or round: {sid!r}, {number!r}")
            if (sid, number) in rows:
                raise ValueError(f"{shard.name}: duplicate {sid} round {number}")
            if row.get("result") != "passed":
                raise ValueError(f"{shard.name}: {sid} round {number} did not pass")
            seconds = row.get("seconds")
            if type(seconds) not in (float, int) or not math.isfinite(seconds) or seconds < 0:
                raise ValueError(f"{shard.name}: invalid elapsed time for {sid} round {number}")
            rows[sid, number] = row

    order = [(sid, number) for number in range(1, ROUND_COUNT + 1) for sid in ENABLED]
    missing = [f"{sid} round {number}" for sid, number in order if (sid, number) not in rows]
    if missing:
        raise ValueError(f"missing results: {', '.join(missing)}")
    return {"results": [rows[key] for key in order], "pending": pending}


def summarize(path):
    if not path.exists():
        print("No results (the run stopped before the scenarios).")
        return
    data = load(path)
    print("| 场景 | 轮 | 结果 | 秒 |\n|---|---|---|---|")
    for row in data["results"]:
        print(f"| {row['id']} | {row['round']} | {row['result']} | {row['seconds']} |")
    print("\n待启用：")
    for row in data["pending"]:
        print(f"- {row['id']}：等待 {row['waits_for']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--shards", type=Path)
    parser.add_argument("--sha")
    parser.add_argument("--run-id")
    parser.add_argument("--attempt")
    args = parser.parse_args()
    if args.shards is not None:
        if not (args.sha and args.run_id and args.attempt):
            parser.error("--shards requires --sha, --run-id and --attempt")
        try:
            data = aggregate(args.shards, args.sha, args.run_id, args.attempt)
        except (OSError, ValueError) as error:
            parser.exit(1, f"Invalid Mesh RC evidence: {error}\n")
        args.report.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    summarize(args.report)


if __name__ == "__main__":
    main()
