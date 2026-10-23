"""Scoring CLI. `python score.py prepare`, fill in scoring/review.csv by hand, then
`python score.py finalize`. See README.md's Scoring section for the full workflow.
"""

from __future__ import annotations

import argparse

from scoring.finalize import finalize
from scoring.prepare import prepare


def main(argv: list[str] | None = None) -> int:
	parser = argparse.ArgumentParser(description=__doc__)
	subparsers = parser.add_subparsers(dest="command", required=True)
	subparsers.add_parser("prepare", help="score every run log automatically where possible; write a blind review sheet for the rest")
	subparsers.add_parser("finalize", help="merge the filled-in review sheet with the auto/incomplete results into the final tables")
	args = parser.parse_args(argv)

	if args.command == "prepare":
		summary = prepare()
		print(f"Loaded {summary['total']} runs ({summary['skipped']} skipped: no matching task in tasks.yaml).")
		print(f"{summary['auto_or_incomplete']} scored automatically (auto-scorable or incomplete) -> scoring/auto_results.csv")
		print(f"{summary['to_review']} need manual review -> scoring/review.csv (fill in 'verdict': pass/fail/partial)")
		print("review.csv shows no model identity; scoring/keymap.json holds that mapping - don't open it before reviewing.")
	else:
		scored = finalize()
		print(f"\nScored {len(scored)} runs total -> scoring/results_detail.csv, scoring/results_summary.csv")
	return 0


if __name__ == "__main__":
	raise SystemExit(main())
