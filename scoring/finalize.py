"""Step 2 of scoring: un-blind the filled-in review sheet, merge with the auto/incomplete
results, and write the final per-run detail table and the per-(model, task) summary.
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

import config
from scoring.io import read_csv, write_csv
from scoring.logs import load_run_logs

DETAIL_FIELDS = ["test_id", "model", "run", "verdict", "steps", "time_seconds", "completed", "notes"]
SUMMARY_FIELDS = ["test_id", "model", "pass_of_n", "avg_steps", "avg_time_seconds"]
_KNOWN_VERDICTS = {"pass", "fail", "partial"}


@dataclass(frozen=True)
class ScoredRun:
	"""One run's final verdict, merged from either the auto/incomplete path or a human review."""

	task_id: str
	model: str
	run_index: int
	verdict: str  # "pass" | "fail" | "partial" | "incomplete" | "unreviewed"
	notes: str
	steps: int
	duration_seconds: float | None
	completed: bool


def finalize(
	log_dir: str | Path = config.LOG_DIR, scoring_dir: str | Path = config.SCORING_DIR,
) -> list[ScoredRun]:
	"""Read auto_results.csv + review.csv + keymap.json, write results_detail.csv and
	results_summary.csv (and print the summary), and return the merged, scored runs."""
	scoring_dir = Path(scoring_dir)
	runs_by_file = {run.path.name: run for run in load_run_logs(log_dir)}
	keymap_path = scoring_dir / "keymap.json"
	keymap = json.loads(keymap_path.read_text(encoding="utf-8")) if keymap_path.exists() else {}

	scored: list[ScoredRun] = []
	for row in read_csv(scoring_dir / "auto_results.csv"):
		run = runs_by_file.get(row["log_file"])
		scored.append(ScoredRun(
			task_id=row["task_id"], model=row["model"], run_index=int(row["run_index"]),
			verdict=row["verdict"], notes=row["notes"],
			steps=run.step_count if run else 0,
			duration_seconds=run.duration_seconds if run else None,
			completed=run.completed if run else False,
		))

	for row in read_csv(scoring_dir / "review.csv"):
		key = keymap.get(row["review_id"])
		if key is None:
			continue  # an unrecognised review_id: never guess who it belonged to, just skip it
		raw_verdict = row["verdict"].strip().lower()
		verdict = raw_verdict if raw_verdict in _KNOWN_VERDICTS else "unreviewed"  # blank must never silently pass
		run = runs_by_file.get(key["log_file"])
		scored.append(ScoredRun(
			task_id=key["task_id"], model=key["model"], run_index=int(key.get("run_index", 0)),
			verdict=verdict, notes=row["notes"],
			steps=run.step_count if run else 0,
			duration_seconds=run.duration_seconds if run else None,
			completed=run.completed if run else True,
		))

	_write_detail(scored, scoring_dir / "results_detail.csv")
	summary_rows = summarize(scored)
	write_csv(scoring_dir / "results_summary.csv", SUMMARY_FIELDS, summary_rows)
	print_summary(summary_rows)
	return scored


def _write_detail(scored: list[ScoredRun], path: Path) -> None:
	rows = [{
		"test_id": run.task_id, "model": run.model, "run": run.run_index, "verdict": run.verdict,
		"steps": run.steps, "time_seconds": f"{run.duration_seconds:.1f}" if run.duration_seconds is not None else "",
		"completed": "yes" if run.completed else "no", "notes": run.notes,
	} for run in sorted(scored, key=lambda run: (run.task_id, run.model, run.run_index))]
	write_csv(path, DETAIL_FIELDS, rows)


def summarize(scored: list[ScoredRun]) -> list[dict[str, object]]:
	"""Per (task_id, model): pass count of N, average steps, average wall-clock time."""
	groups: dict[tuple[str, str], list[ScoredRun]] = defaultdict(list)
	for run in scored:
		groups[(run.task_id, run.model)].append(run)
	rows = []
	for (task_id, model), group in sorted(groups.items()):
		times = [run.duration_seconds for run in group if run.duration_seconds is not None]
		rows.append({
			"test_id": task_id, "model": model,
			"pass_of_n": f"{sum(1 for run in group if run.verdict == 'pass')}/{len(group)}",
			"avg_steps": f"{sum(run.steps for run in group) / len(group):.1f}",
			"avg_time_seconds": f"{sum(times) / len(times):.1f}" if times else "",
		})
	return rows


def print_summary(rows: list[dict[str, object]]) -> None:
	if not rows:
		print("No scored runs to summarise.")
		return
	widths = {field: max(len(field), *(len(str(row[field])) for row in rows)) for field in SUMMARY_FIELDS}
	def line(values: dict[str, object]) -> str:
		return "  ".join(str(values[field]).ljust(widths[field]) for field in SUMMARY_FIELDS)
	print(line({field: field for field in SUMMARY_FIELDS}))
	print("  ".join("-" * widths[field] for field in SUMMARY_FIELDS))
	for row in rows:
		print(line(row))
