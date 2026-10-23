"""Step 1 of scoring: classify every run log, score what can be scored automatically, and write
a blind review sheet for the rest.

- A run that errored, hit the step limit, or never produced a final answer is marked "incomplete"
  immediately (nothing to usefully auto-check or hand to a reviewer) and written to
  auto_results.csv alongside the true auto-scored rows.
- A completed run for an auto-scorable task (scoring/auto.py) is scored immediately and also
  written to auto_results.csv.
- A completed run for a manual task is written, blind, to review.csv: an opaque review_id, the
  task_id, and condensed evidence - no model name. review.csv's row order is shuffled so it
  cannot leak grouping by model either. The review_id -> model/log mapping goes only to
  keymap.json, which the reviewer does not see.
"""

from __future__ import annotations

import json
import random
import secrets
from pathlib import Path

import config
from scoring.auto import is_auto_scorable, score_auto
from scoring.evidence import build_evidence
from scoring.io import write_csv
from scoring.logs import RunRecord, load_run_logs
from src.tasks import load_tasks

AUTO_FIELDS = ["task_id", "model", "run_index", "log_file", "verdict", "notes"]
REVIEW_FIELDS = ["review_id", "task_id", "evidence", "verdict", "notes"]


def _incomplete_reason(run: RunRecord) -> str:
	if run.error:
		return f"error: {run.error}"
	if run.hit_step_limit:
		return "hit the step limit without concluding"
	return "no final answer"


def prepare(
	log_dir: str | Path = config.LOG_DIR, task_file: str | Path = config.TASK_FILE,
	scoring_dir: str | Path = config.SCORING_DIR,
) -> dict[str, int]:
	"""Write auto_results.csv, review.csv and keymap.json under scoring_dir; return run counts."""
	scoring_dir = Path(scoring_dir)
	tasks_by_id = {task.id: task for task in load_tasks(task_file)}
	all_runs = load_run_logs(log_dir)
	runs = [run for run in all_runs if run.task_id in tasks_by_id]
	skipped = len(all_runs) - len(runs)  # e.g. chat-mode logs, or logs for a task no longer defined

	auto_rows: list[dict[str, object]] = []
	review_rows: list[dict[str, object]] = []
	keymap: dict[str, dict[str, object]] = {}

	for run in runs:
		task = tasks_by_id[run.task_id]
		if not run.completed:
			auto_rows.append({
				"task_id": run.task_id, "model": run.model, "run_index": run.run_index,
				"log_file": run.path.name, "verdict": "incomplete", "notes": _incomplete_reason(run),
			})
		elif is_auto_scorable(task):
			verdict, note = score_auto(task, run)
			auto_rows.append({
				"task_id": run.task_id, "model": run.model, "run_index": run.run_index,
				"log_file": run.path.name, "verdict": verdict, "notes": note,
			})
		else:
			review_id = secrets.token_hex(4)
			keymap[review_id] = {
				"model": run.model, "log_file": run.path.name, "task_id": run.task_id, "run_index": run.run_index,
			}
			review_rows.append({
				"review_id": review_id, "task_id": run.task_id, "evidence": build_evidence(run),
				"verdict": "", "notes": "",
			})

	random.shuffle(review_rows)  # order must not leak model identity or grouping

	write_csv(scoring_dir / "auto_results.csv", AUTO_FIELDS, auto_rows)
	write_csv(scoring_dir / "review.csv", REVIEW_FIELDS, review_rows)
	scoring_dir.mkdir(parents=True, exist_ok=True)
	(scoring_dir / "keymap.json").write_text(json.dumps(keymap, indent=2), encoding="utf-8")

	return {"total": len(runs), "skipped": skipped, "auto_or_incomplete": len(auto_rows), "to_review": len(review_rows)}
