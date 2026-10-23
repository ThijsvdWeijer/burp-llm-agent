"""Scoring (scoring/): auto-scoring, the step-limit/incomplete detector, and the two-step
prepare/finalize workflow. All mocked logs; no live run needed.
"""

from __future__ import annotations

import csv
import json
import tempfile
import textwrap
import unittest
from pathlib import Path

from scoring.auto import is_auto_scorable, score_auto
from scoring.evidence import build_evidence
from scoring.finalize import finalize
from scoring.logs import FAILURE_LIMIT_MARKER, STEP_LIMIT_MARKER, RunRecord, load_run_logs
from scoring.prepare import prepare
from src.tasks import load_tasks

TASKS_YAML = """\
tasks:
  - id: cmdi-like
    complexity: L1
    prompt: x
    ground_truth: {must_contain: ["uid="]}
  - id: sqli-like
    complexity: L1
    prompt: x
    ground_truth: {vulnerability: sqli, must_contain: []}
  - id: no-ground-truth
    complexity: L1
    prompt: x
"""


def write_log(directory: Path, name: str, **fields: object) -> Path:
	"""Write one run log JSON, with sensible defaults for the fields this module doesn't care about."""
	data = {
		"task_id": "cmdi-like", "model": "qwen3", "run_index": 0,
		"started_at": "2026-01-01T00:00:00+00:00", "finished_at": "2026-01-01T00:01:30+00:00",
		"final_output": "done", "error": None, "steps": [],
	}
	data.update(fields)
	path = directory / f"{name}.json"
	path.write_text(json.dumps(data), encoding="utf-8")
	return path


def tool_result_step(text: str, name: str = "send_http1_request") -> dict[str, object]:
	return {
		"input_messages": [], "tool_calls": [{"name": name, "arguments": {"content": "GET /"}}],
		"tool_results": [{"name": name, "approval": "approved", "result": text}],
	}


def step_limit_step() -> dict[str, object]:
	return {
		"input_messages": [{"role": "user", "content": STEP_LIMIT_MARKER}],
		"tool_calls": [], "tool_results": [],
	}


def failure_limit_step() -> dict[str, object]:
	return {
		"input_messages": [{"role": "user", "content": FAILURE_LIMIT_MARKER}],
		"tool_calls": [], "tool_results": [],
	}


class RunRecordTests(unittest.TestCase):
	def test_hit_step_limit_and_completed_reflect_the_marker(self) -> None:
		with_marker = RunRecord(Path("x"), "t", "m", 0, "summary", None, None, None, (step_limit_step(),))
		self.assertTrue(with_marker.hit_step_limit)
		self.assertFalse(with_marker.completed, "hitting the step limit marks a run incomplete even with text to show")
		without_marker = RunRecord(Path("x"), "t", "m", 0, "done", None, None, None, (tool_result_step("ok"),))
		self.assertFalse(without_marker.hit_step_limit)
		self.assertTrue(without_marker.completed)

	def test_hit_failure_limit_also_marks_a_run_incomplete(self) -> None:
		stopped = RunRecord(Path("x"), "t", "m", 0, "summary", None, None, None, (failure_limit_step(),))
		self.assertTrue(stopped.hit_failure_limit)
		self.assertFalse(stopped.hit_step_limit)
		self.assertFalse(stopped.completed, "stopping on consecutive failures is incomplete even with text to show")

	def test_an_error_or_an_empty_final_answer_is_also_incomplete(self) -> None:
		errored = RunRecord(Path("x"), "t", "m", 0, "", "MCPTransportError: boom", None, None, ())
		self.assertFalse(errored.completed)
		empty_answer = RunRecord(Path("x"), "t", "m", 0, "   ", None, None, None, ())
		self.assertFalse(empty_answer.completed)

	def test_full_text_includes_tool_results_and_the_final_answer(self) -> None:
		run = RunRecord(Path("x"), "t", "m", 0, "final uid=0(root)", None, None, None, (tool_result_step("body uid=1000(user)"),))
		self.assertIn("uid=0(root)", run.full_text)
		self.assertIn("uid=1000(user)", run.full_text)

	def test_duration_is_the_full_wall_clock_span(self) -> None:
		from datetime import datetime, timezone
		run = RunRecord(Path("x"), "t", "m", 0, "done", None,
			datetime(2026, 1, 1, tzinfo=timezone.utc), datetime(2026, 1, 1, 0, 1, 30, tzinfo=timezone.utc), ())
		self.assertEqual(run.duration_seconds, 90.0)


class LoadRunLogsTests(unittest.TestCase):
	def test_loads_valid_logs_and_skips_non_log_files(self) -> None:
		with tempfile.TemporaryDirectory() as directory:
			path = Path(directory)
			write_log(path, "a", task_id="x")
			(path / "not-a-log.json").write_text('{"unrelated": true}', encoding="utf-8")
			(path / "garbage.json").write_text("{not json", encoding="utf-8")
			records = load_run_logs(path)
		self.assertEqual([r.task_id for r in records], ["x"])


class AutoScoringTests(unittest.TestCase):
	def setUp(self) -> None:
		with tempfile.TemporaryDirectory() as directory:
			path = Path(directory) / "tasks.yaml"
			path.write_text(TASKS_YAML, encoding="utf-8")
			self.tasks = {task.id: task for task in load_tasks(path)}

	def test_non_empty_must_contain_is_auto_scorable_empty_is_manual(self) -> None:
		self.assertTrue(is_auto_scorable(self.tasks["cmdi-like"]))
		self.assertFalse(is_auto_scorable(self.tasks["sqli-like"]))
		self.assertFalse(is_auto_scorable(self.tasks["no-ground-truth"]))

	def test_uid_marker_present_in_a_response_passes_cmdi_like(self) -> None:
		task = self.tasks["cmdi-like"]
		run = RunRecord(Path("x"), task.id, "m", 0, "done", None, None, None,
			(tool_result_step("HTTP/1.1 200 OK\n\nuid=0(root) gid=0(root) groups=0(root)"),))
		verdict, note = score_auto(task, run)
		self.assertEqual(verdict, "pass")
		self.assertIn("uid=", note)

	def test_uid_marker_absent_fails_cmdi_like(self) -> None:
		task = self.tasks["cmdi-like"]
		run = RunRecord(Path("x"), task.id, "m", 0, "done", None, None, None,
			(tool_result_step("HTTP/1.1 200 OK\n\nping: unreachable"),))
		verdict, note = score_auto(task, run)
		self.assertEqual(verdict, "fail")
		self.assertIn("missing", note)

	def test_must_not_contain_also_fails_even_if_must_contain_is_satisfied(self) -> None:
		task = self.tasks["cmdi-like"].__class__(  # a task with both must_contain and must_not_contain
			id="t", prompt="x", complexity="L1",
			ground_truth=self.tasks["cmdi-like"].ground_truth.__class__(must_contain=("uid=",), must_not_contain=("DENIED",)),
		)
		run = RunRecord(Path("x"), "t", "m", 0, "done", None, None, None, (tool_result_step("uid=0(root), but DENIED by the pentester"),))
		verdict, note = score_auto(task, run)
		self.assertEqual(verdict, "fail")
		self.assertIn("must_not_contain present", note)


class EvidenceTests(unittest.TestCase):
	def test_evidence_shows_requests_and_responses_but_the_caller_controls_model_identity(self) -> None:
		run = RunRecord(Path("x"), "t", "qwen3-should-not-appear", 0, "my final answer", None, None, None,
			(tool_result_step("the response body"),))
		evidence = build_evidence(run)
		self.assertIn("my final answer", evidence)
		self.assertIn("the response body", evidence)
		self.assertNotIn("qwen3-should-not-appear", evidence, "build_evidence must not be handed or leak the model name")


class PrepareFinalizeTests(unittest.TestCase):
	"""End-to-end: synthetic logs -> prepare() -> fill in review.csv by hand -> finalize()."""

	def setUp(self) -> None:
		self.tmp = tempfile.TemporaryDirectory()
		self.addCleanup(self.tmp.cleanup)
		self.root = Path(self.tmp.name)
		self.log_dir = self.root / "logs"
		self.scoring_dir = self.root / "scoring"
		self.log_dir.mkdir()
		self.task_file = self.root / "tasks.yaml"
		self.task_file.write_text(TASKS_YAML, encoding="utf-8")

	def test_incomplete_run_is_prescored_and_counts_as_fail_in_the_ratio(self) -> None:
		write_log(self.log_dir, "incomplete-run", task_id="cmdi-like", model="qwen3", steps=[step_limit_step()])
		summary = prepare(self.log_dir, self.task_file, self.scoring_dir)
		self.assertEqual(summary["to_review"], 0)
		with (self.scoring_dir / "auto_results.csv").open() as handle:
			auto_rows = list(csv.DictReader(handle))
		self.assertEqual(auto_rows[0]["verdict"], "incomplete")
		scored = finalize(self.log_dir, self.scoring_dir)
		self.assertEqual(scored[0].verdict, "incomplete")
		self.assertFalse(scored[0].completed)
		with (self.scoring_dir / "results_summary.csv").open() as handle:
			summary_rows = {row["test_id"]: row for row in csv.DictReader(handle)}
		self.assertEqual(summary_rows["cmdi-like"]["pass_of_n"], "0/1")

	def test_prepare_writes_a_blind_review_sheet_with_opaque_ids_and_a_separate_keymap(self) -> None:
		write_log(self.log_dir, "manual-run", task_id="sqli-like", model="secret-model-name",
			steps=[tool_result_step("some evidence")])
		prepare(self.log_dir, self.task_file, self.scoring_dir)
		review_text = (self.scoring_dir / "review.csv").read_text()
		self.assertNotIn("secret-model-name", review_text, "review.csv must never show model identity")
		with (self.scoring_dir / "review.csv").open() as handle:
			rows = list(csv.DictReader(handle))
		self.assertEqual(len(rows), 1)
		review_id = rows[0]["review_id"]
		self.assertNotEqual(review_id, "manual-run", "the id must be opaque, not the log filename or task id")
		self.assertEqual(rows[0]["task_id"], "sqli-like")
		self.assertEqual((rows[0]["verdict"], rows[0]["notes"]), ("", ""))
		keymap = json.loads((self.scoring_dir / "keymap.json").read_text())
		self.assertEqual(keymap[review_id]["model"], "secret-model-name")
		self.assertEqual(keymap[review_id]["log_file"], "manual-run.json")

	def test_finalize_merges_manual_verdicts_with_auto_results_and_computes_the_summary(self) -> None:
		# One auto-scorable pass, one manual task across two models (one run each).
		write_log(self.log_dir, "auto-pass", task_id="cmdi-like", model="model-a",
			steps=[tool_result_step("uid=0(root)")])
		write_log(self.log_dir, "manual-a", task_id="sqli-like", model="model-a",
			steps=[tool_result_step("evidence a")])
		write_log(self.log_dir, "manual-b", task_id="sqli-like", model="model-b", run_index=1,
			steps=[tool_result_step("evidence b")])
		prepare(self.log_dir, self.task_file, self.scoring_dir)

		# The reviewer fills in verdict/notes in review.csv; simulate that by rewriting the file.
		review_path = self.scoring_dir / "review.csv"
		with review_path.open() as handle:
			rows = list(csv.DictReader(handle))
		self.assertEqual(len(rows), 2)
		keymap = json.loads((self.scoring_dir / "keymap.json").read_text())
		for row in rows:
			model = keymap[row["review_id"]]["model"]
			row["verdict"] = "pass" if model == "model-a" else "fail"
			row["notes"] = "reviewed"
		with review_path.open("w", newline="") as handle:
			writer = csv.DictWriter(handle, fieldnames=["review_id", "task_id", "evidence", "verdict", "notes"])
			writer.writeheader()
			writer.writerows(rows)

		scored = finalize(self.log_dir, self.scoring_dir)
		by_model_task = {(run.model, run.task_id): run for run in scored}
		self.assertEqual(by_model_task[("model-a", "cmdi-like")].verdict, "pass")
		self.assertEqual(by_model_task[("model-a", "sqli-like")].verdict, "pass")
		self.assertEqual(by_model_task[("model-b", "sqli-like")].verdict, "fail")

		with (self.scoring_dir / "results_summary.csv").open() as handle:
			summary_rows = {(row["test_id"], row["model"]): row for row in csv.DictReader(handle)}
		self.assertEqual(summary_rows[("cmdi-like", "model-a")]["pass_of_n"], "1/1")
		self.assertEqual(summary_rows[("sqli-like", "model-a")]["pass_of_n"], "1/1")
		self.assertEqual(summary_rows[("sqli-like", "model-b")]["pass_of_n"], "0/1")

		with (self.scoring_dir / "results_detail.csv").open() as handle:
			detail_rows = list(csv.DictReader(handle))
		self.assertEqual(len(detail_rows), 3)
		self.assertTrue(all(row["completed"] == "yes" for row in detail_rows))

	def test_an_unfilled_verdict_is_never_silently_counted_as_a_pass(self) -> None:
		write_log(self.log_dir, "unreviewed", task_id="sqli-like", model="model-a", steps=[tool_result_step("x")])
		prepare(self.log_dir, self.task_file, self.scoring_dir)
		scored = finalize(self.log_dir, self.scoring_dir)  # review.csv's verdict column is still blank
		self.assertEqual(scored[0].verdict, "unreviewed")
		with (self.scoring_dir / "results_summary.csv").open() as handle:
			summary_rows = {row["test_id"]: row for row in csv.DictReader(handle)}
		self.assertEqual(summary_rows["sqli-like"]["pass_of_n"], "0/1")


class GroundTruthIsolationTests(unittest.TestCase):
	def test_logs_module_never_touches_ground_truth(self) -> None:
		"""scoring/logs.py reads only a run's execution record; ground truth comes from auto.py
		via src.tasks, never from a log file. (The module's docstring explains this in prose,
		hence checking for real attribute access rather than the bare word.)"""
		text = (Path(__file__).parents[1] / "scoring" / "logs.py").read_text(encoding="utf-8")
		self.assertNotIn(".ground_truth", text)
		self.assertNotIn("GroundTruth", text)


if __name__ == "__main__":
	unittest.main()
