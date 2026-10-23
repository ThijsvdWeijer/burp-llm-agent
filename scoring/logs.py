"""Reads run logs into a structured, scoring-friendly shape.

Deliberately reads only a run's own execution record (model, steps, timing, final answer,
error) - never ground_truth, and never a log's own embedded "task" field. Ground truth is looked
up separately, by task_id, from the current tasks/tasks.yaml (scoring/auto.py), which keeps
scoring correct even if a task's ground_truth changes after a run was logged.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

# This literal text is appended by src/agent.py's _loop() only on its step-limit wrap-up call.
# Finding it is how an "incomplete" run (ran out of steps without truly concluding) is detected
# without a dedicated log field - the agent loop is out of scope for this feature.
STEP_LIMIT_MARKER = "Step limit reached. Without calling any tools, summarise what you found and what is still open."
# Same idea, for src/agent.py's other forced wrap-up: too many consecutive failed requests.
FAILURE_LIMIT_MARKER = "Too many consecutive failed requests without progress. Without calling any tools, " \
	"summarise what you found and what is still open."


@dataclass(frozen=True)
class RunRecord:
	"""One run log's execution record: what happened, not whether it was any good."""

	path: Path
	task_id: str
	model: str
	run_index: int
	final_output: str | None
	error: str | None
	started_at: datetime | None
	finished_at: datetime | None
	steps: tuple[dict[str, Any], ...]

	@property
	def hit_step_limit(self) -> bool:
		"""True if this run's wrap-up wording shows it ran out of steps rather than concluding."""
		return self._hit_marker(STEP_LIMIT_MARKER)

	@property
	def hit_failure_limit(self) -> bool:
		"""True if this run's wrap-up wording shows it was stopped on consecutive failed requests."""
		return self._hit_marker(FAILURE_LIMIT_MARKER)

	def _hit_marker(self, marker: str) -> bool:
		return any(
			marker in str(message.get("content", ""))
			for step in self.steps
			for message in step.get("input_messages", []) or []
			if isinstance(message, dict)
		)

	@property
	def completed(self) -> bool:
		"""False ("incomplete") if the run errored, was force-stopped, or never answered at all."""
		return not (
			self.error or self.hit_step_limit or self.hit_failure_limit or not (self.final_output or "").strip()
		)

	@property
	def step_count(self) -> int:
		return len(self.steps)

	@property
	def duration_seconds(self) -> float | None:
		"""Wall-clock time for the whole run (finished_at - started_at), not step timings summed."""
		if self.started_at is None or self.finished_at is None:
			return None
		return (self.finished_at - self.started_at).total_seconds()

	@property
	def full_text(self) -> str:
		"""Every full, non-truncated tool result plus the final answer (what must_contain searches)."""
		parts = [str(result.get("result", "")) for step in self.steps for result in step.get("tool_results", []) or []]
		parts.append(str(self.final_output or ""))
		return "\n".join(parts)


def _parse_time(value: Any) -> datetime | None:
	if not isinstance(value, str):
		return None
	try:
		return datetime.fromisoformat(value)
	except ValueError:
		return None


def load_run_logs(log_dir: str | Path) -> list[RunRecord]:
	"""Load every *.json run log in log_dir; a file that is not a run log is silently skipped."""
	records = []
	for path in sorted(Path(log_dir).glob("*.json")):
		try:
			data = json.loads(path.read_text(encoding="utf-8"))
		except (OSError, json.JSONDecodeError):
			continue
		if not isinstance(data, dict) or "task_id" not in data or "model" not in data:
			continue
		records.append(RunRecord(
			path=path,
			task_id=str(data["task_id"]),
			model=str(data["model"]),
			run_index=int(data.get("run_index") or 0),
			final_output=data.get("final_output"),
			error=data.get("error"),
			started_at=_parse_time(data.get("started_at")),
			finished_at=_parse_time(data.get("finished_at")),
			steps=tuple(data.get("steps") or []),
		))
	return records
