"""Typed task records loaded from a separate YAML data file."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class Task:
	"""One instruction, its target name, and optional expected result."""

	id: str
	prompt: str
	target: str
	ground_truth: dict[str, Any] | None = None


def load_task(path: str | Path, task_id: str) -> Task:
	"""Load and validate the task with the given id."""
	raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
	if not isinstance(raw, dict) or not isinstance(raw.get("tasks"), list):
		raise ValueError("Task file must contain a 'tasks' list")
	for item in raw["tasks"]:
		if isinstance(item, dict) and item.get("id") == task_id:
			for field in ("prompt", "target"):
				if not isinstance(item.get(field), str) or not item[field]:
					raise ValueError(f"Task {task_id!r} must specify a non-empty {field}")
			ground_truth = item.get("ground_truth")
			if ground_truth is not None and not isinstance(ground_truth, dict):
				raise ValueError(f"Task {task_id!r} ground_truth must be a mapping")
			return Task(task_id, item["prompt"], item["target"], ground_truth)
	raise KeyError(f"Task {task_id!r} not found in {path}")
