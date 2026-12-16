"""Past runs, read from the existing run logs, plus the pentester's manual verdict beside each log."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

VERDICTS = ("pass", "fail", "needs-investigation")
VERDICT_SUFFIX = ".verdict.json"  # no "task_id"/"model" keys, so scoring/logs.py skips these files


Dirs = Path | tuple[Path, ...]  # task runs live in two folders: with and without a chosen skill


def _logs(log_dirs: Dirs) -> dict[str, Path]:
	"""Run logs by id (file stem), newest first. Lookup by this dict, never by joining user input to a path."""
	directories = log_dirs if isinstance(log_dirs, tuple) else (log_dirs,)
	paths = (path for directory in directories for path in directory.glob("*.json"))
	return {
		path.stem: path for path in sorted(paths, key=lambda path: path.stem, reverse=True)
		if not path.name.endswith(VERDICT_SUFFIX)
	}


def _skill_name(data: dict[str, Any]) -> str | None:
	skill = data.get("skill")
	return skill.get("name") if isinstance(skill, dict) else None


def _read(path: Path) -> dict[str, Any] | None:
	try:
		data = json.loads(path.read_text(encoding="utf-8"))
	except (OSError, json.JSONDecodeError):
		return None
	return data if isinstance(data, dict) and "task_id" in data and "model" in data else None


def read_verdict(path: Path) -> dict[str, Any] | None:
	try:
		data = json.loads(path.with_name(path.stem + VERDICT_SUFFIX).read_text(encoding="utf-8"))
	except (OSError, json.JSONDecodeError):
		return None
	return data if isinstance(data, dict) and data.get("verdict") in VERDICTS else None


def list_runs(log_dirs: Dirs) -> list[dict[str, Any]]:
	runs = []
	for run_id, path in _logs(log_dirs).items():
		data = _read(path)
		if data is None:
			continue
		verdict = read_verdict(path)
		runs.append({
			"id": run_id, "task_id": data["task_id"], "model": data["model"],
			"started_at": data.get("started_at"), "finished_at": data.get("finished_at"),
			"error": data.get("error"), "steps": len(data.get("steps") or []),
			"verdict": verdict["verdict"] if verdict else None, "skill": _skill_name(data),
		})
	return runs


def _timeline(data: dict[str, Any], include_user: bool = False) -> list[dict[str, Any]]:
	"""Flatten the logged steps into the order things happened (model text, calls, results).

	`include_user` (free sessions) also lists the tester's own messages, which are the
	plain-text user entries among each step's new input messages (tool results are role "tool").
	"""
	items: list[dict[str, Any]] = []
	for number, step in enumerate(data.get("steps") or [], start=1):
		if include_user:
			for message in step.get("input_messages") or []:
				if isinstance(message, dict) and message.get("role") == "user" and message.get("content"):
					items.append({"kind": "user", "step": number, "text": message["content"]})
		message = step.get("model_response") or {}
		if message.get("content"):
			items.append({"kind": "model", "step": number, "text": message["content"]})
		results = step.get("tool_results") or []
		for index, call in enumerate(step.get("tool_calls") or []):
			result = results[index] if index < len(results) else {}
			items.append({
				"kind": "tool", "step": number, "name": call.get("name"), "arguments": call.get("arguments"),
				"approval": result.get("approval"), "result": result.get("result"),
				"truncated": bool(result.get("truncated")),
			})
	return items


def get_run(log_dirs: Dirs, run_id: str, free: bool = False) -> dict[str, Any] | None:
	path = _logs(log_dirs).get(run_id)
	data = _read(path) if path else None
	if path is None or data is None:
		return None
	return {
		"id": run_id, "task_id": data["task_id"], "model": data["model"],
		"started_at": data.get("started_at"), "finished_at": data.get("finished_at"),
		"error": data.get("error"), "final_output": data.get("final_output"),
		"llm": data.get("llm"), "scope": data.get("scope"), "usage": data.get("usage"),
		"prompt": data.get("prompt"), "timeline": _timeline(data, include_user=free),
		"verdict": None if free else read_verdict(path),  # free sessions are never judged
		"skill": _skill_name(data),
	}


def set_verdict(log_dirs: Dirs, run_id: str, verdict: str | None, note: str = "") -> dict[str, Any] | None:
	"""Store (or with verdict=None, clear) the manual verdict; None if the run does not exist."""
	path = _logs(log_dirs).get(run_id)
	if path is None:
		return None
	target = path.with_name(path.stem + VERDICT_SUFFIX)
	if verdict is None:
		target.unlink(missing_ok=True)
		return {"verdict": None}
	record = {"verdict": verdict, "note": note, "updated_at": datetime.now(timezone.utc).isoformat()}
	target.write_text(json.dumps(record, indent=2, ensure_ascii=False), encoding="utf-8")
	return record
