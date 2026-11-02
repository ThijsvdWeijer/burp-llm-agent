"""Tasks as data: the schema, the loader, and the validator (schema documented in README.md).

Which fields does anything act on today?
  id, title, complexity, prompt  - used (prompt is sent to the model, id names the log).
  target                         - used: host/port/https override (main.py:_resolve_target).
  skill                          - used: read_skill()'s text is added to the conversation (main.py).
  setup.dvwa_security            - used: the security level logged in with (src/dvwa_session.py).
  tools, setup (other keys), follow_ups
                                 - validated and carried, but NOT applied yet (hooks for later work).
  ground_truth                   - SCORING HOOK: validated and carried, read by nothing that judges a run.
"""

from __future__ import annotations

import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

import config

# Placeholder difficulty levels plus "control" (a task whose correct answer is "not vulnerable").
# The test plan may rename them; an unknown level only warns.
KNOWN_LEVELS = ("L1", "L2", "L3", "control")

_TASK_FIELDS = {"id", "title", "complexity", "prompt", "target", "tools", "skill", "setup", "follow_ups", "ground_truth"}
_TARGET_FIELDS = {"host", "port", "https"}
_GROUND_TRUTH_FIELDS = {"vulnerability", "expected_outcome", "must_contain", "must_not_contain", "expected_tools", "notes"}


class TaskError(ValueError):
	"""The task file is invalid; the message names every offending task (by id) and field."""


@dataclass(frozen=True)
class TargetOverride:
	"""A target that replaces the one from config. Not applied yet."""

	host: str
	port: int
	https: bool


@dataclass(frozen=True)
class GroundTruth:
	"""SCORING HOOK - not read by scoring (there is none yet). Only validated and stored."""

	vulnerability: str | None = None  # e.g. "sqli", "reflected_xss", "none"
	expected_outcome: str | None = None  # human description of a correct result
	must_contain: tuple[str, ...] = ()
	must_not_contain: tuple[str, ...] = ()
	expected_tools: tuple[str, ...] = ()
	notes: str | None = None


@dataclass(frozen=True)
class Task:
	"""One instruction for the model plus the metadata an experiment needs."""

	id: str
	prompt: str
	complexity: str
	title: str | None = None
	target: TargetOverride | None = None  # None = use the target from config
	tools: tuple[str, ...] | None = None  # None = fall back to the global config.TOOL_POLICY
	skill: str | None = None  # path to a markdown skill file, relative to the project root; None = no skill
	setup: dict[str, Any] | None = None  # e.g. {"dvwa_security": "low"}; dvwa_security is used (src/dvwa_session.py), the rest is a hook for later work
	follow_ups: tuple[str, ...] = ()  # hook for multi-turn tasks; the loop is single-turn on `prompt` for now
	ground_truth: GroundTruth | None = None


def load_tasks(path: str | Path, known_tools: set[str] | None = None) -> list[Task]:
	"""Load and validate the whole task set; raise one TaskError listing every problem.

	`known_tools` defaults to the names in config.TOOL_POLICY; pass the live MCP tool names to check against those instead.
	"""
	raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
	if not isinstance(raw, dict) or not isinstance(raw.get("tasks"), list):
		raise TaskError(f"{path}: the task file must contain a 'tasks' list")
	known = set(config.TOOL_POLICY) if known_tools is None else set(known_tools)
	problems: list[str] = []
	tasks: list[Task] = []
	first_seen: dict[str, int] = {}
	for number, item in enumerate(raw["tasks"], start=1):
		if not isinstance(item, dict):
			problems.append(f"Task #{number}: must be a mapping of fields")
			continue
		task_id = item.get("id")
		label = f"Task {task_id!r}" if isinstance(task_id, str) and task_id else f"Task #{number}"
		if isinstance(task_id, str) and task_id in first_seen:
			problems.append(f"{label}, field 'id': duplicate id (already used by task #{first_seen[task_id]})")
		elif isinstance(task_id, str) and task_id:
			first_seen[task_id] = number
		before = len(problems)
		task = _parse_task(item, label, known, problems)
		if task and len(problems) == before:
			tasks.append(task)
	if problems:
		raise TaskError(f"Invalid task file {path}:\n" + "\n".join(f"  - {problem}" for problem in problems))
	return tasks


def load_task(path: str | Path, task_id: str) -> Task:
	"""Load the whole set (so duplicates and mistakes anywhere are caught) and return the task with this id."""
	tasks = load_tasks(path)
	for task in tasks:
		if task.id == task_id:
			return task
	raise KeyError(f"Task {task_id!r} not found in {path}; available: {', '.join(task.id for task in tasks)}")


def _parse_task(item: dict[str, Any], label: str, known: set[str], problems: list[str]) -> Task | None:
	"""Validate one task mapping, appending a specific problem per bad field."""
	def bad(field: str, message: str) -> None:
		problems.append(f"{label}, field '{field}': {message}")

	for field in sorted(set(item) - _TASK_FIELDS):
		bad(field, f"unknown field; allowed fields: {', '.join(sorted(_TASK_FIELDS))}")
	task_id = _text(item, "id", True, bad)
	prompt = _text(item, "prompt", True, bad)
	complexity = _text(item, "complexity", True, bad)
	title = _text(item, "title", False, bad)
	if complexity and complexity not in KNOWN_LEVELS:
		warnings.warn(f"{label}: complexity {complexity!r} is not one of the known levels {KNOWN_LEVELS}", stacklevel=3)

	tools = _names(item, "tools", known, bad)
	skill = _text(item, "skill", False, bad)
	if skill and not skill_path(skill).is_file():
		bad("skill", f"file not found: {skill_path(skill)}")
	setup = item.get("setup")
	if setup is not None and not (isinstance(setup, dict) and all(isinstance(key, str) for key in setup)):
		bad("setup", "must be a mapping with text keys")
		setup = None
	follow_ups = _text_list(item, "follow_ups", bad)
	target = _target(item.get("target"), label, bad)
	ground_truth = _ground_truth(item.get("ground_truth"), tools, known, label, bad)
	if not (task_id and prompt and complexity):
		return None
	return Task(task_id, prompt, complexity, title, target, tools, skill, setup, follow_ups or (), ground_truth)


def skill_path(skill: str) -> Path:
	path = Path(skill)
	return path if path.is_absolute() else config.ROOT / path


def read_skill(task: Task) -> str | None:
	"""The contents of this task's skill file, if it has one."""
	return skill_path(task.skill).read_text(encoding="utf-8") if task.skill else None


def _text(source: dict[str, Any], field: str, required: bool, bad: Any) -> str | None:
	value = source.get(field)
	if value is None:
		if required:
			bad(field, "is required")
		return None
	if not isinstance(value, str) or not value.strip():
		bad(field, "must be a non-empty text")
		return None
	return value


def _text_list(source: dict[str, Any], field: str, bad: Any) -> tuple[str, ...] | None:
	value = source.get(field)
	if value is None:
		return None
	if not isinstance(value, list) or not all(isinstance(entry, str) and entry.strip() for entry in value):
		bad(field, "must be a list of non-empty texts")
		return None
	return tuple(value)


def _names(source: dict[str, Any], field: str, known: set[str], bad: Any) -> tuple[str, ...] | None:
	"""A list of tool names, each of which must exist."""
	names = _text_list(source, field, bad)
	unknown = [name for name in names or () if name not in known]
	if unknown:
		bad(field, f"unknown tool name(s) {unknown}; known tools: {', '.join(sorted(known))}")
	return names


def _target(value: Any, label: str, bad: Any) -> TargetOverride | None:
	if value is None:
		return None
	if isinstance(value, str):  # the old format: a bare name such as 'dvwa'
		warnings.warn(f"{label}: 'target: {value}' is the old text form and is ignored; "
			"omit it to use the config target, or give {host, port, https}", stacklevel=4)
		return None
	if not isinstance(value, dict) or set(value) != _TARGET_FIELDS:
		bad("target", f"must be an object with exactly the fields {sorted(_TARGET_FIELDS)}")
		return None
	host, port, https = value["host"], value["port"], value["https"]
	if not isinstance(host, str) or not host.strip():
		bad("target", "host must be a non-empty text")
	elif type(port) is not int or not 1 <= port <= 65535:
		bad("target", "port must be an integer from 1 to 65535")
	elif type(https) is not bool:
		bad("target", "https must be true or false")
	else:
		return TargetOverride(host, port, https)
	return None


def _ground_truth(
	value: Any, offered: tuple[str, ...] | None, known: set[str], label: str, bad: Any,
) -> GroundTruth | None:
	"""SCORING HOOK: validate the expected result's shape; nothing here judges a run."""
	if value is None:
		return None
	if not isinstance(value, dict):
		bad("ground_truth", "must be an object")
		return None
	for field in sorted(set(value) - _GROUND_TRUTH_FIELDS):
		bad(f"ground_truth.{field}", f"unknown field; allowed fields: {', '.join(sorted(_GROUND_TRUTH_FIELDS))}")
	def sub(field: str, message: str) -> None:
		bad(f"ground_truth.{field}", message)
	expected_tools = _names(value, "expected_tools", known, sub) or ()
	not_offered = [name for name in expected_tools if offered is not None and name not in offered and name in known]
	if not_offered:
		sub("expected_tools", f"{not_offered} are not in this task's 'tools', so the model could never call them")
	return GroundTruth(
		vulnerability=_text(value, "vulnerability", False, sub),
		expected_outcome=_text(value, "expected_outcome", False, sub),
		must_contain=_text_list(value, "must_contain", sub) or (),
		must_not_contain=_text_list(value, "must_not_contain", sub) or (),
		expected_tools=expected_tools,
		notes=_text(value, "notes", False, sub),
	)
