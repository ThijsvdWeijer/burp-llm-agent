"""General pentest tasks for the web UI: a prompt template plus the input fields the pentester fills in.

Kept apart from tasks/tasks.yaml (the measured set) on purpose, so these never enter its scoring.
The file format is described at the top of tasks/library.yaml.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

import config

PREFIX = "lib-"
FIELD_TYPES = ("text", "path", "choice", "textarea")
MAX_LENGTH = {"text": 200, "path": 500, "choice": 200, "textarea": 2000}
EMPTY = "(not given)"
_PLACEHOLDER = re.compile(r"\{([a-z_]+)\}")


class LibraryError(ValueError):
	"""The library file is invalid; the message names every problem."""


def load() -> dict[str, dict[str, Any]]:
	"""All library tasks by id, each prompt already carrying the common rules."""
	path = Path(config.LIBRARY_FILE)
	try:
		raw = yaml.safe_load(path.read_text(encoding="utf-8"))
	except (OSError, yaml.YAMLError) as error:
		raise LibraryError(f"cannot read {path}: {error}") from error
	if not isinstance(raw, dict) or not isinstance(raw.get("tasks"), list):
		raise LibraryError(f"{path}: the file must contain a 'tasks' list")
	rules = str(raw.get("common_rules") or "").strip()
	tasks: dict[str, dict[str, Any]] = {}
	problems: list[str] = []
	for number, item in enumerate(raw["tasks"], start=1):
		found = _check(item)
		if not found and item["id"] in tasks:
			found = ["duplicate id"]
		if found:
			label = item.get("id") if isinstance(item, dict) else None
			problems += [f"task {label or f'#{number}'}: {problem}" for problem in found]
			continue
		prompt = item["prompt"].strip()
		tasks[item["id"]] = {
			"id": item["id"], "title": item["title"], "description": item.get("description") or "",
			"fields": [_field(field) for field in item.get("fields") or []],
			"keep_response_headers": [name.lower() for name in item.get("keep_response_headers") or []],
			"template": prompt, "rules": rules,
		}
	if problems:
		raise LibraryError(f"invalid {path}: " + "; ".join(problems))
	return tasks


def _check(item: Any) -> list[str]:
	if not isinstance(item, dict):
		return ["must be a mapping"]
	problems = [f"'{key}' must be a text" for key in ("id", "title", "prompt")
		if not isinstance(item.get(key), str) or not item[key].strip()]
	if problems:
		return problems
	if not item["id"].startswith(PREFIX):
		problems.append(f"id must start with {PREFIX!r}")
	fields = item.get("fields") or []
	if not isinstance(fields, list):
		return [*problems, "'fields' must be a list"]
	names = {"target_url"}
	for field in fields:
		if not isinstance(field, dict) or not isinstance(field.get("id"), str) or not isinstance(field.get("label"), str):
			problems.append("every field needs a text 'id' and 'label'")
			continue
		if not re.fullmatch(r"[a-z_]+", field["id"]) or field["id"] in names:
			problems.append(f"field id {field['id']!r} must be unique, lower case letters and _ only, and not target_url")
		names.add(field["id"])
		if field.get("type", "text") not in FIELD_TYPES:
			problems.append(f"field {field['id']}: type must be one of {', '.join(FIELD_TYPES)}")
		if field.get("type") == "choice" and not (isinstance(field.get("options"), list) and field["options"]):
			problems.append(f"field {field['id']}: a choice needs 'options'")
	unknown = sorted(set(_PLACEHOLDER.findall(item["prompt"])) - names)
	if unknown:
		problems.append(f"the prompt uses unknown placeholder(s) {', '.join(unknown)}")
	keep = item.get("keep_response_headers") or []
	if not isinstance(keep, list) or not all(isinstance(name, str) for name in keep):
		problems.append("'keep_response_headers' must be a list of header names")
	return problems


def _field(field: dict[str, Any]) -> dict[str, Any]:
	options = [str(option) for option in field.get("options") or []]
	default = str(field.get("default") or (options[0] if field.get("type") == "choice" else ""))
	return {
		"id": field["id"], "label": field["label"], "type": field.get("type", "text"),
		"required": bool(field.get("required")), "default": default,
		"placeholder": str(field.get("placeholder") or ""), "options": options,
	}


def target_url(target: dict[str, Any]) -> str:
	return f"{'https' if target['https'] else 'http'}://{target['host']}:{target['port']}"


def render(task: dict[str, Any], inputs: dict[str, str], target: dict[str, Any]) -> tuple[str, dict[str, str], list[str]]:
	"""(prompt, values used, problems). With problems the prompt is only good for a preview:
	a missing required value shows as <Label>."""
	problems: list[str] = []
	unknown = sorted(set(inputs) - {field["id"] for field in task["fields"]})
	if unknown:
		problems.append(f"unknown input(s): {', '.join(unknown)}")
	values: dict[str, str] = {}
	shown = {"target_url": target_url(target)}
	for field in task["fields"]:
		value = inputs.get(field["id"], field["default"])
		value = value.replace("\r\n", "\n").strip()
		label = field["label"]
		if not value:
			if field["required"]:
				problems.append(f"{label} is required")
				shown[field["id"]] = f"<{label}>"
			else:
				shown[field["id"]] = EMPTY
			values[field["id"]] = ""
			continue
		if len(value) > MAX_LENGTH[field["type"]]:
			problems.append(f"{label} is longer than {MAX_LENGTH[field['type']]} characters")
		if field["type"] != "textarea" and ("\n" in value or "\r" in value):
			problems.append(f"{label} must be one line")
		if field["type"] == "path" and (not value.startswith("/") or any(c.isspace() for c in value)):
			problems.append(f"{label} must start with / and contain no spaces (the host comes from the target)")
		if field["type"] == "choice" and value not in field["options"]:
			problems.append(f"{label} must be one of {', '.join(field['options'])}")
		values[field["id"]] = shown[field["id"]] = value
	# one pass, so braces typed by the pentester are never treated as placeholders
	prompt = _PLACEHOLDER.sub(lambda match: shown[match.group(1)], task["template"])
	if task["rules"]:
		prompt += "\n\n" + task["rules"]
	return prompt, values, problems
