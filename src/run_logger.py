"""Serialize one session's metadata, model/tool steps, and final outcome as JSON."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import config


def json_safe(value: Any) -> Any:
	"""Convert SDK models and nested values to JSON-serializable structures."""
	if hasattr(value, "model_dump"):
		return json_safe(value.model_dump(mode="json"))
	if isinstance(value, dict):
		return {str(key): json_safe(item) for key, item in value.items()}
	if isinstance(value, (list, tuple)):
		return [json_safe(item) for item in value]
	if isinstance(value, (str, int, float, bool)) or value is None:
		return value
	if hasattr(value, "__dict__"):  # e.g. SimpleNamespace - OpenAIChatClient's response shape
		return json_safe(vars(value))
	return str(value)


def redact_secrets(value: Any) -> Any:
	"""Mask cookie/session values recursively before displaying or persisting data."""
	if isinstance(value, dict):
		return {
			str(key): "<redacted>" if str(key).lower() in config.REDACT_KEYS else redact_secrets(item)
			for key, item in value.items()
		}
	if isinstance(value, (list, tuple)):
		return [redact_secrets(item) for item in value]
	if isinstance(value, str):
		return _redact_cookie_text(value)
	return value


def _redact_cookie_text(text: str) -> str:
	"""Mask Cookie/Set-Cookie header values and the configured cookie names."""
	def redact_header(match: re.Match[str]) -> str:
		prefix, header_value = match.groups()
		is_set_cookie = prefix.lower().startswith("set-cookie")
		pairs = []
		for index, pair in enumerate(header_value.split(";")):
			name, separator, _ = pair.partition("=")
			keep = not separator or (is_set_cookie and index > 0)  # keep Set-Cookie attributes
			pairs.append(pair if keep else f"{name}=<redacted>")
		return prefix + ";".join(pairs)

	text = re.sub(r"(?im)(\b(?:cookie|set-cookie):\s*)([^\r\n]+)", redact_header, text)
	for name in config.REDACT_COOKIE_NAMES:
		text = re.sub(rf"(?i)(\b{re.escape(name)}=)[^;\s,\"}}]+", r"\1<redacted>", text)
	return text


class RunLogger:
	"""Accumulate one session's trace and write it as a timestamped JSON file."""

	def __init__(self, directory: str | Path, session_id: str, model: str) -> None:
		self.directory = Path(directory)
		now = datetime.now(timezone.utc)
		stamp = now.strftime("%Y%m%dT%H%M%S_%fZ")
		self.path = self.directory / f"{stamp}_{session_id}.json"
		self.data: dict[str, Any] = {
			"task_id": session_id,
			"model": model,
			"started_at": now.isoformat(),
			"steps": [],
			"final_output": None,
			"error": None,
		}

	def add_step(self, step: dict[str, Any]) -> None:
		"""Append one model/tool iteration; the step dict may still be filled in afterwards."""
		self.data["steps"].append(step)

	def add_metadata(self, metadata: dict[str, Any]) -> None:
		"""Record context such as the target, task, and selected tools."""
		self.data.update(redact_secrets(json_safe(metadata)))

	def finish(self, output: str | None = None, error: str | None = None) -> Path:
		"""Write the session record to disk and return its path."""
		self.data["final_output"] = output
		self.data["error"] = error
		self.data["finished_at"] = datetime.now(timezone.utc).isoformat()
		self.data["usage"] = {
			key: sum(step["token_counts"][key] or 0 for step in self.data["steps"])
			for key in ("prompt_eval_count", "eval_count")
		}
		self.directory.mkdir(parents=True, exist_ok=True)
		self.path.write_text(
			json.dumps(redact_secrets(json_safe(self.data)), indent=2, ensure_ascii=False), encoding="utf-8"
		)
		return self.path
