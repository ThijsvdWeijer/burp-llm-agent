"""Engagement projects: a named list of targets managed in the web UI.

While a run or session uses a project, the egress allowlist (config.ALLOWED_HOSTS) is exactly that
project's targets, applied for that run only and restored afterwards (src/web/runs.py). The check
itself (src/allowlist.py) is unchanged, and Burp's scope still applies on top. Without a project,
the allowlist from config.py applies as before. The CLI never reads this file.
"""

from __future__ import annotations

import ipaddress
import json
import re
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import config

AUTH_MODES = ("none", "dvwa")
MAX_TARGETS = 500
_LABEL = r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?"
_HOSTNAME = re.compile(rf"{_LABEL}(\.{_LABEL})*")


class ProjectError(ValueError):
	"""The request is invalid; the message says why."""


class UnknownProject(ProjectError):
	"""No project (or target) with that id."""


def _file() -> Path:
	return Path(config.WEB_PROJECTS_FILE)


def load() -> list[dict[str, Any]]:
	try:
		text = _file().read_text(encoding="utf-8")
	except FileNotFoundError:
		return []
	try:
		data = json.loads(text)
		if not isinstance(data, list):
			raise ValueError("not a list")
	except ValueError as error:  # never overwrite a file we cannot read
		raise ProjectError(f"{_file()} is damaged ({error}); fix or remove it") from error
	return data


def _save(projects: list[dict[str, Any]]) -> None:
	path = _file()
	temporary = path.with_name(path.name + ".tmp")
	temporary.write_text(json.dumps(projects, indent=2, ensure_ascii=False), encoding="utf-8")
	temporary.replace(path)


def _find(projects: list[dict[str, Any]], project_id: str) -> dict[str, Any]:
	for project in projects:
		if project["id"] == project_id:
			return project
	raise UnknownProject("unknown project")


def get(project_id: str) -> dict[str, Any]:
	return _find(load(), project_id)


def create(name: str) -> dict[str, Any]:
	name = name.strip()
	if not name or len(name) > 80:
		raise ProjectError("a project needs a name of at most 80 characters")
	projects = load()
	if any(p["name"].lower() == name.lower() for p in projects):
		raise ProjectError(f"there is already a project called {name!r}")
	project = {"id": uuid.uuid4().hex[:10], "name": name, "targets": []}
	_save([*projects, project])
	return project


def delete(project_id: str) -> None:
	projects = load()
	_find(projects, project_id)
	_save([p for p in projects if p["id"] != project_id])


def parse_target(entry: str, auth_mode: str = "none") -> dict[str, Any]:
	"""`host`, `host:port` or `http(s)://host[:port]`.

	A bare host allows any port. IPv4 addresses and host names only: the allowlist matches the host
	literally, so ranges (CIDR) and wildcards would silently match nothing, and are refused.
	"""
	if auth_mode not in AUTH_MODES:
		raise ProjectError(f"login must be one of {', '.join(AUTH_MODES)}")
	text = entry.strip()
	has_scheme = "://" in text
	try:
		parts = urlsplit(text if has_scheme else f"//{text}")
		host, port = (parts.hostname or "").lower(), parts.port
	except ValueError as error:
		raise ProjectError(f"{text!r}: {error}") from error
	if has_scheme and parts.scheme not in ("http", "https"):
		raise ProjectError(f"{text!r}: only http and https")
	if parts.path not in ("", "/") or parts.query or parts.fragment or "@" in parts.netloc:
		raise ProjectError(f"{text!r}: give only a host and port (no path, range or user name)")
	if re.fullmatch(r"[0-9.]+", host):
		try:
			address = ipaddress.IPv4Address(host)
		except ValueError as error:
			raise ProjectError(f"{text!r}: not a valid IPv4 address") from error
		if address.is_unspecified:
			raise ProjectError(f"{text!r}: 0.0.0.0 is not a target")
	elif not _HOSTNAME.fullmatch(host) or len(host) > 253:
		raise ProjectError(f"{text!r}: not an IPv4 address or host name")
	if port == 0:
		raise ProjectError(f"{text!r}: port 0 is not valid")
	https = has_scheme and parts.scheme == "https"
	if port is None and has_scheme:
		port = 443 if https else 80
	return {
		"id": host if port is None else f"{host}:{port}", "host": host, "port": port,
		"https": https or port == 443, "auth_mode": auth_mode,
	}


def add_targets(project_id: str, entries: str, auth_mode: str = "none") -> dict[str, Any]:
	"""Add one target per line (commas work too). All or nothing; re-adding a target replaces it."""
	items = [item.strip() for item in re.split(r"[\n,]", entries) if item.strip()]
	if not items:
		raise ProjectError("enter at least one target")
	parsed: list[dict[str, Any]] = []
	problems: list[str] = []
	for item in items:
		try:
			parsed.append(parse_target(item, auth_mode))
		except ProjectError as error:
			problems.append(str(error))
	if problems:
		raise ProjectError("nothing was added. " + "; ".join(problems))
	projects = load()
	project = _find(projects, project_id)
	merged = {t["id"]: t for t in [*project["targets"], *parsed]}
	if len(merged) > MAX_TARGETS:
		raise ProjectError(f"a project holds at most {MAX_TARGETS} targets")
	project["targets"] = list(merged.values())
	_save(projects)
	return project


def remove_target(project_id: str, target_id: str) -> dict[str, Any]:
	projects = load()
	project = _find(projects, project_id)
	remaining = [t for t in project["targets"] if t["id"] != target_id]
	if len(remaining) == len(project["targets"]):
		raise UnknownProject("unknown target")
	project["targets"] = remaining
	_save(projects)
	return project


def run_targets(project: dict[str, Any]) -> dict[str, dict[str, Any]]:
	"""The project's targets in the shape of config.WEB_TARGETS (a concrete port to log in to)."""
	return {
		t["id"]: {
			"label": t["id"], "auth_mode": t["auth_mode"], "host": t["host"], "https": t["https"],
			"port": t["port"] or (443 if t["https"] else 80),
		} for t in project["targets"]
	}


def allowed_hosts(project: dict[str, Any]) -> list[str]:
	"""The project's targets as config.ALLOWED_HOSTS entries ("host" = any port, "host:port")."""
	return [t["id"] for t in project["targets"]]
