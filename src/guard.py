"""Safety layer between the model and Burp: checks a proposed request against the engagement scope.

Session-cookie injection is a separate concern and lives at the transport boundary
(src/session_cookies.py), not here and not in the agent loop."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

import config
from src.scope import Scope

_TARGET_FIELDS = {"targetHostname", "targetPort", "usesHttps"}


class GuardError(ValueError):
	"""A model-proposed tool call that must not reach Burp."""


def request_path(arguments: dict[str, Any]) -> str | None:
	"""The path of the proposed request (HTTP/1 request line or HTTP/2 :path); None if unreadable."""
	if isinstance(arguments.get("content"), str):
		parts = arguments["content"].split(None, 2)
		target = parts[1] if len(parts) > 1 else ""
	elif isinstance(arguments.get("pseudoHeaders"), dict):
		target = str(arguments["pseudoHeaders"].get(":path", ""))
	else:
		return None
	return urlsplit(target).path or "/" if target else None


def check_scope(name: str, arguments: dict[str, Any], scope: Scope) -> None:
	"""Reject calls with unexpected fields or a target/path outside the engagement scope."""
	spec = config.SCOPED_TOOLS.get(name)
	if spec is None:
		return
	required = _TARGET_FIELDS | set(spec["required"])
	allowed = required | set(spec["optional"])
	if not required <= set(arguments) or not set(arguments) <= allowed:
		raise GuardError(f"{name} needs exactly these fields {sorted(required)} (optional: {spec['optional']}); got {sorted(arguments)}")
	for field, expected, wanted in (
		("targetHostname", str, "a string"),
		("targetPort", int, "an integer such as 80"),
		("usesHttps", bool, "a JSON boolean, true or false without quotes"),
	):
		if type(arguments[field]) is not expected:
			raise GuardError(f"{name}: {field} must be {wanted}, got {json.dumps(arguments[field])} ({type(arguments[field]).__name__})")
	host, port, https = arguments["targetHostname"], arguments["targetPort"], arguments["usesHttps"]
	for field in ("content", "requestBody"):
		if arguments.get(field) is not None and not isinstance(arguments[field], str):
			raise GuardError(f"{name}: {field} must be a string")
	if not scope.allows(host, port, https, request_path(arguments)):
		raise GuardError(f"Refusing {name} to {host}:{port} (https={https}): not in scope. In scope: {scope.describe()}")
