"""Safety layer between the model and Burp: target scope check and session-cookie injection."""

from __future__ import annotations

import json
from copy import deepcopy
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


def with_session_cookies(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
	"""Return a copy of the call with the configured cookies merged into its request headers."""
	result = deepcopy(arguments)
	cookies = config.TARGET_COOKIES
	if not cookies or name not in config.SCOPED_TOOLS or not _is_cookie_host(arguments):
		return result
	if "content" in config.SCOPED_TOOLS[name]["required"]:
		result["content"] = _http1_cookies(result["content"], cookies)
	else:
		result["headers"] = _http2_cookies(result["headers"], cookies)
	return result


def _is_cookie_host(arguments: dict[str, Any]) -> bool:
	"""Session cookies belong to one host; never send them to other in-scope hosts."""
	return (str(arguments.get("targetHostname")).lower(), arguments.get("targetPort"), arguments.get("usesHttps")) == (
		config.TARGET_HOST.lower(), config.TARGET_PORT, config.TARGET_HTTPS)


def _merge(existing: str, configured: dict[str, str]) -> str:
	"""Merge cookie strings; configured values override same-name cookies."""
	values: dict[str, str] = {}
	for item in existing.split(";"):
		key, separator, value = item.strip().partition("=")
		if separator and key:
			values[key] = value
	values.update(configured)
	return "; ".join(f"{key}={value}" for key, value in values.items())


def _http1_cookies(content: str, cookies: dict[str, str]) -> str:
	"""Merge cookies into a raw HTTP/1 request's Cookie header."""
	separator = "\r\n\r\n" if "\r\n\r\n" in content else "\n\n"
	if separator not in content:
		raise GuardError("Cannot add session cookies: request has no blank line after the headers")
	headers, body = content.split(separator, 1)
	lines = headers.splitlines()
	index = next((i for i, line in enumerate(lines) if line.partition(":")[0].lower() == "cookie"), None)
	if index is None:
		lines.append("Cookie: " + _merge("", cookies))
	else:
		key, _, value = lines[index].partition(":")
		lines[index] = f"{key}: {_merge(value.strip(), cookies)}"
	return "\r\n".join(lines) + separator + body


def _http2_cookies(headers: Any, cookies: dict[str, str]) -> Any:
	"""Merge cookies into an HTTP/2 header list ({name, value} objects or 'name: value' strings)."""
	if not isinstance(headers, list):
		raise GuardError("Cannot add session cookies: HTTP/2 headers must be a list")
	result = deepcopy(headers)
	for index, header in enumerate(result):
		if isinstance(header, str) and header.partition(":")[0].lower() == "cookie":
			result[index] = "cookie: " + _merge(header.partition(":")[2].strip(), cookies)
			return result
		if isinstance(header, dict) and str(header.get("name", "")).lower() == "cookie":
			header["value"] = _merge(str(header.get("value", "")), cookies)
			return result
	result.append({"name": "cookie", "value": _merge("", cookies)})
	return result
