"""The engagement scope: read from Burp's target scope (or config) and used to gate requests."""

from __future__ import annotations

import json
import posixpath
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import config
from src.tool_adapter import tool_result_text


class ScopeError(RuntimeError):
	"""Burp's scope could not be read or uses a form this code does not understand."""


@dataclass(frozen=True)
class Rule:
	"""One scope entry. `scheme` and `port` of None mean "any"."""

	scheme: str | None
	host: str
	port: int | None
	subdomains: bool
	path: str

	def matches(self, host: str, port: int, https: bool, path: str | None) -> bool:
		host = host.lower()
		if self.scheme not in (None, "https" if https else "http"):
			return False
		if self.port not in (None, port):
			return False
		if host != self.host and not (self.subdomains and host.endswith("." + self.host)):
			return False
		return _normalize(path).startswith(self.path) if path is not None else self.path == "/"

	def describe(self) -> str:
		scheme = f"{self.scheme}://" if self.scheme else ""
		port = f":{self.port}" if self.port else ""
		return f"{scheme}{'*.' if self.subdomains else ''}{self.host}{port}{self.path}"


def _normalize(path: str) -> str:
	"""Collapse ../ so a path cannot slip out of a scoped prefix; keep a trailing slash."""
	normalized = posixpath.normpath("/" + path.lstrip("/"))
	return normalized + "/" if path.endswith("/") and normalized != "/" else normalized


class Scope:
	"""Include rules minus exclude rules. No include rules means nothing is in scope."""

	def __init__(self, include: list[Rule], exclude: list[Rule]) -> None:
		self.include = include
		self.exclude = exclude

	def allows(self, host: str, port: int, https: bool, path: str | None) -> bool:
		if any(rule.matches(host, port, https, path) for rule in self.exclude):
			return False
		return any(rule.matches(host, port, https, path) for rule in self.include)

	def describe(self) -> str:
		if not self.include:
			return "(empty: nothing is in scope)"
		text = ", ".join(rule.describe() for rule in self.include)
		return text + (f"; excluded: {', '.join(rule.describe() for rule in self.exclude)}" if self.exclude else "")


def _parse_entry(entry: dict[str, Any]) -> Rule | None:
	"""Convert one simple-mode Burp entry; None when the entry is disabled."""
	if not entry.get("enabled", True):
		return None
	prefix = str(entry["prefix"])
	url = urlsplit(prefix if "://" in prefix else "//" + prefix)
	if not url.hostname:
		raise ScopeError(f"Cannot parse scope prefix {prefix!r}")
	if url.scheme:
		port = url.port or (443 if url.scheme == "https" else 80)
	else:
		port = url.port  # bare host: any scheme, any port unless given
	return Rule(url.scheme or None, url.hostname.lower(), port, bool(entry.get("include_subdomains")), _normalize(url.path or "/"))


def scope_from_burp_options(options: dict[str, Any]) -> Scope:
	"""Build the scope from the `target.scope` section of Burp's project options JSON."""
	try:
		section = options["target"]["scope"]
	except (KeyError, TypeError) as error:
		raise ScopeError("Burp project options contain no target.scope section") from error
	if section.get("advanced_mode"):
		raise ScopeError("Burp's advanced scope mode is not supported yet; switch the scope to simple mode")
	rules = [[rule for rule in map(_parse_entry, section.get(kind, [])) if rule] for kind in ("include", "exclude")]
	return Scope(*rules)


def scope_from_config() -> Scope:
	"""A one-target scope from config.TARGET_* (used when SCOPE_FROM_BURP is off)."""
	return Scope([Rule("https" if config.TARGET_HTTPS else "http", config.TARGET_HOST.lower(), config.TARGET_PORT, False, "/")], [])


async def load_scope(mcp: Any) -> Scope:
	"""Read the scope from Burp (default) or from config, per config.SCOPE_FROM_BURP."""
	if not config.SCOPE_FROM_BURP:
		return scope_from_config()
	text = tool_result_text(await mcp.call_tool("output_project_options", {}))
	try:
		return scope_from_burp_options(json.loads(text))
	except json.JSONDecodeError as error:
		raise ScopeError(f"Burp returned unreadable project options: {text[:200]!r}") from error
