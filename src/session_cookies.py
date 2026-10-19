"""Session-cookie injection at the transport boundary, not in the agent loop.

CookieSessionClient wraps an MCP client so every request-sending call aimed at the session's
target host gets the session's cookies merged into its headers. The agent loop and the approval
flow are unaffected: the model's call is approved exactly as it wrote it (no Cookie header, no
session awareness), and cookies are added only once the call actually reaches this wrapper, on
its way to Burp. main.py builds the cookies (statically from config.TARGET_COOKIES, or
dynamically from src.dvwa_session.establish_session) and wraps the connected BurpMCPClient with
this class before handing it to Agent.create.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any

import config


class CookieInjectionError(ValueError):
	"""A request's header/body shape does not support adding a Cookie."""


def inject_cookies(
	name: str, arguments: dict[str, Any], cookies: dict[str, str], host: str, port: int, https: bool,
) -> dict[str, Any]:
	"""Return a copy of one tool call with `cookies` merged in, but only if it targets (host, port, https)."""
	result = deepcopy(arguments)
	if not cookies or name not in config.SCOPED_TOOLS or not _is_target(arguments, host, port, https):
		return result
	if "content" in config.SCOPED_TOOLS[name]["required"]:
		result["content"] = _http1_cookies(result["content"], cookies)
	else:
		result["headers"] = _http2_cookies(result.get("headers"), cookies)
	return result


def _is_target(arguments: dict[str, Any], host: str, port: int, https: bool) -> bool:
	"""Session cookies belong to one host; never sent to any other host, in scope or not."""
	return (str(arguments.get("targetHostname", "")).lower(), arguments.get("targetPort"), arguments.get("usesHttps")) == (
		host.lower(), port, https)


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
		raise CookieInjectionError("Cannot add session cookies: request has no blank line after the headers")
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
		raise CookieInjectionError("Cannot add session cookies: HTTP/2 headers must be a list")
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


class CookieSessionClient:
	"""Wraps an MCP client; injects session cookies into request-sending calls aimed at one target.

	The agent loop calls `self.mcp.call_tool(...)`/`self.mcp.list_tools()` exactly as it always
	did; this is the only object that knows a session exists.
	"""

	def __init__(self, mcp: Any, cookies: dict[str, str], host: str, port: int, https: bool) -> None:
		self._mcp = mcp
		self.cookies = cookies
		self.host, self.port, self.https = host, port, https

	async def list_tools(self) -> Any:
		return await self._mcp.list_tools()

	async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
		request = inject_cookies(name, arguments, self.cookies, self.host, self.port, self.https)
		return await self._mcp.call_tool(name, request)
