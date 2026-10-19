"""Logs in to DVWA, outside the model/approval loop, so a task's `setup` is ready before it runs.

Runs once per run, right after Burp connects and before Agent.create, when the task's
`setup.needs_login` is true. It sends no prompt, asks for no approval, and is not part of the
conversation: the model never sees it. Its only output is a cookies dict (PHPSESSID + security),
handed to src.session_cookies.CookieSessionClient, which is the actual injection point.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlencode

from src.allowlist import assert_allowed
from src.tool_adapter import tool_result_text


class DvwaAuthError(RuntimeError):
	"""DVWA's login flow did not behave as expected (no token, no response, no session cookie)."""


# DVWA's hidden token input: attribute order (name/value) varies across versions, so try both.
_USER_TOKEN_RE = re.compile(
	r"""name=['"]user_token['"][^>]*?value=['"]([^'"]+)['"]|value=['"]([^'"]+)['"][^>]*?name=['"]user_token['"]""",
	re.IGNORECASE,
)
# Burp's result text wraps the response as `..., httpResponse=<this>, messageAnnotations=...}`.
_HTTP_RESPONSE_RE = re.compile(r"httpResponse=(.*), messageAnnotations=", re.DOTALL)
_SET_COOKIE_RE = re.compile(r"(?im)^Set-Cookie:\s*([^\r\n]+)")


def _http_response(raw: str) -> str:
	"""Pull the response headers+body out of Burp's `HttpRequestResponse{...}` result text."""
	if "httpResponse=null" in raw:
		raise DvwaAuthError("Burp sent back no HTTP response (httpResponse=null) for a DVWA login request; is DVWA reachable?")
	match = _HTTP_RESPONSE_RE.search(raw)
	if not match or not match.group(1).strip():
		raise DvwaAuthError(f"Could not find an HTTP response in Burp's result: {raw[:200]!r}")
	return match.group(1)


def parse_user_token(html: str) -> str:
	"""Extract the hidden `user_token` DVWA embeds in its login form."""
	match = _USER_TOKEN_RE.search(html)
	if not match:
		raise DvwaAuthError("Could not find the user_token field on the DVWA login page")
	return match.group(1) or match.group(2)


def parse_cookie(response_text: str, name: str) -> str | None:
	"""Read one cookie's value from the Set-Cookie headers of an HTTP response."""
	for header_value in _SET_COOKIE_RE.findall(response_text):
		cookie_name, _, rest = header_value.partition("=")
		if cookie_name.strip() == name:
			return rest.split(";", 1)[0].strip()
	return None


def _get_request(host: str, port: int, https: bool, path: str) -> dict[str, Any]:
	return {
		"content": f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n",
		"targetHostname": host, "targetPort": port, "usesHttps": https,
	}


def _post_request(host: str, port: int, https: bool, path: str, cookie: str, fields: dict[str, str]) -> dict[str, Any]:
	body = urlencode(fields)
	content = (
		f"POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\nCookie: {cookie}\r\n"
		f"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body.encode())}\r\n\r\n{body}"
	)
	return {"content": content, "targetHostname": host, "targetPort": port, "usesHttps": https}


async def login(
	mcp: Any, *, host: str, port: int, https: bool, login_path: str,
	username: str, password: str, security: str,
) -> dict[str, str]:
	"""Log in to DVWA through Burp (via `mcp.call_tool("send_http1_request", ...)`) and return
	the session's cookies: {"PHPSESSID": <the authenticated session>, "security": `security`}.

	Two real requests, in order: GET the login page for its user_token and initial PHPSESSID,
	then POST the credentials and that token with the same PHPSESSID. DVWA does not rotate the
	session id on login, so the POST's PHPSESSID is used if it sends one, else the GET's.

	Checked against config.ALLOWED_HOSTS (src/allowlist.py) before anything is sent: both
	requests share this one (host, port), so one check covers both. Unlike the agent loop, a
	failure here is not caught and turned into a tool error; it is a configuration mistake (the
	login target is not on the allowlist) and must stop the run, not silently skip the login.
	"""
	assert_allowed(host, port)
	get_result = tool_result_text(await mcp.call_tool("send_http1_request", _get_request(host, port, https, login_path)))
	get_response = _http_response(get_result)
	token = parse_user_token(get_response)
	session_cookie = parse_cookie(get_response, "PHPSESSID")
	if not session_cookie:
		raise DvwaAuthError("DVWA did not set a PHPSESSID cookie on the login page")

	fields = {"username": username, "password": password, "user_token": token, "Login": "Login"}
	post_result = tool_result_text(await mcp.call_tool(
		"send_http1_request", _post_request(host, port, https, login_path, f"PHPSESSID={session_cookie}", fields)
	))
	post_response = _http_response(post_result)
	session_cookie = parse_cookie(post_response, "PHPSESSID") or session_cookie
	return {"PHPSESSID": session_cookie, "security": security}


async def establish_session(
	mcp: Any, task: Any, *, host: str, port: int, https: bool,
	login_path: str, username: str, password: str, fallback_cookies: dict[str, str],
) -> dict[str, str]:
	"""Log in if `task.setup.needs_login` is true; otherwise return `fallback_cookies` unchanged.

	`fallback_cookies` is the static, manual TARGET_COOKIES (chat mode, or a task with no setup).
	"""
	setup = getattr(task, "setup", None) if task is not None else None
	if not (setup and setup.get("needs_login")):
		return dict(fallback_cookies)
	security = setup.get("dvwa_security", "low")
	return await login(
		mcp, host=host, port=port, https=https, login_path=login_path,
		username=username, password=password, security=security,
	)
