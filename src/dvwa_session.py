"""Logs in to DVWA, outside the model/approval loop, so a task's `setup` is ready before it runs.

Runs once per run, right after Burp connects and before Agent.create, when the task's
`setup.needs_login` is true. It sends no prompt, asks for no approval, and is not part of the
conversation: the model never sees it. Its only output is a cookies dict (PHPSESSID + security),
handed to src.session_cookies.CookieSessionClient, which is the actual injection point.

Getting a PHPSESSID cookie back is not the same as being logged in: DVWA happily sets a fresh,
unauthenticated session cookie on every visit to login.php, whether or not the POST that follows
actually succeeds. So login() ends with one more GET, to config.DVWA_VERIFY_PATH, using the same
cookies it is about to hand back - if DVWA still treats that session as anonymous (a redirect back
to login.php, or a login form in the body), this raises instead of silently returning a cookie
that looks fine but will get every real request bounced to login.php too.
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
_STATUS_LINE_RE = re.compile(r"^HTTP/\S+\s+(\d{3})")
_LOCATION_RE = re.compile(r"(?im)^Location:\s*([^\r\n]+)")
_PASSWORD_FIELD_RE = re.compile(r"""name=['"]password['"]""", re.IGNORECASE)


def _http_response(raw: str, context: str = "a DVWA login request") -> str:
	"""Pull the response headers+body out of Burp's `HttpRequestResponse{...}` result text."""
	if "httpResponse=null" in raw:
		raise DvwaAuthError(f"Burp sent back no HTTP response (httpResponse=null) for {context}; is DVWA reachable?")
	match = _HTTP_RESPONSE_RE.search(raw)
	if not match or not match.group(1).strip():
		raise DvwaAuthError(f"Could not find an HTTP response in Burp's result for {context}: {raw[:200]!r}")
	return match.group(1)


def _looks_authenticated(response: str) -> bool:
	"""False if DVWA's response shows this session is not actually logged in."""
	status_match = _STATUS_LINE_RE.match(response)
	status = int(status_match.group(1)) if status_match else None
	location_match = _LOCATION_RE.search(response)
	location = location_match.group(1).strip() if location_match else ""
	if status is not None and 300 <= status < 400 and "login.php" in location:
		return False  # redirected straight back to the login page: not authenticated
	if _PASSWORD_FIELD_RE.search(response):
		return False  # a safety net: a 200 whose body is itself the login form
	return True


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


def _verify_request(host: str, port: int, https: bool, path: str, cookie: str) -> dict[str, Any]:
	return {
		"content": f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nCookie: {cookie}\r\n\r\n",
		"targetHostname": host, "targetPort": port, "usesHttps": https,
	}


async def login(
	mcp: Any, *, host: str, port: int, https: bool, login_path: str,
	username: str, password: str, security: str, verify_path: str,
) -> dict[str, str]:
	"""Log in to DVWA through Burp (via `mcp.call_tool("send_http1_request", ...)`), verify the
	resulting session is actually authenticated, and return its cookies:
	{"PHPSESSID": <the authenticated session>, "security": `security`}.

	Three real requests, in order: GET the login page for its user_token and initial PHPSESSID;
	POST the credentials and that token with the same PHPSESSID (DVWA does not rotate the session
	id on login, so the POST's PHPSESSID is used if it sends one, else the GET's); then GET
	`verify_path` with the resulting cookies to confirm DVWA actually treats this session as
	logged in, not merely cookied. Raises DvwaAuthError if that last check fails - a cookie alone
	proves nothing; DVWA sets one on every anonymous visit to login.php too.

	Checked against config.ALLOWED_HOSTS (src/allowlist.py) before anything is sent: all three
	requests share this one (host, port), so one check covers all of them. Unlike the agent loop,
	a failure here is not caught and turned into a tool error; it is either a configuration
	mistake (the login target is not on the allowlist) or a login that silently did not succeed,
	and either way must stop the run rather than hand the agent a session that will get every
	real request bounced back to the login page.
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
	cookies = {"PHPSESSID": session_cookie, "security": security}

	cookie_header = "; ".join(f"{name}={value}" for name, value in cookies.items())
	verify_result = tool_result_text(
		await mcp.call_tool("send_http1_request", _verify_request(host, port, https, verify_path, cookie_header))
	)
	verify_response = _http_response(verify_result, context="the DVWA login-verification request")
	if not _looks_authenticated(verify_response):
		raise DvwaAuthError(
			f"DVWA login did not actually authenticate (GET {verify_path} was redirected back to login.php, "
			"or returned the login page itself). Check that the DVWA database has been created via "
			"/setup.php, and that the configured credentials (config.DVWA_USERNAME/DVWA_PASSWORD) are correct."
		)
	return cookies


async def establish_session(
	mcp: Any, task: Any, *, host: str, port: int, https: bool,
	login_path: str, verify_path: str, username: str, password: str, fallback_cookies: dict[str, str],
) -> dict[str, str]:
	"""Log in (and verify) if `task.setup.needs_login` is true; otherwise return
	`fallback_cookies` unchanged.

	`fallback_cookies` is the static, manual TARGET_COOKIES (chat mode, or a task with no setup);
	it is never itself re-verified, since it may be a session the pentester authenticated by hand.
	"""
	setup = getattr(task, "setup", None) if task is not None else None
	if not (setup and setup.get("needs_login")):
		return dict(fallback_cookies)
	security = setup.get("dvwa_security", "low")
	return await login(
		mcp, host=host, port=port, https=https, login_path=login_path, verify_path=verify_path,
		username=username, password=password, security=security,
	)
