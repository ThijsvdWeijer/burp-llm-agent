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


def _get_request(host: str, port: int, https: bool, path: str, cookie: str | None = None) -> dict[str, Any]:
	cookie_line = f"Cookie: {cookie}\r\n" if cookie else ""
	return {
		"content": f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\n{cookie_line}\r\n",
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
    
	assert_allowed(host, port)
	# The security cookie must go out with the GET and the POST too, not just the cookies this
	# function returns for later use: DVWA treats a missing/mismatched security cookie as reason
	# to reset the session (observed live: it falls back to its own "impossible" default and
	# rotates PHPSESSID mid-request), which invalidates the very user_token this flow just read,
	# and the login then gets silently rejected (redirected back to login.php).
	get_result = tool_result_text(await mcp.call_tool(
		"send_http1_request", _get_request(host, port, https, login_path, cookie=f"security={security}")
	))
	get_response = _http_response(get_result)
	token = parse_user_token(get_response)
	session_cookie = parse_cookie(get_response, "PHPSESSID")
	if not session_cookie:
		raise DvwaAuthError("DVWA did not set a PHPSESSID cookie on the login page")

	fields = {"username": username, "password": password, "user_token": token, "Login": "Login"}
	post_result = tool_result_text(await mcp.call_tool(
		"send_http1_request",
		_post_request(host, port, https, login_path, f"PHPSESSID={session_cookie}; security={security}", fields),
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


def desired_security(task: Any, fallback_cookies: dict[str, str]) -> str:
	"""The DVWA security level this run should log in with: the task's own setup.dvwa_security
	if set, else fallback_cookies' "security" (TARGET_COOKIES in config_local.py) - the one knob
	left to turn for chat mode, or a task with no setup.
	"""
	setup = getattr(task, "setup", None) if task is not None else None
	return (setup.get("dvwa_security") if setup else None) or fallback_cookies.get("security", "low")


async def establish_session(
	mcp: Any, task: Any, *, host: str, port: int, https: bool,
	login_path: str, verify_path: str, username: str, password: str, fallback_cookies: dict[str, str],
) -> dict[str, str]:
	"""Log in fresh, every run (chat or task), so the operator never has to hand-maintain a
	PHPSESSID - see desired_security() for where the security level comes from.
	"""
	return await login(
		mcp, host=host, port=port, https=https, login_path=login_path, verify_path=verify_path,
		username=username, password=password, security=desired_security(task, fallback_cookies),
	)
