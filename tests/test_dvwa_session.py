"""DVWA auto-login (src/dvwa_session.py): token/cookie parsing and the login flow. Mocked HTTP, no live DVWA."""

from __future__ import annotations

import unittest
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import config
from src.allowlist import AllowlistError
from src.dvwa_session import DvwaAuthError, establish_session, login, parse_cookie, parse_user_token
from src.tasks import Task

HOST, PORT, HTTPS = "127.0.0.1", 4280, False
LOGIN_PATH = "/login.php"
USERNAME, PASSWORD = "admin", "password"


def setUpModule() -> None:
	"""Isolate from the real config_local.py: the login target must be on the allowlist."""
	patcher = patch.object(config, "ALLOWED_HOSTS", [f"{HOST}:{PORT}"])
	patcher.start()
	unittest.addModuleCleanup(patcher.stop)

LOGIN_FORM_HTML = """\
<form action="login.php" method="POST">
<input type="hidden" name="user_token" value="c59ab5ffcb1aca213dd7e92a0a718d56">
Username<br>
<input type="text" name="username"><br>
Password<br>
<input type="password" autocomplete="off" name="password"><br><br>
<input type="submit" value="Login" name="Login">
</form>
"""


def burp_result(text: str) -> SimpleNamespace:
	"""An MCP CallToolResult-shaped stand-in, as tool_result_text() expects."""
	return SimpleNamespace(content=[SimpleNamespace(text=text)], isError=False)


def get_response_blob(body: str = LOGIN_FORM_HTML, cookie: str = "PHPSESSID=initial111") -> SimpleNamespace:
	return burp_result(
		"HttpRequestResponse{httpRequest=GET /login.php HTTP/1.1\r\nHost: 127.0.0.1:4280\r\n\r\n, "
		"httpResponse=HTTP/1.1 200 OK\r\nDate: Wed, 07 Oct 2026 08:44:03 GMT\r\n"
		f"Set-Cookie: {cookie}; path=/; HttpOnly\r\n\r\n{body}, "
		"messageAnnotations=Annotations{comment='', highlightColor=NONE}}"
	)


def post_response_blob(set_cookie: str | None = None) -> SimpleNamespace:
	cookie_line = f"Set-Cookie: {set_cookie}; path=/\r\n" if set_cookie else ""
	return burp_result(
		"HttpRequestResponse{httpRequest=POST /login.php HTTP/1.1\r\nHost: 127.0.0.1:4280\r\n\r\n..., "
		f"httpResponse=HTTP/1.1 302 Found\r\n{cookie_line}Location: index.php\r\n\r\n, "
		"messageAnnotations=Annotations{comment='', highlightColor=NONE}}"
	)


class FakeMcp:
	"""Returns canned results in call order and records every call for inspection."""

	def __init__(self, *results: Any) -> None:
		self.calls: list[tuple[str, dict[str, Any]]] = []
		self._results = iter(results)

	async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
		self.calls.append((name, arguments))
		return next(self._results)


class ParsingTests(unittest.TestCase):
	def test_user_token_is_parsed_from_the_login_form(self) -> None:
		self.assertEqual(parse_user_token(LOGIN_FORM_HTML), "c59ab5ffcb1aca213dd7e92a0a718d56")

	def test_user_token_is_found_regardless_of_attribute_order(self) -> None:
		reversed_order = '<input type="hidden" value="deadbeef1234" name="user_token">'
		self.assertEqual(parse_user_token(reversed_order), "deadbeef1234")

	def test_missing_user_token_is_a_clear_error(self) -> None:
		with self.assertRaisesRegex(DvwaAuthError, "user_token"):
			parse_user_token("<html>no token here</html>")

	def test_cookie_is_read_from_set_cookie_header(self) -> None:
		text = "HTTP/1.1 200 OK\r\nSet-Cookie: PHPSESSID=abc123; path=/; HttpOnly\r\nSet-Cookie: security=low; path=/\r\n\r\n"
		self.assertEqual(parse_cookie(text, "PHPSESSID"), "abc123")
		self.assertEqual(parse_cookie(text, "security"), "low")
		self.assertIsNone(parse_cookie(text, "missing"))


class LoginFlowTests(unittest.IsolatedAsyncioTestCase):
	async def test_post_contains_username_password_and_token(self) -> None:
		mcp = FakeMcp(get_response_blob(), post_response_blob())
		await login(mcp, host=HOST, port=PORT, https=HTTPS, login_path=LOGIN_PATH,
			username=USERNAME, password=PASSWORD, security="low")
		self.assertEqual(len(mcp.calls), 2)
		get_name, get_args = mcp.calls[0]
		post_name, post_args = mcp.calls[1]
		self.assertEqual((get_name, post_name), ("send_http1_request", "send_http1_request"))
		self.assertTrue(get_args["content"].startswith(f"GET {LOGIN_PATH} HTTP/1.1"))
		self.assertTrue(post_args["content"].startswith(f"POST {LOGIN_PATH} HTTP/1.1"))
		for field in ("username=admin", "password=password", "user_token=c59ab5ffcb1aca213dd7e92a0a718d56", "Login=Login"):
			self.assertIn(field, post_args["content"], post_args["content"])
		self.assertEqual((post_args["targetHostname"], post_args["targetPort"], post_args["usesHttps"]), (HOST, PORT, HTTPS))

	async def test_login_target_not_on_the_allowlist_stops_the_run_and_sends_nothing(self) -> None:
		"""A misconfigured login target is a config mistake: it must raise, not be caught and
		skipped, and nothing may reach the (would-be) wrong host first."""
		mcp = FakeMcp(get_response_blob(), post_response_blob())
		with patch.object(config, "ALLOWED_HOSTS", ["some-other-host.test:4280"]):
			with self.assertRaisesRegex(AllowlistError, r"127\.0\.0\.1:4280 is not on the allowed-hosts list"):
				await login(mcp, host=HOST, port=PORT, https=HTTPS, login_path=LOGIN_PATH,
					username=USERNAME, password=PASSWORD, security="low")
		self.assertEqual(mcp.calls, [], "no request may be sent when the login target is not allowed")

	async def test_post_carries_the_gets_initial_session_cookie(self) -> None:
		mcp = FakeMcp(get_response_blob(cookie="PHPSESSID=initial111"), post_response_blob())
		await login(mcp, host=HOST, port=PORT, https=HTTPS, login_path=LOGIN_PATH,
			username=USERNAME, password=PASSWORD, security="low")
		self.assertIn("Cookie: PHPSESSID=initial111", mcp.calls[1][1]["content"])

	async def test_result_cookies_prefer_a_fresh_session_id_from_the_post(self) -> None:
		mcp = FakeMcp(get_response_blob(cookie="PHPSESSID=initial111"), post_response_blob(set_cookie="PHPSESSID=rotated222"))
		cookies = await login(mcp, host=HOST, port=PORT, https=HTTPS, login_path=LOGIN_PATH,
			username=USERNAME, password=PASSWORD, security="high")
		self.assertEqual(cookies, {"PHPSESSID": "rotated222", "security": "high"})

	async def test_falls_back_to_the_gets_session_id_when_the_post_sets_none(self) -> None:
		mcp = FakeMcp(get_response_blob(cookie="PHPSESSID=initial111"), post_response_blob())
		cookies = await login(mcp, host=HOST, port=PORT, https=HTTPS, login_path=LOGIN_PATH,
			username=USERNAME, password=PASSWORD, security="low")
		self.assertEqual(cookies, {"PHPSESSID": "initial111", "security": "low"})

	async def test_no_http_response_is_a_clear_error(self) -> None:
		mcp = FakeMcp(burp_result("HttpRequestResponse{httpRequest=GET /login.php HTTP/1.1\r\n\r\n, "
			"httpResponse=null, messageAnnotations=Annotations{comment='', highlightColor=NONE}}"))
		with self.assertRaisesRegex(DvwaAuthError, "no HTTP response"):
			await login(mcp, host=HOST, port=PORT, https=HTTPS, login_path=LOGIN_PATH,
				username=USERNAME, password=PASSWORD, security="low")

	async def test_missing_session_cookie_on_the_login_page_is_a_clear_error(self) -> None:
		blob = burp_result(
			f"HttpRequestResponse{{httpRequest=GET /login.php HTTP/1.1\r\n\r\n, httpResponse=HTTP/1.1 200 OK\r\n\r\n{LOGIN_FORM_HTML}, "
			"messageAnnotations=Annotations{comment='', highlightColor=NONE}}"
		)
		mcp = FakeMcp(blob)
		with self.assertRaisesRegex(DvwaAuthError, "PHPSESSID"):
			await login(mcp, host=HOST, port=PORT, https=HTTPS, login_path=LOGIN_PATH,
				username=USERNAME, password=PASSWORD, security="low")


def task_with_setup(setup: dict[str, Any] | None) -> Task:
	return Task(id="t", prompt="p", complexity="L1", setup=setup)


class EstablishSessionTests(unittest.IsolatedAsyncioTestCase):
	async def test_needs_login_false_skips_login_and_returns_the_fallback(self) -> None:
		mcp = FakeMcp()
		fallback = {"PHPSESSID": "manual-session", "security": "low"}
		cookies = await establish_session(mcp, task_with_setup({"needs_login": False}), host=HOST, port=PORT, https=HTTPS,
			login_path=LOGIN_PATH, username=USERNAME, password=PASSWORD, fallback_cookies=fallback)
		self.assertEqual(cookies, fallback)
		self.assertEqual(mcp.calls, [], "no HTTP request must be sent when needs_login is false")

	async def test_no_setup_at_all_skips_login(self) -> None:
		mcp = FakeMcp()
		fallback = {"PHPSESSID": "manual-session"}
		cookies = await establish_session(mcp, task_with_setup(None), host=HOST, port=PORT, https=HTTPS,
			login_path=LOGIN_PATH, username=USERNAME, password=PASSWORD, fallback_cookies=fallback)
		self.assertEqual((cookies, mcp.calls), (fallback, []))

	async def test_no_task_at_all_skips_login(self) -> None:
		mcp = FakeMcp()
		fallback = {"PHPSESSID": "manual-session"}
		cookies = await establish_session(mcp, None, host=HOST, port=PORT, https=HTTPS,
			login_path=LOGIN_PATH, username=USERNAME, password=PASSWORD, fallback_cookies=fallback)
		self.assertEqual((cookies, mcp.calls), (fallback, []))

	async def test_needs_login_true_logs_in_and_uses_the_tasks_security_level(self) -> None:
		mcp = FakeMcp(get_response_blob(), post_response_blob())
		cookies = await establish_session(
			mcp, task_with_setup({"needs_login": True, "dvwa_security": "high"}), host=HOST, port=PORT, https=HTTPS,
			login_path=LOGIN_PATH, username=USERNAME, password=PASSWORD, fallback_cookies={"PHPSESSID": "unused"},
		)
		self.assertEqual(cookies["security"], "high")
		self.assertEqual(len(mcp.calls), 2, "needs_login true must perform the real login, not use the fallback")

	async def test_establish_session_also_stops_the_run_for_a_disallowed_login_target(self) -> None:
		mcp = FakeMcp(get_response_blob(), post_response_blob())
		with patch.object(config, "ALLOWED_HOSTS", ["some-other-host.test"]):
			with self.assertRaises(AllowlistError):
				await establish_session(
					mcp, task_with_setup({"needs_login": True, "dvwa_security": "low"}), host=HOST, port=PORT, https=HTTPS,
					login_path=LOGIN_PATH, username=USERNAME, password=PASSWORD, fallback_cookies={},
				)
		self.assertEqual(mcp.calls, [])


if __name__ == "__main__":
	unittest.main()
