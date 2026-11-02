"""DVWA auto-login (src/dvwa_session.py): token/cookie parsing, the login flow, and the
post-login verification step. Mocked HTTP, no live DVWA."""

from __future__ import annotations

import unittest
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import config
from src.allowlist import AllowlistError
from src.dvwa_session import DvwaAuthError, desired_security, establish_session, login, parse_cookie, parse_user_token
from src.tasks import Task

HOST, PORT, HTTPS = "127.0.0.1", 4280, False
LOGIN_PATH = "/login.php"
VERIFY_PATH = "/index.php"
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

PROTECTED_PAGE_HTML = "<html><body><h1>Damn Vulnerable Web Application</h1><p>Welcome admin</p></body></html>"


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


def authenticated_verify_blob() -> SimpleNamespace:
	"""The successful case: a real 200 on the protected page, not the login form."""
	return burp_result(
		"HttpRequestResponse{httpRequest=GET /index.php HTTP/1.1\r\n\r\n, "
		f"httpResponse=HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{PROTECTED_PAGE_HTML}, "
		"messageAnnotations=Annotations{comment='', highlightColor=NONE}}"
	)


def redirect_to_login_verify_blob() -> SimpleNamespace:
	"""DVWA's actual failure mode: a 302 straight back to login.php."""
	return burp_result(
		"HttpRequestResponse{httpRequest=GET /index.php HTTP/1.1\r\n\r\n, "
		"httpResponse=HTTP/1.1 302 Found\r\nLocation: login.php\r\n\r\n, "
		"messageAnnotations=Annotations{comment='', highlightColor=NONE}}"
	)


def login_page_200_verify_blob() -> SimpleNamespace:
	"""The safety-net case: a 200 whose body is itself the login form (no redirect at all)."""
	return burp_result(
		"HttpRequestResponse{httpRequest=GET /index.php HTTP/1.1\r\n\r\n, "
		f"httpResponse=HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{LOGIN_FORM_HTML}, "
		"messageAnnotations=Annotations{comment='', highlightColor=NONE}}"
	)


def no_response_verify_blob() -> SimpleNamespace:
	return burp_result(
		"HttpRequestResponse{httpRequest=GET /index.php HTTP/1.1\r\n\r\n, httpResponse=null, "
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


def successful_mcp() -> FakeMcp:
	"""GET login, POST login, GET verify - the whole flow succeeding end to end."""
	return FakeMcp(get_response_blob(), post_response_blob(), authenticated_verify_blob())


async def do_login(mcp: Any, **overrides: Any) -> dict[str, str]:
	kwargs: dict[str, Any] = dict(
		host=HOST, port=PORT, https=HTTPS, login_path=LOGIN_PATH, verify_path=VERIFY_PATH,
		username=USERNAME, password=PASSWORD, security="low",
	)
	kwargs.update(overrides)
	return await login(mcp, **kwargs)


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
		mcp = successful_mcp()
		await do_login(mcp)
		self.assertEqual(len(mcp.calls), 3)
		get_name, get_args = mcp.calls[0]
		post_name, post_args = mcp.calls[1]
		verify_name, verify_args = mcp.calls[2]
		self.assertEqual((get_name, post_name, verify_name), ("send_http1_request",) * 3)
		self.assertTrue(get_args["content"].startswith(f"GET {LOGIN_PATH} HTTP/1.1"))
		self.assertTrue(post_args["content"].startswith(f"POST {LOGIN_PATH} HTTP/1.1"))
		self.assertTrue(verify_args["content"].startswith(f"GET {VERIFY_PATH} HTTP/1.1"))
		for field in ("username=admin", "password=password", "user_token=c59ab5ffcb1aca213dd7e92a0a718d56", "Login=Login"):
			self.assertIn(field, post_args["content"], post_args["content"])
		self.assertEqual((post_args["targetHostname"], post_args["targetPort"], post_args["usesHttps"]), (HOST, PORT, HTTPS))

	async def test_get_and_post_already_carry_the_desired_security_cookie(self) -> None:
		"""Not just the cookies returned for later use: DVWA treats a missing/mismatched security
		cookie as a reason to reset the session mid-flow, which invalidates the user_token this
		flow just read and makes the login fail - so the GET and POST need it too."""
		mcp = successful_mcp()
		await do_login(mcp, security="high")
		get_content = mcp.calls[0][1]["content"]
		post_content = mcp.calls[1][1]["content"]
		self.assertIn("Cookie: security=high", get_content)
		self.assertIn("Cookie: PHPSESSID=initial111; security=high", post_content)

	async def test_verify_request_carries_the_resulting_session_cookies(self) -> None:
		mcp = successful_mcp()
		await do_login(mcp, security="low")
		verify_content = mcp.calls[2][1]["content"]
		self.assertIn("Cookie: PHPSESSID=initial111; security=low", verify_content)

	async def test_login_target_not_on_the_allowlist_stops_the_run_and_sends_nothing(self) -> None:
		"""A misconfigured login target is a config mistake: it must raise, not be caught and
		skipped, and nothing may reach the (would-be) wrong host first."""
		mcp = successful_mcp()
		with patch.object(config, "ALLOWED_HOSTS", ["some-other-host.test:4280"]):
			with self.assertRaisesRegex(AllowlistError, r"127\.0\.0\.1:4280 is not on the allowed-hosts list"):
				await do_login(mcp)
		self.assertEqual(mcp.calls, [], "no request may be sent when the login target is not allowed")

	async def test_post_carries_the_gets_initial_session_cookie(self) -> None:
		mcp = FakeMcp(get_response_blob(cookie="PHPSESSID=initial111"), post_response_blob(), authenticated_verify_blob())
		await do_login(mcp)
		self.assertIn("Cookie: PHPSESSID=initial111", mcp.calls[1][1]["content"])

	async def test_result_cookies_prefer_a_fresh_session_id_from_the_post(self) -> None:
		mcp = FakeMcp(
			get_response_blob(cookie="PHPSESSID=initial111"),
			post_response_blob(set_cookie="PHPSESSID=rotated222"),
			authenticated_verify_blob(),
		)
		cookies = await do_login(mcp, security="high")
		self.assertEqual(cookies, {"PHPSESSID": "rotated222", "security": "high"})

	async def test_falls_back_to_the_gets_session_id_when_the_post_sets_none(self) -> None:
		mcp = FakeMcp(get_response_blob(cookie="PHPSESSID=initial111"), post_response_blob(), authenticated_verify_blob())
		cookies = await do_login(mcp)
		self.assertEqual(cookies, {"PHPSESSID": "initial111", "security": "low"})

	async def test_no_http_response_on_the_login_page_is_a_clear_error(self) -> None:
		mcp = FakeMcp(burp_result("HttpRequestResponse{httpRequest=GET /login.php HTTP/1.1\r\n\r\n, "
			"httpResponse=null, messageAnnotations=Annotations{comment='', highlightColor=NONE}}"))
		with self.assertRaisesRegex(DvwaAuthError, "no HTTP response"):
			await do_login(mcp)

	async def test_missing_session_cookie_on_the_login_page_is_a_clear_error(self) -> None:
		blob = burp_result(
			f"HttpRequestResponse{{httpRequest=GET /login.php HTTP/1.1\r\n\r\n, httpResponse=HTTP/1.1 200 OK\r\n\r\n{LOGIN_FORM_HTML}, "
			"messageAnnotations=Annotations{comment='', highlightColor=NONE}}"
		)
		mcp = FakeMcp(blob)
		with self.assertRaisesRegex(DvwaAuthError, "PHPSESSID"):
			await do_login(mcp)


class VerificationTests(unittest.IsolatedAsyncioTestCase):
	"""The acceptance cases for the post-login verification step."""

	async def test_a_real_protected_page_passes_verification(self) -> None:
		mcp = successful_mcp()
		cookies = await do_login(mcp)
		self.assertEqual(cookies["PHPSESSID"], "initial111")
		self.assertEqual(len(mcp.calls), 3, "all three requests (get, post, verify) must have been sent")

	async def test_redirect_back_to_login_php_raises_and_stops(self) -> None:
		mcp = FakeMcp(get_response_blob(), post_response_blob(), redirect_to_login_verify_blob())
		with self.assertRaisesRegex(DvwaAuthError, "did not actually authenticate"):
			await do_login(mcp)

	async def test_a_200_that_is_itself_the_login_page_also_raises(self) -> None:
		"""Safety net: some failure modes return 200 with the login form, no redirect at all."""
		mcp = FakeMcp(get_response_blob(), post_response_blob(), login_page_200_verify_blob())
		with self.assertRaisesRegex(DvwaAuthError, "did not actually authenticate"):
			await do_login(mcp)

	async def test_no_response_to_the_verify_request_is_its_own_clear_error(self) -> None:
		mcp = FakeMcp(get_response_blob(), post_response_blob(), no_response_verify_blob())
		with self.assertRaisesRegex(DvwaAuthError, "no HTTP response.*verification"):
			await do_login(mcp)

	async def test_error_message_hints_at_setup_php_and_credentials(self) -> None:
		mcp = FakeMcp(get_response_blob(), post_response_blob(), redirect_to_login_verify_blob())
		with self.assertRaisesRegex(DvwaAuthError, "setup.php"):
			await do_login(mcp)

	async def test_verify_request_is_itself_checked_against_the_allowlist(self) -> None:
		"""One assert_allowed() call, at the top of login(), covers all three requests since they
		share the same (host, port) - confirmed here by checking nothing is sent at all."""
		mcp = successful_mcp()
		with patch.object(config, "ALLOWED_HOSTS", []):
			with self.assertRaises(AllowlistError):
				await do_login(mcp)
		self.assertEqual(mcp.calls, [])


def task_with_setup(setup: dict[str, Any] | None) -> Task:
	return Task(id="t", prompt="p", complexity="L1", setup=setup)


async def do_establish(mcp: Any, task: Task | None, **overrides: Any) -> dict[str, str]:
	kwargs: dict[str, Any] = dict(
		host=HOST, port=PORT, https=HTTPS, login_path=LOGIN_PATH, verify_path=VERIFY_PATH,
		username=USERNAME, password=PASSWORD, fallback_cookies={},
	)
	kwargs.update(overrides)
	return await establish_session(mcp, task, **kwargs)


class DesiredSecurityTests(unittest.TestCase):
	def test_tasks_own_setup_wins(self) -> None:
		self.assertEqual(desired_security(task_with_setup({"dvwa_security": "high"}), {"security": "low"}), "high")

	def test_falls_back_to_the_fallback_cookies_security(self) -> None:
		self.assertEqual(desired_security(task_with_setup(None), {"security": "medium"}), "medium")
		self.assertEqual(desired_security(None, {"security": "medium"}), "medium")

	def test_falls_back_to_low_when_nothing_says_otherwise(self) -> None:
		self.assertEqual(desired_security(task_with_setup(None), {}), "low")
		self.assertEqual(desired_security(None, {}), "low")


class EstablishSessionTests(unittest.IsolatedAsyncioTestCase):
	async def test_every_run_logs_in_even_with_no_task_or_setup(self) -> None:
		mcp = successful_mcp()
		cookies = await do_establish(mcp, None)
		self.assertEqual(len(mcp.calls), 3, "no task at all must still perform the real login+verify")
		self.assertEqual(cookies["security"], "low")

	async def test_logs_in_and_uses_the_tasks_security_level(self) -> None:
		mcp = successful_mcp()
		cookies = await do_establish(mcp, task_with_setup({"dvwa_security": "high"}))
		self.assertEqual(cookies["security"], "high")
		self.assertEqual(len(mcp.calls), 3)

	async def test_falls_back_to_the_fallback_cookies_security_when_the_task_has_none(self) -> None:
		mcp = successful_mcp()
		cookies = await do_establish(mcp, task_with_setup(None), fallback_cookies={"security": "medium"})
		self.assertEqual(cookies["security"], "medium")

	async def test_establish_session_also_stops_the_run_for_a_disallowed_login_target(self) -> None:
		mcp = successful_mcp()
		with patch.object(config, "ALLOWED_HOSTS", ["some-other-host.test"]):
			with self.assertRaises(AllowlistError):
				await do_establish(mcp, task_with_setup({"dvwa_security": "low"}))
		self.assertEqual(mcp.calls, [])

	async def test_establish_session_propagates_a_failed_verification(self) -> None:
		mcp = FakeMcp(get_response_blob(), post_response_blob(), redirect_to_login_verify_blob())
		with self.assertRaisesRegex(DvwaAuthError, "did not actually authenticate"):
			await do_establish(mcp, task_with_setup({"dvwa_security": "low"}))


if __name__ == "__main__":
	unittest.main()
