"""Session-cookie injection at the transport boundary (src/session_cookies.py). No network."""

from __future__ import annotations

import unittest
from typing import Any

from src.session_cookies import CookieInjectionError, CookieSessionClient, inject_cookies

HOST, PORT, HTTPS = "127.0.0.1", 4280, False
COOKIES = {"PHPSESSID": "test-session", "security": "low"}


def http1(path: str = "/vulnerabilities/sqli/") -> dict[str, Any]:
	return {
		"content": f"GET {path} HTTP/1.1\r\nHost: {HOST}:{PORT}\r\n\r\n",
		"targetHostname": HOST, "targetPort": PORT, "usesHttps": HTTPS,
	}


class InjectCookiesTests(unittest.TestCase):
	def test_merges_into_http1_without_mutating_the_input(self) -> None:
		args = {**http1(), "content": "GET / HTTP/1.1\r\nCookie: PHPSESSID=old; theme=dark\r\n\r\n"}
		updated = inject_cookies("send_http1_request", args, COOKIES, HOST, PORT, HTTPS)
		self.assertIn("Cookie: PHPSESSID=test-session; theme=dark; security=low", updated["content"])
		self.assertIn("PHPSESSID=old", args["content"], "the original arguments must be untouched")

	def test_adds_a_cookie_header_when_there_is_none(self) -> None:
		updated = inject_cookies("send_http1_request", http1(), COOKIES, HOST, PORT, HTTPS)
		self.assertIn("Cookie: PHPSESSID=test-session; security=low", updated["content"])

	def test_merges_into_http2_header_list(self) -> None:
		args = {"headers": [{"name": "accept", "value": "*/*"}], "targetHostname": HOST, "targetPort": PORT, "usesHttps": HTTPS}
		updated = inject_cookies("send_http2_request", args, COOKIES, HOST, PORT, HTTPS)
		self.assertEqual(updated["headers"][-1], {"name": "cookie", "value": "PHPSESSID=test-session; security=low"})

	def test_requests_to_a_different_host_get_no_cookies(self) -> None:
		other_host = {**http1(), "targetHostname": "example.com"}
		self.assertNotIn("Cookie:", inject_cookies("send_http1_request", other_host, COOKIES, HOST, PORT, HTTPS)["content"])
		other_port = {**http1(), "targetPort": 9999}
		self.assertNotIn("Cookie:", inject_cookies("send_http1_request", other_port, COOKIES, HOST, PORT, HTTPS)["content"])
		other_scheme = {**http1(), "usesHttps": True}
		self.assertNotIn("Cookie:", inject_cookies("send_http1_request", other_scheme, COOKIES, HOST, PORT, HTTPS)["content"])

	def test_no_cookies_configured_is_a_no_op(self) -> None:
		self.assertEqual(inject_cookies("send_http1_request", http1(), {}, HOST, PORT, HTTPS), http1())

	def test_tools_with_no_target_fields_are_left_alone(self) -> None:
		args = {"content": "a b"}
		self.assertEqual(inject_cookies("url_encode", args, COOKIES, HOST, PORT, HTTPS), args)

	def test_malformed_http2_headers_raise_a_clear_error(self) -> None:
		args = {"headers": "not-a-list", "targetHostname": HOST, "targetPort": PORT, "usesHttps": HTTPS}
		with self.assertRaisesRegex(CookieInjectionError, "must be a list"):
			inject_cookies("send_http2_request", args, COOKIES, HOST, PORT, HTTPS)


class CookieSessionClientTests(unittest.IsolatedAsyncioTestCase):
	class FakeMcp:
		def __init__(self) -> None:
			self.calls: list[tuple[str, dict[str, Any]]] = []

		async def list_tools(self) -> list[str]:
			return ["send_http1_request"]

		async def call_tool(self, name: str, arguments: dict[str, Any]) -> str:
			self.calls.append((name, arguments))
			return "ok"

	async def test_wraps_call_tool_and_list_tools_transparently(self) -> None:
		fake = self.FakeMcp()
		client = CookieSessionClient(fake, COOKIES, HOST, PORT, HTTPS)
		self.assertEqual(await client.list_tools(), ["send_http1_request"])
		result = await client.call_tool("send_http1_request", http1())
		self.assertEqual(result, "ok")
		self.assertIn("Cookie: PHPSESSID=test-session; security=low", fake.calls[0][1]["content"])

	async def test_other_host_reaches_the_wrapped_client_unmodified(self) -> None:
		fake = self.FakeMcp()
		client = CookieSessionClient(fake, COOKIES, HOST, PORT, HTTPS)
		other = {**http1(), "targetHostname": "example.com"}
		await client.call_tool("send_http1_request", other)
		self.assertNotIn("Cookie:", fake.calls[0][1]["content"])


if __name__ == "__main__":
	unittest.main()
