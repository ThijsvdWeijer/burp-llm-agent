"""Tests for src/response_filter.py: header/body filtering (items 1+5) and status extraction."""

from __future__ import annotations

import unittest
from unittest.mock import patch

import config
from src.response_filter import (
	filter_history_by_security, filter_tool_result_text, request_path, response_body_signature,
	response_status, strip_noise_headers_anywhere,
)

SETTINGS = {
	"DROPPED_RESPONSE_HEADERS": frozenset({"report-to", "nel", "cf-ray"}),
	"MAX_RESPONSE_BODY_CHARS": 50,
	"SUMMARIZE_CONTENT_TYPES": ("javascript", "css"),
	"SUMMARIZE_SIZE_MULTIPLIER": 5,
	"RESPONSE_SUMMARY_PREVIEW_CHARS": 10,
	"RESPONSE_SUMMARY_URL_HINTS": 5,
}


def envelope(response: str) -> str:
	return f"HttpRequestResponse{{httpRequest=GET / HTTP/1.1\r\n\r\n, httpResponse={response}, messageAnnotations=Annotations{{}}}}"


def envelope_full(request_line: str, response: str) -> str:
	return f"HttpRequestResponse{{httpRequest={request_line} HTTP/1.1\r\n\r\n, httpResponse={response}, messageAnnotations=Annotations{{}}}}"


class FilterTests(unittest.TestCase):
	def setUp(self) -> None:
		patcher = patch.multiple(config, **SETTINGS)
		patcher.start()
		self.addCleanup(patcher.stop)

	def test_noise_headers_are_dropped_small_body_kept_verbatim(self) -> None:
		response = "HTTP/1.1 200 OK\r\nServer: Apache\r\nReport-To: {}\r\nCf-Ray: abc123\r\n\r\nhello"
		outcome = filter_tool_result_text(envelope(response)).text
		self.assertIn("Server: Apache", outcome)
		self.assertNotIn("Report-To", outcome)
		self.assertNotIn("Cf-Ray", outcome)
		self.assertIn("hello", outcome)

	def test_very_large_plain_body_is_summarized_even_without_a_script_content_type(self) -> None:
		body = "A" * 1000  # over MAX_RESPONSE_BODY_CHARS*MULTIPLIER (250): "large" regardless of type
		response = f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{body}"
		outcome = filter_tool_result_text(envelope(response)).text
		self.assertIn("SUMMARIZED", outcome)

	def test_moderately_large_plain_body_is_truncated(self) -> None:
		body = "B" * 100  # over MAX_RESPONSE_BODY_CHARS(50) but under the *5 "large" threshold (250)
		response = f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{body}"
		outcome = filter_tool_result_text(envelope(response)).text
		self.assertIn("TRUNCATED", outcome)
		self.assertNotIn("SUMMARIZED", outcome)

	def test_minified_js_is_summarized_well_under_the_size_multiplier_threshold(self) -> None:
		body = "var x=1;" * 10  # 80 chars: over MAX_RESPONSE_BODY_CHARS(50), far under the *5 "large" threshold
		response = f"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n{body}"
		outcome = filter_tool_result_text(envelope(response)).text
		self.assertIn("SUMMARIZED", outcome)
		self.assertIn("application/javascript", outcome)

	def test_summary_extracts_url_looking_strings(self) -> None:
		body = "var x=1;" * 10 + ' fetch("/api/v2/users") '
		response = f"HTTP/1.1 200 OK\r\nContent-Type: text/css\r\n\r\n{body}"
		outcome = filter_tool_result_text(envelope(response)).text
		self.assertIn("/api/v2/users", outcome)

	def test_null_response_passes_through_unchanged(self) -> None:
		text = envelope("null")
		self.assertEqual(filter_tool_result_text(text).text, text)

	def test_non_envelope_text_passes_through_unchanged(self) -> None:
		text = "Reached end of items"
		self.assertEqual(filter_tool_result_text(text).text, text)

	def test_status_is_read_from_the_envelope(self) -> None:
		self.assertEqual(response_status(envelope("HTTP/1.1 404 Not Found\r\n\r\n")), 404)
		self.assertIsNone(response_status(envelope("null")))
		self.assertIsNone(response_status("not an envelope at all"))

	def test_strip_noise_headers_anywhere_works_on_concatenated_unparsed_text(self) -> None:
		text = "item1: HTTP/1.1 200 OK\r\nCf-Ray: xyz\r\nServer: nginx\r\nitem2: HTTP/1.1 404\r\nNel: {}\r\n"
		cleaned = strip_noise_headers_anywhere(text)
		self.assertNotIn("Cf-Ray", cleaned)
		self.assertNotIn("Nel", cleaned)
		self.assertIn("Server: nginx", cleaned)

	def test_request_path_drops_the_query_string(self) -> None:
		text = envelope_full("GET /vulnerabilities/sqli/?id=1%27+OR+%271%27%3D%271", "HTTP/1.1 200 OK\r\n\r\nbody")
		self.assertEqual(request_path(text), "GET /vulnerabilities/sqli/")

	def test_request_path_is_none_when_unparseable(self) -> None:
		self.assertIsNone(request_path("not an envelope at all"))

	def test_response_body_signature_ignores_headers_but_not_body(self) -> None:
		one = envelope_full("GET /x?id=1", "HTTP/1.1 200 OK\r\nDate: Mon\r\n\r\nsame body")
		two = envelope_full("GET /x?id=2", "HTTP/1.1 200 OK\r\nDate: Tue\r\n\r\nsame body")
		three = envelope_full("GET /x?id=3", "HTTP/1.1 200 OK\r\nDate: Mon\r\n\r\ndifferent body")
		self.assertEqual(response_body_signature(one), response_body_signature(two))
		self.assertNotEqual(response_body_signature(one), response_body_signature(three))

	def test_response_body_signature_is_none_for_a_null_response(self) -> None:
		self.assertIsNone(response_body_signature(envelope("null")))


def history_item(security: str | None) -> str:
	"""One history item, shaped like Burp's real output: a JSON object whose "request" string
	embeds its own escaped \\r\\n (a literal backslash-r-backslash-n, not a real newline)."""
	cookie = "Cookie: PHPSESSID=abc123; security=" + security + "\\r\\n" if security else ""
	request = "GET /vulnerabilities/sqli/ HTTP/1.1\\r\\nHost: x\\r\\n" + cookie + "\\r\\n"
	return '{"request":"' + request + '","response":"HTTP/1.1 200 OK\\r\\n\\r\\nbody"}'


class HistorySecurityFilterTests(unittest.TestCase):
	def test_items_from_a_different_security_level_are_dropped(self) -> None:
		text = "\n\n".join([history_item("high"), history_item("low"), history_item("high")])
		filtered, dropped = filter_history_by_security(text, "low")
		self.assertEqual(dropped, 2)
		self.assertNotIn("security=high", filtered)
		self.assertIn("security=low", filtered)

	def test_items_with_no_security_cookie_are_kept(self) -> None:
		text = "\n\n".join([history_item(None), history_item("high")])
		filtered, dropped = filter_history_by_security(text, "low")
		self.assertEqual(dropped, 1)
		self.assertIn("Host: x", filtered)

	def test_matching_items_are_all_kept_and_nothing_is_dropped(self) -> None:
		text = "\n\n".join([history_item("low"), history_item("low")])
		filtered, dropped = filter_history_by_security(text, "low")
		self.assertEqual(dropped, 0)
		self.assertEqual(filtered, text)

	def test_no_current_security_level_disables_filtering(self) -> None:
		text = "\n\n".join([history_item("high"), history_item("low")])
		filtered, dropped = filter_history_by_security(text, None)
		self.assertEqual((filtered, dropped), (text, 0))

	def test_a_leading_bracket_note_survives_even_if_the_first_item_is_dropped(self) -> None:
		note = "[HISTORY_NEWEST_FIRST: showing the newest 2 of 5 items]\n"
		text = note + "\n\n".join([history_item("high"), history_item("low")])
		filtered, dropped = filter_history_by_security(text, "low")
		self.assertEqual(dropped, 1)
		self.assertTrue(filtered.startswith(note))
		self.assertIn("security=low", filtered)


if __name__ == "__main__":
	unittest.main()
