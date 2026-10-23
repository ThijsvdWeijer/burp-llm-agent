"""Tests for src/response_filter.py: header/body filtering (items 1+5) and status extraction."""

from __future__ import annotations

import unittest
from unittest.mock import patch

import config
from src.response_filter import filter_tool_result_text, response_status, strip_noise_headers_anywhere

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


if __name__ == "__main__":
	unittest.main()
