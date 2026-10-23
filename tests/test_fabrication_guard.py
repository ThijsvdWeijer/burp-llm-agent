"""Tests for src/fabrication_guard.py: flagging concrete claims no tool result backs up (item 8)."""

from __future__ import annotations

import unittest

from src.fabrication_guard import check, correction_message, extract_claim_spans, find_ungrounded


class ExtractionTests(unittest.TestCase):
	def test_backtick_and_quoted_spans_are_found(self) -> None:
		text = 'The password is `secret1` and the user is "administrator".'
		self.assertEqual(set(extract_claim_spans(text, min_length=6)), {"secret1", "administrator"})

	def test_short_spans_below_the_minimum_are_ignored(self) -> None:
		self.assertEqual(extract_claim_spans('value is "ab"', min_length=6), [])

	def test_markdown_table_cells_are_found_and_separators_are_not(self) -> None:
		table = "| user | password |\n| --- | --- |\n| admin1 | hunter22 |\n"
		spans = extract_claim_spans(table, min_length=6)
		self.assertIn("admin1", spans)
		self.assertIn("hunter22", spans)
		self.assertNotIn("---", spans)

	def test_plain_prose_with_no_quotes_or_tables_yields_no_spans(self) -> None:
		self.assertEqual(extract_claim_spans("I was unable to log in with these credentials.", 6), [])


class GroundingTests(unittest.TestCase):
	def test_a_span_present_in_evidence_is_not_ungrounded(self) -> None:
		self.assertEqual(find_ungrounded(["admin1"], "the server returned admin1 as the user"), [])

	def test_matching_is_case_insensitive(self) -> None:
		self.assertEqual(find_ungrounded(["Admin1"], "...admin1..."), [])

	def test_a_span_absent_from_evidence_is_ungrounded(self) -> None:
		self.assertEqual(find_ungrounded(["hunter22"], "the server returned nothing useful"), ["hunter22"])


class CheckTests(unittest.TestCase):
	def test_fabricated_table_with_no_evidence_is_flagged(self) -> None:
		answer = "Found credentials:\n| user | password |\n| admin1 | hunter22 |\n"
		result = check(answer, evidence="")
		self.assertTrue(result.flagged)
		self.assertIn("admin1", result.ungrounded)

	def test_answer_quoting_only_what_a_tool_result_actually_contained_is_not_flagged(self) -> None:
		evidence = "HTTP/1.1 200 OK\r\n\r\nuid=33(www-data) gid=33(www-data)"
		answer = "The command injection returned `uid=33(www-data)`."
		result = check(answer, evidence)
		self.assertFalse(result.flagged)

	def test_an_answer_with_no_concrete_spans_is_never_flagged(self) -> None:
		result = check("I could not confirm this vulnerability.", evidence="")
		self.assertFalse(result.flagged)

	def test_correction_message_names_the_ungrounded_spans(self) -> None:
		result = check("`hunter22` was the password.", evidence="")
		message = correction_message(result)
		self.assertIn("hunter22", message)
		self.assertIn("Never invent", message)


if __name__ == "__main__":
	unittest.main()
