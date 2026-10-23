"""Tests for src/history_window.py: the newest-first offset resolution (item 9)."""

from __future__ import annotations

import unittest
from unittest.mock import patch

import config
from src.history_window import resolve_newest_window

SETTINGS = {"HISTORY_NEWEST_FIRST": True, "HISTORY_TOOLS": frozenset({"get_proxy_http_history"}), "HISTORY_MAX_PROBE_OFFSET": 10_000}


class FakeHistory:
	"""A tool with `total` items, oldest-first, exactly like Burp's documented behaviour."""

	def __init__(self, total: int) -> None:
		self.total = total
		self.calls: list[dict] = []

	async def call_tool(self, name: str, arguments: dict) -> str:
		self.calls.append(dict(arguments))
		offset = arguments.get("offset", 0)
		if offset >= self.total:
			return "Reached end of items"
		return f"item-at-offset-{offset}"


class HistoryWindowTests(unittest.IsolatedAsyncioTestCase):
	def setUp(self) -> None:
		patcher = patch.multiple(config, **SETTINGS)
		patcher.start()
		self.addCleanup(patcher.stop)

	async def test_offset_zero_is_rewritten_to_the_tail(self) -> None:
		history = FakeHistory(total=34)
		arguments, info = await resolve_newest_window(history.call_tool, "get_proxy_http_history", {"count": 5, "offset": 0})
		self.assertEqual(arguments["offset"], 29)  # 34 - 5: the newest 5 of 34
		self.assertEqual(info, {"total_items": 34, "requested_count": 5, "resolved_offset": 29})

	async def test_empty_history_resolves_to_offset_zero(self) -> None:
		history = FakeHistory(total=0)
		arguments, info = await resolve_newest_window(history.call_tool, "get_proxy_http_history", {"count": 5, "offset": 0})
		self.assertEqual((arguments["offset"], info["total_items"]), (0, 0))

	async def test_requested_count_bigger_than_total_resolves_to_offset_zero(self) -> None:
		history = FakeHistory(total=3)
		arguments, info = await resolve_newest_window(history.call_tool, "get_proxy_http_history", {"count": 100, "offset": 0})
		self.assertEqual((arguments["offset"], info["total_items"]), (0, 3))

	async def test_an_explicit_nonzero_offset_is_left_alone(self) -> None:
		history = FakeHistory(total=34)
		arguments, info = await resolve_newest_window(history.call_tool, "get_proxy_http_history", {"count": 5, "offset": 2})
		self.assertEqual((arguments, info), ({"count": 5, "offset": 2}, None))
		self.assertEqual(history.calls, [])  # no probing at all: nothing was rewritten

	async def test_tools_not_in_history_tools_are_left_alone(self) -> None:
		history = FakeHistory(total=34)
		arguments, info = await resolve_newest_window(history.call_tool, "send_http1_request", {"count": 5, "offset": 0})
		self.assertEqual((arguments, info), ({"count": 5, "offset": 0}, None))

	async def test_feature_flag_off_leaves_everything_alone(self) -> None:
		history = FakeHistory(total=34)
		with patch.object(config, "HISTORY_NEWEST_FIRST", False):
			arguments, info = await resolve_newest_window(history.call_tool, "get_proxy_http_history", {"count": 5, "offset": 0})
		self.assertEqual((arguments, info), ({"count": 5, "offset": 0}, None))

	async def test_regex_variant_keeps_its_own_arguments_during_probing(self) -> None:
		with patch.object(config, "HISTORY_TOOLS", frozenset({"get_proxy_http_history_regex"})):
			history = FakeHistory(total=10)
			arguments, info = await resolve_newest_window(
				history.call_tool, "get_proxy_http_history_regex", {"count": 2, "offset": 0, "regex": "admin"},
			)
		self.assertEqual(arguments, {"count": 2, "offset": 8, "regex": "admin"})
		self.assertTrue(all(call.get("regex") == "admin" for call in history.calls))

	async def test_large_totals_resolve_with_a_bounded_number_of_probes(self) -> None:
		history = FakeHistory(total=9000)
		arguments, info = await resolve_newest_window(history.call_tool, "get_proxy_http_history", {"count": 10, "offset": 0})
		self.assertEqual(arguments["offset"], 8990)
		self.assertLess(len(history.calls), 40)  # exponential + binary search, not a linear scan


if __name__ == "__main__":
	unittest.main()
