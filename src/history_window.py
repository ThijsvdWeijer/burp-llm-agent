"""Make a paginated Burp history/organizer read default to the newest items, not the oldest.

Burp's own tools (get_proxy_http_history, get_organizer_items, their _regex variants, the proxy
websocket history, and get_scanner_issues) page oldest-first: offset 0 is the OLDEST item
(docs/mcp_client.md §4, verified against a live Burp instance). A model that asks for "recent
traffic" with no reason to know this will naturally pass offset=0 and see the oldest items in
whatever history Burp happens to be holding - which, on a long-running Burp instance, can be a
previous day's unrelated session. It then concludes "no relevant traffic" having never seen the
operator's actual recent requests.

This module does not change Burp. It finds the true item count for one history call by binary
search (cheap: each probe asks for a single item) and rewrites `offset` so the same `count` lands
on the newest items instead, whenever the model's call did not explicitly ask for a non-zero
offset (which is treated as deliberate paging and left alone).
"""

from __future__ import annotations

from typing import Any, Awaitable, Callable

import config

CallTool = Callable[[str, dict[str, Any]], Awaitable[Any]]


def _is_end_of_items(result_text: str) -> bool:
	return result_text.strip() == "Reached end of items"


async def _total_count(call_tool: CallTool, name: str, probe_args: dict[str, Any]) -> int:
	"""Binary search the smallest offset at which Burp reports no more items: that is the total."""

	async def has_item(offset: int) -> bool:
		arguments = {**probe_args, "count": 1, "offset": offset}
		text = await call_tool(name, arguments)
		return not _is_end_of_items(text)

	if not await has_item(0):
		return 0
	low, high = 0, 1
	while high < config.HISTORY_MAX_PROBE_OFFSET and await has_item(high):
		low, high = high, high * 2
	# Invariant going in: offset `low` has an item, offset `high` does not (or we hit the cap).
	while high - low > 1:
		mid = (low + high) // 2
		if await has_item(mid):
			low = mid
		else:
			high = mid
	return low + 1  # `low` was the last valid (0-based) offset, so the count is low + 1


async def resolve_newest_window(
	call_tool: CallTool, name: str, arguments: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any] | None]:
	"""Rewrite `arguments["offset"]` to land on the newest items, if this call qualifies.

	Returns (possibly-rewritten arguments, info-dict-or-None). `call_tool` is awaited with
	(name, arguments) and must return the *text* of the result (the caller's own tool_result_text
	pipeline); it is used here only for the small count=1 probe calls, never with the model's
	real `count`, so the probes themselves stay cheap regardless of how big the final read is.
	"""
	if not config.HISTORY_NEWEST_FIRST or name not in config.HISTORY_TOOLS:
		return arguments, None
	if arguments.get("offset", 0) != 0:
		return arguments, None  # the model asked to page somewhere specific; respect that
	requested_count = arguments.get("count")
	if not isinstance(requested_count, int) or requested_count <= 0:
		return arguments, None  # let Burp reject a malformed count itself, same as today
	probe_args = {key: value for key, value in arguments.items() if key not in ("count", "offset")}
	total = await _total_count(call_tool, name, probe_args)
	new_offset = max(0, total - requested_count)
	info = {"total_items": total, "requested_count": requested_count, "resolved_offset": new_offset}
	return {**arguments, "offset": new_offset}, info
