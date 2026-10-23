"""Shrink and structure one HTTP response before it reaches the model.

Burp hands back responses as raw text (see src/tool_adapter.py's module docstring on the
`HttpRequestResponse{...}` Kotlin toString shape). Left alone, a single large or noisy response
(a minified JS bundle, a page full of tracking headers) can consume most of the model's context
window on its own - that is a harness bug, not a model-quality question, so it is fixed here
rather than left to the model to notice and work around.

This module only reshapes the *response* portion already present in tool-result text; it knows
nothing about which tool produced it and never talks to Burp itself.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

import config

# Matches the one documented envelope shape (src/dvwa_session.py uses the same pattern for the
# same reason): captures everything before/after the httpResponse value so it can be put back
# together unchanged, with only the response text itself filtered.
_ENVELOPE_RE = re.compile(r"^(.*?httpResponse=)(.*)(, messageAnnotations=.*)$", re.DOTALL)

# A response block that isn't HTTP at all (httpResponse=null, or something unparseable) is left
# alone - we only ever filter text that is actually a status line + headers + body.
_STATUS_LINE_RE = re.compile(r"\AHTTP/\S+\s+(\d{3})")
_CONTENT_TYPE_RE = re.compile(r"(?im)^content-type:\s*([^\r\n;]+)")
_STATUS_IN_RESULT_RE = re.compile(r"httpResponse=HTTP/\S+\s+(\d{3})")


def response_status(text: str) -> int | None:
	"""The HTTP status code a request-sending tool's result reports, or None (no response / unreadable)."""
	match = _STATUS_IN_RESULT_RE.search(text)
	return int(match.group(1)) if match else None


@dataclass
class FilterOutcome:
	"""What happened to one response block, for logging/tests; `text` is what the model sees."""

	text: str
	headers_dropped: int = 0
	body_summarized: bool = False
	body_truncated: bool = False


def _split_response(block: str) -> tuple[str, str] | None:
	"""(status-line+headers, body) for one raw HTTP response; None if it doesn't look like one."""
	if not _STATUS_LINE_RE.match(block):
		return None
	for separator in ("\r\n\r\n", "\n\n"):
		if separator in block:
			head, body = block.split(separator, 1)
			return head, body
	return block, ""  # headers with no blank line / body at all (e.g. a bare status line)


def _drop_headers(head: str, dropped_names: frozenset[str]) -> tuple[str, int]:
	"""Remove configured noise headers; keep the status line (first line) untouched."""
	lines = head.splitlines()
	if not lines:
		return head, 0
	status_line, header_lines = lines[0], lines[1:]
	kept = [line for line in header_lines if line.partition(":")[0].strip().lower() not in dropped_names]
	return "\r\n".join([status_line, *kept]), len(header_lines) - len(kept)


def _content_type(head: str) -> str:
	match = _CONTENT_TYPE_RE.search(head)
	return match.group(1).strip().lower() if match else ""


def _looks_summarizable(content_type: str, body_length: int) -> bool:
	"""Minified JS/CSS and any other very large body: a short summary beats a raw dump."""
	if any(marker in content_type for marker in config.SUMMARIZE_CONTENT_TYPES):
		return body_length > config.MAX_RESPONSE_BODY_CHARS
	return body_length > config.MAX_RESPONSE_BODY_CHARS * config.SUMMARIZE_SIZE_MULTIPLIER


def _extract_urlish(body: str, limit: int) -> list[str]:
	"""A few path/URL-looking substrings, as a free hint about what the body contains."""
	seen: list[str] = []
	for match in re.finditer(r"""["'](/[\w\-./%]{2,200}|https?://[\w\-./%:]{4,200})["']""", body):
		candidate = match.group(1)
		if candidate not in seen:
			seen.append(candidate)
		if len(seen) >= limit:
			break
	return seen

def _summarize_body(body: str, content_type: str) -> str:
	preview = body[: config.RESPONSE_SUMMARY_PREVIEW_CHARS]
	hints = _extract_urlish(body, config.RESPONSE_SUMMARY_URL_HINTS)
	lines = [
		f"[BODY SUMMARIZED: content-type={content_type or 'unknown'}, {len(body)} characters, not shown in full "
		"to protect the context window]",
		f"First {len(preview)} characters:\n{preview}",
	]
	if hints:
		lines.append("Path/URL-looking strings found in it: " + ", ".join(hints))
	lines.append(
		"To inspect more of this response, re-send a narrower request (e.g. a Range header) or use the "
		"regex variant of the relevant history/organizer tool to search within it instead of refetching it whole."
	)
	return "\n".join(lines)


def _truncate_body(body: str) -> tuple[str, bool]:
	limit = config.MAX_RESPONSE_BODY_CHARS
	if len(body) <= limit:
		return body, False
	return body[:limit] + f"\n[BODY TRUNCATED: showing {limit} of {len(body)} characters]", True


def filter_response_block(block: str) -> FilterOutcome:
	"""Filter one raw HTTP response's headers/body; pass through unchanged if it isn't one."""
	split = _split_response(block)
	if split is None:
		return FilterOutcome(block)
	head, body = split
	head, dropped = _drop_headers(head, config.DROPPED_RESPONSE_HEADERS)
	content_type = _content_type(head)
	if _looks_summarizable(content_type, len(body)):
		return FilterOutcome(head + "\r\n\r\n" + _summarize_body(body, content_type), dropped, body_summarized=True)
	new_body, truncated = _truncate_body(body)
	return FilterOutcome(head + "\r\n\r\n" + new_body, dropped, body_truncated=truncated)


def filter_tool_result_text(text: str) -> FilterOutcome:
	"""Filter the response embedded in one tool result; everything else passes through unchanged.

	Recognises exactly the `HttpRequestResponse{..., httpResponse=<response>, messageAnnotations=...}`
	envelope (send_http1_request/send_http2_request/create_repeater_tab(_http2) results). Anything
	else (history/organizer dumps, encode/decode helpers, errors) is returned unchanged here; a
	global char budget still applies afterwards (src/agent.py:_cut_for_model).
	"""
	match = _ENVELOPE_RE.match(text)
	if not match:
		return FilterOutcome(text)
	prefix, response, suffix = match.groups()
	outcome = filter_response_block(response)
	return FilterOutcome(prefix + outcome.text + suffix, outcome.headers_dropped, outcome.body_summarized, outcome.body_truncated)


def strip_noise_headers_anywhere(text: str, dropped_names: frozenset[str] | None = None) -> str:
	"""Remove configured noise header *lines* wherever they appear, even inside concatenated,
	unparseable-as-one-envelope text (history/organizer/websocket dumps: several items back to
	back, not a single well-shaped envelope `filter_tool_result_text` can parse structurally).
	"""
	names = dropped_names if dropped_names is not None else config.DROPPED_RESPONSE_HEADERS
	lines = text.splitlines(keepends=True)
	kept = [line for line in lines if line.partition(":")[0].strip().lower() not in names]
	return "".join(kept)
