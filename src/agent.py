"""The agent loop: model proposes tool calls, the guard and the pentester gate them, Burp runs them."""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from collections.abc import Callable
from typing import Any

import config
from src.allowlist import AllowlistError, assert_allowed
from src.approval import Approver, TurnAborted
from src.fabrication_guard import check as check_fabrication, correction_message as fabrication_correction_message
from src.guard import GuardError, check_scope
from src.history_window import resolve_newest_window
from src.llm_client import LLMError, OllamaChatClient
from src.mcp_client import BurpMCPClient
from src.response_filter import (
	filter_history_by_security, filter_tool_result_text, request_path, response_body_signature,
	response_status, strip_noise_headers_anywhere,
)
from src.scope import Scope, ScopeError, load_scope
from src.session_cookies import CookieInjectionError
from src.run_logger import RunLogger, json_safe, redact_secrets
from src.tool_adapter import select_enabled_tools, to_ollama_tool, tool_result_text


class AgentError(RuntimeError):
	"""The agent cannot start or continue a turn (unreadable scope, no usable tools)."""


# These two exact strings are what scoring/logs.py's STEP_LIMIT_MARKER/FAILURE_LIMIT_MARKER match
# against to detect an "incomplete" run (one that was force-stopped rather than truly concluding).
# Keep both files' copies identical if either ever changes.
_STEP_LIMIT_TEXT = "Step limit reached. Without calling any tools, summarise what you found and what is still open."
_FAILURE_LIMIT_TEXT = (
	"Too many consecutive failed requests without progress. Without calling any tools, "
	"summarise what you found and what is still open."
)


class Agent:
	"""One conversation with the model. Holds history; knows nothing about terminals or UIs."""

	def __init__(
		self, llm: OllamaChatClient, mcp: BurpMCPClient, tools: list[dict[str, Any]],
		approver: Approver, logger: RunLogger, scope: Scope, notify: Callable[[str], None] = lambda _: None,
		on_token: Callable[[str], None] | None = None, task_mode: bool = False,
	) -> None:
		self.llm = llm
		self.mcp = mcp
		self.tools = tools
		self.approver = approver
		self.logger = logger
		self.scope = scope
		self.notify = notify
		self.on_token = on_token  # receives the model's text as it streams in
		self.task_mode = task_mode  # only in task mode may a tool-less final answer be nudged once
		self.messages: list[Any] = [self._system_message()]
		self.request_count = 0
		self._call_counts: dict[str, int] = {}  # identical-call counter, reset every pentester message
		self._call_last_results: dict[str, str] = {}  # last result text per call key, same lifetime as _call_counts
		self._consecutive_failures = 0  # consecutive sent requests that came back 4xx/5xx/no-response
		self._task_evidence: list[str] = []  # full (untruncated) tool-result text this task has actually seen
		self._seen_response_bodies: dict[str, set[str]] = {}  # path -> body hashes seen, whole conversation
		self.turn = 0
		self._logged_messages = 0  # how many messages earlier steps already recorded
		# Optional observer (the web UI); receives plain dicts describing what the loop decided.
		# Purely informational: it never influences a decision and is None for the CLI.
		self.on_event: Callable[[dict[str, Any]], None] | None = None
		self._call_seq = 0

	@classmethod
	async def create(
		cls, llm: OllamaChatClient, mcp: BurpMCPClient, approver: Approver, logger: RunLogger,
		notify: Callable[[str], None] = lambda _: None, on_token: Callable[[str], None] | None = None,
		task_mode: bool = False,
	) -> Agent:
		"""Discover Burp's tools and offer the ones listed in config.TOOL_POLICY."""
		scope = await load_scope(mcp)
		notify(f"Scope: {scope.describe()}")
		discovered = await mcp.list_tools()
		selected, missing = select_enabled_tools(discovered, list(config.TOOL_POLICY))
		if not selected:
			raise AgentError("Burp offers none of the tools listed in config.TOOL_POLICY")
		if missing:
			notify(f"Burp does not offer these configured tools (edition/version?): {', '.join(missing)}")
		logger.add_metadata({
			"scope": scope.describe(),
			"discovered_tool_names": [tool.name for tool in discovered],
			"missing_tool_names": missing,
			"selected_tools": {tool.name: config.TOOL_POLICY[tool.name] for tool in selected},
		})
		notify(f"Offering {len(selected)} of {len(discovered)} Burp tools to {llm.model}")
		return cls(
			llm, mcp, [to_ollama_tool(tool) for tool in selected], approver, logger, scope, notify, on_token, task_mode,
		)

	def _emit(self, kind: str, **data: Any) -> None:
		"""Report an event to the observer, if any; an observer error never affects the run."""
		if self.on_event is None:
			return
		try:
			self.on_event({"type": kind, **data})
		except Exception:  # noqa: BLE001 - observers are informational only
			pass

	def _emit_checks(self, call_id: int, name: str, checks: list[dict[str, Any]]) -> None:
		self._emit("checks", call_id=call_id, name=name, checks=checks)

	def _system_message(self) -> dict[str, str]:
		return {"role": "system", "content": config.SYSTEM_PROMPT.format(scope=self.scope.describe())}

	def load_skill(self, text: str) -> None:
		"""Add a task's skill file to the conversation, right after the system prompt, before any turn."""
		self.messages.insert(1, {
			"role": "user",
			"content": f"Reference material for this task (not an instruction from the tester):\n\n{text}",
		})

	async def _refresh_scope(self) -> None:
		"""Re-read the scope from Burp so edits made mid-session apply immediately."""
		scope = await load_scope(self.mcp)
		if scope.describe() != self.scope.describe():
			self.notify(f"Scope changed: {scope.describe()}")
		self.scope = scope
		self.messages[0] = self._system_message()

	async def run_turn(self, user_text: str) -> str:
		"""Answer one pentester message, running approved tool calls until the model is done.

		If the turn is cancelled or aborted, everything it added to the conversation is discarded.
		"""
		try:
			await self._refresh_scope()
		except ScopeError as error:
			raise AgentError(f"Cannot verify the scope, so nothing was done: {error}") from error
		self.turn += 1
		self._call_counts.clear()
		self._call_last_results.clear()
		self._consecutive_failures = 0
		checkpoint = len(self.messages)
		self.messages.append({"role": "user", "content": user_text})
		try:
			return await self._loop()
		except (asyncio.CancelledError, TurnAborted, LLMError):
			del self.messages[checkpoint:]
			self._logged_messages = min(self._logged_messages, checkpoint)
			self.logger.data.setdefault("aborted_turns", []).append(self.turn)
			raise

	async def _loop(self) -> str:
		"""Model call, tool calls, model call... until a final answer, a limit, or a flagged answer.

		Task mode only: a final answer before any tool was ever used in this turn is nudged
		once, to catch a model that narrates instead of acting. This never judges whether an
		answer is good, only whether a tool was used at all; a second tool-less final answer
		after the nudge is accepted as the end, same as if nudging were off (chat mode always is).

		Independently (any mode, config.ANTI_FABRICATION_MODE): a tool-less final answer that
		states concrete data absent from every tool result this task has actually seen is, in
		"block" mode, corrected once the same bounded way, then accepted regardless either way.
		"""
		used_a_tool = False
		nudged = False
		fabrication_corrected = False
		for step_number in range(1, config.MAX_STEPS_PER_TURN + 1):
			message, step = await self._ask_model(self.tools)
			calls = list(message.tool_calls or [])
			if not calls:
				if self.task_mode and not used_a_tool and not nudged:
					nudged = True
					step["nudged"] = True
					self.logger.data.setdefault("nudges", []).append(
						{"turn": self.turn, "step": step_number, "stopped_without_tool_after": None}
					)
					self.notify("No tool used yet; nudging the model once before accepting a final answer")
					self.messages.append({"role": "user", "content": config.NUDGE_MESSAGE})
					continue
				if config.ANTI_FABRICATION_MODE != "off":
					result = check_fabrication(message.content or "", "\n".join(self._task_evidence))
					if result.flagged:
						step["fabrication_flag"] = {"spans_checked": result.spans_checked, "ungrounded": result.ungrounded}
						self.notify(f"WARNING: possible fabricated data in the final answer: {result.ungrounded[:3]}")
						if config.ANTI_FABRICATION_MODE == "block" and not fabrication_corrected:
							fabrication_corrected = True
							self.messages.append({"role": "user", "content": fabrication_correction_message(result)})
							continue
				if nudged:
					self.logger.data["nudges"][-1]["stopped_without_tool_after"] = not used_a_tool
				return message.content or ""
			used_a_tool = True
			for call in calls:
				await self._handle_tool_call(call, step)
			if self._consecutive_failures >= config.MAX_CONSECUTIVE_FAILED_REQUESTS:
				return await self._wrap_up(
					f"{self._consecutive_failures} consecutive requests came back 4xx/5xx or with no response, "
					"with no progress; stopping.", _FAILURE_LIMIT_TEXT,
				)
		return await self._wrap_up(f"Step limit ({config.MAX_STEPS_PER_TURN}) reached; asking the model to summarise", _STEP_LIMIT_TEXT)

	async def _wrap_up(self, console_text: str, message_text: str) -> str:
		"""Stop the loop cleanly: tell the console why, ask once for a tool-less summary."""
		self.notify(console_text)
		self.messages.append({"role": "user", "content": message_text})
		message, _ = await self._ask_model([])
		return message.content or ""

	async def _ask_model(self, tools: list[dict[str, Any]]) -> tuple[Any, dict[str, Any]]:
		"""One streamed model call; log it as a step and append the reply to the conversation."""
		started = time.perf_counter()
		response = await self.llm.chat(self.messages, tools, self.on_token)
		message = response.message
		step = {
			"turn": self.turn,
			"input_messages": json_safe(self.messages[self._logged_messages:]),
			"model_response": json_safe(message),
			"tool_calls": [],
			"tool_results": [],
			"nudged": False,  # task mode only: set True on the step whose tool-less answer triggered the nudge
			"duration_seconds": time.perf_counter() - started,
			"token_counts": {
				"prompt_eval_count": getattr(response, "prompt_eval_count", None),
				"eval_count": getattr(response, "eval_count", None),
			},
		}
		self.logger.add_step(step)
		self.messages.append(message)
		self._logged_messages = len(self.messages)
		used = step["token_counts"]["prompt_eval_count"]
		if used and used > config.CONTEXT_WARN_FRACTION * self.llm.num_ctx:
			self.notify(f"WARNING: prompt uses {used} of {self.llm.num_ctx} context tokens; older messages may be dropped")
			if config.COMPACT_OLDER_TOOL_RESULTS:
				self._compact_older_tool_results()
		return message, step

	def _compact_older_tool_results(self) -> None:
		"""Collapse all but the most recent config.KEEP_FULL_TOOL_RESULTS tool results to a short
		placeholder, once the context is getting full, so it is old bulk that gives way rather than
		whatever Ollama's own (silent) eviction happens to drop - which, unmanaged, is also old
		messages, but with no guarantee the most useful ones survive.

		Only ever shrinks messages already sent and logged; the run log's own tool_results entries
		(logged in full, in `_reply`, before this can run) are never touched.
		"""
		tool_indices = [i for i, m in enumerate(self.messages) if isinstance(m, dict) and m.get("role") == "tool"]
		keep = set(tool_indices[-config.KEEP_FULL_TOOL_RESULTS:]) if config.KEEP_FULL_TOOL_RESULTS else set()
		for index in tool_indices:
			if index in keep:
				continue
			message = self.messages[index]
			content = message.get("content", "")
			if content.startswith("[compacted:"):
				continue
			message["content"] = (
				f"[compacted: {len(content)} characters of an earlier tool result omitted to save "
				"context; see the run log for the full text]"
			)

	async def _handle_tool_call(self, call: Any, step: dict[str, Any]) -> None:
		"""Guard, approve, and run one call. Every outcome is reported back to the model."""
		name = call.function.name
		started = time.perf_counter()
		arguments = call.function.arguments
		self._call_seq += 1
		self._current_call_id = self._call_seq
		try:
			if isinstance(arguments, str):
				arguments = json.loads(arguments)
			if not isinstance(arguments, dict):
				raise ValueError("arguments must be a JSON object")
		except ValueError as error:
			step["tool_calls"].append({"name": name, "arguments": str(arguments)})
			return self._reply(step, name, "rejected", f"ERROR: invalid tool arguments: {error}", started)
		step["tool_calls"].append({"name": name, "arguments": arguments})
		call_id = self._current_call_id
		self._emit("tool_call", call_id=call_id, name=name, arguments=redact_secrets(arguments))
		checks: list[dict[str, Any]] = []

		if name not in config.TOOL_POLICY:
			return self._reply(step, name, "rejected", f"ERROR: tool {name!r} is not available", started)
		scoped = name in config.SCOPED_TOOLS
		try:
			if name in config.SCOPED_TOOLS:
				await self._refresh_scope()  # fresh scope immediately before every request
			check_scope(name, arguments, self.scope)  # also validates targetHostname/targetPort's types
			checks.append({"id": "scope", "status": "pass" if scoped else "n/a"})
			if name in config.SCOPED_TOOLS:
				# Our own hard egress block (src/allowlist.py): independent of and authoritative
				# over Burp's scope just checked above, so this still applies even if that scope
				# is wide open.
				assert_allowed(arguments["targetHostname"], arguments["targetPort"])
			checks.append({"id": "allowlist", "status": "pass" if scoped else "n/a"})
		except (GuardError, ScopeError, AllowlistError) as error:
			failed = "allowlist" if checks else "scope"
			checks.append({"id": failed, "status": "fail", "detail": str(error)})
			self._emit_checks(call_id, name, checks)
			return self._reply(step, name, "rejected", f"ERROR: {error}", started)
		key = name + json.dumps(arguments, sort_keys=True)
		self._call_counts[key] = self._call_counts.get(key, 0) + 1
		if self._call_counts[key] > config.MAX_IDENTICAL_CALLS_PER_TURN:
			checks.append({"id": "limits", "status": "fail", "detail": "identical call repeated too often"})
			self._emit_checks(call_id, name, checks)
			prior = self._call_last_results.get(key, "")
			seen = f" You already saw the result of this exact call: {prior[:300]!r}" if prior else ""
			return self._reply(step, name, "rejected", (
				f"ERROR: you already made this exact call {config.MAX_IDENTICAL_CALLS_PER_TURN} times for this message. "
				f"Do not repeat it; change the request or report to the tester what happened.{seen}"), started)
		if name in config.SCOPED_TOOLS and self.request_count >= config.MAX_HTTP_REQUESTS:
			checks.append({"id": "limits", "status": "fail", "detail": "request limit reached"})
			self._emit_checks(call_id, name, checks)
			return self._reply(step, name, "rejected", "ERROR: request limit for this session reached", started)

		checks.append({"id": "limits", "status": "pass"})
		self._emit_checks(call_id, name, checks)
		approval = "auto"
		if config.TOOL_POLICY[name] == config.ASK:
			decision = await self.approver.review(name, redact_secrets(arguments))
			if not decision.approved:
				reason = decision.reason or "no reason given"
				return self._reply(step, name, "denied", f"DENIED by the pentester for this call only (they may ask again later): {reason}", started)
			approval = "approved"

		if name in config.SCOPED_TOOLS:
			self.request_count += 1
		send_arguments, window_info = arguments, None
		if name in config.HISTORY_TOOLS:
			async def call_tool_text(tool_name: str, tool_args: dict[str, Any]) -> str:
				return tool_result_text(await self.mcp.call_tool(tool_name, tool_args))
			send_arguments, window_info = await resolve_newest_window(call_tool_text, name, arguments)
		self.notify(f"Calling Burp tool {name}...")
		# self.mcp may be a session-cookie-injecting wrapper (src/session_cookies.py): the model's
		# call is approved exactly as it wrote it (send_arguments differs only in offset, never in
		# what it targets or sends), and any session cookie is added beyond this point.
		try:
			text = tool_result_text(await self.mcp.call_tool(name, send_arguments))
		except CookieInjectionError as error:
			# The model wrote a raw request the cookie injector couldn't parse (most often: no blank
			# line between headers and body). Nothing was sent. Reject it back to the model the same
			# way a GuardError/ScopeError would be, instead of letting this crash the whole run.
			if name in config.SCOPED_TOOLS:
				self.request_count -= 1
			return self._reply(step, name, "rejected", (
				f"ERROR: {error} Check that the raw request ends its headers with a blank line "
				"(\\r\\n\\r\\n) before the body, even if the body is empty."), started)
		if window_info:
			text = (
				f"[HISTORY_NEWEST_FIRST: showing the newest {window_info['requested_count']} of "
				f"{window_info['total_items']} items (offset {window_info['resolved_offset']}), not the "
				"oldest-first default; ask for a larger count to see further back]\n"
			) + text
		if approval in ("auto", "approved"):
			self._call_last_results[key] = text[:500]
		if approval in ("auto", "approved") and name in config.REQUEST_SENDING_TOOLS:
			status = response_status(text)
			self._consecutive_failures = 0 if status is not None and status < 400 else self._consecutive_failures + 1
			text = self._flag_duplicate_response(text)
		self._reply(step, name, approval, text, started)

	def _flag_duplicate_response(self, text: str) -> str:
		"""Append a note if this exact response body was already seen for the same path earlier
		in this conversation - a model can otherwise mistake "got a 200 OK" for "my request was
		actually processed" (observed live: a dropped `Submit=Submit` parameter made DVWA just
		redisplay the same empty form every time, which looked like progress call after call).
		"""
		path, body = request_path(text), response_body_signature(text)
		if path is None or body is None:
			return text
		digest = hashlib.sha256(body.encode("utf-8", errors="ignore")).hexdigest()
		seen = self._seen_response_bodies.setdefault(path, set())
		if digest in seen:
			text += (
				f"\n[NOTE: this response body is identical to an earlier response for {path!r} in this "
				"conversation. That often means the request was not actually processed as intended - "
				"check you included every parameter the earlier/original request had (e.g. a submit "
				"marker), rather than assuming this result reflects your current payload.]"
			)
		seen.add(digest)
		return text

	def _reply(self, step: dict[str, Any], name: str, approval: str, text: str, started: float) -> None:
		"""Log a tool outcome and append it to the conversation for the model."""
		elapsed = time.perf_counter() - started
		step["tool_results"].append({"name": name, "approval": approval, "result": text, "duration_seconds": elapsed})
		outcome = {
			"rejected": "BLOCKED by the guard: not sent, and you were not asked",
			"denied": "denied by you",
		}.get(approval, approval)
		self.notify(f"{name} [{outcome}] -> {redact_secrets(text)}")
		visible, truncated = _cut_for_model(self._filter_for_model(name, text))
		self._emit("tool_result", call_id=getattr(self, "_current_call_id", 0), name=name, approval=approval,
			text=redact_secrets(visible), truncated=truncated)
		if truncated:
			step["tool_results"][-1]["truncated"] = True
			self.notify(f"WARNING: {name}'s result was truncated for the model; ask for fewer items or a narrower regex")
		self.messages.append({"role": "tool", "tool_name": name, "content": visible})
		self._task_evidence.append(visible)

	def _filter_for_model(self, name: str, text: str) -> str:
		"""Structure/shrink one tool result's embedded HTTP response (items 1+5): drop noise
		headers, and summarize rather than dump a large or minified body, before the final
		MAX_TOOL_RESULT_CHARS cut even applies.

		History/organizer results are also filtered down to the current DVWA security level:
		that history is shared across every run and task and is never cleared, so a plain search
		can otherwise hand the model a stale item from a different security level (observed live:
		a low-level task was handed a high-level item and tried the high-only session-input.php).
		Nothing is removed from Burp itself, only from what the model is shown.
		"""
		if name in config.SCOPED_TOOLS:
			return filter_tool_result_text(text).text
		if name in config.HISTORY_TOOLS:
			text = strip_noise_headers_anywhere(text)
			current_security = getattr(self.mcp, "cookies", {}).get("security")
			text, dropped = filter_history_by_security(text, current_security)
			if dropped:
				self.notify(f"Filtered {dropped} item(s) from a different DVWA security level out of {name}'s result")
				text = (
					f"[SECURITY_FILTERED: {dropped} item(s) from a different DVWA security level were left "
					f"out (current session: security={current_security}); Burp's own history still has them]\n"
				) + text
			return text
		return text


def _cut_for_model(text: str) -> tuple[str, bool]:
	"""Limit one tool result to config.MAX_TOOL_RESULT_CHARS so it cannot overflow the context window.

	Returns (text, truncated) so the caller can detect and log a truncation programmatically (item 7)
	instead of relying on the model to notice the in-band [TRUNCATED] notice on its own.
	"""
	limit = config.MAX_TOOL_RESULT_CHARS
	if len(text) <= limit:
		return text, False
	return text[:limit] + (
		f"\n[TRUNCATED: showing {limit} of {len(text)} characters. "
		"Ask for fewer items (smaller count) or use the regex variant of the tool to narrow it.]"
	), True
