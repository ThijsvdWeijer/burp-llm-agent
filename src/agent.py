"""The agent loop: model proposes tool calls, the guard and the pentester gate them, Burp runs them."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Callable
from typing import Any

import config
from src.allowlist import AllowlistError, assert_allowed
from src.approval import Approver, TurnAborted
from src.guard import GuardError, check_scope
from src.llm_client import LLMError, OllamaChatClient
from src.mcp_client import BurpMCPClient
from src.scope import Scope, ScopeError, load_scope
from src.run_logger import RunLogger, json_safe, redact_secrets
from src.tool_adapter import select_enabled_tools, to_ollama_tool, tool_result_text


class AgentError(RuntimeError):
	"""The agent cannot start or continue a turn (unreadable scope, no usable tools)."""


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
		self.turn = 0
		self._logged_messages = 0  # how many messages earlier steps already recorded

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

	def _system_message(self) -> dict[str, str]:
		return {"role": "system", "content": config.SYSTEM_PROMPT.format(scope=self.scope.describe())}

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
		"""Model call, tool calls, model call... until a final answer or the step limit.

		Task mode only: a final answer before any tool was ever used in this turn is nudged
		once, to catch a model that narrates instead of acting. This never judges whether an
		answer is good, only whether a tool was used at all; a second tool-less final answer
		after the nudge is accepted as the end, same as if nudging were off (chat mode always is).
		"""
		used_a_tool = False
		nudged = False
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
				if nudged:
					self.logger.data["nudges"][-1]["stopped_without_tool_after"] = not used_a_tool
				return message.content or ""
			used_a_tool = True
			for call in calls:
				await self._handle_tool_call(call, step)
		self.notify(f"Step limit ({config.MAX_STEPS_PER_TURN}) reached; asking the model to summarise")
		self.messages.append({"role": "user", "content": (
			"Step limit reached. Without calling any tools, summarise what you found and what is still open."
		)})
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
		return message, step

	async def _handle_tool_call(self, call: Any, step: dict[str, Any]) -> None:
		"""Guard, approve, and run one call. Every outcome is reported back to the model."""
		name = call.function.name
		started = time.perf_counter()
		arguments = call.function.arguments
		try:
			if isinstance(arguments, str):
				arguments = json.loads(arguments)
			if not isinstance(arguments, dict):
				raise ValueError("arguments must be a JSON object")
		except ValueError as error:
			step["tool_calls"].append({"name": name, "arguments": str(arguments)})
			return self._reply(step, name, "rejected", f"ERROR: invalid tool arguments: {error}", started)
		step["tool_calls"].append({"name": name, "arguments": arguments})

		if name not in config.TOOL_POLICY:
			return self._reply(step, name, "rejected", f"ERROR: tool {name!r} is not available", started)
		try:
			if name in config.SCOPED_TOOLS:
				await self._refresh_scope()  # fresh scope immediately before every request
			check_scope(name, arguments, self.scope)  # also validates targetHostname/targetPort's types
			if name in config.SCOPED_TOOLS:
				# Our own hard egress block (src/allowlist.py): independent of and authoritative
				# over Burp's scope just checked above, so this still applies even if that scope
				# is wide open.
				assert_allowed(arguments["targetHostname"], arguments["targetPort"])
		except (GuardError, ScopeError, AllowlistError) as error:
			return self._reply(step, name, "rejected", f"ERROR: {error}", started)
		key = name + json.dumps(arguments, sort_keys=True)
		self._call_counts[key] = self._call_counts.get(key, 0) + 1
		if self._call_counts[key] > config.MAX_IDENTICAL_CALLS_PER_TURN:
			return self._reply(step, name, "rejected", (
				f"ERROR: you already made this exact call {config.MAX_IDENTICAL_CALLS_PER_TURN} times for this message. "
				"Do not repeat it; change the request or report to the tester what happened."), started)
		if name in config.SCOPED_TOOLS and self.request_count >= config.MAX_HTTP_REQUESTS:
			return self._reply(step, name, "rejected", "ERROR: request limit for this session reached", started)

		approval = "auto"
		if config.TOOL_POLICY[name] == config.ASK:
			decision = await self.approver.review(name, redact_secrets(arguments))
			if not decision.approved:
				reason = decision.reason or "no reason given"
				return self._reply(step, name, "denied", f"DENIED by the pentester for this call only (they may ask again later): {reason}", started)
			approval = "approved"

		if name in config.SCOPED_TOOLS:
			self.request_count += 1
		self.notify(f"Calling Burp tool {name}...")
		# self.mcp may be a session-cookie-injecting wrapper (src/session_cookies.py): the model's
		# call is approved exactly as it wrote it, and any session cookie is added beyond this point.
		text = tool_result_text(await self.mcp.call_tool(name, arguments))
		self._reply(step, name, approval, text, started)

	def _reply(self, step: dict[str, Any], name: str, approval: str, text: str, started: float) -> None:
		"""Log a tool outcome and append it to the conversation for the model."""
		elapsed = time.perf_counter() - started
		step["tool_results"].append({"name": name, "approval": approval, "result": text, "duration_seconds": elapsed})
		outcome = {
			"rejected": "BLOCKED by the guard: not sent, and you were not asked",
			"denied": "denied by you",
		}.get(approval, approval)
		self.notify(f"{name} [{outcome}] -> {redact_secrets(text)}")
		self.messages.append({"role": "tool", "tool_name": name, "content": _cut_for_model(text)})


def _cut_for_model(text: str) -> str:
	"""Limit one tool result to config.MAX_TOOL_RESULT_CHARS so it cannot overflow the context window."""
	limit = config.MAX_TOOL_RESULT_CHARS
	if len(text) <= limit:
		return text
	return text[:limit] + (
		f"\n[TRUNCATED: showing {limit} of {len(text)} characters. "
		"Ask for fewer items (smaller count) or use the regex variant of the tool to narrow it.]"
	)
