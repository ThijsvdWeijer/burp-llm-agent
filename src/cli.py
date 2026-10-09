"""Terminal driver: console output, approval prompts, and the interactive chat loop."""

from __future__ import annotations

import asyncio
import json
import re
import signal
from types import SimpleNamespace
from typing import Any

import config
from src.agent import Agent, AgentError
from src.approval import Decision, TurnAborted
from src.llm_client import LLMError
from src.run_logger import json_safe, redact_secrets

CHAT_HELP = "Commands: /history (show conversation), /help, /quit.  Ctrl-C while the model works cancels just that turn."
EMPTY_ANSWER_HINT = (
	"[the model gave no answer] Small models (under ~7B) often fail at tool use. Try a larger model, "
	"fewer tools in config.TOOL_POLICY, or rephrase."
)

# Targets are untrusted: a response can carry ANSI escapes that clear the screen or hide text.
# Strip every control character except tab and newline from anything printed (ESC is 0x1b).
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_state = SimpleNamespace(
	prompting=False,  # waiting on the pentester at an approval prompt
	mid_line=False,  # streamed model text is on the current line
)


def safe(text: str) -> str:
	"""Make untrusted text harmless to print (\\r\\n becomes \\n; other control characters are removed)."""
	return _CONTROL_CHARS.sub("", text.replace("\r\n", "\n").replace("\r", "\n"))


def progress(message: str) -> None:
	"""Print one status line, cut to config.PROGRESS_PREVIEW_CHARS."""
	limit = config.PROGRESS_PREVIEW_CHARS
	text = message if len(message) <= limit else message[:limit] + "... (truncated)"
	print(("\n" if _state.mid_line else "") + f"[agent] {safe(text)}", flush=True)
	_state.mid_line = False


def stream_token(text: str) -> None:
	"""Print model text the moment it arrives, so a slow model is visibly working."""
	print(safe(text), end="", flush=True)
	_state.mid_line = not text.endswith("\n")


class CliApprover:
	"""Show the exact call that would run and ask the pentester: yes, no, or abort the turn."""

	async def review(self, name: str, arguments: dict[str, Any]) -> Decision:
		print(f"\n--- Model wants to run: {name} ---")
		for key, value in arguments.items():  # shown in full: nothing may be hidden at approval time
			text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
			if "\n" in safe(text):
				print(f"{safe(key)}:\n" + "\n".join("    " + line for line in safe(text).split("\n")))
			else:
				print(f"{safe(key)}: {safe(text)}")
		_state.prompting = True
		try:
			answer = (await asyncio.to_thread(input, "Approve? [y/N/a=abort this turn] ")).strip().lower()
			if answer in {"a", "abort"}:
				raise TurnAborted()
			if answer in {"y", "yes"}:
				return Decision(True)
			reason = (await asyncio.to_thread(input, "Reason for the model (optional): ")).strip()
			return Decision(False, reason)
		finally:
			_state.prompting = False


def print_history(messages: list[Any]) -> None:
	"""Print the conversation so far (system prompt excluded, secrets redacted)."""
	for message in json_safe(redact_secrets(messages))[1:]:
		role = message["role"]
		for call in message.get("tool_calls") or []:
			print(f"[model -> tool] {call['function']['name']} {safe(json.dumps(call['function']['arguments'], ensure_ascii=False))}")
		if message.get("content"):
			print(f"[{role}] {safe(message['content'])}")


async def _run_turn(agent: Agent, text: str) -> str | None:
	"""Run one turn; Ctrl-C cancels just this turn. None means it was cancelled or aborted."""
	loop = asyncio.get_running_loop()
	task = asyncio.ensure_future(agent.run_turn(text))
	cancelled_by_user = False

	def on_interrupt() -> None:
		nonlocal cancelled_by_user
		if _state.prompting:
			print("\n[agent] answer the approval prompt (a = abort this turn)", flush=True)
		else:
			cancelled_by_user = True
			task.cancel()

	try:
		loop.add_signal_handler(signal.SIGINT, on_interrupt)
	except NotImplementedError:  # platforms without loop signal handlers: no per-turn cancel
		pass
	try:
		return await task
	except TurnAborted:
		print("\n[aborted] this turn was discarded")
	except asyncio.CancelledError:
		if not cancelled_by_user:
			raise
		print("\n[cancelled] this turn was discarded")
	finally:
		try:
			loop.remove_signal_handler(signal.SIGINT)
		except NotImplementedError:
			pass
	return None


async def chat(agent: Agent) -> None:
	"""Read pentester messages until /quit or EOF; the model's answer streams in as it is written."""
	print(f"Chat with {agent.llm.model}. In scope: {agent.scope.describe()}. {CHAT_HELP}")
	while True:
		try:
			text = (await asyncio.to_thread(input, "\nyou> ")).strip()
		except EOFError:
			return
		if text in {"/quit", "/exit"}:
			return
		if text == "/help":
			print(CHAT_HELP)
		elif text == "/history":
			print_history(agent.messages)
		elif text:
			print("\nmodel> ", end="", flush=True)
			_state.mid_line = True
			try:
				answer = await _run_turn(agent, text)
			except (AgentError, LLMError) as error:
				print(f"\n[stopped] {error}")
				continue
			if answer is not None:
				print()
				if not answer.strip():
					print(EMPTY_ANSWER_HINT)
