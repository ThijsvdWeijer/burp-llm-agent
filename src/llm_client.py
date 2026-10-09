"""Single-call Ollama chat-with-tools wrapper; orchestration lives in agent.py."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from types import SimpleNamespace
from typing import Any

from ollama import AsyncClient, Message, ResponseError


class LLMError(RuntimeError):
	"""The model server is unreachable, rejected the request, or the model is unusable."""


class OllamaChatClient:
	"""Hold the model settings and issue one streamed chat completion at a time."""

	def __init__(
		self, *, url: str, model: str, temperature: float, num_ctx: int,
		disable_thinking: bool, seed: int | None = None,
	) -> None:
		self.url = url
		self.model = model
		self.temperature = temperature
		self.num_ctx = num_ctx
		self.disable_thinking = disable_thinking
		self.seed = seed
		self._client = AsyncClient(host=url)

	def describe(self) -> dict[str, Any]:
		"""The effective settings, recorded in every run log (flags may override config)."""
		return {
			"url": self.url, "model": self.model, "temperature": self.temperature,
			"num_ctx": self.num_ctx, "disable_thinking": self.disable_thinking, "seed": self.seed,
		}

	async def check(self) -> None:
		"""Fail early, with a clear message, if the server or model cannot be used for tool calling."""
		try:
			info = await self._client.show(self.model)
		except ConnectionError as error:
			raise LLMError(
				f"Cannot reach Ollama at {self.url}. Is it running, and listening on the network if it is another machine?"
			) from error
		except ResponseError as error:
			installed = ", ".join(m.model for m in (await self._client.list()).models) or "none"
			raise LLMError(
				f"Model {self.model!r} is not available on {self.url} ({error.error}). "
				f"Installed: {installed}. Install one with: ollama pull <name>"
			) from error
		if info.capabilities is not None and "tools" not in info.capabilities:
			raise LLMError(f"Model {self.model!r} does not support tool calling (capabilities: {', '.join(info.capabilities)}).")

	async def chat(
		self, messages: Sequence[Any], tools: list[dict[str, Any]],
		on_token: Callable[[str], None] | None = None,
	) -> Any:
		"""Stream one model response; on_token sees each text chunk as it arrives.

		Returns an object with `.message` (complete assistant Message) and the token counts.
		"""
		options: dict[str, Any] = {"temperature": self.temperature, "num_ctx": self.num_ctx}
		if self.seed is not None:
			options["seed"] = self.seed
		text: list[str] = []
		thinking: list[str] = []
		tool_calls: list[Any] = []
		last = None
		try:
			stream = await self._client.chat(
				model=self.model,
				messages=list(messages),
				tools=tools,
				think=False if self.disable_thinking else None,
				options=options,
				stream=True,
			)
			async for chunk in stream:
				part = chunk.message
				if part.content:
					text.append(part.content)
					if on_token:
						on_token(part.content)
				if getattr(part, "thinking", None):
					thinking.append(part.thinking)
				if part.tool_calls:
					tool_calls.extend(part.tool_calls)
				last = chunk
		except ConnectionError as error:
			raise LLMError(f"Lost the connection to Ollama at {self.url}: {error}") from error
		except ResponseError as error:
			raise LLMError(f"Ollama rejected the request for {self.model!r} (HTTP {error.status_code}): {error.error}") from error
		message = Message(
			role="assistant", content="".join(text), thinking="".join(thinking) or None,
			tool_calls=tool_calls or None,
		)
		return SimpleNamespace(
			message=message,
			prompt_eval_count=getattr(last, "prompt_eval_count", None),
			eval_count=getattr(last, "eval_count", None),
		)
