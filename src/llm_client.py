"""Single-call chat-with-tools wrappers (Ollama, OpenAI-compatible); orchestration lives in agent.py.

Both clients share one contract - agent.py and main.py only ever touch `.model`, `.num_ctx`,
`.describe()`, `.check()`, and `.chat(messages, tools, on_token)` - so either can be handed to
Agent.create() and the agent loop itself never needs to know which one it got.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from types import SimpleNamespace
from typing import Any

import httpx
from ollama import AsyncClient, Message, ResponseError

from src.tool_adapter import parse_openai_tool_call, to_openai_messages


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


# A minimal, harmless tool used only by check() to confirm the endpoint actually honours
# tool_choice="auto" for a tools-enabled request; its name/description are deliberately boring.
_CHECK_TOOL = {
	"type": "function",
	"function": {
		"name": "ping",
		"description": "Reply by calling this tool with no arguments.",
		"parameters": {"type": "object", "properties": {}},
	},
}


class OpenAIChatClient:
	"""Hold the model settings and issue one chat-with-tools call against an OpenAI-compatible
	/chat/completions endpoint (e.g. a self-hosted model served behind that API shape).
	"""

	def __init__(
		self, *, base_url: str, api_key: str, model: str, temperature: float,
		max_output_tokens: int, num_ctx: int, seed: int | None = None,
		transport: httpx.BaseTransport | None = None,
	) -> None:
		self.base_url = base_url.rstrip("/")
		self.api_key = api_key
		self.model = model
		self.temperature = temperature
		self.max_output_tokens = max_output_tokens
		self.num_ctx = num_ctx
		self.seed = seed
		self._client = httpx.AsyncClient(
			base_url=self.base_url,
			headers={"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"},
			timeout=httpx.Timeout(connect=10.0, write=30.0, pool=10.0, read=600.0),
			transport=transport,  # tests only; None lets httpx open a real connection
		)

	def describe(self) -> dict[str, Any]:
		"""The effective settings, recorded in every run log (flags may override config)."""
		return {
			"base_url": self.base_url, "model": self.model, "temperature": self.temperature,
			"max_output_tokens": self.max_output_tokens, "seed": self.seed,
		}

	async def check(self) -> None:
		"""Fail early, with a clear message, if the endpoint, the model, or tool-calling itself
		cannot be used; mirrors OllamaChatClient.check()'s role in main.py's pre-flight.
		"""
		try:
			listing = await self._client.get("/models")
		except httpx.RequestError as error:
			raise LLMError(f"Cannot reach the OpenAI-compatible endpoint at {self.base_url}: {error}") from error
		if listing.status_code in (401, 403):
			raise LLMError(f"The endpoint at {self.base_url} rejected the configured API key (HTTP {listing.status_code}).")
		if listing.status_code >= 400:
			raise LLMError(f"GET {self.base_url}/models returned HTTP {listing.status_code}: {listing.text[:300]}")
		available = {entry.get("id") for entry in (listing.json().get("data") or []) if isinstance(entry, dict)}
		if self.model not in available:
			raise LLMError(
				f"Model {self.model!r} is not available on {self.base_url}. "
				f"Available: {', '.join(sorted(filter(None, available))) or 'none'}"
			)
		try:
			probe = await self._client.post("/chat/completions", json={
				"model": self.model,
				"messages": [{"role": "user", "content": "Call the ping tool."}],
				"tools": [_CHECK_TOOL],
				"tool_choice": "auto",
				"max_tokens": 32,
			})
		except httpx.RequestError as error:
			raise LLMError(f"Lost the connection to {self.base_url} while checking tool-calling support: {error}") from error
		if probe.status_code in (401, 403):
			raise LLMError(f"The endpoint at {self.base_url} rejected the configured API key (HTTP {probe.status_code}).")
		if probe.status_code >= 400:
			raise LLMError(
				f"Model {self.model!r} at {self.base_url} does not support tool calling "
				f"(a tools-enabled request got HTTP {probe.status_code}): {probe.text[:300]}"
			)
		probe_message = (probe.json().get("choices") or [{}])[0].get("message") or {}
		called = bool(probe_message.get("tool_calls"))
		print(
			f"[llm check] {self.base_url} accepts tool-calling requests; the dummy-tool probe "
			f"{'did' if called else 'did NOT'} call it - {'a good sign the model will drive the agent.' if called else 'the endpoint accepts tools, but this model may rarely use them.'}"
		)

	async def chat(
		self, messages: Sequence[Any], tools: list[dict[str, Any]],
		on_token: Callable[[str], None] | None = None,
	) -> Any:
		"""One non-streamed chat-with-tools call. Returns an object with `.message`
		(SimpleNamespace with role/content/tool_calls, matching OllamaChatClient's shape) and
		the token counts.
		"""
		body: dict[str, Any] = {
			"model": self.model,
			"messages": to_openai_messages(messages),
			"temperature": self.temperature,
			"max_tokens": self.max_output_tokens,
		}
		if tools:
			body["tools"] = tools
			body["tool_choice"] = "auto"
		if self.seed is not None:
			body["seed"] = self.seed  # best-effort: not every OpenAI-compatible server honours this
		try:
			response = await self._client.post("/chat/completions", json=body)
		except httpx.RequestError as error:
			raise LLMError(f"Lost the connection to {self.base_url}: {error}") from error
		if response.status_code >= 400:
			raise LLMError(f"The endpoint rejected the request for {self.model!r} (HTTP {response.status_code}): {response.text[:500]}")
		data = response.json()
		choice = (data.get("choices") or [{}])[0]
		reply = choice.get("message") or {}
		content = reply.get("content") or ""
		if on_token and content:
			on_token(content)  # not streamed: the full text arrives as a single chunk
		tool_calls = [parse_openai_tool_call(raw) for raw in reply.get("tool_calls") or []]
		message = SimpleNamespace(role="assistant", content=content, thinking=None, tool_calls=tool_calls or None)
		usage = data.get("usage") or {}
		return SimpleNamespace(
			message=message,
			prompt_eval_count=usage.get("prompt_tokens"),
			eval_count=usage.get("completion_tokens"),
		)
