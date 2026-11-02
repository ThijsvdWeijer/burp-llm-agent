"""Convert between Burp MCP tools/results and the model clients' wire formats (Ollama, OpenAI)."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from types import SimpleNamespace
from typing import Any


def _json_value(value: Any) -> Any:
	"""Convert SDK schema objects and nested values to JSON-compatible data."""
	if hasattr(value, "model_dump"):
		return value.model_dump(mode="json")
	if isinstance(value, Mapping):
		return {str(key): _json_value(item) for key, item in value.items()}
	if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
		return [_json_value(item) for item in value]
	return value


def _input_schema(tool: Any) -> dict[str, Any]:
	"""Read an MCP tool schema across SDK attribute spellings (input_schema / inputSchema)."""
	schema = getattr(tool, "input_schema", None)
	if schema is None:
		schema = getattr(tool, "inputSchema", None)
	parsed = _json_value(schema) if schema is not None else {"type": "object", "properties": {}}
	if not isinstance(parsed, dict):
		raise TypeError(f"MCP input schema for {tool.name!r} must be an object")
	return parsed
 

def to_ollama_tool(tool: Any) -> dict[str, Any]:
	"""Wrap one discovered MCP tool in Ollama's function-tool format.

	This happens to be identical to OpenAI's function-calling tool format, so Agent.create()'s
	one call to this (building self.tools) serves both OllamaChatClient and OpenAIChatClient -
	no separate to_openai_tool() is needed.
	"""
	return {
		"type": "function",
		"function": { 
			"name": tool.name,
			"description": tool.description or "",
			"parameters": _input_schema(tool),
		},
	}


def select_enabled_tools(tools: list[Any], enabled_names: Sequence[str]) -> tuple[list[Any], list[str]]:
	"""Keep the enabled names Burp offers, in the given order; also return the names it lacks.

	Burp Pro and Community expose different tools, so a missing tool is reported, not fatal.
	"""
	tools_by_name = {tool.name: tool for tool in tools}
	selected = [tools_by_name[name] for name in enabled_names if name in tools_by_name]
	return selected, [name for name in enabled_names if name not in tools_by_name]


NO_RESPONSE_NOTE = (
	"\nNOTE: Burp received NO response (httpResponse=null). The request did not complete: "
	"the target is unreachable or timed out. Do not report success."
)


def tool_result_text(result: Any) -> str:
	"""Flatten an MCP tool result to the plain text the model should see."""
	content = getattr(result, "content", None)
	if content is None:
		return json.dumps(_json_value(result), ensure_ascii=False)
	text = "\n".join(part.text for part in content if hasattr(part, "text"))
	structured = getattr(result, "structuredContent", None) or getattr(result, "structured_content", None)
	if not text and structured is not None:  # a server may send only structured data
		text = json.dumps(_json_value(structured), separators=(",", ":"), ensure_ascii=False)
	if not text:
		text = "Tool executed successfully (no text content returned)"
	if getattr(result, "isError", False) or getattr(result, "is_error", False):
		return "ERROR: " + text
	if "httpResponse=null" in text:
		text += NO_RESPONSE_NOTE
	return text


def to_openai_messages(messages: Sequence[Any]) -> list[dict[str, Any]]:
	"""Convert the agent loop's internal history to OpenAI's /chat/completions wire format.

	The internal history (src/agent.py) is a mix of plain dicts (system/user/tool turns) and
	assistant Message-like objects (role/content/tool_calls attributes - ollama.Message or
	OpenAIChatClient's own SimpleNamespace). Neither tracks a tool_call id, so one is
	synthesized here, positionally: a tool-role reply always comes right after the assistant
	message whose tool_calls it answers, in the same order the model issued them (agent.py
	always builds the history that way), so matching them up by position is exact.
	"""
	converted: list[dict[str, Any]] = []
	pending_ids: list[str] = []
	for entry in messages:
		if isinstance(entry, dict):
			role = entry.get("role")
			if role == "tool":
				call_id = pending_ids.pop(0) if pending_ids else "call_0"
				converted.append({"role": "tool", "tool_call_id": call_id, "content": entry.get("content") or ""})
			else:
				converted.append({"role": role, "content": entry.get("content") or ""})
			continue
		calls = list(getattr(entry, "tool_calls", None) or [])
		out: dict[str, Any] = {
			"role": getattr(entry, "role", None) or "assistant",
			"content": getattr(entry, "content", None) or "",
		}
		if calls:
			ids = [f"call_{index}" for index in range(len(calls))]
			out["tool_calls"] = [_to_openai_tool_call(call_id, call) for call_id, call in zip(ids, calls)]
			pending_ids = ids
		converted.append(out)
	return converted


def _to_openai_tool_call(call_id: str, call: Any) -> dict[str, Any]:
	arguments = call.function.arguments
	if not isinstance(arguments, str):
		arguments = json.dumps(arguments)
	return {"id": call_id, "type": "function", "function": {"name": call.function.name, "arguments": arguments}}


def parse_openai_tool_call(raw: dict[str, Any]) -> SimpleNamespace:
	"""One OpenAI response tool_calls entry -> the internal {function: {name, arguments}}
	shape agent.py already expects (the same shape Ollama's own tool calls have). `arguments`
	is parsed from its JSON string when valid, left as the raw string otherwise, so agent.py's
	own existing fallback (_handle_tool_call) can reject a genuinely malformed call cleanly
	instead of this raising and crashing the whole run.
	"""
	function = raw.get("function") or {}
	arguments = function.get("arguments")
	if isinstance(arguments, str):
		try:
			arguments = json.loads(arguments)
		except ValueError:
			pass
	return SimpleNamespace(function=SimpleNamespace(name=function.get("name"), arguments=arguments))
