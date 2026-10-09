"""Convert between Burp MCP tools/results and Ollama's formats."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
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
	"""Wrap one discovered MCP tool in Ollama's function-tool format."""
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
