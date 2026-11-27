"""Turn a proposed tool call into the structured request the pentester reviews in the UI."""

from __future__ import annotations

from typing import Any

import config


def describe_request(name: str, arguments: dict[str, Any], cookies_attached: bool) -> dict[str, Any]:
	"""Method, URL, headers and body of a proposed call, for display only.

	`arguments` are already secret-redacted by the agent. `cookies_attached` is a plain bool: the
	cookie values themselves never reach this module, so they cannot reach the browser.
	"""
	host, port = arguments.get("targetHostname"), arguments.get("targetPort")
	scheme = "https" if arguments.get("usesHttps") else "http"
	base = f"{scheme}://{host}:{port}" if host is not None and port is not None else ""
	view: dict[str, Any] = {"tool": name, "method": None, "url": None, "headers": [], "body": "", "target": base or None}
	if name in config.SCOPED_TOOLS:
		view["session_cookie_attached"] = bool(cookies_attached)
	if "content" in arguments and isinstance(arguments["content"], str):
		head, _, body = arguments["content"].replace("\r\n", "\n").partition("\n\n")
		lines = head.split("\n")
		parts = lines[0].split(" ")
		view["method"] = parts[0] or None
		path = parts[1] if len(parts) > 1 else ""
		view["url"] = base + path if base else path
		view["headers"] = [line.split(":", 1)[0].strip() + ": " + line.split(":", 1)[1].strip()
			for line in lines[1:] if ":" in line]
		view["body"] = body
	elif "pseudoHeaders" in arguments:
		pseudo = arguments.get("pseudoHeaders") or {}
		if isinstance(pseudo, dict):
			view["method"] = pseudo.get(":method")
			view["url"] = base + str(pseudo.get(":path", ""))
		headers = arguments.get("headers") or {}
		if isinstance(headers, dict):
			view["headers"] = [f"{k}: {v}" for k, v in headers.items()]
		view["body"] = str(arguments.get("requestBody") or "")
	return view
