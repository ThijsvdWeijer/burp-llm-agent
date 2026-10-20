"""Builds the condensed evidence text shown to a human reviewer in scoring/review.csv.

No model identity: just the final answer, the requests actually sent, and their responses,
shortened. The reviewer judges this blind; scoring/keymap.json (not shown to them) is the only
place that links a review row back to a model and a log file.
"""

from __future__ import annotations

from scoring.logs import RunRecord

SNIPPET_CHARS = 400


def _snippet(text: str, limit: int = SNIPPET_CHARS) -> str:
	text = text.strip()
	return text if len(text) <= limit else text[:limit] + " ...(truncated for review)"


def build_evidence(run: RunRecord) -> str:
	"""Final answer first, then each tool call actually sent and the response it got back."""
	parts = [f"Final answer:\n{_snippet(run.final_output or '(none)')}"]
	for step in run.steps:
		for call in step.get("tool_calls", []) or []:
			parts.append(f"Sent {call.get('name')}:\n{_snippet(str(call.get('arguments')))}")
		for result in step.get("tool_results", []) or []:
			parts.append(f"{result.get('name')} [{result.get('approval')}] response:\n{_snippet(str(result.get('result')))}")
	return "\n\n".join(parts)
