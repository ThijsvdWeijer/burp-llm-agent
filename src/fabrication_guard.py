"""Catch a final answer that presents concrete data no tool result in this task actually contained.

The observed failure this guards against: the model presented a table of usernames/passwords as
a finding when no tool call in the task ever returned any such data - it was invented, not
extracted. Prompt wording alone ("report only what tool results show") did not stop this, so this
module adds a mechanism-level check: before a tool-less final answer is accepted, any concrete,
quoted-looking span it asserts must appear somewhere in this task's actual tool results, or it is
flagged (and, in "block" mode, rejected back to the model instead of returned to the tester).

Deliberately narrow, to keep false positives rare in a security tool (blocking a true finding is
its own kind of harm): it only looks at spans the model itself set apart as a concrete value -
quoted/code-fenced text and markdown-table cells - not ordinary prose, which would flag constantly
on legitimate paraphrasing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

import config

_TABLE_ROW_RE = re.compile(r"^\s*\|(.+)\|\s*$", re.MULTILINE)
_TABLE_SEPARATOR_CELL_RE = re.compile(r"^[-:\s]*$")


def _quoted_spans(text: str, min_length: int) -> list[str]:
	pattern = re.compile(r"`([^`\n]{%d,200})`|\"([^\"\n]{%d,200})\"" % (min_length, min_length))
	return [group for match in pattern.finditer(text) for group in match.groups() if group]


def _table_cell_spans(text: str, min_length: int) -> list[str]:
	spans = []
	for row in _TABLE_ROW_RE.finditer(text):
		for cell in row.group(1).split("|"):
			cell = cell.strip()
			if len(cell) >= min_length and not _TABLE_SEPARATOR_CELL_RE.match(cell):
				spans.append(cell)
	return spans


def extract_claim_spans(text: str, min_length: int | None = None) -> list[str]:
	"""Concrete-looking spans the model set apart as a value: quoted/code text, table cells."""
	min_length = config.ANTI_FABRICATION_MIN_SPAN if min_length is None else min_length
	return _quoted_spans(text, min_length) + _table_cell_spans(text, min_length)


def find_ungrounded(spans: list[str], evidence: str) -> list[str]:
	"""Spans that do not appear (case-insensitively) anywhere in this task's tool-result text."""
	evidence_lower = evidence.lower()
	return [span for span in spans if span.lower() not in evidence_lower]


@dataclass
class FabricationCheck:
	spans_checked: list[str]
	ungrounded: list[str]

	@property
	def flagged(self) -> bool:
		return bool(self.ungrounded)


def check(answer: str, evidence: str) -> FabricationCheck:
	"""Evaluate one tool-less final answer against the evidence accumulated so far this task."""
	spans = extract_claim_spans(answer)
	return FabricationCheck(spans, find_ungrounded(spans, evidence))


def correction_message(result: FabricationCheck) -> str:
	quoted = ", ".join(f"{span!r}" for span in result.ungrounded[:5])
	return (
		f"Your last answer stated specific data ({quoted}) that does not appear in any tool result "
		"from this task. Never invent HTTP responses, data, or findings. Restate your answer using "
		"only what the tool results actually showed, or say plainly that you could not confirm it."
	)
