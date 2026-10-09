"""The pentester's yes/no decision on a proposed tool call. How it is asked lives in the driver."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol


class TurnAborted(Exception):
	"""The pentester abandoned the current turn; the agent discards everything it added."""


@dataclass(frozen=True)
class Decision:
	"""Outcome of one approval request; `reason` is fed back to the model on denial."""

	approved: bool
	reason: str = ""


class Approver(Protocol):
	"""Anything that can decide on a call: a terminal prompt, a web UI, a Burp tab."""

	async def review(self, name: str, arguments: dict[str, Any]) -> Decision: ...


class AutoApprover:
	"""Approve everything; for unattended benchmark runs only (main.py --auto-approve)."""

	async def review(self, name: str, arguments: dict[str, Any]) -> Decision:
		return Decision(True)
