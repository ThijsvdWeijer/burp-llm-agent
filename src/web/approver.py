"""Web implementation of the Approver contract (src/approval.py): resolves when the UI clicks."""

from __future__ import annotations

import asyncio
import itertools
from typing import Any, Callable

from src.approval import Decision
from src.web.requests_view import describe_request


class WebApprover:
	"""Park each proposed action until `resolve()` is called (by the HTTP endpoint).

	It decides nothing and checks nothing: which calls need approval, and which checks already
	ran, is the agent's business. This only changes HOW the yes/no is collected.
	`publish` receives UI events; `context` returns (checks, cookies_attached) for the call
	currently being reviewed.
	"""

	def __init__(
		self, publish: Callable[[dict[str, Any]], None],
		context: Callable[[], tuple[int | None, list[dict[str, Any]], bool]],
	) -> None:
		self._publish = publish
		self._context = context
		self._pending: dict[str, asyncio.Future[Decision]] = {}
		self._ids = itertools.count(1)

	@property
	def pending_ids(self) -> list[str]:
		return [key for key, future in self._pending.items() if not future.done()]

	async def review(self, name: str, arguments: dict[str, Any]) -> Decision:
		approval_id = f"a{next(self._ids)}"
		call_id, checks, cookies_attached = self._context()
		future: asyncio.Future[Decision] = asyncio.get_running_loop().create_future()
		self._pending[approval_id] = future
		self._publish({
			"type": "approval_request", "approval_id": approval_id, "call_id": call_id, "name": name,
			"request": describe_request(name, arguments, cookies_attached), "checks": checks,
		})
		try:
			decision = await future
		finally:
			self._pending.pop(approval_id, None)
		self._publish({
			"type": "approval_resolved", "approval_id": approval_id, "call_id": call_id,
			"approved": decision.approved, "reason": decision.reason,
		})
		return decision

	def resolve(self, approval_id: str, approved: bool, reason: str = "") -> bool:
		"""Settle one pending approval; False if it is unknown or already settled."""
		future = self._pending.get(approval_id)
		if future is None or future.done():
			return False
		future.set_result(Decision(bool(approved), reason or ""))
		return True
