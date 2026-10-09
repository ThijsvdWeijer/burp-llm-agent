"""Pure classic-SSE transport for listing and invoking Burp MCP tools."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from typing import Any

from mcp import ClientSession
from mcp.client.sse import sse_client


class MCPTransportError(RuntimeError):
	"""Identify connection and protocol failures at the MCP transport boundary."""


def exception_messages(group: BaseException) -> list[str]:
	"""Flatten Python 3.11+ exception groups into readable messages."""
	if isinstance(group, BaseExceptionGroup):
		return [message for error in group.exceptions for message in exception_messages(error)]
	return [f"{type(group).__name__}: {group}"]


class BurpMCPClient:
	"""Expose only MCP session operations; orchestration stays in the agent."""

	def __init__(self, server_url: str, sse_read_timeout_seconds: float) -> None:
		self.server_url = server_url
		self.sse_read_timeout_seconds = sse_read_timeout_seconds
		self._session: ClientSession | None = None

	@asynccontextmanager
	async def connect(self) -> AsyncIterator[BurpMCPClient]:
		"""Open SSE and initialize the protocol session for the context lifetime."""
		async with AsyncExitStack() as stack:
			try:
				read_stream, write_stream = await stack.enter_async_context(
					sse_client(self.server_url, sse_read_timeout=self.sse_read_timeout_seconds)
				)
				session = await stack.enter_async_context(ClientSession(read_stream, write_stream))
				await session.initialize()
			except* Exception as errors:
				raise MCPTransportError(
					f"Cannot connect to the Burp MCP server at {self.server_url} ({'; '.join(exception_messages(errors))}). "
					"Is Burp running with the MCP Server extension enabled, and is it listening on that address?"
				) from errors
			self._session = session
			try:
				yield self
			finally:
				self._session = None

	async def check(self) -> None:
		"""Fail early, with a clear message, if Burp's MCP server cannot be reached."""
		async with self.connect():
			pass

	@property
	def session(self) -> ClientSession:
		"""Return the connected session or raise a transport-level error."""
		if self._session is None:
			raise MCPTransportError("MCP client is not connected")
		return self._session

	async def list_tools(self) -> list[Any]:
		"""Ask Burp for its current tool catalog without changing its contents."""
		try:
			result = await self.session.list_tools()
		except* Exception as errors:
			messages = "; ".join(exception_messages(errors))
			raise MCPTransportError(f"Listing Burp MCP tools failed: {messages}") from errors
		return list(result.tools)

	async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
		"""Send one named tool call with exactly the provided MCP arguments."""
		try:
			return await self.session.call_tool(name, arguments)
		except* Exception as errors:
			messages = "; ".join(exception_messages(errors))
			raise MCPTransportError(f"Burp MCP tool {name!r} failed: {messages}") from errors
