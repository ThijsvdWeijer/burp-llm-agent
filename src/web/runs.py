"""Run sessions for the web UI: drive the existing Agent, stream events, collect approvals.

This mirrors main.run_once (same login, same CookieSessionClient, same Agent.create, same
RunLogger/log format) without touching it. The agent applies every check itself; nothing here
can skip or reorder them. Limits requested by the UI can only be tightened, never raised.
"""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import time
import uuid
from argparse import Namespace
from collections.abc import AsyncIterator, Iterator
from dataclasses import asdict
from typing import Any

import config
from src.agent import Agent, AgentError
from src.approval import TurnAborted
from src.llm_client import LLMError
from src.allowlist import AllowlistError, assert_allowed
from src.dvwa_session import desired_security, establish_session
from src.mcp_client import BurpMCPClient, exception_messages
from src.run_logger import RunLogger, redact_secrets
from src.session_cookies import CookieSessionClient
from src.tasks import Task, load_task, read_skill
from src.web import library, projects, skills
from src.web.approver import WebApprover

# request field -> (config attribute it may only tighten, minimum)
LIMIT_FIELDS = {
	"max_steps": "MAX_STEPS_PER_TURN",
	"max_http_requests": "MAX_HTTP_REQUESTS",
	"max_identical_calls": "MAX_IDENTICAL_CALLS_PER_TURN",
	"max_failures": "MAX_CONSECUTIVE_FAILED_REQUESTS",
}
MAX_RUN_COUNT = 20
MAX_EVENTS = 50000


class StartError(ValueError):
	"""The start request is invalid (unknown task/target, or it tries to raise a limit)."""


def target_allowed(target: dict[str, Any]) -> bool:
	"""Would the egress allowlist let this target through? (information for the UI only)"""
	try:
		assert_allowed(target["host"], target["port"])
		return True
	except AllowlistError:
		return False


def resolve_limits(requested: dict[str, Any]) -> dict[str, int]:
	"""The effective limits: config's values, tightened by the request. Raising one is an error."""
	limits: dict[str, int] = {}
	for field, attribute in LIMIT_FIELDS.items():
		ceiling = getattr(config, attribute)
		value = requested.get(field)
		if value is None:
			limits[attribute] = ceiling
			continue
		if isinstance(value, bool) or not isinstance(value, int) or value < 1:
			raise StartError(f"{field} must be a positive integer")
		if value > ceiling:
			raise StartError(f"{field}={value} exceeds the configured limit {ceiling}; the web UI can only tighten limits")
		limits[attribute] = value
	return limits


@contextlib.contextmanager
def applied_limits(limits: dict[str, Any]) -> Iterator[None]:
	"""Apply a session's settings (tightened limits and, for a project, its allowlist) to config
	for its duration, then restore."""
	saved = {key: getattr(config, key) for key in limits}
	for key, value in limits.items():
		setattr(config, key, value)
	try:
		yield
	finally:
		for key, value in saved.items():
			setattr(config, key, value)


class RunSession:
	"""One start request: `run_count` sequential runs sharing an event stream."""

	def __init__(self, session_id: str, request: dict[str, Any]) -> None:
		self.id = session_id
		self.request = request
		self.events: list[dict[str, Any]] = []
		self.status = "starting"  # starting | running | finished | error | stopped
		self.log_ids: list[str] = []
		self.task: asyncio.Task[None] | None = None
		self._subscribers: set[asyncio.Queue[dict[str, Any] | None]] = set()
		self._seq = itertools.count(1)
		self._cookies: dict[str, str] = {}  # NEVER serialised; only its presence is reported
		self._host_port: tuple[str, int] | None = None
		self._call_id: int | None = None
		self._checks: dict[int, list[dict[str, Any]]] = {}
		self.approver = WebApprover(self.publish, self._approval_context)
		self.skill: skills.Skill | None = None  # chosen in the web UI; replaces the task's own skill
		self.inputs: dict[str, str] | None = None  # what the pentester filled in (library tasks)

	# ── event stream ──
	def publish(self, event: dict[str, Any]) -> None:
		event = redact_secrets({**event, "seq": next(self._seq), "ts": time.time()})
		if len(self.events) < MAX_EVENTS:
			self.events.append(event)
		for queue in list(self._subscribers):
			queue.put_nowait(event)

	def subscribe(self) -> asyncio.Queue[dict[str, Any] | None]:
		queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
		self._subscribers.add(queue)
		return queue

	def unsubscribe(self, queue: asyncio.Queue[dict[str, Any] | None]) -> None:
		self._subscribers.discard(queue)

	def close_streams(self) -> None:
		for queue in list(self._subscribers):
			queue.put_nowait(None)

	@property
	def active(self) -> bool:
		return self.status in ("starting", "running")

	def _project_metadata(self) -> dict[str, Any]:
		"""Logged only when a project is used, so other run logs are unchanged."""
		if not self.request.get("project"):
			return {}
		return {"project": self.request["project"], "allowed_hosts": list(config.ALLOWED_HOSTS)}

	def _task_metadata(self) -> dict[str, Any]:
		"""Logged only when used, so other run logs are unchanged."""
		data: dict[str, Any] = {}
		if self.inputs is not None:
			data["inputs"] = self.inputs
		if self.skill:
			data["skill"] = self.skill.metadata()
		return data

	def summary(self) -> dict[str, Any]:
		return {
			"id": self.id, "mode": "task", "status": self.status, "request": self.request, "log_ids": self.log_ids,
			"pending_approvals": self.approver.pending_ids,
		}

	# ── agent hooks ──
	def _on_agent_event(self, event: dict[str, Any]) -> None:
		if event["type"] == "tool_call":
			self._call_id = event["call_id"]
		elif event["type"] == "checks":
			self._checks[event["call_id"]] = event["checks"]
		self.publish(event)

	def _approval_context(self) -> tuple[int | None, list[dict[str, Any]], bool]:
		return self._call_id, self._checks.get(self._call_id or 0, []), bool(self._cookies)

	# ── execution ──
	async def run(self, task: Task, target: dict[str, Any], limits: dict[str, Any]) -> None:
		self.status = "running"
		count = self.request["run_count"]
		try:
			with applied_limits(limits):
				for index in range(count):
					await self._run_one(task, target, index, count)
		except asyncio.CancelledError:
			self.status = "stopped"
			self.publish({"type": "session_finished", "status": "stopped"})
			raise
		else:
			self.status = "finished"
			self.publish({"type": "session_finished", "status": "finished"})
		finally:
			self.close_streams()

	@contextlib.asynccontextmanager
	async def _open_agent(
		self, task: Task | None, target: dict[str, Any], llm: Any, logger: RunLogger, task_mode: bool,
	) -> AsyncIterator[Agent]:
		"""Connect to Burp, log in (if the target needs it) and build the Agent: the same wiring as
		main.run_once, shared by task runs (task given) and free sessions (task None)."""
		async with BurpMCPClient(config.BURP_MCP_URL, config.BURP_SSE_READ_TIMEOUT).connect() as mcp:
			host, port, https = (
				(task.target.host, task.target.port, task.target.https) if task and task.target
				else (target["host"], target["port"], target["https"])
			)
			self._host_port = (host, port)
			if target["auth_mode"] == "none":
				self._cookies = dict(config.TARGET_COOKIES)
				logger.add_metadata({"dvwa_login": {"skipped": True}})
			else:
				security = desired_security(task, config.TARGET_COOKIES)
				self.publish({"type": "notice", "text": f"Logging in to DVWA at {host}:{port} (security={security})"})
				self._cookies = await establish_session(
					mcp, task, host=host, port=port, https=https, login_path=config.DVWA_LOGIN_PATH,
					verify_path=config.DVWA_VERIFY_PATH, username=config.DVWA_USERNAME,
					password=config.DVWA_PASSWORD, fallback_cookies=config.TARGET_COOKIES,
				)
				logger.add_metadata({"dvwa_login": {"done": True, "verified": True, "security": security}})
			self.publish({"type": "session_cookie", "attached": bool(self._cookies)})  # presence only, never the value
			session_mcp = CookieSessionClient(mcp, self._cookies, host, port, https)
			agent = await Agent.create(
				llm, session_mcp, self.approver, logger,
				notify=lambda text: self.publish({"type": "notice", "text": text[: config.PROGRESS_PREVIEW_CHARS]}),
				on_token=lambda text: self.publish({"type": "token", "text": text}),
				task_mode=task_mode,
			)
			agent.on_event = self._on_agent_event
			yield agent

	async def _run_one(self, task: Task, target: dict[str, Any], index: int, count: int) -> None:
		from main import _resolve_target, make_llm  # same client construction as the CLI

		req = self.request
		args = Namespace(
			provider=req["provider"], model=req["model"], ollama_url=None,
			temperature=req["temperature"], num_ctx=req["num_ctx"], seed=req["seed"],
		)
		output = error = None
		logger = None
		self._checks.clear()
		self._call_id = None
		try:
			llm = make_llm(args, index)
			logger = RunLogger(config.SKILL_LOG_DIR if self.skill else config.LOG_DIR, task.id, llm.model)
			logger.add_metadata({"llm": llm.describe(), "run_index": index, "prompt": task.prompt, "task": asdict(task), "via": "web-ui", **self._project_metadata(), **self._task_metadata()})
			self.publish({"type": "run_started", "index": index, "count": count, "task_id": task.id, "model": llm.model, "target": req["target"], "skill": req.get("skill")})
			await BurpMCPClient(config.BURP_MCP_URL, config.BURP_SSE_READ_TIMEOUT).check()
			await llm.check()
			async with self._open_agent(task, target, llm, logger, task_mode=True) as agent:
				skill_text = self.skill.text if self.skill else read_skill(task)
				if skill_text:
					agent.load_skill(skill_text)
				output = await agent.run_turn(task.prompt)
		except asyncio.CancelledError:
			error = "stopped from the web UI"
			raise
		except BaseException as caught:  # noqa: BLE001 - always write the log, then report
			error = "; ".join(exception_messages(caught))
			if not isinstance(caught, Exception):
				raise
		finally:
			self._cookies = {}
			path = logger.finish(output=output, error=error) if logger else None
			if path:
				self.log_ids.append(path.stem)
			self.publish({"type": "run_finished", "index": index, "log_id": path.stem if path else None, "error": error, "output": output})


class FreeSession(RunSession):
	"""An ad-hoc chat: no task, no ground truth, no scoring. Same agent, same gating, same approvals.

	Logged under LOG_DIR/free (never LOG_DIR itself), so scoring and the task-run history cannot see it.
	"""

	mode = "free"

	def __init__(self, session_id: str, request: dict[str, Any]) -> None:
		super().__init__(session_id, request)
		self._inbox: asyncio.Queue[str | None] = asyncio.Queue()

	def summary(self) -> dict[str, Any]:
		return {**super().summary(), "mode": "free"}

	def send(self, text: str) -> None:
		self._inbox.put_nowait(text)

	def end(self) -> None:
		self._inbox.put_nowait(None)

	async def run_free(self, target: dict[str, Any], limits: dict[str, Any]) -> None:
		self.status = "running"
		try:
			with applied_limits(limits):
				await self._chat(target)
		except asyncio.CancelledError:
			self.status = "stopped"
			self.publish({"type": "session_finished", "status": "stopped"})
			raise
		else:
			self.status = "finished"
			self.publish({"type": "session_finished", "status": "finished"})
		finally:
			self.close_streams()

	async def _chat(self, target: dict[str, Any]) -> None:
		from main import make_llm

		req = self.request
		args = Namespace(
			provider=req["provider"], model=req["model"], ollama_url=None,
			temperature=req["temperature"], num_ctx=req["num_ctx"], seed=req["seed"],
		)
		error = None
		logger = None
		try:
			llm = make_llm(args, 0)
			logger = RunLogger(config.FREE_LOG_DIR, "free", llm.model)
			logger.add_metadata({"llm": llm.describe(), "mode": "free", "via": "web-ui", **self._project_metadata()})
			self.publish({"type": "run_started", "index": 0, "count": 1, "task_id": "free session", "model": llm.model, "target": req["target"]})
			await BurpMCPClient(config.BURP_MCP_URL, config.BURP_SSE_READ_TIMEOUT).check()
			await llm.check()
			async with self._open_agent(None, target, llm, logger, task_mode=False) as agent:
				self.publish({"type": "ready"})
				while True:
					text = await self._inbox.get()
					if text is None:
						break
					self.publish({"type": "user_message", "text": text})
					try:
						output = await agent.run_turn(text)
						self.publish({"type": "turn_finished", "output": output})
					except (AgentError, LLMError, TurnAborted) as turn_error:
						self.publish({"type": "turn_error", "text": str(turn_error) or type(turn_error).__name__})
		except asyncio.CancelledError:
			error = "stopped from the web UI"
			raise
		except BaseException as caught:  # noqa: BLE001 - always write the log, then report
			error = "; ".join(exception_messages(caught))
			self.publish({"type": "turn_error", "text": error})
			if not isinstance(caught, Exception):
				raise
		finally:
			self._cookies = {}
			path = logger.finish(output=None, error=error) if logger else None
			if path:
				self.log_ids.append(path.stem)
			self.publish({"type": "run_finished", "index": 0, "log_id": path.stem if path else None, "error": error, "output": None})


class RunManager:
	"""Holds the sessions; allows one active session at a time (Burp and config are shared)."""

	def __init__(self) -> None:
		self.sessions: dict[str, RunSession] = {}

	def active(self) -> RunSession | None:
		return next((s for s in self.sessions.values() if s.active), None)

	def start(self, body: dict[str, Any]) -> RunSession:
		task_id = body.get("task_id")
		entry = self._library_task(task_id)
		task = None if entry else self._task(task_id)
		if not entry and body.get("inputs"):
			raise StartError("this task has no input fields")
		request, target, overrides = self._common(body)
		inputs = None
		if entry:
			prompt, inputs, problems = library.render(entry, body.get("inputs") or {}, target)
			if problems:
				raise StartError("; ".join(problems))
			task = Task(id=entry["id"], prompt=prompt, complexity="library", title=entry["title"])
			if entry["keep_response_headers"]:  # headers this task is about must reach the model
				overrides["DROPPED_RESPONSE_HEADERS"] = config.DROPPED_RESPONSE_HEADERS - set(entry["keep_response_headers"])
		skill = None
		if body.get("skill"):
			skill = skills.load().get(body["skill"])
			if skill is None:
				raise StartError(f"unknown skill {body['skill']!r}")
		run_count = body.get("run_count")
		if run_count is None:
			run_count = 1
		if isinstance(run_count, bool) or not isinstance(run_count, int) or not 1 <= run_count <= MAX_RUN_COUNT:
			raise StartError(f"run_count must be an integer from 1 to {MAX_RUN_COUNT}")
		if self.active():
			raise RuntimeError("a run is already in progress")
		request = {"task_id": task.id, **request, "run_count": run_count, "skill": skill.id if skill else None}
		session = RunSession(uuid.uuid4().hex[:12], request)
		session.skill, session.inputs = skill, inputs
		self.sessions[session.id] = session
		session.task = asyncio.create_task(session.run(task, target, overrides))
		return session

	def start_free(self, body: dict[str, Any]) -> FreeSession:
		"""A free session: same validation, same limit ceilings, same target allow-list; no task."""
		request, target, limits = self._common(body)
		if self.active():
			raise RuntimeError("a run is already in progress")
		session = FreeSession(uuid.uuid4().hex[:12], {"task_id": None, **request, "run_count": 1})
		self.sessions[session.id] = session
		session.task = asyncio.create_task(session.run_free(target, limits))
		return session

	@staticmethod
	def resolve_target(project_id: str | None, target_key: Any) -> tuple[dict[str, Any] | None, dict[str, Any]]:
		"""(project or None, target): only a project's own targets, or else config.WEB_TARGETS."""
		project = None
		if project_id:
			try:
				project = projects.get(project_id)
			except projects.ProjectError as error:
				raise StartError(str(error)) from error
		targets = projects.run_targets(project) if project else config.WEB_TARGETS
		target = targets.get(target_key)
		if target is None:
			raise StartError(f"unknown target {target_key!r}; choose one of {', '.join(targets) or '(the project has none)'}")
		return project, target

	@staticmethod
	def _library_task(task_id: Any) -> dict[str, Any] | None:
		"""The library task with this id; None if the id is not a library id."""
		if not isinstance(task_id, str) or not task_id.startswith(library.PREFIX):
			return None
		try:
			entry = library.load().get(task_id)
		except library.LibraryError as error:
			raise StartError(str(error)) from error
		if entry is None:
			raise StartError(f"unknown library task {task_id!r}")
		return entry

	@staticmethod
	def _common(body: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
		target_key = body.get("target")
		project, target = RunManager.resolve_target(body.get("project_id"), target_key)
		model = body.get("model") or config.MODEL
		provider = body.get("provider") or config.LLM_PROVIDER
		if provider not in ("ollama", "openai"):
			raise StartError("provider must be 'ollama' or 'openai'")
		num_ctx = body.get("num_ctx") or config.NUM_CTX
		if isinstance(num_ctx, bool) or not isinstance(num_ctx, int) or num_ctx < 1:
			raise StartError("num_ctx must be a positive integer")
		temperature = body.get("temperature")
		if temperature is None:
			temperature = 0.0
		if isinstance(temperature, bool) or not isinstance(temperature, (int, float)) or temperature < 0:
			raise StartError("temperature must not be negative")
		seed = body.get("seed")
		if seed is not None and (isinstance(seed, bool) or not isinstance(seed, int)):
			raise StartError("seed must be an integer")
		limits = resolve_limits(body)
		request = {
			"target": target_key, "provider": provider, "model": model, "num_ctx": num_ctx,
			"temperature": temperature, "seed": seed,
			"limits": {field: limits[attr] for field, attr in LIMIT_FIELDS.items()},
			"project": project["name"] if project else None,
		}
		overrides: dict[str, Any] = dict(limits)
		if project:  # this project's targets, and nothing else, for this session only
			overrides["ALLOWED_HOSTS"] = projects.allowed_hosts(project)
		return request, target, overrides

	@staticmethod
	def _task(task_id: Any) -> Task:
		if not isinstance(task_id, str):
			raise StartError("task_id is required")
		try:
			return load_task(config.TASK_FILE, task_id)
		except KeyError as error:
			raise StartError(str(error.args[0])) from error
