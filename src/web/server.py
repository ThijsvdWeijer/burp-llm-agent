"""FastAPI app for the web UI. PoC: plain HTTP on config.WEB_HOST, no login, not for production."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict

import config
from src.tasks import TaskError, load_tasks
from src.web import history, library, projects, skills
from src.web.runs import LIMIT_FIELDS, FreeSession, RunManager, StartError, target_allowed

DIST = Path(__file__).resolve().parents[2] / "webui" / "dist"


class StartRequest(BaseModel):
	model_config = ConfigDict(extra="forbid")
	task_id: str
	target: str
	project_id: str | None = None
	model: str | None = None
	provider: str | None = None
	num_ctx: int | None = None
	temperature: float | None = None
	seed: int | None = None
	run_count: int = 1
	inputs: dict[str, str] | None = None
	skill: str | None = None
	max_steps: int | None = None
	max_http_requests: int | None = None
	max_identical_calls: int | None = None
	max_failures: int | None = None


class StartFreeRequest(BaseModel):
	model_config = ConfigDict(extra="forbid")
	target: str
	project_id: str | None = None
	model: str | None = None
	provider: str | None = None
	num_ctx: int | None = None
	temperature: float | None = None
	seed: int | None = None
	max_steps: int | None = None
	max_http_requests: int | None = None
	max_identical_calls: int | None = None
	max_failures: int | None = None


class PreviewBody(BaseModel):
	model_config = ConfigDict(extra="forbid")
	target: str
	project_id: str | None = None
	inputs: dict[str, str] = {}


class MessageBody(BaseModel):
	model_config = ConfigDict(extra="forbid")
	text: str


class ProjectBody(BaseModel):
	model_config = ConfigDict(extra="forbid")
	name: str


class TargetsBody(BaseModel):
	model_config = ConfigDict(extra="forbid")
	entries: str
	auth_mode: str = "none"


class ApprovalBody(BaseModel):
	model_config = ConfigDict(extra="forbid")
	approved: bool
	reason: str = ""


class VerdictBody(BaseModel):
	model_config = ConfigDict(extra="forbid")
	verdict: str | None
	note: str = ""


def _hostname(value: str) -> str:
	return (urlsplit(value if "//" in value else f"//{value}").hostname or "").lower()


def create_app(manager: RunManager | None = None) -> FastAPI:
	app = FastAPI(title="Securance local UI", docs_url=None, redoc_url=None, openapi_url=None)
	manager = manager or RunManager()
	app.state.manager = manager

	@app.middleware("http")
	async def local_only(request: Request, call_next):  # type: ignore[no-untyped-def]
		"""Defence against DNS rebinding / drive-by pages: only our own Host and Origin, JSON bodies only."""
		if _hostname(request.headers.get("host", "")) != config.WEB_HOST:
			return JSONResponse({"detail": f"open this UI on http://{config.WEB_HOST}"}, status_code=403)
		origin = request.headers.get("origin")
		if origin and _hostname(origin) != config.WEB_HOST:
			return JSONResponse({"detail": "cross-origin request refused"}, status_code=403)
		if request.method in ("POST", "PUT", "DELETE") and request.url.path.startswith("/api/"):
			if request.method != "DELETE" and "application/json" not in request.headers.get("content-type", ""):
				return JSONResponse({"detail": "JSON body required"}, status_code=415)
		return await call_next(request)

	# ── read-only configuration ──
	@app.get("/api/tasks")
	def tasks() -> list[dict[str, Any]]:
		try:
			loaded = load_tasks(config.TASK_FILE)
		except (TaskError, OSError) as error:
			raise HTTPException(500, str(error)) from error
		return [{
			"id": t.id, "title": t.title or t.id, "complexity": t.complexity, "prompt": t.prompt,
			"dvwa_security": (t.setup or {}).get("dvwa_security"),
		} for t in loaded]

	def _library() -> dict[str, dict[str, Any]]:
		try:
			return library.load()
		except library.LibraryError as error:
			raise HTTPException(500, str(error)) from error

	@app.get("/api/library")
	def library_list() -> list[dict[str, Any]]:
		return [{key: t[key] for key in ("id", "title", "description", "fields")} for t in _library().values()]

	@app.post("/api/library/{task_id}/preview")
	def library_preview(task_id: str, body: PreviewBody) -> dict[str, Any]:
		"""The exact prompt a run with these inputs would send, plus what still needs fixing."""
		entry = _library().get(task_id)
		if entry is None:
			raise HTTPException(404, "unknown library task")
		try:
			_, target = RunManager.resolve_target(body.project_id, body.target)
		except StartError as error:
			raise HTTPException(422, str(error)) from error
		prompt, _, problems = library.render(entry, body.inputs, target)
		return {"prompt": prompt, "problems": problems}

	@app.get("/api/skills")
	def skill_list() -> list[dict[str, str]]:
		return [{"id": s.id, "title": s.title, "file": s.file, "sha256": s.sha256, "content": s.text} for s in skills.load().values()]

	@app.exception_handler(projects.ProjectError)
	async def project_error(request: Request, error: projects.ProjectError) -> JSONResponse:
		return JSONResponse({"detail": str(error)}, status_code=404 if isinstance(error, projects.UnknownProject) else 422)

	# ── projects (engagement target lists) ──
	@app.get("/api/projects")
	def project_list() -> list[dict[str, Any]]:
		return projects.load()

	# async on purpose: edits then run one at a time on the event loop and cannot overwrite each other
	@app.post("/api/projects", status_code=201)
	async def project_create(body: ProjectBody) -> dict[str, Any]:
		return projects.create(body.name)

	@app.delete("/api/projects/{project_id}")
	async def project_delete(project_id: str) -> dict[str, Any]:
		projects.delete(project_id)
		return {"ok": True}

	@app.post("/api/projects/{project_id}/targets")
	async def target_add(project_id: str, body: TargetsBody) -> dict[str, Any]:
		return projects.add_targets(project_id, body.entries, body.auth_mode)

	@app.delete("/api/projects/{project_id}/targets/{target_id}")
	async def target_remove(project_id: str, target_id: str) -> dict[str, Any]:
		return projects.remove_target(project_id, target_id)

	@app.get("/api/targets")
	def targets(project: str | None = None) -> list[dict[str, Any]]:
		if project:
			return [{
				"id": key, "label": t["label"], "host": t["host"], "port": t["port"], "https": t["https"],
				"auth_mode": t["auth_mode"], "allowed": True,
			} for key, t in projects.run_targets(projects.get(project)).items()]
		return [{
			"id": key, "label": t.get("label", key), "host": t["host"], "port": t["port"], "https": t["https"],
			"auth_mode": t["auth_mode"], "allowed": target_allowed(t),
		} for key, t in config.WEB_TARGETS.items()]

	@app.get("/api/models")
	async def models() -> list[dict[str, Any]]:
		found: dict[tuple[str, str], dict[str, Any]] = {
			(config.LLM_PROVIDER, config.MODEL): {"provider": config.LLM_PROVIDER, "model": config.MODEL, "source": "config", "default": True},
		}
		for entry in config.WEB_MODELS:
			found.setdefault((entry["provider"], entry["model"]), {**entry, "source": "config", "default": False})
		try:  # best effort: whatever the Ollama server really has installed
			from ollama import AsyncClient
			listing = await asyncio.wait_for(AsyncClient(host=config.OLLAMA_URL).list(), timeout=2)
			for m in listing.models:
				found.setdefault(("ollama", m.model), {"provider": "ollama", "model": m.model, "source": "ollama", "default": False})
		except Exception:  # noqa: BLE001 - Ollama may be down or unused
			pass
		return list(found.values())

	@app.get("/api/settings")
	def settings() -> dict[str, Any]:
		"""Read-only view of the effective config. Scope, allowlist and limits are not editable here."""
		return {
			"provider": config.LLM_PROVIDER, "model": config.MODEL, "num_ctx": config.NUM_CTX,
			"ollama_url": config.OLLAMA_URL, "burp_mcp_url": config.BURP_MCP_URL,
			"allowed_hosts": list(config.ALLOWED_HOSTS), "auth_mode": config.AUTH_MODE,
			"limits": {field: getattr(config, attr) for field, attr in LIMIT_FIELDS.items()},
			"approval_required_tools": sorted(n for n, p in config.TOOL_POLICY.items() if p == config.ASK),
			"log_dir": str(config.LOG_DIR),
			"editable": False,
		}

	# ── runs ──
	@app.post("/api/runs", status_code=201)
	async def start_run(body: StartRequest) -> dict[str, Any]:
		try:
			session = manager.start(body.model_dump())
		except StartError as error:
			raise HTTPException(422, str(error)) from error
		except RuntimeError as error:
			raise HTTPException(409, str(error)) from error
		return session.summary()

	@app.post("/api/free", status_code=201)
	async def start_free(body: StartFreeRequest) -> dict[str, Any]:
		try:
			session = manager.start_free(body.model_dump())
		except StartError as error:
			raise HTTPException(422, str(error)) from error
		except RuntimeError as error:
			raise HTTPException(409, str(error)) from error
		return session.summary()

	def _free(session_id: str) -> FreeSession:
		session = manager.sessions.get(session_id)
		if not isinstance(session, FreeSession):
			raise HTTPException(404, "unknown free session")
		return session

	@app.post("/api/free/{session_id}/messages")
	async def free_message(session_id: str, body: MessageBody) -> dict[str, Any]:
		session = _free(session_id)
		if not session.active:
			raise HTTPException(409, "this session has ended")
		if not body.text.strip():
			raise HTTPException(422, "message is empty")
		session.send(body.text.strip())
		return {"ok": True}

	@app.post("/api/free/{session_id}/end")
	async def free_end(session_id: str) -> dict[str, Any]:
		session = _free(session_id)
		if session.active:
			session.end()
		return session.summary()

	@app.get("/api/free-history")
	def free_history_list() -> list[dict[str, Any]]:
		return history.list_runs(config.FREE_LOG_DIR)

	@app.get("/api/free-history/{run_id}")
	def free_history_get(run_id: str) -> dict[str, Any]:
		run = history.get_run(config.FREE_LOG_DIR, run_id, free=True)
		if run is None:
			raise HTTPException(404, "unknown free session log")
		return run

	@app.get("/api/runs")
	def list_sessions() -> list[dict[str, Any]]:
		return [s.summary() for s in manager.sessions.values()]

	def _session(session_id: str):  # type: ignore[no-untyped-def]
		session = manager.sessions.get(session_id)
		if session is None:
			raise HTTPException(404, "unknown run")
		return session

	@app.get("/api/runs/{session_id}")
	def get_session(session_id: str) -> dict[str, Any]:
		return _session(session_id).summary()

	@app.get("/api/runs/{session_id}/events")
	async def stream_events(request: Request, session_id: str, after: int = 0) -> StreamingResponse:
		"""Server-sent events: replays everything after `after`, then streams live until the run ends."""
		session = _session(session_id)
		resume = request.headers.get("last-event-id", "")
		after = max(after, int(resume)) if resume.isdigit() else after

		async def generate():  # type: ignore[no-untyped-def]
			queue = session.subscribe()
			try:
				sent = after
				for event in list(session.events):
					if event["seq"] > sent:
						sent = event["seq"]
						yield f"id: {sent}\ndata: {json.dumps(event)}\n\n"
				while session.active or not queue.empty():
					try:
						event = await asyncio.wait_for(queue.get(), timeout=15)
					except asyncio.TimeoutError:
						yield ": keep-alive\n\n"
						continue
					if event is None:
						break
					if event["seq"] > sent:
						sent = event["seq"]
						yield f"id: {sent}\ndata: {json.dumps(event)}\n\n"
			finally:
				session.unsubscribe(queue)

		return StreamingResponse(generate(), media_type="text/event-stream", headers={"Cache-Control": "no-store"})

	@app.post("/api/runs/{session_id}/approvals/{approval_id}")
	def decide(session_id: str, approval_id: str, body: ApprovalBody) -> dict[str, Any]:
		if not _session(session_id).approver.resolve(approval_id, body.approved, body.reason):
			raise HTTPException(404, "no such pending approval")
		return {"ok": True}

	@app.post("/api/runs/{session_id}/stop")
	def stop(session_id: str) -> dict[str, Any]:
		session = _session(session_id)
		if session.task and session.active:
			session.task.cancel()
		return session.summary()

	# ── history ──
	@app.get("/api/history")
	def history_list() -> list[dict[str, Any]]:
		return history.list_runs((config.LOG_DIR, config.SKILL_LOG_DIR))

	@app.get("/api/history/{run_id}")
	def history_get(run_id: str) -> dict[str, Any]:
		run = history.get_run((config.LOG_DIR, config.SKILL_LOG_DIR), run_id)
		if run is None:
			raise HTTPException(404, "unknown run log")
		return run

	@app.put("/api/history/{run_id}/verdict")
	def history_verdict(run_id: str, body: VerdictBody) -> dict[str, Any]:
		if body.verdict is not None and body.verdict not in history.VERDICTS:
			raise HTTPException(422, f"verdict must be one of {', '.join(history.VERDICTS)} (or null to clear)")
		record = history.set_verdict((config.LOG_DIR, config.SKILL_LOG_DIR), run_id, body.verdict, body.note)
		if record is None:
			raise HTTPException(404, "unknown run log")
		return record

	# Built frontend (optional; during development use `npm run dev`, which proxies /api here).
	if DIST.is_dir():
		app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="assets")

		@app.get("/{path:path}")
		def spa(path: str) -> FileResponse:
			if path.startswith("api/") or path == "api":
				raise HTTPException(404, "not found")
			candidate = (DIST / path).resolve()
			if path and candidate.is_file() and DIST.resolve() in candidate.parents:
				return FileResponse(candidate)
			return FileResponse(DIST / "index.html")

	return app
