"""Tests for the web UI backend: approver, event hook, start/limits, history, host/origin guards."""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

import config
from fastapi.testclient import TestClient

from scoring.logs import load_run_logs
from src.agent import Agent
from src.approval import Decision
from src.cli import CliApprover
from src.run_logger import RunLogger
from src.session_cookies import CookieSessionClient
from src.web import history
from src.web.approver import WebApprover
from src.web.requests_view import describe_request
from src.web.runs import RunManager, RunSession, StartError, applied_limits, resolve_limits
from src.web.server import create_app
from test_agent import FakeLLM, FakeMCP, http1, reply, tool_call, SETTINGS  # noqa: E402

BASE = "http://192.168.1.10:8000"


def setUpModule() -> None:
	patcher = patch.multiple(config, **SETTINGS, WEB_HOST="192.168.1.10", WEB_TARGETS={
		"dvwa": {"label": "DVWA", "auth_mode": "dvwa", "host": "127.0.0.1", "port": 8080, "https": False},
		"juice-shop": {"label": "Juice", "auth_mode": "none", "host": "127.0.0.1", "port": 3000, "https": False},
	})
	patcher.start()
	unittest.addModuleCleanup(patcher.stop)


async def agent_with_web_approver(llm: FakeLLM) -> tuple[Agent, WebApprover, list[dict[str, Any]], FakeMCP]:
	session = RunSession("t", {"run_count": 1})
	session._cookies = dict(config.TARGET_COOKIES)
	mcp = FakeMCP()
	wrapped = CookieSessionClient(mcp, dict(config.TARGET_COOKIES), config.TARGET_HOST, config.TARGET_PORT, config.TARGET_HTTPS)
	logger = RunLogger(tempfile.mkdtemp(), "t", "fake")
	agent = await Agent.create(llm, wrapped, session.approver, logger, task_mode=False)  # type: ignore[arg-type]
	agent.on_event = session._on_agent_event
	return agent, session.approver, session.events, mcp


class WebApproverTests(unittest.IsolatedAsyncioTestCase):
	async def test_review_blocks_until_resolved_and_returns_the_decision(self) -> None:
		events: list[dict[str, Any]] = []
		approver = WebApprover(events.append, lambda: (1, [{"id": "scope", "status": "pass"}], True))
		review = asyncio.create_task(approver.review("send_http1_request", http1()))
		await asyncio.sleep(0)
		self.assertFalse(review.done(), "must pause until the UI decides")
		request = events[0]
		self.assertEqual(request["type"], "approval_request")
		self.assertEqual(request["request"]["method"], "GET")
		self.assertTrue(request["request"]["session_cookie_attached"])
		self.assertEqual(request["checks"][0]["id"], "scope")
		self.assertTrue(approver.resolve(request["approval_id"], False, "nope"))
		self.assertEqual(await review, Decision(False, "nope"))
		self.assertFalse(approver.resolve(request["approval_id"], True), "a settled approval cannot be flipped")

	async def test_cli_approver_still_satisfies_the_same_contract(self) -> None:
		with patch("builtins.input", return_value="y"):
			self.assertEqual(await CliApprover().review("send_http1_request", {"content": "x"}), Decision(True))

	def test_request_view_parses_http1_and_never_has_cookie_values(self) -> None:
		args = {**http1("/a?x=1"), "content": "POST /a?x=1 HTTP/1.1\r\nHost: h\r\nCookie: PHPSESSID=<redacted>\r\n\r\nid=1"}
		view = describe_request("send_http1_request", args, True)
		self.assertEqual((view["method"], view["url"], view["body"]), ("POST", "http://127.0.0.1:8080/a?x=1", "id=1"))
		self.assertIn("Host: h", view["headers"])


class AgentEventTests(unittest.IsolatedAsyncioTestCase):
	async def test_approved_call_emits_calls_checks_approval_and_result(self) -> None:
		llm = FakeLLM(reply(calls=[tool_call("send_http1_request", http1())]), reply("done"))
		agent, approver, events, mcp = await agent_with_web_approver(llm)
		turn = asyncio.create_task(agent.run_turn("go"))
		for _ in range(50):
			await asyncio.sleep(0)
			if approver.pending_ids:
				break
		self.assertEqual(mcp.calls, [], "nothing is sent while the approval is pending")
		self.assertTrue(approver.resolve(approver.pending_ids[0], True))
		self.assertEqual(await turn, "done")
		self.assertEqual([e["type"] for e in events], ["tool_call", "checks", "approval_request", "approval_resolved", "tool_result"])
		self.assertEqual([c["status"] for c in events[1]["checks"]], ["pass", "pass", "pass"])
		self.assertEqual(len(mcp.calls), 1)
		self.assertNotIn("test-session", json.dumps(events), "no cookie value may appear in any event")

	async def test_out_of_scope_call_fails_the_check_and_is_never_offered_for_approval(self) -> None:
		bad = {**http1(), "targetHostname": "evil.example", "content": "GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n"}
		llm = FakeLLM(reply(calls=[tool_call("send_http1_request", bad)]), reply("done"))
		agent, approver, events, mcp = await agent_with_web_approver(llm)
		await agent.run_turn("go")
		failing = [c for e in events if e["type"] == "checks" for c in e["checks"] if c["status"] == "fail"]
		self.assertEqual(len(failing), 1)
		self.assertNotIn("approval_request", [e["type"] for e in events])
		self.assertEqual(mcp.calls, [])

	async def test_rejecting_in_the_ui_denies_the_call_like_the_cli(self) -> None:
		llm = FakeLLM(reply(calls=[tool_call("send_http1_request", http1())]), reply("ok"))
		agent, approver, events, mcp = await agent_with_web_approver(llm)
		turn = asyncio.create_task(agent.run_turn("go"))
		while not approver.pending_ids:
			await asyncio.sleep(0)
		approver.resolve(approver.pending_ids[0], False, "not now")
		await turn
		self.assertEqual(mcp.calls, [])
		self.assertEqual(events[-1]["approval"], "denied")


class LimitTests(unittest.TestCase):
	def test_limits_can_be_tightened_but_never_raised(self) -> None:
		self.assertEqual(resolve_limits({"max_steps": 3})["MAX_STEPS_PER_TURN"], 3)
		self.assertEqual(resolve_limits({})["MAX_HTTP_REQUESTS"], config.MAX_HTTP_REQUESTS)
		with self.assertRaises(StartError):
			resolve_limits({"max_steps": config.MAX_STEPS_PER_TURN + 1})
		with self.assertRaises(StartError):
			resolve_limits({"max_http_requests": 0})

	def test_applied_limits_are_restored(self) -> None:
		before = config.MAX_STEPS_PER_TURN
		with applied_limits({"MAX_STEPS_PER_TURN": 2}):
			self.assertEqual(config.MAX_STEPS_PER_TURN, 2)
		self.assertEqual(config.MAX_STEPS_PER_TURN, before)


def write_log(directory: Path, name: str = "20260101T000000_000000Z_sqli-low") -> str:
	(directory / f"{name}.json").write_text(json.dumps({
		"task_id": "sqli-low", "model": "m", "started_at": "2026-01-01T00:00:00+00:00", "final_output": "vulnerable",
		"steps": [{"model_response": {"content": "trying"}, "tool_calls": [{"name": "url_encode", "arguments": {"content": "'"}}],
			"tool_results": [{"approval": "auto", "result": "%27"}]}],
	}), encoding="utf-8")
	return name


class ApiTests(unittest.TestCase):
	def setUp(self) -> None:
		self.logs = Path(tempfile.mkdtemp())
		patcher = patch.object(config, "LOG_DIR", self.logs)
		patcher.start()
		self.addCleanup(patcher.stop)
		self.manager = RunManager()
		self.client = TestClient(create_app(self.manager), base_url=BASE)
		self.addCleanup(self.client.close)

	def test_only_its_own_host_and_origin_are_served(self) -> None:
		self.assertEqual(self.client.get("/api/tasks", headers={"host": "127.0.0.1:8000"}).status_code, 403)
		self.assertEqual(self.client.get("/api/tasks", headers={"host": "evil.example"}).status_code, 403)
		self.assertEqual(self.client.get("/api/tasks", headers={"origin": "http://evil.example"}).status_code, 403)
		self.assertEqual(self.client.post("/api/runs", content="x", headers={"content-type": "text/plain"}).status_code, 415)
		self.assertEqual(self.client.get("/api/tasks", headers={"origin": BASE}).status_code, 200)

	def test_config_endpoints_are_read_only_and_leak_no_cookies(self) -> None:
		self.assertTrue(self.client.get("/api/tasks").json()[0]["complexity"])
		targets = {t["id"]: t for t in self.client.get("/api/targets").json()}
		self.assertTrue(targets["dvwa"]["allowed"])
		self.assertFalse(targets["juice-shop"]["allowed"], "not on ALLOWED_HOSTS, so the egress allowlist would block it")
		settings = self.client.get("/api/settings")
		self.assertNotIn("test-session", settings.text)
		self.assertEqual(self.client.put("/api/settings", json={"allowed_hosts": ["x"]}).status_code, 405)

	def test_start_rejects_widening_unknown_and_extra_fields(self) -> None:
		ok = {"task_id": "sqli-low", "target": "dvwa"}
		self.assertEqual(self.client.post("/api/runs", json={**ok, "max_steps": config.MAX_STEPS_PER_TURN + 1}).status_code, 422)
		self.assertEqual(self.client.post("/api/runs", json={**ok, "task_id": "nope"}).status_code, 422)
		self.assertEqual(self.client.post("/api/runs", json={**ok, "target": "elsewhere"}).status_code, 422)
		self.assertEqual(self.client.post("/api/runs", json={**ok, "allowed_hosts": ["x"]}).status_code, 422)
		self.assertEqual(self.client.post("/api/runs", json={**ok, "run_count": 0}).status_code, 422)
		self.assertEqual(self.manager.sessions, {})

	def test_start_streams_events_and_blocks_a_second_run(self) -> None:
		async def fake_run_one(session: RunSession, task: Any, target: Any, index: int, count: int) -> None:
			session.publish({"type": "notice", "text": "hello"})
			await asyncio.sleep(0.2)

		with patch.object(RunSession, "_run_one", fake_run_one), TestClient(create_app(self.manager), base_url=BASE) as client:
			started = client.post("/api/runs", json={"task_id": "sqli-low", "target": "dvwa", "max_steps": 2})
			self.assertEqual(started.status_code, 201)
			self.assertEqual(started.json()["request"]["limits"]["max_steps"], 2)
			self.assertEqual(client.post("/api/runs", json={"task_id": "sqli-low", "target": "dvwa"}).status_code, 409)
			session_id = started.json()["id"]
			with client.stream("GET", f"/api/runs/{session_id}/events") as stream:
				events = [json.loads(line[6:]) for line in stream.iter_lines() if line.startswith("data: ")]
			self.assertEqual([e["type"] for e in events], ["notice", "session_finished"])
			self.assertEqual(client.post(f"/api/runs/{session_id}/approvals/a9", json={"approved": True}).status_code, 404)

	def test_history_list_detail_and_manual_verdict(self) -> None:
		run_id = write_log(self.logs)
		listed = self.client.get("/api/history").json()
		self.assertEqual((listed[0]["id"], listed[0]["verdict"]), (run_id, None))
		detail = self.client.get(f"/api/history/{run_id}").json()
		self.assertEqual([t["kind"] for t in detail["timeline"]], ["model", "tool"])
		saved = self.client.put(f"/api/history/{run_id}/verdict", json={"verdict": "needs-investigation", "note": "check"})
		self.assertEqual(saved.json()["verdict"], "needs-investigation")
		self.assertTrue((self.logs / f"{run_id}.verdict.json").exists(), "stored next to the run log")
		self.assertEqual(self.client.get("/api/history").json()[0]["verdict"], "needs-investigation")
		self.assertEqual(len(self.client.get("/api/history").json()), 1, "the verdict file is not itself a run")
		self.assertEqual(len(load_run_logs(self.logs)), 1, "scoring still sees exactly one run log")
		self.assertEqual(self.client.put(f"/api/history/{run_id}/verdict", json={"verdict": "great"}).status_code, 422)
		self.client.put(f"/api/history/{run_id}/verdict", json={"verdict": None})
		self.assertIsNone(self.client.get("/api/history").json()[0]["verdict"])

	def test_history_ids_cannot_escape_the_log_directory(self) -> None:
		secret = self.logs.parent / "outside.json"
		secret.write_text(json.dumps({"task_id": "x", "model": "m"}), encoding="utf-8")
		self.addCleanup(secret.unlink)
		self.assertEqual(self.client.get("/api/history/..%2Foutside").status_code, 404)
		self.assertIsNone(history.get_run(self.logs, "../outside"))
		self.assertIsNone(history.set_verdict(self.logs, "../outside", "pass"))


if __name__ == "__main__":
	unittest.main()


class FreeSessionTests(unittest.IsolatedAsyncioTestCase):
	"""Free sessions: same agent, same gating; kept apart from task runs and scoring."""

	async def test_free_turn_pauses_for_approval_and_checks_run(self) -> None:
		from src.web.runs import FreeSession
		session = FreeSession("f", {"run_count": 1})
		session._cookies = dict(config.TARGET_COOKIES)
		mcp = FakeMCP()
		wrapped = CookieSessionClient(mcp, dict(config.TARGET_COOKIES), config.TARGET_HOST, config.TARGET_PORT, config.TARGET_HTTPS)
		llm = FakeLLM(reply(calls=[tool_call("send_http1_request", http1())]), reply("done"), reply(calls=[tool_call("send_http1_request", http1("/x"))]), reply("ok"))
		agent = await Agent.create(llm, wrapped, session.approver, RunLogger(tempfile.mkdtemp(), "free", "fake"), task_mode=False)  # type: ignore[arg-type]
		agent.on_event = session._on_agent_event
		turn = asyncio.create_task(agent.run_turn("probe the login page"))
		while not session.approver.pending_ids:
			await asyncio.sleep(0)
		self.assertEqual(mcp.calls, [], "nothing is sent before approval, in a free session too")
		session.approver.resolve(session.approver.pending_ids[0], True)
		self.assertEqual(await turn, "done")
		self.assertEqual(len(mcp.calls), 1)
		# a second message in the same conversation is gated again, and a rejection sends nothing
		turn = asyncio.create_task(agent.run_turn("and another"))
		while not session.approver.pending_ids:
			await asyncio.sleep(0)
		session.approver.resolve(session.approver.pending_ids[0], False, "no")
		await turn
		self.assertEqual(len(mcp.calls), 1)
		types = [e["type"] for e in session.events]
		self.assertEqual(types.count("approval_request"), 2)
		self.assertNotIn("test-session", json.dumps(session.events))

	async def test_free_session_chat_flow_logs_under_free_dir_only(self) -> None:
		from contextlib import asynccontextmanager
		from src.web.runs import FreeSession
		logs, free = Path(tempfile.mkdtemp()), Path(tempfile.mkdtemp()) / "free"
		llm = FakeLLM(reply("hello tester"))
		llm.describe = lambda: {"model": "fake"}  # type: ignore[attr-defined]
		llm.check = lambda: asyncio.sleep(0)  # type: ignore[attr-defined]

		@asynccontextmanager
		async def fake_open(self: FreeSession, task: Any, target: Any, llm_: Any, logger: Any, task_mode: bool):  # type: ignore[no-untyped-def]
			self.task_mode_seen = task_mode  # type: ignore[attr-defined]
			agent = await Agent.create(llm, CookieSessionClient(FakeMCP(), {}, "h", 1, False), self.approver, logger, task_mode=task_mode)  # type: ignore[arg-type]
			yield agent

		async def ok() -> None:
			return None

		with patch.object(config, "LOG_DIR", logs), patch.object(config, "FREE_LOG_DIR", free), \
				patch("main.make_llm", return_value=llm), patch.object(FreeSession, "_open_agent", fake_open), \
				patch("src.web.runs.BurpMCPClient") as burp:
			burp.return_value.check = ok
			session = FreeSession("f", {"target": "dvwa", "provider": "ollama", "model": "fake", "temperature": 0, "num_ctx": 1000, "seed": None})
			runner = asyncio.create_task(session._chat({}))
			session.send("hi")
			while not any(e["type"] == "turn_finished" for e in session.events):
				await asyncio.sleep(0.01)
			session.end()
			await runner
		self.assertFalse(session.task_mode_seen, "free sessions run the agent in chat mode: no nudging, no task")  # type: ignore[attr-defined]
		self.assertEqual(list(logs.glob("*")), [], "nothing lands in the task-run log dir")
		self.assertEqual(len(list(free.glob("*.json"))), 1)
		self.assertEqual(json.loads(next(free.glob("*.json")).read_text())["mode"], "free")
		self.assertEqual(load_run_logs(logs), [], "scoring sees no free sessions")


class FreeApiTests(unittest.TestCase):
	def setUp(self) -> None:
		self.logs, self.free = Path(tempfile.mkdtemp()), Path(tempfile.mkdtemp())
		for name, value in (("LOG_DIR", self.logs), ("FREE_LOG_DIR", self.free)):
			patcher = patch.object(config, name, value)
			patcher.start()
			self.addCleanup(patcher.stop)
		self.manager = RunManager()

	def test_free_start_validates_like_task_runs(self) -> None:
		with TestClient(create_app(self.manager), base_url=BASE) as client:
			self.assertEqual(client.post("/api/free", json={"target": "nowhere"}).status_code, 422)
			self.assertEqual(client.post("/api/free", json={"target": "dvwa", "max_steps": config.MAX_STEPS_PER_TURN + 1}).status_code, 422)
			self.assertEqual(client.post("/api/free", json={"target": "dvwa", "task_id": "x"}).status_code, 422)
			self.assertEqual(client.post("/api/free/nope/messages", json={"text": "hi"}).status_code, 404)

	def test_free_session_messages_end_and_exclusive_with_task_runs(self) -> None:
		async def fake_chat(session: Any, target: Any) -> None:
			session.publish({"type": "ready"})
			while (text := await session._inbox.get()) is not None:
				session.publish({"type": "user_message", "text": text})

		with patch.object(RunSession, "_run_one", None), patch("src.web.runs.FreeSession._chat", fake_chat), \
				TestClient(create_app(self.manager), base_url=BASE) as client:
			started = client.post("/api/free", json={"target": "dvwa", "max_steps": 3})
			self.assertEqual(started.status_code, 201)
			self.assertEqual((started.json()["mode"], started.json()["request"]["task_id"]), ("free", None))
			sid = started.json()["id"]
			self.assertEqual(client.post("/api/runs", json={"task_id": "sqli-low", "target": "dvwa"}).status_code, 409)
			self.assertEqual(client.post(f"/api/free/{sid}/messages", json={"text": "  "}).status_code, 422)
			self.assertEqual(client.post(f"/api/free/{sid}/messages", json={"text": "hello"}).status_code, 200)
			client.post(f"/api/free/{sid}/end", json={})
			with client.stream("GET", f"/api/runs/{sid}/events") as stream:
				types = [json.loads(line[6:])["type"] for line in stream.iter_lines() if line.startswith("data: ")]
			self.assertEqual(types, ["ready", "user_message", "session_finished"])

	def test_free_history_is_separate_and_has_no_verdict(self) -> None:
		write_log(self.logs, "20260101T000000_000000Z_sqli-low")
		(self.free / "20260102T000000_000000Z_free.json").write_text(json.dumps({
			"task_id": "free", "model": "m", "mode": "free", "steps": [{
				"input_messages": [{"role": "system", "content": "s"}, {"role": "user", "content": "scan it"}],
				"model_response": {"content": "ok"}, "tool_calls": [], "tool_results": []}],
		}), encoding="utf-8")
		with TestClient(create_app(self.manager), base_url=BASE) as client:
			self.assertEqual([r["task_id"] for r in client.get("/api/history").json()], ["sqli-low"])
			free = client.get("/api/free-history").json()
			self.assertEqual([r["task_id"] for r in free], ["free"])
			detail = client.get(f"/api/free-history/{free[0]['id']}").json()
			self.assertEqual([t["kind"] for t in detail["timeline"]], ["user", "model"])
			self.assertIsNone(detail["verdict"])
			self.assertEqual(client.get(f"/api/history/{free[0]['id']}").status_code, 404, "free logs are not reachable as task runs")
			self.assertEqual(client.put(f"/api/free-history/{free[0]['id']}/verdict", json={"verdict": "pass"}).status_code, 405)
