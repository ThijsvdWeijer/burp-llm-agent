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
from src.allowlist import AllowlistError, assert_allowed
from src.web import history, library, projects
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
		patcher = patch.multiple(config, LOG_DIR=self.logs, SKILL_LOG_DIR=self.logs / "skills")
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


class ProjectTests(unittest.TestCase):
	def setUp(self) -> None:
		patcher = patch.object(config, "WEB_PROJECTS_FILE", Path(tempfile.mkdtemp()) / "projects.json")
		patcher.start()
		self.addCleanup(patcher.stop)

	def test_target_formats(self) -> None:
		parse = projects.parse_target
		self.assertEqual((parse("10.0.0.5")["id"], parse("10.0.0.5")["port"]), ("10.0.0.5", None))
		self.assertEqual(parse("10.0.0.5:8080")["id"], "10.0.0.5:8080")
		self.assertEqual((parse("https://App.example.test")["id"], parse("https://app.example.test")["https"]), ("app.example.test:443", True))
		self.assertEqual(parse("http://10.0.0.5/")["port"], 80)
		for bad in ("", "10.0.0.0/24", "*.example.test", "0.0.0.0", "300.1.1.1", "10.0.0.5:99999", "10.0.0.5:0",
				"ftp://10.0.0.5", "http://10.0.0.5/app", "user@10.0.0.5", "::1", "a b"):
			with self.assertRaises(projects.ProjectError, msg=bad):
				parse(bad)
		with self.assertRaises(projects.ProjectError):
			parse("10.0.0.5", "basic")

	def test_manage_projects_over_the_api(self) -> None:
		with TestClient(create_app(RunManager()), base_url=BASE) as client:
			created = client.post("/api/projects", json={"name": "Client A"})
			self.assertEqual(created.status_code, 201)
			pid = created.json()["id"]
			self.assertEqual(client.post("/api/projects", json={"name": "client a"}).status_code, 422)
			bad = client.post(f"/api/projects/{pid}/targets", json={"entries": "10.0.0.5\n10.0.0.0/24"})
			self.assertEqual(bad.status_code, 422)
			self.assertEqual(client.get("/api/projects").json()[0]["targets"], [], "all or nothing")
			client.post(f"/api/projects/{pid}/targets", json={"entries": "10.0.0.5, 10.0.0.6:8080\n10.0.0.5"})
			listed = client.get(f"/api/targets?project={pid}").json()
			self.assertEqual([(t["id"], t["port"]) for t in listed], [("10.0.0.5", 80), ("10.0.0.6:8080", 8080)])
			self.assertEqual(client.delete(f"/api/projects/{pid}/targets/10.0.0.6:8080").status_code, 200)
			self.assertEqual(client.delete(f"/api/projects/{pid}").status_code, 200)
			self.assertEqual(client.get(f"/api/targets?project={pid}").status_code, 404)

	def test_project_allowlist_applies_only_during_its_session(self) -> None:
		pid = projects.create("B")["id"]
		projects.add_targets(pid, "10.0.0.5\n10.0.0.6:8080")
		seen: dict[str, Any] = {}

		async def fake_chat(session: Any, target: Any) -> None:
			for key, host, port in (("any_port", "10.0.0.5", 9999), ("exact", "10.0.0.6", 8080),
					("other_port", "10.0.0.6", 80), ("default_target", "127.0.0.1", 8080)):
				try:
					assert_allowed(host, port)
					seen[key] = True
				except AllowlistError:
					seen[key] = False

		before = list(config.ALLOWED_HOSTS)
		manager = RunManager()
		with patch("src.web.runs.FreeSession._chat", fake_chat), TestClient(create_app(manager), base_url=BASE) as client:
			self.assertEqual(client.post("/api/free", json={"target": "dvwa", "project_id": pid}).status_code, 422,
				"a project session can only target the project's own hosts")
			started = client.post("/api/free", json={"target": "10.0.0.5", "project_id": pid})
			self.assertEqual((started.status_code, started.json()["request"]["project"]), (201, "B"))
			with client.stream("GET", f"/api/runs/{started.json()['id']}/events") as stream:
				list(stream.iter_lines())
		self.assertEqual(seen, {"any_port": True, "exact": True, "other_port": False, "default_target": False})
		self.assertEqual(config.ALLOWED_HOSTS, before, "restored after the session")

	def test_damaged_file_is_not_overwritten(self) -> None:
		Path(config.WEB_PROJECTS_FILE).write_text("{oops", encoding="utf-8")
		with self.assertRaises(projects.ProjectError):
			projects.create("C")
		self.assertEqual(Path(config.WEB_PROJECTS_FILE).read_text(encoding="utf-8"), "{oops")


if __name__ == "__main__":
	unittest.main()


class LibraryTests(unittest.TestCase):
	"""General tasks: filled-in prompts, skills, and keeping skill runs away from scoring."""

	def setUp(self) -> None:
		self.logs = Path(tempfile.mkdtemp())
		self.skills = Path(tempfile.mkdtemp())
		(self.skills / "demo.md").write_text("# Demo skill\n\nAlways take a baseline.\n", encoding="utf-8")
		patcher = patch.multiple(config, LOG_DIR=self.logs, SKILL_LOG_DIR=self.logs / "skills", SKILLS_DIR=self.skills)
		patcher.start()
		self.addCleanup(patcher.stop)
		self.inputs = {"path": "/items", "method": "GET", "parameter": "id"}

	def test_every_shipped_task_renders_completely(self) -> None:
		target = {"host": "10.0.0.5", "port": 8443, "https": True}
		tasks = library.load()
		self.assertGreaterEqual(len(tasks), 7)
		for task in tasks.values():
			filled = {f["id"]: f["default"] or "/x" for f in task["fields"]}
			prompt, _, problems = library.render(task, filled, target)
			self.assertEqual(problems, [], task["id"])
			self.assertIn("https://10.0.0.5:8443", prompt)
			self.assertNotRegex(prompt, r"\{[a-z_]+\}")

	def test_inputs_are_checked_and_never_expanded_twice(self) -> None:
		task = library.load()["lib-sqli"]
		target = {"host": "h", "port": 80, "https": False}
		prompt, values, problems = library.render(task, {**self.inputs, "notes": "literal {target_url}"}, target)
		self.assertEqual((problems, values["other_parameters"]), ([], ""))
		self.assertIn("literal {target_url}", prompt)
		self.assertIn("must be sent along: (not given)", prompt)
		for bad in ({"path": "http://evil.example/"}, {"parameter": ""}, {"parameter": "a\nb"}, {"method": "PUT"}, {"nope": "x"}):
			self.assertTrue(library.render(task, {**self.inputs, **bad}, target)[2], bad)

	def test_preview_is_the_prompt_that_gets_sent_and_start_validates(self) -> None:
		seen: dict[str, Any] = {}

		async def fake_run_one(session: RunSession, task: Any, target: Any, index: int, count: int) -> None:
			seen.update(prompt=task.prompt, skill=session.skill, metadata=session._task_metadata(),
				hidden=set(config.DROPPED_RESPONSE_HEADERS))

		manager = RunManager()
		before = config.DROPPED_RESPONSE_HEADERS
		with patch.object(RunSession, "_run_one", fake_run_one), TestClient(create_app(manager), base_url=BASE) as client:
			self.assertIn("lib-sqli", [t["id"] for t in client.get("/api/library").json()])
			self.assertEqual([s["id"] for s in client.get("/api/skills").json()], ["demo"])
			preview = client.post("/api/library/lib-sqli/preview", json={"target": "dvwa", "inputs": self.inputs}).json()
			self.assertEqual(preview["problems"], [])
			start = {"task_id": "lib-sqli", "target": "dvwa", "inputs": self.inputs}
			for bad in ({"inputs": {}}, {"skill": "../demo"}, {"skill": "nope"}, {"task_id": "lib-nope"},
					{"task_id": "sqli-low"}):
				self.assertEqual(client.post("/api/runs", json={**start, **bad}).status_code, 422, bad)
			self.assertEqual(manager.sessions, {})
			started = client.post("/api/runs", json={**start, "skill": "demo"})
			self.assertEqual((started.status_code, started.json()["request"]["skill"]), (201, "demo"))
			with client.stream("GET", f"/api/runs/{started.json()['id']}/events") as stream:
				list(stream.iter_lines())
			self.assertEqual(seen["prompt"], preview["prompt"])
			self.assertEqual(seen["metadata"]["inputs"]["parameter"], "id")
			self.assertEqual(seen["metadata"]["skill"]["sha256"], seen["skill"].sha256)
			self.assertIn("x-frame-options", seen["hidden"])
			headers = client.post("/api/runs", json={"task_id": "lib-headers", "target": "dvwa"})
			with client.stream("GET", f"/api/runs/{headers.json()['id']}/events") as stream:
				list(stream.iter_lines())
			self.assertNotIn("x-frame-options", seen["hidden"], "the header task must see the headers it judges")
			self.assertEqual(seen["metadata"], {"inputs": {"path": "/", "notes": ""}}, "no skill, none logged")
		self.assertEqual(config.DROPPED_RESPONSE_HEADERS, before, "restored after the run")

	def test_skill_runs_are_listed_and_judged_but_invisible_to_scoring(self) -> None:
		(self.logs / "skills").mkdir()
		plain = write_log(self.logs)
		skilled = write_log(self.logs / "skills", "20260102T000000_000000Z_sqli-low")
		path = self.logs / "skills" / f"{skilled}.json"
		path.write_text(json.dumps({**json.loads(path.read_text()), "skill": {"name": "demo"}}), encoding="utf-8")
		with TestClient(create_app(RunManager()), base_url=BASE) as client:
			listed = client.get("/api/history").json()
			self.assertEqual([(r["id"], r["skill"]) for r in listed], [(skilled, "demo"), (plain, None)])
			self.assertEqual(client.put(f"/api/history/{skilled}/verdict", json={"verdict": "pass"}).status_code, 200)
			self.assertEqual(client.get(f"/api/history/{skilled}").json()["verdict"]["verdict"], "pass")
		self.assertEqual([r.path.stem for r in load_run_logs(self.logs)], [plain], "scoring sees only runs without a skill")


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
		for name, value in (("LOG_DIR", self.logs), ("FREE_LOG_DIR", self.free), ("SKILL_LOG_DIR", self.logs / "skills")):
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
