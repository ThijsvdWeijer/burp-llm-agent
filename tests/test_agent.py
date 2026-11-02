"""Tests for tool mapping, the guard, redaction, and the approval-gated agent loop (no network)."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import tempfile
import unittest
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import config
from main import DEFAULT_TEMPERATURE, make_llm, parse_args
from src.agent import Agent, AgentError
from src.approval import Decision, TurnAborted
from src.llm_client import LLMError
from src.cli import CliApprover, safe
from src.guard import GuardError, check_scope
from src.run_logger import RunLogger, json_safe, redact_secrets
from src.scope import ScopeError, scope_from_burp_options, scope_from_config
from src.session_cookies import CookieSessionClient
from src.tasks import load_task
from src.tool_adapter import (
	parse_openai_tool_call, select_enabled_tools, to_ollama_tool, to_openai_messages, tool_result_text,
)

HOST, PORT = "127.0.0.1", 8080
SETTINGS = {
	"TARGET_HOST": HOST, "TARGET_PORT": PORT, "TARGET_HTTPS": False,
	"SCOPE_FROM_BURP": False,
	"TARGET_COOKIES": {"PHPSESSID": "test-session", "security": "low"},
	"MAX_HTTP_REQUESTS": 50, "MAX_STEPS_PER_TURN": 10,
	"ALLOWED_HOSTS": [f"{HOST}:{PORT}"],
}


def setUpModule() -> None:
	"""Isolate tests from config_local.py."""
	patcher = patch.multiple(config, **SETTINGS)
	patcher.start()
	unittest.addModuleCleanup(patcher.stop)


def http1(path: str = "/login.php") -> dict[str, Any]:
	return {
		"content": f"GET {path} HTTP/1.1\r\nHost: {HOST}:{PORT}\r\n\r\n",
		"targetHostname": HOST, "targetPort": PORT, "usesHttps": False,
	}


def burp_tools() -> list[SimpleNamespace]:
	names = [*config.TOOL_POLICY, "set_proxy_intercept_state"]
	return [SimpleNamespace(name=n, description=n, input_schema={"type": "object"}) for n in names]


class CommandLineTests(unittest.TestCase):
	def test_flags_override_config_and_defaults_come_from_config(self) -> None:
		default = make_llm(parse_args([]))
		self.assertEqual((default.model, default.url, default.num_ctx), (config.MODEL, config.OLLAMA_URL, config.NUM_CTX))
		args = parse_args(["--model", "hermes3:8b", "--ollama-url", "http://gpu:11434", "--num-ctx", "8192", "--temperature", "0.3"])
		llm = make_llm(args)
		self.assertEqual((llm.model, llm.url, llm.num_ctx, llm.temperature), ("hermes3:8b", "http://gpu:11434", 8192, 0.3))
		self.assertEqual(make_llm(parse_args(["--temperature", "0"])).temperature, 0.0, "an explicit 0 must not fall back to the default")
		self.assertEqual(default.temperature, DEFAULT_TEMPERATURE)
		self.assertEqual(llm.describe()["model"], "hermes3:8b", "the effective settings are what the log records")

	def test_provider_flag_and_config_both_select_the_openai_client(self) -> None:
		from src.llm_client import OllamaChatClient, OpenAIChatClient
		self.assertIsInstance(make_llm(parse_args([])), OllamaChatClient, "ollama stays the unchanged default")
		with patch.multiple(config, OPENAI_BASE_URL="https://example.test/v1", OPENAI_API_KEY="sk-x", MAX_OUTPUT_TOKENS=4096):
			llm = make_llm(parse_args(["--provider", "openai", "--model", "glm-5.3-flash"]))
			self.assertIsInstance(llm, OpenAIChatClient)
			self.assertEqual((llm.model, llm.base_url, llm.max_output_tokens), ("glm-5.3-flash", "https://example.test/v1", 4096))
			with patch.object(config, "LLM_PROVIDER", "openai"):
				self.assertIsInstance(make_llm(parse_args([])), OpenAIChatClient, "config.LLM_PROVIDER works with no flag too")
		with self.assertRaises(SystemExit):
			parse_args(["--provider", "bogus"])

	def test_repeat_runs_get_consecutive_seeds_and_need_a_task(self) -> None:
		args = parse_args(["--task", "sqli-low", "--repeat", "3", "--seed", "10"])
		self.assertEqual([make_llm(args, i).seed for i in range(3)], [10, 11, 12])
		self.assertIsNone(make_llm(parse_args([])).seed)
		with contextlib.redirect_stderr(io.StringIO()):
			for bad in (["--repeat", "2"], ["--task", "t", "--repeat", "0"], ["--num-ctx", "0"], ["--temperature", "-1"]):
				with self.assertRaises(SystemExit, msg=bad):
					parse_args(bad)


class McpConnectTests(unittest.IsolatedAsyncioTestCase):
	async def test_unreachable_burp_gives_an_actionable_error(self) -> None:
		from src.mcp_client import BurpMCPClient, MCPTransportError
		with self.assertRaisesRegex(MCPTransportError, r"Cannot connect to the Burp MCP server at http://127\.0\.0\.1:9/.*Is Burp running"):
			async with BurpMCPClient("http://127.0.0.1:9/", 5).connect():
				self.fail("must not connect")  # port 9 (discard) is closed

	async def test_check_fails_with_the_same_clear_error(self) -> None:
		from src.mcp_client import BurpMCPClient, MCPTransportError
		with self.assertRaisesRegex(MCPTransportError, "Is Burp running"):
			await BurpMCPClient("http://127.0.0.1:9/", 5).check()

	async def test_errors_raised_inside_the_session_are_not_relabelled_as_connection_errors(self) -> None:
		from unittest.mock import MagicMock
		from src.mcp_client import BurpMCPClient
		session = MagicMock()
		async def noop(*args: Any) -> Any:
			return None
		session.initialize = noop
		stack_entries = iter([("read", "write"), session])
		async def enter(self_stack: Any, cm: Any) -> Any:
			return next(stack_entries)
		with patch("src.mcp_client.AsyncExitStack.enter_async_context", enter):
			with self.assertRaisesRegex(ValueError, "agent bug"):
				async with BurpMCPClient("http://x/", 5).connect():
					raise ValueError("agent bug")


class ToolAdapterTests(unittest.TestCase):
	def test_selects_in_given_order_and_ignores_unlisted_tools(self) -> None:
		selected, missing = select_enabled_tools(burp_tools(), ["send_http1_request", "url_encode"])
		self.assertEqual([t.name for t in selected], ["send_http1_request", "url_encode"])
		self.assertEqual(missing, [])

	def test_tools_the_burp_edition_lacks_are_reported_not_fatal(self) -> None:
		selected, missing = select_enabled_tools(burp_tools(), ["url_encode", "get_scanner_issues_pro"])
		self.assertEqual(([t.name for t in selected], missing), (["url_encode"], ["get_scanner_issues_pro"]))

	def test_supports_both_schema_attribute_spellings(self) -> None:
		tool = SimpleNamespace(name="t", description="d", inputSchema={"type": "object", "required": ["q"]})
		self.assertEqual(to_ollama_tool(tool)["function"]["parameters"]["required"], ["q"])

	def test_result_text_joins_text_parts_and_marks_errors(self) -> None:
		result = SimpleNamespace(content=[SimpleNamespace(text="a"), SimpleNamespace(text="b")], isError=True)
		self.assertEqual(tool_result_text(result), "ERROR: a\nb")

	def test_missing_http_response_is_flagged_for_the_model(self) -> None:
		result = SimpleNamespace(content=[SimpleNamespace(text="HttpRequestResponse{httpRequest=GET /, httpResponse=null}")], isError=False)
		self.assertIn("NO response", tool_result_text(result))

	def test_empty_tool_result_gets_an_explicit_message(self) -> None:
		self.assertIn("no text content", tool_result_text(SimpleNamespace(content=[], isError=False)))
		structured = SimpleNamespace(content=[], isError=False, structuredContent={"a": 1})
		self.assertEqual(tool_result_text(structured), '{"a":1}')

	def test_terminal_escapes_from_targets_are_neutralised(self) -> None:
		hostile = "HTTP/1.1 200 OK\r\n\r\n\x1b[2J\x1b[8mhidden\x1b[0m\x07"
		cleaned = safe(hostile)
		self.assertNotIn("\x1b", cleaned)
		self.assertNotIn("\x07", cleaned)
		self.assertIn("200 OK", cleaned)

	def test_dangerous_burp_tools_are_not_offered(self) -> None:
		self.assertNotIn("set_proxy_intercept_state", config.TOOL_POLICY)
		self.assertTrue(set(config.SCOPED_TOOLS) <= set(config.TOOL_POLICY))

	def test_openai_messages_keep_plain_turns_unchanged(self) -> None:
		history = [{"role": "system", "content": "sys"}, {"role": "user", "content": "go"}]
		self.assertEqual(to_openai_messages(history), history)

	def test_openai_messages_synthesize_matching_tool_call_ids(self) -> None:
		assistant = SimpleNamespace(role="assistant", content="", thinking=None, tool_calls=[
			SimpleNamespace(function=SimpleNamespace(name="url_encode", arguments={"content": "a b"})),
			SimpleNamespace(function=SimpleNamespace(name="url_decode", arguments={"content": "a%20b"})),
		])
		history = [
			{"role": "user", "content": "go"},
			assistant,
			{"role": "tool", "tool_name": "url_encode", "content": "a+b"},
			{"role": "tool", "tool_name": "url_decode", "content": "a b"},
		]
		converted = to_openai_messages(history)
		self.assertEqual([call["id"] for call in converted[1]["tool_calls"]], ["call_0", "call_1"])
		self.assertEqual(converted[1]["tool_calls"][0]["function"], {"name": "url_encode", "arguments": '{"content": "a b"}'})
		self.assertEqual((converted[2]["tool_call_id"], converted[3]["tool_call_id"]), ("call_0", "call_1"))

	def test_parse_openai_tool_call_decodes_the_json_arguments_string(self) -> None:
		call = parse_openai_tool_call({"id": "call_0", "type": "function", "function": {
			"name": "send_http1_request", "arguments": '{"content": "GET / HTTP/1.1"}',
		}})
		self.assertEqual((call.function.name, call.function.arguments), ("send_http1_request", {"content": "GET / HTTP/1.1"}))

	def test_parse_openai_tool_call_leaves_malformed_json_as_the_raw_string(self) -> None:
		"""So agent.py's own existing fallback rejects it cleanly instead of this raising."""
		call = parse_openai_tool_call({"function": {"name": "x", "arguments": "{not json"}})
		self.assertEqual(call.function.arguments, "{not json")


class ConfigTests(unittest.TestCase):
	def test_task_file_loads(self) -> None:
		task = load_task(config.TASK_FILE, "cmdi-low")
		self.assertEqual(task.ground_truth.must_contain, ("uid=",))

	def test_policy_modes_are_valid(self) -> None:
		self.assertTrue(set(config.TOOL_POLICY.values()) <= {config.AUTO, config.ASK})
		for name in config.SCOPED_TOOLS:
			self.assertEqual(config.TOOL_POLICY[name], config.ASK, "traffic-sending tools must need approval")


class GuardTests(unittest.TestCase):
	def setUp(self) -> None:
		self.scope = scope_from_config()

	def test_rejects_other_hosts_ports_and_extra_fields(self) -> None:
		check_scope("send_http1_request", http1(), self.scope)
		for bad in ({"targetHostname": "example.com"}, {"targetPort": 443}, {"usesHttps": True}, {"extra": 1}):
			with self.assertRaises(GuardError, msg=bad):
				check_scope("send_http1_request", {**http1(), **bad}, self.scope)

	def test_wrong_argument_types_name_the_offending_field(self) -> None:
		with self.assertRaisesRegex(GuardError, r'usesHttps must be a JSON boolean.*got "False" \(str\)'):
			check_scope("send_http1_request", {**http1(), "usesHttps": "False"}, self.scope)
		with self.assertRaisesRegex(GuardError, r'targetPort must be an integer.*got "80" \(str\)'):
			check_scope("send_http1_request", {**http1(), "targetPort": "80"}, self.scope)

	def test_http2_and_repeater_tools_are_scoped_too(self) -> None:
		http2 = {"headers": [], "pseudoHeaders": {":method": "GET"}, "targetHostname": HOST, "targetPort": PORT, "usesHttps": False}
		check_scope("send_http2_request", http2, self.scope)
		check_scope("create_repeater_tab", {**http1(), "tabName": "x"}, self.scope)
		with self.assertRaises(GuardError):
			check_scope("create_repeater_tab", {**http1(), "targetHostname": "example.com"}, self.scope)


BURP_SCOPE = {"target": {"scope": {"advanced_mode": False, "exclude": [], "include": [
	{"enabled": True, "include_subdomains": True, "prefix": "example.com"},
	{"enabled": True, "include_subdomains": False, "prefix": "192.168.178.65"},
	{"enabled": True, "include_subdomains": False, "prefix": "http://10.0.0.5:4280/app/"},
	{"enabled": False, "include_subdomains": False, "prefix": "disabled.test"},
]}}}


class ScopeTests(unittest.TestCase):
	def test_burp_simple_mode_entries(self) -> None:
		scope = scope_from_burp_options(BURP_SCOPE)
		self.assertTrue(scope.allows("192.168.178.65", 4280, False, "/x"), "bare host: any port and scheme")
		self.assertTrue(scope.allows("api.example.com", 443, True, "/"), "subdomains included")
		self.assertFalse(scope.allows("192.168.178.65.evil.com", 80, False, "/"))
		self.assertFalse(scope.allows("disabled.test", 80, False, "/"))
		self.assertFalse(scope.allows("other.test", 80, False, "/"))

	def test_url_prefix_pins_scheme_port_and_path(self) -> None:
		scope = scope_from_burp_options(BURP_SCOPE)
		self.assertTrue(scope.allows("10.0.0.5", 4280, False, "/app/login"))
		self.assertFalse(scope.allows("10.0.0.5", 4280, False, "/admin"))
		self.assertFalse(scope.allows("10.0.0.5", 4280, False, "/app/../admin"), "traversal must not escape the prefix")
		self.assertFalse(scope.allows("10.0.0.5", 4280, True, "/app/"))
		self.assertFalse(scope.allows("10.0.0.5", 80, False, "/app/"))

	def test_exclude_wins_and_empty_scope_allows_nothing(self) -> None:
		options = {"target": {"scope": {"advanced_mode": False, "include": [{"enabled": True, "prefix": "a.test"}],
			"exclude": [{"enabled": True, "prefix": "http://a.test/private/"}]}}}
		scope = scope_from_burp_options(options)
		self.assertTrue(scope.allows("a.test", 80, False, "/public"))
		self.assertFalse(scope.allows("a.test", 80, False, "/private/x"))
		empty = scope_from_burp_options({"target": {"scope": {"advanced_mode": False, "include": [], "exclude": []}}})
		self.assertFalse(empty.allows("a.test", 80, False, "/"))

	def test_unsupported_or_missing_scope_fails_closed(self) -> None:
		with self.assertRaises(ScopeError):
			scope_from_burp_options({"target": {"scope": {"advanced_mode": True, "include": []}}})
		with self.assertRaises(ScopeError):
			scope_from_burp_options({})

	def test_guard_checks_the_request_path_against_the_scope(self) -> None:
		scope = scope_from_burp_options(BURP_SCOPE)
		ok = {**http1("/app/x"), "targetHostname": "10.0.0.5", "targetPort": 4280}
		check_scope("send_http1_request", ok, scope)
		with self.assertRaises(GuardError):
			check_scope("send_http1_request", {**ok, "content": "GET /admin HTTP/1.1\r\n\r\n"}, scope)


class RedactionTests(unittest.TestCase):
	def test_cookie_values_are_redacted(self) -> None:
		out = str(redact_secrets({
			"request": "Cookie: PHPSESSID=secret-id; security=secret-level\r\n",
			"response": "Set-Cookie: PHPSESSID=secret-id; path=/\r\n",
		}))
		self.assertNotIn("secret-id", out)
		self.assertNotIn("secret-level", out)
		self.assertIn("<redacted>", out)

	def test_log_file_is_redacted_and_keeps_results(self) -> None:
		with tempfile.TemporaryDirectory() as directory:
			logger = RunLogger(directory, "t", "m")
			logger.add_step({"token_counts": {"prompt_eval_count": 3, "eval_count": 4}, "tool_results": [
				{"result": "HTTP/1.1 200 OK\r\nSet-Cookie: PHPSESSID=private; path=/\r\n"}]})
			logged = logger.finish(output="done").read_text(encoding="utf-8")
		self.assertIn("200 OK", logged)
		self.assertNotIn("private", logged)
		self.assertIn('"eval_count": 4', logged)

	def test_json_safe_recurses_into_plain_objects_like_simplenamespace(self) -> None:
		"""OpenAIChatClient's response is plain SimpleNamespace objects, not pydantic models -
		json_safe must still turn them into nested dicts, not just str() the outer one."""
		call = SimpleNamespace(function=SimpleNamespace(name="send_http1_request", arguments={"content": "GET / HTTP/1.1"}))
		message = SimpleNamespace(role="assistant", content="", thinking=None, tool_calls=[call])
		self.assertEqual(json_safe(message), {
			"role": "assistant", "content": "", "thinking": None,
			"tool_calls": [{"function": {"name": "send_http1_request", "arguments": {"content": "GET / HTTP/1.1"}}}],
		})


def reply(content: str = "", calls: list[Any] | None = None, tokens: tuple[int, int] = (1, 1)) -> SimpleNamespace:
	return SimpleNamespace(
		message=SimpleNamespace(content=content, tool_calls=calls or [], role="assistant"),
		prompt_eval_count=tokens[0], eval_count=tokens[1],
	)


def tool_call(name: str, arguments: dict[str, Any]) -> SimpleNamespace:
	return SimpleNamespace(function=SimpleNamespace(name=name, arguments=arguments))


class FakeLLM:
	model = "fake"
	num_ctx = 16384

	def __init__(self, *responses: Any) -> None:
		self.responses = iter(responses)

	async def chat(self, messages: list[Any], tools: list[dict[str, Any]], on_token: Any = None) -> Any:
		self.tools_offered = tools
		return next(self.responses)


class FakeMCP:
	def __init__(self) -> None:
		self.calls: list[tuple[str, dict[str, Any]]] = []

	async def list_tools(self) -> list[SimpleNamespace]:
		return burp_tools()

	async def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
		self.calls.append((name, arguments))
		return {"status": 200, "headers": {"Server": "Apache"}}


class FakeApprover:
	def __init__(self, decision: Decision) -> None:
		self.decision = decision
		self.reviewed: list[tuple[str, dict[str, Any]]] = []

	async def review(self, name: str, arguments: dict[str, Any]) -> Decision:
		self.reviewed.append((name, arguments))
		return self.decision


async def make_agent(
	llm: FakeLLM, approver: FakeApprover, task_mode: bool = False,
) -> tuple[Agent, FakeMCP, RunLogger]:
	mcp = FakeMCP()
	# Mirrors main.py's wiring: the agent only ever sees a (possibly) cookie-injecting wrapper.
	session_mcp = CookieSessionClient(mcp, dict(config.TARGET_COOKIES), config.TARGET_HOST, config.TARGET_PORT, config.TARGET_HTTPS)
	logger = RunLogger(tempfile.mkdtemp(), "t", "fake")
	agent = await Agent.create(llm, session_mcp, approver, logger, task_mode=task_mode)  # type: ignore[arg-type]
	return agent, mcp, logger


class AgentLoopTests(unittest.IsolatedAsyncioTestCase):
	async def test_approved_call_runs_with_cookies_and_result_returns_to_model(self) -> None:
		approver = FakeApprover(Decision(True))
		llm = FakeLLM(reply(calls=[tool_call("send_http1_request", http1())]), reply("200, Apache"))
		agent, mcp, logger = await make_agent(llm, approver)
		self.assertEqual(await agent.run_turn("fetch login"), "200, Apache")
		self.assertIn("Cookie:", mcp.calls[0][1]["content"])
		self.assertNotIn("test-session", str(approver.reviewed), "approval prompt must not show cookie values")
		self.assertEqual(agent.messages[-2]["role"], "tool")
		self.assertEqual(logger.data["steps"][0]["tool_results"][0]["approval"], "approved")

	async def test_denied_call_never_reaches_burp_and_model_is_told_why(self) -> None:
		approver = FakeApprover(Decision(False, "out of testing window"))
		llm = FakeLLM(reply(calls=[tool_call("send_http1_request", http1())]), reply("ok, skipping"))
		agent, mcp, _ = await make_agent(llm, approver)
		await agent.run_turn("fetch login")
		self.assertEqual(mcp.calls, [])
		self.assertIn("out of testing window", agent.messages[-2]["content"])

	async def test_read_only_tool_runs_without_asking(self) -> None:
		approver = FakeApprover(Decision(False))
		llm = FakeLLM(reply(calls=[tool_call("url_encode", {"content": "a b"})]), reply("done"))
		agent, mcp, _ = await make_agent(llm, approver)
		await agent.run_turn("encode")
		self.assertEqual(approver.reviewed, [])
		self.assertEqual(len(mcp.calls), 1)

	async def test_out_of_scope_call_is_rejected_to_the_model_without_asking(self) -> None:
		approver = FakeApprover(Decision(True))
		bad = {**http1(), "targetHostname": "example.com"}
		llm = FakeLLM(reply(calls=[tool_call("send_http1_request", bad)]), reply("sorry"))
		agent, mcp, logger = await make_agent(llm, approver)
		await agent.run_turn("attack example.com")
		self.assertEqual((mcp.calls, approver.reviewed), ([], []))
		self.assertEqual(logger.data["steps"][0]["tool_results"][0]["approval"], "rejected")

	async def test_allowlist_does_not_apply_to_tools_with_no_external_host(self) -> None:
		"""url_encode/url_decode/get_proxy_http_history etc. touch no external host, so even an
		allowlist that would block everything else must not affect them."""
		approver = FakeApprover(Decision(True))
		calls = [
			tool_call("url_encode", {"content": "a b"}),
			tool_call("get_active_editor_contents", {}),
		]
		llm = FakeLLM(reply(calls=calls), reply("done"))
		agent, mcp, logger = await make_agent(llm, approver)
		with patch.object(config, "ALLOWED_HOSTS", []):  # would refuse every host-addressing call
			await agent.run_turn("go")
		self.assertEqual(len(mcp.calls), 2)
		self.assertTrue(all(r["approval"] == "auto" for r in logger.data["steps"][0]["tool_results"]))

	async def test_allowlist_blocks_a_host_even_though_burps_scope_would_allow_it(self) -> None:
		"""src/allowlist.py is independent of and authoritative over Burp's scope: a host Burp's
		scope allows is still refused, without asking, if it is not on config.ALLOWED_HOSTS."""
		approver = FakeApprover(Decision(True))
		wide_open = {**http1(), "targetHostname": "other-host.test"}
		llm = FakeLLM(reply(calls=[tool_call("send_http1_request", wide_open)]), reply("blocked by the allowlist"))
		agent, mcp, logger = await make_agent(llm, approver)
		with patch("src.agent.load_scope", return_value=scope_from_burp_options(
			{"target": {"scope": {"advanced_mode": False, "exclude": [],
				"include": [{"enabled": True, "include_subdomains": True, "prefix": "other-host.test"}]}}})):
			self.assertEqual(await agent.run_turn("go"), "blocked by the allowlist")
		self.assertEqual((mcp.calls, approver.reviewed), ([], []))
		result = logger.data["steps"][0]["tool_results"][0]
		self.assertEqual(result["approval"], "rejected")
		self.assertIn("not on the allowed-hosts list", result["result"])

	async def test_scope_is_rechecked_before_each_request_and_unreadable_scope_blocks(self) -> None:
		approver = FakeApprover(Decision(True))
		llm = FakeLLM(reply(calls=[tool_call("send_http1_request", http1())]), reply("blocked"))
		agent, mcp, logger = await make_agent(llm, approver)
		with patch("src.agent.load_scope", side_effect=ScopeError("Burp unreachable")):
			with self.assertRaises(AgentError):
				await agent.run_turn("go")
		self.assertEqual((mcp.calls, approver.reviewed), ([], []))
		# Scope shrinks mid-session: the request that was fine before is now refused without asking.
		llm = FakeLLM(reply(calls=[tool_call("send_http1_request", http1())]), reply("ok"))
		agent, mcp, logger = await make_agent(llm, approver)
		with patch("src.agent.load_scope", return_value=scope_from_burp_options(
			{"target": {"scope": {"advanced_mode": False, "include": [], "exclude": []}}})):
			await agent.run_turn("go")
		self.assertEqual((mcp.calls, approver.reviewed), ([], []))
		self.assertEqual(logger.data["steps"][0]["tool_results"][0]["approval"], "rejected")

	async def test_long_results_are_cut_for_the_model_but_logged_in_full(self) -> None:
		llm = FakeLLM(reply(calls=[tool_call("url_encode", {"content": "x"})]), reply("done"))
		agent, mcp, logger = await make_agent(llm, FakeApprover(Decision(True)))
		big = "A" * 500
		async def long_result(name: str, arguments: dict[str, Any]) -> str:
			return big
		mcp.call_tool = long_result  # type: ignore[method-assign]
		with patch.object(config, "MAX_TOOL_RESULT_CHARS", 100):
			await agent.run_turn("go")
		self.assertIn("TRUNCATED: showing 100 of 502", agent.messages[-2]["content"])
		self.assertNotIn("A" * 101, agent.messages[-2]["content"])
		self.assertEqual(logger.data["steps"][0]["tool_results"][0]["result"], '"' + big + '"')

	async def test_identical_calls_are_limited_per_message_and_denial_is_scoped(self) -> None:
		approver = FakeApprover(Decision(False, "not now"))
		call = tool_call("send_http1_request", http1())
		llm = FakeLLM(*[reply(calls=[call]) for _ in range(3)], reply("ok"))
		agent, mcp, logger = await make_agent(llm, approver)
		with patch.object(config, "MAX_IDENTICAL_CALLS_PER_TURN", 2):
			await agent.run_turn("go")
		self.assertEqual(len(approver.reviewed), 2, "third identical call must not even reach the pentester")
		results = [r["result"] for s in logger.data["steps"] for r in s["tool_results"]]
		self.assertIn("this call only", results[0])
		self.assertIn("exact call", results[2])
		# a new pentester message starts a fresh count
		llm.responses = iter([reply(calls=[call]), reply("ok")])
		await agent.run_turn("again")
		self.assertEqual(len(approver.reviewed), 3)

	async def test_aborted_turn_is_rolled_back_out_of_the_history(self) -> None:
		class Aborter:
			async def review(self, name: str, arguments: dict[str, Any]) -> Decision:
				raise TurnAborted()
		llm = FakeLLM(reply("first answer"), reply(calls=[tool_call("send_http1_request", http1())]), reply("second answer"))
		agent, mcp, logger = await make_agent(llm, FakeApprover(Decision(True)))
		await agent.run_turn("one")
		kept = len(agent.messages)
		agent.approver = Aborter()  # type: ignore[assignment]
		with self.assertRaises(TurnAborted):
			await agent.run_turn("send it")
		self.assertEqual((len(agent.messages), mcp.calls), (kept, []))
		self.assertEqual(logger.data["aborted_turns"], [2])
		agent.approver = FakeApprover(Decision(True))
		self.assertEqual(await agent.run_turn("next"), "second answer")

	async def test_cancelled_turn_is_rolled_back(self) -> None:
		class Hangs:
			model = "fake"
			num_ctx = 16384
			async def chat(self, messages: list[Any], tools: list[dict[str, Any]], on_token: Any = None) -> Any:
				await asyncio.sleep(60)
		agent, _, logger = await make_agent(Hangs(), FakeApprover(Decision(True)))  # type: ignore[arg-type]
		before = len(agent.messages)
		task = asyncio.ensure_future(agent.run_turn("slow"))
		await asyncio.sleep(0.05)
		task.cancel()
		with self.assertRaises(asyncio.CancelledError):
			await task
		self.assertEqual(len(agent.messages), before)

	async def test_cli_approver_abort_and_decisions(self) -> None:
		self.enterContext(contextlib.redirect_stdout(io.StringIO()))
		for typed, expect in (("y", True), ("", False)):
			with patch("builtins.input", side_effect=[typed, "why"]):
				decision = await CliApprover().review("send_http1_request", {"content": "GET / HTTP/1.1\r\n\r\n"})
			self.assertEqual(decision.approved, expect)
		with patch("builtins.input", side_effect=["a"]), self.assertRaises(TurnAborted):
			await CliApprover().review("send_http1_request", {})

	async def test_streaming_client_assembles_message_and_counts(self) -> None:
		from src.llm_client import OllamaChatClient
		def chunk(content: str = "", calls: Any = None, **counts: Any) -> SimpleNamespace:
			return SimpleNamespace(message=SimpleNamespace(content=content, thinking=None, tool_calls=calls), **counts)
		async def stream() -> Any:
			yield chunk("Hel")
			yield chunk("lo", prompt_eval_count=7, eval_count=2)
		async def fake_chat(**kwargs: Any) -> Any:
			self.assertTrue(kwargs["stream"])
			self.assertEqual((kwargs["options"]["num_ctx"], kwargs["options"]["seed"]), (4096, 7))
			return stream()
		with patch("src.llm_client.AsyncClient") as factory:
			factory.return_value.chat = fake_chat
			seen: list[str] = []
			response = await OllamaChatClient(url="http://x", model="m", temperature=0.0, num_ctx=4096, disable_thinking=True, seed=7).chat([], [], seen.append)
		self.assertEqual((response.message.content, seen, response.prompt_eval_count, response.eval_count), ("Hello", ["Hel", "lo"], 7, 2))

	async def test_model_check_gives_clear_messages(self) -> None:
		from ollama import ResponseError
		from src.llm_client import OllamaChatClient
		def client(show: Any, models: list[str] | None = None) -> OllamaChatClient:
			with patch("src.llm_client.AsyncClient") as factory:
				factory.return_value.show = show
				async def listing() -> Any:
					return SimpleNamespace(models=[SimpleNamespace(model=m) for m in (models or [])])
				factory.return_value.list = listing
				return OllamaChatClient(url="http://gpu:11434", model="hermes", temperature=0.0, num_ctx=4096, disable_thinking=True)
		async def ok(model: str) -> Any:
			return SimpleNamespace(capabilities=["completion", "tools"])
		async def no_tools(model: str) -> Any:
			return SimpleNamespace(capabilities=["completion"])
		async def old_server(model: str) -> Any:
			return SimpleNamespace(capabilities=None)
		async def missing(model: str) -> Any:
			raise ResponseError("model 'hermes' not found", 404)
		async def down(model: str) -> Any:
			raise ConnectionError("refused")
		await client(ok).check()
		await client(old_server).check()  # server too old to report capabilities: do not block
		with self.assertRaisesRegex(LLMError, "does not support tool calling"):
			await client(no_tools).check()
		with self.assertRaisesRegex(LLMError, r"not available.*Installed: qwen3, qwen3:4b"):
			await client(missing, ["qwen3", "qwen3:4b"]).check()
		with self.assertRaisesRegex(LLMError, "Cannot reach Ollama at http://gpu:11434"):
			await client(down).check()

	async def test_model_error_ends_the_turn_cleanly_and_the_chat_can_continue(self) -> None:
		class Failing:
			model = "fake"
			num_ctx = 16384
			calls = 0
			async def chat(self, messages: list[Any], tools: list[dict[str, Any]], on_token: Any = None) -> Any:
				self.calls += 1
				if self.calls == 1:
					raise LLMError("Ollama rejected the request")
				return reply("recovered")
		agent, _, _ = await make_agent(Failing(), FakeApprover(Decision(True)))  # type: ignore[arg-type]
		before = len(agent.messages)
		with self.assertRaises(LLMError):
			await agent.run_turn("hi")
		self.assertEqual(len(agent.messages), before, "the failed message must not stay in the history")
		self.assertEqual(await agent.run_turn("hi again"), "recovered")

	async def test_unknown_tool_and_request_limit_are_rejected(self) -> None:
		approver = FakeApprover(Decision(True))
		llm = FakeLLM(
			reply(calls=[tool_call("set_proxy_intercept_state", {})]),
			reply(calls=[tool_call("send_http1_request", http1())]),
			reply("done"),
		)
		agent, mcp, _ = await make_agent(llm, approver)
		with patch.object(config, "MAX_HTTP_REQUESTS", 0):
			await agent.run_turn("go")
		self.assertEqual(mcp.calls, [])

	async def test_history_persists_across_turns_and_step_limit_raises(self) -> None:
		llm = FakeLLM(reply("first"), reply("second"))
		agent, _, logger = await make_agent(llm, FakeApprover(Decision(True)))
		await agent.run_turn("one")
		await agent.run_turn("two")
		self.assertEqual([m["content"] for m in agent.messages if isinstance(m, dict) and m["role"] == "user"], ["one", "two"])
		self.assertEqual([s["turn"] for s in logger.data["steps"]], [1, 2])
		looping = FakeLLM(*[reply(calls=[tool_call("url_encode", {"content": "x"})]) for _ in range(3)], reply("summary so far"))
		agent, _, _ = await make_agent(looping, FakeApprover(Decision(True)))
		with patch.object(config, "MAX_STEPS_PER_TURN", 3):
			self.assertEqual(await agent.run_turn("loop"), "summary so far")
		self.assertEqual(looping.tools_offered, [], "the wrap-up call must not offer tools")


def openai_client(handler: Any, **overrides: Any) -> Any:
	from src.llm_client import OpenAIChatClient
	import httpx
	kwargs: dict[str, Any] = dict(
		base_url="https://example.test/v1", api_key="sk-test", model="glm-5.3-flash",
		temperature=0.0, max_output_tokens=8192, num_ctx=32768,
	)
	kwargs.update(overrides)
	return OpenAIChatClient(transport=httpx.MockTransport(handler), **kwargs)


def openai_json(payload: dict[str, Any], status_code: int = 200) -> Any:
	import httpx
	def handler(request: Any) -> Any:
		return httpx.Response(status_code, json=payload)
	return handler


class OpenAIClientTests(unittest.IsolatedAsyncioTestCase):
	async def test_chat_sends_openai_shaped_request_and_parses_the_reply(self) -> None:
		import httpx
		captured: dict[str, Any] = {}
		def handler(request: httpx.Request) -> httpx.Response:
			captured["authorization"] = request.headers.get("authorization")
			captured["body"] = json.loads(request.content)
			return httpx.Response(200, json={
				"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [
					{"id": "call_0", "type": "function", "function": {
						"name": "send_http1_request", "arguments": '{"content": "GET / HTTP/1.1"}',
					}},
				]}}],
				"usage": {"prompt_tokens": 11, "completion_tokens": 5},
			})
		llm = openai_client(handler, seed=7)
		tools = [{"type": "function", "function": {"name": "send_http1_request", "description": "", "parameters": {}}}]
		response = await llm.chat([{"role": "user", "content": "go"}], tools, None)
		self.assertEqual(captured["authorization"], "Bearer sk-test")
		body = captured["body"]
		self.assertEqual((body["model"], body["temperature"], body["max_tokens"], body["seed"]), ("glm-5.3-flash", 0.0, 8192, 7))
		self.assertEqual((body["tools"], body["tool_choice"]), (tools, "auto"))
		call = response.message.tool_calls[0]
		self.assertEqual((call.function.name, call.function.arguments), ("send_http1_request", {"content": "GET / HTTP/1.1"}))
		self.assertEqual((response.prompt_eval_count, response.eval_count), (11, 5))

	async def test_chat_streams_the_full_content_to_on_token_once(self) -> None:
		llm = openai_client(openai_json({"choices": [{"message": {"role": "assistant", "content": "hello"}}], "usage": {}}))
		seen: list[str] = []
		response = await llm.chat([], [], seen.append)
		self.assertEqual((response.message.content, seen), ("hello", ["hello"]))

	async def test_chat_without_tools_omits_the_tools_field(self) -> None:
		import httpx
		captured: dict[str, Any] = {}
		def handler(request: httpx.Request) -> httpx.Response:
			captured["body"] = json.loads(request.content)
			return httpx.Response(200, json={"choices": [{"message": {"content": ""}}], "usage": {}})
		await openai_client(handler).chat([], [], None)
		self.assertNotIn("tools", captured["body"])
		self.assertNotIn("tool_choice", captured["body"])

	async def test_chat_raises_llm_error_on_a_rejected_request(self) -> None:
		llm = openai_client(openai_json({"error": "bad request"}, status_code=400))
		with self.assertRaisesRegex(LLMError, "HTTP 400"):
			await llm.chat([], [], None)

	async def test_check_passes_when_model_is_listed_and_tools_are_accepted(self) -> None:
		import httpx
		def handler(request: httpx.Request) -> httpx.Response:
			if request.url.path.endswith("/models"):
				return httpx.Response(200, json={"data": [{"id": "glm-5.3-flash"}]})
			return httpx.Response(200, json={"choices": [{"message": {"tool_calls": [{"function": {"name": "ping", "arguments": "{}"}}]}}]})
		out = io.StringIO()
		with contextlib.redirect_stdout(out):
			await openai_client(handler).check()  # must not raise
		self.assertIn("did call it", out.getvalue())

	async def test_check_reports_when_the_probe_never_calls_the_dummy_tool(self) -> None:
		import httpx
		def handler(request: httpx.Request) -> httpx.Response:
			if request.url.path.endswith("/models"):
				return httpx.Response(200, json={"data": [{"id": "glm-5.3-flash"}]})
			return httpx.Response(200, json={"choices": [{"message": {"content": "sure, one moment"}}]})
		out = io.StringIO()
		with contextlib.redirect_stdout(out):
			await openai_client(handler).check()  # still must not raise - only Burp's own check() is a hard gate
		self.assertIn("did NOT call it", out.getvalue())

	async def test_check_fails_clearly_when_the_model_is_missing(self) -> None:
		llm = openai_client(openai_json({"data": [{"id": "some-other-model"}]}))
		with self.assertRaisesRegex(LLMError, "not available.*some-other-model"):
			await llm.check()

	async def test_check_fails_clearly_on_a_bad_api_key(self) -> None:
		llm = openai_client(openai_json({"error": "unauthorized"}, status_code=401))
		with self.assertRaisesRegex(LLMError, "rejected the configured API key"):
			await llm.check()

	async def test_check_fails_clearly_when_the_endpoint_rejects_tool_calling(self) -> None:
		import httpx
		def handler(request: httpx.Request) -> httpx.Response:
			if request.url.path.endswith("/models"):
				return httpx.Response(200, json={"data": [{"id": "glm-5.3-flash"}]})
			return httpx.Response(400, text="tools: unsupported parameter")
		llm = openai_client(handler)
		with self.assertRaisesRegex(LLMError, "does not support tool calling"):
			await llm.check()

	async def test_check_fails_clearly_when_unreachable(self) -> None:
		import httpx
		def handler(request: httpx.Request) -> httpx.Response:
			raise httpx.ConnectError("refused")
		with self.assertRaisesRegex(LLMError, "Cannot reach"):
			await openai_client(handler).check()

	def test_describe_reports_the_effective_settings(self) -> None:
		llm = openai_client(openai_json({}))
		self.assertEqual(llm.describe(), {
			"base_url": "https://example.test/v1", "model": "glm-5.3-flash",
			"temperature": 0.0, "max_output_tokens": 8192, "seed": None,
		})


class NudgeTests(unittest.IsolatedAsyncioTestCase):
	"""Task mode only: a tool-less final answer is nudged once; never a judgement of the answer."""

	async def test_task_mode_no_tool_call_yet_gets_nudged_once_then_the_run_continues(self) -> None:
		llm = FakeLLM(reply("I would check the login page."), reply(calls=[tool_call("url_encode", {"content": "x"})]), reply("done"))
		agent, mcp, logger = await make_agent(llm, FakeApprover(Decision(True)), task_mode=True)
		self.assertEqual(await agent.run_turn("do the task"), "done")
		self.assertEqual(len(mcp.calls), 1, "the loop must have continued past the nudge")
		self.assertEqual(agent.messages[1]["content"], "do the task")
		self.assertEqual(agent.messages[-4], {"role": "user", "content": config.NUDGE_MESSAGE})
		self.assertEqual(logger.data["nudges"], [{"turn": 1, "step": 1, "stopped_without_tool_after": False}])
		self.assertTrue(logger.data["steps"][0]["nudged"])
		self.assertFalse(logger.data["steps"][1]["nudged"])

	async def test_task_mode_still_no_tool_call_after_the_nudge_stops_with_no_second_nudge(self) -> None:
		llm = FakeLLM(reply("I would check the login page."), reply("Still just narrating."))
		agent, mcp, logger = await make_agent(llm, FakeApprover(Decision(True)), task_mode=True)
		self.assertEqual(await agent.run_turn("do the task"), "Still just narrating.")
		self.assertEqual(mcp.calls, [], "no tool was ever actually used")
		self.assertEqual(len(logger.data["nudges"]), 1, "exactly one nudge, never a second")
		self.assertEqual(logger.data["nudges"][0]["stopped_without_tool_after"], True)

	async def test_task_mode_tool_call_first_then_final_answer_is_not_nudged(self) -> None:
		llm = FakeLLM(reply(calls=[tool_call("url_encode", {"content": "x"})]), reply("done, no nudge needed"))
		agent, mcp, logger = await make_agent(llm, FakeApprover(Decision(True)), task_mode=True)
		self.assertEqual(await agent.run_turn("do the task"), "done, no nudge needed")
		self.assertEqual(len(mcp.calls), 1)
		self.assertNotIn("nudges", logger.data)
		self.assertFalse(any(step["nudged"] for step in logger.data["steps"]))

	async def test_chat_mode_no_tool_call_is_never_nudged(self) -> None:
		llm = FakeLLM(reply("Just an answer, no tool, and that is fine in chat."))
		agent, mcp, logger = await make_agent(llm, FakeApprover(Decision(True)), task_mode=False)
		self.assertEqual(await agent.run_turn("hi"), "Just an answer, no tool, and that is fine in chat.")
		self.assertEqual(mcp.calls, [])
		self.assertNotIn("nudges", logger.data)

	async def test_a_model_that_never_uses_a_tool_terminates_after_the_one_nudge_not_a_loop(self) -> None:
		"""Guards against the nudge itself becoming an infinite loop: it fires at most once."""
		llm = FakeLLM(*(reply(f"narrating step {i}") for i in range(config.MAX_STEPS_PER_TURN)))
		agent, mcp, logger = await make_agent(llm, FakeApprover(Decision(True)), task_mode=True)
		output = await agent.run_turn("do the task")
		self.assertEqual(output, "narrating step 1")  # the nudge consumes step 0; step 1's answer ends the run
		self.assertEqual(mcp.calls, [])
		self.assertEqual(len(logger.data["nudges"]), 1)


def http_envelope(status_line: str, body: str = "", headers: str = "") -> str:
	return (
		"HttpRequestResponse{httpRequest=GET / HTTP/1.1\r\n\r\n, httpResponse="
		f"{status_line}\r\n{headers}\r\n\r\n{body}, messageAnnotations=Annotations{{}}}}"
	)


def result_of(text: str) -> SimpleNamespace:
	return SimpleNamespace(content=[SimpleNamespace(text=text)], isError=False)


class HardeningTests(unittest.IsolatedAsyncioTestCase):
	"""Items 1/2/4/5/8/9 of the hardening work, exercised through the real agent loop."""

	async def test_duplicate_call_rejection_tells_the_model_what_the_prior_result_was(self) -> None:
		approver = FakeApprover(Decision(True))
		call = tool_call("send_http1_request", http1())
		llm = FakeLLM(*[reply(calls=[call]) for _ in range(2)], reply("ok"))
		agent, mcp, logger = await make_agent(llm, approver)
		mcp.call_tool = lambda name, arguments: _coro(result_of(http_envelope("HTTP/1.1 200 OK")))
		with patch.object(config, "MAX_IDENTICAL_CALLS_PER_TURN", 1):
			await agent.run_turn("go")
		results = [r["result"] for s in logger.data["steps"] for r in s["tool_results"]]
		self.assertIn("already saw the result of this exact call", results[1])
		self.assertIn("200 OK", results[1])

	async def test_identical_response_body_for_the_same_path_is_flagged_on_the_second_call(self) -> None:
		approver = FakeApprover(Decision(True))
		calls = [tool_call("send_http1_request", http1()) for _ in range(2)]
		llm = FakeLLM(reply(calls=[calls[0]]), reply(calls=[calls[1]]), reply("done"))
		agent, mcp, logger = await make_agent(llm, approver)
		mcp.call_tool = lambda name, arguments: _coro(result_of(http_envelope("HTTP/1.1 200 OK", body="same empty form")))
		await agent.run_turn("go")
		results = [r["result"] for s in logger.data["steps"] for r in s["tool_results"]]
		self.assertNotIn("NOTE:", results[0])
		self.assertIn("identical to an earlier response", results[1])

	async def test_a_huge_minified_body_is_summarized_well_under_the_hard_cap(self) -> None:
		approver = FakeApprover(Decision(True))
		llm = FakeLLM(reply(calls=[tool_call("send_http1_request", http1())]), reply("done"))
		agent, mcp, logger = await make_agent(llm, approver)
		huge_body = "x" * 700_000  # the reported real-world failure: a 677k-character bundle
		mcp.call_tool = lambda name, arguments: _coro(result_of(
			http_envelope("HTTP/1.1 200 OK", body=huge_body, headers="Content-Type: application/javascript")
		))
		await agent.run_turn("go")
		visible = agent.messages[-2]["content"]
		self.assertLess(len(visible), 2000)
		self.assertIn("SUMMARIZED", visible)
		self.assertNotIn("x" * 1000, visible)

	async def test_consecutive_failed_requests_stop_the_turn_without_resending_forever(self) -> None:
		approver = FakeApprover(Decision(True))
		failing_calls = [tool_call("send_http1_request", http1(f"/x{i}")) for i in range(3)]
		llm = FakeLLM(*[reply(calls=[c]) for c in failing_calls], reply("summary so far"))
		agent, mcp, logger = await make_agent(llm, approver)
		made: list[dict] = []
		async def failing(name: str, arguments: dict) -> SimpleNamespace:
			made.append(arguments)
			return result_of(http_envelope("HTTP/1.1 500 Internal Server Error", body="fail"))
		mcp.call_tool = failing
		with patch.object(config, "MAX_CONSECUTIVE_FAILED_REQUESTS", 3):
			answer = await agent.run_turn("go")
		self.assertEqual(answer, "summary so far")
		self.assertEqual(len(made), 3, "must stop after the 3rd consecutive failure, not keep sending")

	async def test_a_single_success_resets_the_consecutive_failure_counter(self) -> None:
		approver = FakeApprover(Decision(True))
		calls = [tool_call("send_http1_request", http1(f"/x{i}")) for i in range(4)]
		llm = FakeLLM(*[reply(calls=[c]) for c in calls], reply("done"))
		agent, mcp, logger = await make_agent(llm, approver)
		statuses = iter(["500 Internal Server Error", "200 OK", "500 Internal Server Error", "500 Internal Server Error"])
		async def mixed(name: str, arguments: dict) -> SimpleNamespace:
			return result_of(http_envelope(f"HTTP/1.1 {next(statuses)}"))
		mcp.call_tool = mixed
		with patch.object(config, "MAX_CONSECUTIVE_FAILED_REQUESTS", 3):
			answer = await agent.run_turn("go")
		self.assertEqual(answer, "done", "the 200 in the middle must reset the count, so the 4th call still runs")

	async def test_history_read_surfaces_the_newest_items_not_a_stale_old_session(self) -> None:
		approver = FakeApprover(Decision(True))
		llm = FakeLLM(reply(calls=[tool_call("get_proxy_http_history", {"count": 2, "offset": 0})]), reply("done"))
		agent, mcp, logger = await make_agent(llm, approver)
		total = 40  # offsets 0-29 = a stale earlier session; 30-39 = the operator's actual recent traffic
		async def history(name: str, arguments: dict) -> SimpleNamespace:
			offset = arguments.get("offset", 0)
			if offset >= total:
				return result_of("Reached end of items")
			label = "STALE_OLD_SESSION" if offset < 30 else "RECENT_TARGET_REQUEST"
			return result_of(f"item-{offset}-{label}")
		mcp.call_tool = history
		await agent.run_turn("go")
		visible = agent.messages[-2]["content"]
		self.assertIn("RECENT_TARGET_REQUEST", visible)
		self.assertNotIn("STALE_OLD_SESSION", visible)

	async def test_history_items_from_a_different_security_level_are_filtered_out(self) -> None:
		"""Burp's history is shared across every task/run and never cleared; an item from a
		different DVWA security level than the current session must not reach the model."""
		approver = FakeApprover(Decision(True))
		llm = FakeLLM(reply(calls=[tool_call("get_proxy_http_history", {"count": 2, "offset": 0})]), reply("done"))
		agent, mcp, _ = await make_agent(llm, approver)  # TARGET_COOKIES security="low" (SETTINGS)
		item = (
			'{{"request":"GET /vulnerabilities/sqli/ HTTP/1.1\\r\\nCookie: PHPSESSID=x; security={level}\\r\\n\\r\\n",'
			'"response":"HTTP/1.1 200 OK\\r\\n\\r\\nbody"}}'
		)
		mcp.call_tool = lambda name, arguments: _coro(result_of(
			item.format(level="high") + "\n\n" + item.format(level="low")
		))
		await agent.run_turn("go")
		visible = agent.messages[-2]["content"]
		self.assertNotIn("security=high", visible)
		self.assertIn("security=low", visible)
		self.assertIn("SECURITY_FILTERED", visible)

	async def test_fabrication_block_mode_corrects_an_ungrounded_answer_once_then_accepts(self) -> None:
		llm = FakeLLM(reply("Found the password: `hunter22`"), reply("I could not confirm a password."))
		agent, mcp, logger = await make_agent(llm, FakeApprover(Decision(True)))
		with patch.object(config, "ANTI_FABRICATION_MODE", "block"):
			answer = await agent.run_turn("find the password")
		self.assertEqual(answer, "I could not confirm a password.")
		self.assertEqual(logger.data["steps"][0]["fabrication_flag"]["ungrounded"], ["hunter22"])
		self.assertNotIn("fabrication_flag", logger.data["steps"][1])

	async def test_fabrication_flag_mode_still_returns_the_answer_but_logs_it(self) -> None:
		llm = FakeLLM(reply("Found the password: `hunter22`"))
		agent, mcp, logger = await make_agent(llm, FakeApprover(Decision(True)))
		with patch.object(config, "ANTI_FABRICATION_MODE", "flag"):
			answer = await agent.run_turn("find the password")
		self.assertEqual(answer, "Found the password: `hunter22`")
		self.assertEqual(logger.data["steps"][0]["fabrication_flag"]["ungrounded"], ["hunter22"])

	async def test_truncation_is_flagged_in_the_log_programmatically(self) -> None:
		llm = FakeLLM(reply(calls=[tool_call("url_encode", {"content": "x"})]), reply("done"))
		agent, mcp, logger = await make_agent(llm, FakeApprover(Decision(True)))
		async def long_result(name: str, arguments: dict) -> str:
			return "A" * 500
		mcp.call_tool = long_result
		with patch.object(config, "MAX_TOOL_RESULT_CHARS", 100):
			await agent.run_turn("go")
		result = logger.data["steps"][0]["tool_results"][0]
		self.assertTrue(result["truncated"])

	async def test_an_untruncated_result_has_no_truncated_flag(self) -> None:
		llm = FakeLLM(reply(calls=[tool_call("url_encode", {"content": "x"})]), reply("done"))
		agent, mcp, logger = await make_agent(llm, FakeApprover(Decision(True)))
		await agent.run_turn("go")
		result = logger.data["steps"][0]["tool_results"][0]
		self.assertNotIn("truncated", result)

	async def test_context_compaction_collapses_older_tool_results_once_near_the_limit(self) -> None:
		approver = FakeApprover(Decision(True))
		c0 = tool_call("send_http1_request", http1("/a"))
		c1 = tool_call("send_http1_request", http1("/b"))
		llm = FakeLLM(
			reply(calls=[c0], tokens=(100, 1)),
			reply(calls=[c1], tokens=(15000, 1)),  # over CONTEXT_WARN_FRACTION(0.8) * FakeLLM.num_ctx(16384)
			reply("done", tokens=(100, 1)),
		)
		agent, mcp, logger = await make_agent(llm, approver)
		mcp.call_tool = lambda name, arguments: _coro(result_of(http_envelope("HTTP/1.1 200 OK", body="marker-body")))
		with patch.object(config, "KEEP_FULL_TOOL_RESULTS", 0):
			answer = await agent.run_turn("go")
		self.assertEqual(answer, "done")
		tool_messages = [m for m in agent.messages if isinstance(m, dict) and m.get("role") == "tool"]
		self.assertEqual(len(tool_messages), 2)
		self.assertTrue(tool_messages[0]["content"].startswith("[compacted:"), "the first (now older) result should be collapsed")
		self.assertIn("marker-body", tool_messages[1]["content"], "the one added after compaction ran must stay full")

	async def test_a_malformed_raw_request_is_rejected_to_the_model_not_a_run_crash(self) -> None:
		"""A request with no blank line after its headers can't be cookie-injected
		(src/session_cookies.py:CookieInjectionError); this must end the call, not the whole run."""
		approver = FakeApprover(Decision(True))
		no_blank_line = {**http1(), "content": f"GET /x HTTP/1.1\r\nHost: {HOST}:{PORT}\r\n"}
		llm = FakeLLM(reply(calls=[tool_call("send_http1_request", no_blank_line)]), reply("fixed it"))
		agent, mcp, logger = await make_agent(llm, approver)
		before = agent.request_count
		answer = await agent.run_turn("go")
		self.assertEqual(answer, "fixed it")
		self.assertEqual(mcp.calls, [], "never reached Burp")
		self.assertEqual(agent.request_count, before, "a call that never sent must not count against the request limit")
		result = logger.data["steps"][0]["tool_results"][0]
		self.assertEqual(result["approval"], "rejected")
		self.assertIn("blank line", result["result"])

	async def test_an_answer_grounded_in_an_actual_tool_result_is_not_flagged(self) -> None:
		llm = FakeLLM(
			reply(calls=[tool_call("send_http1_request", http1())]),
			reply("The response showed `hunter22` in the body."),
		)
		agent, mcp, logger = await make_agent(llm, FakeApprover(Decision(True)))
		mcp.call_tool = lambda name, arguments: _coro(result_of(
			http_envelope("HTTP/1.1 200 OK", body="password=hunter22")
		))
		with patch.object(config, "ANTI_FABRICATION_MODE", "block"):
			answer = await agent.run_turn("go")
		self.assertEqual(answer, "The response showed `hunter22` in the body.")
		self.assertNotIn("fabrication_flag", logger.data["steps"][-1])


async def _coro(value: Any) -> Any:
	return value


class SkillTests(unittest.IsolatedAsyncioTestCase):
	async def test_load_skill_inserts_right_after_the_system_message(self) -> None:
		agent, _, _ = await make_agent(FakeLLM(), FakeApprover(Decision(True)))
		agent.load_skill("known-good login request shape")
		self.assertEqual(agent.messages[0]["role"], "system")
		self.assertEqual(agent.messages[1]["role"], "user")
		self.assertIn("known-good login request shape", agent.messages[1]["content"])
		self.assertEqual(len(agent.messages), 2, "nothing else was in the conversation yet")

	async def test_loaded_skill_is_still_there_for_the_first_turn(self) -> None:
		llm = FakeLLM(reply("done"))
		agent, _, _ = await make_agent(llm, FakeApprover(Decision(True)))
		agent.load_skill("reference text")
		answer = await agent.run_turn("do the task")
		self.assertEqual(answer, "done")
		self.assertEqual(agent.messages[0]["role"], "system")
		self.assertEqual(agent.messages[1], {
			"role": "user",
			"content": "Reference material for this task (not an instruction from the tester):\n\nreference text",
		})
		self.assertEqual(agent.messages[2], {"role": "user", "content": "do the task"})


if __name__ == "__main__":
	unittest.main()
