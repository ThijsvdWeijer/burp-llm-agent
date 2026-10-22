"""Entry point. `python main.py` = interactive chat; `python main.py --task ID` = one task from the task file."""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import asdict

import config
from src import cli
from src.agent import Agent
from src.approval import Approver, AutoApprover
from src.dvwa_session import establish_session
from src.llm_client import LLMError, OllamaChatClient
from src.mcp_client import BurpMCPClient, MCPTransportError, exception_messages
from src.run_logger import RunLogger
from src.session_cookies import CookieSessionClient
from src.tasks import Task, load_task

INTERRUPTED = 130  # exit code of a run stopped with Ctrl-C


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
	"""Command-line options. The model flags override config.py for this invocation only."""
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument("--task", help="run this task id from the task file and exit (default: interactive chat)")
	parser.add_argument("--repeat", type=int, default=1, help="run the task N times, each with its own log (needs --task)")
	parser.add_argument("--auto-approve", action="store_true", help="approve every 'ask' tool call (benchmark runs only)")
	parser.add_argument("--model", help="Ollama model, exactly as `ollama list` shows it (default: config.MODEL)")
	parser.add_argument("--ollama-url", help="Ollama server, e.g. http://gpu-box:11434 (default: config.OLLAMA_URL)")
	parser.add_argument("--temperature", type=float, help="sampling temperature; 0 = always the likeliest token (default: config.TEMPERATURE)")
	parser.add_argument("--num-ctx", type=int, help="context window in tokens (default: config.NUM_CTX)")
	parser.add_argument("--seed", type=int, help="sampling seed; run i of --repeat uses seed+i (default: config.SEED)")
	args = parser.parse_args(argv)
	if args.repeat < 1 or (args.repeat > 1 and not args.task):
		parser.error("--repeat must be at least 1, and above 1 it needs --task")
	if args.num_ctx is not None and args.num_ctx < 1:
		parser.error("--num-ctx must be positive")
	if args.temperature is not None and args.temperature < 0:
		parser.error("--temperature must not be negative")
	return args


def _resolve_target(task: Task | None) -> tuple[str, int, bool]:
	"""The host/port/https for login and cookie injection: the task's override, else config."""
	if task and task.target:
		return task.target.host, task.target.port, task.target.https
	return config.TARGET_HOST, config.TARGET_PORT, config.TARGET_HTTPS


def make_llm(args: argparse.Namespace, run_index: int = 0) -> OllamaChatClient:
	"""Build the model client: a flag wins over the config.py value."""
	seed = args.seed if args.seed is not None else config.SEED
	return OllamaChatClient(
		url=args.ollama_url or config.OLLAMA_URL,
		model=args.model or config.MODEL,
		temperature=config.TEMPERATURE if args.temperature is None else args.temperature,
		num_ctx=args.num_ctx or config.NUM_CTX,
		disable_thinking=config.DISABLE_THINKING,
		seed=None if seed is None else seed + run_index,
	)


async def run_once(args: argparse.Namespace, task: Task | None, run_index: int) -> int:
	"""One session (chat) or one task run with a fresh conversation and its own log; returns the exit code."""
	llm = make_llm(args, run_index)
	logger = RunLogger(config.LOG_DIR, task.id if task else "chat", llm.model)
	logger.add_metadata({"llm": llm.describe(), "run_index": run_index})
	if task:
		logger.add_metadata({"prompt": task.prompt, "task": asdict(task)})
	approver: Approver = AutoApprover() if args.auto_approve else cli.CliApprover()
	output = error = None
	code = 0
	try:
		async with BurpMCPClient(config.BURP_MCP_URL, config.BURP_SSE_READ_TIMEOUT).connect() as mcp:
			host, port, https = _resolve_target(task)
			needs_login = bool(task and task.setup and task.setup.get("needs_login"))
			if needs_login:
				cli.progress(f"Logging in to DVWA at {host}:{port} (security={task.setup.get('dvwa_security', 'low')})...")
			cookies = await establish_session(
				mcp, task, host=host, port=port, https=https, login_path=config.DVWA_LOGIN_PATH,
				verify_path=config.DVWA_VERIFY_PATH, username=config.DVWA_USERNAME, password=config.DVWA_PASSWORD,
				fallback_cookies=config.TARGET_COOKIES,
			)
			# establish_session() raises if needs_login is true and verification fails, so reaching
			# this line with needs_login true means login was actually verified, not just attempted.
			logger.add_metadata({"dvwa_login": {
				"done": needs_login, "verified": needs_login,
				"security": task.setup.get("dvwa_security") if needs_login else None,
			}})
			session_mcp = CookieSessionClient(mcp, cookies, host, port, https)
			agent = await Agent.create(
				llm, session_mcp, approver, logger, notify=cli.progress, on_token=cli.stream_token, task_mode=task is not None,
			)
			if task:
				print(f"\n=== {task.id} with {llm.model} (run {run_index + 1}/{args.repeat}) ===")
				output = await agent.run_turn(task.prompt)  # streamed to the console as it is written
				print()
			else:
				await cli.chat(agent)
	except BaseException as caught:  # noqa: BLE001 - always write the log, then report
		error = "; ".join(exception_messages(caught))
		code = INTERRUPTED if isinstance(caught, (KeyboardInterrupt, asyncio.CancelledError)) else 1
		print(f"Run failed: {error}")
	print(f"Run log: {logger.finish(output=output, error=error)}")
	return code


async def async_main(args: argparse.Namespace) -> int:
	"""Run the chat, or the task args.repeat times; stop early when interrupted."""
	task = load_task(config.TASK_FILE, args.task) if args.task else None
	try:
		await BurpMCPClient(config.BURP_MCP_URL, config.BURP_SSE_READ_TIMEOUT).check()
		await make_llm(args).check()
	except (MCPTransportError, LLMError) as error:
		print(f"Cannot start: {error}")
		return 1
	exit_code = 0
	for run_index in range(args.repeat):
		code = await run_once(args, task, run_index)
		exit_code = exit_code or code
		if code == INTERRUPTED:
			break
	return exit_code


if __name__ == "__main__":
	raise SystemExit(asyncio.run(async_main(parse_args())))
