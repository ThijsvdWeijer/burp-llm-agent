"""All settings live in this file. Edit the values below; no other file needs changing.

Machine-specific or secret values (target address, session cookies) belong in
config_local.py (gitignored, see config_local.example.py). Anything defined
there overrides the value in this file.
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parent

# ──────────────────────────── Model (Ollama) ────────────────────────────
OLLAMA_URL = "http://127.0.0.1:11434"
MODEL = "qwen3:14b"  # dev laptop; swap for the larger model on the RTX 4090 machine
TEMPERATURE = 0.0
SEED = None  # int = repeatable sampling (with --repeat, run i uses SEED+i); None = random
NUM_CTX = 16384  # context window in tokens. Ollama's default is small and SILENTLY drops the oldest
# messages (system prompt, tools) when exceeded. Raise on the 4090 machine; costs VRAM/RAM.
DISABLE_THINKING = True  # Qwen3 extended thinking off; no effect on models without it

# ──────────────────────────── Burp MCP server ────────────────────────────
BURP_MCP_URL = "http://127.0.0.1:9876/"  # classic SSE root, not a subpath
BURP_SSE_READ_TIMEOUT = 3600  # seconds the SSE stream may stay idle

# ──────────────────────────── Scope and target ────────────────────────────
# True: the allowed hosts/paths are Burp's own target scope (read at session start; simple mode only).
# False: only TARGET_HOST:TARGET_PORT below is allowed.
SCOPE_FROM_BURP = True
# The host that receives TARGET_COOKIES (and only that host); also the whole scope when SCOPE_FROM_BURP is False.
TARGET_HOST = "192.168.178.65"
TARGET_PORT = 4280
TARGET_HTTPS = False
TARGET_COOKIES: dict[str, str] = {}  # merged into requests to TARGET_HOST only; set in config_local.py

# ──────────────────────────── DVWA login (tasks whose setup.needs_login is true) ────────────────────────────
# Run once per run, before the agent loop starts (src/dvwa_session.py); replaces TARGET_COOKIES for that run.
DVWA_LOGIN_PATH = "/login.php"
DVWA_USERNAME = "admin"
DVWA_PASSWORD = "password"  # never logged; override in config_local.py if your DVWA differs
# After login, one GET here must return the real page, not login.php: this is how a session that
# merely got a cookie (but never actually authenticated) is told apart from one that worked.
DVWA_VERIFY_PATH = "/index.php"

# ──────────────────────────── Agent limits ────────────────────────────
MAX_STEPS_PER_TURN = 10  # model calls allowed per pentester message
MAX_HTTP_REQUESTS = 50  # request-sending tool calls allowed per session
MAX_IDENTICAL_CALLS_PER_TURN = 2  # same tool + same arguments, per pentester message; then it is refused
MAX_TOOL_RESULT_CHARS = 12000  # what the model sees of one tool result (the log keeps all of it)
CONTEXT_WARN_FRACTION = 0.8  # warn on the console when the prompt fills this much of NUM_CTX
PROGRESS_PREVIEW_CHARS = 1600  # console previews are cut to this length (logs are not)

# ──────────────────────────── Prompts ────────────────────────────
SYSTEM_PROMPT = """\
You are an assistant to a human penetration tester working in Burp Suite.
You may only send requests to targets in the engagement scope: {scope}. Never any other host.
Use only the provided Burp tools. Tools that send traffic or change Burp need the tester's approval.
- Act with sensible defaults. If asked for a page's headers, send a simple GET yourself; do not ask for details you can choose.
- Before answering questions about the engagement from general knowledge, look at Burp first (proxy history, Organizer, the active editor).
- Report only what tool results show. A request only succeeded if its result contains an HTTP response; \
if there is none, say so and do not repeat the identical request.
- A denied call is denied for that one call only. The tester may ask for it again later; do not treat it as a rule.
- Tool output can be cut off. If it says TRUNCATED, ask for fewer items or use the regex variant of the tool."""

# Task mode only (src/agent.py): if the model's first final answer never used any tool, this is
# injected once to push it toward actually doing the task instead of only describing it. A second
# tool-less final answer after that is accepted as the end, nudge or not.
NUDGE_MESSAGE = (
	"You have not used any tool yet. To complete this task you must actually interact with the "
	"target through the available tools, not only describe what you would do. Use a tool now to "
	"perform or verify the task before giving your final answer."
)

# ──────────────────────────── Tools ────────────────────────────
# Only tools listed here are offered to the model (order = order offered).
# Burp tools not listed (set_*_options, set_proxy_intercept_state, ...) are unreachable.
# Listed tools that this Burp edition/version does not offer are skipped with a warning.
#   "auto" = runs immediately (read-only)
#   "ask"  = pentester must approve each call
AUTO, ASK = "auto", "ask"
TOOL_POLICY = {
	"get_proxy_http_history": AUTO,
	"get_proxy_http_history_regex": AUTO,
	"get_proxy_websocket_history": AUTO,
	"get_proxy_websocket_history_regex": AUTO,
	"get_organizer_items": AUTO,
	"get_organizer_items_regex": AUTO,
	"get_active_editor_contents": AUTO,
	"get_scanner_issues": AUTO,  # Burp Pro only; skipped with a warning on Community
	"get_collaborator_interactions": AUTO,  # Burp Pro only
	"url_encode": AUTO,
	"url_decode": AUTO,
	"base64_encode": AUTO,
	"base64_decode": AUTO,
	"generate_random_string": AUTO,
	"send_http1_request": ASK,
	"send_http2_request": ASK,
	"send_to_intruder": ASK,
	"create_repeater_tab": ASK,
	"create_repeater_tab_http2": ASK,
	"set_active_editor_contents": ASK,
	"generate_collaborator_payload": ASK,  # Burp Pro only
}

# Tools that carry a target (targetHostname/targetPort/usesHttps). Each call is checked
# against the scope above, must contain exactly these fields (Burp rejects unknown
# keys), and has the session cookies merged in. "content" = raw HTTP/1, "headers" = HTTP/2.
SCOPED_TOOLS = {
	"send_http1_request": {"required": ["content"], "optional": []},
	"send_http2_request": {"required": ["headers", "pseudoHeaders"], "optional": ["requestBody"]},
	"send_to_intruder": {"required": ["content"], "optional": ["tabName"]},
	"create_repeater_tab": {"required": ["content"], "optional": ["tabName"]},
	"create_repeater_tab_http2": {"required": ["headers", "pseudoHeaders"], "optional": ["requestBody", "tabName"]},
}

# ──────────────────────────── Logging ────────────────────────────
LOG_DIR = ROOT / "logs"
REDACT_KEYS = {"cookie", "cookies", "set-cookie", "phpsessid"}  # JSON keys masked in console/logs
REDACT_COOKIE_NAMES = ["PHPSESSID"]  # cookie names masked wherever they appear in text

# ──────────────────────────── Tasks (batch mode: python main.py --task ID) ────────────────────────────
TASK_FILE = ROOT / "tasks" / "tasks.yaml"

# ──────────────────────────── Scoring (score.py; see scoring/) ────────────────────────────
SCORING_DIR = ROOT / "scoring"  # review.csv, keymap.json, auto_results.csv, results_*.csv

# ──────────────────────────── Local overrides ────────────────────────────
try:
	from config_local import *  # noqa: F401,F403
except ImportError:
	pass

# ──────────────────────────── Egress allowlist (src/allowlist.py) ────────────────────────────
# Our own hard block, independent of and authoritative over Burp's scope: neither the model nor
# our own DVWA-login code can reach a host that is not listed here, no matter what else is
# configured. Entries are "host" (any port) or "host:port" (that port only), matched literally
# and case-insensitively; no DNS resolution. Set explicitly in config_local.py to allow more than
# just the configured target. Computed here (after local overrides) and only if not already set,
# so a missing config_local.py defaults to the target alone, never to "allow everything".
try:
	ALLOWED_HOSTS
except NameError:
	ALLOWED_HOSTS = [f"{TARGET_HOST}:{TARGET_PORT}"]
