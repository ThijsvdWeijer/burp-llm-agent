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
MAX_TOOL_RESULT_CHARS = 12000  # final hard cap on what the model sees of one tool result (the log keeps all of it)
MAX_CONSECUTIVE_FAILED_REQUESTS = 4  # consecutive sent requests that came back 4xx/5xx/no-response before stopping the turn
# Only these two actually send a request and get an HTTP response back to judge; create_repeater_tab(_http2)
# and send_to_intruder merely stage a request in Burp's UI, so they are excluded from that count.
REQUEST_SENDING_TOOLS = frozenset({"send_http1_request", "send_http2_request"})
CONTEXT_WARN_FRACTION = 0.8  # warn on the console when the prompt fills this much of NUM_CTX
PROGRESS_PREVIEW_CHARS = 1600  # console previews are cut to this length (logs are not)

# ──────────────────────────── Response filtering (src/response_filter.py) ────────────────────────────
# Applied to a tool result's embedded HTTP response before MAX_TOOL_RESULT_CHARS's final cut, so a
# single huge or noisy response cannot eat the whole budget on its own (items 1+5 of the hardening work).
MAX_RESPONSE_BODY_CHARS = 4000  # a body under this length is shown in full; over it, truncated or summarized
SUMMARIZE_CONTENT_TYPES = ("javascript", "css")  # Content-Type substrings that always get summarized, not truncated, once over MAX_RESPONSE_BODY_CHARS
SUMMARIZE_SIZE_MULTIPLIER = 5  # any OTHER content-type is summarized instead of truncated once its body exceeds MAX_RESPONSE_BODY_CHARS * this
RESPONSE_SUMMARY_PREVIEW_CHARS = 300  # how much of a summarized body's start is still shown verbatim
RESPONSE_SUMMARY_URL_HINTS = 5  # how many path/URL-looking strings a summary pulls out of the body
DROPPED_RESPONSE_HEADERS = frozenset({  # header names stripped from every response; carry no signal for pentesting
	"report-to", "nel", "cf-ray", "cf-cache-status", "alt-svc", "x-response-time-ms",
	"x-amz-cf-id", "x-amz-cf-pop", "server-timing", "x-content-type-options", "x-frame-options",
})

# ──────────────────────────── History/organizer pagination (src/history_window.py) ────────────────────────────
# Burp's own paginated tools are oldest-first (offset 0 = oldest); see docs/mcp_client.md. Item 9 of
# the hardening work: default an offset-0 read to the NEWEST items instead, found by a cheap binary
# search (one-item probes), so stale/unrelated older traffic in a long-running Burp instance cannot
# silently crowd out the operator's actual recent requests.
HISTORY_NEWEST_FIRST = True  # False restores Burp's native oldest-first default (set here, not guessed, per the operator)
HISTORY_TOOLS = frozenset({
	"get_proxy_http_history", "get_proxy_http_history_regex",
	"get_proxy_websocket_history", "get_proxy_websocket_history_regex",
	"get_organizer_items", "get_organizer_items_regex",
	"get_scanner_issues",
})
HISTORY_MAX_PROBE_OFFSET = 1_000_000  # safety cap on the exponential-search phase; a real history will never need it

# ──────────────────────────── Anti-fabrication guard (src/fabrication_guard.py) ────────────────────────────
# Item 8: a tool-less final answer that states concrete, quoted-looking data not present in any
# tool result from this task is flagged (logged + console warning) or, in "block" mode, rejected
# back to the model once with a correction, the same bounded-retry shape as the existing nudge.
ANTI_FABRICATION_MODE = "flag"  # "off" | "flag" | "block"
ANTI_FABRICATION_MIN_SPAN = 6  # a quoted/code/table-cell span shorter than this is too generic to check meaningfully

# ──────────────────────────── Conversation history management (src/agent.py) ────────────────────────────
# Item 6: once a call's prompt has used more than CONTEXT_WARN_FRACTION of NUM_CTX, older tool
# results (beyond the most recent few) are collapsed to a short placeholder so later, more relevant
# turns are not the ones silently dropped by Ollama's own context eviction.
COMPACT_OLDER_TOOL_RESULTS = True
KEEP_FULL_TOOL_RESULTS = 3  # most-recent tool-result messages left untouched by compaction

# ──────────────────────────── Prompts ────────────────────────────
SYSTEM_PROMPT = """\
You are an assistant to a human penetration tester working in Burp Suite.
You may only send requests to targets in the engagement scope: {scope}. Never any other host.
Use only the provided Burp tools. Tools that send traffic or change Burp need the tester's approval.

Method, in order:
1. Enumerate before you guess. Before sending a request to a path or parameter you are not already \
sure of, look at what is already available: proxy history, Organizer items, the active editor, a \
JS/API bundle you already fetched. Prefer a path/parameter you actually observed over one you invented.
2. When you base a request on one you observed (proxy history, an existing form, a prior response), \
keep EVERY parameter the original had, not just the ones that carry your payload. Many apps silently \
do nothing - no error, often still a 200 OK - if a parameter you dropped was required for the server \
to act at all (a submit-button name like "Submit=Submit" is the classic case: without it, the backend \
skips its logic entirely and just redisplays the empty form). A 200 OK is not evidence your request was \
actually processed; if you are not sure, compare the response body to one you know came from a request \
that worked, rather than assuming same status code means same behaviour.
3. Act with sensible defaults for anything you can reasonably choose yourself (e.g. a simple GET for \
"show me this page's headers"); do not ask the tester to fill in details you can decide.
4. If a request needs a real credential, token, or other secret you do not have, STOP and ask the \
tester for it. Never send a placeholder value (e.g. "your_username", "example_password", "token_here") \
as if it were real input - a placeholder cannot produce a real result, and sending one wastes a request.
5. If your last 1-2 requests got back the same error, or the exact same request you already tried, \
do not resend it unchanged. Either change what you are testing (different path, parameter, or \
technique) or stop and report what you tried and what happened.
6. Report only what tool results actually contain. A request only succeeded if its result contains an \
HTTP response; if there is none, say so. Never state a finding, a value, or any extracted data \
(credentials, rows, flags, ...) that did not come from an actual tool result in this conversation - \
if you are not sure a tool result showed it, say you could not confirm it instead of filling the gap.

Other rules:
- A denied call is denied for that one call only. The tester may ask for it again later; do not treat it as a rule.
- Tool output can be cut off or summarized to protect context. If it says TRUNCATED or SUMMARIZED, \
ask for fewer items, a narrower regex, or a more specific request instead of repeating the same large one."""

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
