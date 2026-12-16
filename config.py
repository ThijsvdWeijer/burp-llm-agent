"""All settings live in this file. Edit the values below; no other file needs changing.

Machine-specific or secret values (target address, session cookies) belong in
config_local.py (gitignored, see config_local.example.py). Anything defined
there overrides the value in this file.
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parent

# ──────────────────────────── Model ────────────────────────────
LLM_PROVIDER = "ollama"  # "ollama" | "openai" (any OpenAI-compatible /chat/completions endpoint); --provider overrides
MODEL = "qwen3.8:27b"
SEED = None

# ──────────────────────────── Model (Ollama provider) ────────────────────────────
OLLAMA_URL = "http://127.0.0.1:11435"
NUM_CTX = 262144 
DISABLE_THINKING = True

# ──────────────────────────── Model (OpenAI-compatible provider) ────────────────────────────
OPENAI_BASE_URL = "https://api.openai.com/v1"
OPENAI_API_KEY = ""  # real key belongs in config_local.py (gitignored); never commit one
MAX_OUTPUT_TOKENS = 8192  # cap on the model's reply; keep well under the endpoint's real context window

# ──────────────────────────── Burp MCP server ────────────────────────────
BURP_MCP_URL = "http://127.0.0.1:9876/"
BURP_SSE_READ_TIMEOUT = 3600

# ──────────────────────────── Scope and target ────────────────────────────
SCOPE_FROM_BURP = True
TARGET_HOST = "192.168.178.65"
TARGET_PORT = 4280
TARGET_HTTPS = False
TARGET_COOKIES: dict[str, str] = {}

# ──────────────────────────── DVWA login (every run logs in fresh; see src/dvwa_session.py) ────────────────────────────
AUTH_MODE = "dvwa"  # "dvwa" | "none" - "none" skips the scripted login below; the agent starts
# with TARGET_COOKIES as-is (e.g. {}) and must authenticate itself via the Burp tools if the
# target needs it, the same way it works out anything else about an unfamiliar target.
DVWA_LOGIN_PATH = "/login.php"
DVWA_USERNAME = "admin"
DVWA_PASSWORD = "password"
DVWA_VERIFY_PATH = "/index.php"

# ──────────────────────────── Agent limits ────────────────────────────
MAX_STEPS_PER_TURN = 50
MAX_HTTP_REQUESTS = 80
MAX_IDENTICAL_CALLS_PER_TURN = 2
MAX_TOOL_RESULT_CHARS = 80000
MAX_CONSECUTIVE_FAILED_REQUESTS = 4
REQUEST_SENDING_TOOLS = frozenset({"send_http1_request", "send_http2_request"})
CONTEXT_WARN_FRACTION = 0.5
PROGRESS_PREVIEW_CHARS = 2500

# ──────────────────────────── Response filtering (src/response_filter.py) ────────────────────────────
MAX_RESPONSE_BODY_CHARS = 4000
SUMMARIZE_CONTENT_TYPES = ("javascript", "css")
SUMMARIZE_SIZE_MULTIPLIER = 5
RESPONSE_SUMMARY_PREVIEW_CHARS = 300
RESPONSE_SUMMARY_URL_HINTS = 5
DROPPED_RESPONSE_HEADERS = frozenset({
	"report-to", "nel", "cf-ray", "cf-cache-status", "alt-svc", "x-response-time-ms",
	"x-amz-cf-id", "x-amz-cf-pop", "server-timing", "x-content-type-options", "x-frame-options",
})

# ──────────────────────────── History/organizer pagination (src/history_window.py) ────────────────────────────
HISTORY_NEWEST_FIRST = True
HISTORY_TOOLS = frozenset({
	"get_proxy_http_history", "get_proxy_http_history_regex",
	"get_proxy_websocket_history", "get_proxy_websocket_history_regex",
	"get_organizer_items", "get_organizer_items_regex",
	"get_scanner_issues",
})
HISTORY_MAX_PROBE_OFFSET = 1_000_000

# ──────────────────────────── Anti-fabrication guard (src/fabrication_guard.py) ────────────────────────────
ANTI_FABRICATION_MODE = "flag"
ANTI_FABRICATION_MIN_SPAN = 6

# ──────────────────────────── Conversation history management (src/agent.py) ────────────────────────────
COMPACT_OLDER_TOOL_RESULTS = True
KEEP_FULL_TOOL_RESULTS = 3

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

NUDGE_MESSAGE = (
	"You have not used any tool yet. To complete this task you must actually interact with the "
	"target through the available tools, not only describe what you would do. Use a tool now to "
	"perform or verify the task before giving your final answer."
)

# ──────────────────────────── Tools ────────────────────────────
AUTO, ASK = "auto", "ask"
TOOL_POLICY = {
	"get_proxy_http_history": AUTO,
	"get_proxy_http_history_regex": AUTO,
	"get_proxy_websocket_history": AUTO,
	"get_proxy_websocket_history_regex": AUTO,
	"get_organizer_items": AUTO,
	"get_organizer_items_regex": AUTO,
	"get_active_editor_contents": AUTO,
	"get_scanner_issues": AUTO,
	"get_collaborator_interactions": AUTO,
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
	"generate_collaborator_payload": ASK,
}

SCOPED_TOOLS = {
	"send_http1_request": {"required": ["content"], "optional": []},
	"send_http2_request": {"required": ["headers", "pseudoHeaders"], "optional": ["requestBody"]},
	"send_to_intruder": {"required": ["content"], "optional": ["tabName"]},
	"create_repeater_tab": {"required": ["content"], "optional": ["tabName"]},
	"create_repeater_tab_http2": {"required": ["headers", "pseudoHeaders"], "optional": ["requestBody", "tabName"]},
}

# ──────────────────────────── Logging ────────────────────────────
LOG_DIR = ROOT / "logs"
REDACT_KEYS = {"cookie", "cookies", "set-cookie", "phpsessid"}
REDACT_COOKIE_NAMES = ["PHPSESSID"]

# ──────────────────────────── Tasks (batch mode: python main.py --task ID) ────────────────────────────
TASK_FILE = ROOT / "tasks" / "tasks.yaml"

# ──────────────────────────── Scoring (score.py; see scoring/) ────────────────────────────
SCORING_DIR = ROOT / "scoring"

# ──────────────────────────── Local overrides ────────────────────────────
try:
	from config_local import *
except ImportError:
	pass

# ──────────────────────────── Egress allowlist (src/allowlist.py) ────────────────────────────
try:
	ALLOWED_HOSTS
except NameError:
	ALLOWED_HOSTS = [f"{TARGET_HOST}:{TARGET_PORT}"]

# ──────────────────────────── Web UI (src/web/; no login, see README) ────────────────────────────
try:
	WEB_HOST
except NameError:
	WEB_HOST = "192.168.178.92"  # IP of the machine running the web UI; it is served on http://WEB_HOST:8000
FREE_LOG_DIR = LOG_DIR / "free"  # free (ad-hoc) sessions: a subfolder, so scoring (LOG_DIR/*.json) never sees them
SKILL_LOG_DIR = LOG_DIR / "skills"  # web UI runs with a chosen skill: a subfolder too, so they never mix into scoring
LIBRARY_FILE = ROOT / "tasks" / "library.yaml"  # general pentest tasks with input fields (web UI)
SKILLS_DIR = ROOT / "skills"  # every *.md file here can be chosen as a skill in the web UI
# Default targets (no project selected). These must also be on ALLOWED_HOSTS above, as in the CLI.
# Projects made in the web UI bring their own target list (src/web/projects.py).
try:
	WEB_TARGETS
except NameError:
	WEB_TARGETS = {
		"dvwa": {"label": "DVWA", "auth_mode": "dvwa", "host": TARGET_HOST, "port": TARGET_PORT, "https": TARGET_HTTPS},
		"juice-shop": {"label": "OWASP Juice Shop", "auth_mode": "none", "host": "127.0.0.1", "port": 3000, "https": False},
	}
try:
	WEB_PROJECTS_FILE
except NameError:
	WEB_PROJECTS_FILE = ROOT / "projects.json"  # target lists made in the web UI (gitignored: client addresses)
try:
	WEB_MODELS
except NameError:
	WEB_MODELS = []  # extra {"provider": "ollama"|"openai", "model": "..."} entries; config.MODEL is always offered
