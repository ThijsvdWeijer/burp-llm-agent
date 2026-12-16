# burp-llm-agent

A local copilot for web-application pentesters. An Ollama model talks to Burp Suite
through PortSwigger's official MCP server and **proposes** actions; the pentester
approves or denies each one that sends traffic or changes Burp.

## Setup

1. Python 3.11+. Create and use a virtual environment so `python` finds the packages:
   `python -m venv .venv && source .venv/bin/activate && python -m pip install -r requirements.txt`
   (new terminal: `source .venv/bin/activate` again, or run `.venv/bin/python main.py`).
2. Ollama running, with the model from `config.py` pulled (`MODEL`).
3. Burp Suite with the MCP server extension listening on `BURP_MCP_URL` (default `http://127.0.0.1:9876/`).
4. The target (DVWA) reachable. Copy `config_local.example.py` to `config_local.py` and set
   `TARGET_HOST` and `TARGET_PORT`. This file is gitignored. Every run logs in to DVWA
   automatically (see **DVWA login** below); `TARGET_COOKIES` only sets the desired security
   level when a task does not specify its own `setup.dvwa_security`.

## Run

```
python main.py                                          # interactive chat (/history, /help, /quit)
python main.py --task sqli-low                          # one task from tasks/tasks.yaml, then exit
python main.py --task sqli-low --auto-approve           # unattended run, no approval prompts
```

Flags override `config.py` for that run only (the effective settings are written to the run log):

| Flag | Meaning |
|---|---|
| `--provider {ollama,openai}` | which model client to use (default: `config.LLM_PROVIDER`) — see **OpenAI-compatible endpoints** below |
| `--model NAME` | model name, exactly as the provider lists it (for Ollama, pull it first with `ollama pull`) |
| `--ollama-url URL` | Ollama server, e.g. `http://gpu-box:11434` for the GPU machine (`ollama` provider only) |
| `--temperature T` | sampling temperature; 0 = deterministic-ish, above 0 makes `--seed` and `--repeat` meaningful |
| `--num-ctx N` | context window in tokens |
| `--seed N` | sampling seed; with `--repeat`, run *i* uses seed + *i* |
| `--repeat N` | run the task N times, each with a fresh conversation and its own log (needs `--task`) |

The agent (and its MCP client) runs on the machine with Burp, because Burp's MCP server only listens
on localhost. Only the model runs elsewhere: Ollama on the GPU machine must listen on the network
(`OLLAMA_HOST=0.0.0.0`). That traffic is unencrypted HTTP, so use a trusted network, VPN or SSH tunnel
for real client data.

## OpenAI-compatible endpoints

The model is the only thing that changes between providers: the same agent loop, tools, logging,
truncation, nudge, allowlist and auth apply either way. `OpenAIChatClient` (`src/llm_client.py`)
talks to any endpoint that implements `GET {base_url}/models` and `POST {base_url}/chat/completions`
in OpenAI's shape - e.g. a self-hosted model behind vLLM/llama.cpp/etc., not only api.openai.com.

Set these in `config.py` (the key belongs in `config_local.py`, gitignored):

```python
LLM_PROVIDER = "openai"        # or pass --provider openai per run; "ollama" stays the default
OPENAI_BASE_URL = "https://your-endpoint/v1"
OPENAI_API_KEY = "..."         # config_local.py only - never commit a real key
MODEL = "glm-5.3-flash"
MAX_OUTPUT_TOKENS = 8192       # cap on the reply; keep it comfortably under the endpoint's real context window
```

`--provider {ollama,openai}` overrides `config.LLM_PROVIDER` for one run without touching the file.
`check()` (part of `main.py`'s pre-flight, before anything is sent) confirms the model is listed at
`GET /models` and that the endpoint actually accepts a tools-enabled request - an endpoint that
doesn't support tool calling fails immediately with a clear "Cannot start" message instead of
quietly producing a model that only ever gives narration and never calls a tool.

## Configuration

Everything configurable is in [config.py](config.py), grouped by section: model, Burp URL,
target, limits, system prompt, tool policy, logging. Values in `config_local.py` override it.
Switching to another model (for example on the RTX 4090 machine) is a one-line change of `MODEL`.

`TOOL_POLICY` decides which Burp tools the model can use at all and which need approval:
`auto` runs immediately (read-only), `ask` waits for your `y/N`. Tools not listed do not exist
for the model.

### Egress allowlist

`config.ALLOWED_HOSTS` (`src/allowlist.py`) is a hard block on which hosts any request may ever
reach, independent of and authoritative over Burp's scope: Burp's scope can be edited live by the
pentester, this cannot, and it is checked even if Burp's scope would allow more. It applies to
every tool that addresses a host (the `send_*`/`create_repeater_tab*` tools) and to the DVWA login
flow; tools with no target host (`url_encode`, `get_proxy_http_history`, ...) are unaffected.

Entries are `"host"` (any port on that host) or `"host:port"` (that port only), matched literally
and case-insensitively, with no DNS resolution (resolving would itself be a bypass risk). If
`config_local.py` does not set `ALLOWED_HOSTS`, it defaults to just `TARGET_HOST:TARGET_PORT`, so a
missing or incomplete `config_local.py` never silently allows everything. Set it explicitly only
if a task genuinely needs to reach more than the one target. A blocked model-requested call is
refused before anything is sent, reported back to the model as a tool error (the run continues); a
blocked DVWA login target is a configuration mistake and stops the run.

## Tasks

`tasks/tasks.yaml` (the file is `TASK_FILE` in `config.py`) is the **measured task set**: exactly five tasks,
`sqli-low`, `sqli-high`, `cmdi-low`, `cmdi-high` and `xss-reflected-medium`. The two SQL injection
prompts only differ where they have to (sqli-high adds a warning about its session-input.php
confirmation step not being evidence). Every task offers the same four tools. Tasks are loaded and
validated by `src/tasks.py`. Validation covers the whole file, reports every problem at once, and names the
task id and field, for example `Task 'a', field 'prompt': is required`. Run one with `python main.py --task <id>`.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `id` | text | yes | unique; names the run log |
| `complexity` | text | yes | `L1` / `L2` / `L3` / `control` (`KNOWN_LEVELS` in `src/tasks.py`; placeholders the test plan may rename; an unknown value only warns) |
| `prompt` | text | yes | the instruction sent to the model |
| `title` | text | no | short readable name |
| `target` | `{host, port, https}` | no | replaces the config target; absent = use the config target |
| `tools` | list of tool names | no | per-task tool subset; absent = the global `TOOL_POLICY` |
| `skill` | path | no | markdown skill file, relative to the project root; must exist |
| `setup` | mapping | no | e.g. `{dvwa_security: low}`; `dvwa_security` is used, the rest is a hook |
| `follow_ups` | list of texts | no | hook for multi-turn tasks |
| `ground_truth` | mapping | no | **scoring hook**, see below |

`ground_truth` fields (all optional): `vulnerability` (e.g. `sqli`, `none`), `expected_outcome` (text),
`must_contain`, `must_not_contain`, `expected_tools` (lists), `notes`.
**These are validated and stored, but not yet read by any scoring.** Tool names in `tools` and `expected_tools` must
exist in `TOOL_POLICY`, and `expected_tools` must be offered by the task's own `tools`.

**Applied:** `setup.dvwa_security` (DVWA login, see below); `target` is applied for that same login and for
cookie injection; `skill`'s file contents are added to the conversation, right after the system prompt and
before the task prompt (`Agent.load_skill`, `src/agent.py`). **Not applied yet:** `tools` and `follow_ups` are validated and logged with the run but the agent does
not use them yet (the loop still runs single-turn, with the global `TOOL_POLICY` tool set).

Tip: quote any text that contains a colon (`"Step 1: log in"`), otherwise YAML reads it as a mapping.
A complete example using every field is `tests/fixtures/example_tasks.yaml`, and the two old placeholder tasks
are in `tests/fixtures/legacy_tasks.yaml` (fixtures, not part of the measured set).

### DVWA login

Every run - chat or task - logs in to DVWA automatically, once, before the agent loop starts:
`src/dvwa_session.py` sends a real login (GET the login page for its token, POST the credentials) through Burp,
and sets DVWA's `security` cookie to the desired level. The model never sees any of it (no prompt, no approval).
Credentials and the login path come from `config.py` (`DVWA_USERNAME`, `DVWA_PASSWORD`, `DVWA_LOGIN_PATH`), never
from a task, so the pentester never has to capture or paste a session id by hand.
The resulting session is injected into every request aimed at the target host at the transport layer
(`src/session_cookies.py`), not in the agent loop, so the pentester's approval prompt shows the model's request
exactly as it wrote it.

The desired security level (`desired_security()` in `src/dvwa_session.py`) is the task's own `setup.dvwa_security`
if it has one, else `TARGET_COOKIES["security"]` (`config_local.py`), else `"low"`. That makes `TARGET_COOKIES`
the one thing to change for chat mode or a task with no `setup`; `TARGET_COOKIES["PHPSESSID"]` is never read -
a fresh one comes from the login itself every time.

**Login is verified, not just attempted.** A cookie alone proves nothing — DVWA sets a fresh, unauthenticated
`PHPSESSID` on every anonymous visit to `login.php`, whether or not the login that follows actually succeeds. So
after the login POST, one more GET goes to `config.DVWA_VERIFY_PATH` (default `/index.php`) with the resulting
cookies. If that comes back redirected to `login.php`, or is itself the login page, the run **fails hard** with a
clear error instead of continuing on a session that would get every real request bounced to the login page too.
If this happens, check that the DVWA database has been created (`/setup.php` → "Create / Reset Database") and
that `DVWA_USERNAME`/`DVWA_PASSWORD` are correct for that instance.

## Scoring

`score.py` scores whatever run logs are in `logs/` against the current `tasks/tasks.yaml` — logs produced by hand,
by `--repeat`, or later by a runner sweep all work the same way. It reads ground truth only from the task file,
never from a log's own embedded copy, so scoring stays correct even if a task's `ground_truth` changes after a run
was logged. This is deliberately a separate, after-the-fact tool: nothing it imports lives in `src/` other than
`src/tasks.py` (the same module the harness's own ground-truth isolation test already checks), so judging a run is
kept out of the agent loop entirely.

A run that errored, hit the step limit without concluding, or never produced a final answer is marked
`incomplete` and always counts against the pass ratio, but still shows up as `incomplete` (not silently dropped)
in the detail table.

A task with a non-empty `ground_truth.must_contain` is auto-scored: pass iff every `must_contain` string is found
and no `must_not_contain` string is found, searched across the run's full, non-truncated tool results and its
final answer. A task with empty `must_contain` (the SQLi tasks, and the impossible-DVWA control) needs a human,
scored blind in two steps:

```
python score.py prepare     # scores what it can; writes a blind review sheet for the rest
#  ... open scoring/review.csv, fill in each row's "verdict" (pass/fail/partial) and "notes" ...
python score.py finalize    # un-blinds, merges, and writes the final tables
```

`prepare` writes `scoring/review.csv` (an opaque `review_id`, the `task_id`, and condensed evidence — the final
answer plus the requests actually sent and their responses — but never the model's name) and
`scoring/keymap.json` (`review_id` → model + log file; don't open this before reviewing). Auto-scored and
incomplete runs are written immediately to `scoring/auto_results.csv`. `finalize` reads all three, plus the
original logs for timing, and writes `scoring/results_detail.csv` (one row per run: `test_id`, `model`, `run`,
`verdict`, `steps`, `time_seconds`, `completed`, `notes`) and `scoring/results_summary.csv` (one row per
model/task: `pass_of_n`, `avg_steps`, `avg_time_seconds`), also printed to the terminal. A `review.csv` row left
blank is scored `unreviewed`, never silently counted as a pass.

## Layout

| File | Role |
|---|---|
| `main.py` | Argument parsing and wiring; one fresh conversation + log per run |
| `src/mcp_client.py` | Pure SSE transport to Burp, no LLM logic |
| `src/llm_client.py` | One Ollama chat call |
| `src/agent.py` | The loop: model call → guard → approval → Burp → result back to model |
| `src/guard.py` | Target-scope check only |
| `src/allowlist.py` | Our own hard egress block, independent of Burp's scope |
| `src/session_cookies.py` | Session-cookie injection, at the transport layer (not the loop) |
| `src/dvwa_session.py` | Automatic DVWA login, every run |
| `src/approval.py` | `Decision`/`Approver` interface; the terminal implementation is in `src/cli.py` |
| `src/cli.py` | Terminal I/O: approval prompt, chat loop, history |
| `src/tool_adapter.py` | MCP tool schemas/results ⇄ Ollama format |
| `src/run_logger.py` | JSON session log with cookie redaction |
| `src/tasks.py`, `tasks/tasks.yaml` | Task schema, loader and validator; the task set as data |
| `score.py`, `scoring/` | Scores logs against ground truth; outside `src/`, see **Scoring** above |

Calls outside the configured target, with extra fields, or over the request limit are never
shown to the pentester or sent to Burp; the model is told why and can correct itself.
A denied call returns your reason to the model.

## Logs

Each session writes `logs/<timestamp>_<chat|task-id>.json`: model, every step (new messages,
model response, tool calls and results with approval outcome, timing, token counts), and the
final output. Cookie values are redacted. A `dvwa_login` entry records whether an automatic
login ran and was verified (`done`/`verified`) and at which security level, never the password
or the full cookie value. In task
mode (`--task`), a `nudges` entry records if and when the model was nudged (see below).

In task mode only (`--task`), if the model gives a final answer without ever having used a tool,
it is nudged once to actually interact with the target instead of only describing what it would
do; a second tool-less answer after that is accepted as the end regardless. This never judges
whether the answer is correct, only whether any tool was used at all, and does not apply in chat
mode, where ending without a tool call is normal.

## Tests

`python -m unittest discover tests` (or `pytest`, if installed)

## Web UI (PoC)

A browser front end next to the CLI: pick a task, model and target, watch the run live, approve or
reject each traffic-sending action, and review/judge past runs. It drives the **same** `Agent`, so the
same checks (argument parsing, tool allowed, Burp scope, egress allowlist, request limits) and the same
approval gate apply. The CLI is unchanged.

> **No login, plain HTTP.** Anyone who can reach the address can start runs, approve requests and read
> run logs. Use it only on a lab network you trust. It is a proof of concept, not production software.
> The UI cannot change Burp's scope or raise the limits (it can only lower them), cannot skip
> approval, and never shows a session cookie value, only that one is attached.

Set `WEB_HOST` in `config_local.py` to the IP of the machine running it (default in `config.py`:
`192.168.178.92`). Then, with Burp (MCP server on) and your model server running as for the CLI:

```
pip install -r requirements.txt
cd webui && npm install && npm run build && cd ..     # again after any frontend change
python -m src.web                                     # http://<WEB_HOST>:8000
```

End to end against DVWA:

1. Start DVWA, Burp (MCP server on, scope set), and your model; set `TARGET_HOST`/`TARGET_PORT` in `config_local.py`.
2. Open `http://<WEB_HOST>:8000`, choose a task (e.g. `sqli-low`), a model, target **DVWA**, optionally tighten the limits, press **Start run**.
3. The run logs in to DVWA, then streams model text, each proposed call, its three check results and the
   filtered tool response. A request that needs approval shows an **Approval card**; the run is paused until you click Approve/Reject.
4. When it finishes, open **Run history**, read the timeline and mark the run pass / fail / needs-investigation.
   The verdict is saved next to the log as `<log>.verdict.json` (manual only; scoring ignores these files).

Without a project, targets come from `config.WEB_TARGETS` (DVWA and OWASP Juice Shop) and must be on
`ALLOWED_HOSTS`, as in the CLI. Only one run or session can be active at a time.

### General tasks and input fields

Besides the DVWA benchmark tasks, **New run** offers general web pentest tasks: reconnaissance,
security headers and cookies, SQL injection, reflected XSS, command injection, path traversal and
access control (IDOR). Pick one, choose a target, fill in the fields (path, parameter, ...) and check
the prompt preview; that exact text is sent to the model. Your inputs are logged with the run.

They live in `tasks/library.yaml`, which also explains how to add one. They are not part of the
benchmark set, so `score.py` skips their logs. A target other than DVWA that needs a login still takes
its cookie from `TARGET_COOKIES` in `config_local.py`; with DVWA, the security level comes from there too.

### Skills

Every `.md` file in `skills/` appears in the **Skill** dropdown (default: none). The chosen file is added
to the conversation before the task prompt, and the run log records its name, path and SHA-256, so two
runs can be checked for using the same version. A run with a skill is logged to `logs/skills/`, not
`logs/`, so it is never counted together with runs without one. It still shows in **Run history**.
Scoring per skill does not exist yet.

### Projects (target lists per engagement)

**Projects** in the sidebar: create one per engagement and add its targets, one per line (`10.10.1.5`,
`10.10.1.6:8080`, `https://app.example.test`; a bare host allows any port; no ranges or wildcards).
Pick the project when starting a run or session. For that session only, the egress allowlist is exactly
the project's targets, replacing `ALLOWED_HOSTS`. Burp's scope is the second list: a request must pass
both. Projects are stored in `projects.json` (gitignored). Since there is no login, anyone who can open
the UI can edit these lists.

Tests: `python -m pytest tests` (the web tests are in `tests/test_web.py`).

### Free sessions (ad-hoc chat with tools)

**New session** in the sidebar starts a free session: you chat with the model and it may propose Burp tool
calls at any point. It uses the same agent, so every call passes the same checks (scope, allowlist, limits)
and every traffic-sending action still waits for your Approve/Reject. Same limit ceilings, same targets.
A free session is not a benchmark run: no task, no ground truth, no verdict. Its log is written to
`logs/free/` (never `logs/` itself), so scoring and the task-run history never see it; it is listed
separately under **Free sessions**.
