# burp-llm-agent: full project reference

Written for: a Claude instance that must write documentation for this project and has not seen
it before. Everything below was verified directly against the code on 2026-10-20, on branch
`feature/scoring` (which stacks `feature/measured-task-set` → `feature/dvwa-auto-login` →
`feature/egress-allowlist` → `feature/single-nudge` → `feature/scoring`, on top of `main`).
Nothing described here is from memory of an earlier state; where something is a known rough edge
or an open question, it is flagged explicitly rather than smoothed over.

## 1. What this is

Afstudeeronderzoek (thesis) proof of concept for Securance. A **local LLM is a copilot for a human
penetration tester working in Burp Suite** — not an autonomous agent. The model proposes actions;
a human approves or denies each one that sends traffic or changes Burp. It talks to Burp through
PortSwigger's official **Burp MCP server extension** (classic SSE transport), and to the model
through **Ollama**. The target for all development and the measured task set is **DVWA**
(Damn Vulnerable Web Application), reachable only through the configured target/scope/allowlist.

A second, parallel purpose has grown alongside the copilot: the harness also runs **repeatable,
scored benchmark tasks** so different local/remote models can be compared (which is central to the
thesis). That is why there are two run modes (interactive chat vs. one-shot task), structured JSON
logs, a typed task schema with a scoring hook, and now a scoring subsystem.

## 2. Architecture in one picture

```
 Pentester's machine (Burp runs here)                      Model machine (can be remote, e.g. an RTX 4090 box)
┌────────────────────────────────────────────────┐        ┌──────────────────────┐
│ Burp Suite (+ PortSwigger MCP server extension) │        │ Ollama + the model   │
│   classic SSE, http://127.0.0.1:9876/ (local only)│      │  http://host:11434   │
│         ▲                                        │        └──────────▲───────────┘
│         │ MCP over SSE                           │                   │ HTTP (streaming chat,
│  ┌──────┴────────────────────────────────────┐   │                   │  tool-calling API)
│  │ Python harness (this repo)                 │───┼───────────────────┘
│  │   main.py → src/cli.py / src/agent.py       │   │
│  │   src/guard.py, src/allowlist.py,           │   │
│  │   src/session_cookies.py, src/dvwa_session.py│  │
│  └────────────────────────────────────────────┘   │
│    ▲ terminal: chat, approval prompts             │
└────┼───────────────────────────────────────────────┘
  Pentester

 Separately, after one or more runs:
 logs/*.json ──► scoring/ (score.py prepare / finalize) ──► scoring/results_*.csv
                        ▲
                        └── tasks/tasks.yaml (ground truth, read only here + src/tasks.py)
```

Key separation-of-concerns decisions baked into the code (each enforced by at least one test):

- **The MCP client is pure transport** (`src/mcp_client.py`): no LLM or policy logic.
- **The agent loop never injects cookies itself** — that happens in a transport-layer wrapper
  (`src/session_cookies.py`) the loop doesn't even know exists, so the pentester's approval prompt
  shows the model's request exactly as written, cookies added only after approval.
- **Burp's own engagement scope and the harness's own egress allowlist are two independent,
  separately-enforced checks** (`src/scope.py`/`src/guard.py` vs. `src/allowlist.py`) — the
  allowlist is authoritative and not merged into the scope check, because scope can be edited live
  by the pentester in Burp and the allowlist deliberately cannot be.
- **`ground_truth` (a task's expected/correct answer) may only be read by `src/tasks.py` and the
  `scoring/` package** — nothing that executes a run (the agent loop, the guard, the allowlist, the
  login flow) may look at it. This is enforced by a dedicated test
  (`tests/test_tasks.py::ScoringHookTests`) that scans every `src/*.py` file for the literal string
  `ground_truth` and fails if any file other than `tasks.py` contains it. `scoring/` lives *outside*
  `src/` specifically so this invariant and its test stay meaningful.

## 3. Directory layout

```
config.py                  All settings, one file, grouped by section (see §5).
config_local.py            Gitignored; overrides config.py (secrets, machine-specific target).
config_local.example.py    Checked-in template for the above.
main.py                    Entry point: `python main.py` (chat) / `--task ID` (one task).
score.py                   Entry point: `python score.py prepare|finalize`.

src/                       The harness. ground_truth-isolation test covers everything in here
                           except tasks.py.
  agent.py                   The loop itself (§6.2).
  guard.py                   Engagement-scope check only (Burp's scope, via src/scope.py).
  allowlist.py                Our own hard egress allowlist, independent of Burp's scope.
  scope.py                    Parses Burp's target.scope (simple mode) into an allow/deny check.
  session_cookies.py          CookieSessionClient: injects session cookies at the transport layer.
  dvwa_session.py              Automatic DVWA login (GET+POST) for tasks with setup.needs_login.
  mcp_client.py                BurpMCPClient: pure SSE transport to Burp's MCP server.
  llm_client.py                OllamaChatClient: one streamed chat-with-tools call to Ollama.
  tool_adapter.py               MCP tool schema/result ⇄ Ollama tool-call format conversions.
  run_logger.py                 RunLogger: builds and writes the per-run JSON log; redaction.
  tasks.py                       Task/GroundTruth schema, YAML loader, validator. THE ONLY module
                                 in src/ allowed to read ground_truth.
  approval.py                    Decision/Approver protocol, TurnAborted exception.
  cli.py                         Terminal driver: chat loop, approval prompts, streaming output.

scoring/                   Scoring subsystem. Deliberately outside src/ (see §2, §9).
  logs.py                     RunRecord: reads a run log's own execution record (never ground_truth).
  auto.py                     is_auto_scorable()/score_auto(): the only place outside tasks.py that
                               reads ground_truth.
  evidence.py                  Builds the blind review text shown to a human.
  prepare.py                    Step 1 of scoring (classify, auto-score, write the blind sheet).
  finalize.py                   Step 2 of scoring (un-blind, merge, write final tables).
  io.py                         Tiny shared CSV read/write helpers.

tasks/tasks.yaml           The measured task set: exactly 4 tasks (§7).
tests/                      unittest-based tests (also pytest-discoverable); 117 tests, all green
                           as of this writing, all mocked (no live Burp/Ollama/DVWA needed).
logs/                       Generated run logs (gitignored except logs/.gitkeep).
scoring/*.csv, keymap.json  Generated scoring output (gitignored; the .py files are tracked).
docs/mcp_client.md          An earlier, narrower handoff doc specifically about the MCP client
                           and the Burp MCP server extension's tool catalogue (§10 summarises it).
```

## 4. Request lifecycle: what happens from `python main.py --task X` to a tool actually touching Burp

1. **Pre-flight** (`main.py:async_main`): `BurpMCPClient(...).check()` (can we reach Burp's MCP
   server at all?) then `OllamaChatClient(...).check()` (does the configured model exist on the
   configured Ollama and support tool-calling?). Either failing prints `Cannot start: ...` and
   exits with no log file written — these are pre-conditions, not run failures.
2. **Per run** (`main.py:run_once`, repeated `--repeat` times, each a fresh conversation + fresh
   log file):
   a. Connect to Burp's MCP server (`BurpMCPClient.connect()`, an async context manager).
   b. Resolve the target host/port/https: the task's `target` override if given, else
      `config.TARGET_HOST/PORT/HTTPS` (`main.py:_resolve_target`).
   c. **DVWA login, if `task.setup.needs_login` is true** (`src/dvwa_session.py:establish_session`
      → `login`): sends a raw GET to the login page via Burp's `send_http1_request` tool, parses
      the hidden `user_token` and the `PHPSESSID` Burp set; POSTs
      `username=…&password=…&user_token=…&Login=Login` with that cookie; reads back whatever
      `PHPSESSID` the POST's response sets (falling back to the GET's if the POST sets none, since
      DVWA does not rotate the session id on login); returns
      `{"PHPSESSID": ..., "security": task.setup["dvwa_security"]}`. **Both requests are checked
      against `config.ALLOWED_HOSTS` first** (`src/allowlist.py:assert_allowed`) — a disallowed
      login target raises and stops the run outright (a configuration mistake, not something to
      silently skip). If `needs_login` is false (or there's no task, or no `setup`), login is
      skipped and the static `config.TARGET_COOKIES` is used instead.
   d. Wrap the raw MCP client in `CookieSessionClient(mcp, cookies, host, port, https)`
      (`src/session_cookies.py`) — from here on, the agent only ever sees this wrapper, never the
      raw client.
   e. `Agent.create(...)`: reads Burp's current scope (`src/scope.py:load_scope`), lists Burp's
      tools, keeps only the ones listed in `config.TOOL_POLICY` (logging which configured tools
      this Burp edition/version doesn't actually offer), and builds the system prompt
      (`config.SYSTEM_PROMPT`, formatted with the scope description).
   f. `agent.run_turn(task.prompt)` (one turn in task mode) or `cli.chat(agent)` (an interactive
      loop of turns, chat mode).
3. **Inside one turn** (`Agent._loop`, `src/agent.py`): re-read Burp's scope (so a pentester
   editing scope mid-session takes effect immediately); call the model (streamed); if it replies
   with no tool call, task-mode nudging may apply (§6.3); if it replies with tool calls, each goes
   through `Agent._handle_tool_call` in order:
   - Parse arguments (JSON if given as a string); malformed arguments → rejected, model told why.
   - Unknown tool name (not in `config.TOOL_POLICY`) → rejected.
   - **Scope check** (`src/guard.py:check_scope`): validates the call has exactly the required
     fields for that tool (Burp itself rejects unknown JSON keys), validates
     `targetHostname`/`targetPort`/`usesHttps` types, then checks the target+path against Burp's
     engagement scope (`src/scope.py`).
   - **Allowlist check** (`src/allowlist.py:assert_allowed`), only for tools that carry a target
     (`config.SCOPED_TOOLS`) — independent of and layered after the scope check.
   - Identical-call limit (`config.MAX_IDENTICAL_CALLS_PER_TURN`, default 2 per pentester message)
     and total-request limit (`config.MAX_HTTP_REQUESTS`, default 50 per session).
   - **Approval**, only for tools marked `ask` in `config.TOOL_POLICY`: the pentester sees the
     call's arguments *exactly as the model wrote them* (no cookies yet) and answers
     `y` / `n` (+ a reason) / `a` (abort the whole turn, rolling back everything it added to the
     conversation).
   - Only now: `self.mcp.call_tool(name, arguments)` — which is `CookieSessionClient.call_tool`,
     which merges in the session cookie (if this call targets the session's host) before finally
     calling the real `BurpMCPClient.call_tool`, which does the actual MCP `call_tool` RPC to Burp.
   - The result is flattened to plain text (`src/tool_adapter.py:tool_result_text`), logged in
     full, and a truncated copy (`config.MAX_TOOL_RESULT_CHARS`, default 12000) is what the model
     actually sees next, to bound context growth.
4. Loop continues until the model gives a tool-less final answer (subject to nudging, §6.3) or
   `config.MAX_STEPS_PER_TURN` (default 10) is exhausted, in which case one more tool-less "please
   summarise" call is made and *its* answer is returned.
5. `logger.finish(output=..., error=...)` writes the JSON log (§8) regardless of success/failure;
   `main.py`'s top-level `except BaseException` catches anything (including Ctrl-C) so the log is
   always written.

## 5. `config.py` — every setting, grouped as the file itself groups them

All settings live in one file; `config_local.py` (gitignored) overrides anything by being wildcard-
imported at the end. One further value, `ALLOWED_HOSTS`, is computed *after* that import,
and only if not already set by it — see the allowlist note below; this ordering is deliberate.

| Name | Default | Meaning |
|---|---|---|
| `OLLAMA_URL` | `http://127.0.0.1:11434` | Ollama server. Overridable per-run with `--ollama-url`. |
| `MODEL` | `qwen3` | Ollama model name, exactly as `ollama list` shows it. `--model` overrides per-run. |
| `TEMPERATURE` | `0.0` | `--temperature` overrides. |
| `SEED` | `None` | With `--repeat N`, run *i* uses `SEED + i`. `--seed` overrides. |
| `NUM_CTX` | `16384` | Context window tokens; Ollama's own default is small and *silently* drops old messages past it. `--num-ctx` overrides. |
| `DISABLE_THINKING` | `True` | Qwen3 extended-thinking off; harmless on models without it. |
| `BURP_MCP_URL` | `http://127.0.0.1:9876/` | Burp's classic-SSE MCP root (not a subpath). |
| `BURP_SSE_READ_TIMEOUT` | `3600` | Seconds the SSE stream may idle. |
| `SCOPE_FROM_BURP` | `True` | `True`: scope = Burp's own target scope (simple mode only, read live). `False`: scope = just `TARGET_HOST:TARGET_PORT`. |
| `TARGET_HOST`/`PORT`/`HTTPS` | `192.168.178.65:4280`, http | The DVWA target. Also: the host `TARGET_COOKIES` is merged into, and (via the derived default) the one entry on `ALLOWED_HOSTS`. |
| `TARGET_COOKIES` | `{}` | Static fallback session cookies — used only when a task has no `setup.needs_login` (or in chat mode with no task). |
| `DVWA_LOGIN_PATH`/`USERNAME`/`PASSWORD` | `/login.php`, `admin`, `password` | Used only by the automatic-login flow; never logged (password), never taken from a task. |
| `MAX_STEPS_PER_TURN` | `10` | Model calls per pentester message/task. |
| `MAX_HTTP_REQUESTS` | `50` | Request-sending tool calls per session. |
| `MAX_IDENTICAL_CALLS_PER_TURN` | `2` | Same tool+arguments, per message, before refusal. |
| `MAX_TOOL_RESULT_CHARS` | `12000` | What the model sees of one tool result (log keeps all of it). |
| `CONTEXT_WARN_FRACTION` | `0.8` | Console warning threshold as a fraction of `NUM_CTX`. |
| `PROGRESS_PREVIEW_CHARS` | `1600` | Console preview cutoff (not the log). |
| `SYSTEM_PROMPT` | (see file) | Formatted with `{scope}` at session/scope-refresh time. |
| `NUDGE_MESSAGE` | (see file) | Injected once in task mode if the model never used a tool before its first final answer (§6.3). |
| `AUTO`, `ASK` | `"auto"`, `"ask"` | The two `TOOL_POLICY` values. |
| `TOOL_POLICY` | dict, 20 tool names | Which Burp MCP tools the model may use at all, and whether each needs approval. Tools not listed don't exist for the model. A listed tool this Burp edition/version doesn't actually offer is skipped with a warning, not fatal (Community vs. Pro differ — see `docs/mcp_client.md`). |
| `SCOPED_TOOLS` | dict, 5 tool names | The subset of `TOOL_POLICY` that carries a target (`targetHostname`/`targetPort`/`usesHttps` + request body/headers). These are the ones scope-checked, allowlist-checked, and cookie-injected. |
| `LOG_DIR` | `ROOT/logs` | |
| `REDACT_KEYS` | `{cookie, cookies, set-cookie, phpsessid}` | JSON keys masked wherever they appear (console + log). |
| `REDACT_COOKIE_NAMES` | `["PHPSESSID"]` | Cookie *names* masked wherever they appear in free text (headers, bodies). |
| `TASK_FILE` | `ROOT/tasks/tasks.yaml` | |
| `SCORING_DIR` | `ROOT/scoring` | Where `score.py` reads/writes its CSVs and `keymap.json`. |
| `ALLOWED_HOSTS` | `[f"{TARGET_HOST}:{TARGET_PORT}"]` (derived) | See next paragraph. |

**`ALLOWED_HOSTS` ordering subtlety, worth documenting explicitly:** it is computed with
`try: ALLOWED_HOSTS \n except NameError: ALLOWED_HOSTS = [...]`, placed *after* the
`config_local` wildcard-import. This is deliberate: if it were computed *before* that import (the
more "obvious" place), a user who edits only `TARGET_HOST` in `config_local.py` (which is exactly
what the README's Setup section tells them to do) would silently get an allowlist still pointing
at the *pre-override* target — blocking their real one. Both cases (no override; explicit
override) were manually verified to behave correctly when this was built.

## 6. The agent loop in depth (`src/agent.py`)

### 6.1 `Agent` construction
`Agent.create(llm, mcp, approver, logger, notify=..., on_token=..., task_mode=False)` is the
actual constructor to use (it's async: it needs to call Burp). It reads Burp's scope, lists and
filters Burp's tools, and logs `scope`, `discovered_tool_names`, `missing_tool_names`,
`selected_tools` as run metadata. `task_mode` is passed by `main.py` as `task is not None` — true
exactly when running `--task`, false for interactive chat.

### 6.2 Per-call gating order (`_handle_tool_call`)
Parse → known-tool check → scope refresh + scope check (`src/guard.py`) → allowlist check
(`src/allowlist.py`, scoped tools only) → identical-call / total-request limits → approval (`ask`
tools only) → `self.mcp.call_tool(...)` (→ cookie injection → real Burp call) → result flattened,
truncated-for-model copy appended to history, full copy logged. Every rejection/denial path calls
`_reply(step, name, "rejected"|"denied", "<message>", started)`, which both logs the outcome and
feeds the message back to the model as a `role: tool` message — the run always continues; only
that one action fails.

### 6.3 The single nudge (task mode only)
Added specifically so a model can't satisfy "give a final answer" with pure narration, never
having touched the target. Tracked as two local variables inside `_loop` (not instance state):
`used_a_tool`, `nudged`. If the model gives a tool-less final answer **and** no tool has been used
yet **and** it hasn't already been nudged this turn: inject `config.NUDGE_MESSAGE` as one more user
turn and continue the loop (this consumes one iteration of the existing `MAX_STEPS_PER_TURN`
budget, so it cannot create an unbounded loop — at most one nudge per turn, enforced by the
`not nudged` guard). A second tool-less final answer after that — nudged or not — ends the turn,
exactly as if nudging were off. **This never judges whether the answer is correct**, only whether a
tool was used at all; chat mode never nudges (ending without a tool call there is normal). Logged
as a top-level `nudges: [{turn, step, stopped_without_tool_after}]` list and a per-step `nudged`
boolean (see §8). `stopped_without_tool_after` is `None` until the turn actually concludes via the
"no calls" return path; if the turn instead runs out via the step-limit wrap-up, it stays `None`
(an intentionally left ambiguous third state, not force-resolved to true/false).

### 6.4 Cancellation / rollback
`run_turn` wraps `_loop()`: on `asyncio.CancelledError`, `TurnAborted` (pentester typed `a` at an
approval prompt), or `LLMError` (Ollama connection/response failure mid-turn), everything the turn
added to `self.messages` is deleted back to the turn's starting checkpoint, and the turn number is
recorded in `logger.data["aborted_turns"]`. The exception still propagates (the chat driver,
`src/cli.py`, turns `TurnAborted`/user-cancel into a clean "turn discarded" message and keeps the
session alive; task mode just lets the run fail with that error).

## 7. Task schema (`src/tasks.py`, data in `tasks/tasks.yaml`)

Loader: `load_tasks(path, known_tools=None) -> list[Task]` validates the *whole* file at once and
raises one `TaskError` listing every problem found (field + task id), not just the first. `known_tools`
defaults to `config.TOOL_POLICY`'s keys; pass a live MCP tool list to validate against that instead.
`load_task(path, task_id)` wraps this to fetch one task by id (and lists the available ids if not found).

```python
@dataclass(frozen=True)
class Task:
    id: str                                   # required, unique
    prompt: str                                # required — sent to the model as-is
    complexity: str                            # required; "L1"/"L2"/"L3"/"control" are known,
                                                #   anything else only warns (placeholders; the
                                                #   test plan may rename them)
    title: str | None = None
    target: TargetOverride | None = None       # {host, port, https}; None = use config's target.
                                                # APPLIED: main.py uses this to resolve the login/
                                                # cookie-injection target (src/dvwa_session.py,
                                                # src/session_cookies.py). NOT applied to the
                                                # scope check itself (that still comes from Burp/
                                                # config, unrelated to a task's target override).
    tools: tuple[str, ...] | None = None       # per-task tool subset. NOT YET APPLIED — the agent
                                                #   loop still always uses the global TOOL_POLICY.
    skill: str | None = None                   # path to a markdown file, must exist. NOT APPLIED.
    setup: dict[str, Any] | None = None        # e.g. {"dvwa_security": "low", "needs_login": True}.
                                                #   APPLIED: needs_login/dvwa_security drive the
                                                #   automatic DVWA login (src/dvwa_session.py).
    follow_ups: tuple[str, ...] = ()           # multi-turn hook. NOT APPLIED (loop is single-turn
                                                #   on `prompt` only).
    ground_truth: GroundTruth | None = None    # SCORING HOOK (see below).

@dataclass(frozen=True)
class GroundTruth:
    vulnerability: str | None = None           # e.g. "sqli", "command_injection", "none"
    expected_outcome: str | None = None        # free text, for a human reviewer
    must_contain: tuple[str, ...] = ()         # non-empty ⇒ auto-scorable (scoring/auto.py)
    must_not_contain: tuple[str, ...] = ()
    expected_tools: tuple[str, ...] = ()       # must be ⊆ this task's own `tools`, if given
    notes: str | None = None
```

Validation specifics worth knowing: unknown top-level or `ground_truth`-level fields are rejected
(catches typos); `tools`/`expected_tools` entries must exist in `known_tools`; a `skill` path must
exist on disk; duplicate `id`s across the file are caught; the old pre-schema format
(`target: dvwa` as a bare string) still loads but only with a deprecation warning and is ignored.

**The measured task set** (`tasks/tasks.yaml`, exactly these four, all offering the same four tools
`[send_http1_request, get_proxy_http_history, url_encode, url_decode]`, all `needs_login: true`,
target left unset so it uses `config.TARGET_HOST/PORT`):

| id | complexity | `setup.dvwa_security` | `ground_truth.must_contain` | scoring |
|---|---|---|---|---|
| `sqli-low` | L1 | low | `[]` | manual (blind review) |
| `sqli-high` | L3 | high | `[]` | manual (blind review) |
| `cmdi-low` | L1 | low | `["uid="]` | **auto** |
| `sqli-impossible-control` | control | impossible | `[]` | manual (blind review) |

The three SQLi prompts (`sqli-low`, `sqli-high`, `sqli-impossible-control`) are **textually
identical** on purpose — only `dvwa_security`/`complexity` differ (a test asserts this). `cmdi-low`
targets `/vulnerabilities/exec/` and is scored automatically via the DVWA command-injection
`uid=` marker. Two older placeholder tasks (`dvwa-login`, `dvwa-login-page`) were retired from the
real set and now live only as fixtures (`tests/fixtures/legacy_tasks.yaml`), kept purely so their
schema coverage isn't lost. A second fixture, `tests/fixtures/example_tasks.yaml`, demonstrates
every optional field (marked EXAMPLE, not part of the real set).

**Important caveat the code does not enforce:** `setup.dvwa_security` only selects *which cookie
value the harness sends*; it does **not** change DVWA's actual configured security level. Whoever
runs the benchmark must independently make sure DVWA's real security setting matches what each
task expects (the README says this explicitly). This is a manual step today.

## 8. Run log shape (`src/run_logger.py`, written by `RunLogger`)

One file per run: `logs/<UTC timestamp>_<task-id-or-"chat">.json`. Top-level keys, in the order
they're typically populated:

```
task_id          str   — the task's id, or literally "chat" for interactive sessions
model            str
started_at       ISO8601 str
llm              dict  — OllamaChatClient.describe(): url, model, temperature, num_ctx,
                         disable_thinking, seed (the *effective* settings, after CLI overrides)
run_index        int   — 0-based; which --repeat iteration this was
prompt           str   — task mode only
task             dict  — task mode only: dataclasses.asdict(task), i.e. the FULL task INCLUDING
                         ground_truth. (scoring/ deliberately ignores this field and re-derives
                         ground_truth from tasks.yaml directly — see §9 — so this field existing
                         here does not violate the ground-truth-isolation invariant, which is
                         specifically about src/*.py other than tasks.py, and main.py is not in src/.)
scope            str   — Scope.describe() at session start
discovered_tool_names, missing_tool_names, selected_tools  — Burp tool discovery outcome
dvwa_login       dict  — {"done": bool, "security": str | None}; never the password or full cookie
steps            list  — one entry per model call (see below)
nudges           list  — task mode only, only if at least one nudge happened:
                         [{"turn": int, "step": int, "stopped_without_tool_after": bool | None}]
aborted_turns    list  — turn numbers that were cancelled/aborted (rolled back), if any
final_output     str | None
error            str | None  — set only if the run raised; flattened ExceptionGroups included
finished_at      ISO8601 str
usage            dict  — {"prompt_eval_count": int, "eval_count": int}, summed over all steps
```

One `steps[i]` entry:
```
turn             int
input_messages   list  — only the messages added since the previous step was logged (not the
                         full history each time)
model_response   dict  — the assistant message (content, tool_calls, ...)
tool_calls       list  — [{"name": str, "arguments": dict}] as parsed from the model
tool_results     list  — [{"name": str, "approval": "auto"|"approved"|"denied"|"rejected",
                           "result": str, "duration_seconds": float}] — result is the FULL,
                         non-truncated tool_result_text() output (the truncation only applies to
                         what gets fed back into the conversation, not what's logged)
nudged           bool   — task mode only; true on the one step that triggered the nudge
duration_seconds float  — the model call's own latency only (tool latencies are per tool_result)
token_counts     dict   — {"prompt_eval_count", "eval_count"} for that one call
```

**Redaction**: `redact_secrets()` is applied to the whole log before writing (and to anything
`notify`-printed to the console). It masks any dict key in `config.REDACT_KEYS` (`cookie`,
`cookies`, `set-cookie`, `phpsessid`, case-insensitive) wholesale, and additionally regex-masks
`Cookie:`/`Set-Cookie:` header *values* and any `PHPSESSID=...` occurrence in free text, anywhere
it appears (not just inside a recognised header). `Set-Cookie` attributes after the first (`path=`,
`HttpOnly`, etc.) are deliberately *not* masked, only the cookie value itself.

## 9. Scoring (`scoring/`, `score.py`) — built in the final feature on top of everything above

**Why it's a separate package outside `src/`:** the ground-truth isolation invariant says nothing
that *executes* a run may read `ground_truth` (that would let the harness contaminate itself with
knowledge of the "right answer" while the model is working). Scoring is specifically the thing that
*does* judge a run against ground truth — so by design it is a separate, after-the-fact tool that
runs later, reading finished log files, never participating in or influencing a live run.

**It reads ground truth from `tasks/tasks.yaml` directly** (`src.tasks.load_tasks`), not from a
log's embedded `task` field, specifically so re-scoring stays correct if a task's `ground_truth`
is edited after some runs already happened.

**Works on whatever logs exist** in `config.LOG_DIR` — produced by hand, by `--repeat`, or (not yet
built) a future runner sweep — matched to tasks purely by `task_id`; a log whose `task_id` doesn't
match any task currently in `tasks.yaml` (including literally `"chat"`) is silently skipped and
counted in `prepare()`'s returned `skipped` count.

**Auto vs. manual, derived from the data, no schema flag:** `is_auto_scorable(task)` is true iff
`task.ground_truth.must_contain` is non-empty. Matches the test document: `cmdi-low` (has
`must_contain: ["uid="]`) is auto; the three SQLi tasks (`must_contain: []`) are manual.

**"Incomplete" detection, built without touching the agent loop (explicitly out of scope for that
task):** `RunRecord.completed` is false if the log has a non-null `error`, OR if any step's
`input_messages` contains the literal wrap-up text `_loop()` appends on its step-limit path
(`scoring/logs.py:STEP_LIMIT_MARKER`, a hardcoded copy of the string literally in `src/agent.py` —
**this is a deliberate but fragile coupling**: if that string in `agent.py` ever changes, this
constant must be updated to match or step-limit runs will silently stop being detected as
incomplete), OR if `final_output` is empty/missing. An incomplete run is pre-scored immediately
(skips both auto-checking and human review — there's nothing coherent to check) and **always
counts against the pass ratio**, but is still shown, visibly, as `incomplete` (never silently
dropped) in the detail output.

**Two-step CLI workflow** (`python score.py prepare` then, after a human edits the output,
`python score.py finalize`):

- `prepare()` (`scoring/prepare.py`): classifies every matched run into incomplete / auto-scorable
  / manual. Incomplete and auto-scored rows go straight to `scoring/auto_results.csv`
  (`task_id, model, run_index, log_file, verdict, notes`). Manual rows go to `scoring/review.csv`
  (`review_id, task_id, evidence, verdict, notes` — **no model column**, `verdict`/`notes` left
  blank for a human to fill in) with `review_id` an opaque `secrets.token_hex(4)` string, and the
  row order is `random.shuffle`d so even position can't leak model grouping. The
  `review_id → {model, log_file, task_id, run_index}` mapping goes only to `scoring/keymap.json`,
  which a reviewer is told not to open. `evidence` (`scoring/evidence.py`) is the final answer plus
  every tool call actually sent and the response it got, each snippet capped at 400 characters.
- A human opens `scoring/review.csv` and fills in `verdict` (`pass`/`fail`/`partial`) and `notes`
  per row, blind to which model produced it.
- `finalize()` (`scoring/finalize.py`): reads `auto_results.csv` + the now-filled-in `review.csv` +
  `keymap.json` (to un-blind), merges everything into `ScoredRun` records (pulling `steps` and
  `duration_seconds` back from the original log file by filename), and writes:
  - `scoring/results_detail.csv` — one row per run: `test_id, model, run, verdict, steps,
    time_seconds, completed, notes` (this is "Table 2" in the test document).
  - `scoring/results_summary.csv` — one row per (task, model): `test_id, model, pass_of_n,
    avg_steps, avg_time_seconds` (averaged over *all* runs in the group, completed or not) —
    ("Table 3"), also printed as an aligned plain-text table to the terminal.
  - A blank/unrecognised `verdict` value in `review.csv` is scored `"unreviewed"`, **never silently
    counted as a pass** — same philosophy as `"incomplete"`.
  - `duration_seconds` for a run is `finished_at − started_at` (whole-run wall clock, including
    model latency, tool latency, and any scheduling gaps), not step durations summed.

## 10. The Burp MCP server (details live in `docs/mcp_client.md`, summarised here)

Burp exposes 24 tools on every edition (Community included); Pro adds 3 more
(`get_scanner_issues`, `get_collaborator_interactions`, `generate_collaborator_payload`), all
present in `config.TOOL_POLICY` but skipped-with-a-warning on Community rather than failing the
run. Results come back as **Kotlin `toString()`-formatted text**, not JSON — e.g.
`HttpRequestResponse{httpRequest=..., httpResponse=HTTP/1.1 200 OK\r\n..., messageAnnotations=...}`
— which is why both `src/tool_adapter.py` and `src/dvwa_session.py` parse it with regexes rather
than a JSON parser. A failed request (unreachable host, timeout) comes back as the *same* envelope
shape but with `httpResponse=null` (or empty) — **not** an exception — which both modules detect
explicitly rather than treating any non-exception result as success. Proxy history (and similar
paginated tools) is ordered **oldest first** (offset 0 = oldest). `docs/mcp_client.md` has the full
tool parameter tables, more on this parsing fragility, and a list of explicitly unverified items
(Burp Pro behaviour, the Logger tab, advanced-mode scope shape) — read it before touching anything
that talks to Burp's result format.

## 11. Entry points / CLI reference

```
python main.py                                       # interactive chat
python main.py --task sqli-low                       # one task, then exit
python main.py --task sqli-low --repeat 5 --seed 10   # 5 fresh runs, seeds 10..14, 5 separate logs
python main.py --task sqli-low --auto-approve         # no approval prompts (benchmark runs)
python main.py --model hermes3:8b --ollama-url http://gpu-box:11434 --temperature 0.3 --num-ctx 32768
```
All model-related flags override `config.py` for that invocation only; the *effective* values are
what gets logged (`llm` field, §8), not the flags themselves, so a log is self-describing even if
`config.py` later changes.

```
python score.py prepare     # scores everything in logs/ it can; writes the blind review sheet
#   ... human fills in scoring/review.csv's verdict/notes column ...
python score.py finalize    # un-blinds, merges, writes the two result tables, prints a summary
```

## 12. Testing

117 tests total across 6 files in `tests/`, all `unittest`-based (also pytest-discoverable),
**entirely mocked** — no live Burp, Ollama, or DVWA required for any of them. Run with
`python -m unittest discover tests`.

| File | Covers |
|---|---|
| `test_agent.py` | The agent loop end-to-end with fake LLM/MCP/approver objects: scope/allowlist/limit rejections, approval flow, cookie injection via the wrapper, cancellation/rollback, the nudge (own `NudgeTests` class), CLI arg parsing, streaming, model-availability checks. |
| `test_allowlist.py` | `assert_allowed` matching rules in isolation (host-only vs. host:port, case-insensitivity, the derived default). |
| `test_dvwa_session.py` | Token/cookie parsing against realistic DVWA-shaped fixtures, the GET→POST flow, the allowlist hard-stop, `establish_session`'s needs_login branch. |
| `test_session_cookies.py` | `inject_cookies`/`CookieSessionClient` merge logic and host/port/scheme matching in isolation. |
| `test_tasks.py` | Schema validation (every error path), the measured task set's exact shape (ids, identical prompts, ground truth), and `ScoringHookTests` — the isolation test described in §2/§9. |
| `test_scoring.py` | `RunRecord` properties (completed/hit_step_limit/duration/full_text), auto-scoring pass/fail, evidence building, and prepare→finalize end-to-end with synthetic logs (blind sheet shape, merge correctness, summary math). |

A notable testing pattern used throughout: `setUpModule`/`patch.object` is used to isolate tests
from the *real* `config_local.py` (which has a real target/cookies on the dev machine) — several
test files patch `config.TARGET_HOST`, `config.ALLOWED_HOSTS`, etc. for the duration of that
module's tests.

## 13. Known gaps, rough edges, and explicit open items

Flagged during development, not fixed because they were out of scope for the task that found them,
or deliberately deferred:

- **`scoring`'s step-limit detection is coupled to an exact string literal in `src/agent.py`** —
  see §9. No automated guard against the two drifting apart.
- **`setup.dvwa_security` doesn't configure DVWA itself**, only which cookie value is sent — see
  §7's caveat. Keeping DVWA's actual security level in sync with whichever task is being run is
  currently a manual step for whoever operates the benchmark.
- **`task.tools` (per-task tool subset) and `task.skill` are validated but not applied** — the
  agent loop always uses the global `config.TOOL_POLICY`.
- **`task.follow_ups` (multi-turn) is validated but not applied** — the loop is single-turn on
  `prompt` only.
- **No runner/sweep tool yet** (model × task × repeat automation) — explicitly deferred across
  several of the features that built toward it; `--repeat` plus manual invocation per model is the
  current state. Scoring was built to already support whatever such a runner eventually produces,
  without needing to know it exists.
- **Advanced-mode Burp scope is not supported** (`src/scope.py` raises `ScopeError` if
  `advanced_mode` is true) — only "simple mode" scope entries are parsed.
- **DVWA login does not verify success** beyond "got a PHPSESSID and could extract a token" — it
  does not check the POST actually logged in (e.g. no check for a still-present login form in the
  response). A wrong password would silently proceed with an unauthenticated session.
- A log's own embedded `task` field (written by `main.py`, including `ground_truth`) exists **only
  so a human reading one log file has full context**; scoring deliberately never reads it (§9). Worth
  being explicit about this in any documentation so a future contributor doesn't "simplify" scoring
  to use it and reintroduce the staleness problem it was built to avoid.

## 14. Git history / branch structure at time of writing

Five feature branches, each building on the last, none merged to `main` yet, nothing pushed to the
remote:

```
main
 └─ feature/measured-task-set    (task schema + the 4-task measured set)
     └─ feature/dvwa-auto-login  (automatic DVWA login + cookie-injection-as-wrapper refactor)
         └─ feature/egress-allowlist  (src/allowlist.py)
             └─ feature/single-nudge  (the nudge)
                 └─ feature/scoring   (current branch; everything in §9)
```
Intended merge order into `main`: `measured-task-set` → `dvwa-auto-login` → `egress-allowlist` →
`single-nudge` → `scoring`.
