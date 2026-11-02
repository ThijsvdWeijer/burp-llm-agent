# burp-llm-agent: full project reference

Written for: a Claude instance that must write documentation for this project and has not seen
it before. Everything below was verified directly against the code on 2026-10-23, on `main`
(commit `381c14b`, a merge of all prior feature branches plus `feature/harden-harness`). All of
it — including the task schema, scoring subsystem, and DVWA auto-login described in earlier
sections — is now on `main`; nothing described here is from memory of an earlier state. Where
something is a known rough edge or an open question, it is flagged explicitly rather than
smoothed over.

**Relative to the previous version of this document** (verified 2026-10-20, pre-hardening): §4,
§6 and §8 were updated for the new per-call pipeline; §5's config table has ~15 new keys; a new
§6.5 covers the hardening pass end to end; §10 notes the history-pagination fix; §12 and §14 are
brought current (165 tests, everything merged to `main`).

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
logs, a typed task schema with a scoring hook, and a scoring subsystem.

A third strand, added in the most recent work (§6.5), **hardens the harness itself** against
failure modes a real run against DVWA surfaced: a huge response blowing the context window, the
model looping on identical failing requests, placeholder credentials being sent as if real, a
long-running Burp's stale history hiding the operator's actual recent traffic, and a model
presenting fabricated findings with no tool result behind them. All of these are fixed at the
harness level (deterministic code, not prompt wording alone) so they cannot recur regardless of
which model is plugged in — which also matters for the thesis: it keeps "the model was weak" and
"the harness was broken" from being measured as the same thing.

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
│  │   src/response_filter.py, src/history_window.py,│
│  │   src/fabrication_guard.py (hardening, §6.5) │   │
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
- **The hardening modules are shaping/gating layers the agent loop calls, not new control flow of
  their own** (`src/response_filter.py`, `src/history_window.py`, `src/fabrication_guard.py`): each
  is a small, independently unit-tested, side-effect-free (besides the deliberate Burp probe calls
  in `history_window`) function library that `src/agent.py` calls at specific points in
  `_handle_tool_call`/`_reply`/`_loop`. None of them talk to the model or to Burp's approval UI.

## 3. Directory layout

```
config.py                  All settings, one file, grouped by section (see §5).
config_local.py            Gitignored; overrides config.py (secrets, machine-specific target).
config_local.example.py    Checked-in template for the above.
main.py                    Entry point: `python main.py` (chat) / `--task ID` (one task).
score.py                   Entry point: `python score.py prepare|finalize`.

src/                       The harness. ground_truth-isolation test covers everything in here
                           except tasks.py.
  agent.py                   The loop itself (§6.2-6.5): gating, limits, filtering, logging.
  response_filter.py          Shrinks/structures one tool result's embedded HTTP response (§6.5);
                               also drops history/organizer items from a different DVWA security
                               level than the current session before they reach the model.
  history_window.py           Rewrites a history/organizer read to the newest items (§6.5).
  fabrication_guard.py        Flags a final answer stating data no tool result backs up (§6.5).
  guard.py                   Engagement-scope check only (Burp's scope, via src/scope.py).
  allowlist.py                Our own hard egress allowlist, independent of Burp's scope.
  scope.py                    Parses Burp's target.scope (simple mode) into an allow/deny check.
  session_cookies.py          CookieSessionClient: injects session cookies at the transport layer.
  dvwa_session.py              Automatic DVWA login (GET+POST), every run, chat or task.
  mcp_client.py                BurpMCPClient: pure SSE transport to Burp's MCP server.
  llm_client.py                OllamaChatClient (streamed) and OpenAIChatClient (non-streamed,
                                any OpenAI-compatible /chat/completions endpoint); one chat-with-
                                tools call each, same shared contract (main.py picks one by
                                config.LLM_PROVIDER / --provider).
  tool_adapter.py               MCP tool schema/result ⇄ Ollama tool-call format conversions.
  run_logger.py                 RunLogger: builds and writes the per-run JSON log; redaction.
  tasks.py                       Task/GroundTruth schema, YAML loader, validator. THE ONLY module
                                 in src/ allowed to read ground_truth.
  approval.py                    Decision/Approver protocol, TurnAborted exception.
  cli.py                         Terminal driver: chat loop, approval prompts, streaming output.

scoring/                   Scoring subsystem. Deliberately outside src/ (see §2, §9).
  logs.py                     RunRecord: reads a run log's own execution record (never ground_truth).
                               Two forced-wrap-up markers: STEP_LIMIT_MARKER and (new, §6.5)
                               FAILURE_LIMIT_MARKER.
  auto.py                     is_auto_scorable()/score_auto(): the only place outside tasks.py that
                               reads ground_truth.
  evidence.py                  Builds the blind review text shown to a human.
  prepare.py                    Step 1 of scoring (classify, auto-score, write the blind sheet).
  finalize.py                   Step 2 of scoring (un-blind, merge, write final tables).
  io.py                         Tiny shared CSV read/write helpers.

tasks/tasks.yaml           The measured task set: exactly 5 tasks (§7).
tests/                      unittest-based tests (also pytest-discoverable); 183 tests, all green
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
   c. **DVWA login, every run, chat or task** (`src/dvwa_session.py:establish_session` → `login`):
      sends a raw GET to the login page via Burp's `send_http1_request` tool, parses the hidden
      `user_token` and the `PHPSESSID` Burp set; POSTs
      `username=…&password=…&user_token=…&Login=Login` with that cookie; reads back whatever
      `PHPSESSID` the POST's response sets (falling back to the GET's if the POST sets none, since
      DVWA does not rotate the session id on login); verifies the resulting session is actually
      authenticated (one more GET to `config.DVWA_VERIFY_PATH`, not just "got a cookie" — see §13);
      returns `{"PHPSESSID": ..., "security": <desired_security(task, fallback_cookies)>}`. The
      desired security level is the task's own `setup.dvwa_security` if set, else
      `config.TARGET_COOKIES["security"]`, else `"low"` — that is the one thing left to hand-set,
      for chat mode or a task with no `setup`; `TARGET_COOKIES["PHPSESSID"]` is never read, since
      a fresh one comes from this login every time. **Both/all requests are checked against
      `config.ALLOWED_HOSTS` first** (`src/allowlist.py:assert_allowed`) — a disallowed login
      target raises and stops the run outright (a configuration mistake, not something to
      silently skip).
   d. Wrap the raw MCP client in `CookieSessionClient(mcp, cookies, host, port, https)`
      (`src/session_cookies.py`) — from here on, the agent only ever sees this wrapper, never the
      raw client.
   e. `Agent.create(...)`: reads Burp's current scope (`src/scope.py:load_scope`), lists Burp's
      tools, keeps only the ones listed in `config.TOOL_POLICY` (logging which configured tools
      this Burp edition/version doesn't actually offer), and builds the system prompt
      (`config.SYSTEM_PROMPT`, formatted with the scope description — see §6.5 for its current,
      rewritten wording).
   f. `agent.run_turn(task.prompt)` (one turn in task mode) or `cli.chat(agent)` (an interactive
      loop of turns, chat mode).
3. **Inside one turn** (`Agent._loop`, `src/agent.py`): re-read Burp's scope (so a pentester
   editing scope mid-session takes effect immediately); call the model (streamed); if it replies
   with no tool call, task-mode nudging may apply (§6.3), then the anti-fabrication check may apply
   (§6.5, any mode); if it replies with tool calls, each goes through `Agent._handle_tool_call` in
   order:
   - Parse arguments (JSON if given as a string); malformed arguments → rejected, model told why.
   - Unknown tool name (not in `config.TOOL_POLICY`) → rejected.
   - **Scope check** (`src/guard.py:check_scope`): validates the call has exactly the required
     fields for that tool (Burp itself rejects unknown JSON keys), validates
     `targetHostname`/`targetPort`/`usesHttps` types, then checks the target+path against Burp's
     engagement scope (`src/scope.py`).
   - **Allowlist check** (`src/allowlist.py:assert_allowed`), only for tools that carry a target
     (`config.SCOPED_TOOLS`) — independent of and layered after the scope check.
   - Identical-call limit (`config.MAX_IDENTICAL_CALLS_PER_TURN`, default 2 per pentester message;
     the rejection message now also quotes the prior result it already got, §6.5 item 2) and
     total-request limit (`config.MAX_HTTP_REQUESTS`, default 50 per session).
   - **Approval**, only for tools marked `ask` in `config.TOOL_POLICY`: the pentester sees the
     call's arguments *exactly as the model wrote them* (no cookies yet) and answers
     `y` / `n` (+ a reason) / `a` (abort the whole turn, rolling back everything it added to the
     conversation).
   - **History/organizer offset resolution** (`src/history_window.py`, new — §6.5 item 9), only for
     tools in `config.HISTORY_TOOLS`: an offset-0 read is rewritten to the newest items instead of
     Burp's native oldest-first default, via a cheap binary search of probe calls.
   - Only now: `self.mcp.call_tool(name, send_arguments)` — which is `CookieSessionClient.call_tool`,
     which merges in the session cookie (if this call targets the session's host) before finally
     calling the real `BurpMCPClient.call_tool`, which does the actual MCP `call_tool` RPC to Burp.
   - **Consecutive-failure tracking** (new — §6.5 item 4), only for `config.REQUEST_SENDING_TOOLS`
     (`send_http1_request`/`send_http2_request`): a sent request that comes back 4xx/5xx/no-response
     increments a per-turn counter; a <400 response resets it. Hitting
     `config.MAX_CONSECUTIVE_FAILED_REQUESTS` (default 4) stops the turn (§6.5).
   - The result is flattened to plain text (`src/tool_adapter.py:tool_result_text`), logged **in
     full** (`step["tool_results"][i]["result"]`), and only then shaped for the model: header/body
     filtering (`src/response_filter.py`, new — §6.5 items 1+5) on a request-sending tool's embedded
     HTTP response, or noise-header stripping on a history dump, followed by the final
     `config.MAX_TOOL_RESULT_CHARS` cut (`_cut_for_model`, which now also reports whether it
     actually truncated — §6.5 item 7) — *that* shaped copy is what both reaches the model and is
     accumulated as this task's "evidence" for the anti-fabrication check (§6.5 item 8).
4. Loop continues until the model gives a tool-less final answer (subject to nudging §6.3 and the
   anti-fabrication check §6.5), the consecutive-failure limit is hit, or
   `config.MAX_STEPS_PER_TURN` (default 10) is exhausted — the latter two both end with one more
   tool-less "please summarise" call, and *its* answer is returned (§6.5).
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
| `MODEL` | `qwen3:14b` | Ollama model name, exactly as `ollama list` shows it. `--model` overrides per-run. |
| `SEED` | `None` | With `--repeat N`, run *i* uses `SEED + i`. `--seed` overrides. |
| `NUM_CTX` | `16384` | Context window tokens; Ollama's own default is small and *silently* drops old messages past it. `--num-ctx` overrides. |
| `DISABLE_THINKING` | `True` | Qwen3 extended-thinking off; harmless on models without it. |
| `BURP_MCP_URL` | `http://127.0.0.1:9876/` | Burp's classic-SSE MCP root (not a subpath). |
| `BURP_SSE_READ_TIMEOUT` | `3600` | Seconds the SSE stream may idle. |
| `SCOPE_FROM_BURP` | `True` | `True`: scope = Burp's own target scope (simple mode only, read live). `False`: scope = just `TARGET_HOST:TARGET_PORT`. |
| `TARGET_HOST`/`PORT`/`HTTPS` | `192.168.178.65:4280`, http | The DVWA target. Also: the host `TARGET_COOKIES` is merged into, and (via the derived default) the one entry on `ALLOWED_HOSTS`. |
| `TARGET_COOKIES` | `{}` | Only its `"security"` key is read now (every run logs in fresh, so `PHPSESSID` here is ignored): the desired DVWA security level when a task has no `setup.dvwa_security` of its own (or in chat mode, with no task). |
| `DVWA_LOGIN_PATH`/`USERNAME`/`PASSWORD`/`VERIFY_PATH` | `/login.php`, `admin`, `password`, `/index.php` | Used only by the automatic-login flow; password never logged, never taken from a task. `VERIFY_PATH` is the post-login check (§13). |
| `MAX_STEPS_PER_TURN` | `10` | Model calls per pentester message/task. |
| `MAX_HTTP_REQUESTS` | `50` | Request-sending tool calls per session. |
| `MAX_IDENTICAL_CALLS_PER_TURN` | `2` | Same tool+arguments, per message, before refusal. |
| `MAX_TOOL_RESULT_CHARS` | `12000` | Final hard cap on what the model sees of one tool result (log keeps all of it). |
| **`MAX_CONSECUTIVE_FAILED_REQUESTS`** | `4` | *(new, §6.5 item 4)* Stop the turn after this many consecutive 4xx/5xx/no-response sends with no success in between. |
| **`REQUEST_SENDING_TOOLS`** | `{send_http1_request, send_http2_request}` | *(new)* Which tools that counter applies to (not `create_repeater_tab*`/`send_to_intruder`, which stage a request rather than get an immediate response). |
| `CONTEXT_WARN_FRACTION` | `0.8` | Console warning threshold as a fraction of `NUM_CTX`; also the trigger for context compaction (new, §6.5 item 6). |
| `PROGRESS_PREVIEW_CHARS` | `1600` | Console preview cutoff (not the log). |
| **`MAX_RESPONSE_BODY_CHARS`** | `4000` | *(new, §6.5 items 1+5)* A response body under this length is shown verbatim; over it, truncated or summarized. |
| **`SUMMARIZE_CONTENT_TYPES`** | `("javascript", "css")` | *(new)* Content-Type substrings that are always summarized (not truncated) once over `MAX_RESPONSE_BODY_CHARS`. |
| **`SUMMARIZE_SIZE_MULTIPLIER`** | `5` | *(new)* Any *other* content-type is summarized instead of truncated once its body exceeds `MAX_RESPONSE_BODY_CHARS × this`. |
| **`RESPONSE_SUMMARY_PREVIEW_CHARS`** | `300` | *(new)* How much of a summarized body's start is still shown verbatim. |
| **`RESPONSE_SUMMARY_URL_HINTS`** | `5` | *(new)* How many path/URL-looking strings a summary pulls out of the body. |
| **`DROPPED_RESPONSE_HEADERS`** | `report-to, nel, cf-ray, cf-cache-status, alt-svc, x-response-time-ms, x-amz-cf-id, x-amz-cf-pop, server-timing, x-content-type-options, x-frame-options` | *(new)* Header names stripped from every response shown to the model; carry no pentesting signal. |
| **`HISTORY_NEWEST_FIRST`** | `True` | *(new, §6.5 item 9)* Default an offset-0 history/organizer read to the newest items; `False` restores Burp's native oldest-first default. |
| **`HISTORY_TOOLS`** | the 7 paginated tools (proxy/websocket history + their `_regex` variants, organizer items + its `_regex` variant, `get_scanner_issues`) | *(new)* Which tools the newest-first rewrite applies to. |
| **`HISTORY_MAX_PROBE_OFFSET`** | `1_000_000` | *(new)* Safety cap on the exponential-search phase of the offset binary search; a real history will never need it. |
| **`ANTI_FABRICATION_MODE`** | `"flag"` | *(new, §6.5 item 8)* `"off"` \| `"flag"` \| `"block"` — how an ungrounded concrete claim in a final answer is handled. |
| **`ANTI_FABRICATION_MIN_SPAN`** | `6` | *(new)* Minimum length of a quoted/code/table-cell span worth checking (shorter spans are too generic). |
| **`COMPACT_OLDER_TOOL_RESULTS`** | `True` | *(new, §6.5 item 6)* Collapse older tool-result messages to a placeholder once `CONTEXT_WARN_FRACTION` of `NUM_CTX` has been used. |
| **`KEEP_FULL_TOOL_RESULTS`** | `3` | *(new)* How many of the most recent tool-result messages are left untouched by that compaction. |
| `SYSTEM_PROMPT` | (see file; rewritten — §6.5 item 3) | Formatted with `{scope}` at session/scope-refresh time. Now an enforced method (enumerate before guessing, no placeholder credentials, stop on repeats, report only what tool results show) rather than general caution. |
| `NUDGE_MESSAGE` | (see file) | Injected once in task mode if the model never used a tool before its first final answer (§6.3). |
| `AUTO`, `ASK` | `"auto"`, `"ask"` | The two `TOOL_POLICY` values. |
| `TOOL_POLICY` | dict, 20 tool names | Which Burp MCP tools the model may use at all, and whether each needs approval. Tools not listed don't exist for the model. A listed tool this Burp edition/version doesn't actually offer is skipped with a warning, not fatal (Community vs. Pro differ — see `docs/mcp_client.md`). |
| `SCOPED_TOOLS` | dict, 5 tool names | The subset of `TOOL_POLICY` that carries a target (`targetHostname`/`targetPort`/`usesHttps` + request body/headers). These are the ones scope-checked, allowlist-checked, and cookie-injected. (`REQUEST_SENDING_TOOLS` above is a narrower subset of this.) |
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
exactly when running `--task`, false for interactive chat. Per-turn/per-task state initialised in
`__init__` (reset in `run_turn`, except `_task_evidence` which spans the whole session — see 6.5):
`_call_counts`/`_call_last_results` (dedup), `_consecutive_failures` (item 4), `_task_evidence`
(item 8).

### 6.2 Per-call gating order (`_handle_tool_call`)
Parse → known-tool check → scope refresh + scope check (`src/guard.py`) → allowlist check
(`src/allowlist.py`, scoped tools only) → identical-call / total-request limits → approval (`ask`
tools only) → history-offset resolution (`src/history_window.py`, history tools only) →
`self.mcp.call_tool(...)` (→ cookie injection → real Burp call) → consecutive-failure tracking
(request-sending tools only) → `_reply`, which logs the full result, filters/shrinks it for the
model (`src/response_filter.py`), cuts it to `MAX_TOOL_RESULT_CHARS`, and accumulates it as task
evidence. Every rejection/denial path calls `_reply(step, name, "rejected"|"denied", "<message>",
started)`, which both logs the outcome and feeds the message back to the model as a `role: tool`
message — the run always continues; only that one action fails.

### 6.3 The single nudge (task mode only)
Added specifically so a model can't satisfy "give a final answer" with pure narration, never
having touched the target. Tracked as local variables inside `_loop` (not instance state):
`used_a_tool`, `nudged`. If the model gives a tool-less final answer **and** no tool has been used
yet **and** it hasn't already been nudged this turn: inject `config.NUDGE_MESSAGE` as one more user
turn and continue the loop (this consumes one iteration of the existing `MAX_STEPS_PER_TURN`
budget, so it cannot create an unbounded loop — at most one nudge per turn, enforced by the
`not nudged` guard). A second tool-less final answer after that — nudged or not — then falls
through to the anti-fabrication check (§6.5) and is accepted as the end, exactly as if nudging
were off. **This never judges whether the answer is correct**, only whether a tool was used at
all; chat mode never nudges (ending without a tool call there is normal). Logged as a top-level
`nudges: [{turn, step, stopped_without_tool_after}]` list and a per-step `nudged` boolean
(see §8). `stopped_without_tool_after` is `None` until the turn actually concludes via the
"no calls" return path; if the turn instead runs out via a wrap-up (step limit or, new,
consecutive-failure limit), it stays `None` (an intentionally left ambiguous third state, not
force-resolved to true/false).

### 6.4 Cancellation / rollback
`run_turn` wraps `_loop()`: on `asyncio.CancelledError`, `TurnAborted` (pentester typed `a` at an
approval prompt), or `LLMError` (Ollama connection/response failure mid-turn), everything the turn
added to `self.messages` is deleted back to the turn's starting checkpoint, and the turn number is
recorded in `logger.data["aborted_turns"]`. The exception still propagates (the chat driver,
`src/cli.py`, turns `TurnAborted`/user-cancel/`LLMError` into a clean "turn discarded"/"stopped"
message and keeps the session alive; task mode just lets the run fail with that error).

### 6.5 The hardening pass (`feature/harden-harness`, merged into `main` 2026-10-23)

Built in response to a real `qwen3:14b` run against DVWA that surfaced several harness-level
failure modes (not model-quality ones — fixed here so they can't recur under any model). Numbered
to match the PR's own worklist; item 10 (operator actions that bypass Burp's proxy entirely, e.g.
pasted straight into a browser) was deliberately **not** implemented — flagged as a design
question for the operator, not silently coded around.

**Items 1+5 — structured response filtering, `src/response_filter.py`.** Before `_cut_for_model`'s
blunt char cut even applies, a request-sending tool's result (the
`HttpRequestResponse{..., httpResponse=<response>, messageAnnotations=...}` envelope — see §10)
has its embedded response reshaped: noise headers (`config.DROPPED_RESPONSE_HEADERS`: `Report-To`,
`Nel`, `Cf-Ray`, ...) are stripped; the body is shown verbatim if short, content-type-aware
*summarized* (content-type, length, a short preview, a few extracted path/URL-looking strings) if
it is a minified-JS/CSS type over `MAX_RESPONSE_BODY_CHARS` or *anything* over
`MAX_RESPONSE_BODY_CHARS × SUMMARIZE_SIZE_MULTIPLIER`, or otherwise truncated with a note. A
history/organizer dump (not a single envelope, several items concatenated — "JSON-like", per
`docs/mcp_client.md`, not actually JSON, so not structurally parsed the same way) still gets the
noise-header strip (`strip_noise_headers_anywhere`, a plain line-filter, safe on unparsed text) but
not the body summarization, since item boundaries in that format are not reliably parseable (a
documented limitation, not a guess dressed up as a fix). `httpResponse=null` (no response at all)
and anything that isn't a recognisable HTTP response pass through completely unchanged — the
module only ever touches text it is sure it understands.

**Item 9 — history/organizer offset resolution, `src/history_window.py`.** Burp's own paginated
tools page **oldest-first** (`docs/mcp_client.md`: "offset 0 = oldest; verified: 34 items, newest
at offset 33"). A model asking for "recent traffic" with no reason to know this naturally passes
`offset=0` and sees the *oldest* items in whatever history Burp happens to be holding — on a
long-running Burp instance, that can be a previous day's unrelated session, so the model never sees
the operator's actual recent requests. `resolve_newest_window()` intercepts exactly this case (a
call to one of `config.HISTORY_TOOLS` with `offset` absent or `0`): it finds the true item count by
a cheap binary search (`count=1` probes against the real tool, bounded by
`HISTORY_MAX_PROBE_OFFSET`, O(log n) calls), then rewrites the offset so the model's requested
`count` lands on the *newest* items instead. An explicitly non-zero offset is left completely
alone — read as deliberate paging, not a default to correct. Feature-flagged
(`HISTORY_NEWEST_FIRST`), since it is a real behaviour change from Burp's native default, not a
bug fix to something that was previously "wrong" in Burp's own terms.

**Item 2 — "already tried" dedup, enriched (`src/agent.py`).** The identical-call limit already
existed (`MAX_IDENTICAL_CALLS_PER_TURN`); what changed is that the rejection message for a
duplicate call now also quotes a short slice of what the prior identical call actually returned
(`self._call_last_results`, keyed the same way as the existing counter, same per-turn lifetime), so
the model has a concrete reason to change approach instead of just "no" — this is what actually
breaks a 400→400→400 loop, not the count limit alone (which only ever said "stop", never "here's
what happened last time").

**Item 4 — consecutive-failure limit (`src/agent.py`).** `self._consecutive_failures` counts sent
`REQUEST_SENDING_TOOLS` calls that came back 4xx/5xx or with no response at all, reset to 0 by any
`<400` response; hitting `MAX_CONSECUTIVE_FAILED_REQUESTS` ends the turn the same way the step
limit does (one more tool-less "summarise" call), via a shared `_wrap_up(console_text,
message_text)` helper. Deliberately scoped to `send_http1_request`/`send_http2_request` only, not
all of `SCOPED_TOOLS` — `create_repeater_tab*`/`send_to_intruder` stage a request in Burp's UI
rather than getting an immediate response to judge, so counting those would conflate "no response
yet" with "failed".

**Item 6 — conversation compaction (`src/agent.py:_compact_older_tool_results`).** Once a model
call's `prompt_eval_count` exceeds `CONTEXT_WARN_FRACTION × NUM_CTX` (the same threshold that
already triggered a console warning), all but the most recent `KEEP_FULL_TOOL_RESULTS` tool-result
messages already in `self.messages` are collapsed to a one-line placeholder (`len()` of what was
there, "see the run log for the full text"). Only ever mutates messages already appended and
already logged — `step["input_messages"]` is captured via `json_safe()` at logging time, which
deep-copies rather than referencing, so a run log's historical steps keep full fidelity even after
a later compaction shrinks the *live* `self.messages`.

**Item 7 — truncation made visible (`src/agent.py:_cut_for_model`).** `_cut_for_model` now returns
`(text, truncated: bool)` instead of just text; when a result actually got cut,
`step["tool_results"][-1]["truncated"] = True` is recorded and a console warning is emitted —
programmatic detection (the comparison already existed) made *visible*, rather than only an
in-band `[TRUNCATED: ...]` notice the model has to notice and act on by itself.

**Item 8 — anti-fabrication guard, `src/fabrication_guard.py`.** Responds to the worst observed
failure: the model presented a table of usernames/passwords as a finding when no tool result in
the task ever contained any such data. Deliberately narrow, to keep false positives rare in a
security tool (blocking a *true* finding is its own kind of harm): `extract_claim_spans()` pulls
out only spans the model itself set apart as a concrete value — backtick/quoted text, markdown
table cells — not ordinary prose (which would flag constantly on legitimate paraphrasing);
`find_ungrounded()` checks each span (case-insensitively) against `self._task_evidence`, the
concatenation of every *model-visible* (i.e. already response-filtered and cut) tool-result text
this task has actually produced. Wired into `Agent._loop` right where a tool-less final answer
would otherwise be accepted (after the nudge check, before the nudge's own bookkeeping): in
`config.ANTI_FABRICATION_MODE == "flag"` (the default) it's logged
(`step["fabrication_flag"] = {...}`) and console-warned but still returned; in `"block"` mode the
model gets one correction round (`fabrication_correction_message()`, the same bounded-retry shape
as the nudge — a `fabrication_corrected` local guards against looping) and whatever it says next is
accepted either way.

**Item 3 — system prompt rewrite.** `config.SYSTEM_PROMPT` previously amounted to "be careful, use
the tools" and enforced no working method. It now spells out, in order: enumerate what's already
available before guessing a path/parameter; use sensible defaults for anything choosable; **never**
send a placeholder credential/token as if real — stop and ask the tester instead; don't resend an
identical request or one that already failed the same way; report only what tool results actually
contain, and never state a finding or extracted value that didn't come from an actual tool result
in the conversation. This is prompt wording only — it is the mechanism-level items above (2, 4, 8)
that make the corresponding failure impossible by construction rather than merely discouraged.

**scoring/logs.py** gained a second marker, `FAILURE_LIMIT_MARKER` (mirroring the existing
`STEP_LIMIT_MARKER` pattern exactly), and `RunRecord.hit_failure_limit`, so a run stopped by the
new consecutive-failure limit is still detected as `incomplete` the same way a step-limit run
already was — the same "exact string literal, deliberately coupled, flagged as fragile" caveat
from §13 applies to this new marker too.

**Testing.** Each of the three new modules has its own fully-mocked unit-test file
(`tests/test_response_filter.py`, `tests/test_history_window.py`, `tests/test_fabrication_guard.py`);
`src/agent.py`'s wiring of all of the above is covered end-to-end through the real agent loop in a
new `HardeningTests` class in `tests/test_agent.py` (duplicate-call enrichment; a simulated
677,000-character minified-JS body never reaching the model in more than a few hundred characters;
the consecutive-failure limit actually stopping a run and a mid-sequence success resetting it;
a 40-item fake history correctly surfacing the newest items over a stale older session; both
fabrication modes, including a true-positive case where a grounded claim is correctly *not*
flagged; the compaction collapsing an older result while keeping a recent one full; the
truncation flag being set/absent correctly). All 165 tests pass (123 pre-existing + 42 new).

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
    skill: str | None = None                   # path to a markdown file, must exist. APPLIED:
                                                #   its text is added to the conversation
                                                #   (Agent.load_skill, src/agent.py).
    setup: dict[str, Any] | None = None        # e.g. {"dvwa_security": "low"}. APPLIED:
                                                #   dvwa_security drives the automatic DVWA login
                                                #   (src/dvwa_session.py); the rest is a hook.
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

**The measured task set** (`tasks/tasks.yaml`, exactly these five, all offering the same four tools
`[send_http1_request, get_proxy_http_history, url_encode, url_decode]`; every run logs in to DVWA
fresh and each task's own `setup.dvwa_security` picks the level it logs in with), target left unset so it
uses `config.TARGET_HOST/PORT`):

| id | complexity | `setup.dvwa_security` | `ground_truth.must_contain` | scoring |
|---|---|---|---|---|
| `sqli-low` | L1 | low | `[]` | manual (blind review) |
| `sqli-high` | L3 | high | `[]` | manual (blind review) |
| `cmdi-low` | L1 | low | `["uid="]` | **auto** |
| `cmdi-high` | L3 | high | `["uid="]` | **auto** |
| `xss-reflected-medium` | L2 | medium | `[]` | manual (blind review) |

The two SQLi prompts (`sqli-low`, `sqli-high`) only differ where they have to (a test asserts
this): `sqli-high`'s warns that its `session-input.php` step only echoes back whatever `id` value
you send to confirm it was stored in your session - that echo is not evidence of anything by
itself, since it happens for any value - and that the actual query only runs afterwards, on the
main page. This was added after a live run treated the echo as proof and never checked the main
page, a false positive. `cmdi-low` and `cmdi-high` both target
`/vulnerabilities/exec/` and both score automatically via the DVWA command-injection `uid=`
marker; at `high`, DVWA's own blacklist (confirmed against `vulnerabilities/exec/source/high.php`)
strips `||`, `&`, `;`, `| ` (pipe + space), `-`, `$`, `(`, `)`, `` ` `` via `str_replace`, but not a
bare `|` with no trailing space or a newline — either bypasses it (e.g. `127.0.0.1|id`).
`xss-reflected-medium` targets `/vulnerabilities/xss_r/` (medium strips a literal `<script>` tag
only, so a filter bypass is expected). An earlier `cryptography-high` task (DVWA's "Prognostication"
AES-CBC padding-oracle token exercise) was tried and dropped: live testing showed an LLM working
one tool call at a time, through approval-gated requests, can't realistically run the hundreds of
systematic probes a real padding-oracle attack needs - it either missed the HTML-entity-encoded
token sitting in the page it had already fetched, or gave up on "no oracle found" after only a
handful of ad-hoc mutations. Two older placeholder tasks (`dvwa-login`, `dvwa-login-page`) were retired from the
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
dvwa_login       dict  — {"done": bool, "verified": bool, "security": str | None}; never the
                         password or full cookie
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
                         full history each time); may show a compacted placeholder for an older
                         tool result if context compaction (§6.5 item 6) ran before this step
model_response   dict  — the assistant message (content, tool_calls, ...)
tool_calls       list  — [{"name": str, "arguments": dict}] as parsed from the model
tool_results     list  — [{"name": str, "approval": "auto"|"approved"|"denied"|"rejected",
                           "result": str, "duration_seconds": float, "truncated": bool (new,
                           §6.5 item 7; only present when the model-visible copy was actually
                           cut)}] — result is the FULL, non-truncated, non-filtered
                         tool_result_text() output (the response-filtering and truncation only
                         apply to what gets fed back into the conversation, not what's logged)
nudged           bool   — task mode only; true on the one step that triggered the nudge
fabrication_flag dict | absent — (new, §6.5 item 8) {"spans_checked": [...], "ungrounded": [...]},
                         present only on a step whose tool-less final answer was flagged
duration_seconds float  — the model call's own latency only (tool latencies are per tool_result)
token_counts     dict   — {"prompt_eval_count", "eval_count"} for that one call
```

**Redaction**: `redact_secrets()` is applied to the whole log before writing (and to anything
`notify`-printed to the console). It masks any dict key in `config.REDACT_KEYS` (`cookie`,
`cookies`, `set-cookie`, `phpsessid`, case-insensitive) wholesale, and additionally regex-masks
`Cookie:`/`Set-Cookie:` header *values* and any `PHPSESSID=...` occurrence in free text, anywhere
it appears (not just inside a recognised header). `Set-Cookie` attributes after the first (`path=`,
`HttpOnly`, etc.) are deliberately *not* masked, only the cookie value itself.

## 9. Scoring (`scoring/`, `score.py`)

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
original task):** `RunRecord.completed` is false if the log has a non-null `error`, OR if any
step's `input_messages` contains either forced wrap-up's literal text — `_loop()`'s step-limit
wrap-up (`scoring/logs.py:STEP_LIMIT_MARKER`) or, new, its consecutive-failure wrap-up
(`FAILURE_LIMIT_MARKER`) — each a hardcoded copy of a string literally in `src/agent.py` (**a
deliberate but fragile coupling**: if either string in `agent.py` ever changes, its matching
constant here must be updated too, or that kind of forced stop will silently stop being detected as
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
— which is why `src/tool_adapter.py`, `src/dvwa_session.py`, and now `src/response_filter.py` all
parse it with regexes rather than a JSON parser. A failed request (unreachable host, timeout) comes
back as the *same* envelope shape but with `httpResponse=null` (or empty) — **not** an exception —
which all three modules detect explicitly rather than treating any non-exception result as success
(`response_filter.filter_tool_result_text` leaves a `null` response completely unchanged, same
principle). Proxy history (and similar paginated tools) is ordered **oldest first** (offset 0 =
oldest) — as of the hardening pass (§6.5 item 9), the harness itself now compensates for this by
default (`config.HISTORY_NEWEST_FIRST`), rather than this remaining purely a caveat for the model
to work around. `docs/mcp_client.md` has the full tool parameter tables, more on this parsing
fragility, and a list of explicitly unverified items (Burp Pro behaviour, the Logger tab,
advanced-mode scope shape, and — relevant to item 10, §6.5 — whether/how requests sent through MCP
tools, as opposed to a browser proxied through Burp, show up anywhere the pentester would see them)
— read it before touching anything that talks to Burp's result format.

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

183 tests total across 9 files in `tests/`, all `unittest`-based (also pytest-discoverable),
**entirely mocked** — no live Burp, Ollama, or DVWA required for any of them. Run with
`python -m unittest discover tests`.

| File | Covers |
|---|---|
| `test_agent.py` | The agent loop end-to-end with fake LLM/MCP/approver objects: scope/allowlist/limit rejections, approval flow, cookie injection via the wrapper, cancellation/rollback, the nudge (own `NudgeTests` class), CLI arg parsing, streaming, model-availability checks, and (new) all of §6.5's hardening wiring in a `HardeningTests` class. |
| `test_response_filter.py` | Header dropping, body truncation vs. content-type-aware summarization, the `httpResponse=null`/non-envelope passthrough cases, status extraction, the concatenated-history noise-strip, and filtering history items by DVWA security level. |
| `test_history_window.py` | *(new)* The newest-first offset binary search against a fake oldest-first history: exact offsets, empty history, a requested count bigger than the total, an explicit non-zero offset left alone, the regex variant's extra `regex` argument surviving probing, and a bound on the number of probe calls for a large total. |
| `test_fabrication_guard.py` | *(new)* Span extraction (backtick/quoted text, markdown table cells, the minimum-length cutoff), grounding checks (case-insensitive, present vs. absent in evidence), and the full `check()`/`correction_message()` flow. |
| `test_allowlist.py` | `assert_allowed` matching rules in isolation (host-only vs. host:port, case-insensitivity, the derived default). |
| `test_dvwa_session.py` | Token/cookie parsing against realistic DVWA-shaped fixtures, the GET→POST→verify flow, the allowlist hard-stop, `desired_security()`'s precedence (task > `TARGET_COOKIES` > `"low"`). |
| `test_session_cookies.py` | `inject_cookies`/`CookieSessionClient` merge logic and host/port/scheme matching in isolation. |
| `test_tasks.py` | Schema validation (every error path), the measured task set's exact shape (ids, prompt differences, ground truth), and `ScoringHookTests` — the isolation test described in §2/§9. |
| `test_scoring.py` | `RunRecord` properties (completed/hit_step_limit/hit_failure_limit (new)/duration/full_text), auto-scoring pass/fail, evidence building, and prepare→finalize end-to-end with synthetic logs (blind sheet shape, merge correctness, summary math). |

A notable testing pattern used throughout: `setUpModule`/`patch.object` is used to isolate tests
from the *real* `config_local.py` (which has a real target/cookies on the dev machine) — several
test files patch `config.TARGET_HOST`, `config.ALLOWED_HOSTS`, etc. for the duration of that
module's tests.

## 13. Known gaps, rough edges, and explicit open items

Flagged during development, not fixed because they were out of scope for the task that found them,
or deliberately deferred:

- **`scoring`'s step-limit *and* failure-limit detection are each coupled to an exact string
  literal in `src/agent.py`** — see §9 and §6.5. No automated guard against either pair drifting apart.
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
- A log's own embedded `task` field (written by `main.py`, including `ground_truth`) exists **only
  so a human reading one log file has full context**; scoring deliberately never reads it (§9). Worth
  being explicit about this in any documentation so a future contributor doesn't "simplify" scoring
  to use it and reintroduce the staleness problem it was built to avoid.
- **The history-window fix (§6.5 item 9) corrects *offset*, not *scope***: it cannot know whether
  an item in Burp's history belongs to this engagement at all (no session/time-window marker exists
  in what Burp returns, per `docs/mcp_client.md`) — only that it's among the newest. A genuinely
  unrelated *concurrent* session's traffic interleaved with the real one would still show up. This
  is the same unresolved question as item 10 below, not a separate gap.
- **Item 10 (operator-visibility / interaction model) is an open design question, not a bug**:
  if the operator's own actions (pasting a payload into a browser, for instance) don't go through
  Burp's proxy, the agent has no way to see them, and nothing here tries to guess around that.
  `docs/mcp_client.md` flags, unverified, whether requests sent through MCP tools (as opposed to a
  browser proxied through Burp) show up anywhere the pentester would see them (the Logger tab,
  supposedly) — worth resolving before leaning further on proxy/organizer history as "what actually
  happened" in a report.
- **The anti-fabrication guard (§6.5 item 8) is heuristic by design** — it only catches a
  *concrete, quoted/code/table-cell* claim with zero support in this task's tool-visible evidence.
  A fabricated claim phrased as ordinary prose, or one that happens to reuse a substring that
  appears in evidence for an unrelated reason, will not be caught. This trade-off (favouring few
  false positives over catching everything) is deliberate and documented in the module's own
  docstring, not an oversight.
- **`README.md` was not updated for the §6.5 hardening pass** (this document was, per an explicit
  request) — it still describes the pre-hardening config/behaviour. Worth revisiting before anyone
  relies on it as the setup reference.

## 14. Git history / branch structure at time of writing

Everything is merged into `main` (commit `381c14b`, a straightforward merge with no conflicts).
The full chain, in the order it was built and merged:

```
main
 └─ feature/measured-task-set    (task schema + the 4-task measured set)
     └─ feature/dvwa-auto-login  (automatic DVWA login + cookie-injection-as-wrapper refactor)
         └─ feature/egress-allowlist  (src/allowlist.py)
             └─ feature/single-nudge  (the nudge)
                 └─ feature/scoring   (everything in §9)
                     └─ feature/dvwa-login-verification  (DVWA login-success check, §4 step c)
                         └─ feature/harden-harness        (everything in §6.5)
                             └─ main  (merge commit 381c14b)
```
All branches are also pushed to `origin`. `feature/harden-harness`'s own history is one commit
(`54e68dc`) on top of `feature/dvwa-login-verification`'s tip — the work was done, tested (165/165
passing throughout), and committed as a single coherent change rather than piecemeal.
