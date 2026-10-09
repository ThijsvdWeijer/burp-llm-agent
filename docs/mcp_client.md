# MCP client and Burp MCP server: handoff for writing a test plan

Written for: a Claude instance that must write a test plan for the MCP client layer and has not seen this project.
Facts below were observed on 2026-10-07 to 2026-10-09 unless marked **(unverified)**.

## 1. Context in one paragraph
`burp-llm-agent` is a thesis proof of concept (Securance): a local LLM (Ollama) assists a human pentester inside Burp Suite.
The model proposes tool calls; a Python agent checks scope, asks the pentester to approve, and executes them in Burp through
PortSwigger's official **Burp MCP server extension** (SSE transport). The MCP client is the thin transport layer between the agent
and that extension. It must stay free of LLM and policy logic.

## 2. The MCP client: `src/mcp_client.py` (68 lines)
- `BurpMCPClient(server_url, sse_read_timeout_seconds)`. Pure transport; knows nothing about models, scope or approval.
- `connect()`: async context manager. Opens `mcp.client.sse.sse_client(url, sse_read_timeout=...)`, wraps it in `mcp.ClientSession`,
  calls `session.initialize()`, yields the client, clears the session on exit.
- `list_tools() -> list[Tool]`: returns `result.tools` unchanged.
- `call_tool(name, arguments) -> CallToolResult`: passes name and the exact argument dict through; no filtering, no retries.
- Errors: both methods catch `except* Exception` (Python 3.11+ ExceptionGroups from anyio/TaskGroups), flatten them with
  `exception_messages()` and raise `MCPTransportError`. MCP-level tool errors (`result.isError`) are NOT exceptions; they are
  returned and handled one layer up.
- Not implemented (each is a test-plan candidate): reconnect after a dropped SSE stream, per-call timeout (only the 3600 s SSE idle
  timeout applies; the SDK's HTTP connect timeout is left at its default), concurrent calls (all calls are sequential), retries,
  logging of server info or protocol version negotiated at `initialize()`.
- Call sites (the complete list): `main.py` (opens the connection once per run), `Agent.create` (`list_tools`),
  `Agent._handle_tool_call` (`call_tool` for every model-requested tool), `scope.load_scope` (`call_tool("output_project_options")`,
  executed before every pentester message and before every request-sending tool call).
- Config: `BURP_MCP_URL = "http://127.0.0.1:9876/"` (must be the SSE root; a subpath is not accepted by the server setup used), `BURP_SSE_READ_TIMEOUT = 3600`.
- Versions in use: Python 3.14.7 (project promises 3.11+), `mcp` SDK 1.30.0 (requirements: `>=1.6,<2`), `ollama` 0.6.3.
  Tool schema attribute is `input_schema` or `inputSchema` depending on SDK version; `tool_adapter._input_schema` handles both.

## 3. The server: PortSwigger Burp MCP extension 1.3.0
- Listens on localhost only (default `127.0.0.1:9876`, SSE). No authentication. So the agent must run on the machine with Burp.
- Kotlin with strict `kotlinx.serialization`: **unknown argument keys are rejected**, so send exactly the schema fields.
- Dev machine: Burp **Community**; testers use **Pro**. Editions expose different tools (below).

### Tools seen live on Community (24). `*` = required by the live JSON schema
| Tool | Parameters |
|---|---|
| send_http1_request | content*, targetHostname*, targetPort*(int), usesHttps*(bool) |
| send_http2_request | headers*(object), pseudoHeaders*(object), requestBody*, targetHostname*, targetPort*, usesHttps* |
| create_repeater_tab | content*, tabName, targetHostname*, targetPort*, usesHttps* |
| create_repeater_tab_http2 | headers*, pseudoHeaders*, requestBody*, tabName, targetHostname*, targetPort*, usesHttps* |
| send_to_intruder | content*, tabName, targetHostname*, targetPort*, usesHttps* |
| url_encode / url_decode / base64_encode / base64_decode | content* |
| generate_random_string | characterSet*, length*(int) |
| output_project_options / output_user_options | none |
| set_project_options / set_user_options | json*(string, merged into config) |
| get_proxy_http_history | count*, offset* |
| get_proxy_http_history_regex | count*, offset*, regex* |
| get_organizer_items / get_organizer_items_regex | count*, offset* (+ regex*) |
| get_proxy_websocket_history / _regex | count*, offset* (+ regex*) |
| set_task_execution_engine_state | running*(bool) |
| set_proxy_intercept_state | intercepting*(bool) |
| get_active_editor_contents | none |
| set_active_editor_contents | text* |

**Pro-only tools** (from the extension's source, `Tools.kt` on its main branch; not seen live, no Pro available here):
`get_scanner_issues(count, offset)`, `get_collaborator_interactions(payloadId?)`, `generate_collaborator_payload(customData?)`.
The agent skips configured-but-missing tools with a warning and logs `missing_tool_names`.

**Open point found while writing this:** `requestBody` is *required* in Burp's schema for both HTTP/2 tools, but `config.SCOPED_TOOLS`
lists it as optional, so the guard lets a call without it through and Burp will reject it. Decide whether the guard should require it.

## 4. Observed behaviour of results (all results come back as text blocks)
- `send_http1_request` returns a string like
  `HttpRequestResponse{httpRequest=GET / HTTP/1.1\r\nHost: ...\r\n\r\n, httpResponse=HTTP/1.1 200 OK\r\n..., messageAnnotations=Annotations{comment='', highlightColor=NONE}}`.
  This is a Kotlin `toString()`, not JSON. Parsing it by regex is fragile (bodies can contain `, ` and braces).
- **Failure looks like success.** Request to a host that does not answer: result is the same envelope with `httpResponse=null`
  (also seen: `httpResponse=` empty). `isError` was false. Duration varied from 3.7 s to **~140 s** (connect timeout inside Burp);
  the client has no way to cut that short. The agent appends a "NO response" note when it sees `httpResponse=null`
  (not for the empty form, a known gap).
- History tools return items as JSON-like objects with `request` and `response` strings, concatenated; past the end the
  result is the plain text `Reached end of items`. **Ordering is oldest first** (offset 0 = oldest; verified: 34 items, newest at offset 33).
  One item is ~2 to 4 KB; `count=100` returned 130,000 characters, which overflowed the model context.
- `get_organizer_items` on an empty Organizer returns `Reached end of items`.
- `output_project_options` returns ~14,000 characters of JSON. Scope lives at `target.scope`:
  simple mode `{"advanced_mode": false, "include": [{"enabled": true, "include_subdomains": false, "prefix": "192.168.178.65"}, ...], "exclude": [...]}`.
  A `prefix` is either a bare host (any scheme/port) or a URL prefix like `http://host:4280/`. **Advanced-mode entry shape has not been seen.**
- Requests sent through MCP do not appear in Proxy > HTTP history; they are expected in the **Logger** tab **(unverified)**.
- Extension-side settings that may block or prompt for calls (config-editing tools, HTTP request approval, history access
  approval) exist **(unverified for 1.3.0)**; a test plan should check what happens when Burp declines.

## 5. What surrounds the client (so tests can tell layers apart)
Per model-requested tool call the agent does, in order: unknown-tool check, fresh scope read + scope/field check (request-sending
tools only), identical-call limit (2 per pentester message), session-request limit, pentester approval (`ask` tools), then `call_tool`;
then result flattening (`tool_result_text`) and a 12,000-character cut before the model sees it (the log keeps everything).
Only the middle `call_tool` step is the MCP client; everything else is agent logic with its own tests.

## 6. Current test coverage
`tests/test_agent.py` (36 tests, no network, all passing) uses a `FakeMCP` with `list_tools`/`call_tool`. **`mcp_client.py` itself has no
direct tests**: nothing exercises `connect()`, SSE failure modes, ExceptionGroup flattening, or a real or mocked MCP server.
Burp-dependent behaviour has so far only been checked by manual probes against a live Community Burp.

## 7. Lab details for integration tests
- Target: DVWA (Docker/VM) at `192.168.178.65:4280`, security level low, needs a valid `PHPSESSID` cookie (expires; set in `config_local.py`).
- Burp project scope currently includes `*.example.com`, `192.168.178.65`, `http://192.168.178.65:4280/`, `192.168.178.221`, excluding `192.168.178.222`.
- Burp's MCP cannot clear history; every run adds to it.
- Never test against anything but the lab target.

## 8. Risk areas a test plan should cover (not a plan)
1. Connection lifecycle: Burp not running, wrong URL or subpath, Burp closed mid-run, extension disabled, SSE idle timeout.
2. Error mapping: ExceptionGroup flattening, `MCPTransportError` text, tool-level `isError`, schema-violating arguments (missing or extra keys).
3. Timeouts: a call that hangs (unreachable host: ~140 s observed), no per-call limit, cancellation while a call is in flight
   (the agent rolls back the conversation, but Burp has already sent the request).
4. Result handling: text-only blocks, empty content, structured content, `httpResponse=null` versus empty, very large results, non-UTF-8 or binary bodies, control characters.
5. Tool catalogue: Community versus Pro differences, tool missing at startup, schema changes between extension versions (`input_schema` spelling).
6. Pagination semantics: oldest-first order, `Reached end of items`, offset beyond end, count 0 or negative.
7. Scope data: simple versus advanced mode, empty scope, disabled entries, excludes, scope edited mid-session.
8. Concurrency and sequencing: parallel tool calls requested by the model are executed sequentially; two clients on one Burp.
9. Security-relevant: arguments pass through unchanged by design, so safety depends on the layer above; verify nothing bypasses it.
