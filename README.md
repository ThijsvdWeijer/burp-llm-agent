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
   `TARGET_HOST`, `TARGET_PORT` and optionally `TARGET_COOKIES`. This file is gitignored.

## Run

```
python main.py                                          # interactive chat (/history, /help, /quit)
python main.py --task dvwa-login-page                   # one task from tasks/tasks.yaml, then exit
python main.py --task dvwa-login-page --auto-approve    # unattended run, no approval prompts
```

Flags override `config.py` for that run only (the effective settings are written to the run log):

| Flag | Meaning |
|---|---|
| `--model NAME` | Ollama model, exactly as `ollama list` shows it (pull it first with `ollama pull`) |
| `--ollama-url URL` | Ollama server, e.g. `http://gpu-box:11434` for the GPU machine |
| `--temperature T` | sampling temperature; 0 = deterministic-ish, above 0 makes `--seed` and `--repeat` meaningful |
| `--num-ctx N` | context window in tokens |
| `--seed N` | sampling seed; with `--repeat`, run *i* uses seed + *i* |
| `--repeat N` | run the task N times, each with a fresh conversation and its own log (needs `--task`) |

The agent (and its MCP client) runs on the machine with Burp, because Burp's MCP server only listens
on localhost. Only the model runs elsewhere: Ollama on the GPU machine must listen on the network
(`OLLAMA_HOST=0.0.0.0`). That traffic is unencrypted HTTP, so use a trusted network, VPN or SSH tunnel
for real client data.

## Configuration

Everything configurable is in [config.py](config.py), grouped by section: model, Burp URL,
target, limits, system prompt, tool policy, logging. Values in `config_local.py` override it.
Switching to another model (for example on the RTX 4090 machine) is a one-line change of `MODEL`.

`TOOL_POLICY` decides which Burp tools the model can use at all and which need approval:
`auto` runs immediately (read-only), `ask` waits for your `y/N`. Tools not listed do not exist
for the model.

## Layout

| File | Role |
|---|---|
| `main.py` | Argument parsing and wiring; one fresh conversation + log per run |
| `src/mcp_client.py` | Pure SSE transport to Burp, no LLM logic |
| `src/llm_client.py` | One Ollama chat call |
| `src/agent.py` | The loop: model call → guard → approval → Burp → result back to model |
| `src/guard.py` | Target-scope check and session-cookie injection |
| `src/approval.py` | `Decision`/`Approver` interface; the terminal implementation is in `src/cli.py` |
| `src/cli.py` | Terminal I/O: approval prompt, chat loop, history |
| `src/tool_adapter.py` | MCP tool schemas/results ⇄ Ollama format |
| `src/run_logger.py` | JSON session log with cookie redaction |
| `src/tasks.py`, `tasks/tasks.yaml` | Benchmark tasks as data, with optional ground truth |

Calls outside the configured target, with extra fields, or over the request limit are never
shown to the pentester or sent to Burp; the model is told why and can correct itself.
A denied call returns your reason to the model.

## Logs

Each session writes `logs/<timestamp>_<chat|task-id>.json`: model, every step (new messages,
model response, tool calls and results with approval outcome, timing, token counts), and the
final output. Cookie values are redacted.

## Tests

`python -m unittest tests.test_agent`
