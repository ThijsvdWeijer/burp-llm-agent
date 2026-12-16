import { useEffect, useState } from "react";
import { api, type Settings, type Target } from "./api";

export function SettingsView() {
  const [s, setS] = useState<Settings | null>(null);
  const [targets, setTargets] = useState<Target[]>([]);
  const [error, setError] = useState("");
  useEffect(() => { Promise.all([api.settings(), api.targets()]).then(([a, b]) => { setS(a); setTargets(b); }).catch((e) => setError(e.message)); }, []);
  if (error) return <div className="error-box">{error}</div>;
  if (!s) return <div className="notice">Loading…</div>;
  const row = (k: string, v: string | number) => <div className="settings-row" key={k}><span>{k}</span><strong>{v}</strong></div>;
  return (
    <>
      <div className="note-box" style={{ marginTop: 0, marginBottom: 16 }}>
        Read-only. These come from config.py / config_local.py. The allowlist below applies when no project is selected; a project uses its own target list.
      </div>
      <div className="panel"><h3>MODEL</h3>
        {row("Provider", s.provider)}{row("Default model", s.model)}{row("Context size", s.num_ctx)}{row("Ollama URL", s.ollama_url)}
      </div>
      <div className="panel"><h3>BURP AND TARGETS</h3>
        {row("Burp MCP", s.burp_mcp_url)}{row("Auth mode (CLI)", s.auth_mode)}
        {row("Egress allowlist", s.allowed_hosts.join(", ") || "(empty)")}
        {targets.map((t) => row(t.label, `${t.host}:${t.port} · ${t.allowed ? "allowed" : "blocked by allowlist"}`))}
      </div>
      <div className="panel"><h3>LIMITS (CEILINGS)</h3>
        {Object.entries(s.limits).map(([k, v]) => row(k, v))}
      </div>
      <div className="panel"><h3>APPROVAL AND LOGS</h3>
        {row("Tools needing approval", s.approval_required_tools.join(", "))}{row("Run logs", s.log_dir)}
      </div>
    </>
  );
}
