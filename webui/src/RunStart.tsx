import { useEffect, useState } from "react";
import { api, type ModelInfo, type Settings, type Target, type Task, type SessionSummary } from "./api";
import { Icon } from "./Icon";

export function RunStart({ onStarted, mode = "task" }: { onStarted: (s: SessionSummary) => void; mode?: "task" | "free" }) {
  const free = mode === "free";
  const [tasks, setTasks] = useState<Task[]>([]);
  const [targets, setTargets] = useState<Target[]>([]);
  const [models, setModels] = useState<ModelInfo[]>([]);
  const [settings, setSettings] = useState<Settings | null>(null);
  const [taskId, setTaskId] = useState("");
  const [targetId, setTargetId] = useState("dvwa");
  const [modelKey, setModelKey] = useState("");
  const [cfg, setCfg] = useState<Record<string, string>>({});
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    Promise.all([api.tasks(), api.targets(), api.models(), api.settings()])
      .then(([t, tg, m, s]) => {
        setTasks(t); setTargets(tg); setModels(m); setSettings(s);
        setTaskId(t[0]?.id ?? "");
        setTargetId(tg[0]?.id ?? "");
        const d = m.find((x) => x.default) ?? m[0];
        if (d) setModelKey(`${d.provider}|${d.model}`);
      })
      .catch((e) => setError(`Cannot reach the backend: ${e.message}. Is "python -m src.web" running?`));
  }, []);

  const task = tasks.find((t) => t.id === taskId);
  const target = targets.find((t) => t.id === targetId);
  const set = (k: string) => (e: { target: { value: string } }) => setCfg({ ...cfg, [k]: e.target.value });
  const num = (k: string) => (cfg[k] ? Number(cfg[k]) : undefined);
  const lim = (name: string) => settings?.limits[name];

  async function start() {
    setBusy(true); setError("");
    const [provider, ...rest] = modelKey.split("|");
    try {
      onStarted(await (free ? api.startFree : api.startRun)({
        ...(free ? {} : { task_id: taskId, run_count: num("run_count") ?? 1 }), target: targetId, provider, model: rest.join("|"),
        num_ctx: num("num_ctx"), temperature: num("temperature"), seed: num("seed"), 
        max_steps: num("max_steps"), max_http_requests: num("max_http_requests"),
        max_identical_calls: num("max_identical_calls"), max_failures: num("max_failures"),
      }));
    } catch (e) {
      setError((e as Error).message);
      setBusy(false);
    }
  }
  const limitField = (key: string, label: string, name: string) => (
    <label className="field">{label}
      <input type="number" min={1} max={lim(name)} placeholder={String(lim(name) ?? "")} value={cfg[key] ?? ""} onChange={set(key)} />
      <small>max {lim(name)} (can only be lowered)</small>
    </label>
  );

  return (
    <>
      <div className="welcome">
        <div className="hero-symbol"><Icon name="terminal" size={30} /><span /></div>
        <div className="greeting"><span className="greeting-dot" /> {free ? "NEW FREE SESSION" : "NEW ASSESSMENT RUN"}</div>
        <h1>Think like an attacker.<br /><span>Approve every move.</span></h1>
        <p>{free ? "Chat with the model; it can use the Burp tools. Not a benchmark run: never scored." : "Pick a task, a model and a target."} Every traffic-sending action waits for your approval.</p>
      </div>
      {error && <div className="error-box" role="alert">{error}</div>}
      {!free && <div className="panel">
        <h3>01 / TASK</h3>
        <div className="task-list">
          {tasks.map((t) => (
            <button key={t.id} className={`task-option ${t.id === taskId ? "selected" : ""}`} onClick={() => setTaskId(t.id)}>
              <span>{t.title}</span><span className="badge">{t.complexity}</span>
              <small>{t.id}{t.dvwa_security ? ` · security=${t.dvwa_security}` : ""}</small>
            </button>
          ))}
        </div>
        {task && <div className="prompt-preview">{task.prompt}</div>}
      </div>}
      <div className="panel">
        <h3>{free ? "01" : "02"} / MODEL AND TARGET</h3>
        <div className="grid-2">
          <label className="field">Model
            <select value={modelKey} onChange={(e) => setModelKey(e.target.value)}>
              {models.map((m) => <option key={`${m.provider}|${m.model}`} value={`${m.provider}|${m.model}`}>{m.model} · {m.provider}{m.default ? " (default)" : ""}</option>)}
            </select>
          </label>
          <label className="field">Target
            <select value={targetId} onChange={(e) => setTargetId(e.target.value)}>
              {targets.map((t) => <option key={t.id} value={t.id}>{t.label} — {t.host}:{t.port}</option>)}
            </select>
          </label>
        </div>
        {target && !target.allowed && (
          <div className="note-box">
            {target.host}:{target.port} is not on the egress allowlist, so every request to it will be blocked. The UI cannot change
            the allowlist; it is set in config_local.py (ALLOWED_HOSTS).
          </div>
        )}
        {!free && task?.dvwa_security && target?.auth_mode !== "dvwa" && (
          <div className="note-box">This task sets a DVWA security level but the selected target is not DVWA.</div>
        )}
      </div>
      <div className="panel">
        <h3>{free ? "02" : "03"} / {free ? "SESSION" : "RUN"} CONFIG</h3>
        <div className="grid-4">
          <label className="field">Context size<input type="number" min={1} placeholder={String(settings?.num_ctx ?? "")} value={cfg.num_ctx ?? ""} onChange={set("num_ctx")} /></label>
          {!free && <label className="field">Run count<input type="number" min={1} max={20} placeholder="1" value={cfg.run_count ?? ""} onChange={set("run_count")} /><small>sequential, own log each</small></label>}
          <label className="field">Temperature<input type="number" min={0} step={0.1} placeholder="0" value={cfg.temperature ?? ""} onChange={set("temperature")} /></label>
          <label className="field">Seed<input type="number" placeholder="config" value={cfg.seed ?? ""} onChange={set("seed")} /></label>
          {limitField("max_steps", "Max steps / turn", "max_steps")}
          {limitField("max_http_requests", "Max HTTP requests", "max_http_requests")}
          {limitField("max_identical_calls", "Max identical calls", "max_identical_calls")}
          {limitField("max_failures", "Max consecutive failures", "max_failures")}
        </div>
      </div>
      <button className="btn primary" disabled={busy || (!free && !taskId) || !modelKey || !targetId} onClick={start}>
        <Icon name="play" size={16} /> {busy ? "Starting…" : free ? "Start session" : "Start run"}
      </button>
    </>
  );
}
