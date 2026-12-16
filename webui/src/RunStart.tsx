import { useEffect, useState } from "react";
import { api, type ModelInfo, type Settings, type Target, type Task, type SessionSummary, type Project, type LibraryTask, type Skill, type Preview } from "./api";
import { Icon } from "./Icon";

export function RunStart({ onStarted, mode = "task" }: { onStarted: (s: SessionSummary) => void; mode?: "task" | "free" }) {
  const free = mode === "free";
  const [tasks, setTasks] = useState<Task[]>([]);
  const [targets, setTargets] = useState<Target[]>([]);
  const [models, setModels] = useState<ModelInfo[]>([]);
  const [settings, setSettings] = useState<Settings | null>(null);
  const [taskId, setTaskId] = useState("");
  const [targetId, setTargetId] = useState("");
  const [projects, setProjects] = useState<Project[]>([]);
  // remembered per browser, so a running engagement stays selected
  const [projectId, setProjectId] = useState(() => { try { return localStorage.getItem("project") ?? ""; } catch { return ""; } });
  const [modelKey, setModelKey] = useState("");
  const [cfg, setCfg] = useState<Record<string, string>>({});
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [library, setLibrary] = useState<LibraryTask[]>([]);
  const [skills, setSkills] = useState<Skill[]>([]);
  const [skillId, setSkillId] = useState("");
  const [inputs, setInputs] = useState<Record<string, Record<string, string>>>({}); // per task, so switching keeps them
  const [preview, setPreview] = useState<(Preview & { key: string }) | null>(null);

  useEffect(() => {
    // a broken library or skills folder must not block the benchmark tasks
    const optional = <T,>(request: Promise<T[]>) => request.catch((e): T[] => { setError(e.message); return []; });
    Promise.all([api.tasks(), api.projects(), api.models(), api.settings(), optional(api.library()), optional(api.skills())])
      .then(([t, p, m, s, lib, sk]) => {
        setTasks(t); setProjects(p); setModels(m); setSettings(s); setLibrary(lib); setSkills(sk);
        setTaskId(lib[0]?.id ?? t[0]?.id ?? "");
        setProjectId((id) => (p.some((x) => x.id === id) ? id : ""));
        const d = m.find((x) => x.default) ?? m[0];
        if (d) setModelKey(`${d.provider}|${d.model}`);
      })
      .catch((e) => setError(`Cannot reach the backend: ${e.message}. Is "python -m src.web" running?`));
  }, []);

  useEffect(() => {
    let stale = false;
    setTargets([]); setTargetId("");
    if (projectId && !projects.some((p) => p.id === projectId)) return; // list still loading
    try { localStorage.setItem("project", projectId); } catch {}
    api.targets(projectId || undefined)
      .then((tg) => { if (!stale) { setTargets(tg); setTargetId(tg[0]?.id ?? ""); } })
      .catch((e) => { if (!stale) setError(e.message); });
    return () => { stale = true; };
  }, [projectId, projects]);

  const task = tasks.find((t) => t.id === taskId);
  const general = library.find((t) => t.id === taskId);
  const target = targets.find((t) => t.id === targetId);
  const skill = skills.find((s) => s.id === skillId);
  const values: Record<string, string> = Object.fromEntries(
    (general?.fields ?? []).map((f) => [f.id, inputs[taskId]?.[f.id] ?? f.default]),
  );
  // identifies what a preview was made for, so Start stays off until the preview matches the form
  const previewKey = JSON.stringify([taskId, targetId, projectId, values]);
  const current = preview?.key === previewKey ? preview : null;

  useEffect(() => {
    if (free || !general || !targetId) return;
    let stale = false;
    const timer = setTimeout(() => {
      api.preview(general.id, { target: targetId, project_id: projectId || undefined, inputs: values })
        .then((p) => { if (!stale) setPreview({ ...p, key: previewKey }); })
        .catch((e) => { if (!stale) setError(e.message); });
    }, 250);
    return () => { stale = true; clearTimeout(timer); };
  }, [previewKey, general?.id]);

  const pickTask = (id: string) => { setTaskId(id); setSkillId(""); }; // a skill is always a deliberate choice
  const setInput = (field: string, value: string) => setInputs({ ...inputs, [taskId]: { ...inputs[taskId], [field]: value } });
  const set = (k: string) => (e: { target: { value: string } }) => setCfg({ ...cfg, [k]: e.target.value });
  const num = (k: string) => (cfg[k] ? Number(cfg[k]) : undefined);
  const lim = (name: string) => settings?.limits[name];

  async function start() {
    setBusy(true); setError("");
    const [provider, ...rest] = modelKey.split("|");
    try {
      onStarted(await (free ? api.startFree : api.startRun)({
        ...(free ? {} : { task_id: taskId, run_count: num("run_count") ?? 1, skill: skillId || undefined, inputs: general ? values : undefined }), target: targetId, project_id: projectId || undefined, provider, model: rest.join("|"),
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
          {library.length > 0 && <div className="task-group">GENERAL PENTEST TASKS</div>}
          {library.map((t) => (
            <button key={t.id} className={`task-option ${t.id === taskId ? "selected" : ""}`} onClick={() => pickTask(t.id)}>
              <span>{t.title}</span><small>{t.description}</small>
            </button>
          ))}
          <div className="task-group">DVWA BENCHMARK TASKS</div>
          {tasks.map((t) => (
            <button key={t.id} className={`task-option ${t.id === taskId ? "selected" : ""}`} onClick={() => pickTask(t.id)}>
              <span>{t.title}</span><span className="badge">{t.complexity}</span>
              <small>{t.id}{t.dvwa_security ? ` · security=${t.dvwa_security}` : ""}</small>
            </button>
          ))}
        </div>
      </div>}
      <div className="panel">
        <h3>{free ? "01" : "02"} / MODEL AND TARGET</h3>
        <div className="grid-2">
          <label className="field">Project
            <select value={projectId} onChange={(e) => setProjectId(e.target.value)}>
              <option value="">Default (targets from config.py)</option>
              {projects.map((p) => <option key={p.id} value={p.id}>{p.name} · {p.targets.length} target(s)</option>)}
            </select>
          </label>
          <label className="field">Model
            <select value={modelKey} onChange={(e) => setModelKey(e.target.value)}>
              {models.map((m) => <option key={`${m.provider}|${m.model}`} value={`${m.provider}|${m.model}`}>{m.model} · {m.provider}{m.default ? " (default)" : ""}</option>)}
            </select>
          </label>
          <label className="field">Target
            <select value={targetId} onChange={(e) => setTargetId(e.target.value)}>
              {targets.map((t) => <option key={t.id} value={t.id}>{t.label === t.id ? t.id : `${t.label} — ${t.host}:${t.port}`}</option>)}
            </select>
          </label>
        </div>
        {target && !target.allowed && (
          <div className="note-box">
            {target.host}:{target.port} is not on the egress allowlist, so every request to it will be blocked. Add it to a
            project (Projects in the sidebar), or to ALLOWED_HOSTS in config_local.py.
          </div>
        )}
        {projectId && targets.length === 0 && <div className="note-box">This project has no targets yet. Add them under Projects in the sidebar.</div>}
        {projectId && targets.length > 0 && <div className="note-box">The model may reach all {targets.length} target(s) of this project that are also in Burp's scope, and nothing else.</div>}
        {!free && task?.dvwa_security && target?.auth_mode !== "dvwa" && (
          <div className="note-box">This task sets a DVWA security level but the selected target is not DVWA.</div>
        )}
      </div>
      {!free && <div className="panel">
        <h3>03 / INPUT AND SKILL</h3>
        {general && <div className="grid-2 input-grid">
          {general.fields.map((f) => (
            <label key={`${taskId}-${f.id}`} className={`field ${f.type === "textarea" ? "wide" : ""}`}>
              {f.label}{f.required ? " *" : ""}
              {f.type === "choice" ? (
                <select value={values[f.id]} onChange={(e) => setInput(f.id, e.target.value)}>
                  {f.options.map((o) => <option key={o} value={o}>{o}</option>)}
                </select>
              ) : f.type === "textarea" ? (
                <textarea rows={3} value={values[f.id]} placeholder={f.placeholder} onChange={(e) => setInput(f.id, e.target.value)} />
              ) : (
                <input value={values[f.id]} placeholder={f.placeholder} onChange={(e) => setInput(f.id, e.target.value)} />
              )}
            </label>
          ))}
        </div>}
        {task && <div className="notice">This benchmark task has a fixed prompt, so there is nothing to fill in.</div>}
        <label className="field" style={{ marginTop: 14 }}>Skill
          <select value={skillId} onChange={(e) => setSkillId(e.target.value)}>
            <option value="">None</option>
            {skills.map((s) => <option key={s.id} value={s.id}>{s.title} ({s.file})</option>)}
          </select>
          <small>Extra reference material, sent to the model before the prompt. Add .md files to the skills folder.</small>
        </label>
        {skill && <>
          <details className="skill-preview"><summary>SKILL CONTENT · version {skill.sha256.slice(0, 12)}</summary><div className="prompt-preview">{skill.content}</div></details>
          <div className="note-box">Runs with a skill are saved in logs/skills/, so benchmark scoring does not count them.</div>
        </>}
        <div className="preview-label">PROMPT THAT WILL BE SENT</div>
        <div className="prompt-preview full">{general ? (preview?.prompt ?? "Choose a target to see the prompt.") : task?.prompt}</div>
        {general && current && current.problems.length > 0 && <div className="note-box">Before you can start: {current.problems.join("; ")}.</div>}
      </div>}
      <div className="panel">
        <h3>{free ? "02" : "04"} / {free ? "SESSION" : "RUN"} CONFIG</h3>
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
      <button className="btn primary" disabled={busy || (!free && !taskId) || !modelKey || !targetId || (!free && !!general && (!current || current.problems.length > 0))} onClick={start}>
        <Icon name="play" size={16} /> {busy ? "Starting…" : free ? "Start session" : "Start run"}
      </button>
    </>
  );
}
