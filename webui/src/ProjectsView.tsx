import { useEffect, useState } from "react";
import { api, type Project } from "./api";
import { Icon } from "./Icon";

export function ProjectsView() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [selected, setSelected] = useState("");
  const [name, setName] = useState("");
  const [entries, setEntries] = useState("");
  const [auth, setAuth] = useState("none");
  const [error, setError] = useState("");

  useEffect(() => {
    api.projects().then((p) => { setProjects(p); setSelected(p[0]?.id ?? ""); }).catch((e) => setError(e.message));
  }, []);

  /** Run one change, then reload the list; true if it worked. */
  async function change(action: () => Promise<unknown>) {
    setError("");
    try {
      await action();
      setProjects(await api.projects());
      return true;
    } catch (e) {
      setError((e as Error).message);
      return false;
    }
  }
  const project = projects.find((p) => p.id === selected);

  return (
    <>
      {error && <div className="error-box" role="alert">{error}</div>}
      <div className="panel">
        <h3>PROJECTS</h3>
        <form className="inline-form" onSubmit={(e) => {
          e.preventDefault();
          change(async () => { const p = await api.createProject(name); setSelected(p.id); setName(""); });
        }}>
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="New project name, e.g. client or engagement" aria-label="New project name" />
          <button className="btn primary" disabled={!name.trim()}><Icon name="plus" size={15} /> Create</button>
        </form>
        <div className="task-list">
          {projects.map((p) => (
            <button key={p.id} className={`task-option ${p.id === selected ? "selected" : ""}`} onClick={() => setSelected(p.id)}>
              <span>{p.name}</span><small>{p.targets.length} target(s)</small>
            </button>
          ))}
          {!projects.length && <div className="notice">No projects yet.</div>}
        </div>
      </div>

      {project && (
        <div className="panel">
          <h3>TARGETS OF {project.name.toUpperCase()}</h3>
          <label className="field">Add targets, one per line
            <textarea rows={5} value={entries} onChange={(e) => setEntries(e.target.value)} placeholder={"10.10.1.5\n10.10.1.6:8080\nhttps://app.example.test"} />
            <small>A bare host allows any port; host:port or a URL allows only that port. No ranges (CIDR) or wildcards.</small>
          </label>
          <div className="inline-form" style={{ marginTop: 10 }}>
            <label className="field">Login before the run
              <select value={auth} onChange={(e) => setAuth(e.target.value)}>
                <option value="none">None</option>
                <option value="dvwa">DVWA login</option>
              </select>
            </label>
            <button className="btn primary" disabled={!entries.trim()} onClick={async () => { if (await change(() => api.addTargets(project.id, entries, auth))) setEntries(""); }}>
              <Icon name="plus" size={15} /> Add targets
            </button>
          </div>
          {project.targets.map((t) => (
            <div className="settings-row" key={t.id}>
              <strong>{t.id}</strong>
              <span>{t.port === null ? "any port" : t.https ? "https" : "http"}{t.auth_mode === "dvwa" ? " · DVWA login" : ""}</span>
              <button className="icon-button" aria-label={`Remove ${t.id}`} onClick={() => change(() => api.removeTarget(project.id, t.id))}><Icon name="close" size={14} /></button>
            </div>
          ))}
          <div className="note-box">Add these to Burp's target scope as well: a request must pass both lists. Changes apply to the next run or session.</div>
          <button className="btn" style={{ marginTop: 14 }} onClick={() => {
            if (window.confirm(`Delete project "${project.name}" and its target list? Run logs are kept.`))
              change(async () => { await api.deleteProject(project.id); setSelected(""); });
          }}>Delete project</button>
        </div>
      )}
    </>
  );
}
