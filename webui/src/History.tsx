import { useEffect, useState } from "react";
import { api, type HistoryDetail, type HistoryItem, type Verdict } from "./api";
import { Icon } from "./Icon";
import { VERDICT_LABEL } from "./components";

const when = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : "—");

export function HistoryList({ items, onOpen, free = false }: { items: HistoryItem[]; onOpen: (id: string) => void; free?: boolean }) {
  if (!items.length) return <div className="notice">{free ? "No free sessions yet." : "No past runs yet. Logs written by the CLI show up here as well."}</div>;
  return (
    <table className="history-table">
      <thead><tr><th>STARTED</th><th>TASK</th>{!free && <th>SKILL</th>}<th>MODEL</th><th>STEPS</th><th>OUTCOME</th>{!free && <th>VERDICT</th>}</tr></thead>
      <tbody>
        {items.map((r) => (
          <tr key={r.id} className="row" onClick={() => onOpen(r.id)}>
            <td>{when(r.started_at)}</td><td>{r.task_id}</td>{!free && <td>{r.skill ?? "—"}</td>}<td>{r.model}</td><td>{r.steps}</td>
            <td>{r.error ? <span className="badge bad">ERROR</span> : <span className="badge">DONE</span>}</td>
            {!free && <td>{r.verdict ? <span className="badge">{VERDICT_LABEL[r.verdict]}</span> : <span className="notice">unjudged</span>}</td>}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function HistoryView({ id, onBack, onChanged, free = false }: { id: string; onBack: () => void; onChanged: () => void; free?: boolean }) {
  const [run, setRun] = useState<HistoryDetail | null>(null);
  const [note, setNote] = useState("");
  const [error, setError] = useState("");
  useEffect(() => {
    setRun(null);
    (free ? api.freeHistoryDetail(id) : api.historyDetail(id)).then((r) => { setRun(r); setNote(r.verdict?.note ?? ""); }).catch((e) => setError(e.message));
  }, [id]);

  async function judge(verdict: Verdict | null) {
    try {
      await api.setVerdict(id, verdict, note);
      setRun(await api.historyDetail(id));
      onChanged();
    } catch (e) { setError((e as Error).message); }
  }
  if (error) return <div className="error-box">{error}</div>;
  if (!run) return <div className="notice">Loading…</div>;
  const current = run.verdict?.verdict ?? null;
  return (
    <>
      <button className="back-link" onClick={onBack}>← {free ? "All free sessions" : "All runs"}</button>
      <div className="run-header">
        <strong>{run.task_id}</strong><span className="badge">{run.model}</span>
        {run.skill && <span className="badge warn">skill: {run.skill}</span>}
        <span className="notice">{when(run.started_at)}</span>
        {run.error && <span className="badge bad">ERROR</span>}
      </div>
      {free ? <div className="note-box" style={{ marginTop: 0, marginBottom: 16 }}>Free session: not a benchmark run, so it is never judged or scored.</div> : <div className="panel">
        <h3>MANUAL VERDICT</h3>
        <div className="verdict-bar">
          {(Object.keys(VERDICT_LABEL) as Verdict[]).map((v) => (
            <button key={v} className={`btn ${current === v ? `sel-${v}` : ""}`} onClick={() => judge(v)}>{VERDICT_LABEL[v]}</button>
          ))}
          {current && <button className="btn" onClick={() => judge(null)}>Clear</button>}
        </div>
        <label className="field" style={{ marginTop: 12 }}>Note (saved with the verdict)
          <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Why?" />
        </label>
        <small className="notice">Judged by hand only. Stored next to the run log as {run.id}.verdict.json.</small>
      </div>}
      {!free && run.prompt && <details className="skill-preview"><summary>PROMPT SENT</summary><div className="prompt-preview full">{run.prompt}</div></details>}
      <div className="timeline">
        {run.timeline.map((t, i) => t.kind === "user" ? (
          <div key={i} className="user-msg">{t.text}</div>
        ) : t.kind === "model" ? (
          <div key={i} className="model-text">{t.text}</div>
        ) : (
          <div key={i} className="call-card">
            <div className="call-head"><Icon name="terminal" size={15} />{t.name}<span className="spacer" />
              <span className={`badge ${t.approval === "rejected" || t.approval === "denied" ? "bad" : "ok"}`}>{(t.approval ?? "").toUpperCase()}</span></div>
            <div className="call-body">
              <details><summary>ARGUMENTS</summary><pre className="code">{JSON.stringify(t.arguments, null, 2)}</pre></details>
              <details><summary>RESPONSE{t.truncated ? " (truncated for the model)" : ""}</summary><pre className="code">{t.result}</pre></details>
            </div>
          </div>
        ))}
        {(!free || run.error) && <div className={`final-card ${run.error ? "error" : ""}`}>
          <h4>{run.error ? "RUN FAILED" : "FINAL ANSWER"}</h4>
          <div className="model-text" style={{ borderLeft: 0, paddingLeft: 0 }}>{run.error ?? run.final_output ?? "(no answer)"}</div>
        </div>}
      </div>
    </>
  );
}
