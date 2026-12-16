import { useEffect, useMemo, useRef, useState } from "react";
import { api, type RunEvent, type SessionSummary } from "./api";
import { buildTimeline } from "./timeline";
import { Timeline } from "./components";
import { Icon } from "./Icon";

function Composer({ session, ready, busy }: { session: string; ready: boolean; busy: boolean }) {
  const [text, setText] = useState("");
  const [error, setError] = useState("");
  async function send() {
    const t = text.trim();
    if (!t) return;
    setError("");
    try { await api.sendMessage(session, t); setText(""); } catch (e) { setError((e as Error).message); }
  }
  return (
    <div className="composer-bar">
      <textarea
        value={text} rows={2} disabled={!ready || busy} aria-label="Message the model"
        placeholder={!ready ? "Connecting…" : busy ? "The model is working — approve or reject any pending request above…" : "Message the model. It may propose Burp tool calls, which you approve one by one."}
        onChange={(e) => setText(e.target.value)}
        onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(); } }}
      />
      <button className="btn primary" disabled={!ready || busy || !text.trim()} onClick={send}><Icon name="arrow" size={16} /> Send</button>
      {error && <span className="notice">{error}</span>}
    </div>
  );
}

export function RunLive({ session, onDone, onOpenLog }: { session: SessionSummary; onDone: () => void; onOpenLog: (id: string) => void }) {
  const [events, setEvents] = useState<RunEvent[]>([]);
  const [streamError, setStreamError] = useState(false);
  const bottom = useRef<HTMLDivElement>(null);
  const onDoneRef = useRef(onDone);
  onDoneRef.current = onDone;

  useEffect(() => {
    setEvents([]);
    const source = new EventSource(`/api/runs/${session.id}/events`);
    source.onmessage = (m) => {
      const event = JSON.parse(m.data) as RunEvent;
      setStreamError(false);
      setEvents((prev) => (prev.length && prev[prev.length - 1].seq >= event.seq ? prev : [...prev, event]));
      if (event.type === "session_finished") { source.close(); onDoneRef.current(); }
    };
    source.onerror = () => setStreamError(true);
    return () => source.close();
  }, [session.id]);

  const { items, status, cookieAttached, ready, busy } = useMemo(() => buildTimeline(events), [events]);
  const pending = items.filter((i) => i.kind === "call" && i.approval?.state === "pending").length;
  useEffect(() => { bottom.current?.scrollIntoView({ behavior: "smooth", block: "end" }); }, [items.length, pending]);
  const finished = status !== null;
  const isFree = session.mode === "free";
  const logs = items.flatMap((i) => (i.kind === "final" && i.logId ? [i.logId] : []));
  const req = session.request;

  return (
    <>
      <div className="run-header">
        {!finished && <span className="live-dot" />}
        <strong>{isFree ? "Free session" : req.task_id}</strong>{isFree && <span className="badge warn">NOT SCORED</span>}
        <span className="badge">{req.model}</span>
        {req.project && <span className="badge">{req.project}</span>}
        <span className="badge">{req.target}</span>
        {cookieAttached !== null && <span className="badge">{cookieAttached ? "🔒 session cookie attached" : "no session cookie"}</span>}
        {pending > 0 && <span className="badge warn">{pending} awaiting approval</span>}
        {finished && <span className={`badge ${status === "finished" ? "ok" : "bad"}`}>{status!.toUpperCase()}</span>}
        <span className="spacer" />
        {!finished && isFree && <button className="btn" onClick={() => api.endFree(session.id)}>End session</button>}
        {!finished && <button className="btn" onClick={() => api.stop(session.id)}><Icon name="stop" size={15} /> {isFree ? "Abort" : "Stop"}</button>}
        {finished && logs.length > 0 && <button className="btn" onClick={() => onOpenLog(logs[logs.length - 1])}>{isFree ? "View log" : "Review & judge"}</button>}
      </div>
      {streamError && !finished && <div className="note-box">Lost the live connection; reconnecting…</div>}
      {items.length === 0 && !finished && !isFree && <div className="notice">Connecting to Burp, the model and the target…</div>}
      <Timeline session={session.id} items={items} />
      <div ref={bottom} />
      {isFree && !finished && <Composer session={session.id} ready={ready} busy={busy} />}
    </>
  );
}
