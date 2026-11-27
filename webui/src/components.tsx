import { useState } from "react";
import { api, type Check, type Verdict } from "./api";
import type { TimelineItem } from "./timeline";
import { Icon } from "./Icon";

export const VERDICT_LABEL: Record<Verdict, string> = { pass: "Pass", fail: "Fail", "needs-investigation": "Needs investigation" };

export function Checks({ checks }: { checks: Check[] }) {
  if (!checks.length) return null;
  const label = { scope: "Burp scope", allowlist: "Egress allowlist", limits: "Request limits" } as const;
  return (
    <div className="checks">
      {checks.map((c, i) => (
        <span key={i} className={`check ${c.status}`} title={c.detail}>
          {c.status === "pass" ? "✓" : c.status === "fail" ? "✕" : "–"} {label[c.id]}
          {c.status === "fail" && c.detail ? ` · ${c.detail}` : ""}
        </span>
      ))}
    </div>
  );
}

export function ApprovalCard({ session, item }: { session: string; item: Extract<TimelineItem, { kind: "call" }> }) {
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const approval = item.approval!;
  const r = approval.request;
  async function decide(approved: boolean) {
    setBusy(true);
    setError("");
    try {
      await api.decide(session, approval.id, approved, reason);
    } catch (e) {
      setError((e as Error).message);
      setBusy(false);
    }
  }
  return (
    <>
      <div className="call-body">
        <div className="kv">
          <span>method</span><span>{r.method ?? "—"}</span>
          <span>url</span><span>{r.url ?? "—"}</span>
          <span>session</span>
          <span>{r.session_cookie_attached ? "🔒 session cookie attached (value hidden)" : "no session cookie"}</span>
        </div>
        <details open>
          <summary>HEADERS ({r.headers.length})</summary>
          <pre className="code">{r.headers.join("\n") || "(none)"}</pre>
        </details>
        <details open>
          <summary>BODY</summary>
          <pre className="code">{r.body || "(empty)"}</pre>
        </details>
      </div>
      {approval.state === "pending" ? (
        <div className="approval-actions">
          <input placeholder="Reason for the model if rejected (optional)" value={reason} onChange={(e) => setReason(e.target.value)} aria-label="Rejection reason" />
          <button className="btn" disabled={busy} onClick={() => decide(false)}><Icon name="close" size={15} /> Reject</button>
          <button className="btn ok" disabled={busy} onClick={() => decide(true)}><Icon name="check" size={15} /> Approve</button>
          {error && <span className="notice">{error}</span>}
        </div>
      ) : (
        <div className="approval-actions">
          <span className={`badge ${approval.state === "approved" ? "ok" : "bad"}`}>{approval.state.toUpperCase()}</span>
          {approval.reason && <span className="notice">{approval.reason}</span>}
        </div>
      )}
    </>
  );
}

export function CallCard({ session, item }: { session: string; item: Extract<TimelineItem, { kind: "call" }> }) {
  const pending = item.approval?.state === "pending";
  const outcome = item.outcome;
  const tone = outcome === "rejected" || outcome === "denied" ? "bad" : outcome ? "ok" : "warn";
  return (
    <div className={`call-card ${pending ? "pending" : ""}`}>
      <div className="call-head">
        <Icon name="terminal" size={15} />
        {item.name}
        <span className="spacer" />
        {pending ? <span className="badge warn">WAITING FOR YOUR APPROVAL</span>
          : <span className={`badge ${tone}`}>{outcome ? (outcome === "rejected" ? "BLOCKED BY GUARD" : outcome.toUpperCase()) : "RUNNING"}</span>}
      </div>
      <Checks checks={item.checks} />
      {item.approval ? <ApprovalCard session={session} item={item} /> : (
        <div className="call-body"><details><summary>ARGUMENTS</summary><pre className="code">{JSON.stringify(item.args, null, 2)}</pre></details></div>
      )}
      {item.result !== undefined && (
        <div className="call-body"><details><summary>FILTERED TOOL RESPONSE</summary><pre className="code">{item.result}</pre></details></div>
      )}
    </div>
  );
}

export function Timeline({ session, items }: { session: string; items: TimelineItem[] }) {
  return (
    <div className="timeline" aria-live="polite">
      {items.map((item, i) => {
        switch (item.kind) {
          case "divider": return <div key={i} className="divider">{item.text.toUpperCase()}</div>;
          case "model": return <div key={i} className="model-text">{item.text}</div>;
          case "user": return <div key={i} className="user-msg">{item.text}</div>;
          case "error": return <div key={i} className="error-box">{item.text}</div>;
          case "notice": return <div key={i} className="notice">{item.text}</div>;
          case "call": return <CallCard key={i} session={session} item={item} />;
          case "final": return (
            <div key={i} className={`final-card ${item.error ? "error" : ""}`}>
              <h4>{item.error ? "RUN FAILED" : "FINAL ANSWER"}</h4>
              <div className="model-text" style={{ borderLeft: 0, paddingLeft: 0 }}>{item.error ?? item.text ?? "(no answer)"}</div>
              {item.logId && <div className="notice" style={{ marginTop: 10 }}>log: {item.logId}.json</div>}
            </div>
          );
        }
      })}
    </div>
  );
}
