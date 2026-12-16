import type { Check, RequestView, RunEvent } from "./api";

export type Approval = { id: string; request: RequestView; checks: Check[]; state: "pending" | "approved" | "rejected"; reason?: string };
export type TimelineItem =
  | { kind: "divider"; text: string }
  | { kind: "model"; text: string }
  | { kind: "notice"; text: string }
  | { kind: "user"; text: string }
  | { kind: "error"; text: string }
  | { kind: "call"; callId: number; name: string; args: any; checks: Check[]; approval?: Approval; outcome?: string; result?: string }
  | { kind: "final"; text: string | null; error: string | null; logId: string | null };

const TOOL_ECHO = /^\S+ \[[^\]]*\] -> /; // the agent's own per-result notice; the result card already shows it

/** Fold the raw event stream into what the run view renders. Pure, so a reload replays identically. */
export function buildTimeline(events: RunEvent[]): { items: TimelineItem[]; status: string | null; cookieAttached: boolean | null; ready: boolean; busy: boolean } {
  const items: TimelineItem[] = [];
  let status: string | null = null;
  let cookieAttached: boolean | null = null;
  let ready = false;
  let busy = false; // free session: a turn is running
  const call = (id: number) => items.find((i) => i.kind === "call" && i.callId === id) as Extract<TimelineItem, { kind: "call" }> | undefined;
  for (const e of events) {
    switch (e.type) {
      case "run_started":
        items.push({ kind: "divider", text: `Run ${e.index + 1} of ${e.count} · ${e.task_id} · ${e.model}${e.skill ? ` · skill: ${e.skill}` : ""}` });
        break;
      case "ready":
        ready = true;
        break;
      case "user_message":
        items.push({ kind: "user", text: e.text });
        busy = true;
        break;
      case "turn_finished":
        busy = false;
        break;
      case "turn_error":
        busy = false;
        items.push({ kind: "error", text: e.text });
        break;
      case "session_cookie":
        cookieAttached = e.attached;
        break;
      case "token": {
        const last = items[items.length - 1];
        if (last?.kind === "model") last.text += e.text;
        else items.push({ kind: "model", text: e.text });
        break;
      }
      case "notice":
        if (!TOOL_ECHO.test(e.text) && !/^Calling Burp tool/.test(e.text)) items.push({ kind: "notice", text: e.text });
        break;
      case "tool_call":
        items.push({ kind: "call", callId: e.call_id, name: e.name, args: e.arguments, checks: [] });
        break;
      case "checks": {
        const c = call(e.call_id);
        if (c) c.checks = e.checks;
        break;
      }
      case "approval_request": {
        const c = call(e.call_id);
        if (c) c.approval = { id: e.approval_id, request: e.request, checks: e.checks, state: "pending" };
        break;
      }
      case "approval_resolved": {
        const c = call(e.call_id);
        if (c?.approval) {
          c.approval.state = e.approved ? "approved" : "rejected";
          c.approval.reason = e.reason;
        }
        break;
      }
      case "tool_result": {
        const c = call(e.call_id);
        if (c) {
          c.outcome = e.approval;
          c.result = e.text;
        }
        break;
      }
      case "run_finished":
        if (e.output === null && !e.error) break; // free session end: nothing to show
        items.push({ kind: "final", text: e.output, error: e.error, logId: e.log_id });
        break;
      case "session_finished":
        status = e.status;
        break;
    }
  }
  return { items, status, cookieAttached, ready, busy };
}
