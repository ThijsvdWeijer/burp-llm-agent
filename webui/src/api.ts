export type Task = { id: string; title: string; complexity: string; prompt: string; dvwa_security: string | null };
export type LibraryField = {
  id: string; label: string; type: "text" | "path" | "choice" | "textarea"; required: boolean;
  default: string; placeholder: string; options: string[];
};
export type LibraryTask = { id: string; title: string; description: string; fields: LibraryField[] };
export type Skill = { id: string; title: string; file: string; sha256: string; content: string };
export type Preview = { prompt: string; problems: string[] };
export type Target = { id: string; label: string; host: string; port: number; https: boolean; auth_mode: string; allowed: boolean };
export type ProjectTarget = { id: string; host: string; port: number | null; https: boolean; auth_mode: string };
export type Project = { id: string; name: string; targets: ProjectTarget[] };
export type ModelInfo = { provider: string; model: string; source: string; default: boolean };
export type Settings = {
  provider: string; model: string; num_ctx: number; ollama_url: string; burp_mcp_url: string;
  allowed_hosts: string[]; auth_mode: string; limits: Record<string, number>;
  approval_required_tools: string[]; log_dir: string;
};
export type Check = { id: "scope" | "allowlist" | "limits"; status: "pass" | "fail" | "n/a"; detail?: string };
export type RequestView = {
  tool: string; method: string | null; url: string | null; headers: string[]; body: string;
  session_cookie_attached?: boolean;
};
export type RunEvent = { seq: number; type: string; [key: string]: any };
export type SessionSummary = { id: string; mode: "task" | "free"; status: string; request: Record<string, any>; log_ids: string[]; pending_approvals: string[] };
export type HistoryItem = {
  id: string; task_id: string; model: string; started_at: string | null; finished_at: string | null;
  error: string | null; steps: number; verdict: Verdict | null; skill: string | null;
};
export type Verdict = "pass" | "fail" | "needs-investigation";
export type HistoryTimelineItem =
  | { kind: "model"; step: number; text: string }
  | { kind: "user"; step: number; text: string }
  | { kind: "tool"; step: number; name: string; arguments: any; approval: string | null; result: string | null; truncated: boolean };
export type HistoryDetail = {
  id: string; task_id: string; model: string; started_at: string | null; finished_at: string | null;
  error: string | null; final_output: string | null; prompt: string | null; scope: string | null;
  usage: Record<string, number> | null; timeline: HistoryTimelineItem[]; skill: string | null;
  verdict: { verdict: Verdict; note: string; updated_at: string } | null;
};

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    ...init,
    headers: init?.body ? { "Content-Type": "application/json" } : undefined,
  });
  if (!response.ok) {
    let detail = response.statusText;
    try {
      const body = await response.json();
      detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
    } catch {}
    throw new Error(detail);
  }
  return response.json();
}
const post = (path: string, body: unknown) => call<any>(path, { method: "POST", body: JSON.stringify(body) });

export const api = {
  tasks: () => call<Task[]>("/api/tasks"),
  library: () => call<LibraryTask[]>("/api/library"),
  preview: (task: string, body: { target: string; project_id?: string; inputs: Record<string, string> }) =>
    post(`/api/library/${encodeURIComponent(task)}/preview`, body) as Promise<Preview>,
  skills: () => call<Skill[]>("/api/skills"),
  targets: (project?: string) => call<Target[]>(`/api/targets${project ? `?project=${encodeURIComponent(project)}` : ""}`),
  projects: () => call<Project[]>("/api/projects"),
  createProject: (name: string) => post("/api/projects", { name }) as Promise<Project>,
  deleteProject: (id: string) => call<unknown>(`/api/projects/${id}`, { method: "DELETE" }),
  addTargets: (id: string, entries: string, auth_mode: string) => post(`/api/projects/${id}/targets`, { entries, auth_mode }) as Promise<Project>,
  removeTarget: (id: string, target: string) => call<Project>(`/api/projects/${id}/targets/${encodeURIComponent(target)}`, { method: "DELETE" }),
  models: () => call<ModelInfo[]>("/api/models"),
  settings: () => call<Settings>("/api/settings"),
  startRun: (body: Record<string, unknown>) => post("/api/runs", body) as Promise<SessionSummary>,
  sessions: () => call<SessionSummary[]>("/api/runs"),
  decide: (session: string, approval: string, approved: boolean, reason = "") =>
    post(`/api/runs/${session}/approvals/${approval}`, { approved, reason }),
  stop: (session: string) => post(`/api/runs/${session}/stop`, {}),
  startFree: (body: Record<string, unknown>) => post("/api/free", body) as Promise<SessionSummary>,
  sendMessage: (session: string, text: string) => post(`/api/free/${session}/messages`, { text }),
  endFree: (session: string) => post(`/api/free/${session}/end`, {}),
  freeHistory: () => call<HistoryItem[]>("/api/free-history"),
  freeHistoryDetail: (id: string) => call<HistoryDetail>(`/api/free-history/${encodeURIComponent(id)}`),
  history: () => call<HistoryItem[]>("/api/history"),
  historyDetail: (id: string) => call<HistoryDetail>(`/api/history/${encodeURIComponent(id)}`),
  setVerdict: (id: string, verdict: Verdict | null, note = "") =>
    call<any>(`/api/history/${encodeURIComponent(id)}/verdict`, { method: "PUT", body: JSON.stringify({ verdict, note }) }),
};
